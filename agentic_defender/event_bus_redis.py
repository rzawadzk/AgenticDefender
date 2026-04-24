"""Redis Streams event bus — distributed replacement for in-memory EventBus.

Why this exists
---------------
The default :class:`EventBus` stores the event log in a per-process Python
list.  If you run two engine replicas behind a load balancer:

1. Events ingested by replica A are invisible to replica B's analyser, so
   rate-window correlations break.
2. ``get_recent_events`` returns only what the local process published.
3. Restarting a pod loses the rolling buffer entirely.

Redis Streams fixes all three:

* ``XADD``  persists every event to a shared stream.
* A consumer group (``defender-engine`` by default) + unique consumer name
  per replica means each event is delivered to exactly one replica for
  processing, while ``XREVRANGE`` lets anyone read the recent log.
* Origin-instance tagging + consumer-group semantics ensure the publishing
  replica does not re-dispatch its own events when they appear on the
  stream.

Wire model
----------
Same public surface as :class:`EventBus` — ``subscribe`` /
``subscribe_all`` / ``publish`` / ``get_recent_events`` — so plugins don't
need to know which backend is in use.

Publish is DOUBLE-WRITE: the local handlers fire synchronously (preserving
the "analyser → detect" chain's semantics) AND we XADD to the shared
stream. A background consumer on each replica reads the stream and
re-plays events that originated elsewhere into the local handler chain.

Failure modes
-------------
* If Redis is unreachable on publish, we log and fall back to local-only
  dispatch so the engine keeps working on a best-effort basis.
* If the consumer loop errors, it sleeps and retries — it does NOT take
  down the engine.
* Pending entries are re-claimed via ``XAUTOCLAIM`` on reconnect so a
  crashed replica's in-flight events aren't lost.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

try:
    import redis.asyncio as aioredis  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover — soft dependency
    aioredis = None  # type: ignore[assignment]

from .event_bus import EventBus, EventHandler, SecurityEvent, Severity

logger = logging.getLogger(__name__)


@dataclass
class RedisStreamsConfig:
    url: str = "redis://localhost:6379/0"
    stream: str = "defender:events"
    group: str = "defender-engine"
    consumer: str = ""  # auto-generated if empty
    max_len: int = 50_000  # approximate cap; XADD MAXLEN ~ strategy
    block_ms: int = 5_000
    batch: int = 64
    reclaim_idle_ms: int = 60_000  # reclaim pending entries after 60s


class RedisStreamsEventBus(EventBus):
    """Drop-in replacement for EventBus with cross-replica fan-out.

    Public API is identical to :class:`EventBus`; the only extra step is
    calling :meth:`start` after instantiation (kicks off the consumer task)
    and :meth:`stop` on shutdown.
    """

    def __init__(self, config: RedisStreamsConfig | None = None) -> None:
        super().__init__()
        if aioredis is None:
            raise RuntimeError(
                "redis is not installed. Add 'redis>=5.0' to requirements "
                "or pip install 'redis[hiredis]'."
            )
        self._cfg = config or RedisStreamsConfig()
        if not self._cfg.consumer:
            self._cfg.consumer = f"engine-{uuid.uuid4().hex[:8]}"
        # Per-instance ID so we skip events we originated
        self._instance_id = self._cfg.consumer
        self._redis: Any = None
        self._consumer_task: asyncio.Task[None] | None = None
        self._reclaim_task: asyncio.Task[None] | None = None
        self._stopping = asyncio.Event()

    # ── lifecycle ──────────────────────────────────────────────────

    async def start(self) -> None:
        self._redis = aioredis.from_url(
            self._cfg.url, encoding="utf-8", decode_responses=True
        )
        # Ensure the consumer group exists (idempotent)
        try:
            await self._redis.xgroup_create(
                name=self._cfg.stream,
                groupname=self._cfg.group,
                id="$",
                mkstream=True,
            )
        except Exception as e:  # noqa: BLE001 — BUSYGROUP is expected
            if "BUSYGROUP" not in str(e):
                logger.warning("xgroup_create: %s", e)

        self._consumer_task = asyncio.create_task(
            self._consume_loop(), name="redis-bus-consumer"
        )
        self._reclaim_task = asyncio.create_task(
            self._reclaim_loop(), name="redis-bus-reclaim"
        )
        logger.info(
            "RedisStreamsEventBus: stream=%s group=%s consumer=%s",
            self._cfg.stream,
            self._cfg.group,
            self._cfg.consumer,
        )

    async def stop(self) -> None:
        self._stopping.set()
        for t in (self._consumer_task, self._reclaim_task):
            if t:
                t.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await t
        if self._redis is not None:
            with contextlib.suppress(Exception):
                await self._redis.aclose()
            self._redis = None

    # ── publish ────────────────────────────────────────────────────

    async def publish(self, event: SecurityEvent) -> None:
        """Publish locally (synchronous handler chain) AND fan out via Redis."""
        # 1. Local dispatch — preserves existing analyser → detect semantics
        await super().publish(event)

        # 2. Replicate to other replicas via XADD (best-effort)
        if self._redis is None:
            return
        try:
            await self._redis.xadd(
                name=self._cfg.stream,
                fields={
                    "id": event.id,
                    "event_type": event.event_type,
                    "source": event.source,
                    "severity": event.severity.value,
                    "timestamp": event.timestamp.isoformat(),
                    "data_json": json.dumps(event.data, default=str),
                    "origin": self._instance_id,
                },
                maxlen=self._cfg.max_len,
                approximate=True,
            )
        except Exception as e:  # noqa: BLE001
            logger.warning("XADD failed, event NOT replicated: %s", e)

    # ── consumer loop ──────────────────────────────────────────────

    async def _consume_loop(self) -> None:
        """Read events published by OTHER replicas and dispatch locally."""
        while not self._stopping.is_set():
            try:
                resp = await self._redis.xreadgroup(
                    groupname=self._cfg.group,
                    consumername=self._cfg.consumer,
                    streams={self._cfg.stream: ">"},
                    count=self._cfg.batch,
                    block=self._cfg.block_ms,
                )
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001
                logger.warning("XREADGROUP failed, retrying in 2s: %s", e)
                await asyncio.sleep(2)
                continue

            if not resp:
                continue
            for _stream, entries in resp:
                for entry_id, fields in entries:
                    await self._handle_entry(entry_id, fields)

    async def _handle_entry(self, entry_id: str, fields: dict[str, str]) -> None:
        # Skip our own events (already dispatched locally in publish())
        if fields.get("origin") == self._instance_id:
            await self._ack(entry_id)
            return
        try:
            event = self._event_from_fields(fields)
        except Exception as e:  # noqa: BLE001
            logger.error("Malformed stream entry %s: %s", entry_id, e)
            await self._ack(entry_id)  # don't re-queue junk
            return

        # Dispatch locally. We use super().publish() so we don't re-XADD.
        try:
            await super().publish(event)
        except Exception as e:  # noqa: BLE001
            # Don't ACK on failure — will be reclaimed by _reclaim_loop
            logger.error("Local dispatch failed for %s: %s", event.id, e)
            return
        await self._ack(entry_id)

    async def _ack(self, entry_id: str) -> None:
        try:
            await self._redis.xack(self._cfg.stream, self._cfg.group, entry_id)
        except Exception as e:  # noqa: BLE001
            logger.warning("XACK failed for %s: %s", entry_id, e)

    async def _reclaim_loop(self) -> None:
        """Periodically reclaim entries stuck in a dead replica's PEL."""
        cursor = "0-0"
        while not self._stopping.is_set():
            try:
                await asyncio.sleep(self._cfg.reclaim_idle_ms / 1000.0)
                # XAUTOCLAIM returns (next_cursor, claimed_entries, deleted_ids)
                resp = await self._redis.xautoclaim(
                    name=self._cfg.stream,
                    groupname=self._cfg.group,
                    consumername=self._cfg.consumer,
                    min_idle_time=self._cfg.reclaim_idle_ms,
                    start_id=cursor,
                    count=self._cfg.batch,
                )
                cursor = resp[0] if resp else "0-0"
                entries = resp[1] if len(resp) > 1 else []
                for entry_id, fields in entries:
                    logger.info("Reclaimed stale entry %s", entry_id)
                    await self._handle_entry(entry_id, fields)
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001
                logger.warning("xautoclaim failed: %s", e)

    # ── helpers ────────────────────────────────────────────────────

    @staticmethod
    def _event_from_fields(fields: dict[str, str]) -> SecurityEvent:
        ts_raw = fields.get("timestamp")
        try:
            ts = datetime.fromisoformat(ts_raw) if ts_raw else datetime.now(timezone.utc)
        except Exception:  # noqa: BLE001
            ts = datetime.now(timezone.utc)
        try:
            data = json.loads(fields.get("data_json") or "{}")
        except Exception:  # noqa: BLE001
            data = {}
        return SecurityEvent(
            id=fields.get("id", uuid.uuid4().hex[:12]),
            event_type=fields.get("event_type", "unknown"),
            source=fields.get("source", "unknown"),
            severity=Severity(fields.get("severity", "info")),
            timestamp=ts,
            data=data,
        )

    # ── recent-events from stream ──────────────────────────────────

    def get_recent_events(
        self, n: int = 50, severity: Severity | None = None
    ) -> list[SecurityEvent]:
        """Return recent events from the LOCAL log.

        Historical-across-replicas reads should query the storage backend
        (``/v1/events/recent`` does this). Keeping this local preserves the
        fast-path sync API used by ``/metrics`` gauges and SSE fallback.
        """
        return super().get_recent_events(n=n, severity=severity)


# ─────────────────────────── config-from-env ─────────────────────────


def config_from_env() -> RedisStreamsConfig:
    """Build a config from the standard DEFENDER_REDIS_* env vars."""
    return RedisStreamsConfig(
        url=os.environ.get("REDIS_URL", "redis://localhost:6379/0"),
        stream=os.environ.get("DEFENDER_REDIS_STREAM", "defender:events"),
        group=os.environ.get("DEFENDER_REDIS_GROUP", "defender-engine"),
        consumer=os.environ.get("DEFENDER_REDIS_CONSUMER", ""),
        max_len=int(os.environ.get("DEFENDER_REDIS_MAXLEN", "50000")),
    )
