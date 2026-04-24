"""Dead-letter queue for events that failed handler processing.

Problem it solves
-----------------
In the base :class:`EventBus`, a handler that raises is merely logged
and the event is dropped. That's fine for noise, but for security-critical
events (e.g. an incident fires → responder crashes → alert never sent),
silent loss is unacceptable.

Design
------
Every handler failure becomes a :class:`DLQEntry` stored via the
persistence layer. Analysts (or a cron) can:

  - list what's in the queue              → ``GET /v1/dlq``
  - replay an entry (re-dispatch event)   → ``POST /v1/dlq/{id}/replay``
  - mark as "won't fix"                   → ``POST /v1/dlq/{id}/discard``

The DLQ is decoupled from the bus via an adapter interface (:class:`DLQSink`),
so callers can plug in Postgres, Kafka, a local file, or /dev/null.
"""

from __future__ import annotations

import json
import logging
import traceback
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Protocol

from .event_bus import SecurityEvent, Severity

logger = logging.getLogger(__name__)


@dataclass
class DLQEntry:
    """A single failed handler invocation."""

    handler: str
    event: dict[str, Any]  # serialized SecurityEvent
    exc_type: str
    exc_message: str
    traceback: str = ""
    attempts: int = 1
    status: str = "pending"  # pending | replayed | discarded
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_row(self) -> dict[str, Any]:
        d = asdict(self)
        d["created_at"] = self.created_at.isoformat()
        d["event_json"] = json.dumps(self.event, default=str)
        d.pop("event", None)
        return d

    @staticmethod
    def event_to_dict(event: SecurityEvent) -> dict[str, Any]:
        return {
            "id": event.id,
            "event_type": event.event_type,
            "source": event.source,
            "severity": event.severity.value,
            "timestamp": event.timestamp.isoformat(),
            "data": event.data,
        }

    @staticmethod
    def event_from_dict(d: dict[str, Any]) -> SecurityEvent:
        ts_raw = d.get("timestamp")
        try:
            ts = datetime.fromisoformat(ts_raw) if ts_raw else datetime.now(timezone.utc)
        except Exception:  # noqa: BLE001
            ts = datetime.now(timezone.utc)
        return SecurityEvent(
            id=d.get("id", uuid.uuid4().hex[:12]),
            event_type=d.get("event_type", "unknown"),
            source=d.get("source", "unknown"),
            severity=Severity(d.get("severity", "info")),
            timestamp=ts,
            data=d.get("data", {}),
        )


class DLQSink(Protocol):
    """Anything that can durably stash a failed handler record."""

    async def save_dlq(self, entry: DLQEntry) -> None: ...


# ─────────────────── In-memory fallback (dev / tests) ─────────────────


class InMemoryDLQ:
    """Non-persistent DLQ — used when no storage backend is attached.

    Events still show up via ``GET /v1/dlq`` so operators aren't blind,
    but they disappear on restart. In production, always attach a
    Storage-backed DLQ via the persistence plugin.
    """

    def __init__(self, max_size: int = 1_000) -> None:
        self._entries: list[DLQEntry] = []
        self._max = max_size

    async def save_dlq(self, entry: DLQEntry) -> None:
        self._entries.append(entry)
        if len(self._entries) > self._max:
            # Drop oldest — in-memory, so no replay possible anyway
            self._entries = self._entries[-self._max:]

    async def list_dlq(
        self, status: str | None = None, limit: int = 100
    ) -> list[dict[str, Any]]:
        rows = self._entries
        if status:
            rows = [e for e in rows if e.status == status]
        return [self._to_api_row(e) for e in rows[-limit:][::-1]]

    async def get_dlq(self, entry_id: str) -> dict[str, Any] | None:
        for e in self._entries:
            if e.id == entry_id:
                return self._to_api_row(e)
        return None

    async def update_dlq_status(self, entry_id: str, status: str) -> None:
        for e in self._entries:
            if e.id == entry_id:
                e.status = status
                return

    async def count_dlq(self, status: str | None = None) -> int:
        if status:
            return sum(1 for e in self._entries if e.status == status)
        return len(self._entries)

    @staticmethod
    def _to_api_row(e: DLQEntry) -> dict[str, Any]:
        return {
            "id": e.id,
            "created_at": e.created_at.isoformat(),
            "handler": e.handler,
            "event": e.event,
            "exc_type": e.exc_type,
            "exc_message": e.exc_message,
            "traceback": e.traceback,
            "attempts": e.attempts,
            "status": e.status,
        }


# ─────────────────── Helpers ─────────────────────────────────────────


def make_entry(
    *,
    handler: Callable[..., Awaitable[Any]] | str,
    event: SecurityEvent,
    exc: BaseException,
    attempts: int = 1,
) -> DLQEntry:
    """Build a DLQEntry from a captured handler failure."""
    handler_name = (
        handler if isinstance(handler, str)
        else getattr(handler, "__qualname__", repr(handler))
    )
    return DLQEntry(
        handler=handler_name,
        event=DLQEntry.event_to_dict(event),
        exc_type=type(exc).__name__,
        exc_message=str(exc)[:2_000],  # cap to keep rows bounded
        traceback="".join(traceback.format_exception(type(exc), exc, exc.__traceback__))[:8_000],
        attempts=attempts,
    )
