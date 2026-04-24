"""Backend factories — pick storage + event-bus implementations from config.

Centralises the conditional-import dance so the rest of the code doesn't
care which backend is wired up. Selection order:

1. Explicit config dict passed in (engine / plugin config)
2. Environment variables (``STORAGE_BACKEND``, ``EVENT_BUS_BACKEND``)
3. Defaults: SQLite + in-memory bus (zero-config dev mode)

Soft imports: Postgres / Redis packages are only loaded when requested.
"""

from __future__ import annotations

import logging
import os
from typing import Any

from .event_bus import EventBus
from .storage import SQLiteStorage, Storage

logger = logging.getLogger(__name__)


# ─────────────────────────── storage ───────────────────────────


def make_storage(config: dict[str, Any] | None = None) -> Storage:
    """Instantiate the storage backend indicated by config / env."""
    cfg = config or {}
    backend = (
        cfg.get("backend")
        or os.environ.get("STORAGE_BACKEND")
        or "sqlite"
    ).lower()

    if backend == "postgres":
        from .storage_postgres import PostgresStorage

        dsn = cfg.get("dsn") or os.environ.get("POSTGRES_DSN")
        if not dsn:
            raise RuntimeError(
                "Postgres storage requested but POSTGRES_DSN / config.dsn "
                "is not set"
            )
        return PostgresStorage(
            dsn=dsn,
            pool_min_size=int(cfg.get("pool_min_size", 2)),
            pool_max_size=int(cfg.get("pool_max_size", 10)),
        )

    if backend == "sqlite":
        db_path = (
            cfg.get("db_path")
            or os.environ.get("DEFENDER_DB_PATH", "defender.db")
        )
        return SQLiteStorage(path=db_path)

    raise RuntimeError(f"Unknown STORAGE_BACKEND: {backend!r}")


# ─────────────────────────── event bus ───────────────────────────


def make_event_bus(config: dict[str, Any] | None = None) -> EventBus:
    """Instantiate the event-bus backend indicated by config / env."""
    cfg = config or {}
    backend = (
        cfg.get("backend")
        or os.environ.get("EVENT_BUS_BACKEND")
        or "memory"
    ).lower()

    if backend == "redis":
        from .event_bus_redis import RedisStreamsConfig, RedisStreamsEventBus

        rc = RedisStreamsConfig(
            url=cfg.get("url") or os.environ.get("REDIS_URL", "redis://localhost:6379/0"),
            stream=cfg.get("stream")
            or os.environ.get("DEFENDER_REDIS_STREAM", "defender:events"),
            group=cfg.get("group")
            or os.environ.get("DEFENDER_REDIS_GROUP", "defender-engine"),
            consumer=cfg.get("consumer")
            or os.environ.get("DEFENDER_REDIS_CONSUMER", ""),
            max_len=int(
                cfg.get("max_len")
                or os.environ.get("DEFENDER_REDIS_MAXLEN", "50000")
            ),
        )
        return RedisStreamsEventBus(rc)

    if backend == "memory":
        return EventBus()

    raise RuntimeError(f"Unknown EVENT_BUS_BACKEND: {backend!r}")
