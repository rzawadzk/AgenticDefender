"""Backend-factory selection tests — no external services required.

Integration tests for PostgresStorage and RedisStreamsEventBus live in
test_postgres_storage.py and test_redis_event_bus.py — those are gated
on TEST_POSTGRES_DSN / TEST_REDIS_URL env vars.
"""

from __future__ import annotations

import pytest

from agentic_defender.backends import make_event_bus, make_storage
from agentic_defender.event_bus import EventBus
from agentic_defender.storage import SQLiteStorage


# ── storage factory ────────────────────────────────────────────────


def test_storage_factory_defaults_to_sqlite(monkeypatch):
    monkeypatch.delenv("STORAGE_BACKEND", raising=False)
    s = make_storage()
    assert isinstance(s, SQLiteStorage)


def test_storage_factory_sqlite_respects_config():
    s = make_storage({"backend": "sqlite", "db_path": "/tmp/custom-defender.db"})
    assert isinstance(s, SQLiteStorage)
    assert s.path == "/tmp/custom-defender.db"


def test_storage_factory_postgres_requires_dsn(monkeypatch):
    monkeypatch.delenv("POSTGRES_DSN", raising=False)
    with pytest.raises(RuntimeError, match="POSTGRES_DSN"):
        make_storage({"backend": "postgres"})


def test_storage_factory_postgres_builds_with_dsn():
    """Factory returns a PostgresStorage wrapper — connect() not called yet."""
    from agentic_defender.storage_postgres import PostgresStorage

    s = make_storage(
        {
            "backend": "postgres",
            "dsn": "postgresql://user:pass@localhost:5432/defender",
            "pool_min_size": 3,
            "pool_max_size": 7,
        }
    )
    assert isinstance(s, PostgresStorage)
    assert s._pool_min == 3
    assert s._pool_max == 7


def test_storage_factory_rejects_unknown_backend():
    with pytest.raises(RuntimeError, match="Unknown STORAGE_BACKEND"):
        make_storage({"backend": "cassandra"})


# ── event-bus factory ──────────────────────────────────────────────


def test_event_bus_factory_defaults_to_memory(monkeypatch):
    monkeypatch.delenv("EVENT_BUS_BACKEND", raising=False)
    b = make_event_bus()
    assert isinstance(b, EventBus)
    assert type(b).__name__ == "EventBus"  # not the Redis subclass


def test_event_bus_factory_env_overrides_default(monkeypatch):
    """STORAGE_BACKEND-equivalent env var picks the Redis subclass."""
    monkeypatch.setenv("EVENT_BUS_BACKEND", "redis")
    monkeypatch.setenv("REDIS_URL", "redis://localhost:6379/0")
    from agentic_defender.event_bus_redis import RedisStreamsEventBus

    b = make_event_bus()
    assert isinstance(b, RedisStreamsEventBus)
    # Unique consumer name was auto-generated
    assert b._cfg.consumer.startswith("engine-")


def test_event_bus_factory_rejects_unknown_backend():
    with pytest.raises(RuntimeError, match="Unknown EVENT_BUS_BACKEND"):
        make_event_bus({"backend": "nats"})


# ── engine picks up the bus via config ─────────────────────────────


def test_engine_uses_event_bus_from_config(monkeypatch):
    monkeypatch.setenv("EVENT_BUS_BACKEND", "redis")
    monkeypatch.setenv("REDIS_URL", "redis://example.invalid:6379/0")
    from agentic_defender.engine import DefenderEngine
    from agentic_defender.event_bus_redis import RedisStreamsEventBus

    engine = DefenderEngine(config={"plugins": {}})
    assert isinstance(engine.bus, RedisStreamsEventBus)


def test_engine_explicit_bus_wins():
    """Explicit bus= arg beats env/config selection."""
    from agentic_defender.engine import DefenderEngine

    custom = EventBus()
    engine = DefenderEngine(config={}, bus=custom)
    assert engine.bus is custom
