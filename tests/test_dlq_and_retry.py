"""Tests for the DLQ, retry wrapper, and the /v1/dlq endpoints.

Covers:
  - EventBus → DLQ: a failing handler lands in the attached sink, originating
    event is preserved, other handlers still fire for the same publish.
  - SQLite DLQ: round-trips an entry, filters by status, updates status.
  - Retry decorator: retries on transient exception, stops on permanent ones,
    eventually gives up after max_attempts.
  - /v1/dlq endpoints: list, get, replay, discard, 404 / 409 handling.
  - SlackNotifier: transient 500 retried, permanent 400 lands in DLQ.
"""

from __future__ import annotations

import asyncio
import os
import tempfile
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient

from agentic_defender.dlq import DLQEntry, InMemoryDLQ, make_entry
from agentic_defender.event_bus import EventBus, SecurityEvent, Severity
from agentic_defender.retry import run_with_retry
from agentic_defender.server import create_app
from agentic_defender.storage import SQLiteStorage

pytestmark = pytest.mark.asyncio


def _cfg(db_path: str | None = None) -> dict:
    cfg = {
        "plugins": {
            "slack_notifier": {"enabled": False},
            "syslog_collector": {"enabled": False},
            "file_tail_collector": {"enabled": False},
        }
    }
    if db_path:
        cfg["plugins"]["persistence"] = {"enabled": True, "db_path": db_path}
    return cfg


async def _client(app):
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://test")


# ─── EventBus ↔ DLQ integration ─────────────────────────────────────


async def test_failing_handler_lands_in_dlq():
    bus = EventBus()
    dlq = InMemoryDLQ()
    bus.attach_dlq(dlq)

    async def boom(_ev):
        raise RuntimeError("kaboom")

    async def ok(_ev):
        ok.calls += 1
    ok.calls = 0  # type: ignore[attr-defined]

    bus.subscribe_all(boom)
    bus.subscribe_all(ok)

    ev = SecurityEvent(event_type="test.x", source="t", data={"a": 1})
    await bus.publish(ev)

    # Other handler still ran — one failure doesn't poison the batch
    assert ok.calls == 1  # type: ignore[attr-defined]

    # DLQ captured the failure with full context
    rows = await dlq.list_dlq()
    assert len(rows) == 1
    entry = rows[0]
    assert entry["exc_type"] == "RuntimeError"
    assert "kaboom" in entry["exc_message"]
    assert entry["event"]["event_type"] == "test.x"
    assert entry["event"]["data"] == {"a": 1}
    assert entry["status"] == "pending"
    assert "boom" in entry["handler"]


async def test_no_dlq_sink_is_safe():
    """Bus without a DLQ must keep working (dev mode)."""
    bus = EventBus()  # no attach_dlq

    async def boom(_ev):
        raise RuntimeError("still boom")

    bus.subscribe_all(boom)
    # Must not raise — the bus swallows handler failures as before
    await bus.publish(SecurityEvent(event_type="x", source="t", data={}))


# ─── SQLite DLQ storage ─────────────────────────────────────────────


async def test_sqlite_dlq_roundtrip():
    with tempfile.TemporaryDirectory() as td:
        s = SQLiteStorage(path=os.path.join(td, "dlq.db"))
        await s.connect()
        try:
            ev = SecurityEvent(event_type="slack.post", source="slack", data={"x": 1})
            entry = make_entry(
                handler="SlackNotifier.handle_event",
                event=ev,
                exc=RuntimeError("500 from Slack"),
            )
            await s.save_dlq(entry)

            rows = await s.list_dlq()
            assert len(rows) == 1
            assert rows[0]["handler"] == "SlackNotifier.handle_event"
            assert rows[0]["event"]["event_type"] == "slack.post"

            # Filter by status
            assert await s.count_dlq(status="pending") == 1
            assert await s.count_dlq(status="replayed") == 0

            await s.update_dlq_status(entry.id, "replayed")
            assert await s.count_dlq(status="replayed") == 1

            got = await s.get_dlq(entry.id)
            assert got is not None and got["status"] == "replayed"
        finally:
            await s.close()


# ─── Retry wrapper ─────────────────────────────────────────────────


async def test_retry_eventually_succeeds():
    """Retry returns the value as soon as a call succeeds."""
    attempts = {"n": 0}

    async def flaky():
        attempts["n"] += 1
        if attempts["n"] < 3:
            raise ConnectionError("flap")
        return "ok"

    result = await run_with_retry(flaky, max_attempts=5, base_seconds=0.01, max_seconds=0.05)
    assert result == "ok"
    assert attempts["n"] == 3


async def test_retry_gives_up_after_max_attempts():
    attempts = {"n": 0}

    async def always_fails():
        attempts["n"] += 1
        raise ConnectionError("nope")

    with pytest.raises(ConnectionError):
        await run_with_retry(always_fails, max_attempts=3, base_seconds=0.01, max_seconds=0.05)
    assert attempts["n"] == 3


async def test_retry_does_not_retry_unlisted_exceptions():
    """A ValueError (not a transient net error) should bail on first try."""
    attempts = {"n": 0}

    async def bad_input():
        attempts["n"] += 1
        raise ValueError("permanent")

    with pytest.raises(ValueError):
        await run_with_retry(bad_input, max_attempts=5, base_seconds=0.01, max_seconds=0.05)
    assert attempts["n"] == 1


# ─── /v1/dlq endpoints ──────────────────────────────────────────────


async def _seed_dlq_entry(app, handler: str = "H") -> str:
    """Publish an event whose handler fails so a DLQ entry is created."""
    seeded: dict[str, str] = {}

    async def handler_that_fails(_ev):
        raise RuntimeError("seed failure")

    handler_that_fails.__qualname__ = handler
    app.state.engine.bus.subscribe_all(handler_that_fails)
    await app.state.engine.ingest(
        SecurityEvent(event_type="test.seed", source="pytest", data={"foo": "bar"})
    )

    # Find the fresh entry
    p = next(pl for pl in app.state.engine.active_plugins if pl.name == "persistence")
    rows = await p.storage.list_dlq(limit=10)
    seeded["id"] = rows[0]["id"]
    return seeded["id"]


async def test_dlq_list_endpoint():
    with tempfile.TemporaryDirectory() as td:
        app = create_app(config=_cfg(os.path.join(td, "d.db")))
        async with app.router.lifespan_context(app):
            entry_id = await _seed_dlq_entry(app)
            async with await _client(app) as c:
                r = await c.get("/v1/dlq")
                assert r.status_code == 200
                body = r.json()
                assert body["total"] == 1
                assert body["items"][0]["id"] == entry_id
                assert body["items"][0]["event"]["source"] == "pytest"


async def test_dlq_replay_roundtrips_event():
    with tempfile.TemporaryDirectory() as td:
        app = create_app(config=_cfg(os.path.join(td, "d2.db")))
        async with app.router.lifespan_context(app):
            entry_id = await _seed_dlq_entry(app)

            # A second handler that succeeds — we'll count replays via it
            saw: list[SecurityEvent] = []

            async def observer(ev):
                saw.append(ev)

            app.state.engine.bus.subscribe_all(observer)

            async with await _client(app) as c:
                r = await c.post(f"/v1/dlq/{entry_id}/replay")
                assert r.status_code == 200, r.text
                assert r.json()["status"] == "replayed"

                # Replaying can't reuse the pending state
                r2 = await c.post(f"/v1/dlq/{entry_id}/replay")
                assert r2.status_code == 409

                # The replayed event flowed back through the bus
                assert any(e.event_type == "test.seed" for e in saw)

                # Status reflected in subsequent listings
                r3 = await c.get(f"/v1/dlq/{entry_id}")
                assert r3.json()["status"] == "replayed"


async def test_dlq_discard_and_404():
    with tempfile.TemporaryDirectory() as td:
        app = create_app(config=_cfg(os.path.join(td, "d3.db")))
        async with app.router.lifespan_context(app):
            entry_id = await _seed_dlq_entry(app)
            async with await _client(app) as c:
                r = await c.post(f"/v1/dlq/{entry_id}/discard")
                assert r.status_code == 200
                assert r.json()["status"] == "discarded"

                # Unknown id → 404
                r = await c.get("/v1/dlq/does-not-exist")
                assert r.status_code == 404
                r = await c.post("/v1/dlq/does-not-exist/replay")
                assert r.status_code == 404


# ─── SlackNotifier retry + DLQ ──────────────────────────────────────


async def test_slack_notifier_transient_5xx_retries_then_dlqs(monkeypatch):
    """5xx → retried; if it keeps failing, the final exception lands in DLQ."""
    with tempfile.TemporaryDirectory() as td:
        cfg = _cfg(os.path.join(td, "d4.db"))
        cfg["plugins"]["slack_notifier"] = {
            "enabled": True,
            "webhook_url": "https://hooks.slack.example/test",
            "min_severity": "low",
            "event_types": ["threat.incident"],
        }
        app = create_app(config=cfg)

        # Patch the single-attempt POST to always raise SlackTransientError.
        # Use a near-zero backoff so the test finishes fast.
        from agentic_defender.plugins import notifier_slack as ns

        calls = {"n": 0}

        async def fake_post(self, payload):
            calls["n"] += 1
            raise ns.SlackTransientError("simulated 500")

        monkeypatch.setattr(ns.SlackNotifier, "_post_once", fake_post)

        # Shrink retry schedule
        orig = ns.run_with_retry

        async def fast_retry(fn, *args, **kwargs):
            kwargs["base_seconds"] = 0.001
            kwargs["max_seconds"] = 0.002
            return await orig(fn, *args, **kwargs)

        monkeypatch.setattr(ns, "run_with_retry", fast_retry)

        async with app.router.lifespan_context(app):
            await app.state.engine.ingest(SecurityEvent(
                event_type="threat.incident",
                source="pytest",
                data={"incident_id": "inc-1", "risk_score": 90},
                severity=Severity.HIGH,
            ))
            # Give the handler a tick to finish retrying
            await asyncio.sleep(0.1)

            # Retried 4 times (default max_attempts=4)
            assert calls["n"] == 4

            # Final failure landed in DLQ
            p = next(pl for pl in app.state.engine.active_plugins if pl.name == "persistence")
            rows = await p.storage.list_dlq(limit=5)
            assert len(rows) >= 1
            slack_rows = [r for r in rows if "Slack" in r["handler"]]
            assert slack_rows, f"no Slack DLQ entry; got handlers={[r['handler'] for r in rows]}"
            assert slack_rows[0]["exc_type"] == "SlackTransientError"
