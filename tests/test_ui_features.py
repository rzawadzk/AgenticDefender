"""Tests for the new UI-facing endpoints: rules, MITRE coverage, CSV, SSE."""

from __future__ import annotations

import asyncio
import os
import tempfile

import pytest
from httpx import ASGITransport, AsyncClient

from agentic_defender.event_bus import SecurityEvent, Severity
from agentic_defender.server import create_app

pytestmark = pytest.mark.asyncio


def _cfg(db_path: str | None = None) -> dict:
    cfg = {
        "plugins": {
            "incident_responder": {"dry_run": True, "auto_respond_threshold": 40},
            "anomaly_detector": {"rate_threshold": 2, "window_seconds": 30},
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


# ── /v1/rules + /v1/mitre/coverage ──────────────────────────────────

async def test_rules_endpoint_returns_loaded_rules():
    app = create_app(config=_cfg())
    async with app.router.lifespan_context(app):
        async with await _client(app) as c:
            r = await c.get("/v1/rules")
            assert r.status_code == 200
            body = r.json()
            assert isinstance(body, list)
            assert len(body) >= 1, "expected default Sigma rules to be loaded"
            rule = body[0]
            for k in ("id", "title", "level", "tags", "mitre_tactics", "mitre_techniques"):
                assert k in rule


async def test_mitre_coverage_shape_and_counts():
    app = create_app(config=_cfg())
    async with app.router.lifespan_context(app):
        async with await _client(app) as c:
            r = await c.get("/v1/mitre/coverage")
            assert r.status_code == 200
            body = r.json()
            assert body["rule_count"] >= 1
            # All 14 enterprise tactics should be present (even if count=0)
            names = {t["name"] for t in body["tactics"]}
            assert {"execution", "persistence", "impact"} <= names
            for t in body["tactics"]:
                assert t["rule_count"] >= 0
                assert t["id"].startswith("TA")


# ── CSV export ──────────────────────────────────────────────────────

async def test_events_csv_export():
    app = create_app(config=_cfg())
    async with app.router.lifespan_context(app):
        # Push an event so the log isn't empty
        await app.state.engine.ingest(SecurityEvent(
            event_type="log.ingested", source="pytest",
            data={"raw": "hello"}, severity=Severity.LOW,
        ))
        async with await _client(app) as c:
            r = await c.get("/v1/events/recent?format=csv")
            assert r.status_code == 200
            assert r.headers["content-type"].startswith("text/csv")
            assert 'attachment; filename="events.csv"' in r.headers.get(
                "content-disposition", ""
            )
            lines = r.text.strip().splitlines()
            assert lines[0].split(",")[0] == "timestamp"
            assert any("pytest" in ln for ln in lines[1:])


async def test_incidents_csv_export():
    with tempfile.TemporaryDirectory() as td:
        app = create_app(config=_cfg(os.path.join(td, "csv.db")))
        async with app.router.lifespan_context(app):
            # Drive an incident
            for i in range(3):
                await app.state.engine.ingest(SecurityEvent(
                    event_type="log.ingested", source="host-csv",
                    data={"raw": f"mimikatz sekurlsa::logonpasswords {i}"},
                    severity=Severity.HIGH,
                ))
            await asyncio.sleep(0.05)
            async with await _client(app) as c:
                r = await c.get("/v1/incidents?status=any&format=csv")
                assert r.status_code == 200
                assert r.headers["content-type"].startswith("text/csv")
                header = r.text.splitlines()[0]
                assert header.startswith("id,status,severity,risk_score,source")


# ── SSE stream ──────────────────────────────────────────────────────

async def test_sse_stream_delivers_events():
    """Live uvicorn round-trip — ASGITransport can't cleanly stream SSE."""
    import threading
    import time

    import httpx
    import uvicorn

    app = create_app(config=_cfg())

    config = uvicorn.Config(app, host="127.0.0.1", port=0, log_level="warning")
    server = uvicorn.Server(config)

    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    # Wait for the server to bind to a real port
    deadline = time.time() + 5
    while time.time() < deadline and (
        not server.started or not getattr(server, "servers", None)
    ):
        await asyncio.sleep(0.05)
    assert server.started, "uvicorn failed to start"
    port = server.servers[0].sockets[0].getsockname()[1]

    try:
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}") as c:
            async with c.stream("GET", "/v1/events/stream", timeout=3.0) as resp:
                assert resp.status_code == 200
                assert resp.headers["content-type"].startswith("text/event-stream")

                # Inject an event shortly after connecting
                async def inject():
                    await asyncio.sleep(0.1)
                    await app.state.engine.ingest(SecurityEvent(
                        event_type="log.ingested", source="sse-test",
                        data={"raw": "hello sse"}, severity=Severity.INFO,
                    ))
                asyncio.create_task(inject())

                saw = False
                buf = ""
                try:
                    async with asyncio.timeout(2.5):
                        async for chunk in resp.aiter_text():
                            buf += chunk
                            if "sse-test" in buf:
                                saw = True
                                break
                except (asyncio.TimeoutError, httpx.ReadError):
                    pass
                assert saw, f"did not receive injected event; buf={buf!r}"
    finally:
        server.should_exit = True
        thread.join(timeout=2)
