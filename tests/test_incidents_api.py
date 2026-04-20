"""Tests for incident search/filter/pagination + detail drill-down."""

from __future__ import annotations

import os
import tempfile

import pytest
from httpx import ASGITransport, AsyncClient

from agentic_defender.event_bus import SecurityEvent, Severity
from agentic_defender.server import create_app

pytestmark = pytest.mark.asyncio


def _cfg(db_path: str) -> dict:
    return {
        "plugins": {
            "persistence": {"enabled": True, "db_path": db_path},
            "incident_responder": {"dry_run": True, "auto_respond_threshold": 40},
            "anomaly_detector": {"rate_threshold": 2, "window_seconds": 30},
            "slack_notifier": {"enabled": False},
            "syslog_collector": {"enabled": False},
            "file_tail_collector": {"enabled": False},
        }
    }


async def _client(app):
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://test")


async def _seed_incidents(engine, sources=("host-a", "host-b", "host-c"), each=3):
    """Drive the analyser hard enough to emit threat.incident events."""
    for src in sources:
        for i in range(each):
            await engine.ingest(SecurityEvent(
                event_type="log.ingested",
                source=src,
                data={"raw": f"powershell -EncodedCommand AAA{i} from {src}"},
                severity=Severity.HIGH,
            ))
    # Let the analyser/persistence settle
    import asyncio
    await asyncio.sleep(0.05)


async def test_incidents_pagination_and_total():
    with tempfile.TemporaryDirectory() as td:
        app = create_app(config=_cfg(os.path.join(td, "p.db")))
        async with app.router.lifespan_context(app):
            await _seed_incidents(app.state.engine)
            async with await _client(app) as c:
                r = await c.get("/v1/incidents?limit=2&offset=0")
                assert r.status_code == 200
                body = r.json()
                assert set(body) == {"items", "total", "limit", "offset"}
                assert body["limit"] == 2
                assert body["offset"] == 0
                assert body["total"] >= 1
                assert len(body["items"]) <= 2

                # Page 2 returns a different (or empty) slice
                r2 = await c.get("/v1/incidents?limit=2&offset=2")
                assert r2.status_code == 200
                ids_p1 = {i["id"] for i in body["items"]}
                ids_p2 = {i["id"] for i in r2.json()["items"]}
                assert ids_p1.isdisjoint(ids_p2)


async def test_incidents_search_and_min_score():
    with tempfile.TemporaryDirectory() as td:
        app = create_app(config=_cfg(os.path.join(td, "f.db")))
        async with app.router.lifespan_context(app):
            await _seed_incidents(app.state.engine, sources=("alpha", "beta"))
            async with await _client(app) as c:
                # Search restricts results
                r = await c.get("/v1/incidents?q=alpha")
                body = r.json()
                assert body["total"] >= 1
                for inc in body["items"]:
                    assert "alpha" in (inc["id"] + (inc["source"] or ""))

                # Impossibly high score returns nothing
                r = await c.get("/v1/incidents?min_score=99999")
                assert r.json()["total"] == 0


async def test_incidents_status_any_returns_all():
    with tempfile.TemporaryDirectory() as td:
        app = create_app(config=_cfg(os.path.join(td, "s.db")))
        async with app.router.lifespan_context(app):
            await _seed_incidents(app.state.engine)
            async with await _client(app) as c:
                # Resolve one
                some = (await c.get("/v1/incidents")).json()["items"]
                assert some, "fixture failed to create incidents"
                target = some[0]["id"]
                r = await c.post(
                    f"/v1/incidents/{target}/resolve",
                    json={"resolution": "false_positive", "notes": "n/a"},
                )
                assert r.status_code == 200

                # Default (status=open) should not include the resolved one
                open_ids = {i["id"] for i in (await c.get("/v1/incidents")).json()["items"]}
                assert target not in open_ids

                # status=any should
                all_ids = {i["id"] for i in (await c.get("/v1/incidents?status=any")).json()["items"]}
                assert target in all_ids


async def test_incident_detail_endpoint():
    with tempfile.TemporaryDirectory() as td:
        app = create_app(config=_cfg(os.path.join(td, "d.db")))
        async with app.router.lifespan_context(app):
            await _seed_incidents(app.state.engine, sources=("detail-host",))
            async with await _client(app) as c:
                items = (await c.get("/v1/incidents")).json()["items"]
                assert items
                inc_id = items[0]["id"]

                r = await c.get(f"/v1/incidents/{inc_id}")
                assert r.status_code == 200
                body = r.json()
                assert body["incident"]["id"] == inc_id
                # Expected envelope keys
                for k in ("trigger_event", "related_events", "sigma_matches", "responses_fired", "data"):
                    assert k in body
                # Trigger event id should match what the analyser stored
                trig_id = body["data"].get("trigger_event")
                if trig_id and body["trigger_event"]:
                    assert body["trigger_event"]["id"] == trig_id


async def test_incident_detail_404():
    with tempfile.TemporaryDirectory() as td:
        app = create_app(config=_cfg(os.path.join(td, "n.db")))
        async with app.router.lifespan_context(app):
            async with await _client(app) as c:
                r = await c.get("/v1/incidents/does-not-exist")
                assert r.status_code == 404
