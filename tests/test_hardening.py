"""Tests for body-size limit, /metrics gating, /docs gating, and audit log."""

from __future__ import annotations

import os
import tempfile

import pytest
from httpx import ASGITransport, AsyncClient

from agentic_defender.server import create_app

pytestmark = pytest.mark.asyncio


async def _client(app):
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://test")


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


# ── Body-size limit ─────────────────────────────────────────────────

async def test_body_size_limit_content_length_fast_path(monkeypatch):
    monkeypatch.setenv("DEFENDER_MAX_BODY_BYTES", "1024")
    app = create_app(config=_cfg())
    async with app.router.lifespan_context(app):
        async with await _client(app) as c:
            big = "x" * 4096
            r = await c.post(
                "/v1/events",
                json={"event_type": "log.ingested", "source": "test",
                      "data": {"raw": big}, "severity": "info"},
            )
            assert r.status_code == 413
            body = r.json()
            assert body.get("max_bytes") == 1024
            # Security headers still applied on the 413
            assert "content-security-policy" in r.headers


async def test_body_size_limit_allows_small_body():
    app = create_app(config=_cfg())
    async with app.router.lifespan_context(app):
        async with await _client(app) as c:
            r = await c.post(
                "/v1/events",
                json={"event_type": "log.ingested", "source": "test",
                      "data": {"raw": "ok"}, "severity": "info"},
            )
            assert r.status_code == 200


# ── /metrics gating ─────────────────────────────────────────────────

async def test_metrics_open_when_no_keys_set(monkeypatch):
    monkeypatch.delenv("DEFENDER_API_KEY", raising=False)
    monkeypatch.delenv("DEFENDER_METRICS_KEY", raising=False)
    app = create_app(config=_cfg())
    async with app.router.lifespan_context(app):
        async with await _client(app) as c:
            r = await c.get("/metrics")
            assert r.status_code == 200


async def test_metrics_requires_key_when_api_key_set(monkeypatch):
    monkeypatch.setenv("DEFENDER_API_KEY", "apikey")
    app = create_app(config=_cfg())
    async with app.router.lifespan_context(app):
        async with await _client(app) as c:
            r = await c.get("/metrics")
            assert r.status_code == 401
            r = await c.get("/metrics", headers={"Authorization": "Bearer apikey"})
            assert r.status_code == 200


async def test_metrics_key_is_scoped(monkeypatch):
    """Metrics key grants /metrics but NOT /v1/*."""
    monkeypatch.setenv("DEFENDER_API_KEY", "apikey")
    monkeypatch.setenv("DEFENDER_METRICS_KEY", "scrape-only")
    app = create_app(config=_cfg())
    async with app.router.lifespan_context(app):
        async with await _client(app) as c:
            r = await c.get("/metrics", headers={"Authorization": "Bearer scrape-only"})
            assert r.status_code == 200
            r = await c.get("/v1/plugins", headers={"Authorization": "Bearer scrape-only"})
            assert r.status_code == 401


# ── /docs gating ────────────────────────────────────────────────────

async def test_docs_hidden_by_default():
    app = create_app(config=_cfg())
    async with app.router.lifespan_context(app):
        async with await _client(app) as c:
            for path in ("/docs", "/redoc", "/openapi.json"):
                r = await c.get(path)
                assert r.status_code == 404, f"{path} should be hidden"


async def test_docs_enabled_when_env_set(monkeypatch):
    monkeypatch.setenv("DEFENDER_ENABLE_DOCS", "1")
    app = create_app(config=_cfg())
    async with app.router.lifespan_context(app):
        async with await _client(app) as c:
            r = await c.get("/openapi.json")
            assert r.status_code == 200
            assert r.json()["info"]["title"] == "AgenticDefender"


# ── Audit log ───────────────────────────────────────────────────────

async def test_csv_export_is_audited():
    with tempfile.TemporaryDirectory() as td:
        app = create_app(config=_cfg(os.path.join(td, "audit.db")))
        async with app.router.lifespan_context(app):
            async with await _client(app) as c:
                r = await c.get("/v1/events/recent?format=csv")
                assert r.status_code == 200

                audit = (await c.get("/v1/audit")).json()
                actions = [a["action"] for a in audit]
                assert "export.events_csv" in actions
                # Actor is a hashed token marker, not the raw value
                entry = next(a for a in audit if a["action"] == "export.events_csv")
                assert entry["actor"] in ("anonymous",) or entry["actor"].startswith("token:")
                assert entry["details"].get("row_count") is not None


async def test_incidents_csv_export_is_audited():
    with tempfile.TemporaryDirectory() as td:
        app = create_app(config=_cfg(os.path.join(td, "a2.db")))
        async with app.router.lifespan_context(app):
            async with await _client(app) as c:
                r = await c.get("/v1/incidents?status=any&q=foo&format=csv")
                assert r.status_code == 200

                audit = (await c.get("/v1/audit?action=export.incidents_csv")).json()
                assert len(audit) == 1
                assert audit[0]["details"].get("q") == "foo"
                # "any" is a sentinel for "no status filter" — stored as None.
                assert audit[0]["details"].get("status") is None


async def test_audit_actor_differs_per_token(monkeypatch):
    monkeypatch.setenv("DEFENDER_API_KEY", "alice")
    with tempfile.TemporaryDirectory() as td:
        app = create_app(config=_cfg(os.path.join(td, "a3.db")))
        async with app.router.lifespan_context(app):
            async with await _client(app) as c:
                headers = {"Authorization": "Bearer alice"}
                r = await c.get("/v1/events/recent?format=csv", headers=headers)
                assert r.status_code == 200
                audit = (await c.get("/v1/audit", headers=headers)).json()
                assert audit, "expected audit entry"
                assert audit[0]["actor"].startswith("token:")
                # Not the raw token
                assert "alice" not in audit[0]["actor"]
