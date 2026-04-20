"""Tests for the analyst UI, security headers, and rate limiting."""

from __future__ import annotations

import os
import tempfile

import pytest
from httpx import ASGITransport, AsyncClient

from agentic_defender.server import create_app

pytestmark = pytest.mark.asyncio


def _cfg(db_path: str) -> dict:
    return {
        "plugins": {
            "persistence": {"enabled": True, "db_path": db_path},
            "incident_responder": {"dry_run": True},
            "slack_notifier": {"enabled": False},
            "syslog_collector": {"enabled": False},
            "file_tail_collector": {"enabled": False},
        }
    }


async def _client(app):
    transport = ASGITransport(app=app)
    return AsyncClient(transport=transport, base_url="http://test")


async def test_security_headers_present_on_health():
    app = create_app(config={})
    async with app.router.lifespan_context(app):
        async with await _client(app) as c:
            r = await c.get("/healthz")
            assert r.status_code == 200
            h = r.headers
            assert "content-security-policy" in h
            assert "script-src 'self'" in h["content-security-policy"]
            assert "'unsafe-inline'" not in h["content-security-policy"]
            assert h.get("x-content-type-options") == "nosniff"
            assert h.get("x-frame-options") == "DENY"
            assert h.get("referrer-policy") == "no-referrer"
            assert "strict-transport-security" in h


async def test_api_responses_are_no_store():
    app = create_app(config={})
    async with app.router.lifespan_context(app):
        async with await _client(app) as c:
            r = await c.get("/v1/plugins")
            # No auth configured in this test -> 200
            assert r.status_code == 200
            assert r.headers.get("cache-control") == "no-store"


async def test_ui_index_served():
    app = create_app(config={})
    async with app.router.lifespan_context(app):
        async with await _client(app) as c:
            r = await c.get("/ui/")
            assert r.status_code == 200
            assert "text/html" in r.headers.get("content-type", "")
            assert "AgenticDefender" in r.text
            # CSP still applied on HTML
            assert "content-security-policy" in r.headers


async def test_ui_static_served():
    app = create_app(config={})
    async with app.router.lifespan_context(app):
        async with await _client(app) as c:
            r = await c.get("/ui/static/app.js")
            assert r.status_code == 200
            assert "use strict" in r.text


async def test_root_redirects_to_ui():
    app = create_app(config={})
    async with app.router.lifespan_context(app):
        async with await _client(app) as c:
            r = await c.get("/", follow_redirects=False)
            assert r.status_code in (307, 308)
            assert r.headers["location"].endswith("/ui/")


async def test_stats_endpoint_shape():
    with tempfile.TemporaryDirectory() as td:
        app = create_app(config=_cfg(os.path.join(td, "stats.db")))
        async with app.router.lifespan_context(app):
            async with await _client(app) as c:
                r = await c.get("/v1/stats")
                assert r.status_code == 200
                body = r.json()
                for k in (
                    "total_events",
                    "open_incidents",
                    "sigma_matches_recent",
                    "responses_recent",
                ):
                    assert k in body


async def test_incidents_endpoint_empty_ok():
    with tempfile.TemporaryDirectory() as td:
        app = create_app(config=_cfg(os.path.join(td, "inc.db")))
        async with app.router.lifespan_context(app):
            async with await _client(app) as c:
                r = await c.get("/v1/incidents")
                assert r.status_code == 200
                body = r.json()
                assert body == {"items": [], "total": 0, "limit": 50, "offset": 0}


async def test_auth_enforced_when_key_set(monkeypatch):
    monkeypatch.setenv("DEFENDER_API_KEY", "s3cret")
    app = create_app(config={})
    async with app.router.lifespan_context(app):
        async with await _client(app) as c:
            r = await c.get("/v1/stats")
            assert r.status_code == 401
            r = await c.get("/v1/stats", headers={"Authorization": "Bearer s3cret"})
            assert r.status_code == 200


async def test_rate_limit_returns_429():
    # Build a tiny app with a very small bucket so we can exhaust it quickly.
    from agentic_defender.security import RateLimitMiddleware, SecurityHeadersMiddleware
    from fastapi import FastAPI

    app = FastAPI()
    app.add_middleware(RateLimitMiddleware, api_per_minute=3, ui_per_minute=3)
    app.add_middleware(SecurityHeadersMiddleware)

    @app.get("/v1/ping")
    async def ping():
        return {"ok": True}

    async with await _client(app) as c:
        codes = [(await c.get("/v1/ping")).status_code for _ in range(6)]
        assert 429 in codes
        # The 429 response must still carry security headers + Retry-After
        r = await c.get("/v1/ping")
        if r.status_code == 429:
            assert r.headers.get("retry-after") == "60"
            assert "content-security-policy" in r.headers
