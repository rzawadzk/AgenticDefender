"""Slack notifier test — uses an in-process fake webhook server."""

from __future__ import annotations

import asyncio

import pytest
import pytest_asyncio
from aiohttp import web

from agentic_defender.engine import DefenderEngine
from agentic_defender.event_bus import SecurityEvent, Severity

import agentic_defender.modules  # noqa: F401
import agentic_defender.plugins.notifier_slack  # noqa: F401

pytestmark = pytest.mark.asyncio


@pytest_asyncio.fixture
async def fake_slack():
    """Spin up a local HTTP server that records Slack-style webhook posts."""
    received: list[dict] = []

    async def handle(request: web.Request) -> web.Response:
        received.append(await request.json())
        return web.Response(text="ok")

    app = web.Application()
    app.router.add_post("/webhook", handle)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    # Discover the random port
    port = site._server.sockets[0].getsockname()[1]
    url = f"http://127.0.0.1:{port}/webhook"
    try:
        yield url, received
    finally:
        await runner.cleanup()


async def test_slack_posts_on_high_severity(fake_slack):
    url, received = fake_slack
    config = {
        "plugins": {
            "persistence": {"enabled": False},
            "siem_forwarder": {"enabled": False},
            "slack_notifier": {"webhook_url": url, "min_severity": "high"},
            "syslog_collector": {"enabled": False},
            "file_tail_collector": {"enabled": False},
        }
    }
    engine = DefenderEngine(config=config)
    await engine.start()

    # Low severity — should NOT post
    await engine.ingest(SecurityEvent(
        event_type="threat.incident", source="test",
        data={"risk_score": 20}, severity=Severity.LOW,
    ))
    await asyncio.sleep(0.1)
    assert len(received) == 0

    # Critical severity — SHOULD post
    await engine.ingest(SecurityEvent(
        event_type="threat.incident", source="test",
        data={"risk_score": 95, "incident_id": "abc"},
        severity=Severity.CRITICAL,
    ))
    await asyncio.sleep(0.2)
    # Critical incident posts, plus any downstream high-severity events
    # (e.g. response.executed) — assert at least one CRITICAL payload exists.
    assert len(received) >= 1
    critical_posts = [
        p for p in received
        if "CRITICAL" in p["attachments"][0]["title"]
    ]
    assert len(critical_posts) == 1
    assert critical_posts[0]["attachments"][0]["color"] == "#d00000"

    await engine.stop()
