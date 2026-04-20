"""Integration test: full pipeline from log ingestion to response."""

from __future__ import annotations

import asyncio
import pytest
import pytest_asyncio

from agentic_defender.engine import DefenderEngine
from agentic_defender.event_bus import SecurityEvent, Severity

import agentic_defender.modules  # noqa: F401

pytestmark = pytest.mark.asyncio


@pytest.fixture
def config():
    return {
        "plugins": {
            "anomaly_detector": {"rate_threshold": 3, "window_seconds": 10},
            "incident_responder": {"dry_run": True, "auto_respond_threshold": 40},
            "siem_forwarder": {"enabled": False},
        }
    }


@pytest_asyncio.fixture
async def engine(config):
    e = DefenderEngine(config=config)
    await e.start()
    yield e
    await e.stop()


@pytest.mark.asyncio
async def test_ioc_detection_triggers_incident(engine):
    """An IOC match should flow through: hunt -> analyse -> respond."""
    await engine.ingest(SecurityEvent(
        event_type="log.ingested",
        source="test",
        data={"raw": "powershell -EncodedCommand abc123", "source": "attacker-ip"},
        severity=Severity.MEDIUM,
    ))
    await asyncio.sleep(0.1)

    events = engine.bus.get_recent_events(n=50)
    event_types = {e.event_type for e in events}
    assert "threat.ioc_match" in event_types, "Hunter should detect the IOC"


@pytest.mark.asyncio
async def test_rate_spike_triggers_anomaly(engine):
    """A burst of auth events should trigger anomaly detection."""
    for _ in range(10):
        await engine.ingest(SecurityEvent(
            event_type="auth.event",
            source="test-auth",
            data={"raw": "Failed login", "source": "brute-forcer"},
            severity=Severity.LOW,
        ))
    await asyncio.sleep(0.1)

    events = engine.bus.get_recent_events(n=50)
    event_types = {e.event_type for e in events}
    assert "threat.anomaly" in event_types, "Detector should flag rate spike"


@pytest.mark.asyncio
async def test_normal_traffic_no_alerts(engine):
    """Normal traffic below thresholds should not trigger alerts."""
    await engine.ingest(SecurityEvent(
        event_type="log.ingested",
        source="test",
        data={"raw": "GET /index.html 200 OK", "source": "normal-user"},
        severity=Severity.INFO,
    ))
    await asyncio.sleep(0.1)

    events = engine.bus.get_recent_events(n=50)
    alert_types = {"threat.ioc_match", "threat.anomaly", "threat.incident"}
    triggered = {e.event_type for e in events} & alert_types
    assert not triggered, f"Normal traffic should not trigger alerts, got: {triggered}"


@pytest.mark.asyncio
async def test_plugins_loaded(engine):
    """All five core plugins should be active."""
    names = {p.name for p in engine.active_plugins}
    expected = {"threat_hunter", "threat_analyser", "anomaly_detector",
                "incident_responder", "recovery_manager"}
    assert expected.issubset(names), f"Missing plugins: {expected - names}"
