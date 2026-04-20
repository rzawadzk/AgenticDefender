"""Persistence plugin tests — verifies events & incidents land in SQLite."""

from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path

import pytest

from agentic_defender.engine import DefenderEngine
from agentic_defender.event_bus import SecurityEvent, Severity
from agentic_defender.storage import SQLiteStorage

# Register all plugins
import agentic_defender.modules  # noqa: F401
import agentic_defender.plugins.persistence  # noqa: F401

pytestmark = pytest.mark.asyncio


@pytest.fixture
def tmp_db():
    with tempfile.TemporaryDirectory() as tmp:
        yield str(Path(tmp) / "test.db")


async def test_events_persisted(tmp_db):
    config = {
        "plugins": {
            "persistence": {"db_path": tmp_db},
            "siem_forwarder": {"enabled": False},
            "slack_notifier": {"enabled": False},
            "syslog_collector": {"enabled": False},
            "file_tail_collector": {"enabled": False},
        }
    }
    engine = DefenderEngine(config=config)
    await engine.start()
    await engine.ingest(SecurityEvent(
        event_type="log.ingested",
        source="test",
        data={"raw": "powershell -EncodedCommand abc"},
        severity=Severity.MEDIUM,
    ))
    await asyncio.sleep(0.1)
    await engine.stop()

    # Verify rows exist
    store = SQLiteStorage(path=tmp_db)
    await store.connect()
    count = await store.count_events()
    await store.close()
    assert count > 0, "No events persisted"


async def test_incident_lifecycle(tmp_db):
    config = {
        "plugins": {
            "persistence": {"db_path": tmp_db},
            "siem_forwarder": {"enabled": False},
            "slack_notifier": {"enabled": False},
            "syslog_collector": {"enabled": False},
            "file_tail_collector": {"enabled": False},
        }
    }
    engine = DefenderEngine(config=config)
    await engine.start()

    # Trigger an incident via IOC match
    await engine.ingest(SecurityEvent(
        event_type="log.ingested",
        source="test",
        data={"raw": "powershell -EncodedCommand abc", "source": "attacker"},
        severity=Severity.MEDIUM,
    ))
    await asyncio.sleep(0.1)

    # Check incident was saved
    persistence = next(p for p in engine.active_plugins if p.name == "persistence")
    open_incidents = await persistence.storage.list_incidents(status="open")
    assert len(open_incidents) >= 1

    incident_id = open_incidents[0]["id"]

    # Resolve it
    await engine.ingest(SecurityEvent(
        event_type="incident.resolved",
        source="test",
        data={"incident_id": incident_id, "resolution": "true_positive"},
    ))
    await asyncio.sleep(0.1)

    resolved = await persistence.storage.list_incidents(status="true_positive")
    assert any(i["id"] == incident_id for i in resolved)

    await engine.stop()
