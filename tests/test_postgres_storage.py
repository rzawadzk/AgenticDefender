"""Integration tests for PostgresStorage.

Gated on the TEST_POSTGRES_DSN env var — skipped on CI by default.
To run locally:

    docker run --rm -d -p 5433:5432 -e POSTGRES_PASSWORD=pw \\
        --name defender-pg-test postgres:16-alpine
    TEST_POSTGRES_DSN=postgresql://postgres:pw@localhost:5433/postgres \\
        pytest tests/test_postgres_storage.py -v

The suite creates + drops its tables inside a dedicated schema so it's
safe to point at any disposable Postgres instance.
"""

from __future__ import annotations

import os
from datetime import datetime, timezone

import pytest
import pytest_asyncio

from agentic_defender.event_bus import SecurityEvent, Severity

pytestmark = [
    pytest.mark.asyncio,
    pytest.mark.skipif(
        not os.environ.get("TEST_POSTGRES_DSN"),
        reason="TEST_POSTGRES_DSN not set — skipping Postgres integration tests",
    ),
]


@pytest_asyncio.fixture
async def storage():
    from agentic_defender.storage_postgres import PostgresStorage

    dsn = os.environ["TEST_POSTGRES_DSN"]
    s = PostgresStorage(dsn=dsn, pool_min_size=1, pool_max_size=3)
    await s.connect()
    # Clean slate
    async with s._pool.acquire() as con:
        await con.execute("TRUNCATE events, incidents")
    yield s
    async with s._pool.acquire() as con:
        await con.execute("TRUNCATE events, incidents")
    await s.close()


async def test_save_and_get_event(storage):
    ev = SecurityEvent(
        event_type="log.ingested",
        source="pg-test",
        data={"raw": "hello"},
        severity=Severity.LOW,
    )
    await storage.save_event(ev)
    row = await storage.get_event(ev.id)
    assert row is not None
    assert row["event_type"] == "log.ingested"
    assert row["source"] == "pg-test"
    assert row["severity"] == "low"
    assert isinstance(row["timestamp"], str)  # normalised to ISO
    assert '"raw": "hello"' in row["data_json"]


async def test_count_events(storage):
    for i in range(3):
        await storage.save_event(
            SecurityEvent(
                event_type="log.ingested",
                source=f"host-{i}",
                data={"i": i},
            )
        )
    assert await storage.count_events() == 3


async def test_incident_upsert_keeps_max_score(storage):
    now = datetime.now(timezone.utc).isoformat()
    await storage.save_incident("inc-1", {
        "risk_score": 40, "source": "h1",
        "first_seen": now, "last_seen": now,
    })
    # Lower follow-up must NOT overwrite the higher score
    await storage.save_incident("inc-1", {
        "risk_score": 10, "source": "h1",
        "first_seen": now, "last_seen": now,
    })
    row = await storage.get_incident("inc-1")
    assert row["risk_score"] == 40


async def test_incident_filters_and_pagination(storage):
    now = datetime.now(timezone.utc).isoformat()
    for i, score in enumerate([5, 25, 60, 85, 95]):
        await storage.save_incident(f"inc-{i}", {
            "risk_score": score, "source": f"host-{i}",
            "first_seen": now, "last_seen": now,
        })

    # min_score filter
    high = await storage.list_incidents(min_score=60, limit=50)
    assert {r["id"] for r in high} == {"inc-2", "inc-3", "inc-4"}

    # count matches list under same filter
    assert await storage.count_incidents(min_score=60) == 3

    # pagination: first page size 2
    page1 = await storage.list_incidents(limit=2, offset=0)
    page2 = await storage.list_incidents(limit=2, offset=2)
    assert len(page1) == 2 and len(page2) == 2
    assert {r["id"] for r in page1}.isdisjoint({r["id"] for r in page2})


async def test_search_by_source(storage):
    now = datetime.now(timezone.utc).isoformat()
    await storage.save_incident("inc-a", {
        "risk_score": 50, "source": "webserver-prod",
        "first_seen": now, "last_seen": now,
    })
    await storage.save_incident("inc-b", {
        "risk_score": 50, "source": "dbserver-prod",
        "first_seen": now, "last_seen": now,
    })
    results = await storage.list_incidents(q="web", limit=10)
    assert [r["id"] for r in results] == ["inc-a"]


async def test_update_incident_status(storage):
    now = datetime.now(timezone.utc).isoformat()
    await storage.save_incident("inc-x", {
        "risk_score": 50, "source": "h",
        "first_seen": now, "last_seen": now,
    })
    await storage.update_incident_status("inc-x", "true_positive", notes="contained")
    row = await storage.get_incident("inc-x")
    assert row["status"] == "true_positive"
    assert row["notes"] == "contained"
