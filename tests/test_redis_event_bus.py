"""Integration tests for RedisStreamsEventBus.

Gated on TEST_REDIS_URL — skipped by default. To run locally:

    docker run --rm -d -p 6380:6379 --name defender-redis-test redis:7-alpine
    TEST_REDIS_URL=redis://localhost:6380/0 \\
        pytest tests/test_redis_event_bus.py -v

The tests verify:
  - XADD + local-dispatch semantics (publish fires local handlers immediately)
  - Cross-instance fan-out (bus B sees events bus A published)
  - Origin filtering (bus A does NOT re-dispatch its own events from the stream)
"""

from __future__ import annotations

import asyncio
import os
import uuid

import pytest

from agentic_defender.event_bus import SecurityEvent, Severity

pytestmark = [
    pytest.mark.asyncio,
    pytest.mark.skipif(
        not os.environ.get("TEST_REDIS_URL"),
        reason="TEST_REDIS_URL not set — skipping Redis integration tests",
    ),
]


def _make_bus(**overrides):
    from agentic_defender.event_bus_redis import (
        RedisStreamsConfig,
        RedisStreamsEventBus,
    )

    # Unique stream per test run to isolate
    stream = f"defender:test:{uuid.uuid4().hex[:8]}"
    cfg = RedisStreamsConfig(
        url=os.environ["TEST_REDIS_URL"],
        stream=stream,
        group="test-group",
        block_ms=200,
        **overrides,
    )
    return RedisStreamsEventBus(cfg)


async def test_publish_fires_local_handlers():
    bus = _make_bus()
    await bus.start()
    try:
        received: list[SecurityEvent] = []

        async def handler(ev):
            received.append(ev)

        bus.subscribe_all(handler)
        await bus.publish(
            SecurityEvent(
                event_type="log.ingested",
                source="local",
                data={"raw": "x"},
                severity=Severity.LOW,
            )
        )
        assert len(received) == 1
        assert received[0].source == "local"
    finally:
        await bus.stop()


async def test_cross_replica_fanout():
    """Bus A publishes → bus B's consumer loop delivers to B's handlers."""
    import uuid

    stream = f"defender:test:{uuid.uuid4().hex[:8]}"
    bus_a = _make_bus(stream=stream, group="fanout-g", consumer="a")
    bus_b = _make_bus(stream=stream, group="fanout-g", consumer="b")

    await bus_a.start()
    await bus_b.start()
    try:
        received_b: list[SecurityEvent] = []

        async def handler_b(ev):
            received_b.append(ev)

        bus_b.subscribe_all(handler_b)

        await bus_a.publish(
            SecurityEvent(
                event_type="threat.sigma_match",
                source="replica-a",
                data={"rule_id": "TEST-1"},
                severity=Severity.HIGH,
            )
        )

        # Give the consumer loop time to pick it up
        deadline = asyncio.get_event_loop().time() + 3.0
        while asyncio.get_event_loop().time() < deadline and not received_b:
            await asyncio.sleep(0.05)

        assert len(received_b) == 1, "bus B never saw bus A's event"
        assert received_b[0].event_type == "threat.sigma_match"
        assert received_b[0].source == "replica-a"
        # Payload survived the JSON round-trip
        assert received_b[0].data.get("rule_id") == "TEST-1"
    finally:
        await bus_a.stop()
        await bus_b.stop()


async def test_origin_filter_prevents_self_replay():
    """Publishing bus must NOT re-fire handlers when it reads its own event back."""
    bus = _make_bus()
    await bus.start()
    try:
        call_count = 0

        async def handler(_ev):
            nonlocal call_count
            call_count += 1

        bus.subscribe_all(handler)
        await bus.publish(
            SecurityEvent(
                event_type="log.ingested",
                source="self",
                data={},
            )
        )

        # Wait long enough for the consumer loop to read and (correctly) skip
        await asyncio.sleep(1.0)
        # Exactly one — the synchronous local dispatch in publish(); the
        # consumer loop must have filtered by origin.
        assert call_count == 1
    finally:
        await bus.stop()
