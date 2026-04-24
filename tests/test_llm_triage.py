"""Tests for the LLM triage engine + plugin.

We use :class:`MockProvider` everywhere so these run offline / without
an API key. The goal is to exercise the *glue* — validation, dry-run
execution, event emission, opt-in gating, budget enforcement — not the
LLM itself.
"""

from __future__ import annotations

import asyncio

import pytest

from agentic_defender.engine import DefenderEngine
from agentic_defender.event_bus import EventBus, SecurityEvent, Severity
from agentic_defender.llm import (
    MockProvider,
    ToolCall,
    ToolExecutor,
    TriageEngine,
)
from agentic_defender.llm.providers import ProviderResponse

import agentic_defender.plugins.llm_triage  # noqa: F401 — register plugin

pytestmark = pytest.mark.asyncio


def _incident(**data) -> SecurityEvent:
    return SecurityEvent(
        event_type="threat.incident",
        source="test",
        severity=Severity.HIGH,
        data={"incident_id": data.pop("incident_id", "inc-1"), **data},
    )


# ── Engine-level tests ─────────────────────────────────────────────


async def test_valid_tool_call_executes_in_dry_run():
    bus = EventBus()
    seen: list[SecurityEvent] = []
    bus.subscribe_all(lambda e: _collect(seen, e))

    provider = MockProvider([
        ProviderResponse(
            text="Blocking the attacker IP.",
            tool_calls=[
                ToolCall(
                    id="tc-1",
                    name="block_ip",
                    input={"ip": "10.0.0.5", "duration_minutes": 60, "reason": "c2 beacon"},
                )
            ],
            stop_reason="tool_use",
        )
    ])
    engine = TriageEngine(provider, ToolExecutor(dry_run=True), bus)
    decision = await engine.triage(_incident(risk_score=90))

    assert decision.stop_reason == "tool_use"
    assert len(decision.tool_calls) == 1
    assert len(decision.results) == 1
    result = decision.results[0]
    assert result.ok is True
    assert result.output.get("dry_run") is True
    assert result.output.get("ip") == "10.0.0.5"

    types = [e.event_type for e in seen]
    assert "llm.triage_started" in types
    assert "llm.tool_called" in types
    assert "llm.tool_result" in types
    assert "llm.triage_completed" in types


async def test_unknown_tool_is_rejected():
    bus = EventBus()
    seen: list[SecurityEvent] = []
    bus.subscribe_all(lambda e: _collect(seen, e))

    provider = MockProvider([
        ProviderResponse(
            tool_calls=[ToolCall(id="x", name="nuke_everything", input={})],
            stop_reason="tool_use",
        )
    ])
    engine = TriageEngine(provider, ToolExecutor(dry_run=True), bus)
    decision = await engine.triage(_incident())

    assert decision.tool_calls == []
    assert decision.results == []
    assert len(decision.rejected) == 1
    assert "unknown tool" in decision.rejected[0]["error"]
    assert any(e.event_type == "llm.tool_rejected" for e in seen)


async def test_invalid_params_rejected_by_pydantic():
    bus = EventBus()
    provider = MockProvider([
        ProviderResponse(
            tool_calls=[
                # duration_minutes out of range (max 1440)
                ToolCall(
                    id="x",
                    name="block_ip",
                    input={"ip": "1.2.3.4", "duration_minutes": 99999, "reason": "x"},
                )
            ],
            stop_reason="tool_use",
        )
    ])
    engine = TriageEngine(provider, ToolExecutor(dry_run=True), bus)
    decision = await engine.triage(_incident())

    assert decision.tool_calls == []
    assert len(decision.rejected) == 1


async def test_tool_call_budget_is_enforced():
    bus = EventBus()
    calls = [
        ToolCall(id=f"c{i}", name="no_action",
                 input={"reason": f"r{i}", "confidence": "low"})
        for i in range(5)
    ]
    provider = MockProvider([
        ProviderResponse(tool_calls=calls, stop_reason="tool_use")
    ])
    engine = TriageEngine(
        provider, ToolExecutor(dry_run=True), bus, max_tool_calls=2
    )
    decision = await engine.triage(_incident())

    assert len(decision.tool_calls) == 2
    assert decision.truncated is True


async def test_no_action_is_always_safe():
    bus = EventBus()
    provider = MockProvider([
        ProviderResponse(
            tool_calls=[
                ToolCall(
                    id="n",
                    name="no_action",
                    input={"reason": "false positive", "confidence": "high"},
                )
            ],
            stop_reason="end_turn",
        )
    ])
    # dry_run=False — no_action must still be safe
    engine = TriageEngine(provider, ToolExecutor(dry_run=False), bus)
    decision = await engine.triage(_incident())

    assert decision.results[0].ok is True
    assert decision.results[0].output["acknowledged"] is True


async def test_triage_timeout_produces_completed_event():
    class SlowProvider:
        async def complete(self, *, system, user, tools, max_tokens=1024):
            await asyncio.sleep(5)
            return ProviderResponse()

    bus = EventBus()
    seen: list[SecurityEvent] = []
    bus.subscribe_all(lambda e: _collect(seen, e))
    engine = TriageEngine(SlowProvider(), ToolExecutor(), bus, timeout_s=0.1)
    decision = await engine.triage(_incident())

    assert decision.stop_reason == "timeout"
    assert decision.truncated is True
    assert any(e.event_type == "llm.triage_completed" for e in seen)


# ── Plugin-level tests (end-to-end via DefenderEngine) ─────────────


async def test_plugin_requires_opt_in_by_default():
    engine = DefenderEngine(config={
        "plugins": {
            "persistence": {"enabled": False},
            "siem_forwarder": {"enabled": False},
            "slack_notifier": {"enabled": False},
            "syslog_collector": {"enabled": False},
            "file_tail_collector": {"enabled": False},
            "llm_triage": {"provider": "mock", "triage_all": False},
        }
    })
    await engine.start()
    try:
        # Replace the plugin's provider with one that yields a traceable call
        plugin = next(p for p in engine.active_plugins if p.name == "llm_triage")
        plugin._provider = MockProvider([
            ProviderResponse(
                tool_calls=[ToolCall(
                    id="c", name="no_action",
                    input={"reason": "fp", "confidence": "low"},
                )],
                stop_reason="end_turn",
            )
        ])
        plugin._engine.provider = plugin._provider

        # Incident WITHOUT opt-in — must be ignored
        await engine.ingest(_incident(incident_id="no-optin"))
        await asyncio.sleep(0.05)
        assert not any(
            e.event_type == "llm.triage_started"
            and e.data.get("incident_id") == "no-optin"
            for e in engine.bus.get_recent_events(n=100)
        )

        # Incident WITH opt-in — must trigger triage
        await engine.ingest(_incident(incident_id="optin", llm_triage=True))
        await asyncio.sleep(0.05)
        completed = [
            e for e in engine.bus.get_recent_events(n=100)
            if e.event_type == "llm.triage_completed"
            and e.data.get("incident_id") == "optin"
        ]
        assert len(completed) == 1
    finally:
        await engine.stop()


async def test_plugin_triage_all_gates_on_min_risk_score():
    engine = DefenderEngine(config={
        "plugins": {
            "persistence": {"enabled": False},
            "siem_forwarder": {"enabled": False},
            "slack_notifier": {"enabled": False},
            "syslog_collector": {"enabled": False},
            "file_tail_collector": {"enabled": False},
            "llm_triage": {
                "provider": "mock",
                "triage_all": True,
                "min_risk_score": 50,
            },
        }
    })
    await engine.start()
    try:
        plugin = next(p for p in engine.active_plugins if p.name == "llm_triage")
        plugin._provider = MockProvider([
            ProviderResponse(tool_calls=[], stop_reason="end_turn"),
            ProviderResponse(tool_calls=[], stop_reason="end_turn"),
        ])
        plugin._engine.provider = plugin._provider

        # Below threshold — skipped
        await engine.ingest(_incident(incident_id="low", risk_score=10))
        # Above threshold — processed
        await engine.ingest(_incident(incident_id="high", risk_score=80))
        await asyncio.sleep(0.05)

        started = {
            e.data.get("incident_id")
            for e in engine.bus.get_recent_events(n=200)
            if e.event_type == "llm.triage_started"
        }
        assert "high" in started
        assert "low" not in started
    finally:
        await engine.stop()


async def test_plugin_dedupes_by_incident_id():
    engine = DefenderEngine(config={
        "plugins": {
            "persistence": {"enabled": False},
            "siem_forwarder": {"enabled": False},
            "slack_notifier": {"enabled": False},
            "syslog_collector": {"enabled": False},
            "file_tail_collector": {"enabled": False},
            "llm_triage": {"provider": "mock", "triage_all": True},
        }
    })
    await engine.start()
    try:
        plugin = next(p for p in engine.active_plugins if p.name == "llm_triage")
        plugin._provider = MockProvider([
            ProviderResponse(tool_calls=[], stop_reason="end_turn"),
            ProviderResponse(tool_calls=[], stop_reason="end_turn"),
        ])
        plugin._engine.provider = plugin._provider

        await engine.ingest(_incident(incident_id="dup"))
        await engine.ingest(_incident(incident_id="dup"))
        await asyncio.sleep(0.05)

        started = [
            e for e in engine.bus.get_recent_events(n=200)
            if e.event_type == "llm.triage_started"
            and e.data.get("incident_id") == "dup"
        ]
        assert len(started) == 1
    finally:
        await engine.stop()


# ── helpers ─────────────────────────────────────────────────────────


async def _collect(sink: list, event: SecurityEvent) -> None:
    sink.append(event)
