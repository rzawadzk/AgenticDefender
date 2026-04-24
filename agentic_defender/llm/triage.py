"""LLM-powered incident triage orchestrator.

Takes a :class:`SecurityEvent` representing a detected incident, hands
it to an :class:`LLMProvider` along with the whitelisted tool list,
validates every tool call the model wants to make, runs the survivors
through a dry-run-by-default :class:`ToolExecutor`, and emits an audit
trail on the event bus.

The prompt is intentionally short and opinionated. We don't let the
model speculate about tools it doesn't have — the provider layer
enforces the tool schema. The model's job is to *choose* and *justify*.

Safety rails baked into this module:

* **Budget.** ``max_tool_calls`` (default 3) is a hard cap per incident.
  The loop breaks early even if the model keeps requesting more.
* **Timeout.** ``timeout_s`` wraps the whole triage in
  :func:`asyncio.wait_for`.
* **Validation.** Every tool call passes through
  :func:`validate_tool_call` before the executor sees it. Rejections
  become ``llm.tool_rejected`` events, not silent drops.
* **Dry-run default.** The ``ToolExecutor`` passed in is typically
  constructed with ``dry_run=True``; production deployments flip this
  explicitly.
"""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass, field
from typing import Any

from ..event_bus import EventBus, SecurityEvent, Severity
from .providers import LLMProvider, ProviderResponse
from .tools import (
    TOOLS,
    ToolCall,
    ToolExecutor,
    ToolResult,
    validate_tool_call,
)

logger = logging.getLogger(__name__)


DEFAULT_SYSTEM_PROMPT = """\
You are an autonomous security response assistant embedded inside AgenticDefender.

Given a single security incident, choose ZERO OR MORE response tools from the
whitelisted list. Your choices will be validated and executed automatically
(in dry-run mode unless the operator has enabled live execution).

Rules:
1. You may only call tools that appear in the provided tool list. Do not
   invent tool names or parameters.
2. Prefer the LEAST disruptive action that still contains the threat.
   Isolation and IP blocks are high-impact — require strong evidence.
3. If the evidence is weak or ambiguous, call `no_action` with a clear
   rationale. It is better to escalate to humans than to fire
   destructive actions on thin signal.
4. Include a short, specific `reason` on every call — reference the
   IOCs, rule matches, or anomaly scores in the incident.
5. Do not repeat the same tool with identical parameters.
"""


@dataclass
class TriageDecision:
    """What the LLM triage loop produced for one incident."""

    incident_id: str
    rationale: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    results: list[ToolResult] = field(default_factory=list)
    rejected: list[dict[str, Any]] = field(default_factory=list)
    stop_reason: str = ""
    truncated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "rationale": self.rationale,
            "tool_calls": [
                {"id": c.id, "name": c.name, "input": c.input}
                for c in self.tool_calls
            ],
            "results": [
                {
                    "call_id": r.call_id,
                    "name": r.name,
                    "ok": r.ok,
                    "output": r.output,
                    "error": r.error,
                }
                for r in self.results
            ],
            "rejected": self.rejected,
            "stop_reason": self.stop_reason,
            "truncated": self.truncated,
        }


class TriageEngine:
    """Orchestrates one LLM round-trip per incident.

    The engine is stateless across incidents — feed it a
    :class:`SecurityEvent`, get back a :class:`TriageDecision`. Audit
    events land on the :class:`EventBus` you pass in.
    """

    def __init__(
        self,
        provider: LLMProvider,
        executor: ToolExecutor,
        bus: EventBus,
        *,
        max_tool_calls: int = 3,
        timeout_s: float = 30.0,
        system_prompt: str = DEFAULT_SYSTEM_PROMPT,
    ) -> None:
        self.provider = provider
        self.executor = executor
        self.bus = bus
        self.max_tool_calls = max_tool_calls
        self.timeout_s = timeout_s
        self.system_prompt = system_prompt

    async def triage(self, incident: SecurityEvent) -> TriageDecision:
        iid = str(incident.data.get("incident_id") or incident.id)
        decision = TriageDecision(incident_id=iid)
        await self._emit(
            "llm.triage_started",
            Severity.INFO,
            {"incident_id": decision.incident_id, "source": incident.source},
        )
        try:
            await asyncio.wait_for(
                self._run(incident, decision), timeout=self.timeout_s
            )
        except asyncio.TimeoutError:
            decision.stop_reason = "timeout"
            decision.truncated = True
            logger.warning("LLM triage timed out for incident %s", incident.id)
        except Exception as e:  # noqa: BLE001
            decision.stop_reason = f"error:{type(e).__name__}"
            logger.exception("LLM triage failed for incident %s", incident.id)

        await self._emit(
            "llm.triage_completed",
            _severity_for(decision),
            {"incident_id": decision.incident_id, **decision.to_dict()},
        )
        return decision

    # ── internals ───────────────────────────────────────────────

    async def _run(
        self, incident: SecurityEvent, decision: TriageDecision
    ) -> None:
        user_msg = self._render_incident(incident)
        response: ProviderResponse = await self.provider.complete(
            system=self.system_prompt,
            user=user_msg,
            tools=TOOLS,
        )
        decision.rationale = response.text
        decision.stop_reason = response.stop_reason

        requested = response.tool_calls
        if len(requested) > self.max_tool_calls:
            logger.warning(
                "LLM requested %d tool calls for %s; truncating to %d",
                len(requested),
                incident.id,
                self.max_tool_calls,
            )
            requested = requested[: self.max_tool_calls]
            decision.truncated = True

        for call in requested:
            ok, error, validated = validate_tool_call(call)
            if not ok or validated is None:
                decision.rejected.append(
                    {"id": call.id, "name": call.name, "error": error}
                )
                await self._emit(
                    "llm.tool_rejected",
                    Severity.MEDIUM,
                    {
                        "incident_id": decision.incident_id,
                        "call_id": call.id,
                        "name": call.name,
                        "error": error,
                    },
                )
                continue

            decision.tool_calls.append(call)
            await self._emit(
                "llm.tool_called",
                Severity.INFO,
                {
                    "incident_id": decision.incident_id,
                    "call_id": call.id,
                    "name": call.name,
                    "input": validated,
                },
            )
            result = await self.executor.run(call, validated)
            decision.results.append(result)
            await self._emit(
                "llm.tool_result",
                Severity.INFO if result.ok else Severity.MEDIUM,
                {
                    "incident_id": decision.incident_id,
                    "call_id": call.id,
                    "name": call.name,
                    "ok": result.ok,
                    "output": result.output,
                    "error": result.error,
                },
            )

    @staticmethod
    def _render_incident(incident: SecurityEvent) -> str:
        # Keep the incident payload compact — the model sees the whole
        # dict as JSON plus a short header.
        try:
            payload = json.dumps(incident.data, default=str, indent=2)
        except (TypeError, ValueError):
            payload = repr(incident.data)
        return (
            f"Incident ID: {incident.id}\n"
            f"Type: {incident.event_type}\n"
            f"Source: {incident.source}\n"
            f"Severity: {incident.severity.value}\n"
            f"Timestamp: {incident.timestamp.isoformat()}\n"
            f"Data:\n{payload}\n"
        )

    async def _emit(
        self, event_type: str, severity: Severity, data: dict[str, Any]
    ) -> None:
        await self.bus.publish(
            SecurityEvent(
                event_type=event_type,
                source="llm.triage",
                severity=severity,
                data=data,
            )
        )


def _severity_for(decision: TriageDecision) -> Severity:
    if decision.stop_reason.startswith("error") or decision.stop_reason == "timeout":
        return Severity.HIGH
    if decision.rejected:
        return Severity.MEDIUM
    return Severity.INFO
