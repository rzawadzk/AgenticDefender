"""LLM triage plugin — subscribes to threat incidents and asks an LLM
what to do.

This is the "agentic" part of AgenticDefender: for incidents that opt in
(or globally, if the operator enables ``triage_all``) we hand the event
to a :class:`TriageEngine`, which picks from a whitelist of response
tools and executes them in dry-run mode.

Config:
    provider: "mock" | "anthropic"        (default: mock)
    model: str                             (anthropic only; default claude-3-5-sonnet-latest)
    api_key: str                           (anthropic; falls back to $ANTHROPIC_API_KEY)
    triage_all: bool                       (default False — require opt-in per incident)
    min_risk_score: int                    (default 0 — skip incidents below this score)
    max_tool_calls: int                    (default 3)
    timeout_s: float                       (default 30.0)
    dry_run: bool                          (default True — executor is always dry-run by default)

Opt-in per incident: set ``llm_triage: true`` inside the incident's
``data`` dict. Useful while you build confidence in the model's choices.
"""

from __future__ import annotations

import os
from typing import Any

from ..event_bus import SecurityEvent
from ..llm import (
    AnthropicProvider,
    MockProvider,
    ToolExecutor,
    TriageEngine,
)
from ..plugin import DefenderPlugin, PluginPhase, registry


@registry.register
class LLMTriage(DefenderPlugin):
    name = "llm_triage"
    phase = PluginPhase.ANALYSE

    async def setup(self) -> None:
        cfg = self.config
        self._triage_all = bool(cfg.get("triage_all", False))
        self._min_risk_score = int(cfg.get("min_risk_score", 0))
        self._event_types = list(cfg.get("event_types", ["threat.incident"]))
        self._seen: set[str] = set()  # per-process dedupe by incident_id

        provider_name = str(cfg.get("provider", "mock")).lower()
        if provider_name == "anthropic":
            provider: Any = AnthropicProvider(
                api_key=cfg.get("api_key") or os.environ.get("ANTHROPIC_API_KEY"),
                model=cfg.get("model", "claude-3-5-sonnet-latest"),
            )
        elif provider_name == "mock":
            provider = MockProvider()
        else:
            self.logger.warning("Unknown provider %r — disabling", provider_name)
            self.enabled = False
            return

        self._provider = provider
        self._executor = ToolExecutor(dry_run=bool(cfg.get("dry_run", True)))
        self._engine = TriageEngine(
            provider=self._provider,
            executor=self._executor,
            bus=self.bus,
            max_tool_calls=int(cfg.get("max_tool_calls", 3)),
            timeout_s=float(cfg.get("timeout_s", 30.0)),
        )

        for event_type in self._event_types:
            self.bus.subscribe(event_type, self.handle_event)
        self.logger.info(
            "LLM triage ready: provider=%s triage_all=%s min_score=%d dry_run=%s",
            provider_name,
            self._triage_all,
            self._min_risk_score,
            self._executor.dry_run,
        )

    async def handle_event(self, event: SecurityEvent) -> None:
        if not self.enabled:
            return

        incident_id = event.data.get("incident_id") or event.id
        if incident_id in self._seen:
            return

        if not self._triage_all and not bool(event.data.get("llm_triage")):
            return

        score = int(event.data.get("risk_score", 0) or 0)
        if score < self._min_risk_score:
            return

        self._seen.add(incident_id)
        # Bound dedupe set size to avoid unbounded growth in long-running procs.
        if len(self._seen) > 10_000:
            self._seen = set(list(self._seen)[-5_000:])

        await self._engine.triage(event)
