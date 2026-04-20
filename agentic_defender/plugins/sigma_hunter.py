"""Sigma hunter plugin — evaluates every ingested event against loaded rules.

Configured via:
    plugins:
      sigma_hunter:
        enabled: true
        rules_path: detections/     # directory or single file
"""

from __future__ import annotations

from typing import Any

from ..event_bus import SecurityEvent, Severity
from ..mitre import enrich_event_data
from ..plugin import DefenderPlugin, PluginPhase, registry
from ..sigma import SigmaRule, load_rules_from_path


@registry.register
class SigmaHunter(DefenderPlugin):
    name = "sigma_hunter"
    phase = PluginPhase.HUNT

    async def setup(self) -> None:
        rules_path = self.config.get("rules_path", "detections/")
        self._rules: list[SigmaRule] = load_rules_from_path(rules_path)
        self._watch_types = set(self.config.get(
            "event_types", ["log.ingested", "auth.event", "telemetry.raw"]
        ))
        for event_type in self._watch_types:
            self.bus.subscribe(event_type, self.handle_event)
        self.logger.info(
            "SigmaHunter: %d rules loaded, watching %s",
            len(self._rules),
            sorted(self._watch_types),
        )

    async def handle_event(self, event: SecurityEvent) -> None:
        for rule in self._rules:
            if rule.matches(event.data):
                await self._emit_match(rule, event)

    async def _emit_match(self, rule: SigmaRule, event: SecurityEvent) -> None:
        self.logger.warning(
            "Sigma match: '%s' (%s) on event %s",
            rule.title, rule.id, event.id,
        )
        data: dict[str, Any] = {
            "rule_id": rule.id,
            "rule_title": rule.title,
            "rule_description": rule.description,
            "source": event.data.get("source", event.source),
            "matched_event_id": event.id,
            "snippet": str(event.data.get("raw", ""))[:500],
        }
        data = enrich_event_data(data, rule.mitre_tactics, rule.mitre_techniques)
        await self.emit("threat.sigma_match", data, severity=rule.level)

    @property
    def rules(self) -> list[SigmaRule]:
        return self._rules
