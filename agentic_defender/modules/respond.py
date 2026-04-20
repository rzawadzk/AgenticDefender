"""Incident Responder module — takes automated containment actions.

When the analyser emits a high-score incident, the responder evaluates
and executes playbook actions: block IPs, isolate hosts, kill sessions, etc.

Actions are logged but DRY-RUN by default — set `dry_run: false` in config
to enable live response.
"""

from __future__ import annotations

from typing import Any

from ..event_bus import SecurityEvent, Severity
from ..plugin import DefenderPlugin, PluginPhase, registry


@registry.register
class IncidentResponder(DefenderPlugin):
    name = "incident_responder"
    phase = PluginPhase.RESPOND

    async def setup(self) -> None:
        self._dry_run = self.config.get("dry_run", True)
        self._score_threshold = self.config.get("auto_respond_threshold", 70)
        self._handled_incidents: set[str] = set()

        self.bus.subscribe("threat.incident", self.handle_event)
        self.logger.info(
            "dry_run=%s, auto_respond_threshold=%d",
            self._dry_run,
            self._score_threshold,
        )

    async def handle_event(self, event: SecurityEvent) -> None:
        incident_id = event.data.get("incident_id", "")
        risk_score = event.data.get("risk_score", 0)
        source = event.data.get("source", "unknown")

        if incident_id in self._handled_incidents:
            return

        actions = self._build_playbook(risk_score, source, event.data)
        if not actions:
            return

        self._handled_incidents.add(incident_id)

        for action in actions:
            await self._execute_action(incident_id, action)

        await self.emit(
            "response.executed",
            {
                "incident_id": incident_id,
                "actions": actions,
                "dry_run": self._dry_run,
            },
            severity=Severity.HIGH,
        )

    def _build_playbook(
        self, score: int, source: str, data: dict[str, Any]
    ) -> list[dict[str, Any]]:
        """Determine which response actions to take based on risk score."""
        actions: list[dict[str, Any]] = []

        if score >= self._score_threshold:
            actions.append({
                "type": "isolate_source",
                "target": source,
                "reason": f"Risk score {score} exceeded threshold",
            })

        if score >= 90:
            actions.append({
                "type": "block_network",
                "target": source,
                "reason": "Critical risk — full network block",
            })
            actions.append({
                "type": "snapshot_forensics",
                "target": source,
                "reason": "Preserve evidence for investigation",
            })

        return actions

    async def _execute_action(
        self, incident_id: str, action: dict[str, Any]
    ) -> None:
        """Execute a response action (or log it in dry-run mode)."""
        prefix = "[DRY-RUN] " if self._dry_run else ""
        self.logger.warning(
            "%sAction: %s target=%s reason=%s (incident=%s)",
            prefix,
            action["type"],
            action["target"],
            action["reason"],
            incident_id,
        )

        if not self._dry_run:
            # Hook point — override or extend to call real APIs:
            #   firewall.block(action["target"])
            #   edr.isolate_host(action["target"])
            #   siem.create_case(incident_id)
            pass
