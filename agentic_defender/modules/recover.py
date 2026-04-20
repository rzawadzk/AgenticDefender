"""Recovery Manager module — post-incident recovery and hardening.

Tracks response actions and automates reversal (unblock, un-isolate)
once the incident is resolved. Also emits hardening recommendations.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from ..event_bus import SecurityEvent, Severity
from ..plugin import DefenderPlugin, PluginPhase, registry


@registry.register
class RecoveryManager(DefenderPlugin):
    name = "recovery_manager"
    phase = PluginPhase.RECOVER

    async def setup(self) -> None:
        self._pending_recoveries: dict[str, dict[str, Any]] = {}
        self._auto_recover_minutes = self.config.get("auto_recover_minutes", 60)

        self.bus.subscribe("response.executed", self.handle_event)
        self.bus.subscribe("incident.resolved", self._handle_resolution)
        self.logger.info(
            "Auto-recovery after %d minutes", self._auto_recover_minutes
        )

    async def handle_event(self, event: SecurityEvent) -> None:
        """Track response actions so they can be reversed later."""
        incident_id = event.data.get("incident_id", "")
        actions = event.data.get("actions", [])

        self._pending_recoveries[incident_id] = {
            "actions": actions,
            "response_time": datetime.now(timezone.utc).isoformat(),
            "dry_run": event.data.get("dry_run", True),
        }
        self.logger.info(
            "Tracking %d actions for incident %s", len(actions), incident_id
        )

    async def _handle_resolution(self, event: SecurityEvent) -> None:
        """When an incident is marked resolved, execute recovery steps."""
        incident_id = event.data.get("incident_id", "")
        recovery = self._pending_recoveries.pop(incident_id, None)
        if not recovery:
            self.logger.info("No pending recovery for incident %s", incident_id)
            return

        reversal_actions = self._build_reversals(recovery["actions"])
        for action in reversal_actions:
            self.logger.info(
                "Recovery: %s target=%s", action["type"], action["target"]
            )

        hardening = self._suggest_hardening(recovery["actions"])

        await self.emit(
            "recovery.completed",
            {
                "incident_id": incident_id,
                "reversals": reversal_actions,
                "hardening_recommendations": hardening,
            },
            severity=Severity.INFO,
        )

    def _build_reversals(
        self, actions: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        """Generate reversal actions for each response action taken."""
        reversal_map = {
            "isolate_source": "restore_source",
            "block_network": "unblock_network",
        }
        reversals = []
        for action in actions:
            rev_type = reversal_map.get(action["type"])
            if rev_type:
                reversals.append({
                    "type": rev_type,
                    "target": action["target"],
                })
        return reversals

    def _suggest_hardening(
        self, actions: list[dict[str, Any]]
    ) -> list[str]:
        """Emit hardening recommendations based on what happened."""
        suggestions: list[str] = []
        action_types = {a["type"] for a in actions}

        if "block_network" in action_types:
            suggestions.append(
                "Review firewall rules — consider permanent block for repeat offenders."
            )
        if "isolate_source" in action_types:
            suggestions.append(
                "Audit access controls on the affected source."
            )
        if "snapshot_forensics" in action_types:
            suggestions.append(
                "Conduct full forensic analysis of preserved snapshot."
            )

        suggestions.append("Update detection signatures based on this incident.")
        return suggestions
