"""Slack webhook notifier — posts high-severity events to a Slack channel.

Config:
    webhook_url: https://hooks.slack.com/services/XXX/YYY/ZZZ  (or env SLACK_WEBHOOK_URL)
    min_severity: medium | high | critical  (default: high)
    event_types: list of event types to notify on (default: threat.incident, response.executed)
"""

from __future__ import annotations

import os
from typing import Any

import aiohttp

from ..event_bus import SecurityEvent, Severity
from ..plugin import DefenderPlugin, PluginPhase, registry


_SEVERITY_ORDER = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

_SEVERITY_COLOR = {
    Severity.INFO: "#36a64f",
    Severity.LOW: "#2eb886",
    Severity.MEDIUM: "#ffb020",
    Severity.HIGH: "#ff6b00",
    Severity.CRITICAL: "#d00000",
}


@registry.register
class SlackNotifier(DefenderPlugin):
    name = "slack_notifier"
    phase = PluginPhase.RESPOND

    async def setup(self) -> None:
        self._webhook = self.config.get("webhook_url") or os.environ.get("SLACK_WEBHOOK_URL", "")
        min_sev_str = str(self.config.get("min_severity", "high")).lower()
        self._min_severity = Severity(min_sev_str)
        self._event_types = set(self.config.get(
            "event_types",
            ["threat.incident", "response.executed", "threat.ioc_match"],
        ))
        self._session: aiohttp.ClientSession | None = None

        if not self._webhook:
            self.logger.warning("No webhook_url configured — Slack notifier inactive")
            self.enabled = False
            return

        self._session = aiohttp.ClientSession()
        for event_type in self._event_types:
            self.bus.subscribe(event_type, self.handle_event)
        self.logger.info(
            "Slack notifier: min_severity=%s types=%s",
            self._min_severity.value,
            sorted(self._event_types),
        )

    async def teardown(self) -> None:
        if self._session:
            await self._session.close()

    async def handle_event(self, event: SecurityEvent) -> None:
        if _SEVERITY_ORDER[event.severity] < _SEVERITY_ORDER[self._min_severity]:
            return
        if not self._session:
            return

        payload = self._build_payload(event)
        try:
            async with self._session.post(self._webhook, json=payload, timeout=5) as resp:
                if resp.status >= 400:
                    body = await resp.text()
                    self.logger.error("Slack post failed %d: %s", resp.status, body[:200])
        except Exception as e:
            self.logger.error("Slack post exception: %s", e)

    def _build_payload(self, event: SecurityEvent) -> dict[str, Any]:
        color = _SEVERITY_COLOR.get(event.severity, "#888888")
        title = f"[{event.severity.value.upper()}] {event.event_type}"
        fields = [
            {"title": "Source", "value": event.source, "short": True},
            {"title": "Event ID", "value": event.id, "short": True},
        ]
        for key in ("incident_id", "risk_score", "pattern_name", "anomaly_score"):
            if key in event.data:
                fields.append({
                    "title": key.replace("_", " ").title(),
                    "value": str(event.data[key]),
                    "short": True,
                })

        return {
            "attachments": [{
                "fallback": f"{title} from {event.source}",
                "color": color,
                "title": title,
                "fields": fields,
                "ts": int(event.timestamp.timestamp()),
                "footer": "AgenticDefender",
            }]
        }
