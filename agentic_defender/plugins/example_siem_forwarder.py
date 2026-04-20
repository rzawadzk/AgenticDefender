"""Example plugin: forwards all events to a SIEM endpoint.

This demonstrates how to write a custom plugin. Copy this file
and modify it to integrate with your own tooling.
"""

from __future__ import annotations

import json
from typing import Any

from ..event_bus import SecurityEvent
from ..plugin import DefenderPlugin, PluginPhase, registry


@registry.register
class SIEMForwarder(DefenderPlugin):
    name = "siem_forwarder"
    phase = PluginPhase.DETECT  # phase is flexible — pick what fits

    async def setup(self) -> None:
        self._endpoint = self.config.get("endpoint", "https://siem.example.com/api/events")
        self._api_key = self.config.get("api_key", "")
        # Subscribe to ALL events
        self.bus.subscribe_all(self.handle_event)
        self.logger.info("Forwarding events to %s", self._endpoint)

    async def handle_event(self, event: SecurityEvent) -> None:
        payload = {
            "id": event.id,
            "type": event.event_type,
            "source": event.source,
            "severity": event.severity.value,
            "timestamp": event.timestamp.isoformat(),
            "data": event.data,
        }
        # In production, replace with aiohttp:
        #   async with aiohttp.ClientSession() as session:
        #       await session.post(self._endpoint, json=payload,
        #                          headers={"Authorization": f"Bearer {self._api_key}"})
        self.logger.debug("Would forward: %s", json.dumps(payload, default=str)[:200])
