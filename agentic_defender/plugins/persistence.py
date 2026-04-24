"""Persistence plugin — writes all events + incidents to durable storage.

Default: SQLite file at ./defender.db. Override via config or env.
"""

from __future__ import annotations

import os

from ..event_bus import SecurityEvent
from ..plugin import DefenderPlugin, PluginPhase, registry
from ..storage import SQLiteStorage, Storage


@registry.register
class PersistencePlugin(DefenderPlugin):
    name = "persistence"
    phase = PluginPhase.ANALYSE  # runs early — wants to see everything

    async def setup(self) -> None:
        db_path = self.config.get("db_path") or os.environ.get(
            "DEFENDER_DB_PATH", "defender.db"
        )
        self._storage: Storage = SQLiteStorage(path=db_path)
        await self._storage.connect()

        # Capture everything
        self.bus.subscribe_all(self.handle_event)

        # Become the bus's DLQ sink so handler failures land durably here
        # instead of being silently dropped.
        self.bus.attach_dlq(self._storage)

        self.logger.info("Persisting events and incidents to %s", db_path)

    async def teardown(self) -> None:
        await self._storage.close()

    async def handle_event(self, event: SecurityEvent) -> None:
        # Persist every event
        try:
            await self._storage.save_event(event)
        except Exception as e:
            self.logger.error("Failed to persist event %s: %s", event.id, e)

        # Upsert incidents when analyser emits them
        if event.event_type == "threat.incident":
            inc_id = event.data.get("incident_id")
            if inc_id:
                await self._storage.save_incident(
                    inc_id,
                    {
                        "risk_score": event.data.get("risk_score", 0),
                        "source": event.data.get("source", ""),
                        "first_seen": event.timestamp.isoformat(),
                        "last_seen": event.timestamp.isoformat(),
                        "trigger_event": event.data.get("trigger_event"),
                    },
                )

        # Close incidents on resolution
        if event.event_type == "incident.resolved":
            inc_id = event.data.get("incident_id")
            if inc_id:
                await self._storage.update_incident_status(
                    inc_id,
                    status=event.data.get("resolution", "closed"),
                    notes=event.data.get("notes", ""),
                )

    @property
    def storage(self) -> Storage:
        return self._storage
