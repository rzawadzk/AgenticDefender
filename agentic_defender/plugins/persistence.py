"""Persistence plugin — writes all events + incidents to durable storage.

Default: SQLite file at ./defender.db. Override via config or env.
"""

from __future__ import annotations

from ..backends import make_storage
from ..event_bus import SecurityEvent
from ..plugin import DefenderPlugin, PluginPhase, registry
from ..storage import Storage


@registry.register
class PersistencePlugin(DefenderPlugin):
    name = "persistence"
    phase = PluginPhase.ANALYSE  # runs early — wants to see everything

    async def setup(self) -> None:
        # Delegate backend selection (SQLite / Postgres / ...) to the factory.
        # Plugin config keys: backend, dsn, db_path, pool_min_size, pool_max_size.
        self._storage: Storage = make_storage(self.config)
        await self._storage.connect()

        # Capture everything
        self.bus.subscribe_all(self.handle_event)
        self.logger.info(
            "Persisting events and incidents via %s",
            type(self._storage).__name__,
        )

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
