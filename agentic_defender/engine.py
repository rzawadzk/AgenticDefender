"""Core engine that orchestrates all defender plugins.

The engine manages the plugin lifecycle, the event bus, and provides
the main run loop for continuous autonomous defence.
"""

from __future__ import annotations

import asyncio
import logging
import signal
from typing import Any

from .backends import make_event_bus
from .event_bus import EventBus, SecurityEvent, Severity
from .event_bus_redis import RedisStreamsEventBus
from .plugin import DefenderPlugin, PluginRegistry, registry as global_registry

logger = logging.getLogger(__name__)


class DefenderEngine:
    """Orchestrates the full defender pipeline."""

    def __init__(
        self,
        config: dict[str, Any] | None = None,
        plugin_registry: PluginRegistry | None = None,
        bus: EventBus | None = None,
    ) -> None:
        self.config = config or {}
        # Bus selection: explicit > config > env > default in-memory
        if bus is not None:
            self.bus = bus
        else:
            bus_cfg = (self.config.get("event_bus") or {})
            self.bus = make_event_bus(bus_cfg)
        self._registry = plugin_registry or global_registry
        self._active_plugins: list[DefenderPlugin] = []
        self._running = False
        self._tasks: list[asyncio.Task[None]] = []

    async def _init_plugins(self) -> None:
        """Instantiate and set up all registered plugins."""
        for plugin_cls in self._registry.list_plugins():
            plugin_config = self.config.get("plugins", {}).get(plugin_cls.name, {})
            if not plugin_config.get("enabled", True):
                logger.info("Skipping disabled plugin: %s", plugin_cls.name)
                continue

            plugin = plugin_cls(bus=self.bus, config=plugin_config)
            await plugin.setup()
            self._active_plugins.append(plugin)
            logger.info("Initialized plugin: %s", plugin)

    async def _shutdown_plugins(self) -> None:
        for plugin in reversed(self._active_plugins):
            try:
                await plugin.teardown()
            except Exception as exc:
                logger.error("Error tearing down %s: %s", plugin.name, exc)
        self._active_plugins.clear()

    async def start(self) -> None:
        """Boot the engine — initialize plugins and begin the run loop."""
        logger.info("=== AgenticDefender Engine starting ===")
        # Start bus backends that need a lifecycle (e.g. Redis consumer loop)
        if isinstance(self.bus, RedisStreamsEventBus):
            await self.bus.start()
        await self._init_plugins()

        phase_summary = {}
        for p in self._active_plugins:
            phase_summary.setdefault(p.phase.value, []).append(p.name)
        for phase, names in phase_summary.items():
            logger.info("  [%s] %s", phase, ", ".join(names))

        await self.bus.publish(
            SecurityEvent(
                event_type="engine.started",
                source="engine",
                data={"plugins": [p.name for p in self._active_plugins]},
                severity=Severity.INFO,
            )
        )
        self._running = True

    async def run_forever(self) -> None:
        """Run the engine until interrupted."""
        await self.start()
        stop_event = asyncio.Event()

        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, stop_event.set)

        logger.info("Engine running. Press Ctrl+C to stop.")
        await stop_event.wait()
        await self.stop()

    async def stop(self) -> None:
        """Gracefully shut down the engine."""
        logger.info("=== AgenticDefender Engine stopping ===")
        self._running = False
        for task in self._tasks:
            task.cancel()
        await self._shutdown_plugins()
        if isinstance(self.bus, RedisStreamsEventBus):
            await self.bus.stop()
        logger.info("Engine stopped.")

    async def ingest(self, event: SecurityEvent) -> None:
        """Manually inject an event into the pipeline (useful for testing)."""
        await self.bus.publish(event)

    @property
    def active_plugins(self) -> list[DefenderPlugin]:
        return list(self._active_plugins)
