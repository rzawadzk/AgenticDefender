"""Base plugin system for AgenticDefender.

All defender modules (Hunt, Detect, Respond, etc.) inherit from
DefenderPlugin. Third-party extensions just subclass and register.
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from enum import Enum
from typing import Any

from .event_bus import EventBus, SecurityEvent

logger = logging.getLogger(__name__)


class PluginPhase(str, Enum):
    """Maps to the NIST IR lifecycle phases."""

    HUNT = "hunt"
    ANALYSE = "analyse"
    DETECT = "detect"
    RESPOND = "respond"
    RECOVER = "recover"


class DefenderPlugin(ABC):
    """Base class for all defender plugins.

    Subclass this, set `name` and `phase`, and implement `setup()` + `handle_event()`.
    The engine takes care of lifecycle and wiring.
    """

    name: str = "unnamed"
    phase: PluginPhase = PluginPhase.DETECT
    enabled: bool = True

    def __init__(self, bus: EventBus, config: dict[str, Any] | None = None) -> None:
        self.bus = bus
        self.config = config or {}
        self.logger = logging.getLogger(f"defender.{self.name}")

    @abstractmethod
    async def setup(self) -> None:
        """Called once when the engine starts. Subscribe to events here."""

    @abstractmethod
    async def handle_event(self, event: SecurityEvent) -> None:
        """Process an incoming security event."""

    async def teardown(self) -> None:
        """Optional cleanup when the engine stops."""

    async def emit(self, event_type: str, data: dict[str, Any], **kwargs: Any) -> None:
        """Convenience method to publish an event from this plugin."""
        from .event_bus import SecurityEvent, Severity

        event = SecurityEvent(
            event_type=event_type,
            source=self.name,
            data=data,
            severity=kwargs.get("severity", Severity.INFO),
        )
        await self.bus.publish(event)

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} name={self.name!r} phase={self.phase.value}>"


class PluginRegistry:
    """Discovers and manages defender plugins."""

    def __init__(self) -> None:
        self._plugins: dict[str, type[DefenderPlugin]] = {}

    def register(self, plugin_cls: type[DefenderPlugin]) -> type[DefenderPlugin]:
        """Register a plugin class. Can be used as a decorator."""
        name = plugin_cls.name
        if name in self._plugins:
            logger.warning("Overwriting plugin %r", name)
        self._plugins[name] = plugin_cls
        logger.info("Registered plugin: %s (%s)", name, plugin_cls.phase.value)
        return plugin_cls

    def get(self, name: str) -> type[DefenderPlugin] | None:
        return self._plugins.get(name)

    def list_plugins(self) -> list[type[DefenderPlugin]]:
        return list(self._plugins.values())

    def by_phase(self, phase: PluginPhase) -> list[type[DefenderPlugin]]:
        return [p for p in self._plugins.values() if p.phase == phase]


# Global registry — plugins auto-register on import
registry = PluginRegistry()
