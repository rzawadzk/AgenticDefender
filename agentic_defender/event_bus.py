"""Event bus for inter-module communication.

Modules publish security events; other modules subscribe and react.
This decoupled architecture lets you add new detection/response logic
without modifying existing modules.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Coroutine
from uuid import uuid4

logger = logging.getLogger(__name__)


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class SecurityEvent:
    """A single security event flowing through the system."""

    event_type: str
    source: str
    data: dict[str, Any]
    severity: Severity = Severity.INFO
    id: str = field(default_factory=lambda: uuid4().hex[:12])
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def __str__(self) -> str:
        return (
            f"[{self.severity.value.upper()}] {self.event_type} "
            f"from {self.source} @ {self.timestamp:%H:%M:%S}"
        )


# Type alias for event handler coroutines
EventHandler = Callable[[SecurityEvent], Coroutine[Any, Any, None]]


class EventBus:
    """Async publish/subscribe event bus for security events."""

    def __init__(self) -> None:
        self._subscribers: dict[str, list[EventHandler]] = {}
        self._global_subscribers: list[EventHandler] = []
        self._event_log: list[SecurityEvent] = []
        self._max_log_size = 10_000
        # Optional dead-letter sink — set via attach_dlq(). When a handler
        # raises we build a DLQEntry and hand it off, so events are never
        # silently dropped on handler failure.
        self._dlq_sink: Any = None

    def attach_dlq(self, sink: Any) -> None:
        """Plug in anything with an async ``save_dlq(entry)`` method."""
        self._dlq_sink = sink

    def subscribe(self, event_type: str, handler: EventHandler) -> None:
        """Subscribe to a specific event type."""
        self._subscribers.setdefault(event_type, []).append(handler)
        logger.debug("Subscribed %s to '%s'", handler.__qualname__, event_type)

    def subscribe_all(self, handler: EventHandler) -> None:
        """Subscribe to all events (useful for logging/SIEM forwarding)."""
        self._global_subscribers.append(handler)

    def unsubscribe_all(self, handler: EventHandler) -> None:
        """Remove a global subscriber. No-op if not present."""
        try:
            self._global_subscribers.remove(handler)
        except ValueError:
            pass

    async def publish(self, event: SecurityEvent) -> None:
        """Publish an event to all matching subscribers."""
        self._event_log.append(event)
        if len(self._event_log) > self._max_log_size:
            self._event_log = self._event_log[-self._max_log_size:]

        logger.info("Event: %s", event)

        handlers = self._subscribers.get(event.event_type, []) + self._global_subscribers
        if not handlers:
            return

        results = await asyncio.gather(
            *(h(event) for h in handlers), return_exceptions=True
        )
        for handler, result in zip(handlers, results):
            if isinstance(result, Exception):
                logger.error(
                    "Handler %s raised %s: %s",
                    handler.__qualname__,
                    type(result).__name__,
                    result,
                )
                await self._send_to_dlq(handler, event, result)

    async def _send_to_dlq(
        self, handler: EventHandler, event: SecurityEvent, exc: BaseException
    ) -> None:
        """Best-effort: stash a failed handler invocation in the DLQ sink."""
        if self._dlq_sink is None:
            return
        try:
            # Import lazily to avoid a cycle (dlq imports event_bus for types)
            from .dlq import make_entry

            entry = make_entry(handler=handler, event=event, exc=exc)
            await self._dlq_sink.save_dlq(entry)
        except Exception as dlq_exc:  # noqa: BLE001
            # If the DLQ itself is broken, log loudly but don't crash the bus
            logger.error("DLQ write failed: %s", dlq_exc)

    def get_recent_events(
        self, n: int = 50, severity: Severity | None = None
    ) -> list[SecurityEvent]:
        """Return the most recent events, optionally filtered by severity."""
        events = self._event_log
        if severity:
            events = [e for e in events if e.severity == severity]
        return events[-n:]
