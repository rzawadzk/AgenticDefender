"""Lightweight Prometheus-style metrics — no external dependency.

Tracks counters and gauges, renders in Prometheus text exposition format.
"""

from __future__ import annotations

import threading
from collections import defaultdict
from typing import Any

from .event_bus import SecurityEvent


class Metrics:
    """Thread-safe in-process metrics registry."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counters: dict[tuple[str, tuple[tuple[str, str], ...]], float] = defaultdict(float)
        self._gauges: dict[tuple[str, tuple[tuple[str, str], ...]], float] = {}

    def inc(self, name: str, value: float = 1.0, **labels: str) -> None:
        key = (name, tuple(sorted(labels.items())))
        with self._lock:
            self._counters[key] += value

    def set_gauge(self, name: str, value: float, **labels: str) -> None:
        key = (name, tuple(sorted(labels.items())))
        with self._lock:
            self._gauges[key] = value

    def render(self) -> str:
        """Render metrics in Prometheus text exposition format."""
        lines: list[str] = []
        with self._lock:
            for (name, labels), value in self._counters.items():
                lines.append(self._fmt(name + "_total", labels, value, "counter"))
            for (name, labels), value in self._gauges.items():
                lines.append(self._fmt(name, labels, value, "gauge"))
        return "\n".join(lines) + "\n"

    @staticmethod
    def _fmt(name: str, labels: tuple[tuple[str, str], ...], value: float, mtype: str) -> str:
        # Minimal TYPE hint — Prometheus tolerates duplicates
        header = f"# TYPE {name} {mtype}"
        if labels:
            label_str = ",".join(f'{k}="{v}"' for k, v in labels)
            return f"{header}\n{name}{{{label_str}}} {value}"
        return f"{header}\n{name} {value}"


# Global metrics instance
metrics = Metrics()


async def record_event(event: SecurityEvent) -> None:
    """Event-bus handler: every event bumps a counter."""
    metrics.inc(
        "defender_events",
        event_type=event.event_type,
        severity=event.severity.value,
        source=event.source,
    )
