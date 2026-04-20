"""Anomaly Detector module — statistical and rule-based detection.

Monitors event rates and applies threshold-based alerting.
Extend with ML models by overriding `score_event()`.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from ..event_bus import SecurityEvent, Severity
from ..plugin import DefenderPlugin, PluginPhase, registry


@registry.register
class AnomalyDetector(DefenderPlugin):
    name = "anomaly_detector"
    phase = PluginPhase.DETECT

    async def setup(self) -> None:
        self._window = timedelta(
            seconds=self.config.get("window_seconds", 120)
        )
        self._rate_threshold = self.config.get("rate_threshold", 10)
        self._event_counts: dict[str, list[datetime]] = defaultdict(list)

        self.bus.subscribe("log.ingested", self.handle_event)
        self.bus.subscribe("auth.event", self.handle_event)
        self.bus.subscribe("network.flow", self.handle_event)
        self.logger.info(
            "Rate threshold=%d events/%ds",
            self._rate_threshold,
            int(self._window.total_seconds()),
        )

    async def handle_event(self, event: SecurityEvent) -> None:
        source = event.data.get("source", event.source)
        now = datetime.now(timezone.utc)

        # Track event rate per source
        timestamps = self._event_counts[source]
        timestamps.append(now)
        cutoff = now - self._window
        self._event_counts[source] = [t for t in timestamps if t >= cutoff]

        rate = len(self._event_counts[source])
        anomaly_score = self.score_event(event, rate)

        if anomaly_score > 0:
            self.logger.warning(
                "Anomaly detected: source=%s rate=%d score=%.1f",
                source,
                rate,
                anomaly_score,
            )
            await self.emit(
                "threat.anomaly",
                {
                    "source": source,
                    "rate": rate,
                    "anomaly_score": anomaly_score,
                    "trigger_event": event.id,
                    "detection_type": "rate_spike",
                },
                severity=Severity.MEDIUM if anomaly_score < 75 else Severity.HIGH,
            )

    def score_event(self, event: SecurityEvent, current_rate: int) -> float:
        """Return anomaly score 0-100. Override this for ML-based scoring."""
        if current_rate <= self._rate_threshold:
            return 0.0

        overshoot = current_rate / self._rate_threshold
        # Logarithmic scaling — diminishing returns past 5x threshold
        import math
        score = min(math.log2(overshoot) * 30, 100.0)

        # Boost for known-dangerous event types
        danger_types = {"auth.event", "network.flow"}
        if event.event_type in danger_types:
            score = min(score * 1.3, 100.0)

        return round(score, 1)
