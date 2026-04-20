"""Threat Analyser module — enriches and correlates security events.

Takes raw detections and IOC matches, correlates them by source/time,
assigns risk scores, and groups related events into potential incidents.
"""

from __future__ import annotations

import hashlib
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from ..event_bus import SecurityEvent, Severity
from ..plugin import DefenderPlugin, PluginPhase, registry


@registry.register
class ThreatAnalyser(DefenderPlugin):
    name = "threat_analyser"
    phase = PluginPhase.ANALYSE

    async def setup(self) -> None:
        self._correlation_window = timedelta(
            seconds=self.config.get("correlation_window_seconds", 300)
        )
        self._score_threshold = self.config.get("score_threshold", 50)
        self._event_buffer: list[SecurityEvent] = []
        self._incidents: dict[str, dict[str, Any]] = {}

        self.bus.subscribe("threat.ioc_match", self.handle_event)
        self.bus.subscribe("threat.anomaly", self.handle_event)
        self.logger.info(
            "Correlation window=%s, score threshold=%d",
            self._correlation_window,
            self._score_threshold,
        )

    async def handle_event(self, event: SecurityEvent) -> None:
        self._event_buffer.append(event)
        self._prune_old_events()

        source = event.data.get("source", "unknown")
        correlated = self._find_correlated(event)
        score = self._calculate_risk_score(event, correlated)

        if score >= self._score_threshold:
            incident_id = self._get_incident_id(source, event.timestamp)

            if incident_id not in self._incidents:
                self._incidents[incident_id] = {
                    "first_seen": event.timestamp.isoformat(),
                    "events": [],
                    "score": 0,
                    "source": source,
                }

            incident = self._incidents[incident_id]
            incident["events"].append(event.id)
            incident["score"] = max(incident["score"], score)
            incident["last_seen"] = event.timestamp.isoformat()

            self.logger.warning(
                "Incident %s — risk score %d (%d correlated events)",
                incident_id,
                score,
                len(correlated) + 1,
            )
            await self.emit(
                "threat.incident",
                {
                    "incident_id": incident_id,
                    "risk_score": score,
                    "correlated_count": len(correlated) + 1,
                    "source": source,
                    "trigger_event": event.id,
                },
                severity=Severity.HIGH if score >= 75 else Severity.MEDIUM,
            )

    def _find_correlated(self, event: SecurityEvent) -> list[SecurityEvent]:
        """Find events from the same source within the correlation window."""
        source = event.data.get("source", "")
        cutoff = event.timestamp - self._correlation_window
        return [
            e
            for e in self._event_buffer
            if e.id != event.id
            and e.data.get("source") == source
            and e.timestamp >= cutoff
        ]

    def _calculate_risk_score(
        self, event: SecurityEvent, correlated: list[SecurityEvent]
    ) -> int:
        """Score 0-100 based on severity, volume, and pattern diversity."""
        severity_scores = {
            Severity.INFO: 5,
            Severity.LOW: 15,
            Severity.MEDIUM: 35,
            Severity.HIGH: 60,
            Severity.CRITICAL: 90,
        }
        base = severity_scores.get(event.severity, 10)
        volume_bonus = min(len(correlated) * 10, 30)
        unique_types = len({e.event_type for e in correlated})
        diversity_bonus = min(unique_types * 5, 15)
        return min(base + volume_bonus + diversity_bonus, 100)

    def _get_incident_id(self, source: str, ts: datetime) -> str:
        bucket = ts.strftime("%Y%m%d%H")
        raw = f"{source}:{bucket}"
        return hashlib.sha256(raw.encode()).hexdigest()[:10]

    def _prune_old_events(self) -> None:
        cutoff = datetime.now(timezone.utc) - (self._correlation_window * 3)
        self._event_buffer = [e for e in self._event_buffer if e.timestamp >= cutoff]
