"""Threat Hunter module — proactively searches for indicators of compromise.

This module periodically sweeps log sources and telemetry for IOCs,
suspicious patterns, and behavioural anomalies that passive detection misses.
"""

from __future__ import annotations

import asyncio
import re
from typing import Any

from ..event_bus import SecurityEvent, Severity
from ..plugin import DefenderPlugin, PluginPhase, registry


@registry.register
class ThreatHunter(DefenderPlugin):
    name = "threat_hunter"
    phase = PluginPhase.HUNT

    # Default IOC patterns — extend via config
    DEFAULT_PATTERNS: list[dict[str, str]] = [
        {"name": "base64_powershell", "pattern": r"powershell.*-[eE]nc(?:oded)?[cC]ommand"},
        {"name": "suspicious_curl", "pattern": r"curl.*\|\s*(?:bash|sh|zsh)"},
        {"name": "reverse_shell", "pattern": r"/dev/tcp/\d+\.\d+\.\d+\.\d+/\d+"},
        {"name": "credential_access", "pattern": r"(?:mimikatz|sekurlsa|hashdump|lsass)"},
        {"name": "data_staging", "pattern": r"tar\s+.*czf.*(?:/tmp|/dev/shm)"},
    ]

    async def setup(self) -> None:
        self._patterns = self._compile_patterns()
        self._hunt_interval = self.config.get("hunt_interval_seconds", 60)
        self.bus.subscribe("log.ingested", self.handle_event)
        self.bus.subscribe("telemetry.raw", self.handle_event)
        self.logger.info(
            "Loaded %d hunt patterns (interval=%ds)",
            len(self._patterns),
            self._hunt_interval,
        )

    def _compile_patterns(self) -> list[dict[str, Any]]:
        raw = self.config.get("patterns", self.DEFAULT_PATTERNS)
        compiled = []
        for entry in raw:
            compiled.append({
                "name": entry["name"],
                "regex": re.compile(entry["pattern"], re.IGNORECASE),
            })
        return compiled

    async def handle_event(self, event: SecurityEvent) -> None:
        """Scan incoming log/telemetry data against IOC patterns."""
        payload = event.data.get("raw", "") or event.data.get("message", "")
        if not payload:
            return

        for pat in self._patterns:
            if pat["regex"].search(payload):
                self.logger.warning(
                    "IOC match [%s] in event %s", pat["name"], event.id
                )
                await self.emit(
                    "threat.ioc_match",
                    {
                        "pattern_name": pat["name"],
                        "matched_event_id": event.id,
                        "source": event.source,
                        "snippet": payload[:500],
                    },
                    severity=Severity.HIGH,
                )

    async def run_sweep(self, logs: list[str]) -> list[dict[str, Any]]:
        """On-demand sweep — pass a batch of log lines, get back matches."""
        findings: list[dict[str, Any]] = []
        for line in logs:
            for pat in self._patterns:
                if pat["regex"].search(line):
                    findings.append({"pattern": pat["name"], "line": line[:500]})
        return findings
