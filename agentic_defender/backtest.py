"""Backtest / replay harness.

Replays historical events (JSONL) through the full defender pipeline and
produces a summary report — detections by rule, MITRE coverage, severity
breakdown, timeline. Lets you test new rules against real data before
deploying them.

Input format: JSON lines, one event per line. Each line must have:
    {
      "event_type": "log.ingested",
      "source": "edr",
      "data": { "raw": "...", "source": "host-a" },
      "severity": "info"                        # optional
    }

Run:
    python -m agentic_defender backtest --events samples/events.jsonl \\
        --rules detections/ --report report.json
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .engine import DefenderEngine
from .event_bus import SecurityEvent, Severity
from .mitre import coverage_report

# Ensure plugins register
import agentic_defender.modules  # noqa: F401
import agentic_defender.plugins.sigma_hunter  # noqa: F401

logger = logging.getLogger(__name__)


def _iter_jsonl(path: Path):
    with path.open() as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            yield json.loads(line)


def _to_event(raw: dict[str, Any]) -> SecurityEvent:
    return SecurityEvent(
        event_type=raw.get("event_type", "log.ingested"),
        source=raw.get("source", "backtest"),
        data=raw.get("data", {}),
        severity=Severity(raw.get("severity", "info")),
    )


async def run_backtest(
    events_path: str | Path,
    rules_path: str | Path | None = None,
    extra_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Replay events through the engine and return a structured report."""
    events_path = Path(events_path)
    if not events_path.exists():
        raise FileNotFoundError(events_path)

    config: dict[str, Any] = {
        "plugins": {
            # Hermetic defaults — disable anything that touches the outside world
            "persistence": {"enabled": False},
            "slack_notifier": {"enabled": False},
            "syslog_collector": {"enabled": False},
            "file_tail_collector": {"enabled": False},
            "siem_forwarder": {"enabled": False},
            "incident_responder": {"dry_run": True},
        }
    }
    if rules_path:
        config["plugins"]["sigma_hunter"] = {
            "enabled": True, "rules_path": str(rules_path)
        }
    if extra_config:
        for key, val in extra_config.items():
            config.setdefault(key, {}).update(val) if isinstance(val, dict) else None

    engine = DefenderEngine(config=config)
    await engine.start()

    started_at = datetime.now(timezone.utc)
    ingested = 0
    try:
        for raw in _iter_jsonl(events_path):
            await engine.ingest(_to_event(raw))
            ingested += 1
        # Let async handlers drain
        await asyncio.sleep(0.5)
    finally:
        await engine.stop()
    finished_at = datetime.now(timezone.utc)

    # Build report from the event log
    all_events = engine.bus.get_recent_events(n=100_000)
    by_type = Counter(e.event_type for e in all_events)
    by_severity = Counter(e.severity.value for e in all_events)

    sigma_matches = [e for e in all_events if e.event_type == "threat.sigma_match"]
    matches_by_rule: dict[str, int] = defaultdict(int)
    matched_techniques: list[str] = []
    for e in sigma_matches:
        matches_by_rule[e.data.get("rule_title", "?")] += 1
        matched_techniques.extend(e.data.get("mitre_techniques", []))

    incidents = [e for e in all_events if e.event_type == "threat.incident"]

    return {
        "started_at": started_at.isoformat(),
        "finished_at": finished_at.isoformat(),
        "duration_seconds": round((finished_at - started_at).total_seconds(), 3),
        "events_ingested": ingested,
        "pipeline_events_total": len(all_events),
        "events_by_type": dict(by_type.most_common()),
        "events_by_severity": dict(by_severity),
        "sigma_matches": {
            "total": len(sigma_matches),
            "by_rule": dict(sorted(matches_by_rule.items(), key=lambda x: -x[1])),
        },
        "incidents_triggered": len(incidents),
        "mitre_coverage": coverage_report(matched_techniques),
    }


def print_report(report: dict[str, Any]) -> None:
    """Pretty-print a backtest report to stdout."""
    print("\n" + "=" * 66)
    print("  BACKTEST REPORT")
    print("=" * 66)
    print(f"  Duration:          {report['duration_seconds']}s")
    print(f"  Events ingested:   {report['events_ingested']}")
    print(f"  Pipeline events:   {report['pipeline_events_total']}")
    print(f"  Incidents:         {report['incidents_triggered']}")
    print()
    print(f"  Sigma matches:     {report['sigma_matches']['total']}")
    for rule, count in report["sigma_matches"]["by_rule"].items():
        print(f"    • {rule:<50s} {count}")
    print()
    print("  By severity:")
    for sev, count in report["events_by_severity"].items():
        print(f"    {sev:<10s} {count}")
    print()
    cov = report["mitre_coverage"]
    print(f"  MITRE ATT&CK coverage ({cov['total_unique']} unique techniques):")
    for t in cov["known_techniques"]:
        print(f"    {t['id']:<10s} {t['name']}")
    if cov["unknown_or_uncurated"]:
        print(f"  (uncurated: {', '.join(cov['unknown_or_uncurated'])})")
    print("=" * 66 + "\n")
