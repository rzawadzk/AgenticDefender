#!/usr/bin/env python3
"""Demo: simulate a realistic attack chain flowing through AgenticDefender.

Run with:  python demo.py
"""

from __future__ import annotations

import asyncio
import logging

from agentic_defender.engine import DefenderEngine
from agentic_defender.event_bus import SecurityEvent, Severity

# Trigger plugin registration
import agentic_defender.modules  # noqa: F401

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)


async def simulate_attack(engine: DefenderEngine) -> None:
    """Simulate a multi-stage attack: recon -> exploitation -> exfiltration."""

    print("\n" + "=" * 60)
    print("  AgenticDefender Demo — Simulated Attack Chain")
    print("=" * 60 + "\n")

    # Stage 1: Normal traffic (baseline)
    print("[1/4] Sending normal traffic (baseline)...\n")
    for i in range(3):
        await engine.ingest(SecurityEvent(
            event_type="log.ingested",
            source="webserver",
            data={"raw": f"GET /index.html 200 OK (request {i})", "source": "10.0.0.50"},
            severity=Severity.INFO,
        ))
    await asyncio.sleep(0.5)

    # Stage 2: Reconnaissance — rate spike on auth endpoint
    print("[2/4] Simulating brute-force recon (rate spike)...\n")
    for i in range(15):
        await engine.ingest(SecurityEvent(
            event_type="auth.event",
            source="auth-service",
            data={
                "raw": f"Failed login attempt for user admin (attempt {i})",
                "source": "192.168.1.100",
                "user": "admin",
            },
            severity=Severity.LOW,
        ))
    await asyncio.sleep(0.5)

    # Stage 3: Exploitation — IOC match (encoded PowerShell)
    print("[3/4] Injecting IOC — encoded PowerShell command...\n")
    await engine.ingest(SecurityEvent(
        event_type="log.ingested",
        source="edr-agent",
        data={
            "raw": "powershell.exe -EncodedCommand SQBuAHYAbwBrAGUALQBXAGUAYgBSAGU=",
            "source": "192.168.1.100",
        },
        severity=Severity.MEDIUM,
    ))
    await asyncio.sleep(0.5)

    # Stage 4: Exfiltration — suspicious data staging
    print("[4/4] Injecting IOC — data staging to /tmp...\n")
    await engine.ingest(SecurityEvent(
        event_type="log.ingested",
        source="edr-agent",
        data={
            "raw": "tar czf /tmp/.hidden_archive.tar.gz /etc/shadow /home/admin/.ssh",
            "source": "192.168.1.100",
        },
        severity=Severity.MEDIUM,
    ))
    await asyncio.sleep(1)

    # Summary
    print("\n" + "=" * 60)
    print("  Event Summary")
    print("=" * 60)
    recent = engine.bus.get_recent_events(n=100)
    by_type: dict[str, int] = {}
    for e in recent:
        by_type[e.event_type] = by_type.get(e.event_type, 0) + 1
    for etype, count in sorted(by_type.items()):
        print(f"  {etype:30s}  {count}")

    high_events = engine.bus.get_recent_events(severity=Severity.HIGH)
    print(f"\n  High/Critical events: {len(high_events)}")
    for e in high_events:
        print(f"    - {e}")
    print()


async def main() -> None:
    config = {
        "plugins": {
            "anomaly_detector": {"rate_threshold": 5, "window_seconds": 30},
            "incident_responder": {"dry_run": True, "auto_respond_threshold": 50},
            "siem_forwarder": {"enabled": False},
        }
    }
    engine = DefenderEngine(config=config)
    await engine.start()

    await simulate_attack(engine)
    await engine.stop()


if __name__ == "__main__":
    asyncio.run(main())
