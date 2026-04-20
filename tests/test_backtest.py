"""Backtest harness integration test."""

from __future__ import annotations

import pytest

from agentic_defender.backtest import run_backtest

pytestmark = pytest.mark.asyncio


async def test_backtest_end_to_end():
    report = await run_backtest(
        events_path="samples/events.jsonl",
        rules_path="detections/",
    )

    # Ingested all sample events
    assert report["events_ingested"] >= 10

    # Sigma rules fired on the planted IOCs
    assert report["sigma_matches"]["total"] >= 4
    matched_titles = set(report["sigma_matches"]["by_rule"].keys())
    assert "Encoded PowerShell Execution" in matched_titles
    assert "LSASS Credential Access Attempt" in matched_titles
    assert "Volume Shadow Copy Deletion" in matched_titles

    # MITRE ATT&CK coverage emerged from Sigma tags
    covered = {t["id"] for t in report["mitre_coverage"]["known_techniques"]}
    assert "T1059.001" in covered   # PowerShell
    assert "T1003.001" in covered   # LSASS
    assert "T1490" in covered       # Inhibit System Recovery

    # Analyser correlated the SSH brute-force into an incident
    assert report["incidents_triggered"] >= 1
