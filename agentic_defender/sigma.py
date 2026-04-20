"""Minimal Sigma rule engine.

Supports the most common subset of Sigma (SigmaHQ) — enough to ingest the
majority of community rules without the full `pySigma` dependency.

Supported:
  - `detection.<selection>` blocks with field matchers
  - Field modifiers: |contains, |startswith, |endswith, |re, |all
  - List OR semantics (any value matches) + |all (all values must match)
  - Condition expressions: single selection, `not selection`,
    `selection1 and selection2`, `selection1 or selection2`,
    `1 of <prefix>*`, `all of <prefix>*`
  - MITRE ATT&CK extraction from `tags:` (attack.txxxx[.yyy])
  - `level:` → Severity mapping

Not supported (yet):
  - `timeframe:` aggregations
  - `near` / count conditions
  - Field modifiers |base64*, |cidr, |lt/gt
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .event_bus import Severity

logger = logging.getLogger(__name__)


# ───────────────────── Field matchers ─────────────────────

def _get_field(event_data: dict[str, Any], field_path: str) -> Any:
    """Extract a field from event data. Supports nested dot-paths."""
    cur: Any = event_data
    for part in field_path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return None
    return cur


def _match_value(value: Any, pattern: Any, modifier: str | None) -> bool:
    """Match a single value against a single pattern with an optional modifier."""
    if value is None:
        return False
    vstr = str(value)
    pstr = str(pattern)
    if modifier is None:
        # Default: case-insensitive equality
        return vstr.lower() == pstr.lower()
    if modifier == "contains":
        return pstr.lower() in vstr.lower()
    if modifier == "startswith":
        return vstr.lower().startswith(pstr.lower())
    if modifier == "endswith":
        return vstr.lower().endswith(pstr.lower())
    if modifier == "re":
        try:
            return bool(re.search(pstr, vstr, re.IGNORECASE))
        except re.error:
            return False
    # Unknown modifier — fail closed
    return False


def _match_field(event_data: dict[str, Any], field_spec: str, patterns: Any) -> bool:
    """Match one field/patterns pair from a selection block."""
    # Parse "FieldName|modifier[|all]"
    parts = field_spec.split("|")
    field_name = parts[0]
    modifiers = parts[1:]
    require_all = "all" in modifiers
    # First non-"all" modifier is the match modifier
    match_mod: str | None = next((m for m in modifiers if m != "all"), None)

    value = _get_field(event_data, field_name)
    if value is None:
        return False

    # Normalise patterns to a list
    patterns_list = patterns if isinstance(patterns, list) else [patterns]

    # For multi-valued event fields (lists), "contains" means any element matches
    values = value if isinstance(value, list) else [value]

    matches = [
        any(_match_value(v, p, match_mod) for v in values)
        for p in patterns_list
    ]
    return all(matches) if require_all else any(matches)


def _match_selection(event_data: dict[str, Any], selection: Any) -> bool:
    """A selection is a dict of field_spec → patterns, all ANDed together."""
    if not isinstance(selection, dict):
        return False
    return all(
        _match_field(event_data, field_spec, patterns)
        for field_spec, patterns in selection.items()
    )


# ───────────────────── Condition evaluation ─────────────────────

_LEVEL_TO_SEVERITY = {
    "informational": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}


@dataclass
class SigmaRule:
    id: str
    title: str
    description: str
    level: Severity
    condition: str
    selections: dict[str, Any]
    tags: list[str] = field(default_factory=list)
    mitre_tactics: list[str] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)
    logsource: dict[str, str] = field(default_factory=dict)
    source_file: str | None = None

    def matches(self, event_data: dict[str, Any]) -> bool:
        """Evaluate this rule's condition against event data."""
        # Pre-compute per-selection match results
        matches: dict[str, bool] = {
            name: _match_selection(event_data, sel)
            for name, sel in self.selections.items()
        }
        return _eval_condition(self.condition, matches)


def _eval_condition(condition: str, matches: dict[str, bool]) -> bool:
    """Evaluate a Sigma condition string against pre-computed selection matches.

    Simple recursive-descent: handles `and`, `or`, `not`, parentheses,
    `1 of <prefix>*`, `all of <prefix>*`, and bare selection names.
    """
    tokens = _tokenise(condition)
    pos = [0]

    def peek() -> str | None:
        return tokens[pos[0]] if pos[0] < len(tokens) else None

    def consume() -> str:
        tok = tokens[pos[0]]
        pos[0] += 1
        return tok

    def parse_atom() -> bool:
        tok = consume()
        if tok == "(":
            val = parse_or()
            if peek() == ")":
                consume()
            return val
        if tok == "not":
            return not parse_atom()
        if tok in ("1", "all") and peek() == "of":
            quantifier = tok
            consume()  # "of"
            pattern = consume()  # e.g. "selection*"
            prefix = pattern.rstrip("*")
            candidates = [v for n, v in matches.items() if n.startswith(prefix)]
            if not candidates:
                return False
            return any(candidates) if quantifier == "1" else all(candidates)
        # Bare selection reference
        return matches.get(tok, False)

    def parse_and() -> bool:
        left = parse_atom()
        while peek() == "and":
            consume()
            left = left and parse_atom()
        return left

    def parse_or() -> bool:
        left = parse_and()
        while peek() == "or":
            consume()
            left = left or parse_and()
        return left

    return parse_or()


def _tokenise(condition: str) -> list[str]:
    """Very simple tokeniser for Sigma conditions."""
    # Pad parens with spaces
    s = condition.replace("(", " ( ").replace(")", " ) ")
    return [t for t in s.split() if t]


# ───────────────────── Rule loader ─────────────────────

def parse_rule(raw: dict[str, Any], source_file: str | None = None) -> SigmaRule | None:
    """Convert a parsed YAML dict into a SigmaRule. Returns None if unusable."""
    try:
        detection = raw.get("detection", {})
        if not isinstance(detection, dict) or "condition" not in detection:
            logger.warning("Rule %s missing detection.condition", raw.get("id", "?"))
            return None

        condition = str(detection["condition"])
        selections = {k: v for k, v in detection.items() if k != "condition"}
        if not selections:
            return None

        level = _LEVEL_TO_SEVERITY.get(
            str(raw.get("level", "medium")).lower(), Severity.MEDIUM
        )

        tags = raw.get("tags") or []
        tactics, techniques = [], []
        for tag in tags:
            t = str(tag).lower()
            if t.startswith("attack."):
                rest = t[len("attack."):]
                if re.match(r"^t\d{4}", rest):
                    techniques.append(rest.upper())
                else:
                    tactics.append(rest)

        return SigmaRule(
            id=str(raw.get("id") or raw.get("title", "unknown")),
            title=str(raw.get("title", "untitled")),
            description=str(raw.get("description", "")),
            level=level,
            condition=condition,
            selections=selections,
            tags=[str(t) for t in tags],
            mitre_tactics=tactics,
            mitre_techniques=techniques,
            logsource=raw.get("logsource", {}) or {},
            source_file=source_file,
        )
    except Exception as e:
        logger.error("Failed to parse rule: %s", e)
        return None


def load_rules_from_path(path: str | Path) -> list[SigmaRule]:
    """Load all .yml/.yaml Sigma rules from a file or directory."""
    p = Path(path)
    files: list[Path]
    if p.is_dir():
        files = sorted(list(p.rglob("*.yml")) + list(p.rglob("*.yaml")))
    elif p.is_file():
        files = [p]
    else:
        logger.warning("Sigma rule path not found: %s", p)
        return []

    rules: list[SigmaRule] = []
    for file in files:
        try:
            with file.open() as f:
                # Sigma supports multi-document YAML
                for doc in yaml.safe_load_all(f):
                    if isinstance(doc, dict):
                        rule = parse_rule(doc, source_file=str(file))
                        if rule:
                            rules.append(rule)
        except Exception as e:
            logger.error("Error loading %s: %s", file, e)
    logger.info("Loaded %d Sigma rules from %s", len(rules), p)
    return rules
