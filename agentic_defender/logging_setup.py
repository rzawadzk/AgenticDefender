"""Structured logging — outputs JSON lines for log aggregation.

Automatically picked up by Loki, CloudWatch, Datadog, Elastic, etc.
Plain-text fallback preserved for dev.
"""

from __future__ import annotations

import logging
import os
import sys

try:
    from pythonjsonlogger.json import JsonFormatter  # type: ignore[import-not-found]
except ImportError:  # older versions of the package
    from pythonjsonlogger.jsonlogger import JsonFormatter  # type: ignore[import-not-found]


_JSON_FORMAT = (
    "%(asctime)s %(levelname)s %(name)s %(message)s "
    "%(module)s %(funcName)s %(lineno)d"
)


def setup_logging(config: dict | None = None) -> None:
    """Configure root logger — JSON in prod, plain in dev."""
    cfg = (config or {}).get("logging", {})
    level_name = os.environ.get("LOG_LEVEL") or cfg.get("level", "INFO")
    json_mode = os.environ.get("LOG_FORMAT", cfg.get("format", "json")).lower() == "json"

    handler = logging.StreamHandler(sys.stdout)
    if json_mode:
        handler.setFormatter(JsonFormatter(_JSON_FORMAT, rename_fields={"asctime": "ts", "levelname": "level"}))
    else:
        handler.setFormatter(logging.Formatter(
            "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
        ))

    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(getattr(logging, level_name.upper(), logging.INFO))
