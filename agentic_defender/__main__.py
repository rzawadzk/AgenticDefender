"""CLI entrypoint: python -m agentic_defender [serve|backtest|list-plugins]"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

import yaml

from .engine import DefenderEngine
from .logging_setup import setup_logging

# Import modules to trigger @registry.register decorators
import agentic_defender.modules  # noqa: F401
import agentic_defender.plugins.example_siem_forwarder  # noqa: F401
import agentic_defender.plugins.persistence  # noqa: F401
import agentic_defender.plugins.notifier_slack  # noqa: F401
import agentic_defender.plugins.collector_syslog  # noqa: F401
import agentic_defender.plugins.collector_file  # noqa: F401
import agentic_defender.plugins.sigma_hunter  # noqa: F401
import agentic_defender.plugins.llm_triage  # noqa: F401


def load_config(path: str | None) -> dict:
    if path:
        with open(path) as f:
            return yaml.safe_load(f) or {}
    for candidate in ["configs/default.yaml", "config.yaml"]:
        p = Path(candidate)
        if p.exists():
            with open(p) as f:
                return yaml.safe_load(f) or {}
    return {}


def _cmd_list_plugins() -> None:
    from .plugin import registry

    for plugin_cls in registry.list_plugins():
        print(f"  [{plugin_cls.phase.value:8s}] {plugin_cls.name}")


def _cmd_serve(config: dict, host: str, port: int) -> None:
    import uvicorn

    from .server import create_app

    app = create_app(config=config)
    uvicorn.run(app, host=host, port=port, log_level="info")


def _cmd_run(config: dict) -> None:
    engine = DefenderEngine(config=config)
    asyncio.run(engine.run_forever())


def _cmd_backtest(events: str, rules: str | None, report: str | None) -> None:
    from .backtest import print_report, run_backtest

    result = asyncio.run(run_backtest(events_path=events, rules_path=rules))
    print_report(result)
    if report:
        Path(report).write_text(json.dumps(result, indent=2))
        print(f"Full report written to {report}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="AgenticDefender — autonomous AI security defender",
    )
    parser.add_argument("-c", "--config", help="Path to YAML config file", default=None)
    sub = parser.add_subparsers(dest="command")

    # `serve`
    p_serve = sub.add_parser("serve", help="Run as HTTP server")
    p_serve.add_argument("--host", default="0.0.0.0")
    p_serve.add_argument("--port", type=int, default=8080)

    # `backtest`
    p_bt = sub.add_parser("backtest", help="Replay events through the pipeline")
    p_bt.add_argument("--events", required=True, help="JSONL file of events")
    p_bt.add_argument("--rules", default="detections/", help="Sigma rules path")
    p_bt.add_argument("--report", default=None, help="Optional JSON report path")

    # `list-plugins`
    sub.add_parser("list-plugins", help="List registered plugins and exit")

    # `run` (default)
    sub.add_parser("run", help="Run the engine standalone (no HTTP)")

    # Back-compat flags (old syntax: --serve / --list-plugins)
    parser.add_argument("--serve", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--list-plugins", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--host", default="0.0.0.0", help=argparse.SUPPRESS)
    parser.add_argument("--port", type=int, default=8080, help=argparse.SUPPRESS)

    args = parser.parse_args()
    config = load_config(args.config)
    setup_logging(config)

    # Resolve subcommand (new syntax) or fall back to legacy flags
    cmd = args.command
    if cmd is None:
        if args.list_plugins:
            cmd = "list-plugins"
        elif args.serve:
            cmd = "serve"
        else:
            cmd = "run"

    if cmd == "list-plugins":
        _cmd_list_plugins()
    elif cmd == "serve":
        _cmd_serve(config, args.host, args.port)
    elif cmd == "backtest":
        _cmd_backtest(args.events, args.rules, args.report)
    elif cmd == "run":
        _cmd_run(config)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
