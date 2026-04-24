"""Whitelisted response tools the LLM is allowed to choose from.

Each tool has:
  - A name (stable, referenced in audit logs)
  - A JSON schema (what the LLM must fill in to call it)
  - An executor (what actually happens — dry-run-safe by default)

Why a whitelist?
----------------
LLMs hallucinate. Without a constrained tool list, the model could
propose "reboot the datacenter" or pass a malformed IP and the executor
would have no idea what to do. The schema is enforced on the Python
side (via pydantic) *before* the executor runs — so even if the model
returns garbage parameters, we catch it at the validation layer and
emit a ``llm.tool_rejected`` event instead of firing a bogus action.

Adding a tool
-------------
1. Append a dict to ``TOOLS`` with name + description + ``input_schema``.
2. Register the executor via ``@TOOL_EXECUTORS.register("name")``.
3. The schema is passed verbatim to the LLM provider — clients of
   Anthropic's tool-use API consume this exact shape.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

from pydantic import BaseModel, Field, ValidationError

logger = logging.getLogger(__name__)


# ── Tool definitions (passed verbatim to the LLM) ──────────────────

TOOLS: list[dict[str, Any]] = [
    {
        "name": "isolate_host",
        "description": (
            "Quarantine a host by cutting it off from production networks. "
            "Use for confirmed compromise on a single endpoint where containment "
            "is more important than keeping the host online."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "Hostname or host identifier to isolate",
                },
                "reason": {
                    "type": "string",
                    "description": "Short justification referencing specific IOCs or rule matches",
                },
            },
            "required": ["target", "reason"],
        },
    },
    {
        "name": "block_ip",
        "description": (
            "Add a firewall deny rule for a source IP. Use for known-bad external "
            "addresses or after clear evidence of malicious inbound traffic."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "ip": {
                    "type": "string",
                    "description": "IPv4/IPv6 address to block",
                },
                "duration_minutes": {
                    "type": "integer",
                    "description": "How long to keep the block active (max 1440 = 24h)",
                    "minimum": 5,
                    "maximum": 1440,
                },
                "reason": {"type": "string"},
            },
            "required": ["ip", "duration_minutes", "reason"],
        },
    },
    {
        "name": "notify_slack",
        "description": (
            "Force a Slack alert even if normal severity thresholds wouldn't "
            "trigger one. Use for high-confidence incidents that humans need "
            "to see immediately."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "severity": {
                    "type": "string",
                    "enum": ["low", "medium", "high", "critical"],
                },
                "message": {"type": "string", "maxLength": 500},
            },
            "required": ["severity", "message"],
        },
    },
    {
        "name": "escalate",
        "description": (
            "Page a specific response team (on-call rotation). Use when the "
            "incident needs human judgement and automated containment isn't "
            "sufficient or is too risky."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "team": {
                    "type": "string",
                    "enum": ["soc", "ir", "platform", "security-eng"],
                },
                "urgency": {
                    "type": "string",
                    "enum": ["low", "medium", "high", "critical"],
                },
                "reason": {"type": "string"},
            },
            "required": ["team", "urgency", "reason"],
        },
    },
    {
        "name": "snapshot_forensics",
        "description": (
            "Take a forensic snapshot (memory + disk image) of a host before "
            "isolation, so evidence is preserved for investigation."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "reason": {"type": "string"},
            },
            "required": ["target", "reason"],
        },
    },
    {
        "name": "no_action",
        "description": (
            "Explicitly decide that no response action is warranted. Use when "
            "the incident appears to be a false positive OR when the evidence "
            "is insufficient to justify disruption. Record your reasoning."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "reason": {"type": "string", "maxLength": 500},
                "confidence": {
                    "type": "string",
                    "enum": ["low", "medium", "high"],
                },
            },
            "required": ["reason", "confidence"],
        },
    },
]


TOOL_NAMES: set[str] = {t["name"] for t in TOOLS}


# ── Pydantic models for parameter validation ──────────────────────


class IsolateHostParams(BaseModel):
    target: str = Field(min_length=1, max_length=255)
    reason: str = Field(min_length=1, max_length=500)


class BlockIpParams(BaseModel):
    ip: str = Field(min_length=3, max_length=45)  # up to full IPv6
    duration_minutes: int = Field(ge=5, le=1440)
    reason: str = Field(min_length=1, max_length=500)


class NotifySlackParams(BaseModel):
    severity: str = Field(pattern=r"^(low|medium|high|critical)$")
    message: str = Field(min_length=1, max_length=500)


class EscalateParams(BaseModel):
    team: str = Field(pattern=r"^(soc|ir|platform|security-eng)$")
    urgency: str = Field(pattern=r"^(low|medium|high|critical)$")
    reason: str = Field(min_length=1, max_length=500)


class SnapshotForensicsParams(BaseModel):
    target: str = Field(min_length=1, max_length=255)
    reason: str = Field(min_length=1, max_length=500)


class NoActionParams(BaseModel):
    reason: str = Field(min_length=1, max_length=500)
    confidence: str = Field(pattern=r"^(low|medium|high)$")


_VALIDATORS: dict[str, type[BaseModel]] = {
    "isolate_host": IsolateHostParams,
    "block_ip": BlockIpParams,
    "notify_slack": NotifySlackParams,
    "escalate": EscalateParams,
    "snapshot_forensics": SnapshotForensicsParams,
    "no_action": NoActionParams,
}


# ── Call / result types ───────────────────────────────────────────


@dataclass
class ToolCall:
    """What the LLM asked for — after JSON parsing, before validation."""

    id: str
    name: str
    input: dict[str, Any]


@dataclass
class ToolResult:
    """What happened when we tried to run a call (or why we refused)."""

    call_id: str
    name: str
    ok: bool
    output: dict[str, Any] = field(default_factory=dict)
    error: str | None = None


def validate_tool_call(call: ToolCall) -> tuple[bool, str | None, dict[str, Any] | None]:
    """Pre-execution gate. Returns ``(ok, error_or_None, validated_input)``.

    Rejects anything not in ``TOOL_NAMES`` OR that fails pydantic validation.
    """
    if call.name not in TOOL_NAMES:
        return False, f"unknown tool {call.name!r}", None
    try:
        validated = _VALIDATORS[call.name](**call.input)
    except ValidationError as e:
        return False, str(e), None
    return True, None, validated.model_dump()


# ── Executor ──────────────────────────────────────────────────────


ExecutorFn = Callable[[dict[str, Any]], Awaitable[dict[str, Any]]]


class ToolExecutor:
    """Dry-run-first dispatcher.

    In ``dry_run=True`` mode every executor returns a ``{"dry_run": True, ...}``
    payload without touching external systems. Override the individual
    ``_exec_*`` methods (or subclass) to plug in real EDR / firewall /
    PagerDuty APIs.
    """

    def __init__(self, dry_run: bool = True) -> None:
        self.dry_run = dry_run

    async def run(self, call: ToolCall, validated_input: dict[str, Any]) -> ToolResult:
        method = getattr(self, f"_exec_{call.name}", None)
        if method is None:
            return ToolResult(
                call_id=call.id, name=call.name, ok=False,
                error=f"no executor registered for {call.name}",
            )
        try:
            output = await method(validated_input)
            return ToolResult(call_id=call.id, name=call.name, ok=True, output=output)
        except Exception as e:  # noqa: BLE001
            return ToolResult(
                call_id=call.id, name=call.name, ok=False, error=str(e)[:500]
            )

    # ── per-tool executors (dry-run hooks) ──────────────────────

    async def _exec_isolate_host(self, params: dict[str, Any]) -> dict[str, Any]:
        if self.dry_run:
            logger.warning("[DRY-RUN] isolate_host target=%s", params["target"])
            return {"dry_run": True, **params}
        # Real wiring lives in a subclass — override to call your EDR API.
        raise NotImplementedError("wire this to your EDR isolate endpoint")

    async def _exec_block_ip(self, params: dict[str, Any]) -> dict[str, Any]:
        if self.dry_run:
            logger.warning("[DRY-RUN] block_ip ip=%s mins=%d",
                           params["ip"], params["duration_minutes"])
            return {"dry_run": True, **params}
        raise NotImplementedError("wire this to your firewall API")

    async def _exec_notify_slack(self, params: dict[str, Any]) -> dict[str, Any]:
        if self.dry_run:
            logger.warning("[DRY-RUN] notify_slack severity=%s", params["severity"])
            return {"dry_run": True, **params}
        raise NotImplementedError("wire this to your Slack client")

    async def _exec_escalate(self, params: dict[str, Any]) -> dict[str, Any]:
        if self.dry_run:
            logger.warning("[DRY-RUN] escalate team=%s urgency=%s",
                           params["team"], params["urgency"])
            return {"dry_run": True, **params}
        raise NotImplementedError("wire this to PagerDuty / Opsgenie")

    async def _exec_snapshot_forensics(self, params: dict[str, Any]) -> dict[str, Any]:
        if self.dry_run:
            logger.warning("[DRY-RUN] snapshot_forensics target=%s", params["target"])
            return {"dry_run": True, **params}
        raise NotImplementedError("wire this to your forensics pipeline")

    async def _exec_no_action(self, params: dict[str, Any]) -> dict[str, Any]:
        # no_action is always safe — no external side-effects even when
        # dry_run=False. Record the reasoning.
        logger.info("LLM chose no_action: %s (confidence=%s)",
                    params["reason"], params["confidence"])
        return {"acknowledged": True, **params}
