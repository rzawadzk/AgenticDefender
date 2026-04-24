"""LLM-powered incident triage — tool-calling playbook chooser.

Public surface::

    from agentic_defender.llm import (
        TOOLS, ToolCall, ToolResult,
        LLMProvider, MockProvider, AnthropicProvider,
        TriageEngine, TriageDecision,
    )

Design principles:

1. **Whitelisted tools only.** The LLM can only choose from a fixed list
   of response actions with typed parameters. Unknown tool names are
   rejected before execution.
2. **Dry-run by default.** Every tool is a no-op that logs its intended
   action unless ``dry_run=False`` is explicitly set.
3. **Per-incident budget.** Max tool calls per incident (default 3) and
   per-run timeout cap runaway behaviour.
4. **Audit trail.** Every decision, tool call, and result is emitted on
   the event bus so it lands in the incident detail view and the audit
   log.
5. **Provider-agnostic.** The ``LLMProvider`` Protocol lets you swap in
   Anthropic / OpenAI / local models without touching the triage loop.
   Tests use ``MockProvider`` with canned tool_use responses.
"""

from .providers import AnthropicProvider, LLMProvider, MockProvider, ProviderResponse
from .tools import TOOLS, ToolCall, ToolExecutor, ToolResult, validate_tool_call
from .triage import TriageDecision, TriageEngine

__all__ = [
    "TOOLS",
    "ToolCall",
    "ToolResult",
    "ToolExecutor",
    "validate_tool_call",
    "LLMProvider",
    "MockProvider",
    "AnthropicProvider",
    "ProviderResponse",
    "TriageEngine",
    "TriageDecision",
]
