"""LLM provider abstraction.

The triage loop doesn't care which model it's talking to — it just needs
something that, given a system prompt + user message + tool list, returns
zero or more tool-use requests (plus optional assistant text).

Two implementations ship here:

* :class:`MockProvider` — canned responses for tests. Zero external deps.
* :class:`AnthropicProvider` — wraps the official ``anthropic`` SDK. The
  SDK is a **soft import**: installing ``agentic_defender`` does not pull
  it in. If you try to construct ``AnthropicProvider`` without the SDK
  installed you get a clear ImportError.

Adding OpenAI / Bedrock / a local llama.cpp server is a ~30-line
subclass — implement :meth:`LLMProvider.complete` and map the vendor's
tool-use format into :class:`ProviderResponse`.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from typing import Any, Protocol

from .tools import ToolCall

logger = logging.getLogger(__name__)


@dataclass
class ProviderResponse:
    """Normalized shape every provider must return.

    ``text`` is whatever natural-language the model emitted alongside
    its tool calls (often a one-line rationale). ``tool_calls`` is the
    ordered list of tools the model wants to invoke. ``stop_reason`` is
    a provider-specific token we surface for audit purposes
    (``end_turn``, ``tool_use``, ``max_tokens`` …).
    """

    text: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    stop_reason: str = ""
    raw: dict[str, Any] = field(default_factory=dict)


class LLMProvider(Protocol):
    """Minimal surface the triage loop depends on."""

    async def complete(
        self,
        *,
        system: str,
        user: str,
        tools: list[dict[str, Any]],
        max_tokens: int = 1024,
    ) -> ProviderResponse: ...


# ── Mock ────────────────────────────────────────────────────────────


class MockProvider:
    """Returns a scripted sequence of :class:`ProviderResponse` objects.

    Useful for tests and offline dry-runs. Each call to :meth:`complete`
    pops one response off the front of the queue; once exhausted, the
    provider returns an empty ``end_turn`` response (the triage loop
    treats that as "model is done").
    """

    def __init__(self, responses: list[ProviderResponse] | None = None) -> None:
        self._queue: list[ProviderResponse] = list(responses or [])
        self.calls: list[dict[str, Any]] = []

    def enqueue(self, response: ProviderResponse) -> None:
        self._queue.append(response)

    async def complete(
        self,
        *,
        system: str,
        user: str,
        tools: list[dict[str, Any]],
        max_tokens: int = 1024,
    ) -> ProviderResponse:
        self.calls.append(
            {"system": system, "user": user, "tools": [t["name"] for t in tools]}
        )
        if self._queue:
            return self._queue.pop(0)
        return ProviderResponse(text="", tool_calls=[], stop_reason="end_turn")


# ── Anthropic ───────────────────────────────────────────────────────


class AnthropicProvider:
    """Thin wrapper over the official ``anthropic`` Python SDK.

    Soft imports the SDK in ``__init__`` so the rest of the package
    works without it installed. The constructor raises a descriptive
    error if the dep is missing.
    """

    def __init__(
        self,
        *,
        api_key: str | None = None,
        model: str = "claude-3-5-sonnet-latest",
    ) -> None:
        try:
            import anthropic  # type: ignore
        except ImportError as e:
            raise ImportError(
                "AnthropicProvider requires the 'anthropic' package. "
                "Install with: pip install anthropic"
            ) from e
        self._client = anthropic.AsyncAnthropic(api_key=api_key)
        self._model = model

    async def complete(
        self,
        *,
        system: str,
        user: str,
        tools: list[dict[str, Any]],
        max_tokens: int = 1024,
    ) -> ProviderResponse:
        resp = await self._client.messages.create(
            model=self._model,
            system=system,
            max_tokens=max_tokens,
            tools=tools,
            messages=[{"role": "user", "content": user}],
        )
        text_parts: list[str] = []
        calls: list[ToolCall] = []
        for block in resp.content:
            btype = getattr(block, "type", None)
            if btype == "text":
                text_parts.append(getattr(block, "text", ""))
            elif btype == "tool_use":
                calls.append(
                    ToolCall(
                        id=getattr(block, "id", f"call_{uuid.uuid4().hex[:8]}"),
                        name=getattr(block, "name", ""),
                        input=dict(getattr(block, "input", {}) or {}),
                    )
                )
        return ProviderResponse(
            text="\n".join(text_parts).strip(),
            tool_calls=calls,
            stop_reason=getattr(resp, "stop_reason", "") or "",
            raw={"id": getattr(resp, "id", "")},
        )
