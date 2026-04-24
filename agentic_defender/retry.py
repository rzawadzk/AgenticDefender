"""Retry helpers for outbound actions (Slack, webhooks, EDR APIs, ...).

Thin wrapper around ``tenacity`` with defaults tuned for security-tool
integrations:

  - 4 attempts total (1 initial + 3 retries)
  - Exponential backoff: 0.5s → 1s → 2s → 4s (capped at 10s)
  - Full jitter to avoid thundering herd on upstream recovery
  - Only retries on network-ish exceptions by default; 4xx responses
    are surfaced immediately so misconfiguration is loud

Usage::

    from .retry import with_retry

    @with_retry()
    async def post_to_slack(url, payload):
        async with aiohttp.ClientSession() as s:
            async with s.post(url, json=payload, timeout=5) as r:
                r.raise_for_status()

If all attempts fail, tenacity re-raises the last exception. Callers who
want the failure to land in the DLQ should catch that exception and call
``dlq.add(...)``.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Callable

try:
    from tenacity import (
        AsyncRetrying,
        RetryCallState,
        retry_if_exception_type,
        stop_after_attempt,
        wait_exponential_jitter,
    )
except ImportError:  # pragma: no cover — soft dep
    AsyncRetrying = None  # type: ignore[assignment]

import aiohttp

logger = logging.getLogger(__name__)


# Default exception set: retry on transient network/IO errors, NOT on
# HTTP 4xx (which indicates a client-side bug, not a transient blip).
DEFAULT_RETRY_EXCEPTIONS: tuple[type[BaseException], ...] = (
    aiohttp.ClientConnectionError,
    aiohttp.ServerDisconnectedError,
    aiohttp.ServerTimeoutError,
    asyncio.TimeoutError,
    ConnectionError,
    OSError,
)


def _log_attempt(retry_state: "RetryCallState") -> None:
    """Before-sleep callback — logs every retry so operators can see flaps."""
    exc = retry_state.outcome.exception() if retry_state.outcome else None
    wait = getattr(retry_state.next_action, "sleep", 0) if retry_state.next_action else 0
    logger.warning(
        "retry %d/%d after %s: sleeping %.1fs",
        retry_state.attempt_number,
        retry_state.retry_object.stop.max_attempt_number,
        type(exc).__name__ if exc else "no-exc",
        wait,
    )


def with_retry(
    max_attempts: int = 4,
    base_seconds: float = 0.5,
    max_seconds: float = 10.0,
    retry_on: tuple[type[BaseException], ...] = DEFAULT_RETRY_EXCEPTIONS,
) -> Callable[..., Any]:
    """Decorator factory — wraps an async callable with retry semantics.

    Keeps the function signature intact so it's transparent to callers.
    """
    if AsyncRetrying is None:
        raise RuntimeError(
            "tenacity is not installed. Add 'tenacity>=8.0' to requirements."
        )

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            retrying = AsyncRetrying(
                stop=stop_after_attempt(max_attempts),
                wait=wait_exponential_jitter(
                    initial=base_seconds, max=max_seconds, jitter=base_seconds
                ),
                retry=retry_if_exception_type(retry_on),
                before_sleep=_log_attempt,
                reraise=True,
            )
            async for attempt in retrying:
                with attempt:
                    return await fn(*args, **kwargs)

        wrapper.__wrapped__ = fn  # type: ignore[attr-defined]
        wrapper.__name__ = getattr(fn, "__name__", "retry_wrapper")
        return wrapper

    return decorator


async def run_with_retry(
    fn: Callable[..., Any],
    *args: Any,
    max_attempts: int = 4,
    base_seconds: float = 0.5,
    max_seconds: float = 10.0,
    retry_on: tuple[type[BaseException], ...] = DEFAULT_RETRY_EXCEPTIONS,
    **kwargs: Any,
) -> Any:
    """Imperative form — retry a one-off async call without a decorator.

    Useful in loops where you can't redecorate each iteration (e.g. the
    IncidentResponder running a per-action list).
    """
    if AsyncRetrying is None:
        # tenacity missing — fall back to a single attempt. We prefer a
        # degraded call over a hard crash, and log loudly.
        logger.warning("tenacity not installed — running %s without retries", fn.__name__)
        return await fn(*args, **kwargs)

    retrying = AsyncRetrying(
        stop=stop_after_attempt(max_attempts),
        wait=wait_exponential_jitter(
            initial=base_seconds, max=max_seconds, jitter=base_seconds
        ),
        retry=retry_if_exception_type(retry_on),
        before_sleep=_log_attempt,
        reraise=True,
    )
    async for attempt in retrying:
        with attempt:
            return await fn(*args, **kwargs)
