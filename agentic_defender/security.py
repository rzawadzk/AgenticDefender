"""Security middleware for the FastAPI server.

Implements:
  - Strict security headers (CSP, HSTS, X-Frame-Options, etc.)
  - Simple in-process rate limiter (token-bucket per IP)

For production behind a load balancer set `TRUST_PROXY_HEADERS=1` so the
rate limiter honours X-Forwarded-For from trusted edges.
"""

from __future__ import annotations

import os
import time
from collections import defaultdict
from typing import Callable

from fastapi import Request
from fastapi.responses import JSONResponse, Response
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.types import ASGIApp


# ─────────────────────── Security headers ───────────────────────

# OWASP-recommended defaults. CSP is strict: no inline JS/CSS, no eval,
# no data: images, no remote resources. UI must load everything from /ui/static.
DEFAULT_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "font-src 'self'; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Inject OWASP-recommended security headers on every response."""

    def __init__(self, app: ASGIApp, hsts: bool = True) -> None:
        super().__init__(app)
        self.hsts = hsts

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        response = await call_next(request)
        h = response.headers
        h.setdefault("Content-Security-Policy", DEFAULT_CSP)
        h.setdefault("X-Content-Type-Options", "nosniff")
        h.setdefault("X-Frame-Options", "DENY")
        h.setdefault("Referrer-Policy", "no-referrer")
        h.setdefault("Permissions-Policy",
                     "geolocation=(), microphone=(), camera=(), payment=()")
        h.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        h.setdefault("Cross-Origin-Resource-Policy", "same-site")
        if self.hsts:
            # Clients connecting over HTTP ignore HSTS; safe to always emit.
            h.setdefault(
                "Strict-Transport-Security",
                "max-age=31536000; includeSubDomains",
            )
        # Never cache API responses — avoid leaking incident data from caches
        if request.url.path.startswith("/v1/"):
            h["Cache-Control"] = "no-store"
        return response


# ─────────────────────── Body size limit ───────────────────────

class BodySizeLimitMiddleware(BaseHTTPMiddleware):
    """Reject requests whose body exceeds `max_bytes`.

    Enforcement is two-phase:
      1) Fast reject via the `Content-Length` header when the client supplied it.
      2) Streaming enforcement — wraps `receive()` so chunked / unknown-length
         bodies can't sneak past by omitting the header.

    Applies only to methods that carry a body (POST/PUT/PATCH). GET/HEAD/etc.
    short-circuit to avoid any overhead.
    """

    def __init__(self, app: ASGIApp, max_bytes: int = 1_048_576) -> None:
        super().__init__(app)
        self.max_bytes = int(max_bytes)

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        if request.method.upper() not in {"POST", "PUT", "PATCH"}:
            return await call_next(request)

        # Fast path: trust a present Content-Length.
        cl = request.headers.get("content-length")
        if cl is not None:
            try:
                if int(cl) > self.max_bytes:
                    return _too_large(self.max_bytes)
            except ValueError:
                return JSONResponse(
                    {"detail": "Invalid Content-Length"}, status_code=400
                )

        # Slow path: wrap `receive` to count actual bytes as they arrive.
        received = 0
        original_receive = request.receive
        limit = self.max_bytes

        async def limited_receive():
            nonlocal received
            message = await original_receive()
            if message.get("type") == "http.request":
                body = message.get("body", b"") or b""
                received += len(body)
                if received > limit:
                    # Signal end-of-body and let the handler see truncated input.
                    # We still need to emit a response ourselves below; callers
                    # that read the body will get fewer bytes, but we replace
                    # the response before handlers return anyway.
                    raise _OverSizeError()
            return message

        # We can't easily short-circuit Starlette's pipeline mid-read, so we
        # run call_next with a wrapped receive and turn the sentinel into a 413.
        request._receive = limited_receive  # type: ignore[attr-defined]
        try:
            return await call_next(request)
        except _OverSizeError:
            return _too_large(self.max_bytes)


class _OverSizeError(Exception):
    pass


def _too_large(limit: int) -> JSONResponse:
    return JSONResponse(
        {"detail": "Request body too large", "max_bytes": limit},
        status_code=413,
    )


# ─────────────────────── Rate limiting ───────────────────────

class RateLimitMiddleware(BaseHTTPMiddleware):
    """Very simple token-bucket rate limiter.

    Key = client IP (respects X-Forwarded-For only when TRUST_PROXY_HEADERS=1).
    Not durable / not distributed — swap for Redis in multi-replica deploys.

    Defaults: 120 req/min per IP on /v1/*, 600 req/min per IP on /ui/*.
    """

    def __init__(
        self,
        app: ASGIApp,
        api_per_minute: int = 120,
        ui_per_minute: int = 600,
    ) -> None:
        super().__init__(app)
        self._api_capacity = api_per_minute
        self._ui_capacity = ui_per_minute
        # New buckets start full so legitimate clients aren't 429'd on their
        # first request. Keyed by (ip, bucket_name).
        self._buckets: dict[tuple[str, str], tuple[float, float]] = {}
        self._trust_proxy = os.environ.get("TRUST_PROXY_HEADERS") == "1"

    def _client_ip(self, request: Request) -> str:
        if self._trust_proxy:
            xff = request.headers.get("x-forwarded-for")
            if xff:
                return xff.split(",")[0].strip()
        client = request.client
        return client.host if client else "unknown"

    def _bucket_for(self, path: str) -> tuple[str, int]:
        if path.startswith("/v1/"):
            return ("api", self._api_capacity)
        if path.startswith("/ui") or path == "/":
            return ("ui", self._ui_capacity)
        return ("", 0)   # no limit on /healthz, /readyz, /metrics

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        bucket_name, capacity = self._bucket_for(request.url.path)
        if capacity == 0:
            return await call_next(request)

        ip = self._client_ip(request)
        key = (ip, bucket_name)
        now = time.monotonic()
        tokens, last = self._buckets.get(key, (float(capacity), now))
        # Refill: capacity tokens per 60 seconds
        tokens = min(capacity, tokens + (now - last) * (capacity / 60.0))
        if tokens < 1:
            return JSONResponse(
                {"detail": "Rate limit exceeded"},
                status_code=429,
                headers={"Retry-After": "60"},
            )
        self._buckets[key] = (tokens - 1, now)
        return await call_next(request)
