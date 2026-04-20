"""FastAPI HTTP server wrapping the DefenderEngine.

Provides:
  - POST /v1/events          generic webhook ingestion
  - POST /v1/events/syslog   raw syslog line ingestion
  - GET  /healthz            liveness probe
  - GET  /readyz             readiness probe (plugins initialized)
  - GET  /metrics            Prometheus exposition
  - GET  /v1/plugins         list active plugins
  - GET  /v1/events/recent   recent events from the event log
  - POST /v1/incidents/{id}/resolve  close an incident (triggers recovery)
  - POST /v1/simulate        inject a synthetic event (debugging)

Auth: optional Bearer token via `DEFENDER_API_KEY` env var. Health/metrics
are unauthenticated by convention; all /v1/* requires the key if configured.
"""

from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.responses import (
    FileResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    StreamingResponse,
)
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .engine import DefenderEngine
from .event_bus import SecurityEvent, Severity
from .metrics import metrics, record_event
from .security import (
    BodySizeLimitMiddleware,
    RateLimitMiddleware,
    SecurityHeadersMiddleware,
)

# Ensure built-in plugins register on import
import agentic_defender.modules  # noqa: F401
import agentic_defender.plugins.persistence  # noqa: F401
import agentic_defender.plugins.notifier_slack  # noqa: F401
import agentic_defender.plugins.collector_syslog  # noqa: F401
import agentic_defender.plugins.collector_file  # noqa: F401
import agentic_defender.plugins.sigma_hunter  # noqa: F401

logger = logging.getLogger(__name__)


# ──────────────────────────── Request/response schemas ────────────────────────────

class IngestEventRequest(BaseModel):
    event_type: str = Field(..., examples=["log.ingested"])
    source: str = Field(..., examples=["edr-agent"])
    data: dict[str, Any] = Field(default_factory=dict)
    severity: Severity = Severity.INFO


class SyslogIngestRequest(BaseModel):
    raw: str = Field(..., description="Raw syslog line")
    source: str = Field(default="syslog", description="Logical source label")


class ResolveIncidentRequest(BaseModel):
    resolution: str = Field(default="closed", examples=["true_positive", "false_positive"])
    notes: str = ""


class SimpleResponse(BaseModel):
    status: str
    event_id: str | None = None


# ──────────────────────────── Helpers ────────────────────────────

def _rows_to_csv(rows: list[dict[str, Any]], columns: list[str]) -> str:
    """Serialize a list of flat dicts to CSV text.

    Only the declared `columns` are emitted — prevents accidentally leaking
    nested payloads that might contain secrets. Values are stringified and
    CRLF/quote-escaped by the stdlib writer.
    """
    import csv
    import io
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=columns, extrasaction="ignore")
    w.writeheader()
    for r in rows:
        w.writerow({c: _stringify_cell(r.get(c)) for c in columns})
    return buf.getvalue()


def _stringify_cell(v: Any) -> str:
    if v is None:
        return ""
    if isinstance(v, (dict, list)):
        import json as _json
        return _json.dumps(v, default=str, sort_keys=True)
    return str(v)


def _csv_response(text: str, filename: str) -> PlainTextResponse:
    # `filename` is server-controlled (a literal), so no injection risk.
    return PlainTextResponse(
        text,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _normalise_event_row(r: dict[str, Any]) -> dict[str, Any]:
    import json as _json
    try:
        data = _json.loads(r.get("data_json") or "{}")
    except Exception:
        data = {}
    return {
        "id": r.get("id"),
        "event_type": r.get("event_type"),
        "source": r.get("source"),
        "severity": r.get("severity", "info"),
        "timestamp": r.get("timestamp"),
        "data": data,
    }


def _score_to_severity(score: int | float | None) -> str:
    s = int(score or 0)
    if s >= 90:
        return "critical"
    if s >= 70:
        return "high"
    if s >= 40:
        return "medium"
    if s >= 10:
        return "low"
    return "info"


# ──────────────────────────── Auth ────────────────────────────

_security = HTTPBearer(auto_error=False)


def require_api_key(
    credentials: HTTPAuthorizationCredentials | None = Depends(_security),
) -> None:
    """Validate bearer token if DEFENDER_API_KEY is set; otherwise no-op."""
    expected = os.environ.get("DEFENDER_API_KEY")
    if not expected:
        return  # auth disabled
    if credentials is None or credentials.credentials != expected:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key",
        )


def require_metrics_key(
    credentials: HTTPAuthorizationCredentials | None = Depends(_security),
) -> None:
    """Gate /metrics behind DEFENDER_METRICS_KEY (falls back to DEFENDER_API_KEY).

    Either key works — the metrics key exists so you can give Prometheus a
    scoped credential that can ONLY scrape metrics and can be rotated without
    disrupting the main API. If neither env var is set, metrics stays open
    (backwards-compatible default).
    """
    metrics_key = os.environ.get("DEFENDER_METRICS_KEY")
    api_key = os.environ.get("DEFENDER_API_KEY")
    if not metrics_key and not api_key:
        return  # fully open — dev mode
    presented = credentials.credentials if credentials else None
    if presented and presented in {k for k in (metrics_key, api_key) if k}:
        return
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Metrics endpoint requires a valid key",
    )


def _actor_from(credentials: HTTPAuthorizationCredentials | None) -> str:
    """Stable short hash of the bearer token for audit entries."""
    import hashlib
    if not credentials or not credentials.credentials:
        return "anonymous"
    return "token:" + hashlib.sha256(
        credentials.credentials.encode("utf-8")
    ).hexdigest()[:12]


# ──────────────────────────── App factory ────────────────────────────

def create_app(config: dict[str, Any] | None = None) -> FastAPI:
    """Build the FastAPI app with a running DefenderEngine attached."""

    engine = DefenderEngine(config=config or {})

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        # Register metrics collector on the event bus
        engine.bus.subscribe_all(record_event)
        await engine.start()
        app.state.engine = engine
        app.state.ready = True
        logger.info("HTTP server started — engine ready")
        try:
            yield
        finally:
            app.state.ready = False
            await engine.stop()

    docs_enabled = os.environ.get("DEFENDER_ENABLE_DOCS") == "1"
    app = FastAPI(
        title="AgenticDefender",
        description="Autonomous AI security defender — HTTP control plane",
        version="0.1.0",
        lifespan=lifespan,
        docs_url="/docs" if docs_enabled else None,
        redoc_url="/redoc" if docs_enabled else None,
        openapi_url="/openapi.json" if docs_enabled else None,
    )

    # Middleware is applied in reverse order of add_middleware calls; outermost
    # last. We want security headers on every response (including static + 429s
    # and 413s), so add it last.
    try:
        max_body = int(os.environ.get("DEFENDER_MAX_BODY_BYTES", "1048576"))
    except ValueError:
        max_body = 1_048_576
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=max_body)
    app.add_middleware(RateLimitMiddleware)
    app.add_middleware(
        SecurityHeadersMiddleware,
        hsts=os.environ.get("DEFENDER_DISABLE_HSTS") != "1",
    )

    # ───────── Static UI ─────────
    ui_dir = Path(__file__).parent / "ui"
    static_dir = ui_dir / "static"
    index_html = ui_dir / "index.html"
    if static_dir.is_dir():
        app.mount(
            "/ui/static",
            StaticFiles(directory=str(static_dir)),
            name="ui_static",
        )

    @app.get("/", include_in_schema=False)
    async def root_redirect() -> RedirectResponse:
        return RedirectResponse(url="/ui/", status_code=307)

    @app.get("/ui", include_in_schema=False)
    async def ui_trailing_redirect() -> RedirectResponse:
        return RedirectResponse(url="/ui/", status_code=307)

    @app.get("/ui/", include_in_schema=False)
    async def ui_index() -> FileResponse:
        if not index_html.is_file():
            raise HTTPException(status_code=404, detail="UI not bundled")
        # UI shell itself carries no secrets; auth happens in-browser via token.
        return FileResponse(str(index_html), media_type="text/html")

    # ───────── Health / readiness (unauthenticated) ─────────

    @app.get("/healthz", tags=["health"])
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz", tags=["health"])
    async def readyz(request: Request) -> JSONResponse:
        ready = bool(getattr(request.app.state, "ready", False))
        body = {
            "ready": ready,
            "plugins": [p.name for p in engine.active_plugins],
        }
        code = 200 if ready else 503
        return JSONResponse(body, status_code=code)

    @app.get(
        "/metrics",
        response_class=PlainTextResponse,
        tags=["health"],
        dependencies=[Depends(require_metrics_key)],
    )
    async def metrics_endpoint() -> str:
        metrics.set_gauge("defender_active_plugins", len(engine.active_plugins))
        metrics.set_gauge("defender_event_log_size", len(engine.bus.get_recent_events(n=10_000)))
        return metrics.render()

    # ───────── v1 API (authenticated if DEFENDER_API_KEY set) ─────────

    @app.post(
        "/v1/events",
        response_model=SimpleResponse,
        dependencies=[Depends(require_api_key)],
        tags=["ingest"],
    )
    async def ingest_event(req: IngestEventRequest) -> SimpleResponse:
        event = SecurityEvent(
            event_type=req.event_type,
            source=req.source,
            data=req.data,
            severity=req.severity,
        )
        await engine.ingest(event)
        metrics.inc("defender_webhook_ingest", endpoint="generic")
        return SimpleResponse(status="accepted", event_id=event.id)

    @app.post(
        "/v1/events/syslog",
        response_model=SimpleResponse,
        dependencies=[Depends(require_api_key)],
        tags=["ingest"],
    )
    async def ingest_syslog(req: SyslogIngestRequest) -> SimpleResponse:
        """Normalise a raw syslog line into a log.ingested event."""
        event = SecurityEvent(
            event_type="log.ingested",
            source=req.source,
            data={"raw": req.raw, "source": req.source},
            severity=Severity.INFO,
        )
        await engine.ingest(event)
        metrics.inc("defender_webhook_ingest", endpoint="syslog")
        return SimpleResponse(status="accepted", event_id=event.id)

    @app.get(
        "/v1/plugins",
        dependencies=[Depends(require_api_key)],
        tags=["admin"],
    )
    async def list_plugins() -> list[dict[str, str]]:
        return [
            {"name": p.name, "phase": p.phase.value, "class": p.__class__.__name__}
            for p in engine.active_plugins
        ]

    @app.get(
        "/v1/events/recent",
        dependencies=[Depends(require_api_key)],
        tags=["admin"],
    )
    async def recent_events(
        n: int = 50,
        severity: Severity | None = None,
        format: str = "json",
        credentials: HTTPAuthorizationCredentials | None = Depends(_security),
    ) -> Any:
        events = engine.bus.get_recent_events(n=n, severity=severity)
        rows = [
            {
                "id": e.id,
                "event_type": e.event_type,
                "source": e.source,
                "severity": e.severity.value,
                "timestamp": e.timestamp.isoformat(),
                "data": e.data,
            }
            for e in events
        ]
        if format == "csv":
            text = _rows_to_csv(rows, ["timestamp", "severity", "event_type", "source", "id", "data"])
            await _audit(
                actor=_actor_from(credentials),
                action="export.events_csv",
                path="/v1/events/recent",
                details={
                    "n": n,
                    "severity": severity.value if severity else None,
                    "row_count": len(rows),
                },
            )
            return _csv_response(text, "events.csv")
        return rows

    @app.get(
        "/v1/stats",
        dependencies=[Depends(require_api_key)],
        tags=["admin"],
    )
    async def stats() -> dict[str, Any]:
        recent = engine.bus.get_recent_events(n=500)
        sigma_recent = sum(1 for e in recent if e.event_type == "threat.sigma_match")
        responses_recent = sum(1 for e in recent if e.event_type == "response.executed")

        # Prefer durable count from persistence if available
        total_events: int | None = None
        open_incidents = 0
        persistence = next(
            (p for p in engine.active_plugins if p.name == "persistence"), None
        )
        if persistence is not None:
            try:
                total_events = await persistence.storage.count_events()
                open_incidents = await persistence.storage.count_incidents(status="open")
            except Exception as e:
                logger.warning("stats: persistence query failed: %s", e)

        if total_events is None:
            total_events = len(engine.bus.get_recent_events(n=10_000))

        return {
            "total_events": total_events,
            "open_incidents": open_incidents,
            "sigma_matches_recent": sigma_recent,
            "responses_recent": responses_recent,
        }

    @app.get(
        "/v1/audit",
        dependencies=[Depends(require_api_key)],
        tags=["admin"],
    )
    async def list_audit(
        action: str | None = None, limit: int = 100
    ) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 500))
        p = _persistence()
        if p is None:
            return []
        try:
            rows = await p.storage.list_audit(action=action, limit=limit)
        except Exception as e:
            logger.warning("list_audit failed: %s", e)
            return []
        import json as _json
        out: list[dict[str, Any]] = []
        for r in rows:
            try:
                details = _json.loads(r.get("details_json") or "{}")
            except Exception:
                details = {}
            out.append({
                "id": r.get("id"),
                "timestamp": r.get("timestamp"),
                "actor": r.get("actor"),
                "action": r.get("action"),
                "path": r.get("path"),
                "details": details,
            })
        return out

    # ───────── Rules + MITRE coverage ─────────

    @app.get(
        "/v1/rules",
        dependencies=[Depends(require_api_key)],
        tags=["detections"],
    )
    async def list_rules() -> list[dict[str, Any]]:
        hunter = next(
            (p for p in engine.active_plugins if p.name == "sigma_hunter"), None
        )
        if hunter is None:
            return []
        out: list[dict[str, Any]] = []
        for r in getattr(hunter, "rules", []):
            out.append({
                "id": r.id,
                "title": r.title,
                "description": r.description,
                "level": r.level.value,
                "tags": list(r.tags),
                "mitre_tactics": list(r.mitre_tactics),
                "mitre_techniques": list(r.mitre_techniques),
                "logsource": dict(r.logsource),
                "source_file": r.source_file,
            })
        out.sort(key=lambda x: (x["level"], x["title"]))
        return out

    @app.get(
        "/v1/mitre/coverage",
        dependencies=[Depends(require_api_key)],
        tags=["detections"],
    )
    async def mitre_coverage() -> dict[str, Any]:
        from .mitre import TACTICS, TECHNIQUES, coverage_report

        hunter = next(
            (p for p in engine.active_plugins if p.name == "sigma_hunter"), None
        )
        rules = list(getattr(hunter, "rules", [])) if hunter else []

        # Flat list of all technique IDs across loaded rules
        all_techniques: list[str] = []
        for r in rules:
            all_techniques.extend(r.mitre_techniques)
        report = coverage_report(all_techniques)

        # Count rules per tactic so the UI can render a heatmap
        tactic_counts: dict[str, int] = {name: 0 for name in TACTICS}
        technique_counts: dict[str, int] = {}
        for r in rules:
            seen_tactics = {t.lower().replace(" ", "_") for t in r.mitre_tactics}
            for t in seen_tactics:
                if t in tactic_counts:
                    tactic_counts[t] += 1
            for tech in r.mitre_techniques:
                tid = tech.upper()
                technique_counts[tid] = technique_counts.get(tid, 0) + 1

        return {
            "rule_count": len(rules),
            "tactics": [
                {"name": name, "id": tid, "rule_count": tactic_counts.get(name, 0)}
                for name, tid in TACTICS.items()
            ],
            "techniques": [
                {
                    "id": tid,
                    "name": TECHNIQUES.get(tid, tid),
                    "rule_count": technique_counts[tid],
                    "known": tid in TECHNIQUES,
                }
                for tid in sorted(technique_counts)
            ],
            "summary": report,
        }

    # ───────── Live event stream (Server-Sent Events) ─────────

    @app.get(
        "/v1/events/stream",
        dependencies=[Depends(require_api_key)],
        tags=["admin"],
    )
    async def stream_events(request: Request) -> StreamingResponse:
        import asyncio
        import json as _json

        queue: asyncio.Queue = asyncio.Queue(maxsize=512)

        async def handler(event: SecurityEvent) -> None:
            payload = {
                "id": event.id,
                "event_type": event.event_type,
                "source": event.source,
                "severity": event.severity.value,
                "timestamp": event.timestamp.isoformat(),
                "data": event.data,
            }
            try:
                queue.put_nowait(payload)
            except asyncio.QueueFull:
                # Slow client — drop the oldest item to stay under the cap.
                try:
                    queue.get_nowait()
                except Exception:
                    pass
                try:
                    queue.put_nowait(payload)
                except Exception:
                    pass

        engine.bus.subscribe_all(handler)

        async def gen():
            # Initial comment lets EventSource clients confirm the connection.
            yield ": connected\n\n"
            try:
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        item = await asyncio.wait_for(queue.get(), timeout=15.0)
                    except asyncio.TimeoutError:
                        # Heartbeat to keep intermediaries from closing the conn.
                        yield ": keep-alive\n\n"
                        continue
                    yield f"event: {item['event_type']}\n"
                    yield f"data: {_json.dumps(item, default=str)}\n\n"
            finally:
                engine.bus.unsubscribe_all(handler)

        return StreamingResponse(
            gen(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-store",
                "X-Accel-Buffering": "no",  # disable nginx buffering if any
                "Connection": "keep-alive",
            },
        )

    def _normalise_incident(r: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": r.get("id"),
            "status": r.get("status", "open"),
            "risk_score": r.get("risk_score", 0),
            "source": r.get("source", ""),
            "first_seen": r.get("first_seen"),
            "last_seen": r.get("last_seen"),
            "notes": r.get("notes", ""),
            "severity": _score_to_severity(r.get("risk_score", 0)),
        }

    def _persistence():
        return next(
            (p for p in engine.active_plugins if p.name == "persistence"), None
        )

    async def _audit(actor: str, action: str, path: str, details: dict[str, Any]) -> None:
        """Best-effort audit log write — never blocks a request on failure."""
        p = _persistence()
        if p is None:
            logger.info("audit[no-persist]: actor=%s action=%s path=%s details=%s",
                        actor, action, path, details)
            return
        try:
            await p.storage.record_audit(actor, action, path, details)
        except Exception as e:
            logger.warning("audit write failed: %s", e)

    @app.get(
        "/v1/incidents",
        dependencies=[Depends(require_api_key)],
        tags=["incidents"],
    )
    async def list_incidents(
        status: str | None = "open",
        q: str | None = None,
        min_score: int | None = None,
        since: str | None = None,
        limit: int = 50,
        offset: int = 0,
        format: str = "json",
        credentials: HTTPAuthorizationCredentials | None = Depends(_security),
    ) -> Any:
        # Clamp pagination to safe bounds
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        # Treat sentinel values as "unset"
        status_arg = None if status in ("", "any", "all") else status

        persistence = _persistence()
        if persistence is None:
            return {"items": [], "total": 0, "limit": limit, "offset": offset}
        try:
            rows = await persistence.storage.list_incidents(
                status=status_arg,
                q=q or None,
                min_score=min_score,
                since=since,
                limit=limit,
                offset=offset,
            )
            total = await persistence.storage.count_incidents(
                status=status_arg,
                q=q or None,
                min_score=min_score,
                since=since,
            )
        except Exception as e:
            logger.warning("list_incidents: persistence query failed: %s", e)
            return {"items": [], "total": 0, "limit": limit, "offset": offset}

        items = [_normalise_incident(r) for r in rows]
        if format == "csv":
            text = _rows_to_csv(
                items,
                ["id", "status", "severity", "risk_score", "source",
                 "first_seen", "last_seen", "notes"],
            )
            await _audit(
                actor=_actor_from(credentials),
                action="export.incidents_csv",
                path="/v1/incidents",
                details={
                    "status": status_arg,
                    "q": q,
                    "min_score": min_score,
                    "since": since,
                    "row_count": len(items),
                    "total_matching": total,
                },
            )
            return _csv_response(text, "incidents.csv")
        return {
            "items": items,
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    @app.get(
        "/v1/incidents/{incident_id}",
        dependencies=[Depends(require_api_key)],
        tags=["incidents"],
    )
    async def get_incident_detail(incident_id: str) -> dict[str, Any]:
        persistence = _persistence()
        if persistence is None:
            raise HTTPException(status_code=503, detail="Persistence not enabled")
        row = await persistence.storage.get_incident(incident_id)
        if not row:
            raise HTTPException(status_code=404, detail="Incident not found")

        import json as _json
        try:
            inc_data = _json.loads(row.get("data_json") or "{}")
        except Exception:
            inc_data = {}

        # Trigger event (if known)
        trigger_event = None
        trig_id = inc_data.get("trigger_event")
        if trig_id:
            ev = await persistence.storage.get_event(trig_id)
            if ev:
                trigger_event = _normalise_event_row(ev)

        # Related events: same source, within ±10 min of last_seen
        related: list[dict[str, Any]] = []
        src = row.get("source")
        if src and row.get("last_seen"):
            try:
                from datetime import datetime, timedelta
                ts = datetime.fromisoformat(row["last_seen"])
                window = timedelta(minutes=10)
                rows = await persistence.storage.find_events(
                    source=src,
                    since=(ts - window).isoformat(),
                    until=(ts + window).isoformat(),
                    limit=50,
                )
                related = [
                    _normalise_event_row(r) for r in rows
                    if r.get("id") != trig_id
                ]
            except Exception as e:
                logger.warning("related events lookup failed: %s", e)

        # Sigma matches & responses fired in the same window (best-effort,
        # sourced from the in-memory bus log so tests work without persistence)
        bus_recent = engine.bus.get_recent_events(n=500)
        sigma_matches = [
            {
                "rule": e.data.get("rule_title") or e.data.get("rule_id"),
                "rule_id": e.data.get("rule_id"),
                "tactics": e.data.get("tactics", []),
                "techniques": e.data.get("techniques", []),
                "severity": e.severity.value,
                "timestamp": e.timestamp.isoformat(),
            }
            for e in bus_recent
            if e.event_type == "threat.sigma_match"
            and (e.data.get("source") == src or src in (e.data.get("raw") or ""))
        ][:20]
        responses_fired = [
            {
                "action": e.data.get("action"),
                "target": e.data.get("target"),
                "dry_run": e.data.get("dry_run", True),
                "timestamp": e.timestamp.isoformat(),
            }
            for e in bus_recent
            if e.event_type == "response.executed"
            and e.data.get("incident_id") == incident_id
        ][:20]

        return {
            "incident": _normalise_incident(row),
            "data": inc_data,
            "trigger_event": trigger_event,
            "related_events": related,
            "sigma_matches": sigma_matches,
            "responses_fired": responses_fired,
        }

    @app.post(
        "/v1/incidents/{incident_id}/resolve",
        response_model=SimpleResponse,
        dependencies=[Depends(require_api_key)],
        tags=["incidents"],
    )
    async def resolve_incident(
        incident_id: str, req: ResolveIncidentRequest
    ) -> SimpleResponse:
        event = SecurityEvent(
            event_type="incident.resolved",
            source="api",
            data={
                "incident_id": incident_id,
                "resolution": req.resolution,
                "notes": req.notes,
            },
            severity=Severity.INFO,
        )
        await engine.ingest(event)
        return SimpleResponse(status="resolved", event_id=event.id)

    @app.post(
        "/v1/simulate",
        response_model=SimpleResponse,
        dependencies=[Depends(require_api_key)],
        tags=["debug"],
    )
    async def simulate(req: IngestEventRequest) -> SimpleResponse:
        """Alias of /v1/events — kept separate so it can be disabled in prod."""
        if os.environ.get("DEFENDER_DISABLE_SIMULATE") == "1":
            raise HTTPException(status_code=403, detail="Simulate disabled")
        return await ingest_event(req)

    return app
