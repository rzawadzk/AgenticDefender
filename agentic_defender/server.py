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
  - GET  /v1/dlq             list failed handler invocations
  - POST /v1/dlq/{id}/replay re-dispatch a DLQ event
  - POST /v1/dlq/{id}/discard mark a DLQ entry as won't-fix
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
from .security import RateLimitMiddleware, SecurityHeadersMiddleware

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

    app = FastAPI(
        title="AgenticDefender",
        description="Autonomous AI security defender — HTTP control plane",
        version="0.1.0",
        lifespan=lifespan,
    )

    # Middleware is applied in reverse order of add_middleware calls; outermost
    # last. We want security headers on every response (including static + 429s),
    # so add it last.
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

    # ───────── Dead-letter queue ─────────

    def _dlq_source():
        """Prefer the durable (Storage) DLQ; fall back to the in-memory one."""
        p = _persistence()
        if p is not None:
            return p.storage
        # Bus's in-memory DLQ (attached by the persistence plugin, or None)
        return getattr(engine.bus, "_dlq_sink", None)

    @app.get(
        "/v1/dlq",
        dependencies=[Depends(require_api_key)],
        tags=["admin"],
    )
    async def list_dlq(
        status: str | None = None, limit: int = 100
    ) -> dict[str, Any]:
        limit = max(1, min(int(limit), 500))
        src = _dlq_source()
        if src is None:
            return {"items": [], "total": 0}
        try:
            items = await src.list_dlq(status=status, limit=limit)
            total = await src.count_dlq(status=status)
        except Exception as e:
            logger.warning("list_dlq failed: %s", e)
            return {"items": [], "total": 0}
        return {"items": items, "total": total}

    @app.get(
        "/v1/dlq/{entry_id}",
        dependencies=[Depends(require_api_key)],
        tags=["admin"],
    )
    async def get_dlq_entry(entry_id: str) -> dict[str, Any]:
        src = _dlq_source()
        if src is None:
            raise HTTPException(status_code=503, detail="DLQ not available")
        row = await src.get_dlq(entry_id)
        if not row:
            raise HTTPException(status_code=404, detail="DLQ entry not found")
        return row

    @app.post(
        "/v1/dlq/{entry_id}/replay",
        dependencies=[Depends(require_api_key)],
        tags=["admin"],
    )
    async def replay_dlq_entry(entry_id: str) -> dict[str, Any]:
        """Re-publish the original event so handlers get another shot.

        Note: we can't target a single failed handler — the bus fans the
        event to all subscribers on replay. That's usually what you want
        (the downstream that was broken is now fixed), but it does mean
        handlers that already succeeded the first time will run again.
        """
        src = _dlq_source()
        if src is None:
            raise HTTPException(status_code=503, detail="DLQ not available")
        row = await src.get_dlq(entry_id)
        if not row:
            raise HTTPException(status_code=404, detail="DLQ entry not found")
        if row.get("status") != "pending":
            raise HTTPException(
                status_code=409,
                detail=f"Entry is {row.get('status')}, not pending",
            )

        from .dlq import DLQEntry

        try:
            event = DLQEntry.event_from_dict(row["event"])
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"Malformed event: {e}")

        await engine.ingest(event)
        await src.update_dlq_status(entry_id, "replayed")
        return {"status": "replayed", "entry_id": entry_id, "event_id": event.id}

    @app.post(
        "/v1/dlq/{entry_id}/discard",
        dependencies=[Depends(require_api_key)],
        tags=["admin"],
    )
    async def discard_dlq_entry(entry_id: str) -> dict[str, Any]:
        src = _dlq_source()
        if src is None:
            raise HTTPException(status_code=503, detail="DLQ not available")
        row = await src.get_dlq(entry_id)
        if not row:
            raise HTTPException(status_code=404, detail="DLQ entry not found")
        await src.update_dlq_status(entry_id, "discarded")
        return {"status": "discarded", "entry_id": entry_id}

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
