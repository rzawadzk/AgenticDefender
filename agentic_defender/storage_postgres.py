"""Postgres storage backend — production-grade alternative to SQLite.

Uses asyncpg with a connection pool so multiple engine replicas can read &
write concurrently. Schema mirrors ``storage.SQLiteStorage`` exactly so
switching backends is a drop-in config change.

Enable via env:

    STORAGE_BACKEND=postgres
    POSTGRES_DSN=postgresql://user:pass@host:5432/defender

Or from the persistence plugin config:

    plugins:
      persistence:
        backend: postgres
        dsn: postgresql://...
        pool_min_size: 2
        pool_max_size: 10
"""

from __future__ import annotations

import json
import logging
from typing import Any

try:
    import asyncpg  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover — soft dependency
    asyncpg = None  # type: ignore[assignment]

from .event_bus import SecurityEvent
from .storage import Storage

logger = logging.getLogger(__name__)


_SCHEMA = [
    """
    CREATE TABLE IF NOT EXISTS events (
        id TEXT PRIMARY KEY,
        event_type TEXT NOT NULL,
        source TEXT NOT NULL,
        severity TEXT NOT NULL,
        timestamp TIMESTAMPTZ NOT NULL,
        data_json JSONB NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type)",
    "CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity)",
    "CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp)",
    "CREATE INDEX IF NOT EXISTS idx_events_source ON events(source)",
    """
    CREATE TABLE IF NOT EXISTS incidents (
        id TEXT PRIMARY KEY,
        status TEXT NOT NULL DEFAULT 'open',
        risk_score INTEGER NOT NULL DEFAULT 0,
        source TEXT,
        first_seen TIMESTAMPTZ NOT NULL,
        last_seen TIMESTAMPTZ NOT NULL,
        notes TEXT DEFAULT '',
        data_json JSONB NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status)",
    "CREATE INDEX IF NOT EXISTS idx_incidents_score ON incidents(risk_score)",
    "CREATE INDEX IF NOT EXISTS idx_incidents_last_seen ON incidents(last_seen)",
]


def _row_to_dict(row: Any) -> dict[str, Any]:
    """Normalise asyncpg.Record → dict with ISO-8601 strings for timestamps.

    The rest of the application (routes, CSV export, UI) expects timestamp
    columns as strings; we convert here so callers don't need to care which
    backend produced the row.
    """
    d = dict(row)
    for k in ("timestamp", "first_seen", "last_seen"):
        v = d.get(k)
        if v is not None and not isinstance(v, str):
            d[k] = v.isoformat()
    # asyncpg returns JSONB as Python objects; re-serialise so downstream
    # callers that expect the raw JSON string (matching SQLite behaviour)
    # still work.
    if isinstance(d.get("data_json"), (dict, list)):
        d["data_json"] = json.dumps(d["data_json"], default=str)
    return d


class PostgresStorage(Storage):
    """asyncpg-backed storage for HA deployments.

    Connection pooling is sized via ``pool_min_size`` / ``pool_max_size``.
    Defaults (2 / 10) are tuned for a single FastAPI process; raise the
    max if you run many concurrent SSE streams.
    """

    def __init__(
        self,
        dsn: str,
        pool_min_size: int = 2,
        pool_max_size: int = 10,
    ) -> None:
        if asyncpg is None:
            raise RuntimeError(
                "asyncpg is not installed. Add 'asyncpg>=0.29' to requirements "
                "or pip install asyncpg."
            )
        self.dsn = dsn
        self._pool_min = pool_min_size
        self._pool_max = pool_max_size
        self._pool: asyncpg.Pool | None = None

    # ── lifecycle ──────────────────────────────────────────────────

    async def connect(self) -> None:
        self._pool = await asyncpg.create_pool(
            self.dsn,
            min_size=self._pool_min,
            max_size=self._pool_max,
            command_timeout=30,
        )
        async with self._pool.acquire() as con:
            for stmt in _SCHEMA:
                await con.execute(stmt)
        logger.info(
            "Postgres storage ready (pool=%d-%d)",
            self._pool_min,
            self._pool_max,
        )

    async def close(self) -> None:
        if self._pool:
            await self._pool.close()
            self._pool = None

    def _require(self) -> Any:
        if not self._pool:
            raise RuntimeError("PostgresStorage.connect() not called")
        return self._pool

    # ── writes ─────────────────────────────────────────────────────

    async def save_event(self, event: SecurityEvent) -> None:
        pool = self._require()
        async with pool.acquire() as con:
            await con.execute(
                """
                INSERT INTO events (id, event_type, source, severity, timestamp, data_json)
                VALUES ($1, $2, $3, $4, $5, $6::jsonb)
                ON CONFLICT (id) DO UPDATE SET
                    event_type = EXCLUDED.event_type,
                    source = EXCLUDED.source,
                    severity = EXCLUDED.severity,
                    timestamp = EXCLUDED.timestamp,
                    data_json = EXCLUDED.data_json
                """,
                event.id,
                event.event_type,
                event.source,
                event.severity.value,
                event.timestamp,
                json.dumps(event.data, default=str),
            )

    async def save_incident(self, incident_id: str, data: dict[str, Any]) -> None:
        pool = self._require()
        from datetime import datetime

        def _ts(v: Any) -> datetime:
            if isinstance(v, datetime):
                return v
            return datetime.fromisoformat(v)

        last_seen = _ts(data.get("last_seen") or data.get("first_seen"))
        first_seen = _ts(data.get("first_seen") or data.get("last_seen"))

        async with pool.acquire() as con:
            await con.execute(
                """
                INSERT INTO incidents
                    (id, status, risk_score, source, first_seen, last_seen, data_json)
                VALUES ($1, 'open', $2, $3, $4, $5, $6::jsonb)
                ON CONFLICT (id) DO UPDATE SET
                    risk_score = GREATEST(EXCLUDED.risk_score, incidents.risk_score),
                    last_seen = EXCLUDED.last_seen,
                    data_json = EXCLUDED.data_json
                """,
                incident_id,
                int(data.get("risk_score", 0)),
                data.get("source", ""),
                first_seen,
                last_seen,
                json.dumps(data, default=str),
            )

    async def update_incident_status(
        self, incident_id: str, status: str, notes: str = ""
    ) -> None:
        pool = self._require()
        async with pool.acquire() as con:
            await con.execute(
                "UPDATE incidents SET status = $1, notes = $2 WHERE id = $3",
                status,
                notes,
                incident_id,
            )

    # ── incident queries ───────────────────────────────────────────

    @staticmethod
    def _incident_where(
        status: str | None,
        q: str | None,
        min_score: int | None,
        since: str | None,
        start_index: int = 1,
    ) -> tuple[str, list[Any], int]:
        """Build a parametrised WHERE clause. Returns (sql, params, next_idx)."""
        clauses: list[str] = []
        params: list[Any] = []
        i = start_index
        if status:
            clauses.append(f"status = ${i}")
            params.append(status)
            i += 1
        if q:
            like = f"%{q}%"
            clauses.append(
                f"(id ILIKE ${i} OR source ILIKE ${i + 1} OR notes ILIKE ${i + 2})"
            )
            params.extend([like, like, like])
            i += 3
        if min_score is not None:
            clauses.append(f"risk_score >= ${i}")
            params.append(int(min_score))
            i += 1
        if since:
            from datetime import datetime

            since_ts = since if not isinstance(since, str) else datetime.fromisoformat(since)
            clauses.append(f"last_seen >= ${i}")
            params.append(since_ts)
            i += 1
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        return where, params, i

    async def list_incidents(
        self,
        status: str | None = None,
        q: str | None = None,
        min_score: int | None = None,
        since: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        pool = self._require()
        where, params, i = self._incident_where(status, q, min_score, since)
        sql = (
            f"SELECT * FROM incidents{where} "
            f"ORDER BY last_seen DESC LIMIT ${i} OFFSET ${i + 1}"
        )
        params.extend([int(limit), int(offset)])
        async with pool.acquire() as con:
            rows = await con.fetch(sql, *params)
        return [_row_to_dict(r) for r in rows]

    async def count_incidents(
        self,
        status: str | None = None,
        q: str | None = None,
        min_score: int | None = None,
        since: str | None = None,
    ) -> int:
        pool = self._require()
        where, params, _ = self._incident_where(status, q, min_score, since)
        async with pool.acquire() as con:
            row = await con.fetchrow(
                f"SELECT COUNT(*) AS n FROM incidents{where}", *params
            )
        return int(row["n"]) if row else 0

    async def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        pool = self._require()
        async with pool.acquire() as con:
            row = await con.fetchrow(
                "SELECT * FROM incidents WHERE id = $1", incident_id
            )
        return _row_to_dict(row) if row else None

    # ── event queries ──────────────────────────────────────────────

    async def get_event(self, event_id: str) -> dict[str, Any] | None:
        pool = self._require()
        async with pool.acquire() as con:
            row = await con.fetchrow("SELECT * FROM events WHERE id = $1", event_id)
        return _row_to_dict(row) if row else None

    async def find_events(
        self,
        source: str | None = None,
        since: str | None = None,
        until: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        pool = self._require()
        from datetime import datetime

        clauses: list[str] = []
        params: list[Any] = []
        i = 1
        if source:
            clauses.append(f"source = ${i}")
            params.append(source)
            i += 1
        if since:
            clauses.append(f"timestamp >= ${i}")
            params.append(since if not isinstance(since, str) else datetime.fromisoformat(since))
            i += 1
        if until:
            clauses.append(f"timestamp <= ${i}")
            params.append(until if not isinstance(until, str) else datetime.fromisoformat(until))
            i += 1
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = f"SELECT * FROM events{where} ORDER BY timestamp DESC LIMIT ${i}"
        params.append(int(limit))
        async with pool.acquire() as con:
            rows = await con.fetch(sql, *params)
        return [_row_to_dict(r) for r in rows]

    async def count_events(self) -> int:
        pool = self._require()
        async with pool.acquire() as con:
            row = await con.fetchrow("SELECT COUNT(*) AS n FROM events")
        return int(row["n"]) if row else 0
