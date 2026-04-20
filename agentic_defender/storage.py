"""Pluggable storage backend for events and incidents.

Default: SQLite via aiosqlite (zero-config, file-based).
Postgres: drop-in — override `Storage` and point `STORAGE_BACKEND` at the subclass.

Schema is intentionally minimal & portable (works on SQLite and Postgres without
dialect-specific features).
"""

from __future__ import annotations

import json
import logging
from abc import ABC, abstractmethod
from typing import Any

import aiosqlite

from .event_bus import SecurityEvent, Severity

logger = logging.getLogger(__name__)


# ──────────────────────────────── Interface ────────────────────────────────

class Storage(ABC):
    @abstractmethod
    async def connect(self) -> None: ...

    @abstractmethod
    async def close(self) -> None: ...

    @abstractmethod
    async def save_event(self, event: SecurityEvent) -> None: ...

    @abstractmethod
    async def save_incident(self, incident_id: str, data: dict[str, Any]) -> None: ...

    @abstractmethod
    async def update_incident_status(self, incident_id: str, status: str, notes: str = "") -> None: ...

    @abstractmethod
    async def list_incidents(
        self,
        status: str | None = None,
        q: str | None = None,
        min_score: int | None = None,
        since: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]: ...

    @abstractmethod
    async def count_incidents(
        self,
        status: str | None = None,
        q: str | None = None,
        min_score: int | None = None,
        since: str | None = None,
    ) -> int: ...

    @abstractmethod
    async def get_incident(self, incident_id: str) -> dict[str, Any] | None: ...

    @abstractmethod
    async def get_event(self, event_id: str) -> dict[str, Any] | None: ...

    @abstractmethod
    async def find_events(
        self,
        source: str | None = None,
        since: str | None = None,
        until: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]: ...

    @abstractmethod
    async def count_events(self) -> int: ...

    @abstractmethod
    async def record_audit(
        self,
        actor: str,
        action: str,
        path: str,
        details: dict[str, Any] | None = None,
    ) -> None: ...

    @abstractmethod
    async def list_audit(
        self, action: str | None = None, limit: int = 100
    ) -> list[dict[str, Any]]: ...


# ──────────────────────────────── SQLite impl ────────────────────────────────

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    source TEXT NOT NULL,
    severity TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    data_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);
CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    path TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_log(action);

CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    status TEXT NOT NULL DEFAULT 'open',
    risk_score INTEGER NOT NULL DEFAULT 0,
    source TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    notes TEXT DEFAULT '',
    data_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);
CREATE INDEX IF NOT EXISTS idx_incidents_score ON incidents(risk_score);
"""


class SQLiteStorage(Storage):
    """File-backed SQLite store — good for single-node / dev / small prod."""

    def __init__(self, path: str = "defender.db") -> None:
        self.path = path
        self._db: aiosqlite.Connection | None = None

    async def connect(self) -> None:
        self._db = await aiosqlite.connect(self.path)
        self._db.row_factory = aiosqlite.Row
        # Execute multi-statement DDL
        for stmt in _SCHEMA.split(";"):
            if stmt.strip():
                await self._db.execute(stmt)
        await self._db.commit()
        logger.info("SQLite storage ready at %s", self.path)

    async def close(self) -> None:
        if self._db:
            await self._db.close()
            self._db = None

    def _require(self) -> aiosqlite.Connection:
        if not self._db:
            raise RuntimeError("Storage.connect() not called")
        return self._db

    async def save_event(self, event: SecurityEvent) -> None:
        db = self._require()
        await db.execute(
            "INSERT OR REPLACE INTO events (id, event_type, source, severity, timestamp, data_json) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                event.id,
                event.event_type,
                event.source,
                event.severity.value,
                event.timestamp.isoformat(),
                json.dumps(event.data, default=str),
            ),
        )
        await db.commit()

    async def save_incident(self, incident_id: str, data: dict[str, Any]) -> None:
        db = self._require()
        now = data.get("last_seen") or data.get("first_seen")
        await db.execute(
            "INSERT INTO incidents (id, status, risk_score, source, first_seen, last_seen, data_json) "
            "VALUES (?, 'open', ?, ?, ?, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET "
            "  risk_score=MAX(excluded.risk_score, incidents.risk_score), "
            "  last_seen=excluded.last_seen, "
            "  data_json=excluded.data_json",
            (
                incident_id,
                int(data.get("risk_score", 0)),
                data.get("source", ""),
                data.get("first_seen", now),
                now,
                json.dumps(data, default=str),
            ),
        )
        await db.commit()

    async def update_incident_status(self, incident_id: str, status: str, notes: str = "") -> None:
        db = self._require()
        await db.execute(
            "UPDATE incidents SET status = ?, notes = ? WHERE id = ?",
            (status, notes, incident_id),
        )
        await db.commit()

    # ── Incident queries (filter + pagination) ─────────────────────────

    @staticmethod
    def _incident_where(
        status: str | None,
        q: str | None,
        min_score: int | None,
        since: str | None,
    ) -> tuple[str, list[Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if status:
            clauses.append("status = ?")
            params.append(status)
        if q:
            like = f"%{q}%"
            clauses.append("(id LIKE ? OR source LIKE ? OR notes LIKE ?)")
            params.extend([like, like, like])
        if min_score is not None:
            clauses.append("risk_score >= ?")
            params.append(int(min_score))
        if since:
            clauses.append("last_seen >= ?")
            params.append(since)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        return where, params

    async def list_incidents(
        self,
        status: str | None = None,
        q: str | None = None,
        min_score: int | None = None,
        since: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        db = self._require()
        where, params = self._incident_where(status, q, min_score, since)
        sql = (
            f"SELECT * FROM incidents{where} "
            "ORDER BY last_seen DESC LIMIT ? OFFSET ?"
        )
        cursor = await db.execute(sql, (*params, int(limit), int(offset)))
        rows = await cursor.fetchall()
        await cursor.close()
        return [dict(r) for r in rows]

    async def count_incidents(
        self,
        status: str | None = None,
        q: str | None = None,
        min_score: int | None = None,
        since: str | None = None,
    ) -> int:
        db = self._require()
        where, params = self._incident_where(status, q, min_score, since)
        cursor = await db.execute(f"SELECT COUNT(*) FROM incidents{where}", params)
        row = await cursor.fetchone()
        await cursor.close()
        return int(row[0]) if row else 0

    async def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        db = self._require()
        cursor = await db.execute(
            "SELECT * FROM incidents WHERE id = ?", (incident_id,)
        )
        row = await cursor.fetchone()
        await cursor.close()
        return dict(row) if row else None

    async def get_event(self, event_id: str) -> dict[str, Any] | None:
        db = self._require()
        cursor = await db.execute("SELECT * FROM events WHERE id = ?", (event_id,))
        row = await cursor.fetchone()
        await cursor.close()
        return dict(row) if row else None

    async def find_events(
        self,
        source: str | None = None,
        since: str | None = None,
        until: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        db = self._require()
        clauses: list[str] = []
        params: list[Any] = []
        if source:
            clauses.append("source = ?")
            params.append(source)
        if since:
            clauses.append("timestamp >= ?")
            params.append(since)
        if until:
            clauses.append("timestamp <= ?")
            params.append(until)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = f"SELECT * FROM events{where} ORDER BY timestamp DESC LIMIT ?"
        cursor = await db.execute(sql, (*params, int(limit)))
        rows = await cursor.fetchall()
        await cursor.close()
        return [dict(r) for r in rows]

    async def count_events(self) -> int:
        db = self._require()
        cursor = await db.execute("SELECT COUNT(*) FROM events")
        row = await cursor.fetchone()
        await cursor.close()
        return int(row[0]) if row else 0

    # ── Audit log ──────────────────────────────────────────────────────

    async def record_audit(
        self,
        actor: str,
        action: str,
        path: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        from datetime import datetime, timezone
        db = self._require()
        await db.execute(
            "INSERT INTO audit_log (timestamp, actor, action, path, details_json) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                datetime.now(timezone.utc).isoformat(),
                actor[:200],
                action[:100],
                path[:500],
                json.dumps(details or {}, default=str),
            ),
        )
        await db.commit()

    async def list_audit(
        self, action: str | None = None, limit: int = 100
    ) -> list[dict[str, Any]]:
        db = self._require()
        if action:
            cursor = await db.execute(
                "SELECT * FROM audit_log WHERE action = ? "
                "ORDER BY timestamp DESC LIMIT ?",
                (action, int(limit)),
            )
        else:
            cursor = await db.execute(
                "SELECT * FROM audit_log ORDER BY timestamp DESC LIMIT ?",
                (int(limit),),
            )
        rows = await cursor.fetchall()
        await cursor.close()
        return [dict(r) for r in rows]
