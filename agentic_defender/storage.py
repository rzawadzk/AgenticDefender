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

    # ── Dead-letter queue ──────────────────────────────────────────

    @abstractmethod
    async def save_dlq(self, entry: Any) -> None:
        """Persist a DLQEntry (see agentic_defender.dlq)."""

    @abstractmethod
    async def list_dlq(
        self, status: str | None = None, limit: int = 100
    ) -> list[dict[str, Any]]: ...

    @abstractmethod
    async def get_dlq(self, entry_id: str) -> dict[str, Any] | None: ...

    @abstractmethod
    async def update_dlq_status(self, entry_id: str, status: str) -> None: ...

    @abstractmethod
    async def count_dlq(self, status: str | None = None) -> int: ...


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

CREATE TABLE IF NOT EXISTS dlq (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    handler TEXT NOT NULL,
    event_json TEXT NOT NULL,
    exc_type TEXT NOT NULL,
    exc_message TEXT NOT NULL,
    traceback TEXT DEFAULT '',
    attempts INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'pending'
);
CREATE INDEX IF NOT EXISTS idx_dlq_status ON dlq(status);
CREATE INDEX IF NOT EXISTS idx_dlq_created ON dlq(created_at);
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

    # ── Dead-letter queue ──────────────────────────────────────────

    async def save_dlq(self, entry: Any) -> None:
        db = self._require()
        row = entry.to_row() if hasattr(entry, "to_row") else dict(entry)
        await db.execute(
            "INSERT INTO dlq "
            "(id, created_at, handler, event_json, exc_type, exc_message, "
            " traceback, attempts, status) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                row["id"],
                row["created_at"],
                row["handler"],
                row["event_json"],
                row["exc_type"],
                row["exc_message"],
                row.get("traceback", ""),
                int(row.get("attempts", 1)),
                row.get("status", "pending"),
            ),
        )
        await db.commit()

    async def list_dlq(
        self, status: str | None = None, limit: int = 100
    ) -> list[dict[str, Any]]:
        db = self._require()
        sql = "SELECT * FROM dlq"
        params: list[Any] = []
        if status:
            sql += " WHERE status = ?"
            params.append(status)
        sql += " ORDER BY created_at DESC LIMIT ?"
        params.append(int(limit))
        cursor = await db.execute(sql, params)
        rows = await cursor.fetchall()
        await cursor.close()
        return [self._dlq_row_to_api(dict(r)) for r in rows]

    async def get_dlq(self, entry_id: str) -> dict[str, Any] | None:
        db = self._require()
        cursor = await db.execute("SELECT * FROM dlq WHERE id = ?", (entry_id,))
        row = await cursor.fetchone()
        await cursor.close()
        return self._dlq_row_to_api(dict(row)) if row else None

    async def update_dlq_status(self, entry_id: str, status: str) -> None:
        db = self._require()
        await db.execute(
            "UPDATE dlq SET status = ? WHERE id = ?", (status, entry_id)
        )
        await db.commit()

    async def count_dlq(self, status: str | None = None) -> int:
        db = self._require()
        if status:
            cursor = await db.execute(
                "SELECT COUNT(*) FROM dlq WHERE status = ?", (status,)
            )
        else:
            cursor = await db.execute("SELECT COUNT(*) FROM dlq")
        row = await cursor.fetchone()
        await cursor.close()
        return int(row[0]) if row else 0

    @staticmethod
    def _dlq_row_to_api(r: dict[str, Any]) -> dict[str, Any]:
        """Deserialise event_json → event, keep shape identical to InMemoryDLQ."""
        try:
            event = json.loads(r.get("event_json") or "{}")
        except Exception:
            event = {}
        return {
            "id": r.get("id"),
            "created_at": r.get("created_at"),
            "handler": r.get("handler"),
            "event": event,
            "exc_type": r.get("exc_type"),
            "exc_message": r.get("exc_message"),
            "traceback": r.get("traceback", ""),
            "attempts": r.get("attempts", 1),
            "status": r.get("status", "pending"),
        }
