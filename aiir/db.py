"""SQLite storage. One file, no server, safe for a single-node deployment."""

from __future__ import annotations

import json
import secrets
import sqlite3
import threading
from datetime import datetime, timezone
from typing import Any, Iterable

from .models import Event, ParsedBatch

SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    ingest_token TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    session_key TEXT NOT NULL,
    source TEXT NOT NULL,
    title TEXT,
    user TEXT,
    started_at TEXT,
    ended_at TEXT,
    event_count INTEGER NOT NULL DEFAULT 0,
    analyzed_at TEXT,
    UNIQUE (project_id, session_key)
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    ts TEXT NOT NULL,
    kind TEXT NOT NULL,
    source TEXT NOT NULL,
    actor TEXT NOT NULL,
    agent TEXT,
    name TEXT,
    text TEXT,
    data TEXT NOT NULL DEFAULT '{}',
    trace_id TEXT,
    span_id TEXT,
    parent_span_id TEXT,
    ref TEXT,
    UNIQUE (session_id, ref)
);
CREATE INDEX IF NOT EXISTS idx_events_session_ts ON events(session_id, ts);
CREATE INDEX IF NOT EXISTS idx_events_project_kind ON events(project_id, kind);
CREATE TABLE IF NOT EXISTS decisions (
    id INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    event_id INTEGER REFERENCES events(id) ON DELETE SET NULL,
    ts TEXT,
    actor TEXT NOT NULL,
    agent TEXT,
    summary TEXT NOT NULL,
    rationale TEXT,
    alternatives TEXT NOT NULL DEFAULT '[]',
    assumptions TEXT NOT NULL DEFAULT '[]',
    category TEXT,
    risk TEXT NOT NULL DEFAULT 'low',
    artifacts TEXT NOT NULL DEFAULT '[]',
    evidence_event_ids TEXT NOT NULL DEFAULT '[]',
    origin TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_decisions_session ON decisions(session_id);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    event_id INTEGER REFERENCES events(id) ON DELETE SET NULL,
    detector TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT,
    created_at TEXT NOT NULL,
    UNIQUE (event_id, detector)
);
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    mode TEXT,
    report TEXT,
    error TEXT,
    created_at TEXT NOT NULL,
    finished_at TEXT
);
CREATE TABLE IF NOT EXISTS incident_log (
    id INTEGER PRIMARY KEY,
    incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    ts TEXT NOT NULL,
    kind TEXT NOT NULL,
    text TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_incident_log ON incident_log(incident_id, id);
"""


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _row(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    out = dict(row)
    for key in ("data", "alternatives", "assumptions", "artifacts", "evidence_event_ids", "report"):
        if key in out and isinstance(out[key], str):
            try:
                out[key] = json.loads(out[key])
            except json.JSONDecodeError:
                pass
    return out


class Store:
    """Thin data-access layer. All SQL lives here."""

    def __init__(self, path: str) -> None:
        self.path = path
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        if path != ":memory:":
            self.conn.execute("PRAGMA journal_mode = WAL")
        self.conn.executescript(SCHEMA)

    # ---- helpers -------------------------------------------------------
    def _all(self, sql: str, params: Iterable[Any] = ()) -> list[dict[str, Any]]:
        with self._lock:
            return [_row(r) for r in self.conn.execute(sql, tuple(params)).fetchall()]  # type: ignore[misc]

    def _one(self, sql: str, params: Iterable[Any] = ()) -> dict[str, Any] | None:
        with self._lock:
            return _row(self.conn.execute(sql, tuple(params)).fetchone())

    def _exec(self, sql: str, params: Iterable[Any] = ()) -> int:
        with self._lock:
            cur = self.conn.execute(sql, tuple(params))
            self.conn.commit()
            return int(cur.lastrowid or 0)

    # ---- projects ------------------------------------------------------
    def create_project(self, name: str) -> dict[str, Any]:
        token = "aiir_" + secrets.token_urlsafe(24)
        pid = self._exec(
            "INSERT INTO projects (name, ingest_token, created_at) VALUES (?, ?, ?)",
            (name, token, utcnow()),
        )
        return self.get_project(pid)  # type: ignore[return-value]

    def get_project(self, project_id: int) -> dict[str, Any] | None:
        return self._one("SELECT * FROM projects WHERE id = ?", (project_id,))

    def project_by_token(self, token: str) -> dict[str, Any] | None:
        return self._one("SELECT * FROM projects WHERE ingest_token = ?", (token,))

    def project_by_name(self, name: str) -> dict[str, Any] | None:
        return self._one("SELECT * FROM projects WHERE name = ? ORDER BY id LIMIT 1", (name,))

    def list_projects(self) -> list[dict[str, Any]]:
        return self._all(
            """SELECT p.*,
                      (SELECT COUNT(*) FROM sessions s WHERE s.project_id = p.id) AS session_count,
                      (SELECT COUNT(*) FROM incidents i WHERE i.project_id = p.id) AS incident_count,
                      (SELECT COUNT(*) FROM findings f WHERE f.project_id = p.id) AS finding_count
               FROM projects p ORDER BY p.id DESC"""
        )

    def delete_project(self, project_id: int) -> None:
        self._exec("DELETE FROM projects WHERE id = ?", (project_id,))

    # ---- ingestion -----------------------------------------------------
    def save_batch(self, project_id: int, batch: ParsedBatch) -> dict[str, int]:
        """Upsert sessions and insert events, skipping duplicates. Returns counts."""
        inserted = 0
        touched: set[int] = set()
        with self._lock:
            session_ids: dict[str, int] = {}
            for key, info in batch.sessions.items():
                self.conn.execute(
                    """INSERT INTO sessions (project_id, session_key, source, title, user)
                       VALUES (?, ?, ?, ?, ?)
                       ON CONFLICT (project_id, session_key) DO UPDATE SET
                         title = COALESCE(sessions.title, excluded.title),
                         user = COALESCE(sessions.user, excluded.user)""",
                    (project_id, key, info.source, info.title, info.user),
                )
                sid = self.conn.execute(
                    "SELECT id FROM sessions WHERE project_id = ? AND session_key = ?",
                    (project_id, key),
                ).fetchone()[0]
                session_ids[key] = sid
            for ev in batch.events:
                sid = session_ids[ev.session_key]
                cur = self.conn.execute(
                    """INSERT OR IGNORE INTO events
                       (project_id, session_id, ts, kind, source, actor, agent, name, text, data,
                        trace_id, span_id, parent_span_id, ref)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        project_id,
                        sid,
                        ev.ts,
                        ev.kind,
                        ev.source,
                        ev.actor,
                        ev.agent,
                        ev.name,
                        ev.text,
                        json.dumps(ev.data, default=str),
                        ev.trace_id,
                        ev.span_id,
                        ev.parent_span_id,
                        ev.ref,
                    ),
                )
                if cur.rowcount:
                    inserted += 1
                    touched.add(sid)
            for sid in touched:
                self.conn.execute(
                    """UPDATE sessions SET
                         started_at = (SELECT MIN(ts) FROM events WHERE session_id = ?),
                         ended_at = (SELECT MAX(ts) FROM events WHERE session_id = ?),
                         event_count = (SELECT COUNT(*) FROM events WHERE session_id = ?),
                         analyzed_at = NULL
                       WHERE id = ?""",
                    (sid, sid, sid, sid),
                )
            self.conn.commit()
        return {"sessions": len(batch.sessions), "events": inserted, "touched_sessions": len(touched)}

    # ---- sessions & events --------------------------------------------
    def list_sessions(self, project_id: int) -> list[dict[str, Any]]:
        return self._all(
            """SELECT s.*,
                      (SELECT COUNT(*) FROM findings f WHERE f.session_id = s.id) AS finding_count,
                      (SELECT COUNT(*) FROM decisions d WHERE d.session_id = s.id) AS decision_count
               FROM sessions s WHERE s.project_id = ? ORDER BY s.started_at DESC""",
            (project_id,),
        )

    def get_session(self, session_id: int) -> dict[str, Any] | None:
        return self._one("SELECT * FROM sessions WHERE id = ?", (session_id,))

    def sessions_needing_analysis(self, project_id: int) -> list[dict[str, Any]]:
        return self._all(
            "SELECT * FROM sessions WHERE project_id = ? AND analyzed_at IS NULL", (project_id,)
        )

    def reset_analysis(self, project_id: int) -> None:
        self._exec("UPDATE sessions SET analyzed_at = NULL WHERE project_id = ?", (project_id,))

    def mark_analyzed(self, session_id: int) -> None:
        self._exec("UPDATE sessions SET analyzed_at = ? WHERE id = ?", (utcnow(), session_id))

    def events_for_session(self, session_id: int) -> list[dict[str, Any]]:
        return self._all("SELECT * FROM events WHERE session_id = ? ORDER BY ts, id", (session_id,))

    def get_event(self, event_id: int) -> dict[str, Any] | None:
        return self._one("SELECT * FROM events WHERE id = ?", (event_id,))

    def search_events(
        self,
        project_id: int,
        query: str | None = None,
        kind: str | None = None,
        session_id: int | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        sql = "SELECT * FROM events WHERE project_id = ?"
        params: list[Any] = [project_id]
        if query:
            sql += " AND (text LIKE ? OR data LIKE ? OR name LIKE ?)"
            like = f"%{query}%"
            params += [like, like, like]
        if kind:
            sql += " AND kind = ?"
            params.append(kind)
        if session_id:
            sql += " AND session_id = ?"
            params.append(session_id)
        sql += " ORDER BY ts, id LIMIT ?"
        params.append(limit)
        return self._all(sql, params)

    # ---- decisions -----------------------------------------------------
    def replace_decisions(self, session_id: int, project_id: int, decisions: list[dict[str, Any]]) -> None:
        with self._lock:
            self.conn.execute("DELETE FROM decisions WHERE session_id = ?", (session_id,))
            for d in decisions:
                self.conn.execute(
                    """INSERT INTO decisions (project_id, session_id, event_id, ts, actor, agent, summary,
                         rationale, alternatives, assumptions, category, risk, artifacts,
                         evidence_event_ids, origin)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        project_id,
                        session_id,
                        d.get("event_id"),
                        d.get("ts"),
                        d.get("actor", "agent"),
                        d.get("agent"),
                        d["summary"],
                        d.get("rationale"),
                        json.dumps(d.get("alternatives", [])),
                        json.dumps(d.get("assumptions", [])),
                        d.get("category"),
                        d.get("risk", "low"),
                        json.dumps(d.get("artifacts", [])),
                        json.dumps(d.get("evidence_event_ids", [])),
                        d.get("origin", "heuristic"),
                    ),
                )
            self.conn.commit()

    def decisions_for_session(self, session_id: int) -> list[dict[str, Any]]:
        return self._all("SELECT * FROM decisions WHERE session_id = ? ORDER BY ts, id", (session_id,))

    def decisions_for_project(self, project_id: int, query: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        sql = "SELECT * FROM decisions WHERE project_id = ?"
        params: list[Any] = [project_id]
        if query:
            like = f"%{query}%"
            sql += " AND (summary LIKE ? OR rationale LIKE ? OR assumptions LIKE ? OR artifacts LIKE ?)"
            params += [like, like, like, like]
        sql += " ORDER BY ts, id LIMIT ?"
        params.append(limit)
        return self._all(sql, params)

    def get_decision(self, decision_id: int) -> dict[str, Any] | None:
        return self._one("SELECT * FROM decisions WHERE id = ?", (decision_id,))

    # ---- findings ------------------------------------------------------
    def add_finding(self, project_id: int, session_id: int, event_id: int | None, detector: str,
                    severity: str, title: str, detail: str | None) -> None:
        self._exec(
            """INSERT OR IGNORE INTO findings (project_id, session_id, event_id, detector, severity,
                 title, detail, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (project_id, session_id, event_id, detector, severity, title, detail, utcnow()),
        )

    def findings_for_project(self, project_id: int) -> list[dict[str, Any]]:
        return self._all(
            """SELECT f.*, s.title AS session_title FROM findings f JOIN sessions s ON s.id = f.session_id
               WHERE f.project_id = ?
               ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END,
                        f.id DESC""",
            (project_id,),
        )

    def findings_for_session(self, session_id: int) -> list[dict[str, Any]]:
        return self._all("SELECT * FROM findings WHERE session_id = ? ORDER BY id", (session_id,))

    # ---- incidents -----------------------------------------------------
    def create_incident(self, project_id: int, title: str, description: str) -> int:
        return self._exec(
            "INSERT INTO incidents (project_id, title, description, status, created_at) VALUES (?, ?, ?, 'open', ?)",
            (project_id, title, description, utcnow()),
        )

    def update_incident(self, incident_id: int, **fields: Any) -> None:
        if not fields:
            return
        cols = []
        params: list[Any] = []
        for key, value in fields.items():
            if key not in {"status", "mode", "report", "error", "finished_at", "title", "description"}:
                raise ValueError(f"unknown incident field: {key}")
            cols.append(f"{key} = ?")
            params.append(json.dumps(value) if key == "report" and value is not None else value)
        params.append(incident_id)
        self._exec(f"UPDATE incidents SET {', '.join(cols)} WHERE id = ?", params)

    def get_incident(self, incident_id: int) -> dict[str, Any] | None:
        return self._one("SELECT * FROM incidents WHERE id = ?", (incident_id,))

    # ---- live investigation log -----------------------------------------
    def add_incident_log(self, incident_id: int, kind: str, text: str) -> int:
        return self._exec("INSERT INTO incident_log (incident_id, ts, kind, text) VALUES (?, ?, ?, ?)",
                          (incident_id, utcnow(), kind, text[:4000]))

    def incident_log(self, incident_id: int, after_id: int = 0) -> list[dict[str, Any]]:
        return self._all("SELECT id, ts, kind, text FROM incident_log WHERE incident_id = ? AND id > ? ORDER BY id",
                         (incident_id, after_id))

    def clear_incident_log(self, incident_id: int) -> None:
        self._exec("DELETE FROM incident_log WHERE incident_id = ?", (incident_id,))

    def list_incidents(self, project_id: int) -> list[dict[str, Any]]:
        return self._all("SELECT * FROM incidents WHERE project_id = ? ORDER BY id DESC", (project_id,))
