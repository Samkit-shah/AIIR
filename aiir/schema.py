"""Database schema and versioned migrations.

``BASELINE`` is the 0.1 schema. Every later change is a function in ``MIGRATIONS``;
``PRAGMA user_version`` records how many have run, so an existing database is
upgraded in place, one transaction per step, the first time a newer AIIR opens it.
Never edit a migration that has shipped: append a new one.
"""

from __future__ import annotations

import json
import secrets
import sqlite3
from collections.abc import Callable

BASELINE = """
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


def _run(conn: sqlite3.Connection, script: str) -> None:
    for statement in script.split(";\n"):
        if statement.strip():
            conn.execute(statement)


def _response_workflow(conn: sqlite3.Connection) -> None:
    """0.2: triage, response tracking, chain of custody and analysis provenance."""
    _run(conn, """
        CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        ALTER TABLE sessions ADD COLUMN analysis_mode TEXT;
        ALTER TABLE sessions ADD COLUMN analyzed_event_id INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE findings ADD COLUMN status TEXT NOT NULL DEFAULT 'open';
        ALTER TABLE findings ADD COLUMN updated_at TEXT;
        ALTER TABLE incidents ADD COLUMN response_status TEXT NOT NULL DEFAULT 'open';
        ALTER TABLE incidents ADD COLUMN usage TEXT;
        ALTER TABLE incidents ADD COLUMN cancel_requested INTEGER NOT NULL DEFAULT 0;
        CREATE TABLE incident_actions (
            id INTEGER PRIMARY KEY,
            incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
            category TEXT NOT NULL,
            text TEXT NOT NULL,
            created_at TEXT NOT NULL,
            done_at TEXT,
            UNIQUE (incident_id, category, text)
        );
        CREATE TABLE incident_notes (
            id INTEGER PRIMARY KEY,
            incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
            ts TEXT NOT NULL,
            kind TEXT NOT NULL,
            text TEXT NOT NULL
        );
        CREATE INDEX idx_incident_notes ON incident_notes(incident_id, id);
        CREATE TABLE ingestions (
            id INTEGER PRIMARY KEY,
            project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            ts TEXT NOT NULL,
            channel TEXT NOT NULL,
            name TEXT,
            format TEXT NOT NULL,
            bytes INTEGER NOT NULL,
            sha256 TEXT NOT NULL,
            sessions INTEGER NOT NULL,
            events INTEGER NOT NULL
        );
        CREATE INDEX idx_ingestions_project ON ingestions(project_id, id);
        CREATE INDEX idx_events_trace ON events(project_id, trace_id);
        CREATE INDEX idx_findings_project ON findings(project_id, status);
        CREATE INDEX idx_findings_session ON findings(session_id);
        CREATE INDEX idx_decisions_project ON decisions(project_id, ts);
        CREATE INDEX idx_incidents_project ON incidents(project_id);
        UPDATE sessions SET
            analysis_mode = CASE
                WHEN EXISTS (SELECT 1 FROM decisions d WHERE d.session_id = sessions.id AND d.origin = 'claude') THEN 'claude'
                ELSE 'heuristic' END,
            analyzed_event_id = COALESCE((SELECT MAX(id) FROM events e WHERE e.session_id = sessions.id), 0)
            WHERE analyzed_at IS NOT NULL;
    """)
    conn.execute("INSERT INTO meta (key, value) VALUES ('secret_key', ?)", (secrets.token_hex(32),))
    for incident_id, raw, finished_at in conn.execute(
            "SELECT id, report, COALESCE(finished_at, created_at) FROM incidents WHERE report IS NOT NULL").fetchall():
        remediation = (json.loads(raw) or {}).get("remediation") or {}
        conn.executemany(
            "INSERT OR IGNORE INTO incident_actions (incident_id, category, text, created_at) VALUES (?, ?, ?, ?)",
            [(incident_id, category, text, finished_at) for category, items in remediation.items() for text in items])


MIGRATIONS: tuple[Callable[[sqlite3.Connection], None], ...] = (_response_workflow,)


def migrate(conn: sqlite3.Connection) -> None:
    """Bring a new or existing database up to the current schema."""
    conn.executescript(BASELINE)
    while True:
        conn.execute("BEGIN IMMEDIATE")  # serialises with another process opening the same file
        try:
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            if version > len(MIGRATIONS):
                raise RuntimeError(f"This database was written by a newer AIIR (schema {version}). Upgrade AIIR to open it.")
            if version < len(MIGRATIONS):
                MIGRATIONS[version](conn)
                conn.execute(f"PRAGMA user_version = {version + 1}")
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        if version + 1 >= len(MIGRATIONS):
            return
