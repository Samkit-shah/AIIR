"""SQLite storage. One file, no server, safe for a single-node deployment."""

from __future__ import annotations

import json
import secrets
import sqlite3
import threading
from collections.abc import Iterable, Iterator
from contextlib import contextmanager, suppress
from datetime import UTC, datetime
from typing import Any

from .models import ACTIVE_RUN_STATUSES, FINDING_STATUSES, RESPONSE_STATUSES, ParsedBatch
from .schema import migrate

_SEVERITY_ORDER = "CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END"

def utcnow() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _new_token() -> str:
    return "aiir_" + secrets.token_urlsafe(24)


def _row(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    out = dict(row)
    for key in ("data", "alternatives", "assumptions", "artifacts", "evidence_event_ids", "report", "usage"):
        if key in out and isinstance(out[key], str):
            with suppress(json.JSONDecodeError):
                out[key] = json.loads(out[key])
    return out


def _like(value: str) -> str:
    """A LIKE pattern that matches ``value`` literally; use with ``ESCAPE '\\'``."""
    escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


class Store:
    """Thin data-access layer. All SQL lives here."""

    def __init__(self, path: str) -> None:
        self.path = path
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(path, check_same_thread=False, timeout=15)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        if path != ":memory:":
            self.conn.execute("PRAGMA journal_mode = WAL")
        migrate(self.conn)

    def close(self) -> None:
        with self._lock:
            self.conn.close()

    def ping(self) -> None:
        """Raise if the database cannot be read."""
        self._one("SELECT 1 AS ok")

    # ---- helpers -------------------------------------------------------
    def _all(self, sql: str, params: Iterable[Any] = ()) -> list[dict[str, Any]]:
        with self._lock:
            return [_row(r) for r in self.conn.execute(sql, tuple(params)).fetchall()]  # type: ignore[misc]

    def _one(self, sql: str, params: Iterable[Any] = ()) -> dict[str, Any] | None:
        with self._lock:
            return _row(self.conn.execute(sql, tuple(params)).fetchone())

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        """All or nothing: a failure part-way leaves no half-written batch behind."""
        with self._lock:
            try:
                yield self.conn
                self.conn.commit()
            except BaseException:
                self.conn.rollback()
                raise

    def _exec(self, sql: str, params: Iterable[Any] = ()) -> int:
        with self._transaction() as conn:
            return int(conn.execute(sql, tuple(params)).lastrowid or 0)

    def _change(self, sql: str, params: Iterable[Any] = ()) -> int:
        """Run an update and return how many rows it changed."""
        with self._transaction() as conn:
            return conn.execute(sql, tuple(params)).rowcount

    def _page(self, select: str, body: str, params: list[Any], order: str, limit: int, offset: int) -> tuple[list[dict[str, Any]], int]:
        """One page of rows plus the total that match."""
        total = self._one(f"SELECT COUNT(*) AS n {body}", params)
        rows = self._all(f"{select} {body} ORDER BY {order} LIMIT ? OFFSET ?", [*params, limit, offset])
        return rows, (total or {}).get("n", 0)

    @property
    def secret_key(self) -> bytes:
        """Random per-database key for login cookies and secret fingerprints."""
        row = self._one("SELECT value FROM meta WHERE key = 'secret_key'")
        assert row is not None  # written by the first migration
        return bytes.fromhex(row["value"])

    # ---- projects ------------------------------------------------------
    def create_project(self, name: str) -> dict[str, Any]:
        pid = self._exec(
            "INSERT INTO projects (name, ingest_token, created_at) VALUES (?, ?, ?)",
            (name, _new_token(), utcnow()),
        )
        return self.get_project(pid)  # type: ignore[return-value]

    def get_project(self, project_id: int) -> dict[str, Any] | None:
        return self._one("SELECT * FROM projects WHERE id = ?", (project_id,))

    def project_by_token(self, token: str) -> dict[str, Any] | None:
        return self._one("SELECT * FROM projects WHERE ingest_token = ?", (token,))

    def project_by_name(self, name: str) -> dict[str, Any] | None:
        return self._one("SELECT * FROM projects WHERE name = ? ORDER BY id LIMIT 1", (name,))

    def rename_project(self, project_id: int, name: str) -> None:
        self._exec("UPDATE projects SET name = ? WHERE id = ?", (name, project_id))

    def rotate_ingest_token(self, project_id: int) -> None:
        self._exec("UPDATE projects SET ingest_token = ? WHERE id = ?", (_new_token(), project_id))

    def list_projects(self) -> list[dict[str, Any]]:
        return self._all(
            """SELECT p.*,
                      (SELECT COUNT(*) FROM sessions s WHERE s.project_id = p.id) AS session_count,
                      (SELECT COUNT(*) FROM incidents i WHERE i.project_id = p.id) AS incident_count,
                      (SELECT COUNT(*) FROM findings f WHERE f.project_id = p.id AND f.status = 'open') AS open_finding_count
               FROM projects p ORDER BY p.id DESC"""
        )

    def delete_project(self, project_id: int) -> None:
        self._exec("DELETE FROM projects WHERE id = ?", (project_id,))

    # ---- ingestion -----------------------------------------------------
    def save_batch(self, project_id: int, batch: ParsedBatch) -> dict[str, int]:
        """Upsert sessions and insert events. A repeat of an event only fills in text the first copy lacked. Returns counts."""
        inserted = 0
        touched: set[int] = set()
        with self._transaction():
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
                    """INSERT INTO events
                       (project_id, session_id, ts, kind, source, actor, agent, name, text, data,
                        trace_id, span_id, parent_span_id, ref)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                       ON CONFLICT (session_id, ref) DO UPDATE SET
                         text = excluded.text, data = json_patch(events.data, excluded.data)
                       WHERE events.text IS NULL AND excluded.text IS NOT NULL""",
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
        return {"sessions": len(batch.sessions), "events": inserted, "touched_sessions": len(touched)}

    def record_ingestion(self, project_id: int, *, channel: str, name: str | None, fmt: str, size: int,
                         sha256: str, sessions: int, events: int) -> None:
        """Chain of custody: what arrived, when, and the hash of the exact bytes."""
        self._exec(
            """INSERT INTO ingestions (project_id, ts, channel, name, format, bytes, sha256, sessions, events)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (project_id, utcnow(), channel, name, fmt, size, sha256, sessions, events),
        )

    def list_ingestions(self, project_id: int, limit: int = 20) -> list[dict[str, Any]]:
        return self._all("SELECT * FROM ingestions WHERE project_id = ? ORDER BY id DESC LIMIT ?", (project_id, limit))

    def session_key_for_trace(self, project_id: int, trace_id: str) -> str | None:
        """The session a trace already belongs to from an earlier batch, a named one if there is one."""
        row = self._one(
            """SELECT s.session_key FROM events e JOIN sessions s ON s.id = e.session_id
               WHERE e.project_id = ? AND e.trace_id = ? ORDER BY s.session_key LIKE 'trace:%' LIMIT 1""",
            (project_id, trace_id),
        )
        return row["session_key"] if row else None

    # ---- sessions & events --------------------------------------------
    def list_sessions(self, project_id: int, query: str | None = None, limit: int = -1, offset: int = 0) -> list[dict[str, Any]]:
        return self.page_sessions(project_id, query, limit, offset)[0]

    def page_sessions(self, project_id: int, query: str | None = None, limit: int = 50,
                      offset: int = 0) -> tuple[list[dict[str, Any]], int]:
        body, params = "FROM sessions s WHERE s.project_id = ?", [project_id]
        if query:
            body += " AND (s.title LIKE ? ESCAPE '\\' OR s.session_key LIKE ? ESCAPE '\\' OR s.user LIKE ? ESCAPE '\\')"
            params += [_like(query)] * 3  # type: ignore[list-item]
        select = """SELECT s.*,
                      (SELECT COUNT(*) FROM findings f WHERE f.session_id = s.id) AS finding_count,
                      (SELECT COUNT(*) FROM decisions d WHERE d.session_id = s.id) AS decision_count"""
        return self._page(select, body, params, "s.started_at DESC, s.id DESC", limit, offset)

    def get_session(self, session_id: int) -> dict[str, Any] | None:
        return self._one("SELECT * FROM sessions WHERE id = ?", (session_id,))

    def sessions_needing_analysis(self, project_id: int) -> list[dict[str, Any]]:
        return self._all(
            "SELECT * FROM sessions WHERE project_id = ? AND analyzed_at IS NULL", (project_id,)
        )

    def reset_analysis(self, project_id: int) -> None:
        self._exec("UPDATE sessions SET analyzed_at = NULL WHERE project_id = ?", (project_id,))

    def sessions_without_claude(self, project_id: int) -> list[dict[str, Any]]:
        """Sessions whose decisions came, at least partly, from keyword rules."""
        return self._all(
            "SELECT * FROM sessions WHERE project_id = ? AND (analysis_mode IS NULL OR analysis_mode != 'claude') ORDER BY id",
            (project_id,),
        )

    def count_term_matches(self, project_id: int, terms: list[str]) -> dict[int, int]:
        """How many of ``terms`` each session mentions, for ranking sessions by relevance."""
        counts: dict[int, int] = {}
        for term in terms:
            like = _like(term)
            for row in self._all(
                """SELECT DISTINCT session_id FROM events
                   WHERE project_id = ? AND (text LIKE ? ESCAPE '\\' OR data LIKE ? ESCAPE '\\')""",
                (project_id, like, like),
            ):
                counts[row["session_id"]] = counts.get(row["session_id"], 0) + 1
        return counts

    def events_for_session(self, session_id: int, limit: int = -1, offset: int = 0) -> list[dict[str, Any]]:
        return self._all("SELECT * FROM events WHERE session_id = ? ORDER BY ts, id LIMIT ? OFFSET ?",
                         (session_id, limit, offset))

    def event_position(self, event: dict[str, Any]) -> int:
        """Zero-based index of an event within its session's timeline."""
        row = self._one("SELECT COUNT(*) AS n FROM events WHERE session_id = ? AND (ts, id) < (?, ?)",
                        (event["session_id"], event["ts"], event["id"]))
        return row["n"] if row else 0

    def agents_in_session(self, session_id: int) -> list[str]:
        return [r["agent"] for r in self._all(
            "SELECT DISTINCT agent FROM events WHERE session_id = ? AND agent IS NOT NULL ORDER BY agent", (session_id,))]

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
            sql += " AND (text LIKE ? ESCAPE '\\' OR data LIKE ? ESCAPE '\\' OR name LIKE ? ESCAPE '\\')"
            like = _like(query)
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
    def save_analysis(self, session: dict[str, Any], decisions: list[dict[str, Any]], *, mode: str, after_event_id: int,
                      through_event_id: int, event_count: int, only_if_unchanged: bool) -> bool:
        """Store one analysis pass, replacing the decisions made in events ``(after, through]``.

        ``session`` is the row the pass started from. With ``only_if_unchanged`` nothing is stored, and False
        returned, when another pass finished meanwhile. The session stays pending if events arrived meanwhile.
        """
        session_id, project_id = session["id"], session["project_id"]
        with self._transaction():
            now = self.conn.execute("SELECT analysis_mode, analyzed_event_id FROM sessions WHERE id = ?", (session_id,)).fetchone()
            if now is None:
                return False
            if only_if_unchanged and tuple(now) != (session["analysis_mode"], session["analyzed_event_id"]):
                return False
            self.conn.execute(
                "DELETE FROM decisions WHERE session_id = ? AND COALESCE(event_id, 0) >= ? AND COALESCE(event_id, 0) <= ?",
                (session_id, after_event_id + 1 if after_event_id else 0, through_event_id))
            self.conn.execute(
                """UPDATE sessions SET analysis_mode = ?, analyzed_event_id = ?,
                     analyzed_at = CASE WHEN event_count = ? THEN ? ELSE NULL END
                   WHERE id = ?""",
                (mode, through_event_id, event_count, utcnow(), session_id))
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
        return True

    def decisions_for_session(self, session_id: int) -> list[dict[str, Any]]:
        return self._all("SELECT * FROM decisions WHERE session_id = ? ORDER BY ts, id", (session_id,))

    def decisions_for_project(self, project_id: int, query: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        return self.page_decisions(project_id, query=query, limit=limit, oldest_first=True)[0]

    def page_decisions(self, project_id: int, *, query: str | None = None, risk: str | None = None,
                       actor: str | None = None, assumed_only: bool = False, limit: int = 50, offset: int = 0,
                       oldest_first: bool = False) -> tuple[list[dict[str, Any]], int]:
        body = "FROM (SELECT d.*, s.title AS session_title FROM decisions d JOIN sessions s ON s.id = d.session_id) WHERE project_id = ?"
        params: list[Any] = [project_id]
        if query:
            fields = ("summary", "rationale", "assumptions", "artifacts", "agent")
            body += " AND (" + " OR ".join(f"{f} LIKE ? ESCAPE '\\'" for f in fields) + ")"
            params += [_like(query)] * len(fields)
        if risk:
            body += " AND risk = ?"
            params.append(risk)
        if actor:
            body += " AND actor = ?"
            params.append(actor)
        if assumed_only:
            body += " AND assumptions != '[]'"
        order = "ts, id" if oldest_first else "ts DESC, id DESC"
        return self._page("SELECT *", body, params, order, limit, offset)

    def get_decision(self, decision_id: int) -> dict[str, Any] | None:
        return self._one("SELECT * FROM decisions WHERE id = ?", (decision_id,))

    # ---- findings ------------------------------------------------------
    def add_finding(self, project_id: int, session_id: int, event_id: int | None, detector: str,
                    severity: str, title: str, detail: str | None) -> bool:
        """Store a finding once per event and detector. True when it is new."""
        return self._change(
            """INSERT OR IGNORE INTO findings (project_id, session_id, event_id, detector, severity,
                 title, detail, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (project_id, session_id, event_id, detector, severity, title, detail, utcnow()),
        ) > 0

    def findings_for_project(self, project_id: int) -> list[dict[str, Any]]:
        return self.page_findings(project_id, limit=-1)[0]

    def page_findings(self, project_id: int, *, status: str | None = None, severity: str | None = None,
                      limit: int = 50, offset: int = 0) -> tuple[list[dict[str, Any]], int]:
        body = "FROM findings f JOIN sessions s ON s.id = f.session_id WHERE f.project_id = ?"
        params: list[Any] = [project_id]
        if status:
            body += " AND f.status = ?"
            params.append(status)
        if severity:
            body += " AND f.severity = ?"
            params.append(severity)
        return self._page("SELECT f.*, s.title AS session_title", body, params, f"{_SEVERITY_ORDER}, f.id DESC", limit, offset)

    def finding_counts(self, project_id: int) -> dict[str, int]:
        """Findings by triage status, with every status present."""
        rows = self._all("SELECT status, COUNT(*) AS n FROM findings WHERE project_id = ? GROUP BY status", (project_id,))
        return {**dict.fromkeys(FINDING_STATUSES, 0), **{r["status"]: r["n"] for r in rows}}

    def get_finding(self, finding_id: int) -> dict[str, Any] | None:
        return self._one("SELECT * FROM findings WHERE id = ?", (finding_id,))

    def set_finding_status(self, finding_id: int, status: str) -> None:
        if status not in FINDING_STATUSES:
            raise ValueError(f"unknown finding status: {status}")
        self._exec("UPDATE findings SET status = ?, updated_at = ? WHERE id = ?", (status, utcnow(), finding_id))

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
            if key not in {"status", "mode", "report", "error", "finished_at", "usage"}:
                raise ValueError(f"unknown incident field: {key}")
            cols.append(f"{key} = ?")
            params.append(json.dumps(value) if key in ("report", "usage") and value is not None else value)
        params.append(incident_id)
        self._exec(f"UPDATE incidents SET {', '.join(cols)} WHERE id = ?", params)

    def get_incident(self, incident_id: int) -> dict[str, Any] | None:
        return self._one("SELECT * FROM incidents WHERE id = ?", (incident_id,))

    def begin_run(self, incident_id: int) -> bool:
        """Claim an incident for a new run. False when one is already queued or running."""
        marks = ", ".join("?" * len(ACTIVE_RUN_STATUSES))
        claimed = self._change(
            f"UPDATE incidents SET status = 'queued', error = NULL, cancel_requested = 0 WHERE id = ? AND status NOT IN ({marks})",
            (incident_id, *ACTIVE_RUN_STATUSES),
        )
        if claimed:
            self.clear_incident_log(incident_id)
        return claimed > 0

    def request_cancel(self, incident_id: int) -> None:
        self._exec("UPDATE incidents SET cancel_requested = 1 WHERE id = ? AND status IN ('queued', 'running')", (incident_id,))

    def cancel_active_runs(self) -> None:
        self._exec("UPDATE incidents SET cancel_requested = 1 WHERE status IN ('queued', 'running')")

    def cancel_requested(self, incident_id: int) -> bool:
        row = self._one("SELECT cancel_requested FROM incidents WHERE id = ?", (incident_id,))
        return bool(row and row["cancel_requested"])

    def fail_run(self, incident_id: int, reason: str) -> None:
        self.update_incident(incident_id, status="failed", error=reason, finished_at=utcnow())

    def fail_interrupted_runs(self, reason: str) -> int:
        """Close runs that a stopped process left queued or running."""
        return self._change(
            "UPDATE incidents SET status = 'failed', error = ?, finished_at = ? WHERE status IN ('queued', 'running')",
            (reason, utcnow()),
        )

    # ---- response: actions, status, notes --------------------------------
    def set_response_status(self, incident_id: int, status: str) -> None:
        if status not in RESPONSE_STATUSES:
            raise ValueError(f"unknown response status: {status}")
        if self._change("UPDATE incidents SET response_status = ? WHERE id = ? AND response_status != ?",
                        (status, incident_id, status)):
            self.add_incident_note(incident_id, f"Response status set to {status}", kind="status")

    def replace_open_actions(self, incident_id: int, actions: dict[str, list[str]]) -> None:
        """Load a report's remediation as a checklist, keeping work already ticked off."""
        with self._transaction() as conn:
            conn.execute("DELETE FROM incident_actions WHERE incident_id = ? AND done_at IS NULL", (incident_id,))
            conn.executemany(
                "INSERT OR IGNORE INTO incident_actions (incident_id, category, text, created_at) VALUES (?, ?, ?, ?)",
                [(incident_id, category, text, utcnow()) for category, items in actions.items() for text in items],
            )

    def list_actions(self, incident_id: int) -> list[dict[str, Any]]:
        return self._all("SELECT * FROM incident_actions WHERE incident_id = ? ORDER BY id", (incident_id,))

    def set_action_done(self, incident_id: int, action_id: int, done: bool) -> bool:
        """Tick or untick an action. False when the incident has no such action."""
        action = self._one("SELECT * FROM incident_actions WHERE id = ? AND incident_id = ?", (action_id, incident_id))
        if action is None:
            return False
        if bool(action["done_at"]) != done:
            self._exec("UPDATE incident_actions SET done_at = ? WHERE id = ?", (utcnow() if done else None, action_id))
            self.add_incident_note(incident_id, f"{'Completed' if done else 'Reopened'}: {action['text']}", kind="action")
        return True

    def add_incident_note(self, incident_id: int, text: str, kind: str = "note") -> int:
        return self._exec("INSERT INTO incident_notes (incident_id, ts, kind, text) VALUES (?, ?, ?, ?)",
                          (incident_id, utcnow(), kind, text[:8000]))

    def list_notes(self, incident_id: int) -> list[dict[str, Any]]:
        return self._all("SELECT * FROM incident_notes WHERE incident_id = ? ORDER BY id", (incident_id,))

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
        return self.page_incidents(project_id, limit=-1)[0]

    def page_incidents(self, project_id: int, *, response_status: str | None = None, limit: int = 50,
                       offset: int = 0) -> tuple[list[dict[str, Any]], int]:
        body = "FROM incidents i WHERE i.project_id = ?"
        params: list[Any] = [project_id]
        if response_status:
            body += " AND i.response_status = ?"
            params.append(response_status)
        select = """SELECT i.*,
                      (SELECT COUNT(*) FROM incident_actions a WHERE a.incident_id = i.id) AS action_count,
                      (SELECT COUNT(*) FROM incident_actions a WHERE a.incident_id = i.id AND a.done_at IS NOT NULL) AS actions_done"""
        return self._page(select, body, params, "i.id DESC", limit, offset)

    def project_counts(self, project_id: int) -> dict[str, int]:
        return self._one(
            """SELECT (SELECT COUNT(*) FROM sessions WHERE project_id = :p) AS sessions,
                      (SELECT COUNT(*) FROM decisions WHERE project_id = :p) AS decisions,
                      (SELECT COUNT(*) FROM decisions WHERE project_id = :p AND risk = 'high') AS risky_decisions,
                      (SELECT COUNT(*) FROM findings WHERE project_id = :p AND status = 'open') AS open_findings,
                      (SELECT COUNT(*) FROM findings WHERE project_id = :p AND status = 'open'
                         AND severity = 'critical') AS critical_findings,
                      (SELECT COUNT(*) FROM incidents WHERE project_id = :p AND response_status != 'resolved') AS open_incidents,
                      (SELECT COUNT(*) FROM sessions WHERE project_id = :p AND analyzed_at IS NULL) AS pending""".replace(":p", "?"),
            [project_id] * 7,
        ) or {}
