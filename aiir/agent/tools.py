"""Read-only investigation tools the IR agent can call. All scoped to one project."""

from __future__ import annotations

import json
from typing import Any

from ..analysis.transcript import event_line
from ..db import Store
from ..playbooks import PLAYBOOKS, playbook_for
from .report import REPORT_SCHEMA


def _obj(props: dict[str, Any], required: list[str]) -> dict[str, Any]:
    return {"type": "object", "properties": props, "required": required, "additionalProperties": False}


TOOL_DEFS: list[dict[str, Any]] = [
    {
        "name": "list_sessions",
        "description": "List the agent sessions in this project with their time range, source, event and finding counts.",
        "input_schema": _obj({}, []),
    },
    {
        "name": "list_findings",
        "description": "List detector findings (leaked secrets, risky commands, insecure code, prompt injection, permission anomalies).",
        "input_schema": _obj({}, []),
    },
    {
        "name": "search_events",
        "description": "Full-text search over events (prompts, agent messages, tool calls and results). Use file paths, endpoint names, "
                       "function names, secret prefixes or distinctive phrases from the incident.",
        "input_schema": _obj({
            "query": {"type": "string"},
            "kind": {"type": "string", "description": "Optional: user_prompt, assistant_message, reasoning, tool_call, tool_result, permission_decision"},
            "session_id": {"type": "integer", "description": "Optional: restrict to one session (0 for all)."},
        }, ["query"]),
    },
    {
        "name": "get_timeline",
        "description": "Read a session's events in order, as an id-tagged transcript. Page with start_event_id.",
        "input_schema": _obj({
            "session_id": {"type": "integer"},
            "start_event_id": {"type": "integer", "description": "Start at this event id (0 for the beginning)."},
            "limit": {"type": "integer", "description": "Max events, default 80."},
        }, ["session_id"]),
    },
    {
        "name": "get_event",
        "description": "Full content of one event, including raw data such as tool arguments.",
        "input_schema": _obj({"event_id": {"type": "integer"}}, ["event_id"]),
    },
    {
        "name": "list_decisions",
        "description": "Decisions extracted from sessions: who decided what, rationale, alternatives, assumptions, artifacts and risk. "
                       "Filter with a query (matches summary, rationale, assumptions, artifacts) or a session.",
        "input_schema": _obj({
            "query": {"type": "string"},
            "session_id": {"type": "integer", "description": "0 for all sessions."},
        }, []),
    },
    {
        "name": "trace_artifact",
        "description": "Everything that touched an artifact (a file path, endpoint, table, command or secret prefix): the decisions "
                       "that list it, and every event mentioning it, in time order. The fastest way from a symptom to its causes.",
        "input_schema": _obj({"artifact": {"type": "string"}}, ["artifact"]),
    },
    {
        "name": "get_playbook",
        "description": "Standard response steps for one kind of finding: containment, fix, prevention and detection. "
                       "Use it as a baseline for the report's remediation.",
        "input_schema": _obj({"kind": {"type": "string", "enum": [*PLAYBOOKS, "general"]}}, ["kind"]),
    },
    {
        "name": "submit_report",
        "description": "Submit the final incident report when the investigation is complete. If it is sent back, correct it and submit again.",
        "input_schema": REPORT_SCHEMA,
        "strict": True,
    },
]


def _short(ev: dict[str, Any]) -> str:
    return event_line(ev, 500) + f"  (session {ev['session_id']})"


def _decision_line(d: dict[str, Any]) -> str:
    who = d["actor"] if d["actor"] == "human" else f"agent:{d.get('agent') or '?'}"
    parts = [f"[d{d['id']}] e{d.get('event_id')} {who} risk={d['risk']} cat={d.get('category')}: {d['summary']}"]
    if d.get("rationale"):
        parts.append(f"   rationale: {d['rationale']}")
    if d.get("assumptions"):
        parts.append(f"   assumptions: {'; '.join(d['assumptions'])}")
    if d.get("alternatives"):
        parts.append(f"   alternatives: {'; '.join(d['alternatives'])}")
    if d.get("artifacts"):
        parts.append(f"   artifacts: {', '.join(d['artifacts'])}")
    parts.append(f"   session {d['session_id']}, {d.get('ts') or ''}")
    return "\n".join(parts)


class Toolbox:
    def __init__(self, store: Store, project_id: int) -> None:
        self.store = store
        self.project_id = project_id

    def run(self, name: str, args: dict[str, Any]) -> str:
        fn = getattr(self, f"t_{name}", None)
        if fn is None:
            raise ValueError(f"unknown tool {name}")
        return fn(**args)

    def _owns_session(self, session_id: int) -> bool:
        session = self.store.get_session(session_id)
        return session is not None and session["project_id"] == self.project_id

    def t_list_sessions(self) -> str:
        rows = self.store.list_sessions(self.project_id)
        if not rows:
            return "No sessions ingested."
        return "\n".join(
            f"session {s['id']}: {s.get('title') or s['session_key']} | source={s['source']} | {s.get('started_at')} → "
            f"{s.get('ended_at')} | events={s['event_count']} findings={s['finding_count']} decisions={s['decision_count']}"
            for s in rows
        )

    def t_list_findings(self) -> str:
        rows = self.store.findings_for_project(self.project_id)
        if not rows:
            return "No findings."
        return "\n".join(f"[{f['severity']}] {f['title']} (event e{f['event_id']}, session {f['session_id']}): {f.get('detail') or ''}"
                         for f in rows[:100])

    def t_search_events(self, query: str, kind: str | None = None, session_id: int | None = None) -> str:
        rows = self.store.search_events(self.project_id, query=query, kind=kind or None, session_id=session_id or None, limit=40)
        return "\n".join(_short(e) for e in rows) or f"No events match {query!r}."

    def t_get_timeline(self, session_id: int, start_event_id: int = 0, limit: int = 80) -> str:
        if not self._owns_session(session_id):
            return f"No session {session_id} in this project."
        offset = 0
        if start_event_id:
            start = self.store.get_event(start_event_id)
            if not start or start["session_id"] != session_id:
                return f"No event {start_event_id} in session {session_id}."
            offset = self.store.event_position(start)  # time order, which late telemetry makes differ from id order
        events = self.store.events_for_session(session_id, offset=offset)
        limit = max(1, min(limit or 80, 200))
        lines = [event_line(e, 800) for e in events[:limit]]
        if len(events) > limit:
            lines.append(f"... {len(events) - limit} more events; call again with start_event_id={events[limit]['id']}")
        return "\n".join(lines) or "No events."

    def t_get_event(self, event_id: int) -> str:
        ev = self.store.get_event(event_id)
        if not ev or ev["project_id"] != self.project_id:
            return f"No event {event_id} in this project."
        return json.dumps({k: ev[k] for k in ("id", "session_id", "ts", "kind", "actor", "agent", "name", "text", "data",
                                              "trace_id", "span_id", "parent_span_id")}, default=str)[:12000]

    def t_list_decisions(self, query: str | None = None, session_id: int | None = None) -> str:
        if session_id:
            if not self._owns_session(session_id):
                return f"No session {session_id} in this project."
            rows = self.store.decisions_for_session(session_id)
            if query:
                q = query.lower()
                rows = [d for d in rows if q in json.dumps(d, default=str).lower()]
        else:
            rows = self.store.decisions_for_project(self.project_id, query=query or None, limit=80)
        return "\n".join(_decision_line(d) for d in rows) or "No decisions match."

    def t_trace_artifact(self, artifact: str) -> str:
        decisions = self.store.decisions_for_project(self.project_id, query=artifact, limit=40)
        events = self.store.search_events(self.project_id, query=artifact, limit=60)
        out = ["Decisions mentioning it:"] + [_decision_line(d) for d in decisions] if decisions else ["No decisions mention it."]
        out += ["", "Events mentioning it (time order):"] + [_short(e) for e in events] if events else ["No events mention it."]
        return "\n".join(out)

    def t_get_playbook(self, kind: str) -> str:
        return playbook_for(kind).to_text()
