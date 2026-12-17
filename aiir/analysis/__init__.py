"""Session analysis: detectors plus decision extraction."""

from __future__ import annotations

import logging
from typing import Any

from ..db import Store
from .decisions import extract_heuristic, extract_with_claude
from .detectors import run_detectors

log = logging.getLogger(__name__)


def analyze_session(store: Store, session_id: int, client: Any = None, model: str = "claude-opus-5-5") -> dict[str, Any]:
    session = store.get_session(session_id)
    if session is None:
        raise ValueError(f"no session {session_id}")
    events = store.events_for_session(session_id)
    findings = run_detectors(events)
    for f in findings:
        store.add_finding(session["project_id"], session_id, f.event_id, f.detector, f.severity, f.title, f.detail)

    mode = "heuristic"
    decisions: list[dict[str, Any]]
    if client is not None:
        try:
            decisions = extract_with_claude(events, client, model)
            mode = "claude"
        except Exception as exc:  # network, auth, rate limit: keep the product usable
            log.warning("Claude decision extraction failed (%s); using heuristics", exc)
            decisions = extract_heuristic(events)
    else:
        decisions = extract_heuristic(events)
    store.replace_decisions(session_id, session["project_id"], decisions)
    store.mark_analyzed(session_id)
    return {"session_id": session_id, "findings": len(findings), "decisions": len(decisions), "mode": mode}


def analyze_pending(store: Store, project_id: int, client: Any = None, model: str = "claude-opus-5-5") -> list[dict[str, Any]]:
    return [analyze_session(store, s["id"], client, model) for s in store.sessions_needing_analysis(project_id)]
