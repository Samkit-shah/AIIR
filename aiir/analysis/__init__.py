"""Session analysis: detectors plus decision extraction."""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

from ..db import Store
from ..llm import Usage, is_credential_error
from .decisions import extract_heuristic, extract_with_claude
from .detectors import run_detectors

log = logging.getLogger(__name__)

NewFindings = Callable[[list[dict[str, Any]]], None]


@contextmanager
def batched(notify: NewFindings | None) -> Iterator[NewFindings]:
    """Collects new findings and reports them once at the end, even when the work is cut short."""
    fresh: list[dict[str, Any]] = []
    try:
        yield fresh.extend
    finally:
        if fresh and notify:
            notify(fresh)


def analyze_session(store: Store, session_id: int, client: Any | None, model: str, usage: Usage | None = None,
                    on_new_findings: NewFindings | None = None) -> dict[str, Any]:
    """Run detectors and extract decisions for one session.

    With a client, Claude's decisions replace whatever was there. Without one,
    keyword rules fill in, but they never overwrite decisions Claude already
    extracted: they only cover events that arrived since. Uploads, live telemetry
    and investigations can all reach the same session at once, so a rules pass
    that finds the session changed under it starts over.
    """
    while True:
        session = store.get_session(session_id)
        if session is None:
            raise ValueError(f"no session {session_id}")
        events = store.events_for_session(session_id)
        findings = run_detectors(events)
        new_findings = [
            {"session_id": session_id, "event_id": f.event_id, "detector": f.detector, "severity": f.severity, "title": f.title}
            for f in findings
            if store.add_finding(session["project_id"], session_id, f.event_id, f.detector, f.severity, f.title, f.detail)
        ]
        if new_findings and on_new_findings:
            on_new_findings(new_findings)  # before Claude is called, so a failed call cannot lose an alert

        extracted = _ask_claude(events, client, model, usage) if client is not None else None
        after = 0
        if extracted is not None:
            decisions, mode = extracted
        else:
            decisions, mode = extract_heuristic(events), "heuristic"
            if session["analysis_mode"] in ("claude", "mixed"):
                after = session["analyzed_event_id"]
                fresh = {e["id"] for e in events if e["id"] > after}
                decisions = [d for d in decisions if d["event_id"] in fresh]
                mode = "mixed" if fresh else session["analysis_mode"]
        if store.save_analysis(session, decisions, mode=mode, after_event_id=after, event_count=len(events),
                               through_event_id=max((e["id"] for e in events), default=0),
                               only_if_unchanged=extracted is None):
            break
    return {"session_id": session_id, "findings": len(findings),
            "decisions": len(store.decisions_for_session(session_id)), "mode": mode}


def _ask_claude(events: list[dict[str, Any]], client: Any, model: str,
                usage: Usage | None) -> tuple[list[dict[str, Any]], str] | None:
    """Claude's decisions and how complete they are, or None when the rules have to fill in."""
    try:
        decisions, complete = extract_with_claude(events, client, model, usage)
    except Exception as exc:  # network, rate limit: keep the product usable
        if is_credential_error(exc):
            raise
        log.warning("Claude decision extraction failed (%s); using heuristics", exc)
        return None
    return decisions, "claude" if complete else "mixed"


def analyze_sessions(store: Store, sessions: list[dict[str, Any]], client: Any | None, model: str,
                     on_new_findings: NewFindings | None = None) -> list[dict[str, Any]]:
    """Analyse the given sessions. One bad session does not stop the rest; a rejected API key does."""
    results = []
    with batched(on_new_findings) as collect:
        for session in sessions:
            try:
                results.append(analyze_session(store, session["id"], client, model, on_new_findings=collect))
            except Exception as exc:
                if is_credential_error(exc):
                    raise
                log.exception("analysis of session %s failed", session["id"])
    return results


def analyze_pending(store: Store, project_id: int, client: Any | None, model: str,
                    on_new_findings: NewFindings | None = None) -> list[dict[str, Any]]:
    """Analyse every session that has unanalysed events."""
    return analyze_sessions(store, store.sessions_needing_analysis(project_id), client, model, on_new_findings)
