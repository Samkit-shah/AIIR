"""Running investigations: picks the Claude investigator or the rules-only one."""

from __future__ import annotations

import logging
from typing import Any

from ..analysis import NewFindings, analyze_session, batched
from ..db import Store, utcnow
from ..llm import Usage, explain_error
from .evidence import check_evidence, gaps
from .investigator import investigate
from .offline import investigate_offline, search_terms
from .progress import InvestigationCancelled, Progress

log = logging.getLogger(__name__)

__all__ = ["InvestigationCancelled", "run_incident"]

# Claude reads at most this many not-yet-read sessions before an investigation; it can still search the rest.
MAX_SESSIONS_TO_READ = 8


def _sessions_to_read(store: Store, incident: dict[str, Any]) -> list[dict[str, Any]]:
    """Sessions Claude has not read yet, most relevant to the incident first."""
    unread = store.sessions_without_claude(incident["project_id"])
    if len(unread) <= MAX_SESSIONS_TO_READ:
        return unread
    # Paths and identifiers separate sessions better than plain words do.
    terms = sorted(search_terms(f"{incident['title']} {incident['description']}"),
                   key=lambda t: (not any(c in t for c in "/_."), -len(t)))[:12]
    matches = store.count_term_matches(incident["project_id"], terms)
    ranked = sorted((s for s in unread if matches.get(s["id"])), key=lambda s: -matches[s["id"]])
    return ranked[:MAX_SESSIONS_TO_READ]


def run_incident(store: Store, incident_id: int, client: Any | None, model: str,
                 echo: Progress | None = None, on_new_findings: NewFindings | None = None) -> dict[str, Any]:
    """Run one investigation, appending every step to the incident's live log (and to ``echo``).

    Callers claim the incident first with ``Store.begin_run``, which also clears the old log.
    Raises ``InvestigationCancelled`` when someone cancels, and the original error on failure;
    either way the outcome is already recorded on the incident.
    """
    incident = store.get_incident(incident_id)
    if incident is None:
        raise ValueError(f"no incident {incident_id}")
    project_id = incident["project_id"]
    usage = Usage()

    def record(kind: str, text: str) -> None:
        log.info("incident %s [%s] %s", incident_id, kind, text)
        store.add_incident_log(incident_id, kind, text)
        if echo:
            echo(kind, text)

    def say(kind: str, text: str) -> None:
        if store.cancel_requested(incident_id):
            raise InvestigationCancelled
        record(kind, text)

    def finish(status: str, **fields: Any) -> None:
        store.update_incident(incident_id, status=status, finished_at=utcnow(),
                              usage=usage.to_dict() if usage.calls else None, **fields)

    store.update_incident(incident_id, status="running", error=None)
    try:
        with batched(on_new_findings) as collect:
            _analyse_sessions(store, incident, client, model, usage, say, collect)
        if client is not None:
            mode = "claude"
            say("step", f"Starting the Claude investigator ({model}); its tools are read-only")
            result = investigate(store, project_id, incident, client, model, progress=say, usage=usage)
            report = {**result.report, "evidence": result.evidence}
        else:
            mode = "heuristic"
            say("step", "No Anthropic key set: running the rules-only investigator")
            check = check_evidence(store, project_id, investigate_offline(store, project_id, incident, progress=say))
            report = {**check.report, "evidence": {**check.summary(), "gaps": gaps(check.report)}}
        store.replace_open_actions(incident_id, report["remediation"])
        record("done", f"Report ready: severity {report['severity']}, confidence {report['confidence']}")
        finish("done", mode=mode, report=report)
        return report
    except InvestigationCancelled:
        record("error", "Investigation cancelled")
        finish("cancelled")
        raise
    except Exception as exc:
        log.exception("investigation %s failed", incident_id)
        reason = explain_error(exc)[:2000]
        record("error", f"Investigation failed: {reason[:500]}")
        finish("failed", error=reason)
        raise


def _analyse_sessions(store: Store, incident: dict[str, Any], client: Any | None, model: str, usage: Usage,
                      say: Progress, on_new_findings: NewFindings) -> None:
    """Make sure decisions are extracted before the investigator relies on them."""
    todo = store.sessions_needing_analysis(incident["project_id"])
    readers = _sessions_to_read(store, incident) if client is not None else []
    by_claude = {s["id"] for s in readers}
    if readers:
        say("step", f"Claude is reading {len(readers)} session{'' if len(readers) == 1 else 's'} to extract decisions")
    elif todo:
        say("step", f"Running detectors on {len(todo)} new session{'' if len(todo) == 1 else 's'}")
    for s in readers + [s for s in todo if s["id"] not in by_claude]:
        reader = client if s["id"] in by_claude else None
        r = analyze_session(store, s["id"], reader, model, usage, on_new_findings)
        how = {"claude": "read by Claude", "mixed": "read by Claude and rules"}.get(r["mode"], "rules only")
        say("result", f"{s.get('title') or s['source']}: {r['decisions']} decisions, {r['findings']} findings ({how})")
