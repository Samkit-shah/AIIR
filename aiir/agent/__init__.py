"""Running investigations: picks the Claude investigator or the offline one."""

from __future__ import annotations

import logging
from typing import Any

from ..analysis import analyze_session
from ..db import Store, utcnow
from .investigator import investigate
from .offline import investigate_offline
from .progress import Progress

log = logging.getLogger(__name__)


def make_client(api_key: str | None = None) -> Any:
    """Anthropic client from an explicit key, or from the environment / `ant auth login` profile."""
    import anthropic

    return anthropic.Anthropic(api_key=api_key) if api_key else anthropic.Anthropic()


def run_incident(store: Store, incident_id: int, client: Any | None, model: str,
                 echo: Progress | None = None) -> dict[str, Any]:
    """Run one investigation, appending every step to the incident's live log (and to ``echo``).

    Callers clear the old log when they queue a new run (see ``Store.clear_incident_log``).
    """
    incident = store.get_incident(incident_id)
    if incident is None:
        raise ValueError(f"no incident {incident_id}")
    project_id = incident["project_id"]

    def say(kind: str, text: str) -> None:
        log.info("incident %s [%s] %s", incident_id, kind, text)
        store.add_incident_log(incident_id, kind, text)
        if echo:
            echo(kind, text)

    store.update_incident(incident_id, status="running", error=None)
    try:
        pending = store.sessions_needing_analysis(project_id)
        if pending:
            say("step", f"Analysing {len(pending)} new session{'s' if len(pending) != 1 else ''}: "
                        "running detectors and extracting decisions")
            for s in pending:
                r = analyze_session(store, s["id"], client, model)
                say("result", f"Session {s['id']} ({s.get('title') or s['source']}): {r['findings']} findings, "
                              f"{r['decisions']} decisions ({r['mode']})")
        if client is not None:
            mode = "claude"
            say("step", f"Starting the Claude investigator ({model}); its tools are read-only")
            report = investigate(store, project_id, incident, client, model, progress=say)
        else:
            mode = "heuristic"
            say("step", "No Anthropic key set: running the offline heuristic investigator")
            report = investigate_offline(store, project_id, incident, progress=say)
        store.update_incident(incident_id, status="done", mode=mode, report=report, finished_at=utcnow())
        say("done", f"Report ready: severity {report.get('severity', '?')}, confidence {report.get('confidence', '?')}")
        return report
    except Exception as exc:
        log.exception("investigation %s failed", incident_id)
        say("error", f"Investigation failed: {str(exc)[:500]}")
        store.update_incident(incident_id, status="failed", error=str(exc)[:2000], finished_at=utcnow())
        raise
