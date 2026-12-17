"""Running investigations: picks the Claude investigator or the offline one."""

from __future__ import annotations

import logging
from typing import Any

from ..analysis import analyze_pending
from ..db import Store, utcnow
from .investigator import investigate
from .offline import investigate_offline

log = logging.getLogger(__name__)


def make_client(api_key: str | None = None) -> Any:
    """Anthropic client from an explicit key, or from the environment / `ant auth login` profile."""
    import anthropic

    return anthropic.Anthropic(api_key=api_key) if api_key else anthropic.Anthropic()


def run_incident(store: Store, incident_id: int, client: Any | None, model: str) -> dict[str, Any]:
    incident = store.get_incident(incident_id)
    if incident is None:
        raise ValueError(f"no incident {incident_id}")
    project_id = incident["project_id"]
    store.update_incident(incident_id, status="running", error=None)
    try:
        analyze_pending(store, project_id, client, model)
        if client is not None:
            mode = "claude"
            report = investigate(store, project_id, incident, client, model,
                                 progress=lambda msg: log.info("incident %s: %s", incident_id, msg))
        else:
            mode = "heuristic"
            report = investigate_offline(store, project_id, incident)
        store.update_incident(incident_id, status="done", mode=mode, report=report, finished_at=utcnow())
        return report
    except Exception as exc:
        log.exception("investigation %s failed", incident_id)
        store.update_incident(incident_id, status="failed", error=str(exc)[:2000], finished_at=utcnow())
        raise
