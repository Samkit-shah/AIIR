"""Background work: investigations, and analysis of telemetry as it arrives."""

from __future__ import annotations

import logging
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from .agent import InvestigationCancelled, run_incident
from .analysis import analyze_sessions
from .config import Settings
from .db import Store
from .llm import explain_error
from .notify import Notifier

log = logging.getLogger(__name__)


class JobRunner:
    """Owns the worker threads. One instance per server process."""

    def __init__(self, store: Store, settings: Settings, notifier: Notifier) -> None:
        self._store = store
        self._settings = settings
        self._notifier = notifier
        self._investigators = ThreadPoolExecutor(max_workers=2, thread_name_prefix="aiir-investigate")
        self._analysts = ThreadPoolExecutor(max_workers=1, thread_name_prefix="aiir-analyse")
        self._waiting: set[int] = set()  # projects with an analysis pass queued
        self._analysis_errors: dict[int, str] = {}
        self._lock = threading.Lock()
        self._stopping = threading.Event()

    def start(self) -> None:
        """Pick up after a restart: close abandoned runs and analyse what was left pending."""
        closed = self._store.fail_interrupted_runs("AIIR restarted while this investigation was running. Run it again.")
        if closed:
            log.warning("closed %s investigation(s) interrupted by a restart", closed)
        for project in self._store.list_projects():
            if self._store.sessions_needing_analysis(project["id"]):
                self.analyze_soon(project["id"])

    def stop(self) -> None:
        self._stopping.set()
        self._store.cancel_active_runs()
        self._investigators.shutdown(wait=False, cancel_futures=True)
        self._analysts.shutdown(wait=True, cancel_futures=True)

    # ---- investigations --------------------------------------------------
    def investigate(self, incident_id: int, client: Any | None) -> bool:
        """Queue an investigation. False when one is already queued or running for this incident."""
        if not self._store.begin_run(incident_id):
            return False
        self._store.add_incident_log(incident_id, "step", "Queued: waiting for a free investigator"
                                     + ("" if client is not None else " (rules only, no Anthropic key)"))
        self._investigators.submit(self._investigate, incident_id, client)
        return True

    def _investigate(self, incident_id: int, client: Any | None) -> None:
        incident = self._store.get_incident(incident_id)
        project = self._store.get_project(incident["project_id"]) if incident else None
        if project is None:  # deleted while queued
            return
        try:
            run_incident(self._store, incident_id, client, self._settings.anthropic_model,
                         on_new_findings=lambda findings: self._notifier.new_findings(project, findings))
        except InvestigationCancelled:
            return
        except Exception:
            log.debug("incident %s failed; the reason is on the incident", incident_id)
        incident = self._store.get_incident(incident_id)
        if incident:
            self._notifier.investigation_finished(incident)
        self._catch_up(project["id"])

    # ---- analysis ----------------------------------------------------------
    def analyze_now(self, project_id: int) -> None:
        """Run detectors and keyword rules on pending sessions, in the calling thread."""
        self._analyze(project_id, self._store.sessions_needing_analysis(project_id), None)

    def analyze_soon(self, project_id: int) -> None:
        """Same, in the background. Calls close together collapse into one pass."""
        with self._lock:
            if project_id in self._waiting:
                return
            self._waiting.add(project_id)
        self._analysts.submit(self._analyze_after_delay, project_id)

    def reanalyze(self, project_id: int, client: Any | None) -> None:
        """Queue a fresh pass over every session, with Claude when a client is given."""
        with self._lock:
            self._analysis_errors.pop(project_id, None)
        self._store.reset_analysis(project_id)  # shown as pending until the pass reaches them
        self._analysts.submit(self._reanalyze, project_id, client)

    def analysis_error(self, project_id: int) -> str | None:
        return self._analysis_errors.get(project_id)

    def _analyze_after_delay(self, project_id: int) -> None:
        self._stopping.wait(self._settings.analysis_delay_s)  # let a burst of exports finish
        with self._lock:
            self._waiting.discard(project_id)  # anything arriving from here on queues another pass
        if not self._stopping.is_set():
            self._run_rules(project_id)

    def _catch_up(self, project_id: int) -> None:
        """Telemetry can arrive while Claude is reading; cover it with the rules."""
        if self._store.sessions_needing_analysis(project_id) and not self._stopping.is_set():
            self.analyze_soon(project_id)

    def _run_rules(self, project_id: int) -> None:
        try:
            self._analyze(project_id, self._store.sessions_needing_analysis(project_id), None)
        except Exception as exc:
            self._record_failure(project_id, exc)

    def _reanalyze(self, project_id: int, client: Any | None) -> None:
        try:
            # Every session by name, not the pending ones: another pass may already have marked some as done.
            self._analyze(project_id, self._store.list_sessions(project_id), client)
        except Exception as exc:
            self._record_failure(project_id, exc)
        if client is not None:
            self._catch_up(project_id)

    def _record_failure(self, project_id: int, exc: Exception) -> None:
        log.exception("analysis of project %s failed", project_id)
        with self._lock:
            self._analysis_errors[project_id] = explain_error(exc)

    def _analyze(self, project_id: int, sessions: list[dict[str, Any]], client: Any | None) -> None:
        project = self._store.get_project(project_id)
        if project is None:  # deleted while queued
            return
        analyze_sessions(self._store, sessions, client, self._settings.anthropic_model,
                         on_new_findings=lambda findings: self._notifier.new_findings(project, findings))
