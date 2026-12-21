"""Server-rendered pages and the forms they post."""

from __future__ import annotations

from collections.abc import Callable
from typing import Annotated, Any, Literal

from fastapi import APIRouter, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response

from ..agent.evidence import CITING_SECTIONS
from ..agent.report import REMEDIATION_LABELS, to_markdown
from ..demo import load_demo
from ..ingest import UnsupportedFormat
from ..ingest.otlp import OTLPDecodeError
from ..llm import choose_client
from ..models import ACTIVE_RUN_STATUSES, FindingStatus, ResponseStatus, Risk, Severity
from ..playbooks import playbook_for
from .rendering import Pager, Renderer
from .security import Authenticator, client_address, safe_next
from .services import MAX_ID, Id, Services

PAGE_SIZE = 50
EVENTS_PER_PAGE = 300
PageNumber = Annotated[int, Query(ge=1, le=1_000_000)]
Reference = Annotated[int | None, Query(ge=1, le=MAX_ID)]
Blank = Literal[""]  # an unset <select> submits an empty value


def _see(path: str) -> RedirectResponse:
    return RedirectResponse(path, status_code=303)


def build_router(services: Services, renderer: Renderer, auth: Authenticator) -> APIRouter:
    router = APIRouter(include_in_schema=False)
    store, settings, jobs = services.store, services.settings, services.jobs
    render = renderer.page

    def paged(page: int, size: int, fetch: Callable[[int, int], tuple[list[dict[str, Any]], int]]) -> tuple[list[dict[str, Any]], Pager]:
        rows, total = fetch(size, (page - 1) * size)
        return rows, Pager(page, size, total)

    def ingest_base_url(request: Request) -> str:
        if settings.public_url and "localhost" not in settings.public_url:
            return settings.public_url
        return str(request.base_url).rstrip("/")

    # ---- sign-in -----------------------------------------------------------
    @router.get("/login")
    def login_form(request: Request, next: str = "/") -> Response:
        if not auth.enabled or auth.is_signed_in(request):
            return _see(safe_next(next))
        return render(request, "login.html", next=safe_next(next))

    @router.post("/login")
    def login(request: Request, password: Annotated[str, Form()] = "", next: Annotated[str, Form()] = "/") -> Response:
        client = client_address(request)
        if auth.throttle.blocked(client):
            return render(request, "login.html", 429, next=safe_next(next),
                          error="Too many failed attempts. Wait a few minutes, then try again.")
        if not auth.check_password(password):
            auth.throttle.record_failure(client)
            return render(request, "login.html", 401, next=safe_next(next), error="That password isn't right.")
        response = _see(safe_next(next))
        auth.sign_in(response)
        return response

    @router.post("/logout")
    def logout() -> Response:
        response = _see("/login")
        auth.sign_out(response)
        return response

    # ---- projects ------------------------------------------------------------
    @router.get("/")
    def home(request: Request) -> HTMLResponse:
        return render(request, "home.html", projects=store.list_projects())

    @router.post("/projects")
    def create_project(name: Annotated[str, Form()]) -> Response:
        p = store.create_project(name.strip()[:120] or "Untitled")
        return _see(f"/p/{p['id']}/connect")

    @router.post("/demo")
    def demo() -> Response:
        return _see(f"/p/{load_demo(store, redact_secrets=settings.redact_secrets)['id']}")

    @router.get("/p/{pid}")
    def overview(request: Request, pid: Id) -> HTMLResponse:
        return render(request, "project.html", project=services.project(pid), counts=store.project_counts(pid),
                      incidents=store.page_incidents(pid, limit=5)[0],
                      findings=store.page_findings(pid, status="open", limit=6)[0],
                      decisions=store.page_decisions(pid, risk="high", limit=5)[0],
                      analysis_error=jobs.analysis_error(pid))

    @router.get("/p/{pid}/settings")
    def project_settings(request: Request, pid: Id) -> HTMLResponse:
        return render(request, "settings.html", project=services.project(pid), counts=store.project_counts(pid),
                      redaction=settings.redact_secrets, analysis_error=jobs.analysis_error(pid))

    @router.post("/p/{pid}/settings")
    def rename_project(pid: Id, name: Annotated[str, Form()]) -> Response:
        services.project(pid)
        if name.strip():
            store.rename_project(pid, name.strip()[:120])
        return _see(f"/p/{pid}/settings")

    @router.post("/p/{pid}/token")
    def rotate_token(pid: Id) -> Response:
        services.project(pid)
        store.rotate_ingest_token(pid)
        return _see(f"/p/{pid}/connect#token")

    @router.post("/p/{pid}/delete")
    def delete_project(request: Request, pid: Id, confirm: Annotated[str, Form()] = "") -> Response:
        project = services.project(pid)
        if confirm.strip() != project["name"]:
            return render(request, "settings.html", 400, project=project, counts=store.project_counts(pid),
                          redaction=settings.redact_secrets, analysis_error=None,
                          delete_error="Nothing was deleted: the name you typed doesn't match this project.")
        store.delete_project(pid)
        return _see("/")

    @router.post("/p/{pid}/analyze")
    def analyze(pid: Id, api_key: Annotated[str, Form()] = "") -> Response:
        services.project(pid)
        jobs.reanalyze(pid, choose_client(api_key, settings.llm_enabled))
        return _see(f"/p/{pid}/settings")

    # ---- data in ---------------------------------------------------------------
    def connect_page(request: Request, project: dict[str, Any], **ctx: Any) -> HTMLResponse:
        return render(request, "connect.html", project=project, base=ingest_base_url(request),
                      ingestions=store.list_ingestions(project["id"], limit=15), redaction=settings.redact_secrets,
                      max_mb=settings.max_upload_mb, **ctx)

    @router.get("/p/{pid}/connect")
    def connect(request: Request, pid: Id) -> HTMLResponse:
        return connect_page(request, services.project(pid))

    def _ingest_upload(pid: int, name: str, content: bytes) -> dict[str, Any]:
        if len(content) > settings.max_upload_bytes:
            return {"file": name, "error": f"Larger than the {settings.max_upload_mb} MB limit"}
        try:
            return {"file": name, **services.ingestor.file(pid, content, name)}
        except (UnsupportedFormat, OTLPDecodeError) as exc:
            return {"file": name, "error": str(exc)}

    @router.post("/p/{pid}/upload")
    async def upload(request: Request, pid: Id, files: Annotated[list[UploadFile], File()]) -> HTMLResponse:
        project = await run_in_threadpool(services.project, pid)
        results = [await run_in_threadpool(_ingest_upload, pid, f.filename or "upload", await f.read()) for f in files]
        await run_in_threadpool(jobs.analyze_now, pid)  # rules are fast, so findings are there on the next page
        return await run_in_threadpool(connect_page, request, project, upload_results=results)

    # ---- findings, decisions, sessions --------------------------------------------
    @router.get("/p/{pid}/findings")
    def findings(request: Request, pid: Id, status: FindingStatus | Literal["all"] = "open",
                 severity: Severity | Blank = "", page: PageNumber = 1) -> HTMLResponse:
        project = services.project(pid)
        rows, pager = paged(page, PAGE_SIZE, lambda limit, offset: store.page_findings(
            pid, status=None if status == "all" else status, severity=severity or None, limit=limit, offset=offset))
        return render(request, "findings.html", project=project, findings=rows, pager=pager, status=status, severity=severity,
                      counts=store.finding_counts(pid), playbooks={f["detector"]: playbook_for(f["detector"]) for f in rows},
                      params={"status": status, "severity": severity})

    @router.post("/p/{pid}/findings/{fid}")
    def triage(pid: Id, fid: Id, status: Annotated[FindingStatus, Form()], back: Annotated[str, Form()] = "") -> Response:
        services.finding(pid, fid)
        store.set_finding_status(fid, status)
        back = safe_next(back)
        return _see(back if back.startswith(f"/p/{pid}/") else f"/p/{pid}/findings")

    @router.get("/p/{pid}/decisions")
    def decisions(request: Request, pid: Id, q: str = "", risk: Risk | Blank = "",
                  actor: Literal["human", "agent", ""] = "", assumed: bool = False, page: PageNumber = 1) -> HTMLResponse:
        project = services.project(pid)
        rows, pager = paged(page, PAGE_SIZE, lambda limit, offset: store.page_decisions(
            pid, query=q.strip() or None, risk=risk or None, actor=actor or None, assumed_only=assumed, limit=limit, offset=offset))
        return render(request, "decisions.html", project=project, decisions=rows, pager=pager, q=q, risk=risk, actor=actor,
                      assumed=assumed, params={"q": q, "risk": risk, "actor": actor, "assumed": "1" if assumed else ""})

    @router.get("/p/{pid}/sessions")
    def sessions(request: Request, pid: Id, q: str = "", page: PageNumber = 1) -> HTMLResponse:
        project = services.project(pid)
        rows, pager = paged(page, PAGE_SIZE, lambda limit, offset: store.page_sessions(pid, q.strip() or None, limit, offset))
        return render(request, "sessions.html", project=project, sessions=rows, pager=pager, q=q, params={"q": q})

    @router.get("/p/{pid}/sessions/{sid}")
    def session(request: Request, pid: Id, sid: Id, event: Reference = None, page: PageNumber = 1) -> HTMLResponse:
        """One page of a session's events. ``event`` opens the page that holds that event."""
        project, found = services.project(pid), services.session(pid, sid)
        target = store.get_event(event) if event else None
        if target and target["session_id"] == sid:
            page = store.event_position(target) // EVENTS_PER_PAGE + 1
        pager = Pager(page, EVENTS_PER_PAGE, found["event_count"])
        decisions, findings = store.decisions_for_session(sid), store.findings_for_session(sid)
        marks: dict[int, dict[str, list[dict[str, Any]]]] = {}
        for kind, rows in (("decisions", decisions), ("findings", findings)):
            for row in rows:
                if row["event_id"]:
                    marks.setdefault(row["event_id"], {"decisions": [], "findings": []})[kind].append(row)
        return render(request, "session.html", project=project, session=found, decisions=decisions, findings=findings,
                      events=store.events_for_session(sid, EVENTS_PER_PAGE, pager.offset), marks=marks, pager=pager,
                      agents=store.agents_in_session(sid), params={})

    # ---- incidents -------------------------------------------------------------------
    @router.get("/p/{pid}/incidents")
    def incidents(request: Request, pid: Id, status: ResponseStatus | Blank = "", page: PageNumber = 1) -> HTMLResponse:
        project = services.project(pid)
        rows, pager = paged(page, PAGE_SIZE, lambda limit, offset: store.page_incidents(
            pid, response_status=status or None, limit=limit, offset=offset))
        return render(request, "incidents.html", project=project, incidents=rows, pager=pager, status=status,
                      params={"status": status})

    @router.get("/p/{pid}/incidents/new")
    def new_incident(request: Request, pid: Id, finding: Reference = None) -> HTMLResponse:
        project = services.project(pid)
        source = services.finding(pid, finding) if finding else None
        return render(request, "incident_new.html", project=project, finding=source)

    @router.post("/p/{pid}/incidents")
    def create_incident(pid: Id, title: Annotated[str, Form()], description: Annotated[str, Form()],
                        api_key: Annotated[str, Form()] = "") -> Response:
        services.project(pid)
        iid = store.create_incident(pid, title.strip()[:200] or "Untitled incident", description.strip()[:8000])
        jobs.investigate(iid, choose_client(api_key, settings.llm_enabled))
        return _see(f"/p/{pid}/incidents/{iid}")

    @router.get("/p/{pid}/incidents/{iid}")
    def incident(request: Request, pid: Id, iid: Id) -> HTMLResponse:
        project, found = services.project(pid), services.incident(pid, iid)
        report = found["report"] if isinstance(found["report"], dict) else None
        cited = {item["event_id"] for section in CITING_SECTIONS
                 for item in (report or {}).get(section, []) if item.get("event_id")}
        events = {eid: ev for eid in cited if (ev := store.get_event(eid)) and ev["project_id"] == pid}
        actions = store.list_actions(iid)
        return render(request, "incident.html", project=project, incident=found, report=report, events=events,
                      log_entries=store.incident_log(iid), notes=store.list_notes(iid), actions=actions,
                      action_groups=[(label, [a for a in actions if a["category"] == category])
                                     for category, label in REMEDIATION_LABELS.items()],
                      live=found["status"] in ACTIVE_RUN_STATUSES)

    @router.post("/p/{pid}/incidents/{iid}/run")
    def rerun(pid: Id, iid: Id, api_key: Annotated[str, Form()] = "") -> Response:
        services.incident(pid, iid)
        jobs.investigate(iid, choose_client(api_key, settings.llm_enabled))  # a second click joins the run in progress
        return _see(f"/p/{pid}/incidents/{iid}")

    @router.post("/p/{pid}/incidents/{iid}/cancel")
    def cancel(pid: Id, iid: Id) -> Response:
        services.incident(pid, iid)
        store.request_cancel(iid)
        return _see(f"/p/{pid}/incidents/{iid}")

    @router.post("/p/{pid}/incidents/{iid}/status")
    def set_status(pid: Id, iid: Id, status: Annotated[ResponseStatus, Form()]) -> Response:
        services.incident(pid, iid)
        store.set_response_status(iid, status)
        return _see(f"/p/{pid}/incidents/{iid}")

    @router.post("/p/{pid}/incidents/{iid}/actions/{aid}")
    def set_action(pid: Id, iid: Id, aid: Id, done: Annotated[bool, Form()]) -> Response:
        services.incident(pid, iid)
        if not store.set_action_done(iid, aid, done):
            raise HTTPException(404, "This action no longer exists. The investigation may have been run again.")
        return _see(f"/p/{pid}/incidents/{iid}#response")

    @router.post("/p/{pid}/incidents/{iid}/notes")
    def add_note(pid: Id, iid: Id, text: Annotated[str, Form()]) -> Response:
        services.incident(pid, iid)
        if text.strip():
            store.add_incident_note(iid, text.strip())
        return _see(f"/p/{pid}/incidents/{iid}#activity")

    @router.get("/p/{pid}/incidents/{iid}/log")
    def incident_log(pid: Id, iid: Id, after: Annotated[int, Query(ge=0, le=MAX_ID)] = 0) -> JSONResponse:
        """Live investigation log: entries after ``after`` plus the run's status, for the page to poll."""
        found = services.incident(pid, iid)
        return JSONResponse({"status": found["status"], "entries": store.incident_log(iid, after)})

    @router.get("/p/{pid}/incidents/{iid}/report.md")
    def incident_markdown(pid: Id, iid: Id) -> PlainTextResponse:
        found = services.incident(pid, iid)
        if not isinstance(found["report"], dict):
            raise HTTPException(404, "This incident has no report yet.")
        return PlainTextResponse(to_markdown(found, found["report"], store.list_actions(iid), store.list_notes(iid)),
                                 media_type="text/markdown",
                                 headers={"Content-Disposition": f'attachment; filename="incident-{iid}.md"'})

    return router
