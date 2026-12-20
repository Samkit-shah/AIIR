"""FastAPI app: OTLP receiver, uploads, session timelines, decisions and incident investigations."""

from __future__ import annotations

import base64
import logging
import secrets
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .. import __version__
from ..agent import make_client, run_incident
from ..agent.report import to_markdown
from ..analysis import analyze_pending
from ..config import Settings, load_settings
from ..db import Store
from ..demo import load_demo
from ..ingest import UnsupportedFormat, ingest_file, ingest_otlp_logs, ingest_otlp_traces
from ..ingest.otlp import OTLPDecodeError

log = logging.getLogger("aiir")
HERE = Path(__file__).parent


def _when(iso: str | None, seconds: bool = False) -> str:
    """Format a stored ISO timestamp for people: 'Dec 17, 20:36'."""
    if not iso:
        return ""
    try:
        dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
    except ValueError:
        return iso[:16].replace("T", " ")
    return f"{dt:%b} {dt.day}, {dt:%H:%M:%S}" if seconds else f"{dt:%b} {dt.day}, {dt:%H:%M}"


def create_app(settings: Settings | None = None, store: Store | None = None) -> FastAPI:
    settings = settings or load_settings()
    store = store or Store(settings.db_path)
    executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="aiir-investigate")
    app = FastAPI(title="AIIR", version=__version__)
    app.state.store = store
    app.state.settings = settings
    app.state.executor = executor
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    templates = Jinja2Templates(directory=HERE / "templates")
    templates.env.globals.update(version=__version__, llm_enabled=lambda: settings.llm_enabled, model=settings.anthropic_model)
    templates.env.filters["when"] = _when

    # ---- optional single-password protection for the UI ------------------
    @app.middleware("http")
    async def basic_auth(request: Request, call_next):
        path = request.url.path
        if settings.admin_password and not (path.startswith(("/otlp/", "/v1/", "/static/")) or path == "/healthz"):
            header = request.headers.get("authorization", "")
            ok = False
            if header.lower().startswith("basic "):
                try:
                    _, _, pw = base64.b64decode(header[6:]).decode().partition(":")
                    ok = secrets.compare_digest(pw, settings.admin_password)
                except Exception:
                    ok = False
            if not ok:
                return Response("Authentication required", status_code=401,
                                headers={"WWW-Authenticate": 'Basic realm="AIIR"'})
        return await call_next(request)

    def page(request: Request, name: str, **ctx: Any) -> HTMLResponse:
        return templates.TemplateResponse(request, name, ctx)

    def project_or_404(pid: int) -> dict[str, Any]:
        p = store.get_project(pid)
        if not p:
            raise HTTPException(404, "project not found")
        return p

    def base_url(request: Request) -> str:
        if settings.public_url and "localhost" not in settings.public_url:
            return settings.public_url
        return str(request.base_url).rstrip("/")

    # ---- OTLP receiver ---------------------------------------------------
    def _token(request: Request) -> str | None:
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return request.headers.get("x-aiir-token")

    def _otlp_project(request: Request, pid: int | None) -> dict[str, Any]:
        token = _token(request)
        if not token:
            raise HTTPException(401, "missing ingest token (Authorization: Bearer <token>)")
        project = store.project_by_token(token)
        if not project or (pid is not None and project["id"] != pid):
            raise HTTPException(403, "invalid ingest token")
        return project

    async def _receive(request: Request, pid: int | None, signal: str) -> Response:
        project = _otlp_project(request, pid)
        body = await request.body()
        if len(body) > settings.max_upload_mb * 1024 * 1024:
            raise HTTPException(413, "payload too large")
        try:
            fn = ingest_otlp_traces if signal == "traces" else ingest_otlp_logs
            counts = fn(store, project["id"], body, request.headers.get("content-type"),
                        request.headers.get("content-encoding"))
        except OTLPDecodeError as exc:
            raise HTTPException(400, str(exc)) from exc
        log.info("otlp %s project=%s %s", signal, project["id"], counts)
        # An empty ExportTraceServiceResponse / ExportLogsServiceResponse.
        if "json" in (request.headers.get("content-type") or ""):
            return JSONResponse({})
        return Response(b"", media_type="application/x-protobuf")

    @app.post("/otlp/{pid}/v1/traces")
    async def otlp_traces(pid: int, request: Request) -> Response:
        return await _receive(request, pid, "traces")

    @app.post("/otlp/{pid}/v1/logs")
    async def otlp_logs(pid: int, request: Request) -> Response:
        return await _receive(request, pid, "logs")

    @app.post("/v1/traces")
    async def otlp_traces_root(request: Request) -> Response:
        return await _receive(request, None, "traces")

    @app.post("/v1/logs")
    async def otlp_logs_root(request: Request) -> Response:
        return await _receive(request, None, "logs")

    @app.post("/otlp/{pid}/v1/metrics")
    @app.post("/v1/metrics")
    async def otlp_metrics(request: Request, pid: int | None = None) -> Response:
        _otlp_project(request, pid)  # accepted and dropped: metrics carry no decisions
        return Response(b"", media_type="application/x-protobuf")

    # ---- UI ----------------------------------------------------------------
    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {"ok": True, "version": __version__, "llm": settings.llm_enabled}

    @app.get("/", response_class=HTMLResponse)
    def home(request: Request) -> HTMLResponse:
        return page(request, "home.html", projects=store.list_projects())

    @app.post("/projects")
    def create_project(name: str = Form(...)) -> RedirectResponse:
        p = store.create_project(name.strip()[:120] or "Untitled")
        return RedirectResponse(f"/p/{p['id']}/connect", status_code=303)

    @app.post("/demo")
    def demo() -> RedirectResponse:
        p = load_demo(store, client=_client(None), model=settings.anthropic_model)
        return RedirectResponse(f"/p/{p['id']}", status_code=303)

    @app.get("/p/{pid}", response_class=HTMLResponse)
    def project(request: Request, pid: int) -> HTMLResponse:
        p = project_or_404(pid)
        return page(request, "project.html", project=p, sessions=store.list_sessions(pid),
                    findings=store.findings_for_project(pid), incidents=store.list_incidents(pid),
                    pending=len(store.sessions_needing_analysis(pid)))

    @app.post("/p/{pid}/delete")
    def delete_project(pid: int) -> RedirectResponse:
        project_or_404(pid)
        store.delete_project(pid)
        return RedirectResponse("/", status_code=303)

    @app.get("/p/{pid}/connect", response_class=HTMLResponse)
    def connect(request: Request, pid: int) -> HTMLResponse:
        p = project_or_404(pid)
        return page(request, "connect.html", project=p, base=base_url(request))

    @app.post("/p/{pid}/upload", response_class=HTMLResponse)
    async def upload(request: Request, pid: int, files: list[UploadFile] = File(...)) -> HTMLResponse:
        p = project_or_404(pid)
        results = []
        for f in files:
            content = await f.read()
            if len(content) > settings.max_upload_mb * 1024 * 1024:
                results.append({"file": f.filename, "error": "file too large"})
                continue
            try:
                results.append({"file": f.filename, **ingest_file(store, pid, content, f.filename or "upload")})
            except (UnsupportedFormat, OTLPDecodeError, ValueError) as exc:
                results.append({"file": f.filename, "error": str(exc)})
        analyze_pending(store, pid)  # fast heuristic pass so findings show immediately
        return page(request, "connect.html", project=p, base=base_url(request), upload_results=results)

    @app.post("/p/{pid}/analyze")
    def analyze(pid: int, api_key: str = Form("")) -> RedirectResponse:
        project_or_404(pid)
        client = _client(api_key)
        store.reset_analysis(pid)
        analyze_pending(store, pid, client, settings.anthropic_model)
        return RedirectResponse(f"/p/{pid}", status_code=303)

    @app.get("/p/{pid}/sessions/{sid}", response_class=HTMLResponse)
    def session(request: Request, pid: int, sid: int) -> HTMLResponse:
        p = project_or_404(pid)
        s = store.get_session(sid)
        if not s or s["project_id"] != pid:
            raise HTTPException(404, "session not found")
        events = store.events_for_session(sid)
        decisions = store.decisions_for_session(sid)
        findings = store.findings_for_session(sid)
        by_event: dict[int, dict[str, list]] = {}
        for d in decisions:
            if d.get("event_id"):
                by_event.setdefault(d["event_id"], {"decisions": [], "findings": []})["decisions"].append(d)
        for f in findings:
            if f.get("event_id"):
                by_event.setdefault(f["event_id"], {"decisions": [], "findings": []})["findings"].append(f)
        agents = sorted({e.get("agent") or "" for e in events if e.get("agent")})
        return page(request, "session.html", project=p, session=s, events=events, decisions=decisions,
                    findings=findings, marks=by_event, agents=agents)

    @app.get("/p/{pid}/incidents/new", response_class=HTMLResponse)
    def new_incident(request: Request, pid: int) -> HTMLResponse:
        return page(request, "incident_new.html", project=project_or_404(pid))

    def _client(api_key: str | None) -> Any:
        key = (api_key or "").strip()
        if key:
            return make_client(key)
        if settings.llm_enabled:
            return make_client()
        return None

    def _start(incident_id: int, client: Any) -> None:
        store.update_incident(incident_id, status="queued", error=None)
        store.clear_incident_log(incident_id)
        store.add_incident_log(incident_id, "step", "Queued: waiting for a free investigator"
                               + ("" if client is not None else " (offline mode, no Anthropic key)"))

        def job() -> None:
            try:
                run_incident(store, incident_id, client, settings.anthropic_model)
            except Exception:
                pass  # already recorded on the incident

        executor.submit(job)

    @app.post("/p/{pid}/incidents")
    def create_incident(pid: int, title: str = Form(...), description: str = Form(...),
                        api_key: str = Form("")) -> RedirectResponse:
        project_or_404(pid)
        iid = store.create_incident(pid, title.strip()[:200], description.strip()[:8000])
        _start(iid, _client(api_key))
        return RedirectResponse(f"/p/{pid}/incidents/{iid}", status_code=303)

    @app.post("/p/{pid}/incidents/{iid}/run")
    def rerun(pid: int, iid: int, api_key: str = Form("")) -> RedirectResponse:
        inc = store.get_incident(iid)
        if not inc or inc["project_id"] != pid:
            raise HTTPException(404, "incident not found")
        _start(iid, _client(api_key))
        return RedirectResponse(f"/p/{pid}/incidents/{iid}", status_code=303)

    @app.get("/p/{pid}/incidents/{iid}", response_class=HTMLResponse)
    def incident(request: Request, pid: int, iid: int) -> HTMLResponse:
        p = project_or_404(pid)
        inc = store.get_incident(iid)
        if not inc or inc["project_id"] != pid:
            raise HTTPException(404, "incident not found")
        report = inc.get("report") if isinstance(inc.get("report"), dict) else None
        events: dict[int, dict[str, Any]] = {}
        if report:
            ids = {x.get("event_id") for key in ("timeline", "causal_chain", "root_cause_decisions")
                   for x in report.get(key, []) if x.get("event_id")}
            for eid in ids:
                ev = store.get_event(eid)
                if ev and ev["project_id"] == pid:
                    events[eid] = ev
        return page(request, "incident.html", project=p, incident=inc, report=report, events=events,
                    log_entries=store.incident_log(iid))

    @app.get("/p/{pid}/incidents/{iid}/log")
    def incident_log(pid: int, iid: int, after: int = 0) -> JSONResponse:
        """Live investigation log: entries after ``after`` plus the run's status, for the page to poll."""
        inc = store.get_incident(iid)
        if not inc or inc["project_id"] != pid:
            raise HTTPException(404, "incident not found")
        return JSONResponse({"status": inc["status"], "entries": store.incident_log(iid, after)})

    @app.get("/p/{pid}/incidents/{iid}/report.md")
    def incident_md(pid: int, iid: int) -> PlainTextResponse:
        inc = store.get_incident(iid)
        if not inc or inc["project_id"] != pid or not isinstance(inc.get("report"), dict):
            raise HTTPException(404, "report not ready")
        return PlainTextResponse(to_markdown(inc, inc["report"]), media_type="text/markdown",
                                 headers={"Content-Disposition": f'attachment; filename="incident-{iid}.md"'})

    @app.get("/p/{pid}/incidents/{iid}/report.json")
    def incident_json(pid: int, iid: int) -> JSONResponse:
        inc = store.get_incident(iid)
        if not inc or inc["project_id"] != pid:
            raise HTTPException(404, "incident not found")
        return JSONResponse(inc)

    return app
