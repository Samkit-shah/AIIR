"""JSON API, for wiring AIIR into ticketing, SIEM and CI. Sign in with HTTP basic auth.

The response models are the contract: a new database column stays private until it is added here.
"""

from __future__ import annotations

from typing import Annotated, Any, Generic, Literal, TypeVar

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field, StringConstraints

from ..llm import choose_client
from ..models import FindingStatus, ResponseStatus, Risk, Severity
from .services import MAX_ID, Id, Services

T = TypeVar("T")
Limit = Annotated[int, Query(ge=1, le=500)]
Offset = Annotated[int, Query(ge=0, le=MAX_ID)]
InvestigationStatus = Literal["open", "queued", "running", "done", "failed", "cancelled"]


# ---- requests --------------------------------------------------------------
class NewProject(BaseModel):
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)]


class NewIncident(BaseModel):
    title: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
    description: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=8000)]
    investigate: bool = Field(True, description="Start an investigation right away.")


class FindingUpdate(BaseModel):
    status: FindingStatus


class IncidentUpdate(BaseModel):
    response_status: ResponseStatus


# ---- responses ---------------------------------------------------------------
class Page(BaseModel, Generic[T]):
    items: list[T]
    total: int
    limit: int
    offset: int


class Project(BaseModel):
    id: int
    name: str
    created_at: str
    session_count: int
    open_finding_count: int
    incident_count: int


class CreatedProject(BaseModel):
    id: int
    name: str
    created_at: str
    ingest_token: str = Field(description="Shown in this response only. Exporters send it as a bearer token.")


class Session(BaseModel):
    id: int
    session_key: str
    source: str
    title: str | None
    user: str | None
    started_at: str | None
    ended_at: str | None
    event_count: int
    finding_count: int
    decision_count: int
    analyzed_at: str | None
    analysis_mode: str | None = Field(description="claude, heuristic or mixed; null until analysed.")


class Finding(BaseModel):
    id: int
    session_id: int
    event_id: int | None
    detector: str
    severity: Severity
    title: str
    detail: str | None
    status: FindingStatus
    created_at: str


class Decision(BaseModel):
    id: int
    session_id: int
    event_id: int | None
    ts: str | None
    actor: str
    agent: str | None
    summary: str
    rationale: str | None
    alternatives: list[str]
    assumptions: list[str]
    category: str | None
    risk: str
    artifacts: list[str]
    evidence_event_ids: list[int]
    origin: str


class IncidentSummary(BaseModel):
    id: int
    title: str
    description: str
    created_at: str
    finished_at: str | None
    response_status: ResponseStatus = Field(description="How far people have got with the response.")
    investigation_status: InvestigationStatus = Field(validation_alias="status", description="The latest investigation run.")
    investigated_by: str | None = Field(validation_alias="mode", description="claude or heuristic.")
    error: str | None
    report: dict[str, Any] | None


class Action(BaseModel):
    id: int
    category: str
    text: str
    done_at: str | None


class Note(BaseModel):
    ts: str
    kind: str
    text: str


class Incident(IncidentSummary):
    """The incident with its report, response checklist and activity."""

    actions: list[Action]
    notes: list[Note]


def build_router(services: Services) -> APIRouter:
    router = APIRouter(prefix="/api/v1", tags=["AIIR"])
    store = services.store

    def page(found: tuple[list[dict[str, Any]], int], limit: int, offset: int) -> dict[str, Any]:
        items, total = found
        return {"items": items, "total": total, "limit": limit, "offset": offset}

    def incident_detail(pid: int, iid: int) -> dict[str, Any]:
        return {**services.incident(pid, iid), "actions": store.list_actions(iid), "notes": store.list_notes(iid)}

    @router.get("/projects", response_model=Page[Project])
    def list_projects(limit: Limit = 50, offset: Offset = 0) -> Any:
        rows = store.list_projects()
        return page((rows[offset:offset + limit], len(rows)), limit, offset)

    @router.post("/projects", status_code=201, response_model=CreatedProject)
    def create_project(body: NewProject) -> Any:
        return store.create_project(body.name)

    @router.get("/projects/{pid}/sessions", response_model=Page[Session])
    def list_sessions(pid: Id, q: str | None = None, limit: Limit = 50, offset: Offset = 0) -> Any:
        services.project(pid)
        return page(store.page_sessions(pid, q, limit, offset), limit, offset)

    @router.get("/projects/{pid}/findings", response_model=Page[Finding])
    def list_findings(pid: Id, status: FindingStatus | None = None, severity: Severity | None = None,
                      limit: Limit = 50, offset: Offset = 0) -> Any:
        services.project(pid)
        return page(store.page_findings(pid, status=status, severity=severity, limit=limit, offset=offset), limit, offset)

    @router.patch("/projects/{pid}/findings/{fid}", response_model=Finding)
    def update_finding(pid: Id, fid: Id, body: FindingUpdate) -> Any:
        services.finding(pid, fid)
        store.set_finding_status(fid, body.status)
        return services.finding(pid, fid)

    @router.get("/projects/{pid}/decisions", response_model=Page[Decision])
    def list_decisions(pid: Id, q: str | None = None, risk: Risk | None = None,
                       actor: Literal["human", "agent"] | None = None, assumed: bool = False, limit: Limit = 50,
                       offset: Offset = 0) -> Any:
        """``assumed`` keeps only decisions that rest on an assumption."""
        services.project(pid)
        return page(store.page_decisions(pid, query=q, risk=risk, actor=actor, assumed_only=assumed, limit=limit,
                                         offset=offset), limit, offset)

    @router.get("/projects/{pid}/incidents", response_model=Page[IncidentSummary])
    def list_incidents(pid: Id, response_status: ResponseStatus | None = None, limit: Limit = 50, offset: Offset = 0) -> Any:
        services.project(pid)
        return page(store.page_incidents(pid, response_status=response_status, limit=limit, offset=offset), limit, offset)

    @router.post("/projects/{pid}/incidents", status_code=201, response_model=Incident)
    def create_incident(pid: Id, body: NewIncident) -> Any:
        services.project(pid)
        iid = store.create_incident(pid, body.title, body.description)
        if body.investigate:
            services.jobs.investigate(iid, choose_client(None, services.settings.llm_enabled))
        return incident_detail(pid, iid)

    @router.get("/projects/{pid}/incidents/{iid}", response_model=Incident)
    def get_incident(pid: Id, iid: Id) -> Any:
        return incident_detail(pid, iid)

    @router.patch("/projects/{pid}/incidents/{iid}", response_model=Incident)
    def update_incident(pid: Id, iid: Id, body: IncidentUpdate) -> Any:
        services.incident(pid, iid)
        store.set_response_status(iid, body.response_status)
        return incident_detail(pid, iid)

    @router.post("/projects/{pid}/incidents/{iid}/investigations", status_code=202, response_model=Incident)
    def start_investigation(pid: Id, iid: Id) -> Any:
        services.incident(pid, iid)
        if not services.jobs.investigate(iid, choose_client(None, services.settings.llm_enabled)):
            raise HTTPException(409, "This incident is already being investigated.")
        return incident_detail(pid, iid)

    return router
