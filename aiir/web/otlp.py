"""OTLP/HTTP receiver for live telemetry."""

from __future__ import annotations

import logging
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, Response

from ..ingest.otlp import OTLPDecodeError
from .services import Id, Services

log = logging.getLogger(__name__)


def _token(request: Request) -> str | None:
    scheme, _, value = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() == "bearer":
        return value.strip()
    return request.headers.get("x-aiir-token")


def _accepted(request: Request) -> Response:
    """An empty Export*ServiceResponse, in the encoding the exporter used."""
    if "json" in request.headers.get("content-type", ""):
        return JSONResponse({})
    return Response(b"", media_type="application/x-protobuf")


def build_router(services: Services) -> APIRouter:
    router = APIRouter(include_in_schema=False)

    def authorised_project(request: Request, pid: int | None) -> dict[str, Any]:
        token = _token(request)
        if not token:
            raise HTTPException(401, "missing ingest token (Authorization: Bearer <token>)")
        project = services.store.project_by_token(token)
        if not project or (pid is not None and project["id"] != pid):
            raise HTTPException(403, "invalid ingest token")
        return project

    async def receive(request: Request, pid: int | None, signal: Literal["traces", "logs"]) -> Response:
        project = await run_in_threadpool(authorised_project, request, pid)
        body = await request.body()
        ingest = services.ingestor.otlp_traces if signal == "traces" else services.ingestor.otlp_logs
        try:
            counts = await run_in_threadpool(ingest, project["id"], body, request.headers.get("content-type"),
                                             request.headers.get("content-encoding"))
        except OTLPDecodeError as exc:
            raise HTTPException(400, str(exc)) from exc
        log.info("otlp %s project=%s %s", signal, project["id"], counts)
        if counts["events"]:
            services.jobs.analyze_soon(project["id"])
        return _accepted(request)

    @router.post("/otlp/{pid}/v1/traces")
    async def traces(pid: Id, request: Request) -> Response:
        return await receive(request, pid, "traces")

    @router.post("/otlp/{pid}/v1/logs")
    async def logs(pid: Id, request: Request) -> Response:
        return await receive(request, pid, "logs")

    @router.post("/v1/traces")
    async def traces_by_token(request: Request) -> Response:
        return await receive(request, None, "traces")

    @router.post("/v1/logs")
    async def logs_by_token(request: Request) -> Response:
        return await receive(request, None, "logs")

    @router.post("/otlp/{pid}/v1/metrics")
    @router.post("/v1/metrics")
    def metrics(request: Request, pid: Id | None = None) -> Response:
        authorised_project(request, pid)  # accepted and dropped: metrics carry no decisions
        return _accepted(request)

    return router
