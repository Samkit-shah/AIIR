"""Builds the FastAPI app: wires services, security and the route modules together."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exception_handlers import http_exception_handler, request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from .. import __version__
from ..config import Settings, load_settings
from ..db import Store
from ..ingest import Ingestor
from ..jobs import JobRunner
from ..notify import Notifier
from . import api, otlp, pages, security
from .rendering import Renderer
from .services import Services

log = logging.getLogger(__name__)


def create_app(settings: Settings | None = None, store: Store | None = None, notifier: Notifier | None = None) -> FastAPI:
    settings = settings or load_settings()
    store = store or Store(settings.db_path)
    jobs = JobRunner(store, settings, notifier or Notifier(settings))
    services = Services(settings, store, Ingestor(store, settings.redact_secrets), jobs)
    auth = security.Authenticator(settings, store.secret_key)
    renderer = Renderer(settings, auth.enabled)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        jobs.start()
        yield
        jobs.stop()

    app = FastAPI(title="AIIR", version=__version__, lifespan=lifespan, docs_url=None, redoc_url=None,
                  openapi_url="/api/openapi.json")
    security.install(app, settings, auth)
    app.mount("/static", StaticFiles(directory=Path(__file__).parent / "static"), name="static")
    app.include_router(otlp.build_router(services))
    app.include_router(api.build_router(services))
    app.include_router(pages.build_router(services, renderer, auth))

    @app.get("/healthz", include_in_schema=False)
    def healthz() -> JSONResponse:
        try:
            store.ping()
        except Exception:
            log.exception("health check could not read the database")
            return JSONResponse({"ok": False}, status_code=503)
        return JSONResponse({"ok": True, "version": __version__})

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException) -> Response:
        if security.is_machine(request.url.path):
            return await http_exception_handler(request, exc)
        return _error_page(request, exc.status_code, str(exc.detail))

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request: Request, exc: RequestValidationError) -> Response:
        if security.is_machine(request.url.path):
            return await request_validation_exception_handler(request, exc)
        return _error_page(request, 422, "Part of this address or form isn't valid. Go back and check what you entered.")

    def _error_page(request: Request, status: int, detail: Any) -> Response:
        titles = {404: "Page not found", 413: "Upload too large", 422: "Invalid request"}
        if status == 404 and detail == "Not Found":
            detail = "There's nothing at this address."
        return renderer.page(request, "error.html", status, title=titles.get(status, "Something went wrong"), detail=detail)

    return app
