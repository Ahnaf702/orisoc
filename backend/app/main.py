"""FastAPI application."""

import logging
import re
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException

from app import __version__
from app.api import (
    access,
    admin,
    ai,
    alerts,
    assets,
    assistant,
    auth,
    banking,
    behavior,
    cases,
    chains,
    collection,
    compliance,
    console_boards,
    dashboards,
    delivery,
    detections,
    documents,
    events,
    evidence,
    governance,
    hunting,
    ingest,
    insight,
    integrations,
    intel,
    logs,
    mcp,
    onboarding,
    proposals,
    reporting,
    reports,
    response,
    soc,
    sources,
    work,
)
from app.api.deps import build_services
from app.api.metrics import Metrics
from app.core.config import Settings, get_settings
from app.core.errors import AppError
from app.core.logging import configure_logging, request_id_var
from app.siem.plugins import load_plugins

logger = logging.getLogger("app")
_REQUEST_ID = re.compile(r"^[A-Za-z0-9_-]{8,64}$")


def _shown(path: str) -> str:
    """The address of a webhook holds its key."""
    return f"{logs.HOOKS}/***" if path.startswith(f"{logs.HOOKS}/") else path


def _error(status: int, code: str, message: str, details: Any = None) -> JSONResponse:
    body: dict[str, Any] = {
        "code": code, "message": message, "request_id": request_id_var.get(),
    }  # fmt: skip
    if details:
        body["details"] = details
    return JSONResponse({"error": body}, status_code=status)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level)
    load_plugins(settings.plugins_dir)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        services = await run_in_threadpool(build_services, settings)
        app.state.services = services
        metrics.watch(services.platform)
        if settings.seed_demo_users:
            await run_in_threadpool(services.users.ensure_demo_users)
        logger.info("started", extra={"env": settings.app_env, "ai_provider": settings.ai_provider})
        yield
        services.platform.close()

    metrics = Metrics()
    app = FastAPI(
        title="OriSOC — AI-Powered Security Operations Center",
        version=__version__,
        lifespan=lifespan,
        docs_url=None if settings.app_env == "production" else "/api/docs",
        redoc_url=None,
        openapi_url=None if settings.app_env == "production" else "/api/openapi.json",
    )

    @app.middleware("http")
    async def request_context(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        supplied = request.headers.get("x-request-id", "")
        request_id = supplied if _REQUEST_ID.match(supplied) else uuid4().hex
        token = request_id_var.set(request_id)
        started = time.perf_counter()
        try:
            try:
                response = await call_next(request)
            except Exception:
                logger.exception("unhandled_error", extra={"path": _shown(request.url.path)})
                response = _error(500, "internal_error", "Something went wrong on the server.")
            response.headers["X-Request-ID"] = request_id
            response.headers.setdefault("Cache-Control", "no-store")
            if request.url.path not in ("/healthz", "/readyz", "/metrics"):
                metrics.seen(
                    request.method,
                    request.scope,
                    response.status_code,
                    time.perf_counter() - started,
                )
                # The path only: query strings can hold filter values.
                logger.info(
                    "request",
                    extra={
                        "method": request.method, "path": _shown(request.url.path),
                        "status": response.status_code,
                        "duration_ms": round((time.perf_counter() - started) * 1000, 1),
                        "user_id": getattr(request.state, "user_id", ""),
                    },
                )  # fmt: skip
            return response
        finally:
            request_id_var.reset(token)

    @app.exception_handler(AppError)
    async def app_error(_: Request, exc: AppError) -> JSONResponse:
        return _error(exc.status_code, exc.code, exc.message, exc.details)

    @app.exception_handler(RequestValidationError)
    async def validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
        # Input values are left out: they can hold passwords.
        details = [
            {"field": ".".join(str(p) for p in e["loc"]), "message": e["msg"]} for e in exc.errors()
        ]
        return _error(422, "validation_error", "Some values are not valid.", details)

    @app.exception_handler(HTTPException)
    async def http_error(_: Request, exc: HTTPException) -> JSONResponse:
        return _error(exc.status_code, "http_error", str(exc.detail))

    @app.get("/healthz", include_in_schema=False)
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz", include_in_schema=False)
    def readyz(request: Request) -> dict[str, str]:
        services = request.app.state.services
        services.db.query("SELECT 1", account="ro")
        services.pg.one("SELECT 1")
        return {"status": "ready", "version": __version__}

    @app.get("/metrics", include_in_schema=False)
    def read_metrics() -> Response:
        return Response(metrics.text(), media_type="text/plain; version=0.0.4")

    api = APIRouter(prefix="/api/v1")
    for module in (
        work, insight, auth, dashboards, events, ingest, assistant, admin,
        soc, logs, alerts, detections, intel, sources,
        cases, assets, behavior, response, hunting, reports, collection, integrations, chains, ai,
        documents, delivery, proposals, governance, banking, access, evidence, compliance,
        reporting, console_boards, mcp, onboarding,
    ):  # fmt: skip
        api.include_router(module.router)
    api.include_router(logs.hooks_router)
    app.include_router(api)
    app.include_router(logs.collector_router)
    return app
