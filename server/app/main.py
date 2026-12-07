from contextlib import asynccontextmanager
import asyncio
import logging
from pathlib import Path
import time

import _ogk_rust
from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from sqlalchemy.exc import OperationalError
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException

from . import agent_control, auth, devices, privacy, reports, resources, quota
from .config import Settings
from .db import make_engine
from .http import API, ApiError, ApiMiddleware, error_response
from .live import LiveHub
from .security import passwords, token


DASHBOARD = Path(__file__).resolve().parents[2] / "dashboard"
DOCS_DIR = Path(__file__).resolve().parents[2] / "docs"
DASHBOARD_CSP = ("default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; "
                 "img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; "
                 "frame-ancestors 'none'")


def browser_rate(request: Request):
    return _ogk_rust.main_browser_rate(request)


def create_app(config: Settings | None = None, *, clock=time.time):
    config = config if config is not None else Settings.from_env()
    database = make_engine(config.database_url)
    lifespan = _ogk_rust.main_lifespan_factory(database, config.journal_path)

    app = FastAPI(title="OpenGuard Kids API", version="1.0", lifespan=lifespan, telemetry={
        "tracing": False, "metrics": False, "logs": False, "operation_spans": False,
        "auto_configure": False})
    native_db = _ogk_rust.NativeDbPool(config.database_url)
    database.dispose = native_db.wrap_dispose(database.dispose)
    app.state.settings = config
    app.state.engine = database
    app.state.native_db = native_db
    app.state.clock = clock
    app.state.live = LiveHub()
    app.state.shutdown = None
    app.state.dummy_password_hash = passwords.hash(token())
    app.add_middleware(ApiMiddleware)

    @app.exception_handler(ApiError)
    async def api_error(request, error):
        return _ogk_rust.http_error_response(request, error)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request, error):
        return _ogk_rust.main_validation_error(request, error)

    @app.exception_handler(OperationalError)
    async def database_error(request, error):
        return _ogk_rust.main_database_error(request, error)

    @app.exception_handler(HTTPException)
    async def http_error(request, error):
        handled = _ogk_rust.main_http_error(request, error)
        if handled is None:
            from fastapi.exception_handlers import http_exception_handler
            return await http_exception_handler(request, error)
        return handled

    api = APIRouter(prefix=API, dependencies=[Depends(browser_rate)])
    api.include_router(auth.router)
    api.include_router(devices.router)
    api.include_router(resources.router)
    api.include_router(agent_control.router)
    api.include_router(quota.router)
    api.include_router(reports.router)
    api.include_router(privacy.router)
    app.include_router(api)
    app.include_router(agent_control.socket_router, prefix=API)

    @app.get("/", include_in_schema=False)
    @app.get("/f1", include_in_schema=False)
    def f1_page():
        return _ogk_rust.main_f1_page(DASHBOARD)

    @app.get("/dashboard.js", include_in_schema=False)
    def dashboard_script():
        return _ogk_rust.main_dashboard_script(DASHBOARD)

    @app.get("/privacy", include_in_schema=False)
    @app.get("/privacy/child", include_in_schema=False)
    def privacy_page(request: Request):
        return _ogk_rust.main_privacy_page(DOCS_DIR, request)

    return app
