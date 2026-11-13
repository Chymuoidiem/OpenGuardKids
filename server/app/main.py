from contextlib import asynccontextmanager
import asyncio
import logging
import time

from starlette.concurrency import run_in_threadpool

from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException

from . import agent_control, auth, devices, privacy, reports, resources, quota
from .config import Settings
from .db import make_engine
from .http import API, ApiError, ApiMiddleware, browser, engine, error_response, rate
from .security import passwords, token


def browser_rate(request: Request):
    if request.url.path in {
        API + "/auth/csrf", API + "/auth/login", API + "/auth/register",
        API + "/auth/device/refresh", API + "/enroll/complete",
    }:
        return
    with Session(engine(request)) as db:
        actor = browser(db, request, required=False)
        if actor:
            read = request.method == "GET"
            rate(request, "browser-read" if read else "browser-write",
                 actor.user.id, 120 if read else 30, 60)


def create_app(config: Settings | None = None, *, clock=time.time):
    config = config if config is not None else Settings.from_env()
    database = make_engine(config.database_url)

    async def maintenance(stop, app):
        while not stop.is_set():
            try:
                await run_in_threadpool(privacy.clean_expired, database, int(app.state.clock()))
            except OperationalError:
                logging.getLogger(__name__).exception("Privacy maintenance failed")
            try:
                await asyncio.wait_for(stop.wait(), timeout=900)
            except TimeoutError:
                pass

    @asynccontextmanager
    async def lifespan(_app):
        stop = asyncio.Event()
        cleanup = asyncio.create_task(maintenance(stop, _app))
        try:
            yield
        finally:
            stop.set()
            await cleanup
            database.dispose()

    app = FastAPI(title="OpenGuard Kids API", version="1.0", lifespan=lifespan)
    app.state.settings = config
    app.state.engine = database
    app.state.clock = clock
    app.state.dummy_password_hash = passwords.hash(token())
    app.add_middleware(ApiMiddleware)

    @app.exception_handler(ApiError)
    async def api_error(request, error):
        return error_response(request, error)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request, error):
        fields = [
            {"field": ".".join(str(part) for part in issue["loc"][1:]), "code": issue["type"]}
            for issue in error.errors()
        ]
        return error_response(request, ApiError(422, "schema", "Dữ liệu không đúng định dạng."), fields)

    @app.exception_handler(OperationalError)
    async def database_error(request, error):
        if ((getattr(error.orig, "sqlite_errorcode", 0) or 0) & 0xff) in (5, 6):
            return error_response(request, ApiError(503, "database_busy", "Hãy thử lại.", retry=1))
        raise error

    @app.exception_handler(HTTPException)
    async def http_error(request, error):
        if not request.url.path.startswith(API + "/"):
            from fastapi.exception_handlers import http_exception_handler
            return await http_exception_handler(request, error)
        response = error_response(request, ApiError(error.status_code, "http_error", "Yêu cầu không hợp lệ."))
        response.headers.update(error.headers or {})
        return response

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
        from pathlib import Path
        from fastapi.responses import HTMLResponse
        return HTMLResponse(Path(__file__).with_name("f1.html").read_text(encoding="utf-8"),
                            headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
                                     "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY"})
    @app.get("/dashboard.js", include_in_schema=False)
    def dashboard_script():
        from pathlib import Path
        from fastapi.responses import FileResponse

        return FileResponse(Path(__file__).with_name("dashboard.js"), media_type="text/javascript",
                            headers={"X-Content-Type-Options": "nosniff"})

    @app.get("/privacy", include_in_schema=False)
    @app.get("/privacy/child", include_in_schema=False)
    def privacy_page(request: Request):
        from pathlib import Path
        from fastapi.responses import PlainTextResponse

        name = "PRIVACY_CHILD.md" if request.url.path.endswith("/child") else "PRIVACY.md"
        content = (Path(__file__).parents[2] / "docs" / name).read_text(encoding="utf-8")
        return PlainTextResponse(content, headers={"X-Content-Type-Options": "nosniff"})

    return app
