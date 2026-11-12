from contextlib import asynccontextmanager
import time

from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException

from . import auth, devices, resources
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

    @asynccontextmanager
    async def lifespan(_app):
        try:
            yield
        finally:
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
    app.include_router(api)
    return app
