from contextlib import asynccontextmanager
import asyncio
import json
import logging
from pathlib import Path
import time

from starlette.concurrency import run_in_threadpool

from fastapi import APIRouter, Depends, FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException

from . import agent_control, auth, devices, privacy, reports, resources, quota
from .config import Settings
from .db import make_engine
from .festive_sync import FestiveAudioCoordinator, resolve_safe_theme_file
from .http import API, ApiError, ApiMiddleware, browser, engine, error_response, rate
from .live import LiveHub
from .security import passwords, token


DASHBOARD = Path(__file__).resolve().parents[2] / "dashboard"
AUDIO_THEMES = Path(__file__).resolve().parents[2] / "audio" / "themes"
DASHBOARD_CSP = ("default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; "
                 "img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; "
                 "frame-ancestors 'none'")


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
                await run_in_threadpool(privacy.clean_expired, database, int(app.state.clock()),
                                        config.journal_path)
            except OperationalError:
                logging.getLogger(__name__).exception("Privacy maintenance failed")
            try:
                await asyncio.wait_for(stop.wait(), timeout=900)
            except TimeoutError:
                pass

    @asynccontextmanager
    async def lifespan(_app):
        await run_in_threadpool(privacy.reapply_deletions, database, config.journal_path)
        stop = asyncio.Event()
        _app.state.shutdown = stop
        cleanup = asyncio.create_task(maintenance(stop, _app))
        try:
            yield
        finally:
            stop.set()
            _app.state.live.close()
            _app.state.festive.close()
            await cleanup
            database.dispose()

    app = FastAPI(title="OpenGuard Kids API", version="1.0", lifespan=lifespan, telemetry={
        "tracing": False, "metrics": False, "logs": False, "operation_spans": False,
        "auto_configure": False})
    app.state.settings = config
    app.state.engine = database
    app.state.clock = clock
    app.state.live = LiveHub()
    app.state.festive = FestiveAudioCoordinator(themes_dir=AUDIO_THEMES)
    app.state.shutdown = None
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
        return HTMLResponse((DASHBOARD / "index.html").read_text(encoding="utf-8"),
                            headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
                                     "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY",
                                     "Content-Security-Policy": DASHBOARD_CSP})
    @app.get("/dashboard.js", include_in_schema=False)
    def dashboard_script():
        return FileResponse(DASHBOARD / "dashboard.js", media_type="text/javascript",
                            headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})

    async def _festive_json_body(request: Request) -> dict:
        try:
            body = await request.json()
        except Exception:
            return {}
        return body if isinstance(body, dict) else {}

    @app.get("/festive-audio/playlist", include_in_schema=False)
    def festive_playlist(request: Request):
        return JSONResponse(
            request.app.state.festive.list_playlists(),
            headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
        )

    @app.get("/festive-audio/themes/{theme}/{filename}", include_in_schema=False)
    def festive_audio_file(theme: str, filename: str):
        resolved = resolve_safe_theme_file(AUDIO_THEMES, theme, filename)
        if resolved is None:
            return Response(status_code=404)
        file_path, mime = resolved
        return FileResponse(
            file_path,
            media_type=mime,
            headers={"Cache-Control": "no-cache", "X-Content-Type-Options": "nosniff"},
        )

    @app.post("/festive-audio/lease", include_in_schema=False)
    async def festive_lease(request: Request):
        body = await _festive_json_body(request)
        client_host = request.client.host if request.client else None
        return JSONResponse(
            request.app.state.festive.handle_lease(body, client_host=client_host),
            headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
        )

    @app.post("/festive-audio/release", include_in_schema=False)
    async def festive_release(request: Request):
        body = await _festive_json_body(request)
        client_host = request.client.host if request.client else None
        return JSONResponse(
            request.app.state.festive.handle_release(body, client_host=client_host),
            headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
        )

    @app.post("/festive-audio/watch", include_in_schema=False)
    async def festive_watch(request: Request):
        body = await _festive_json_body(request)
        since_ver = int(body.get("since_ver") or 0)
        timeout = min(max(float(body.get("timeout_sec") or 12.0), 0.1), 30.0)
        kind = str(body.get("kind") or "desktop")
        client_id = str(body.get("client_id") or "")
        client_host = request.client.host if request.client else None
        festive = request.app.state.festive
        await festive.wait_for_update_async(
            since_ver,
            timeout=timeout,
            shutdown_ev=request.app.state.shutdown,
        )
        return JSONResponse(
            festive.snapshot_for_client(kind=kind, client_id=client_id, client_host=client_host),
            headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
        )

    @app.get("/festive-audio/stream", include_in_schema=False)
    async def festive_stream(request: Request, client_id: str = "", kind: str = "web"):
        client_host = request.client.host if request.client else None
        festive = request.app.state.festive
        shutdown_ev = request.app.state.shutdown

        async def event_gen():
            last_ver = -1
            while not await request.is_disconnected():
                if shutdown_ev is not None and shutdown_ev.is_set():
                    break
                snap = festive.snapshot_for_client(kind=kind, client_id=client_id, client_host=client_host)
                ver = int(snap.get("state_ver") or 0)
                if ver != last_ver:
                    last_ver = ver
                    yield f"event: festive\ndata: {json.dumps(snap)}\n\n"
                cont = await festive.wait_for_update_async(last_ver, timeout=15.0, shutdown_ev=shutdown_ev)
                if not cont or festive._closed:
                    break
                await asyncio.sleep(0)

        return StreamingResponse(
            event_gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
        )

    @app.get("/privacy", include_in_schema=False)
    @app.get("/privacy/child", include_in_schema=False)
    def privacy_page(request: Request):
        from pathlib import Path
        from fastapi.responses import PlainTextResponse

        name = "PRIVACY_CHILD.md" if request.url.path.endswith("/child") else "PRIVACY.md"
        content = (Path(__file__).parents[2] / "docs" / name).read_text(encoding="utf-8")
        return PlainTextResponse(content, headers={"X-Content-Type-Options": "nosniff"})

    return app
