from contextlib import asynccontextmanager
import asyncio
import json
import logging
import math
from pathlib import Path
import time

from starlette.concurrency import run_in_threadpool

from fastapi import APIRouter, Depends, FastAPI, Request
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
            except Exception:
                # Keep the 90-day retention loop alive: one failed run (busy database, journal
                # I/O, corrupt journal) must not stop every later purge until a restart.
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
    app.state.festive = FestiveAudioCoordinator(clock=clock, themes_dir=AUDIO_THEMES)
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
        from pathlib import Path
        from fastapi.responses import FileResponse

        return FileResponse(DASHBOARD / "dashboard.js", media_type="text/javascript",
                            headers={"X-Content-Type-Options": "nosniff"})

    @app.get("/winter-light.webp", include_in_schema=False)
    def winter_illustrations():
        return FileResponse(DASHBOARD / "winter-light.webp", media_type="image/webp",
                            headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "public, max-age=86400"})

    async def _parse_festive_json(request: Request) -> dict:
        raw = await request.body()
        if len(raw) > 4096:
            raise HTTPException(status_code=400, detail="Payload too large")
        try:
            payload = json.loads(raw.decode("utf-8")) if raw else {}
        except (UnicodeDecodeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail="Invalid JSON") from exc
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="Invalid payload")
        return payload

    def _festive_json_response(data: dict) -> JSONResponse:
        return JSONResponse(
            data,
            headers={
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
            },
        )

    @app.get("/festive-audio/playlist", include_in_schema=False)
    def festive_audio_playlist():
        return _festive_json_response(app.state.festive.list_playlists())

    @app.get("/festive-audio/themes/{theme}/{filename}", include_in_schema=False)
    def festive_audio_theme_file(theme: str, filename: str):
        resolved = resolve_safe_theme_file(AUDIO_THEMES, theme, filename)
        if resolved is None:
            raise HTTPException(status_code=404, detail="Not found")
        path, media_type = resolved
        return FileResponse(
            path,
            media_type=media_type,
            headers={
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "public, max-age=86400",
            },
        )

    @app.post("/festive-audio/lease", include_in_schema=False)
    async def festive_audio_lease(request: Request):
        payload = await _parse_festive_json(request)
        client_host = request.client.host if request.client else ""
        return _festive_json_response(app.state.festive.handle_lease(payload, client_host=client_host))

    @app.post("/festive-audio/release", include_in_schema=False)
    async def festive_audio_release(request: Request):
        payload = await _parse_festive_json(request)
        client_host = request.client.host if request.client else ""
        return _festive_json_response(app.state.festive.handle_release(payload, client_host=client_host))

    @app.post("/festive-audio/watch", include_in_schema=False)
    async def festive_audio_watch(request: Request):
        payload = await _parse_festive_json(request)
        client_host = request.client.host if request.client else ""
        try:
            since_ver = int(payload.get("since_ver") or 0)
            raw_timeout = float(payload.get("timeout_sec") or 12.0)
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail="Invalid watch parameters") from exc
        if not math.isfinite(raw_timeout):
            raise HTTPException(status_code=400, detail="Invalid timeout")
        wait_sec = max(0.2, min(12.0, raw_timeout))
        shutdown_ev = getattr(request.app.state, "shutdown", None)
        if not await request.is_disconnected():
            await app.state.festive.wait_for_update_async(
                since_ver,
                timeout=wait_sec,
                shutdown_ev=shutdown_ev,
            )
        return _festive_json_response(
            app.state.festive.snapshot_for_client(
                kind=str(payload.get("kind") or "desktop"),
                client_id=str(payload.get("client_id") or "desktop-ui")[:80],
                client_host=client_host,
            )
        )

    @app.get("/festive-audio/stream", include_in_schema=False)
    async def festive_audio_stream(request: Request, client_id: str = "", kind: str = "web"):
        client_host = request.client.host if request.client else ""
        cid = client_id.strip()[:80]
        client_kind = "desktop" if kind == "desktop" else "web"
        shutdown_ev = getattr(request.app.state, "shutdown", None)
        coordinator = app.state.festive

        async def event_iter():
            last_ver = -1
            while True:
                if (shutdown_ev is not None and shutdown_ev.is_set()) or await request.is_disconnected():
                    break
                snap = coordinator.snapshot_for_client(
                    kind=client_kind,
                    client_id=cid,
                    client_host=client_host,
                )
                cur_ver = int(snap.get("state_ver") or 0)
                if cur_ver != last_ver:
                    last_ver = cur_ver
                    yield f"event: festive\ndata: {json.dumps(snap)}\n\n"
                else:
                    yield ": keepalive\n\n"
                ok = await coordinator.wait_for_update_async(
                    last_ver,
                    timeout=12.0,
                    shutdown_ev=shutdown_ev,
                )
                if not ok:
                    break

        return StreamingResponse(
            event_iter(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
            },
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
