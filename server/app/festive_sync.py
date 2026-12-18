"""Pure-Python coordinator for theme-folder music, SSE sync, and single-speaker lease."""

from __future__ import annotations

import asyncio
import hmac
import http.client
import json
import os
from pathlib import Path
import random
import re
import socket
import ssl
import sys
import threading
import time
from typing import Any
from urllib.parse import quote, urlsplit

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_AUDIO_THEMES_DIR = REPO_ROOT / "audio" / "themes"
ALLOWED_AUDIO_EXTS = {
    ".mp3": "audio/mpeg",
    ".wav": "audio/wav",
    ".ogg": "audio/ogg",
    ".m4a": "audio/mp4",
    ".aac": "audio/aac",
    ".flac": "audio/flac",
}
SAFE_THEME_RE = re.compile(r"^[a-z0-9_-]{1,40}\Z")
LEASE_TTL_SEC = 4.5
HANDOFF_GRACE_SEC = 1.15
DEFAULT_DURATION_SEC = 180.0
LOCAL_OFFLINE_RETRY_COOLDOWN = 2.5
FOLDER_RESCAN_INTERVAL_SEC = 0.8
WATCH_POLL_SLICE_SEC = 1.5


def _detect_local_host_ips() -> set[str]:
    ips = {"127.0.0.1", "::1", "localhost", "testclient", ""}
    try:
        host = socket.gethostname()
        for info in socket.getaddrinfo(host, None):
            addr = info[4][0]
            if "%" in addr:
                addr = addr.split("%", 1)[0]
            if addr.startswith("::ffff:"):
                addr = addr[7:]
            ips.add(addr)
    except OSError:
        pass
    return ips


def _normalize_client_host(host: str | None) -> str:
    raw = (host or "").strip()
    if "%" in raw:
        raw = raw.split("%", 1)[0]
    if raw.startswith("::ffff:"):
        raw = raw[7:]
    return raw


def resolve_theme_folder(themes_dir: Path, season: str | None) -> str:
    """Map UI season ('default' | 'christmas' | custom) to an audio/themes subfolder."""
    raw = str(season or "default").strip().lower()
    if raw == "christmas":
        return "christmas"
    if raw in ("default", "classic"):
        if (themes_dir / "classic").is_dir():
            return "classic"
        if (themes_dir / "default").is_dir():
            return "default"
        return "classic"
    if SAFE_THEME_RE.fullmatch(raw):
        return raw
    return "classic"


def scan_theme_audio_files(
    themes_dir: Path, theme: str
) -> tuple[list[str], tuple[tuple[str, int, int], ...]]:
    """Return sorted audio filenames and a change-detection signature inside themes_dir/theme."""
    if not SAFE_THEME_RE.fullmatch(theme):
        return [], ()
    try:
        base = themes_dir.resolve()
        folder = (base / theme).resolve()
    except OSError:
        return [], ()
    if folder.parent != base or not folder.is_dir():
        return [], ()

    entries: list[tuple[str, int, int]] = []
    try:
        for item in folder.iterdir():
            name = item.name
            if not name or name.startswith("."):
                continue
            if item.suffix.lower() not in ALLOWED_AUDIO_EXTS:
                continue
            try:
                if not item.is_file() or item.resolve().parent != folder:
                    continue
                st = item.stat()
            except OSError:
                continue
            entries.append((name, int(st.st_size), int(st.st_mtime_ns)))
    except OSError:
        return [], ()

    entries.sort(key=lambda e: e[0].casefold())
    return [e[0] for e in entries], tuple(entries)


def resolve_safe_theme_file(themes_dir: Path, theme: str, filename: str) -> tuple[Path, str] | None:
    """Resolve and validate a single audio file under themes_dir/theme without traversal."""
    if not SAFE_THEME_RE.fullmatch(theme):
        return None
    if (
        not filename
        or "\x00" in filename
        or filename.startswith(".")
        or "/" in filename
        or "\\" in filename
        or ".." in filename
    ):
        return None
    mime = ALLOWED_AUDIO_EXTS.get(Path(filename).suffix.lower())
    if not mime:
        return None
    try:
        base = themes_dir.resolve()
        theme_dir = (base / theme).resolve()
        file_path = (theme_dir / filename).resolve()
    except (OSError, ValueError):
        return None
    if theme_dir.parent != base or file_path.parent != theme_dir or not file_path.is_file():
        return None
    return file_path, mime


def _build_track_urls(theme: str, names: list[str]) -> tuple[list[str], list[str]]:
    web_urls = [f"/festive-audio/themes/{theme}/{quote(name)}" for name in names]
    rel_urls = [f"../audio/themes/{theme}/{quote(name)}" for name in names]
    return web_urls, rel_urls


class FestiveAudioCoordinator:
    """Thread-safe playlist, single-speaker lease, and instant change-stream coordinator."""

    def __init__(
        self,
        *,
        clock=time.time,
        themes_dir: Path | None = None,
        config_root: Path | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._async_subs: set[tuple[asyncio.AbstractEventLoop, asyncio.Event]] = set()
        self._closed = False
        self._clock = clock
        self._themes_dir = Path(themes_dir) if themes_dir is not None else DEFAULT_AUDIO_THEMES_DIR
        self._config_root = self._resolve_config_root(config_root)
        self._config_mtime_ns = -1
        self._local_ips = _detect_local_host_ips()
        self._season: str | None = None
        self._season_seq = 0
        self._state_ver = 1
        self._theme_tracks: dict[str, list[str]] = {}
        self._theme_sigs: dict[str, tuple[tuple[str, int, int], ...]] = {}
        self._theme_last_scan: dict[str, float] = {}
        self._track_index = 0
        self._track_epoch = 1
        self._track_started_at = 0.0
        self._track_durations: dict[tuple[str, str], float] = {}
        self._lease_owner: str | None = None
        self._lease_client_id: str | None = None
        self._lease_expires_at = 0.0
        self._handoff_target: str | None = None
        self._handoff_until = 0.0
        self._sync_from_central_config_locked(force=True)

    @staticmethod
    def _resolve_config_root(config_root: Path | None) -> Path | None:
        if config_root is not None:
            return Path(config_root)
        env_dir = os.environ.get("OGK_UI_CONFIG_DIR", "").strip()
        if env_dir:
            return Path(env_dir)
        if "PYTEST_CURRENT_TEST" in os.environ or "pytest" in sys.modules:
            return None
        return REPO_ROOT

    def _sync_from_central_config_locked(self, *, force: bool = False) -> bool:
        if self._config_root is None:
            return False
        cfg_path = self._config_root / ".ogk-launcher-config.json"
        try:
            st = cfg_path.stat()
            mtime_ns = int(st.st_mtime_ns)
        except OSError:
            return False
        if not force and mtime_ns == self._config_mtime_ns:
            return False
        self._config_mtime_ns = mtime_ns
        try:
            raw = json.loads(cfg_path.read_text(encoding="utf-8"))
        except Exception:
            return False
        if not isinstance(raw, dict):
            return False
        cfg_season = "christmas" if raw.get("season") == "christmas" else "default"
        try:
            cfg_seq = max(0, int(raw.get("season_seq") or 0))
        except (TypeError, ValueError):
            cfg_seq = 0
        if self._season is None:
            self._season = cfg_season
            self._season_seq = max(1, cfg_seq)
            return True
        if cfg_seq > self._season_seq or (cfg_seq == self._season_seq and cfg_season != self._season and not force):
            changed = self._season != cfg_season
            self._season = cfg_season
            self._season_seq = max(self._season_seq + 1 if changed else self._season_seq, cfg_seq)
            return changed
        return False

    def _persist_central_season_locked(self, season: str, seq: int) -> None:
        if self._config_root is None:
            return
        try:
            try:
                from .desktop_shell import save_ui_config
            except ImportError:
                from desktop_shell import save_ui_config  # type: ignore

            save_ui_config(self._config_root, {"season": season, "season_seq": int(seq)})
            cfg_path = self._config_root / ".ogk-launcher-config.json"
            if cfg_path.is_file():
                self._config_mtime_ns = int(cfg_path.stat().st_mtime_ns)
        except Exception:
            pass

    def is_same_host(self, client_host: str | None) -> bool:
        return _normalize_client_host(client_host) in self._local_ips

    def state_ver(self) -> int:
        with self._lock:
            return self._state_ver

    def _active_theme_locked(self) -> str:
        return resolve_theme_folder(self._themes_dir, self._season or "default")

    def subscribe_async(self) -> tuple[asyncio.AbstractEventLoop, asyncio.Event]:
        loop = asyncio.get_running_loop()
        ev = asyncio.Event()
        sub = (loop, ev)
        with self._lock:
            self._async_subs.add(sub)
        return sub

    def unsubscribe_async(self, sub: tuple[asyncio.AbstractEventLoop, asyncio.Event]) -> None:
        with self._lock:
            self._async_subs.discard(sub)

    def _notify_locked(self) -> None:
        self._cond.notify_all()
        for loop, ev in list(self._async_subs):
            try:
                if not loop.is_closed():
                    loop.call_soon_threadsafe(ev.set)
            except RuntimeError:
                self._async_subs.discard((loop, ev))

    def close(self) -> None:
        with self._lock:
            self._closed = True
            self._state_ver += 1
            self._notify_locked()

    def _refresh_theme_locked(self, theme: str, *, now: float, force: bool = False) -> bool:
        last_scan = self._theme_last_scan.get(theme, -1e9)
        if not force and theme in self._theme_tracks and (now - last_scan) < FOLDER_RESCAN_INTERVAL_SEC:
            return False
        self._theme_last_scan[theme] = now
        names, sig = scan_theme_audio_files(self._themes_dir, theme)
        if sig == self._theme_sigs.get(theme) and theme in self._theme_tracks:
            return False

        old_names = self._theme_tracks.get(theme, [])
        active_theme = self._active_theme_locked()
        old_name = (
            old_names[self._track_index]
            if theme == active_theme and 0 <= self._track_index < len(old_names)
            else None
        )
        self._theme_tracks[theme] = names
        self._theme_sigs[theme] = sig

        if theme == active_theme:
            if not names:
                self._track_index = 0
                self._track_epoch += 1
                self._track_started_at = 0.0
                self._lease_owner = None
                self._lease_client_id = None
                self._lease_expires_at = 0.0
                self._handoff_target = None
                self._handoff_until = 0.0
            elif old_name is not None and old_name in names:
                self._track_index = names.index(old_name)
            else:
                self._track_index = random.randrange(len(names))
                self._track_epoch += 1
                self._track_started_at = now
        return True

    def refresh_active_theme(self) -> bool:
        with self._lock:
            now = float(self._clock())
            cfg_changed = self._sync_from_central_config_locked()
            theme = self._active_theme_locked()
            changed = self._refresh_theme_locked(theme, now=now, force=True) or cfg_changed
            if changed:
                self._state_ver += 1
                self._notify_locked()
            return changed

    def _pick_next_track(self, total: int, current: int) -> int:
        if total <= 1:
            return 0
        candidates = [i for i in range(total) if i != current]
        return random.choice(candidates)

    def _expire_leases(self, now: float) -> bool:
        changed = False
        if self._lease_owner is not None and now >= self._lease_expires_at:
            self._lease_owner = None
            self._lease_client_id = None
            self._lease_expires_at = 0.0
            changed = True
        if self._handoff_target is not None and now >= self._handoff_until:
            self._handoff_target = None
            self._handoff_until = 0.0
            changed = True
        return changed

    def _roll_track_if_elapsed(self, now: float, theme: str, names: list[str]) -> tuple[float, float, bool]:
        if not names:
            return 0.0, DEFAULT_DURATION_SEC, False
        if self._track_index < 0 or self._track_index >= len(names):
            self._track_index = random.randrange(len(names))
            self._track_started_at = now
        cur_name = names[self._track_index]
        dur = self._track_durations.get((theme, cur_name), DEFAULT_DURATION_SEC)
        if self._track_started_at <= 0.0:
            self._track_started_at = now
        elapsed = max(0.0, now - self._track_started_at)
        rolled = False
        if (theme, cur_name) in self._track_durations and elapsed >= dur > 0.5:
            remainder = elapsed % dur
            self._track_index = self._pick_next_track(len(names), self._track_index)
            self._track_epoch += 1
            self._track_started_at = now - remainder
            cur_name = names[self._track_index]
            dur = self._track_durations.get((theme, cur_name), DEFAULT_DURATION_SEC)
            elapsed = max(0.0, now - self._track_started_at) % dur
            rolled = True
        return elapsed, dur, rolled

    def _fingerprint_locked(self, theme: str, sig: tuple[Any, ...]) -> tuple[Any, ...]:
        return (
            self._season,
            self._season_seq,
            theme,
            sig,
            self._track_index,
            self._track_epoch,
            self._lease_owner,
            self._lease_client_id,
            self._handoff_target,
        )

    def _build_snapshot_locked(
        self,
        *,
        kind: str,
        same_host: bool,
        theme: str,
        names: list[str],
        elapsed: float,
        dur: float,
        granted: bool,
        yield_requested: bool,
        retry_ms: int,
    ) -> dict[str, Any]:
        web_urls, rel_urls = _build_track_urls(theme, names)
        has_tracks = len(names) > 0
        idx = self._track_index if (has_tracks and 0 <= self._track_index < len(names)) else -1
        return {
            "ok": True,
            "server_online": True,
            "state_ver": self._state_ver,
            "season": self._season or "default",
            "season_seq": self._season_seq,
            "theme": theme,
            "track_count": len(names),
            "tracks": rel_urls if kind == "desktop" else web_urls,
            "track_index": idx,
            "track_name": names[idx] if idx >= 0 else None,
            "track_url": web_urls[idx] if idx >= 0 else None,
            "track_rel_url": rel_urls[idx] if idx >= 0 else None,
            "track_epoch": self._track_epoch,
            "position_sec": round(elapsed, 3) if has_tracks else 0.0,
            "duration_sec": round(dur, 3) if has_tracks else 0.0,
            "lease_owner": self._lease_owner,
            "handoff_target": self._handoff_target,
            "granted": granted if has_tracks else False,
            "yield_requested": yield_requested,
            "retry_ms": retry_ms,
            "same_host": same_host,
        }

    def list_playlists(self) -> dict[str, Any]:
        with self._lock:
            now = float(self._clock())
            if self._sync_from_central_config_locked():
                self._state_ver += 1
                self._notify_locked()
            themes: dict[str, list[str]] = {}
            try:
                base = self._themes_dir.resolve()
                if base.is_dir():
                    for child in sorted(base.iterdir(), key=lambda p: p.name.casefold()):
                        if child.is_dir() and SAFE_THEME_RE.fullmatch(child.name):
                            self._refresh_theme_locked(child.name, now=now, force=True)
                            web_urls, _ = _build_track_urls(child.name, self._theme_tracks.get(child.name, []))
                            themes[child.name] = web_urls
            except OSError:
                pass
            active = self._active_theme_locked()
            self._refresh_theme_locked(active, now=now, force=False)
            active_urls, _ = _build_track_urls(active, self._theme_tracks.get(active, []))
            return {
                "ok": True,
                "active_theme": active,
                "season": self._season or "default",
                "season_seq": self._season_seq,
                "tracks": active_urls,
                "themes": themes,
            }

    def snapshot_for_client(
        self,
        *,
        kind: str,
        client_id: str,
        client_host: str | None,
    ) -> dict[str, Any]:
        with self._lock:
            now = float(self._clock())
            cfg_changed = self._sync_from_central_config_locked()
            k = "desktop" if kind == "desktop" else "web"
            same_host = True if k == "desktop" else self.is_same_host(client_host)
            theme = self._active_theme_locked()
            refreshed = self._refresh_theme_locked(theme, now=now, force=cfg_changed)
            names = self._theme_tracks.get(theme, [])
            sig = self._theme_sigs.get(theme, ())
            before = self._fingerprint_locked(theme, sig)
            expired = self._expire_leases(now)
            elapsed, dur, rolled = self._roll_track_if_elapsed(now, theme, names)
            if cfg_changed or refreshed or expired or rolled or self._fingerprint_locked(theme, sig) != before:
                self._state_ver += 1
                self._notify_locked()

            yield_req = k == "desktop" and self._handoff_target == "web"
            if not names:
                granted = False
            elif not same_host:
                granted = True
            elif k == "desktop":
                granted = self._lease_owner == "desktop" and not yield_req
            else:
                granted = self._lease_owner == "web" and (
                    not client_id or self._lease_client_id == client_id
                )
            return self._build_snapshot_locked(
                kind=k,
                same_host=same_host,
                theme=theme,
                names=names,
                elapsed=elapsed,
                dur=dur,
                granted=granted,
                yield_requested=yield_req,
                retry_ms=220 if (names and not granted) else 800,
            )

    async def wait_for_update_async(
        self,
        since_ver: int,
        *,
        timeout: float = 12.0,
        shutdown_ev: asyncio.Event | None = None,
    ) -> bool:
        """Await next coordinator/folder change (or shutdown/timeout) asynchronously."""
        with self._lock:
            if self._closed:
                return False
            if self._state_ver != since_ver:
                return True
        if shutdown_ev is not None and shutdown_ev.is_set():
            return False

        deadline = time.monotonic() + max(0.05, float(timeout))
        sub = self.subscribe_async()
        _loop, ev = sub
        try:
            while True:
                with self._lock:
                    if self._closed:
                        return False
                    if self._state_ver != since_ver:
                        return True
                if shutdown_ev is not None and shutdown_ev.is_set():
                    return False

                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return True

                ev.clear()
                wait_coro = asyncio.create_task(ev.wait())
                tasks: set[asyncio.Task[Any]] = {wait_coro}
                shut_task: asyncio.Task[Any] | None = None
                if shutdown_ev is not None:
                    shut_task = asyncio.create_task(shutdown_ev.wait())
                    tasks.add(shut_task)
                try:
                    done, pending = await asyncio.wait(
                        tasks,
                        timeout=min(remaining, WATCH_POLL_SLICE_SEC),
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    for p in pending:
                        p.cancel()
                    if pending:
                        await asyncio.gather(*pending, return_exceptions=True)
                except asyncio.CancelledError:
                    for t in tasks:
                        if not t.done():
                            t.cancel()
                    await asyncio.gather(*tasks, return_exceptions=True)
                    raise

                if shut_task is not None and shut_task in done:
                    return False
                if self.refresh_active_theme():
                    return True
                with self._lock:
                    if self._closed:
                        return False
                    if self._state_ver != since_ver:
                        return True
        finally:
            self.unsubscribe_async(sub)

    def handle_lease(self, payload: dict[str, Any], *, client_host: str | None) -> dict[str, Any]:
        with self._lock:
            now = float(self._clock())
            prev_theme = self._active_theme_locked()
            prev_sig = self._theme_sigs.get(prev_theme, ())
            before = self._fingerprint_locked(prev_theme, prev_sig)
            cfg_changed = self._sync_from_central_config_locked()

            kind = "desktop" if payload.get("kind") == "desktop" else "web"
            client_id = str(payload.get("client_id") or "").strip()[:80]
            if not client_id:
                client_id = "desktop-ui" if kind == "desktop" else "web-anon"
            action = str(payload.get("action") or "sync").strip()
            want_play = bool(payload.get("want_play", True))
            season_hint = payload.get("season_hint")
            if season_hint not in ("christmas", "default"):
                season_hint = None
            same_host = True if kind == "desktop" else self.is_same_host(client_host)

            season_changed = cfg_changed
            if action == "set_season" and same_host:
                next_season = "christmas" if payload.get("season") == "christmas" else "default"
                req_seq = int(payload.get("season_seq") or 0) if isinstance(payload.get("season_seq"), int) else 0
                if self._season != next_season or req_seq > self._season_seq:
                    season_changed = True
                    self._season = next_season
                    self._season_seq = max(self._season_seq + 1, req_seq)
                    self._persist_central_season_locked(self._season, self._season_seq)
            elif self._season is None and season_hint is not None:
                self._season = season_hint
                self._season_seq = max(self._season_seq, 1)
                season_changed = True

            theme = self._active_theme_locked()
            self._refresh_theme_locked(theme, now=now, force=(action == "set_season"))
            names = self._theme_tracks.get(theme, [])
            sig = self._theme_sigs.get(theme, ())

            if season_changed:
                if not names:
                    self._lease_owner = None
                    self._lease_client_id = None
                    self._lease_expires_at = 0.0
                    self._handoff_target = None
                    self._handoff_until = 0.0
                    self._track_started_at = 0.0
                else:
                    self._track_index = random.randrange(len(names))
                    self._track_epoch += 1
                    self._track_started_at = now

            raw_dur = payload.get("duration_sec")
            if names and isinstance(raw_dur, (int, float)) and not isinstance(raw_dur, bool):
                dur_val = float(raw_dur)
                if 1.0 <= dur_val <= 1800.0 and 0 <= self._track_index < len(names):
                    req_epoch = payload.get("track_epoch")
                    if req_epoch is None or req_epoch == self._track_epoch:
                        self._track_durations[(theme, names[self._track_index])] = dur_val

            if (
                action == "advance"
                and names
                and payload.get("track_epoch") == self._track_epoch
            ):
                self._track_index = self._pick_next_track(len(names), self._track_index)
                self._track_epoch += 1
                self._track_started_at = now

            elapsed, dur, _rolled = self._roll_track_if_elapsed(now, theme, names)
            web_handoff_ready = self._handoff_target == "web" and now >= self._handoff_until
            self._expire_leases(now)

            granted = False
            yield_requested = False
            retry_ms = 800

            if not names:
                self._lease_owner = None
                self._lease_client_id = None
                self._lease_expires_at = 0.0
                self._handoff_target = None
                self._handoff_until = 0.0
            elif not same_host:
                granted = want_play
            elif not want_play:
                if self._lease_owner == kind and (
                    kind == "desktop" or self._lease_client_id == client_id
                ):
                    self._lease_owner = None
                    self._lease_client_id = None
                    self._lease_expires_at = 0.0
            elif kind == "web":
                if self._lease_owner in (None, "web") or web_handoff_ready:
                    self._lease_owner = "web"
                    self._lease_client_id = client_id
                    self._lease_expires_at = now + LEASE_TTL_SEC
                    self._handoff_target = None
                    self._handoff_until = 0.0
                    granted = True
                elif self._handoff_target != "web":
                    self._handoff_target = "web"
                    self._handoff_until = now + HANDOFF_GRACE_SEC
                    retry_ms = 220
                else:
                    retry_ms = 220
            else:
                if self._lease_owner == "web":
                    granted = False
                elif self._handoff_target == "web":
                    if self._lease_owner == "desktop":
                        self._lease_owner = None
                        self._lease_client_id = None
                        self._lease_expires_at = 0.0
                    yield_requested = True
                    granted = False
                elif self._lease_owner in (None, "desktop"):
                    self._lease_owner = "desktop"
                    self._lease_client_id = client_id
                    self._lease_expires_at = now + LEASE_TTL_SEC
                    granted = True

            if self._fingerprint_locked(theme, sig) != before:
                self._state_ver += 1
                self._notify_locked()

            return self._build_snapshot_locked(
                kind=kind,
                same_host=same_host,
                theme=theme,
                names=names,
                elapsed=elapsed,
                dur=dur,
                granted=granted,
                yield_requested=yield_requested,
                retry_ms=retry_ms,
            )

    def handle_release(self, payload: dict[str, Any], *, client_host: str | None) -> dict[str, Any]:
        with self._lock:
            now = float(self._clock())
            theme = self._active_theme_locked()
            sig = self._theme_sigs.get(theme, ())
            before = self._fingerprint_locked(theme, sig)
            self._expire_leases(now)
            kind = "desktop" if payload.get("kind") == "desktop" else "web"
            client_id = str(payload.get("client_id") or "").strip()[:80]
            same_host = True if kind == "desktop" else self.is_same_host(client_host)
            if same_host and self._lease_owner == kind:
                if kind == "desktop" or not client_id or self._lease_client_id == client_id:
                    self._lease_owner = None
                    self._lease_client_id = None
                    self._lease_expires_at = 0.0
            if kind == "desktop" and self._handoff_target == "web":
                self._handoff_target = None
                self._handoff_until = 0.0
            if self._fingerprint_locked(theme, sig) != before:
                self._state_ver += 1
                self._notify_locked()
            return {
                "ok": True,
                "state_ver": self._state_ver,
                "lease_owner": self._lease_owner,
                "season": self._season or "default",
                "season_seq": self._season_seq,
            }


def _spki_pin_sha256_b64(cert_der: bytes) -> str:
    from agent.transport import spki_pin

    return spki_pin(cert_der)


def _post_local_festive_https(
    origin: str,
    pins: list[str],
    ca_pem: Any,
    path: str,
    body: dict[str, Any],
    *,
    timeout: float = 0.45,
) -> dict[str, Any]:
    parsed = urlsplit(origin)
    host = parsed.hostname or "localhost"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    dial_host = "127.0.0.1" if host in ("localhost", "::1") else host
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_default_certs()
    if ca_pem is not None and str(ca_pem).strip():
        ca_path = Path(str(ca_pem))
        if ca_path.is_file():
            ctx.load_verify_locations(cafile=str(ca_path))

    raw_sock = socket.create_connection((dial_host, port), timeout=min(0.45, timeout))
    try:
        tls_sock = ctx.wrap_socket(raw_sock, server_hostname=host)
    except Exception:
        raw_sock.close()
        raise
    tls_sock.settimeout(timeout)

    conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
    conn.sock = tls_sock
    try:
        peer_der = tls_sock.getpeercert(binary_form=True)
        if pins:
            if not peer_der:
                raise ssl.SSLCertVerificationError("Missing peer certificate for SPKI pin check")
            actual_pin = _spki_pin_sha256_b64(peer_der)
            if not any(hmac.compare_digest(actual_pin, expected) for expected in pins):
                raise ssl.SSLCertVerificationError(f"SPKI pin mismatch: {actual_pin}")
        raw_body = json.dumps(body).encode("utf-8")
        conn.request(
            "POST",
            path,
            body=raw_body,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Host": f"{host}:{port}" if port else host,
            },
        )
        resp = conn.getresponse()
        data = resp.read()
        if resp.status >= 400:
            raise RuntimeError(f"HTTP {resp.status}")
        parsed_json = json.loads(data.decode("utf-8"))
        return parsed_json if isinstance(parsed_json, dict) else {}
    finally:
        conn.close()


def _apply_server_season_to_desktop_state(api: Any, res: dict[str, Any], *, action: str) -> None:
    state = getattr(api, "_state", {})
    server_season = res.get("season")
    server_seq = int(res.get("season_seq") or 0)
    lock = getattr(api, "_lock", None)

    def _update() -> None:
        cfg = state.get("config") or {}
        local_season = "christmas" if cfg.get("season") == "christmas" else "default"
        applied_seq = int(state.get("_festive_applied_seq") or 0)
        if action == "set_season":
            state["_festive_applied_seq"] = max(applied_seq, server_seq)
            return
        if (
            server_season in ("default", "christmas")
            and server_seq > applied_seq
            and server_season != local_season
        ):
            state["_festive_applied_seq"] = server_seq
            root_s = state.get("root_str")
            if root_s:
                try:
                    try:
                        from .desktop_shell import apply_dwm_titlebar, save_ui_config
                    except ImportError:
                        from desktop_shell import apply_dwm_titlebar, save_ui_config  # type: ignore

                    updated_cfg = save_ui_config(
                        str(root_s), {"season": server_season, "season_seq": server_seq}
                    )
                    state["config"] = updated_cfg
                    theme = str(updated_cfg.get("theme") or "light")
                    win = state.get("window")
                    if win is not None:
                        apply_dwm_titlebar(win, theme, server_season)
                    enqueue_patch = getattr(api, "enqueue_patch", None)
                    if callable(enqueue_patch):
                        enqueue_patch({"season": server_season, "season_seq": server_seq})
                except Exception:
                    pass
        elif server_seq > applied_seq:
            state["_festive_applied_seq"] = server_seq

    if lock is not None:
        with lock:
            _update()
    else:
        _update()


def _read_desktop_snapshot_for_sync(api: Any) -> tuple[str, str, bool, float, Path]:
    state = getattr(api, "_state", {})
    lock = getattr(api, "_lock", None)

    def _read() -> tuple[str, str, bool, float, Path]:
        cfg = state.get("config") or {}
        mode = str(cfg.get("mode") or "localhost")
        local_season = "christmas" if cfg.get("season") == "christmas" else "default"
        server_proc = state.get("server_proc")
        server_running = bool(state.get("server_running")) or (
            server_proc is not None and server_proc.poll() is None
        )
        last_fail = float(state.get("_festive_last_fail", 0.0) or 0.0)
        root_s = state.get("root_str")
        cand_themes = (Path(str(root_s)) / "audio" / "themes") if root_s else None
        themes_dir = (
            cand_themes
            if (cand_themes is not None and cand_themes.is_dir())
            else DEFAULT_AUDIO_THEMES_DIR
        )
        return mode, local_season, server_running, last_fail, themes_dir

    if lock is not None:
        with lock:
            return _read()
    return _read()


def _offline_desktop_payload(
    themes_dir: Path,
    local_season: str,
    *,
    same_host: bool = True,
) -> dict[str, Any]:
    theme = resolve_theme_folder(themes_dir, local_season)
    names, _ = scan_theme_audio_files(themes_dir, theme)
    _, rel_urls = _build_track_urls(theme, names)
    return {
        "ok": True,
        "server_online": False,
        "same_host": same_host,
        "standalone": True,
        "season": local_season,
        "theme": theme,
        "track_count": len(names),
        "tracks": rel_urls,
        "granted": len(names) > 0,
        "yield_requested": False,
    }


def bridge_sync_festive_audio(
    api: Any,
    origin: str,
    pins: list[str],
    ca_pem: Any,
    payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Synchronize Desktop UI festive audio lease & season state with local server."""
    state = getattr(api, "_state", {})
    mode, local_season, server_running, last_fail, themes_dir = _read_desktop_snapshot_for_sync(api)
    body = dict(payload or {})
    action = str(body.get("action") or "sync")

    if mode == "lan-child":
        return _offline_desktop_payload(themes_dir, local_season, same_host=False)

    now = time.monotonic()
    if not server_running and action == "sync" and (now - last_fail) < LOCAL_OFFLINE_RETRY_COOLDOWN:
        return _offline_desktop_payload(themes_dir, local_season)

    req_body = {
        "client_id": "desktop-ui",
        "kind": "desktop",
        "action": action,
        "season": body.get("season") or local_season,
        "season_hint": body.get("season_hint") or local_season,
        "want_play": bool(body.get("want_play", True)),
        "track_index": body.get("track_index"),
        "track_epoch": body.get("track_epoch"),
        "duration_sec": body.get("duration_sec"),
    }
    endpoint = "/festive-audio/release" if action == "release" else "/festive-audio/lease"
    try:
        res = _post_local_festive_https(origin, pins, ca_pem, endpoint, req_body)
        state["_festive_last_fail"] = 0.0
    except Exception:
        state["_festive_last_fail"] = now
        return _offline_desktop_payload(themes_dir, local_season)

    _apply_server_season_to_desktop_state(api, res, action=action)
    return res


def bridge_watch_festive_audio(
    api: Any,
    origin: str,
    pins: list[str],
    ca_pem: Any,
    since_ver: int = 0,
    timeout_sec: float = 12.0,
) -> dict[str, Any]:
    """Long-poll local server for instant (< 100ms) festive audio/season changes without holding _lock."""
    state = getattr(api, "_state", {})
    mode, local_season, server_running, last_fail, themes_dir = _read_desktop_snapshot_for_sync(api)
    if mode == "lan-child":
        return _offline_desktop_payload(themes_dir, local_season, same_host=False)

    now = time.monotonic()
    if not server_running and (now - last_fail) < LOCAL_OFFLINE_RETRY_COOLDOWN:
        return _offline_desktop_payload(themes_dir, local_season)

    wait_sec = max(1.0, min(12.0, float(timeout_sec)))
    req_body = {
        "client_id": "desktop-ui",
        "kind": "desktop",
        "since_ver": int(since_ver),
        "timeout_sec": wait_sec,
    }
    try:
        res = _post_local_festive_https(
            origin,
            pins,
            ca_pem,
            "/festive-audio/watch",
            req_body,
            timeout=wait_sec + 2.0,
        )
        state["_festive_last_fail"] = 0.0
    except Exception:
        state["_festive_last_fail"] = now
        return _offline_desktop_payload(themes_dir, local_season)

    _apply_server_season_to_desktop_state(api, res, action="watch")
    return res
