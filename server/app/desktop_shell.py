"""Pure-Python pywebview desktop host, Windows DWM titlebar sync, and coalesced BridgeAPI."""

from __future__ import annotations

import ctypes
import ctypes.wintypes
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
from typing import Any

try:
    from .festive_sync import bridge_sync_festive_audio, bridge_watch_festive_audio
except ImportError:
    from festive_sync import bridge_sync_festive_audio, bridge_watch_festive_audio  # type: ignore

COALESCE_INTERVAL_MS = 55
MAX_LOG_LINES = 500
UI_CONFIG_FILENAME = ".ogk-launcher-config.json"

VALID_MODES = ("localhost", "lan-parent", "lan-child")
VALID_THEMES = ("light", "dark")
VALID_SEASONS = ("default", "christmas")
VALID_PORT_PRESETS = ("8443", "9443", "custom")
VALID_PYTEST_SCOPES = ("quick", "full")

DEFAULT_UI_CONFIG: dict[str, Any] = {
    "mode": "localhost",
    "theme": "light",
    "season": "default",
    "season_seq": 0,
    "port_preset": "8443",
    "port": 8443,
    "lan_host": "",
    "origin": "",
    "pin": "",
    "ca_pem": "",
    "ready_timeout": 45,
    "auto_open_browser": True,
    "auto_export_lan": True,
    "expires_minutes": 15,
    "pytest_scope": "quick",
    "log_collapsed": False,
    "vm_name": "",
    "music_volume": 56,
    "music_muted": False,
}


def web_background_hex(theme: str, season: str) -> str:
    """Return WebView window background hex matching OpenGuard Kids theme x season."""
    dark = theme == "dark"
    christmas = season == "christmas"
    if dark and christmas:
        return "#040605"
    if dark:
        return "#000000"
    if christmas:
        return "#F6F4EF"
    return "#F4F3EF"


def _dwm_caption_colorref(theme: str, season: str) -> int:
    """Return Windows COLORREF (0x00BBGGRR) matching DWMWA_CAPTION_COLOR."""
    dark = theme == "dark"
    christmas = season == "christmas"
    if dark and christmas:
        return 0x00050604
    if dark:
        return 0x00000000
    if christmas:
        return 0x00EFF4F6
    return 0x00EFF3F4


def _clamp_int(value: Any, default: int, low: int, high: int) -> int:
    if isinstance(value, bool):
        return default
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, parsed))


def _as_bool(value: Any, default: bool) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("true", "1", "yes", "on"):
            return True
        if low in ("false", "0", "no", "off"):
            return False
    return default


def normalize_ui_config(raw: dict[str, Any] | None) -> dict[str, Any]:
    """Normalize and allowlist all persisted launcher UI configuration keys."""
    src = raw if isinstance(raw, dict) else {}
    mode = str(src.get("mode") or DEFAULT_UI_CONFIG["mode"]).strip()
    if mode not in VALID_MODES:
        mode = DEFAULT_UI_CONFIG["mode"]
    theme = str(src.get("theme") or DEFAULT_UI_CONFIG["theme"]).strip().lower()
    if theme not in VALID_THEMES:
        theme = DEFAULT_UI_CONFIG["theme"]
    season = str(src.get("season") or DEFAULT_UI_CONFIG["season"]).strip().lower()
    if season not in VALID_SEASONS:
        season = DEFAULT_UI_CONFIG["season"]

    port = _clamp_int(src.get("port"), 8443, 1024, 65535)
    raw_preset = str(src.get("port_preset") or "").strip()
    if raw_preset in VALID_PORT_PRESETS:
        port_preset = raw_preset
    elif port == 8443:
        port_preset = "8443"
    elif port == 9443:
        port_preset = "9443"
    else:
        port_preset = "custom"

    pytest_scope = str(src.get("pytest_scope") or "quick").strip().lower()
    if pytest_scope not in VALID_PYTEST_SCOPES:
        pytest_scope = "quick"

    return {
        "mode": mode,
        "theme": theme,
        "season": season,
        "season_seq": _clamp_int(src.get("season_seq"), 0, 0, 2_000_000_000),
        "port_preset": port_preset,
        "port": port,
        "lan_host": str(src.get("lan_host") or "").strip(),
        "origin": str(src.get("origin") or "").strip(),
        "pin": str(src.get("pin") or "").strip(),
        "ca_pem": str(src.get("ca_pem") or "").strip(),
        "ready_timeout": _clamp_int(src.get("ready_timeout"), 45, 15, 120),
        "auto_open_browser": _as_bool(src.get("auto_open_browser"), True),
        "auto_export_lan": _as_bool(src.get("auto_export_lan"), True),
        "expires_minutes": _clamp_int(src.get("expires_minutes"), 15, 5, 120),
        "pytest_scope": pytest_scope,
        "log_collapsed": _as_bool(src.get("log_collapsed"), False),
        "vm_name": str(src.get("vm_name") or "").strip()[:64],
        "music_volume": _clamp_int(src.get("music_volume"), 56, 0, 100),
        "music_muted": _as_bool(src.get("music_muted"), False),
    }


def _resolve_win32_hwnd(window: Any) -> int:
    """Resolve an HWND integer from a pywebview Window without crashing off-Windows."""
    if sys.platform != "win32" or window is None:
        return 0
    try:
        native = getattr(window, "native", None)
        handle = getattr(native, "Handle", None)
        if handle is not None:
            to_int = getattr(handle, "ToInt64", None) or getattr(handle, "ToInt32", None)
            return int(to_int()) if callable(to_int) else int(handle)
    except Exception:
        pass
    try:
        title = getattr(window, "title", None)
        if isinstance(title, str) and title:
            find_window = ctypes.windll.user32.FindWindowW
            find_window.argtypes = [ctypes.wintypes.LPCWSTR, ctypes.wintypes.LPCWSTR]
            find_window.restype = ctypes.wintypes.HWND
            hwnd = find_window(None, title)
            return int(hwnd or 0)
    except Exception:
        pass
    return 0


def apply_dwm_titlebar(window: Any, theme: str, season: str) -> bool:
    """Sync Windows 10/11 titlebar dark mode and caption tint purely via ctypes."""
    if sys.platform != "win32":
        return False
    hwnd = _resolve_win32_hwnd(window)
    if not hwnd:
        return False
    try:
        dwm_set = ctypes.windll.dwmapi.DwmSetWindowAttribute
        dwm_set.argtypes = [
            ctypes.wintypes.HWND,
            ctypes.wintypes.DWORD,
            ctypes.c_void_p,
            ctypes.wintypes.DWORD,
        ]
        dwm_set.restype = ctypes.c_long

        dark_val = ctypes.c_int(1 if theme == "dark" else 0)
        hr = dwm_set(
            ctypes.wintypes.HWND(hwnd),
            ctypes.wintypes.DWORD(20),  # DWMWA_USE_IMMERSIVE_DARK_MODE (Win 10 20H1+/11)
            ctypes.byref(dark_val),
            ctypes.wintypes.DWORD(ctypes.sizeof(dark_val)),
        )
        if hr != 0:
            dwm_set(
                ctypes.wintypes.HWND(hwnd),
                ctypes.wintypes.DWORD(19),  # Pre-20H1 fallback attribute
                ctypes.byref(dark_val),
                ctypes.wintypes.DWORD(ctypes.sizeof(dark_val)),
            )
        caption = ctypes.c_uint32(_dwm_caption_colorref(theme, season))
        dwm_set(
            ctypes.wintypes.HWND(hwnd),
            ctypes.wintypes.DWORD(35),  # DWMWA_CAPTION_COLOR (Win 11 22H2+)
            ctypes.byref(caption),
            ctypes.wintypes.DWORD(ctypes.sizeof(caption)),
        )
        return True
    except Exception:
        return False


def load_ui_config(root_dir: str | Path) -> dict[str, Any]:
    """Load persisted UI preferences cleanly with all keys normalized."""
    cfg_path = Path(root_dir) / UI_CONFIG_FILENAME
    raw: dict[str, Any] = {}
    try:
        if cfg_path.is_file():
            loaded = json.loads(cfg_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                raw = loaded
    except Exception:
        raw = {}
    return normalize_ui_config(raw)


def save_ui_config(root_dir: str | Path, patch: dict[str, Any] | None) -> dict[str, Any]:
    """Atomically normalize and persist UI preferences patch to JSON config."""
    root = Path(root_dir)
    merged = load_ui_config(root)
    if isinstance(patch, dict):
        prev_season = merged.get("season")
        prev_seq = int(merged.get("season_seq") or 0)
        merged.update(patch)
        next_season = str(merged.get("season") or "default").strip().lower()
        if "season" in patch and "season_seq" not in patch and next_season in VALID_SEASONS and next_season != prev_season:
            merged["season_seq"] = max(1, prev_seq + 1)
    cfg = normalize_ui_config(merged)
    target = root / UI_CONFIG_FILENAME
    tmp_path: Path | None = None
    try:
        root.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(cfg, indent=2, ensure_ascii=False) + "\n"
        fd, raw_tmp = tempfile.mkstemp(
            prefix=".ogk-cfg-",
            suffix=".tmp",
            dir=str(root),
        )
        tmp_path = Path(raw_tmp)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(str(tmp_path), str(target))
        tmp_path = None
    except Exception:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
    return cfg


class BaseBridgeAPI:
    """Pure-Python pywebview js_api host with 55ms coalesced UI push and DWM sync."""

    def __init__(self, root_dir: str | Path, server_origin: str = "https://localhost:8443") -> None:
        self._lock = threading.RLock()
        self._push_lock = threading.Lock()
        self._pending_logs: list[str] = []
        self._pending_patches: dict[str, Any] = {}
        self._flush_timer: threading.Timer | None = None
        self._closing = False
        cfg = load_ui_config(root_dir)
        self._state: dict[str, Any] = {
            "root_str": str(Path(root_dir).resolve()),
            "window": None,
            "config": cfg,
            "origin": server_origin,
            "pins": [],
            "ca_pem": None,
            "server_proc": None,
            "server_running": False,
            "server_starting": False,
            "child_locked": False,
            "logs": [],
            "_festive_applied_seq": int(cfg.get("season_seq") or 0),
            "_festive_last_fail": 0.0,
        }

    def attach_window(self, window: Any) -> None:
        with self._lock:
            self._state["window"] = window
            cfg = self._state["config"]
            apply_dwm_titlebar(window, cfg["theme"], cfg["season"])

    def _resolve_festive_connection(self) -> tuple[str, list[str], Any]:
        with self._lock:
            origin = str(self._state.get("origin") or "https://localhost:8443")
            pins = list(self._state.get("pins") or [])
            ca_pem = self._state.get("ca_pem")
        return origin, pins, ca_pem

    def push_to_ui(self, payload: dict[str, Any]) -> None:
        """Push incremental logs / snapshot patches to JS via window.__ogkPush."""
        with self._lock:
            win = self._state.get("window")
        if win is None:
            return
        try:
            encoded = json.dumps(payload, ensure_ascii=False)
            win.evaluate_js(f"window.__ogkPush && window.__ogkPush({encoded});")
        except Exception:
            pass

    def _schedule_flush_locked(self) -> None:
        if self._closing or self._flush_timer is not None:
            return
        timer = threading.Timer(COALESCE_INTERVAL_MS / 1000.0, self.flush_pending)
        timer.daemon = True
        self._flush_timer = timer
        timer.start()

    def enqueue_log(self, line: str) -> None:
        text = str(line or "").rstrip("\r\n")
        if not text:
            return
        with self._lock:
            logs = self._state.setdefault("logs", [])
            logs.append(text)
            if len(logs) > MAX_LOG_LINES:
                del logs[:-MAX_LOG_LINES]
        with self._push_lock:
            self._pending_logs.append(text)
            if len(self._pending_logs) > MAX_LOG_LINES:
                del self._pending_logs[:-MAX_LOG_LINES]
            self._schedule_flush_locked()

    def enqueue_patch(self, patches: dict[str, Any]) -> None:
        if not isinstance(patches, dict) or not patches:
            return
        with self._push_lock:
            self._pending_patches.update(patches)
            self._schedule_flush_locked()

    def flush_pending(self) -> dict[str, Any] | None:
        with self._push_lock:
            self._flush_timer = None
            logs = self._pending_logs
            patches = self._pending_patches
            if not logs and not patches:
                return None
            self._pending_logs = []
            self._pending_patches = {}
        payload = {"logs": logs, "patches": patches}
        self.push_to_ui(payload)
        return payload

    def stop_pusher(self) -> None:
        with self._push_lock:
            self._closing = True
            timer = self._flush_timer
            self._flush_timer = None
        if timer is not None:
            timer.cancel()

    def handle_closed(self) -> None:
        self.stop_pusher()

    def get_initial_state(self) -> dict[str, Any]:
        with self._lock:
            cfg = dict(self._state["config"])
            origin = str(self._state.get("origin") or "")
            return {
                "seq": 0,
                "theme": cfg["theme"],
                "season": cfg["season"],
                "mode": cfg.get("mode", "localhost"),
                "child_locked": bool(self._state.get("child_locked")),
                "server_running": bool(self._state.get("server_running")),
                "server_starting": bool(self._state.get("server_starting")),
                "child_running": False,
                "child_profile_saved": False,
                "pytest_running": False,
                "config": cfg,
                "capabilities": {
                    "can_change_mode": True,
                    "can_edit_settings": True,
                    "can_start": True,
                    "can_stop": bool(self._state.get("server_running")),
                },
                "system_status": {},
                "lan_candidates": [],
                "effective_origin": origin,
                "browser_origin": origin,
                "effective_pin": "",
                "child_web_url": f"{origin.rstrip('/')}/" if origin else "",
                "child_snapshot": {"running": False, "enrolled": False, "tasks": [], "history": []},
                "child_profile": {},
                "parent_auth": {"authenticated": False, "username": "", "children": [], "devices": []},
                "demo_password": {"known": False, "shown": False, "busy": False, "display": "chưa biết · bấm Đặt lại"},
                "hyperv": {"supported": False, "busy": False, "status": "", "vm_name": "", "checkpoints": []},
                "logs": list(self._state.get("logs", [])),
            }

    def set_theme(self, theme: str, seq: int = 0) -> dict[str, Any]:
        clean_theme = "dark" if theme == "dark" else "light"
        with self._lock:
            cfg = save_ui_config(self._state["root_str"], {"theme": clean_theme})
            self._state["config"] = cfg
            win = self._state.get("window")
        if win is not None:
            apply_dwm_titlebar(win, clean_theme, cfg["season"])
        return {"ok": True, "theme": clean_theme, "season": cfg["season"], "seq": seq}

    def set_season(self, season: str, seq: int = 0) -> dict[str, Any]:
        clean_season = "christmas" if season == "christmas" else "default"
        with self._lock:
            cfg = save_ui_config(self._state["root_str"], {"season": clean_season})
            self._state["config"] = cfg
            self._state["_festive_applied_seq"] = max(
                int(self._state.get("_festive_applied_seq") or 0),
                int(cfg.get("season_seq") or 0),
            )
            win = self._state.get("window")
        if win is not None:
            apply_dwm_titlebar(win, cfg["theme"], clean_season)
        return {
            "ok": True,
            "season": clean_season,
            "season_seq": int(cfg.get("season_seq") or 0),
            "theme": cfg["theme"],
            "seq": seq,
        }

    def sync_festive_audio(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        origin, pins, ca_pem = self._resolve_festive_connection()
        return bridge_sync_festive_audio(self, origin, pins, ca_pem, payload)

    def watch_festive_audio(self, since_ver: int = 0, timeout_sec: float = 12.0) -> dict[str, Any]:
        origin, pins, ca_pem = self._resolve_festive_connection()
        return bridge_watch_festive_audio(self, origin, pins, ca_pem, since_ver, timeout_sec)

    def select_mode(self, mode: str, seq: int = 0) -> dict[str, Any]:
        with self._lock:
            cfg = save_ui_config(self._state["root_str"], {"mode": mode})
            self._state["config"] = cfg
        snap = self.get_initial_state()
        snap["seq"] = seq
        return snap

    def update_settings(self, patch: dict[str, Any], seq: int = 0) -> dict[str, Any]:
        with self._lock:
            cfg = save_ui_config(self._state["root_str"], patch or {})
            self._state["config"] = cfg
        snap = self.get_initial_state()
        snap["seq"] = seq
        return snap

    def clear_logs(self) -> dict[str, Any]:
        with self._lock:
            self._state["logs"] = []
        with self._push_lock:
            self._pending_logs.clear()
        return {"ok": True}


def launch_desktop_window(
    root_dir: str | Path,
    api: BaseBridgeAPI,
    *,
    title: str = "OpenGuard Kids – Trung Tâm Điều Khiển",
) -> None:
    """Launch the Edge WebView2 desktop window using pure-Python pywebview."""
    import webview

    root = Path(root_dir).resolve()
    ui_index = root / "ui" / "index.html"
    storage_dir = root / ".ogk-webview-cache"
    storage_dir.mkdir(parents=True, exist_ok=True)
    cfg = load_ui_config(root)
    bg = web_background_hex(cfg["theme"], cfg["season"])

    window = webview.create_window(
        title=title,
        url=ui_index.as_uri(),
        js_api=api,
        width=1120,
        height=760,
        min_size=(920, 660),
        frameless=False,
        text_select=False,
        background_color=bg,
    )
    window.events.shown += lambda: api.attach_window(window)
    if hasattr(api, "handle_closing"):
        window.events.closing += api.handle_closing
    if hasattr(api, "handle_closed"):
        window.events.closed += api.handle_closed
    webview.start(
        gui="edgechromium",
        private_mode=False,
        storage_path=str(storage_dir),
    )
