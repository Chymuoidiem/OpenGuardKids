"""Pure-Python pywebview desktop host, Windows DWM titlebar sync, and BridgeAPI base.

Zero Rust / native build dependencies: uses stdlib ctypes + json + threading + pywebview.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes
import json
from pathlib import Path
import sys
import threading
from typing import Any, Callable

from .festive_sync import bridge_sync_festive_audio, bridge_watch_festive_audio

COALESCE_INTERVAL_MS = 55
UI_CONFIG_FILENAME = ".ogk-launcher-config.json"

VALID_MODES = ("localhost", "lan-parent", "lan-child", "child-demo")

DEFAULT_UI_CONFIG: dict[str, Any] = {
    "mode": "localhost",
    "theme": "light",
    "season": "default",
    "port_preset": "8443",
    "port": 8443,
    "lan_host": "",
    "ready_timeout": 90,
    "auto_open_browser": True,
    "auto_export_lan": True,
    "origin": "",
    "pin": "",
    "ca_pem": "",
    "expires_minutes": 15,
    "pytest_scope": "quick",
    "log_collapsed": False,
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
        return 0x00131C16  # #161C13
    if dark:
        return 0x001C1918  # #18191C
    if christmas:
        return 0x00EFF4F6  # #F6F4EF
    return 0x00EFF3F4  # #F4F3EF


def _resolve_win32_hwnd(window: Any) -> int:
    """Resolve an HWND integer from a pywebview Window without crashing off-Windows."""
    if sys.platform != "win32" or window is None:
        return 0
    try:
        native = getattr(window, "native", None)
        if native is not None:
            handle = getattr(native, "Handle", None)
            if handle is not None:
                if hasattr(handle, "ToInt64"):
                    return int(handle.ToInt64())
                if hasattr(handle, "ToInt32"):
                    return int(handle.ToInt32())
                return int(handle)
        gui_win = getattr(getattr(window, "gui", None), "BrowserView", None)
        if gui_win is not None and hasattr(gui_win, "Handle"):
            return int(gui_win.Handle.ToInt64())
    except Exception:
        return 0
    return 0


def apply_dwm_titlebar(window: Any, theme: str, season: str) -> bool:
    """Sync Windows 10/11 titlebar dark mode and caption tint purely via ctypes."""
    if window is not None and hasattr(window, "background_color"):
        try:
            window.background_color = web_background_hex(theme, season)
        except Exception:
            pass
    if sys.platform != "win32":
        return False
    hwnd = _resolve_win32_hwnd(window)
    if not hwnd:
        return False
    try:
        dwmapi = ctypes.windll.dwmapi
        dark_val = ctypes.c_int(1 if theme == "dark" else 0)
        hr = dwmapi.DwmSetWindowAttribute(
            ctypes.wintypes.HWND(hwnd),
            ctypes.c_uint(20),  # DWMWA_USE_IMMERSIVE_DARK_MODE (Win 10 20H1+/11)
            ctypes.byref(dark_val),
            ctypes.sizeof(dark_val),
        )
        if hr != 0:
            dwmapi.DwmSetWindowAttribute(
                ctypes.wintypes.HWND(hwnd),
                ctypes.c_uint(19),  # Pre-20H1 fallback attribute
                ctypes.byref(dark_val),
                ctypes.sizeof(dark_val),
            )
        caption = ctypes.c_uint(_dwm_caption_colorref(theme, season))
        dwmapi.DwmSetWindowAttribute(
            ctypes.wintypes.HWND(hwnd),
            ctypes.c_uint(35),  # DWMWA_CAPTION_COLOR (Win 11 22H2+)
            ctypes.byref(caption),
            ctypes.sizeof(caption),
        )
        return True
    except Exception:
        return False


def _normalize_ui_config(raw: dict[str, Any]) -> dict[str, Any]:
    cfg = dict(DEFAULT_UI_CONFIG)
    for key in DEFAULT_UI_CONFIG:
        if key in raw and raw[key] is not None:
            cfg[key] = raw[key]
    cfg["theme"] = "dark" if str(cfg.get("theme")) == "dark" else "light"
    cfg["season"] = "christmas" if str(cfg.get("season")) == "christmas" else "default"
    raw_mode = str(cfg.get("mode") or "localhost")
    cfg["mode"] = raw_mode if raw_mode in VALID_MODES else "localhost"
    try:
        cfg["port"] = max(1, min(65535, int(cfg.get("port", 8443))))
    except (TypeError, ValueError):
        cfg["port"] = 8443
    try:
        cfg["ready_timeout"] = max(15, min(600, int(cfg.get("ready_timeout", 90))))
    except (TypeError, ValueError):
        cfg["ready_timeout"] = 90
    try:
        cfg["expires_minutes"] = max(1, min(60, int(cfg.get("expires_minutes", 15))))
    except (TypeError, ValueError):
        cfg["expires_minutes"] = 15
    cfg["auto_open_browser"] = bool(cfg.get("auto_open_browser", True))
    cfg["auto_export_lan"] = bool(cfg.get("auto_export_lan", True))
    cfg["log_collapsed"] = bool(cfg.get("log_collapsed", False))
    for str_key in ("port_preset", "lan_host", "origin", "pin", "ca_pem", "pytest_scope"):
        cfg[str_key] = str(cfg.get(str_key) or DEFAULT_UI_CONFIG[str_key])
    if cfg["pytest_scope"] not in ("quick", "full"):
        cfg["pytest_scope"] = "quick"
    return cfg


def load_ui_config(root_dir: str | Path) -> dict[str, Any]:
    """Load persisted UI preferences (theme, season, mode, settings) cleanly."""
    cfg_path = Path(root_dir) / UI_CONFIG_FILENAME
    raw: dict[str, Any] = {}
    try:
        if cfg_path.is_file():
            loaded = json.loads(cfg_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                raw = loaded
    except Exception:
        raw = {}
    return _normalize_ui_config(raw)


def save_ui_config(root_dir: str | Path, patch: dict[str, Any]) -> dict[str, Any]:
    """Persist UI preferences patch to JSON config atomically."""
    root = Path(root_dir)
    cfg = load_ui_config(root)
    if isinstance(patch, dict):
        cfg = _normalize_ui_config({**cfg, **patch})
    try:
        cfg_path = root / UI_CONFIG_FILENAME
        tmp_path = cfg_path.with_name(UI_CONFIG_FILENAME + ".tmp")
        tmp_path.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        tmp_path.replace(cfg_path)
    except Exception:
        pass
    return cfg


class BaseBridgeAPI:
    """Pure-Python pywebview js_api base with 55ms coalesced UI push and festive/DWM sync."""

    def __init__(self, root_dir: str | Path, server_origin: str = "https://localhost:8443") -> None:
        self._lock = threading.RLock()
        cfg = load_ui_config(root_dir)
        self._state: dict[str, Any] = {
            "root_str": str(Path(root_dir).resolve()),
            "config": cfg,
            "origin": server_origin,
            "effective_origin": server_origin,
            "effective_pin": "",
            "pins": [],
            "ca_pem": None,
            "window": None,
            "server_proc": None,
            "server_running": False,
            "server_starting": False,
            "child_locked": False,
            "child_running": False,
            "logs": [],
            "_festive_applied_seq": 0,
            "_festive_last_fail": 0.0,
        }
        self._push_timer: threading.Timer | None = None
        self._pending_logs: list[str] = []
        self._pending_patches: dict[str, Any] = {}

    def attach_window(self, window: Any) -> None:
        with self._lock:
            self._state["window"] = window
            cfg = self._state["config"]
            apply_dwm_titlebar(window, cfg["theme"], cfg["season"])

    def close_push(self) -> None:
        with self._lock:
            if self._push_timer is not None:
                self._push_timer.cancel()
                self._push_timer = None
            self._pending_logs.clear()
            self._pending_patches.clear()

    def _emit_now(self, window: Any, payload: dict[str, Any]) -> None:
        if window is None or not payload:
            return
        try:
            encoded = json.dumps(payload, ensure_ascii=False)
            window.evaluate_js(f"window.__ogkPush && window.__ogkPush({encoded});")
        except Exception:
            pass

    def _flush_coalesced(self) -> None:
        with self._lock:
            self._push_timer = None
            win = self._state.get("window")
            if win is None:
                self._pending_logs.clear()
                self._pending_patches.clear()
                return
            payload: dict[str, Any] = {}
            if self._pending_logs:
                payload["logs"] = list(self._pending_logs)
                self._pending_logs.clear()
            if self._pending_patches:
                payload["patches"] = dict(self._pending_patches)
                self._pending_patches.clear()
        self._emit_now(win, payload)

    def push_to_ui(self, payload: dict[str, Any], *, immediate: bool = False) -> None:
        """Push incremental logs / snapshot patches to JS via window.__ogkPush (55ms coalesced)."""
        if not isinstance(payload, dict):
            return
        with self._lock:
            win = self._state.get("window")
            if win is None:
                return
            if immediate:
                self._emit_now(win, payload)
                return
            logs = payload.get("logs")
            if isinstance(logs, list) and logs:
                self._pending_logs.extend(str(item) for item in logs)
            patches = payload.get("patches")
            if isinstance(patches, dict) and patches:
                self._pending_patches.update(patches)
            if self._push_timer is None:
                timer = threading.Timer(COALESCE_INTERVAL_MS / 1000.0, self._flush_coalesced)
                timer.daemon = True
                self._push_timer = timer
                timer.start()

    def push_log(self, line: str) -> None:
        clean = str(line or "").rstrip("\r\n")
        if not clean:
            return
        with self._lock:
            logs = self._state["logs"]
            logs.append(clean)
            if len(logs) > 800:
                del logs[: len(logs) - 800]
        self.push_to_ui({"logs": [clean]})

    def push_snapshot(self, seq: int = 0) -> None:
        self.push_to_ui({"patches": {"snapshot": self.snapshot(seq=seq)}})

    def push_error(self, message: str) -> None:
        if message:
            self.push_to_ui({"patches": {"error_banner": {"message": str(message)}}})

    def open_unlock_modal(self, intent: str = "unlock") -> None:
        with self._lock:
            win = self._state.get("window")
        if win is None:
            return
        try:
            encoded = json.dumps(str(intent or "unlock"))
            win.evaluate_js(f"window.__ogkOpenUnlockModal && window.__ogkOpenUnlockModal({encoded});")
        except Exception:
            pass

    def snapshot(self, *, seq: int = 0) -> dict[str, Any]:
        with self._lock:
            cfg = dict(self._state["config"])
            origin = str(self._state.get("effective_origin") or self._state.get("origin") or "")
            return {
                "seq": seq,
                "theme": cfg["theme"],
                "season": cfg["season"],
                "mode": cfg["mode"],
                "child_locked": bool(self._state.get("child_locked")),
                "server_running": bool(self._state.get("server_running")),
                "server_starting": bool(self._state.get("server_starting")),
                "child_running": bool(self._state.get("child_running")),
                "config": cfg,
                "effective_origin": origin,
                "effective_pin": str(self._state.get("effective_pin") or ""),
                "logs": list(self._state.get("logs", []))[-250:],
            }

    def get_initial_state(self) -> dict[str, Any]:
        return self.snapshot(seq=0)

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
            win = self._state.get("window")
            if win is not None:
                apply_dwm_titlebar(win, cfg["theme"], clean_season)
        return {"ok": True, "season": clean_season, "theme": cfg["theme"], "seq": seq}

    def _resolve_festive_connection(self) -> tuple[str, list[str], Any]:
        with self._lock:
            origin = str(self._state.get("effective_origin") or self._state.get("origin") or "https://localhost:8443")
            pins = list(self._state.get("pins") or [])
            ca_pem = self._state.get("ca_pem")
            return origin, pins, ca_pem

    def sync_festive_audio(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        origin, pins, ca_pem = self._resolve_festive_connection()
        return bridge_sync_festive_audio(self, origin, pins, ca_pem, payload)

    def watch_festive_audio(self, since_ver: int = 0, timeout_sec: float = 12.0) -> dict[str, Any]:
        origin, pins, ca_pem = self._resolve_festive_connection()
        return bridge_watch_festive_audio(self, origin, pins, ca_pem, since_ver, timeout_sec)

    def select_mode(self, mode: str, seq: int = 0) -> dict[str, Any]:
        clean_mode = mode if mode in VALID_MODES else "localhost"
        with self._lock:
            cfg = save_ui_config(self._state["root_str"], {"mode": clean_mode})
            self._state["config"] = cfg
        return self.snapshot(seq=seq)

    def update_settings(self, patch: dict[str, Any], seq: int = 0) -> dict[str, Any]:
        with self._lock:
            cfg = save_ui_config(self._state["root_str"], patch or {})
            self._state["config"] = cfg
        return self.snapshot(seq=seq)

    def clear_logs(self) -> dict[str, Any]:
        with self._lock:
            self._state["logs"] = []
        return {"ok": True}


def launch_desktop_window(
    root_dir: str | Path,
    api: BaseBridgeAPI,
    *,
    title: str = "OpenGuard Kids · Trung tâm điều khiển",
    on_closing: Callable[[], bool] | None = None,
) -> None:
    """Launch the Edge WebView2 desktop window using pure-Python pywebview."""
    import webview

    root = Path(root_dir).resolve()
    ui_index = root / "ui" / "index.html"
    if not ui_index.is_file():
        raise FileNotFoundError(f"Không tìm thấy tệp giao diện Desktop: {ui_index}")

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
    if window is not None:
        window.events.shown += lambda: api.attach_window(window)
        if on_closing is not None:
            window.events.closing += on_closing
    webview.start(
        gui="edgechromium",
        private_mode=False,
        storage_path=str(storage_dir),
    )
