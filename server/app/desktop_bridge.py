"""Pure-Python desktop BridgeAPI connecting ui/app.js & ui/festive.js to OpenGuard Kids."""

from __future__ import annotations

import ctypes
import ctypes.wintypes
from pathlib import Path
import subprocess
import sys
import threading
import webbrowser
from typing import Any

from .desktop_shell import BaseBridgeAPI, apply_dwm_titlebar, load_ui_config, save_ui_config

REQUEST_STATUS_VI = {
    "pending": "Đang chờ duyệt",
    "approved": "Đã duyệt",
    "reviewed": "Đã xem xét",
    "rejected": "Từ chối",
}

TASK_STATE_VI = {
    "open": "Chưa gửi",
    "submitted": "Đang chờ duyệt",
    "approved": "Đã thưởng",
    "rejected": "Chưa đạt",
    "expired": "Hết hạn",
}

CF_UNICODETEXT = 13
GMEM_MOVEABLE = 0x0002


def build_capabilities(
    mode: str,
    *,
    child_locked: bool = False,
    server_running: bool = False,
    server_starting: bool = False,
    child_running: bool = False,
    child_profile_saved: bool = False,
    pytest_running: bool = False,
) -> dict[str, Any]:
    """Build capability flags, tabs, and dock actions matching ui/components.js icons."""
    genre = "child-locked" if child_locked else (mode if mode in ("localhost", "lan-parent", "lan-child") else "localhost")

    if child_locked:
        tabs = [
            {"id": "child_tasks", "label": "Nhiệm vụ & Hỗ trợ"},
            {"id": "child_history", "label": "Lịch sử hôm nay"},
        ]
        primary_action = {
            "id": "open_child_web",
            "label": "Mở Web của trẻ",
            "icon": "globe",
            "disabled": False,
        }
        secondary_actions = [
            {"id": "child_more_time", "label": "Xin thêm giờ", "icon": "clock", "disabled": False},
            {"id": "unlock_parent", "label": "Mở khóa phụ huynh", "icon": "lock", "disabled": False},
        ]
        stop_action = {"visible": False, "enabled": False, "label": "Dừng"}
    elif genre == "lan-child":
        tabs = [
            {"id": "connect", "label": "Máy Mẹ & Kết nối"},
            {"id": "pairing", "label": "Ghép đôi Máy Con"},
            {"id": "tools", "label": "Dịch vụ & Đóng gói"},
        ]
        primary_action = {
            "id": "open_child_installer",
            "label": "Cài Dịch vụ Windows",
            "icon": "shield",
            "disabled": False,
        }
        if child_profile_saved:
            secondary_actions = [
                {
                    "id": "lock_child_console" if child_running else "run_saved_child",
                    "label": "Mở Bảng của trẻ" if child_running else "Chạy hồ sơ đã lưu",
                    "icon": "play",
                    "disabled": False,
                },
                {"id": "open_child_web", "label": "Mở Web của trẻ", "icon": "globe", "disabled": False},
            ]
        else:
            secondary_actions = [
                {"id": "focus_pairing_tab", "label": "Ghép đôi mã 8 ký tự", "icon": "link", "disabled": False},
            ]
        stop_action = {
            "visible": True,
            "enabled": bool(child_running),
            "label": "Dừng Máy Con",
        }
    else:
        tabs = [
            {"id": "connect", "label": "Kết nối & Mạng"},
            {"id": "pairing", "label": "Ghép đôi & Thiết bị"},
            {"id": "tools", "label": "Đóng gói & Kiểm thử"},
        ]
        if server_running:
            primary_action = {
                "id": "open_parent_web",
                "label": "Mở bảng điều khiển web",
                "icon": "globe",
                "disabled": False,
            }
            secondary_actions = [
                {"id": "restart_server", "label": "Khởi động lại", "icon": "refresh", "disabled": bool(server_starting)},
                {"id": "export_zip", "label": "Xuất gói .zip", "icon": "package", "disabled": False},
            ]
        else:
            primary_action = {
                "id": "start_mode",
                "label": (
                    "Đang khởi động Server..."
                    if server_starting
                    else ("Bật Máy Mẹ LAN" if genre == "lan-parent" else "Khởi chạy & Mở Web")
                ),
                "icon": "play",
                "disabled": bool(server_starting),
            }
            secondary_actions = [
                {"id": "export_zip", "label": "Xuất gói Máy Con (.zip)", "icon": "package", "disabled": False},
            ]
        stop_action = {
            "visible": True,
            "enabled": bool(server_running or server_starting),
            "label": "Dừng Server",
        }

    return {
        "genre": genre,
        "mode": mode if mode in ("localhost", "lan-parent", "lan-child") else "localhost",
        "show_mode_sidebar": not child_locked,
        "needs_lan_host": not child_locked and genre == "lan-parent",
        "needs_port": not child_locked and genre in ("localhost", "lan-parent"),
        "needs_browser_toggle": not child_locked,
        "needs_auto_export_lan": not child_locked and genre == "lan-parent",
        "needs_ready_timeout": not child_locked and genre in ("localhost", "lan-parent"),
        "needs_origin_trust": not child_locked,
        "needs_pairing_admin": not child_locked and genre in ("localhost", "lan-parent"),
        "needs_child_setup": not child_locked and genre == "lan-child",
        "needs_packaging_tools": not child_locked,
        "needs_pytest_runner": not child_locked and genre in ("localhost", "lan-parent"),
        "needs_child_console": bool(child_locked),
        "pytest_running": bool(pytest_running),
        "tabs": tabs,
        "primary_action": primary_action,
        "secondary_actions": secondary_actions,
        "stop_action": stop_action,
    }


def normalize_child_snapshot(raw: dict[str, Any] | None) -> dict[str, Any]:
    """Normalize child runner snapshot fields for ui/app.js (tasks/history schema)."""
    src = dict(raw or {})
    norm_tasks: list[dict[str, Any]] = []
    for item in src.get("tasks") or []:
        if not isinstance(item, dict):
            continue
        row = dict(item)
        status = str(row.get("status") or row.get("state") or "open")
        reward_minutes = row.get("reward_minutes")
        if reward_minutes is None:
            reward_sec = row.get("reward_sec") or 0
            try:
                reward_minutes = max(0, int(round(float(reward_sec) / 60.0)))
            except (TypeError, ValueError):
                reward_minutes = 0
        row["status"] = status
        row["reward_minutes"] = int(reward_minutes)
        norm_tasks.append(row)

    norm_history: list[dict[str, Any]] = []
    for item in src.get("history") or []:
        if not isinstance(item, dict):
            continue
        row = dict(item)
        summary = str(row.get("summary") or "").strip()
        if not summary:
            kind = str(row.get("kind") or "")
            domain = str(row.get("domain") or "").strip()
            if kind == "more_time":
                summary = "Xin thêm giờ"
            elif domain:
                summary = f"Báo chặn nhầm ({domain})"
            else:
                summary = kind or "Yêu cầu"
            feedback = str(row.get("feedback") or "").strip()
            if feedback:
                summary = f"{summary} — {feedback}"
        raw_status = str(row.get("status") or "")
        row["summary"] = summary
        row["status"] = REQUEST_STATUS_VI.get(raw_status, raw_status)
        norm_history.append(row)

    src["tasks"] = norm_tasks
    src["history"] = norm_history
    return src


def normalize_parent_children(rows: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for item in rows or []:
        if not isinstance(item, dict):
            continue
        row = dict(item)
        cid = str(row.get("id") or "")
        row["name"] = str(row.get("name") or row.get("nickname") or cid)
        result.append(row)
    return result


def normalize_parent_devices(rows: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for item in rows or []:
        if not isinstance(item, dict):
            continue
        row = dict(item)
        did = str(row.get("id") or "")
        row["device_name"] = str(
            row.get("device_name")
            or row.get("name")
            or row.get("label")
            or (f"Thiết bị {did[:8]}" if did else "Thiết bị")
        )
        ver = row.get("current_policy_version")
        if ver is None:
            ver = row.get("applied_version")
        if ver is None:
            ver = row.get("policy_version") or 0
        row["current_policy_version"] = int(ver)
        result.append(row)
    return result


def copy_text_win32(text: str) -> bool:
    """64-bit-safe pure-ctypes Win32 clipboard copy using CF_UNICODETEXT."""
    if sys.platform != "win32":
        return False
    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32

    user32.OpenClipboard.argtypes = [ctypes.wintypes.HWND]
    user32.OpenClipboard.restype = ctypes.wintypes.BOOL
    user32.EmptyClipboard.argtypes = []
    user32.EmptyClipboard.restype = ctypes.wintypes.BOOL
    user32.SetClipboardData.argtypes = [ctypes.wintypes.UINT, ctypes.c_void_p]
    user32.SetClipboardData.restype = ctypes.c_void_p
    user32.CloseClipboard.argtypes = []
    user32.CloseClipboard.restype = ctypes.wintypes.BOOL

    kernel32.GlobalAlloc.argtypes = [ctypes.wintypes.UINT, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = ctypes.c_void_p
    kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalUnlock.restype = ctypes.wintypes.BOOL
    kernel32.GlobalFree.argtypes = [ctypes.c_void_p]
    kernel32.GlobalFree.restype = ctypes.c_void_p

    raw_bytes = (str(text) + "\x00").encode("utf-16-le")
    if not user32.OpenClipboard(None):
        return False
    handle = None
    try:
        if not user32.EmptyClipboard():
            return False
        handle = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(raw_bytes))
        if not handle:
            return False
        ptr = kernel32.GlobalLock(handle)
        if not ptr:
            kernel32.GlobalFree(handle)
            handle = None
            return False
        try:
            ctypes.memmove(ptr, raw_bytes, len(raw_bytes))
        finally:
            kernel32.GlobalUnlock(handle)
        if not user32.SetClipboardData(CF_UNICODETEXT, handle):
            kernel32.GlobalFree(handle)
            handle = None
            return False
        # Ownership of handle transfers to Windows clipboard after SetClipboardData succeeds.
        handle = None
        return True
    finally:
        if handle is not None:
            kernel32.GlobalFree(handle)
        user32.CloseClipboard()


class OpenGuardBridgeAPI(BaseBridgeAPI):
    """Full 24-method desktop bridge matching ui/app.js and ui/festive.js."""

    def __init__(
        self,
        root_dir: str | Path,
        *,
        initial_mode: str = "localhost",
        auto_open_browser: bool = True,
        demo_child: bool = False,
        launcher_module: Any = None,
    ) -> None:
        self._root = Path(root_dir).resolve()
        if launcher_module is None:
            import start_openguardkids as launcher_module  # type: ignore
        self._launcher = launcher_module
        self._demo_child = bool(demo_child)
        self._child_runner = self._launcher.ChildRunnerProcess(root=self._root)
        self._parent_client: Any = None
        self._pytest_proc: subprocess.Popen | None = None
        self._server_info: dict[str, Any] = {}
        self._pending_unlock_close = False

        defaults = self._launcher.infer_server_trust_defaults(
            self._root,
            include_demo_profile=self._demo_child,
        )
        super().__init__(self._root, server_origin=defaults.get("origin") or "https://localhost:8443")

        with self._lock:
            cfg = load_ui_config(self._root)
            if initial_mode in self._launcher.MODES:
                cfg["mode"] = initial_mode
            cfg["auto_open_browser"] = bool(auto_open_browser)
            cfg = save_ui_config(self._root, cfg)
            self._state["config"] = cfg
            self._state["pins"] = list(defaults.get("pins") or [])
            self._state["ca_pem"] = defaults.get("ca_pem") or None
            self._state["child_profile"] = self._load_child_profile()
            self._state["child_snapshot"] = normalize_child_snapshot(
                {"running": False, "enrolled": bool(self._state["child_profile"].get("enrolled"))}
            )
            self._state["parent_auth"] = {
                "authenticated": False,
                "username": "",
                "pairing_code": "",
                "children": [],
                "devices": [],
            }
            self._state["system_status"] = self._safe_system_status()
            self._state["lan_candidates"] = []
            self._state["pytest_running"] = False

        threading.Thread(target=self._refresh_lan_candidates_bg, daemon=True).start()

    def _safe_system_status(self) -> dict[str, Any]:
        try:
            return dict(self._launcher.collect_system_status(self._root))
        except Exception:
            return {}

    def _refresh_lan_candidates_bg(self) -> None:
        try:
            rows = self._launcher.detect_lan_candidates_safe(self._root)
        except Exception:
            rows = []
        norm: list[dict[str, str]] = []
        for item in rows or []:
            if isinstance(item, dict) and item.get("ip"):
                norm.append(
                    {
                        "ip": str(item["ip"]),
                        "adapter": str(item.get("adapter") or item.get("interface") or ""),
                        "source": str(item.get("source") or item.get("interface") or ""),
                    }
                )
        with self._lock:
            self._state["lan_candidates"] = norm
        self.enqueue_patch({"snapshot": self._snapshot()})

    def _load_child_profile(self) -> dict[str, Any]:
        raw = self._launcher.read_child_runner_profile(self._root)
        if not isinstance(raw, dict):
            raw = {}
        device_id = str(raw.get("device_id") or "")
        return {
            **raw,
            "enrolled": bool(device_id),
            "device_id": device_id,
            "child_name": str(raw.get("child_name") or raw.get("nickname") or ""),
        }

    def _resolve_trust(self) -> tuple[str, list[str], Path | None]:
        defaults = self._launcher.infer_server_trust_defaults(
            self._root,
            include_demo_profile=self._demo_child,
        )
        with self._lock:
            cfg = dict(self._state["config"])
            srv_origin = str(self._server_info.get("origin") or "")
            srv_pin = str(self._server_info.get("pin") or "")
            srv_ca = str(self._server_info.get("ca_pem") or "")
            mode = str(cfg.get("mode") or "localhost")
            port = int(cfg.get("port") or 8443)

        if srv_origin:
            origin = srv_origin
        elif cfg.get("origin"):
            origin = str(cfg["origin"]).strip()
        elif mode == "lan-parent" and cfg.get("lan_host"):
            origin = f"https://{cfg['lan_host']}:{port}"
        elif mode == "localhost":
            origin = f"https://localhost:{port}"
        else:
            origin = str(defaults.get("origin") or f"https://localhost:{port}")

        pins: list[str] = []
        if srv_pin:
            pins.append(srv_pin)
        elif cfg.get("pin"):
            pins.append(str(cfg["pin"]).strip())
        else:
            pins.extend(str(p).strip() for p in (defaults.get("pins") or []) if str(p).strip())

        ca_raw = srv_ca or str(cfg.get("ca_pem") or "").strip() or str(defaults.get("ca_pem") or "").strip()
        ca_path = Path(ca_raw) if ca_raw and Path(ca_raw).is_file() else None
        return origin, pins, ca_path

    def _resolve_festive_connection(self) -> tuple[str, list[str], Any]:
        origin, pins, ca_path = self._resolve_trust()
        return origin, pins, ca_path

    def _snapshot(self, seq: int = 0) -> dict[str, Any]:
        origin, pins, _ca = self._resolve_trust()
        with self._lock:
            cfg = dict(self._state["config"])
            server_proc = self._state.get("server_proc")
            server_running = bool(
                server_proc is not None and server_proc.poll() is None
            ) or bool(self._state.get("server_running"))
            server_starting = bool(self._state.get("server_starting"))
            child_running = bool(self._child_runner.is_running())
            child_locked = bool(self._state.get("child_locked"))
            prof = dict(self._state.get("child_profile") or {})
            child_profile_saved = bool(prof.get("enrolled"))
            pytest_running = bool(self._state.get("pytest_running")) or (
                self._pytest_proc is not None and self._pytest_proc.poll() is None
            )
            self._state["server_running"] = server_running
            self._state["pytest_running"] = pytest_running
            sys_status = dict(self._state.get("system_status") or {})
            lans = list(self._state.get("lan_candidates") or [])
            cs = normalize_child_snapshot(self._state.get("child_snapshot"))
            pa = dict(self._state.get("parent_auth") or {})
            logs = list(self._state.get("logs") or [])
            mode = str(cfg.get("mode") or "localhost")

        caps = build_capabilities(
            mode,
            child_locked=child_locked,
            server_running=server_running,
            server_starting=server_starting,
            child_running=child_running,
            child_profile_saved=child_profile_saved,
            pytest_running=pytest_running,
        )
        child_url = ""
        try:
            child_url = self._launcher.child_view_url(origin)
        except Exception:
            child_url = f"{origin.rstrip('/')}/" if origin else ""

        return {
            "seq": int(seq),
            "theme": cfg["theme"],
            "season": cfg["season"],
            "mode": mode,
            "child_locked": child_locked,
            "server_running": server_running,
            "server_starting": server_starting,
            "child_running": child_running,
            "child_profile_saved": child_profile_saved,
            "pytest_running": pytest_running,
            "config": cfg,
            "capabilities": caps,
            "system_status": sys_status,
            "lan_candidates": lans,
            "effective_origin": origin,
            "effective_pin": pins[0] if pins else "",
            "child_web_url": child_url,
            "child_snapshot": cs,
            "child_profile": prof,
            "parent_auth": pa,
            "logs": logs,
        }

    def _refresh_status_and_push(self) -> None:
        status = self._safe_system_status()
        with self._lock:
            self._state["system_status"] = status
        self.enqueue_patch({"snapshot": self._snapshot()})

    def _emit_error(self, message: str) -> None:
        self.enqueue_log(f"[LỖI] {message}")
        self.enqueue_patch({"error_banner": {"message": message}, "snapshot": self._snapshot()})

    def _on_child_event(self, msg: dict[str, Any]) -> None:
        event = str(msg.get("event") or "")
        data = msg.get("data")
        if event in ("status", "started") and isinstance(data, dict):
            norm = normalize_child_snapshot(data)
            with self._lock:
                self._state["child_snapshot"] = norm
                if norm.get("enrolled"):
                    self._state["child_profile"] = self._load_child_profile()
            self.enqueue_patch({"snapshot": self._snapshot()})
        elif event == "ack" and isinstance(data, dict):
            if data.get("message"):
                self.enqueue_log(f"[Máy Con] {data['message']}")
            if isinstance(data.get("snapshot"), dict):
                with self._lock:
                    self._state["child_snapshot"] = normalize_child_snapshot(data["snapshot"])
            self.enqueue_patch({"snapshot": self._snapshot()})
        elif event == "error":
            text = data.get("message") if isinstance(data, dict) else str(data)
            self._emit_error(str(text))
        elif event == "disconnected":
            with self._lock:
                self._state["child_profile"] = {"enrolled": False, "device_id": "", "child_name": ""}
                self._state["child_snapshot"] = normalize_child_snapshot({"running": False, "enrolled": False})
                self._state["child_locked"] = False
            self.enqueue_log("[Máy Con] Đã ngắt ghép đôi.")
            self.enqueue_patch({"snapshot": self._snapshot()})
        elif event == "log" and data:
            self.enqueue_log(f"[Máy Con] {data}")

    def _on_child_exit(self, rc: int) -> None:
        self.enqueue_log(f"[Máy Con] Tiến trình đã dừng (mã {rc}).")
        with self._lock:
            snap = dict(self._state.get("child_snapshot") or {})
            snap["running"] = False
            snap["online"] = False
            self._state["child_snapshot"] = normalize_child_snapshot(snap)
        self.enqueue_patch({"snapshot": self._snapshot()})

    # --- 1. Initialization & appearance ---
    def get_initial_state(self) -> dict[str, Any]:
        return self._snapshot(seq=0)

    def set_theme(self, theme: str, seq: int = 0) -> dict[str, Any]:
        return super().set_theme(theme, seq=seq)

    def set_season(self, season: str, seq: int = 0) -> dict[str, Any]:
        return super().set_season(season, seq=seq)

    # --- 2. Mode & settings ---
    def select_mode(self, mode: str, seq: int = 0) -> dict[str, Any]:
        if mode not in self._launcher.MODES:
            raise ValueError(f"Chế độ không hợp lệ: {mode}")
        with self._lock:
            if self._state.get("child_locked"):
                raise PermissionError("Cần mở khóa phụ huynh trước khi đổi chế độ.")
            cfg = save_ui_config(self._root, {"mode": mode})
            self._state["config"] = cfg
        return self._snapshot(seq=seq)

    def update_settings(self, patch: dict[str, Any], seq: int = 0) -> dict[str, Any]:
        with self._lock:
            cfg = save_ui_config(self._root, patch if isinstance(patch, dict) else {})
            self._state["config"] = cfg
            win = self._state.get("window")
        if win is not None and isinstance(patch, dict) and ("theme" in patch or "season" in patch):
            apply_dwm_titlebar(win, cfg["theme"], cfg["season"])
        return self._snapshot(seq=seq)

    # --- 3. Server lifecycle ---
    def _stream_server_output(self, proc: subprocess.Popen) -> None:
        if proc.stdout is not None:
            for raw in proc.stdout:
                cleaned = self._launcher.clean_console_stream_line(raw)
                if cleaned:
                    self.enqueue_log(cleaned)
        rc = proc.wait()
        with self._lock:
            if self._state.get("server_proc") is proc:
                self._state["server_proc"] = None
                self._state["server_running"] = False
                self._state["server_starting"] = False
        self.enqueue_log(f"[Server] Đã dừng (mã {rc}).")
        self.enqueue_patch({"snapshot": self._snapshot()})

    def _start_server_worker(self, mode: str, cfg: dict[str, Any]) -> None:
        try:
            export_dir = self._launcher.DEFAULT_BUNDLE_DIR if cfg.get("auto_export_lan", True) else None
            res = self._launcher.execute_mode_pipeline(
                mode,
                host=str(cfg.get("lan_host") or ""),
                port=int(cfg.get("port") or 8443),
                export_dir=export_dir,
                open_browser=bool(cfg.get("auto_open_browser", True)),
                root=self._root,
                stream_output=True,
                ready_timeout=float(cfg.get("ready_timeout") or 90.0),
                log_fn=self.enqueue_log,
            )
            proc = res.get("proc")
            with self._lock:
                self._state["server_proc"] = proc
                self._state["server_starting"] = False
                self._state["server_running"] = proc is not None and proc.poll() is None
                self._server_info = {
                    "origin": res.get("origin") or "",
                    "pin": res.get("pin") or "",
                    "ca_pem": res.get("ca_pem") or "",
                }
                self._state["system_status"] = self._safe_system_status()
            if proc is not None:
                threading.Thread(target=self._stream_server_output, args=(proc,), daemon=True).start()
            self.enqueue_patch({"snapshot": self._snapshot()})
        except Exception as exc:
            with self._lock:
                self._state["server_starting"] = False
                self._state["server_running"] = False
            self._emit_error(str(exc))

    def start_mode(self, mode: str = "", seq: int = 0) -> dict[str, Any]:
        with self._lock:
            cfg = dict(self._state["config"])
            target_mode = mode if mode in self._launcher.MODES else str(cfg.get("mode") or "localhost")
            if target_mode == "lan-child":
                self.open_child_installer_subprocess()
                return self._snapshot(seq=seq)
            if self._state.get("server_starting"):
                return self._snapshot(seq=seq)
            proc = self._state.get("server_proc")
            if proc is not None and proc.poll() is None:
                return self._snapshot(seq=seq)
            self._state["server_starting"] = True
            cfg["mode"] = target_mode
            self._state["config"] = save_ui_config(self._root, {"mode": target_mode})

        threading.Thread(target=self._start_server_worker, args=(target_mode, cfg), daemon=True).start()
        return self._snapshot(seq=seq)

    def stop_services(self, seq: int = 0) -> dict[str, Any]:
        with self._lock:
            if self._state.get("child_locked"):
                raise PermissionError("Cần mật khẩu phụ huynh để dừng khi đang khóa Máy Con.")
            proc = self._state.get("server_proc")
            self._state["server_proc"] = None
            self._state["server_running"] = False
            self._state["server_starting"] = False
        if proc is not None:
            self._launcher.stop_server_process(proc)
            self.enqueue_log("[Server] Đã dừng máy chủ HTTPS.")
        if self._child_runner.is_running():
            self._child_runner.stop()
            self.enqueue_log("[Máy Con] Đã dừng tiến trình mô phỏng.")
        return self._snapshot(seq=seq)

    def restart_server(self, seq: int = 0) -> dict[str, Any]:
        with self._lock:
            cfg = dict(self._state["config"])
            target_mode = str(cfg.get("mode") or "localhost")
            if target_mode == "lan-child":
                target_mode = "localhost"
            proc = self._state.get("server_proc")
            self._state["server_proc"] = None
            self._state["server_running"] = False
            self._state["server_starting"] = True
        if proc is not None:
            self._launcher.stop_server_process(proc)
        self.enqueue_log("[Server] Đang khởi động lại...")
        threading.Thread(target=self._start_server_worker, args=(target_mode, cfg), daemon=True).start()
        return self._snapshot(seq=seq)

    def open_web_url(self, target: str = "parent") -> dict[str, Any]:
        origin, _pins, _ca = self._resolve_trust()
        url = self._launcher.child_view_url(origin) if target == "child" else origin
        webbrowser.open(url)
        self.enqueue_log(f"[Trình duyệt] Đang mở {url}")
        return {"ok": True, "url": url}

    # --- 4. Child installer, demo pairing & console actions ---
    def open_child_installer_subprocess(self) -> dict[str, Any]:
        origin, pins, ca_path = self._resolve_trust()
        cmd = self._launcher.child_installer_command(
            self._root,
            origin=origin,
            pins=pins,
            ca_pem=ca_path,
            cli=False,
        )
        subprocess.Popen(
            cmd,
            cwd=str(self._root),
            env=self._launcher.child_inst.utf8_subprocess_env(),
        )
        self.enqueue_log("[Trình cài đặt] Đã mở cửa sổ cài đặt Windows Service Máy Con.")
        return {"ok": True}

    def pair_child_demo(self, code: str = "", use_saved: bool = False, lock_console: bool = True) -> dict[str, Any]:
        cleaned_code = ""
        if not use_saved:
            cleaned_code = self._launcher.validate_pairing_code_format(code)
        origin, pins, ca_path = self._resolve_trust()
        if not pins:
            raise ValueError("Chưa có SPKI pin của Máy Mẹ. Hãy nhập hoặc chọn chứng chỉ.")
        self._child_runner.start(
            origin=origin,
            pins=pins,
            ca_pem=ca_path,
            code=cleaned_code,
            on_event=self._on_child_event,
            on_exit=self._on_child_exit,
        )
        with self._lock:
            self._state["child_locked"] = bool(lock_console)
            snap = dict(self._state.get("child_snapshot") or {})
            snap["running"] = True
            self._state["child_snapshot"] = normalize_child_snapshot(snap)
        self.enqueue_log(
            "[Máy Con] Đang chạy hồ sơ đã lưu..." if use_saved else "[Máy Con] Đang ghép đôi bằng mã 8 ký tự..."
        )
        return self._snapshot(seq=0)

    def child_action(self, action: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        op = str(action or "").strip()
        data = payload if isinstance(payload, dict) else {}
        if op == "lock_console":
            with self._lock:
                self._state["child_locked"] = True
        elif op == "more_time":
            if not self._child_runner.send({"cmd": "more_time"}):
                raise RuntimeError("Tiến trình Máy Con chưa chạy.")
        elif op == "report_domain":
            domain = str(data.get("domain") or "").strip()
            if not domain:
                raise ValueError("Vui lòng nhập tên miền.")
            if not self._child_runner.send({"cmd": "report_domain", "domain": domain}):
                raise RuntimeError("Tiến trình Máy Con chưa chạy.")
        elif op == "task_submit":
            task_id = str(data.get("task_id") or "").strip()
            if not task_id:
                raise ValueError("Vui lòng chọn nhiệm vụ.")
            if not self._child_runner.send({"cmd": "task_submit", "task_id": task_id}):
                raise RuntimeError("Tiến trình Máy Con chưa chạy.")
        elif op == "refresh":
            if not self._child_runner.send({"cmd": "refresh_view"}):
                with self._lock:
                    self._state["child_profile"] = self._load_child_profile()
        else:
            raise ValueError(f"Thao tác trẻ em không hợp lệ: {op}")
        return self._snapshot(seq=0)

    # --- 5. Parent auth, pairing code & devices ---
    def _ensure_parent_client(self) -> Any:
        if self._parent_client is None:
            raise RuntimeError("Vui lòng đăng nhập tài khoản phụ huynh trước.")
        return self._parent_client

    def parent_login(self, username: str, password: str, otp: str = "") -> dict[str, Any]:
        origin, pins, ca_path = self._resolve_trust()
        if not pins:
            raise ValueError("Chưa có SPKI pin Máy Mẹ để xác thực TLS.")
        client = self._launcher.PinnedParentClient(origin, pins, ca_path)
        login_res = client.login(str(username or ""), str(password or ""), str(otp or ""))
        if login_res.get("role") != "parent":
            raise PermissionError("Cần tài khoản có vai trò phụ huynh.")
        children = normalize_parent_children(client.list_children())
        devices = normalize_parent_devices(client.list_devices())
        self._parent_client = client
        with self._lock:
            self._state["parent_auth"] = {
                "authenticated": True,
                "username": str(username or "").strip(),
                "pairing_code": "",
                "children": children,
                "devices": devices,
            }
        self.enqueue_log(f"[Phụ huynh] Đã đăng nhập ({len(children)} hồ sơ, {len(devices)} thiết bị).")
        return self._snapshot(seq=0)

    def generate_pairing_code(
        self,
        child_id: str,
        expires_minutes: int = 15,
        consent_ack: bool = False,
    ) -> dict[str, Any]:
        if not consent_ack:
            raise ValueError("Cần xác nhận thông báo minh bạch privacy-v1 trước khi tạo mã.")
        cid = str(child_id or "").strip()
        if not cid:
            raise ValueError("Vui lòng chọn hồ sơ trẻ em.")
        client = self._ensure_parent_client()
        code_info = client.create_pairing_code(cid, consent_version="privacy-v1")
        code = str(code_info.get("code") or "").strip()
        devices = normalize_parent_devices(client.list_devices(cid))
        with self._lock:
            pa = dict(self._state.get("parent_auth") or {})
            pa["pairing_code"] = code
            pa["devices"] = devices
            self._state["parent_auth"] = pa
        self.enqueue_log(f"[Ghép đôi] Đã tạo mã 8 ký tự (hiệu lực yêu cầu {int(expires_minutes)} phút).")
        return self._snapshot(seq=0)

    def list_parent_devices(self) -> dict[str, Any]:
        client = self._ensure_parent_client()
        devices = normalize_parent_devices(client.list_devices())
        with self._lock:
            pa = dict(self._state.get("parent_auth") or {})
            pa["devices"] = devices
            self._state["parent_auth"] = pa
        return self._snapshot(seq=0)

    # --- 6. Unlock verification & window close guard ---
    def verify_unlock(
        self,
        username: str,
        password: str,
        otp: str = "",
        intent: str = "unlock",
    ) -> dict[str, Any]:
        origin, pins, ca_path = self._resolve_trust()
        with self._lock:
            cs = dict(self._state.get("child_snapshot") or {})
            prof = dict(self._state.get("child_profile") or {})
        child_id = str(cs.get("child_id") or prof.get("child_id") or "")
        device_id = str(cs.get("device_id") or prof.get("device_id") or "")
        ok, message = self._launcher.verify_parent_unlock(
            origin=origin,
            pins=pins,
            ca_pem=ca_path,
            child_id=child_id,
            device_id=device_id,
            username=str(username or ""),
            password=str(password or ""),
            otp=str(otp or ""),
        )
        if not ok:
            return {"ok": False, "message": message}

        if intent == "dismiss_sim_lock":
            self._child_runner.send({"cmd": "dismiss_lock"})
            with self._lock:
                cs["simulated_locked"] = False
                self._state["child_snapshot"] = normalize_child_snapshot(cs)
            self.enqueue_log("[Phụ huynh] Đã gỡ khóa tạm thời trên bảng của trẻ.")
            return {"ok": True, "snapshot": self._snapshot(seq=0)}

        if intent == "close":
            self._pending_unlock_close = True
            with self._lock:
                self._state["child_locked"] = False
                win = self._state.get("window")
            self._shutdown_children()
            if win is not None:
                def _close_later() -> None:
                    try:
                        win.destroy()
                    except Exception:
                        pass

                timer = threading.Timer(0.08, _close_later)
                timer.daemon = True
                timer.start()
            return {"ok": True, "snapshot": self._snapshot(seq=0)}

        with self._lock:
            self._state["child_locked"] = False
        self.enqueue_log("[Phụ huynh] Đã mở khóa Trung tâm điều khiển.")
        return {"ok": True, "snapshot": self._snapshot(seq=0)}

    def handle_closing(self) -> bool:
        with self._lock:
            locked = bool(self._state.get("child_locked"))
            win = self._state.get("window")
        if locked and not self._pending_unlock_close:
            if win is not None:
                try:
                    win.evaluate_js('window.__ogkOpenUnlockModal && window.__ogkOpenUnlockModal("close");')
                except Exception:
                    pass
            return False
        self._shutdown_children()
        self.stop_pusher()
        return True

    def _shutdown_children(self) -> None:
        with self._lock:
            server_proc = self._state.get("server_proc")
            self._state["server_proc"] = None
            self._state["server_running"] = False
            self._state["server_starting"] = False
            pytest_proc = self._pytest_proc
            self._pytest_proc = None
            self._state["pytest_running"] = False
        if pytest_proc is not None:
            self._launcher.stop_server_process(pytest_proc)
        if server_proc is not None:
            self._launcher.stop_server_process(server_proc)
        self._child_runner.stop()

    # --- 7. Packaging, pytest, CA file picker, firewall, clipboard ---
    def export_child_zip(self) -> dict[str, Any]:
        with self._lock:
            cfg = dict(self._state["config"])
        lan_host = str(cfg.get("lan_host") or "").strip() if cfg.get("mode") == "lan-parent" else ""
        port = int(cfg.get("port") or 8443)
        origin, pins, ca_path = self._resolve_trust()

        def _worker() -> None:
            try:
                self.enqueue_log("[Đóng gói] Đang tạo OpenGuardKids-ChildPC.zip...")
                res = self._launcher.export_child_zip_package(
                    root=self._root,
                    lan_host=lan_host,
                    port=port,
                    origin="" if lan_host else origin,
                    pins=() if lan_host else pins,
                    ca_pem=None if lan_host else ca_path,
                )
                self.enqueue_log(f"[Đóng gói] Đã xuất {res['zip_path']} ({res['files']} tệp).")
                self._refresh_status_and_push()
            except Exception as exc:
                self._emit_error(f"Xuất gói .zip thất bại: {exc}")

        threading.Thread(target=_worker, daemon=True).start()
        return {"ok": True, "started": True}

    def run_pytest(self, scope: str = "quick") -> dict[str, Any]:
        clean_scope = "full" if str(scope).strip().lower() == "full" else "quick"
        with self._lock:
            if self._state.get("pytest_running"):
                return self._snapshot(seq=0)
            self._state["pytest_running"] = True

        def _worker() -> None:
            try:
                venv_py = self._launcher.ensure_venv_python(self._root)
                args = [str(venv_py), "-m", "pytest"]
                if clean_scope == "quick":
                    args.extend(["-q", "tests/test_child_installer.py"])
                else:
                    args.extend(["-q"])
                self.enqueue_log(f"[Pytest] Bắt đầu chạy ({clean_scope})...")
                proc = subprocess.Popen(
                    args,
                    cwd=str(self._root),
                    env=self._launcher.child_inst.utf8_subprocess_env(),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    creationflags=self._launcher.child_inst.nowin_creationflags(),
                )
                with self._lock:
                    self._pytest_proc = proc
                if proc.stdout is not None:
                    for raw in proc.stdout:
                        line = self._launcher.clean_console_stream_line(raw)
                        if line:
                            self.enqueue_log(line)
                rc = proc.wait()
                self.enqueue_log(f"[Pytest] Kết thúc với mã {rc}.")
            except Exception as exc:
                self._emit_error(f"Chạy pytest thất bại: {exc}")
            finally:
                with self._lock:
                    self._pytest_proc = None
                    self._state["pytest_running"] = False
                self.enqueue_patch({"snapshot": self._snapshot()})

        threading.Thread(target=_worker, daemon=True).start()
        return self._snapshot(seq=0)

    def pick_ca_file(self) -> dict[str, Any]:
        with self._lock:
            win = self._state.get("window")
        if win is None:
            return {"ok": False, "message": "Cửa sổ chưa sẵn sàng."}
        try:
            import webview

            dialog_type = getattr(getattr(webview, "FileDialog", webview), "OPEN", webview.OPEN_DIALOG)
            selected = win.create_file_dialog(
                dialog_type,
                allow_multiple=False,
                file_types=("Chứng chỉ CA (*.pem;*.crt;*.cer)", "Tất cả (*.*)"),
            )
        except Exception as exc:
            return {"ok": False, "message": f"Không mở được hộp thoại chọn tệp: {exc}"}
        if not selected:
            return {"ok": False, "message": "Đã hủy chọn tệp CA."}
        path_str = str(selected[0]) if isinstance(selected, (list, tuple)) else str(selected)
        with self._lock:
            self._state["config"] = save_ui_config(self._root, {"ca_pem": path_str})
        return {"ok": True, "snapshot": self._snapshot(seq=0)}

    def get_firewall_command(self) -> str:
        with self._lock:
            port = int(self._state["config"].get("port") or 8443)
        return str(self._launcher.firewall_hint_text(port))

    def copy_text(self, text: str, label: str = "nội dung") -> dict[str, Any]:
        value = str(text or "")
        ok = copy_text_win32(value)
        if ok:
            self.enqueue_log(f"[Clipboard] Đã sao chép {label}.")
            return {"ok": True, "message": f"Đã sao chép {label}."}
        self.enqueue_log(f"[Clipboard] Không sao chép được {label}.")
        return {"ok": False, "message": f"Không sao chép được {label}."}


def create_desktop_bridge(
    root_dir: str | Path,
    *,
    initial_mode: str = "localhost",
    auto_open_browser: bool = True,
    demo_child: bool = False,
    launcher_module: Any = None,
) -> OpenGuardBridgeAPI:
    return OpenGuardBridgeAPI(
        root_dir,
        initial_mode=initial_mode,
        auto_open_browser=auto_open_browser,
        demo_child=demo_child,
        launcher_module=launcher_module,
    )
