"""Full BridgeAPI implementation wiring ui/app.js to OpenGuard Kids Python backend."""

from __future__ import annotations

import ctypes
from pathlib import Path
import subprocess
import sys
from threading import Thread
import time
from typing import Any
import webbrowser

from .desktop_shell import BaseBridgeAPI, save_ui_config

REQUEST_STATUS_VI: dict[str, str] = {
    "pending": "Chờ duyệt",
    "approved": "Đã duyệt",
    "rejected": "Từ chối",
}


def copy_text_to_clipboard(text: str) -> bool:
    """Copy UTF-8 text to Windows clipboard using 64-bit safe Win32 ctypes (zero subprocesses)."""
    value = str(text or "")
    if sys.platform == "win32":
        kernel32 = ctypes.windll.kernel32
        user32 = ctypes.windll.user32
        kernel32.GlobalAlloc.argtypes = [ctypes.c_uint, ctypes.c_size_t]
        kernel32.GlobalAlloc.restype = ctypes.c_void_p
        kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
        kernel32.GlobalLock.restype = ctypes.c_void_p
        kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
        kernel32.GlobalUnlock.restype = ctypes.c_int
        kernel32.GlobalFree.argtypes = [ctypes.c_void_p]
        kernel32.GlobalFree.restype = ctypes.c_void_p
        user32.OpenClipboard.argtypes = [ctypes.c_void_p]
        user32.OpenClipboard.restype = ctypes.c_int
        user32.EmptyClipboard.argtypes = []
        user32.EmptyClipboard.restype = ctypes.c_int
        user32.SetClipboardData.argtypes = [ctypes.c_uint, ctypes.c_void_p]
        user32.SetClipboardData.restype = ctypes.c_void_p
        user32.CloseClipboard.argtypes = []
        user32.CloseClipboard.restype = ctypes.c_int

        raw = (value + "\0").encode("utf-16-le")
        h_mem = kernel32.GlobalAlloc(0x0042, len(raw))  # GHND = GMEM_MOVEABLE | GMEM_ZEROINIT
        if h_mem:
            ptr = kernel32.GlobalLock(h_mem)
            if ptr:
                ctypes.memmove(ptr, raw, len(raw))
                kernel32.GlobalUnlock(h_mem)
                if user32.OpenClipboard(None):
                    try:
                        user32.EmptyClipboard()
                        if user32.SetClipboardData(13, h_mem):  # CF_UNICODETEXT = 13
                            return True
                    finally:
                        user32.CloseClipboard()
            kernel32.GlobalFree(h_mem)
    try:
        import tkinter as tk

        root = tk.Tk()
        root.withdraw()
        root.clipboard_clear()
        root.clipboard_append(value)
        root.update()
        root.destroy()
        return True
    except Exception:
        return False


def build_capabilities(
    mode: str,
    *,
    child_locked: bool,
    server_running: bool,
    server_starting: bool,
    child_running: bool,
    child_profile_saved: bool,
    demo_child: bool = False,
) -> dict[str, Any]:
    """Compute mode-aware UI capabilities matching ui/app.js exactly."""
    clean_mode = mode if mode in ("localhost", "lan-parent", "lan-child") else "localhost"
    if demo_child and mode == "child-demo":
        clean_mode = "lan-child"
    genre = "child-locked" if child_locked else clean_mode

    if child_locked:
        tabs = [
            {"id": "child_tasks", "label": "Nhiệm vụ & Hỗ trợ"},
            {"id": "child_history", "label": "Lịch sử hôm nay"},
        ]
        primary_action = {
            "id": "child_more_time",
            "label": "Xin thêm giờ",
            "icon": "clock",
            "disabled": not child_running,
        }
        stop_action = {"visible": False, "enabled": False, "label": "Dừng dịch vụ"}
        secondary_actions = [
            {"id": "open_child_web", "label": "Mở Web của trẻ", "icon": "globe", "disabled": False},
            {"id": "unlock_parent", "label": "Phụ huynh mở khóa", "icon": "lock", "disabled": False},
        ]
    elif clean_mode == "lan-child":
        tabs = [
            {"id": "connect", "label": "Máy Mẹ & Kết nối"},
            {"id": "pairing", "label": "Ghép đôi Máy Con"},
            {"id": "tools", "label": "Dịch vụ & Đóng gói"},
        ]
        if demo_child and child_profile_saved:
            primary_action = {
                "id": "lock_child_console" if child_running else "run_saved_child",
                "label": "Mở Bảng của trẻ" if child_running else "Chạy Máy Con mô phỏng",
                "icon": "play",
                "disabled": False,
            }
        else:
            primary_action = {
                "id": "open_child_installer",
                "label": "Cài Dịch vụ Windows",
                "icon": "shield",
                "disabled": False,
            }
        stop_action = {
            "visible": child_running,
            "enabled": child_running,
            "label": "Dừng Máy Con",
        }
        secondary_actions = (
            [
                {
                    "id": "lock_child_console" if child_running else "run_saved_child",
                    "label": "Mở Bảng của trẻ" if child_running else "Chạy hồ sơ đã lưu",
                    "icon": "play",
                    "disabled": False,
                },
                {"id": "open_child_web", "label": "Mở Web của trẻ", "icon": "globe", "disabled": False},
            ]
            if child_profile_saved
            else [{"id": "focus_pairing_tab", "label": "Ghép đôi mã 8 ký tự", "icon": "link", "disabled": False}]
        )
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
                {
                    "id": "restart_server",
                    "label": "Khởi động lại",
                    "icon": "refresh",
                    "disabled": server_starting,
                },
                {"id": "export_zip", "label": "Xuất gói .zip", "icon": "package", "disabled": False},
            ]
        else:
            primary_action = {
                "id": "start_mode",
                "label": (
                    "Đang khởi động Server..."
                    if server_starting
                    else ("Bật Máy Mẹ LAN" if clean_mode == "lan-parent" else "Khởi chạy & Mở Web")
                ),
                "icon": "play",
                "disabled": server_starting,
            }
            secondary_actions = [
                {"id": "export_zip", "label": "Xuất gói Máy Con (.zip)", "icon": "package", "disabled": False}
            ]
        stop_action = {
            "visible": True,
            "enabled": server_running and not server_starting,
            "label": "Dừng Server",
        }

    return {
        "genre": genre,
        "mode": clean_mode,
        "show_mode_sidebar": not child_locked,
        "needs_lan_host": not child_locked and clean_mode == "lan-parent",
        "needs_port": not child_locked and clean_mode in ("localhost", "lan-parent"),
        "needs_browser_toggle": not child_locked,
        "needs_auto_export_lan": not child_locked and clean_mode == "lan-parent",
        "needs_ready_timeout": not child_locked and clean_mode in ("localhost", "lan-parent"),
        "needs_origin_trust": not child_locked,
        "needs_pairing_admin": not child_locked and clean_mode in ("localhost", "lan-parent"),
        "needs_child_setup": not child_locked and clean_mode == "lan-child",
        "needs_packaging_tools": not child_locked,
        "needs_pytest_runner": not child_locked and clean_mode in ("localhost", "lan-parent"),
        "needs_child_console": child_locked,
        "tabs": tabs,
        "primary_action": primary_action,
        "stop_action": stop_action,
        "secondary_actions": secondary_actions,
    }


def normalize_child_snapshot(
    raw: dict[str, Any] | None,
    *,
    profile: dict[str, Any] | None = None,
    running: bool = False,
) -> dict[str, Any]:
    """Normalize ChildRunnerProcess telemetry into the exact schema ui/app.js renders."""
    src = dict(raw or {})
    prof = dict(profile or {})
    tasks_out: list[dict[str, Any]] = []
    for t in src.get("tasks") or []:
        if not isinstance(t, dict):
            continue
        state = str(t.get("status") or t.get("state") or "open")
        reward_min = (
            int(t["reward_minutes"])
            if "reward_minutes" in t and t["reward_minutes"] is not None
            else int(round(float(t.get("reward_sec") or 0) / 60.0))
        )
        tasks_out.append({**t, "status": state, "reward_minutes": reward_min})

    hist_out: list[dict[str, Any]] = []
    for h in src.get("history") or []:
        if not isinstance(h, dict):
            continue
        summary = str(h.get("summary") or "")
        if not summary:
            base = (
                "Xin thêm giờ"
                if h.get("kind") == "more_time"
                else f"Báo chặn nhầm ({h.get('domain', '')})"
            )
            fb = f" — {h['feedback']}" if h.get("feedback") else ""
            summary = f"{base}{fb}"
        raw_status = str(h.get("status") or "")
        status_label = REQUEST_STATUS_VI.get(raw_status, raw_status)
        hist_out.append({**h, "summary": summary, "status": status_label})

    return {
        "running": bool(running),
        "enrolled": bool(src.get("enrolled") or prof.get("enrolled")),
        "online": bool(src.get("online", False)),
        "child_name": str(src.get("child_name") or prof.get("child_name") or ""),
        "child_id": str(src.get("child_id") or prof.get("child_id") or ""),
        "device_id": str(src.get("device_id") or prof.get("device_id") or ""),
        "policy_version": int(src.get("policy_version") or 0),
        "remaining_sec": src.get("remaining_sec"),
        "used_sec": int(src.get("used_sec") or 0),
        "simulated_locked": bool(src.get("simulated_locked", False)),
        "lock_notice": str(src.get("lock_notice") or ""),
        "tasks": tasks_out,
        "history": hist_out,
    }


def _normalize_children(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        out.append({
            **row,
            "id": str(row.get("id") or ""),
            "name": str(row.get("name") or row.get("nickname") or row.get("id") or ""),
        })
    return out


def _normalize_devices(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        out.append({
            **row,
            "id": str(row.get("id") or ""),
            "device_name": str(row.get("device_name") or row.get("name") or row.get("id") or "Thiết bị"),
            "status": str(row.get("status") or "—"),
            "current_policy_version": int(row.get("current_policy_version") or 0),
        })
    return out


class OpenGuardBridgeAPI(BaseBridgeAPI):
    """Concrete pywebview bridge connecting ui/app.js to OpenGuard Kids launcher & backend."""

    def __init__(
        self,
        backend: Any,
        *,
        initial_mode: str = "localhost",
        auto_open_browser: bool = True,
        demo_child: bool = False,
    ) -> None:
        self._backend = backend
        root = Path(getattr(backend, "ROOT", Path.cwd())).resolve()
        super().__init__(root, "https://localhost:8443")

        clean_mode = initial_mode if initial_mode in ("localhost", "lan-parent", "lan-child") else "localhost"
        cfg = save_ui_config(
            root,
            {
                "mode": clean_mode,
                "auto_open_browser": bool(auto_open_browser),
            },
        )
        defaults = backend.infer_server_trust_defaults(root, include_demo_profile=demo_child)
        saved_profile = backend.read_child_runner_profile(root)
        candidates = backend.detect_lan_candidates_safe(root)
        if not cfg.get("lan_host") and candidates:
            cfg = save_ui_config(root, {"lan_host": str(candidates[0].get("ip") or "")})

        with self._lock:
            self._state.update({
                "config": cfg,
                "demo_child": bool(demo_child),
                "_demo_autostarted": False,
                "closing": False,
                "pytest_running": False,
                "child_runner": None,
                "child_raw_snapshot": {},
                "child_profile": saved_profile,
                "child_profile_saved": bool(saved_profile.get("enrolled")),
                "parent_client": None,
                "parent_auth": {
                    "authenticated": False,
                    "username": "",
                    "children": [],
                    "devices": [],
                    "pairing_code": "",
                },
                "pending_pair_lock": False,
            })
            self._apply_resolved_trust_locked(defaults)
            self._append_initial_log_locked()

    def _root_path(self) -> Path:
        return Path(self._state["root_str"])

    def _append_initial_log_locked(self) -> None:
        mode = self._state["config"]["mode"]
        mode_labels = getattr(self._backend, "MODE_LABELS", {})
        lbl = mode_labels.get(mode, mode)
        self._state["logs"].append(f"Trung tâm điều khiển sẵn sàng ({lbl}).")

    def _apply_resolved_trust_locked(self, defaults: dict[str, Any] | None = None) -> None:
        cfg = self._state["config"]
        root = self._root_path()
        base = defaults if defaults is not None else self._backend.infer_server_trust_defaults(
            root, include_demo_profile=bool(self._state.get("demo_child"))
        )
        mode = cfg["mode"]
        port = int(cfg.get("port") or 8443)
        srv_proc = self._state.get("server_proc")
        srv_running = bool(srv_proc is not None and srv_proc.poll() is None)
        self._state["server_running"] = srv_running

        explicit_origin = str(cfg.get("origin") or "").strip()
        explicit_pin = str(cfg.get("pin") or "").strip()
        explicit_ca = str(cfg.get("ca_pem") or "").strip()

        if srv_running and self._state.get("server_origin"):
            eff_origin = str(self._state["server_origin"])
            pins = list(self._state.get("server_pins") or [])
            ca_pem = self._state.get("server_ca")
        elif mode == "lan-child":
            eff_origin = explicit_origin or str(base.get("origin") or f"https://localhost:{port}")
            pins = [explicit_pin] if explicit_pin else list(base.get("pins") or [])
            ca_pem = Path(explicit_ca) if explicit_ca else (Path(base["ca_pem"]) if base.get("ca_pem") else None)
        elif mode == "lan-parent":
            host = str(cfg.get("lan_host") or "").strip()
            default_origin = f"https://{host}:{port}" if host else str(base.get("origin") or f"https://localhost:{port}")
            eff_origin = explicit_origin or default_origin
            pins = [explicit_pin] if explicit_pin else list(base.get("pins") or [])
            ca_pem = Path(explicit_ca) if explicit_ca else (Path(base["ca_pem"]) if base.get("ca_pem") else None)
        else:
            eff_origin = explicit_origin or f"https://localhost:{port}"
            pins = [explicit_pin] if explicit_pin else list(base.get("pins") or [])
            ca_pem = Path(explicit_ca) if explicit_ca else (Path(base["ca_pem"]) if base.get("ca_pem") else None)

        self._state["origin"] = eff_origin
        self._state["effective_origin"] = eff_origin
        self._state["pins"] = pins
        self._state["effective_pin"] = pins[0] if pins else ""
        self._state["ca_pem"] = ca_pem

    def snapshot(self, *, seq: int = 0) -> dict[str, Any]:
        with self._lock:
            root = self._root_path()
            cfg = dict(self._state["config"])
            srv_proc = self._state.get("server_proc")
            srv_running = bool(srv_proc is not None and srv_proc.poll() is None)
            self._state["server_running"] = srv_running
            runner = self._state.get("child_runner")
            child_running = bool(runner is not None and runner.is_running())
            self._state["child_running"] = child_running
            self._apply_resolved_trust_locked()

            saved_profile = self._backend.read_child_runner_profile(root)
            self._state["child_profile"] = saved_profile
            profile_saved = bool(self._state.get("child_profile_saved") or saved_profile.get("enrolled"))
            self._state["child_profile_saved"] = profile_saved

            eff_origin = str(self._state.get("effective_origin") or f"https://localhost:{cfg['port']}")
            eff_pin = str(self._state.get("effective_pin") or "")
            raw_cands = self._backend.detect_lan_candidates_safe(root)
            lan_candidates = [
                {
                    "ip": str(c.get("ip") or ""),
                    "adapter": str(c.get("adapter") or c.get("interface") or c.get("source") or ""),
                    "source": str(c.get("source") or c.get("adapter") or ""),
                }
                for c in raw_cands
            ]
            child_snap = normalize_child_snapshot(
                self._state.get("child_raw_snapshot"),
                profile=saved_profile,
                running=child_running,
            )
            caps = build_capabilities(
                cfg["mode"],
                child_locked=bool(self._state.get("child_locked")),
                server_running=srv_running,
                server_starting=bool(self._state.get("server_starting")),
                child_running=child_running,
                child_profile_saved=profile_saved,
                demo_child=bool(self._state.get("demo_child")),
            )
            return {
                "seq": seq,
                "theme": cfg["theme"],
                "season": cfg["season"],
                "mode": cfg["mode"],
                "child_locked": bool(self._state.get("child_locked")),
                "server_running": srv_running,
                "server_starting": bool(self._state.get("server_starting")),
                "child_running": child_running,
                "child_profile_saved": profile_saved,
                "pytest_running": bool(self._state.get("pytest_running")),
                "config": cfg,
                "capabilities": caps,
                "system_status": self._backend.collect_system_status(root),
                "lan_candidates": lan_candidates,
                "effective_origin": eff_origin,
                "effective_pin": eff_pin,
                "child_web_url": self._backend.child_view_url(eff_origin),
                "child_snapshot": child_snap,
                "child_profile": saved_profile,
                "parent_auth": dict(self._state["parent_auth"]),
                "logs": list(self._state["logs"])[-250:],
            }

    def get_initial_state(self) -> dict[str, Any]:
        snap = self.snapshot(seq=0)
        with self._lock:
            should_autostart = (
                bool(self._state.get("demo_child"))
                and bool(self._state.get("child_profile_saved"))
                and not bool(self._state.get("_demo_autostarted"))
            )
            if should_autostart:
                self._state["_demo_autostarted"] = True
        if should_autostart:
            Thread(target=lambda: (time.sleep(0.15), self.start_demo_if_enrolled()), daemon=True).start()
        return snap

    def select_mode(self, mode: str, seq: int = 0) -> dict[str, Any]:
        clean = mode if mode in ("localhost", "lan-parent", "lan-child") else "localhost"
        with self._lock:
            cfg = save_ui_config(self._root_path(), {"mode": clean})
            self._state["config"] = cfg
            self._apply_resolved_trust_locked()
        self.push_log(f"[Chế độ] Đã chọn: {self._backend.MODE_LABELS.get(clean, clean)}")
        return self.snapshot(seq=seq)

    def update_settings(self, patch: dict[str, Any], seq: int = 0) -> dict[str, Any]:
        with self._lock:
            cfg = save_ui_config(self._root_path(), patch or {})
            self._state["config"] = cfg
            self._apply_resolved_trust_locked()
        return self.snapshot(seq=seq)

    def _stream_server_output(self, proc: subprocess.Popen[str]) -> None:
        stdout = getattr(proc, "stdout", None)
        if stdout is not None:
            for raw in stdout:
                clean = self._backend.clean_console_stream_line(raw)
                if clean:
                    self.push_log(clean)
        rc = proc.wait()
        with self._lock:
            if self._state.get("server_proc") is proc:
                self._state["server_proc"] = None
                self._state["server_running"] = False
                self._state["server_starting"] = False
        self.push_log(f"[Server] Tiến trình đã dừng (mã {rc}).")
        self.push_snapshot()

    def start_mode(self, mode: str = "", seq: int = 0) -> dict[str, Any]:
        with self._lock:
            target = mode if mode in ("localhost", "lan-parent", "lan-child") else self._state["config"]["mode"]
            if target == "lan-child":
                self.open_child_installer_subprocess()
                return self.snapshot(seq=seq)
            if self._state.get("server_starting"):
                return self.snapshot(seq=seq)
            old_proc = self._state.get("server_proc")
            self._state["server_proc"] = None
            self._state["server_running"] = False
            self._state["server_starting"] = True
            cfg = dict(self._state["config"])
            root = self._root_path()
            self._state["_festive_last_fail"] = 0.0

        snap = self.snapshot(seq=seq)

        def worker() -> None:
            try:
                if old_proc is not None:
                    self._backend.stop_server_process(old_proc)
                res = self._backend.execute_mode_pipeline(
                    target,
                    host=str(cfg.get("lan_host") or ""),
                    port=int(cfg.get("port") or 8443),
                    export_dir=(self._backend.DEFAULT_BUNDLE_DIR if cfg.get("auto_export_lan", True) else None),
                    open_browser=bool(cfg.get("auto_open_browser", True)),
                    ready_timeout=float(cfg.get("ready_timeout") or 90),
                    root=root,
                    stream_output=True,
                    log_fn=self.push_log,
                )
                with self._lock:
                    proc = res.get("proc")
                    self._state["server_proc"] = proc
                    self._state["server_running"] = bool(proc is not None and proc.poll() is None)
                    self._state["server_starting"] = False
                    if res.get("origin"):
                        self._state["server_origin"] = str(res["origin"])
                    if res.get("pin"):
                        self._state["server_pins"] = [str(res["pin"])]
                    if res.get("ca_pem"):
                        self._state["server_ca"] = Path(str(res["ca_pem"]))
                    self._state["_festive_last_fail"] = 0.0
                    if proc is not None:
                        Thread(target=self._stream_server_output, args=(proc,), daemon=True).start()
                self.push_snapshot()
            except Exception as exc:
                with self._lock:
                    self._state["server_starting"] = False
                    self._state["server_running"] = False
                self.push_log(f"[LỖI] {exc}")
                self.push_error(str(exc))
                self.push_snapshot()

        Thread(target=worker, daemon=True).start()
        return snap

    def stop_services(self, seq: int = 0) -> dict[str, Any]:
        with self._lock:
            srv_proc = self._state.get("server_proc")
            self._state["server_proc"] = None
            self._state["server_running"] = False
            self._state["server_starting"] = False
            runner = self._state.get("child_runner")
            mode = self._state["config"]["mode"]
            locked = bool(self._state.get("child_locked"))
        if srv_proc is not None:
            self._backend.stop_server_process(srv_proc)
            self.push_log("[Server] Đã dừng tiến trình Server.")
        if runner is not None and (mode == "lan-child" or not locked):
            runner.stop()
            with self._lock:
                self._state["child_running"] = False
            self.push_log("[Máy Con] Đã dừng tiến trình Máy Con.")
        return self.snapshot(seq=seq)

    def restart_server(self, seq: int = 0) -> dict[str, Any]:
        with self._lock:
            mode = self._state["config"]["mode"]
            if mode not in ("localhost", "lan-parent"):
                mode = "localhost"
        self.push_log("[Server] Đang khởi động lại Server...")
        return self.start_mode(mode, seq=seq)

    def open_web_url(self, target: str = "parent") -> dict[str, Any]:
        with self._lock:
            self._apply_resolved_trust_locked()
            origin = str(self._state["effective_origin"])
        url = self._backend.child_view_url(origin) if target == "child" else f"{origin.rstrip('/')}/"
        webbrowser.open(url)
        self.push_log(f"[Web] Đã mở: {url}")
        return {"ok": True, "url": url}

    def open_child_installer_subprocess(self) -> dict[str, Any]:
        with self._lock:
            root = self._root_path()
            self._apply_resolved_trust_locked()
            origin = str(self._state.get("effective_origin") or "")
            pins = list(self._state.get("pins") or [])
            ca_pem = self._state.get("ca_pem")
        cmd = self._backend.child_installer_command(root, origin=origin, pins=pins, ca_pem=ca_pem)
        subprocess.Popen(cmd, cwd=root, env=self._backend.child_inst.utf8_subprocess_env())
        self.push_log("[Dịch vụ] Đã mở Trình cài đặt Windows Service (install_child_agent.py).")
        return {"ok": True}

    def open_child_demo_subprocess(self) -> dict[str, Any]:
        root = self._root_path()
        cmd = [sys.executable, str(root / "start_openguardkids.py"), "--demo-child"]
        subprocess.Popen(cmd, cwd=root, env=self._backend.child_inst.utf8_subprocess_env())
        self.push_log("[Máy Con] Đã mở cửa sổ mô phỏng Máy Con độc lập.")
        return {"ok": True}

    def _require_parent_client(self):
        with self._lock:
            client = self._state.get("parent_client")
        if client is None:
            raise RuntimeError("Vui lòng đăng nhập tài khoản phụ huynh trước.")
        return client

    def parent_login(self, username: str, password: str, otp: str = "") -> dict[str, Any]:
        with self._lock:
            self._apply_resolved_trust_locked()
            origin = str(self._state["effective_origin"])
            pins = list(self._state["pins"])
            ca_pem = self._state["ca_pem"]
        client = self._backend.PinnedParentClient(origin, pins, ca_pem)
        client.login(username.strip(), password, otp.strip())
        children = _normalize_children(client.list_children())
        devices = _normalize_devices(client.list_devices())
        with self._lock:
            self._state["parent_client"] = client
            self._state["parent_auth"] = {
                "authenticated": True,
                "username": username.strip(),
                "children": children,
                "devices": devices,
                "pairing_code": str(self._state["parent_auth"].get("pairing_code") or ""),
            }
        self.push_log(f"[Phụ huynh] Đã đăng nhập '{username.strip()}' ({len(children)} hồ sơ, {len(devices)} thiết bị).")
        return self.snapshot()

    def generate_pairing_code(
        self,
        child_id: str,
        expires_minutes: int = 15,
        consent_ack: bool = False,
    ) -> dict[str, Any]:
        if not consent_ack:
            raise ValueError("Cần đánh dấu xác nhận đồng thuận quyền riêng tư trước khi tạo mã ghép đôi.")
        client = self._require_parent_client()
        with self._lock:
            children = list(self._state["parent_auth"].get("children") or [])
        cid = str(child_id or "").strip()
        if not cid and children:
            cid = str(children[0]["id"])
        if not cid:
            raise ValueError("Chưa có hồ sơ trẻ em để tạo mã ghép đôi.")
        res = client.create_pairing_code(cid)
        code = str(res.get("code") or "")
        devices = _normalize_devices(client.list_devices())
        with self._lock:
            self._state["parent_auth"]["pairing_code"] = code
            self._state["parent_auth"]["devices"] = devices
        self.push_log(f"[Ghép đôi] Mã 8 ký tự mới: {code} (hiệu lực cấu hình ~{int(expires_minutes)} phút).")
        return self.snapshot()

    def list_parent_devices(self) -> dict[str, Any]:
        client = self._require_parent_client()
        children = _normalize_children(client.list_children())
        devices = _normalize_devices(client.list_devices())
        with self._lock:
            self._state["parent_auth"]["children"] = children
            self._state["parent_auth"]["devices"] = devices
        self.push_log(f"[Thiết bị] Đã cập nhật {len(devices)} thiết bị.")
        return self.snapshot()

    def _on_child_runner_event(self, msg: dict[str, Any]) -> None:
        if not isinstance(msg, dict):
            return
        with self._lock:
            if self._state.get("closing"):
                return
        ev = msg.get("event")
        data = msg.get("data")
        if ev in ("status", "started") and isinstance(data, dict):
            with self._lock:
                self._state["child_raw_snapshot"] = dict(data)
                if data.get("enrolled"):
                    self._state["child_profile_saved"] = True
                    if self._state.get("pending_pair_lock"):
                        self._state["child_locked"] = True
                        self._state["pending_pair_lock"] = False
            self.push_snapshot()
        elif ev == "error":
            err_msg = (
                str(data.get("message") or "Không thể kết nối Máy Mẹ.")
                if isinstance(data, dict)
                else str(msg)
            )
            with self._lock:
                self._state["pending_pair_lock"] = False
            self.push_log(f"[LỖI Máy Con] {err_msg}")
            self.push_error(err_msg)
            self.push_snapshot()
        elif ev == "log" and isinstance(data, dict) and data.get("message"):
            self.push_log(f"[Máy Con] {data['message']}")

    def pair_child_demo(
        self,
        code: str = "",
        use_saved: bool = False,
        lock_console: bool = True,
    ) -> dict[str, Any]:
        root = self._root_path()
        clean_code = "" if use_saved else self._backend.validate_pairing_code_format(code)
        with self._lock:
            saved = self._backend.read_child_runner_profile(root)
            if use_saved and not saved.get("enrolled"):
                raise ValueError("Chưa có hồ sơ Máy Con đã lưu trên máy này.")
            self._apply_resolved_trust_locked(
                self._backend.infer_server_trust_defaults(root, include_demo_profile=True)
            )
            origin = str(self._state["effective_origin"])
            pins = list(self._state["pins"])
            ca_pem = self._state["ca_pem"]
            runner = self._state.get("child_runner")
            if runner is None:
                runner = self._backend.ChildRunnerProcess(root)
                self._state["child_runner"] = runner
            if lock_console:
                self._state["pending_pair_lock"] = True
                if use_saved or saved.get("enrolled"):
                    self._state["child_locked"] = True
            self._state["child_running"] = True

        runner.start(
            origin=origin,
            pins=pins,
            ca_pem=ca_pem,
            code=clean_code,
            child_name=str(saved.get("child_name") or ""),
            on_event=self._on_child_runner_event,
        )
        self.push_log(
            "[Máy Con] Đang khởi động hồ sơ đã lưu..."
            if use_saved
            else f"[Máy Con] Đang ghép đôi với mã {clean_code}..."
        )
        return self.snapshot()

    def child_action(self, action: str, payload: Any = None) -> dict[str, Any]:
        with self._lock:
            runner = self._state.get("child_runner")
        if action == "lock_console":
            with self._lock:
                self._state["child_locked"] = True
            self.push_log("[Máy Con] Đã khóa giao diện về chế độ Trẻ em.")
            return self.snapshot()
        if action == "more_time":
            if runner is None or not runner.send({"cmd": "more_time"}):
                raise RuntimeError("Máy Con chưa kết nối tới Máy Mẹ.")
            self.push_log("[Máy Con] Đã gửi yêu cầu Xin thêm giờ tới phụ huynh.")
            return self.snapshot()
        if action == "report_domain":
            dom = str((payload or {}).get("domain") or "").strip() if isinstance(payload, dict) else ""
            if not dom:
                raise ValueError("Vui lòng nhập tên miền cần báo chặn nhầm.")
            if runner is None or not runner.send({"cmd": "report_domain", "domain": dom}):
                raise RuntimeError("Máy Con chưa kết nối tới Máy Mẹ.")
            self.push_log(f"[Máy Con] Đã gửi báo chặn nhầm tên miền '{dom}'.")
            return self.snapshot()
        if action == "task_submit":
            tid = str((payload or {}).get("task_id") or "").strip() if isinstance(payload, dict) else ""
            if not tid:
                raise ValueError("Vui lòng chọn nhiệm vụ cần báo hoàn thành.")
            if runner is None or not runner.send({"cmd": "task_submit", "task_id": tid}):
                raise RuntimeError("Máy Con chưa kết nối tới Máy Mẹ.")
            self.push_log(f"[Máy Con] Đã gửi báo hoàn thành nhiệm vụ ({tid}).")
            return self.snapshot()
        if action == "refresh":
            if runner is not None and runner.is_running():
                runner.send({"cmd": "refresh_view"})
            return self.snapshot()
        raise ValueError(f"Hành động Máy Con không hỗ trợ: {action}")

    def verify_unlock(
        self,
        username: str,
        password: str,
        otp: str = "",
        intent: str = "unlock",
    ) -> dict[str, Any]:
        root = self._root_path()
        with self._lock:
            profile = self._backend.read_child_runner_profile(root)
            child_snap = dict(self._state.get("child_raw_snapshot") or {})
            self._apply_resolved_trust_locked(
                self._backend.infer_server_trust_defaults(root, include_demo_profile=True)
            )
            origin = str(profile.get("origin") or self._state["effective_origin"])
            pins = list(profile.get("pins") or self._state["pins"])
            ca_raw = profile.get("ca_pem") or self._state["ca_pem"]
            ca_pem = Path(ca_raw) if ca_raw else None
            child_id = str(child_snap.get("child_id") or profile.get("child_id") or "")
            device_id = str(child_snap.get("device_id") or profile.get("device_id") or "")
            runner = self._state.get("child_runner")
            win = self._state.get("window")

        ok, msg = self._backend.verify_parent_unlock(
            origin=origin,
            pins=pins,
            ca_pem=ca_pem,
            child_id=child_id,
            device_id=device_id,
            username=username.strip(),
            password=password,
            otp=otp.strip(),
        )
        if not ok:
            return {"ok": False, "message": msg or "Xác thực phụ huynh không thành công."}

        if intent == "dismiss_sim_lock":
            if runner is not None:
                runner.send({"cmd": "dismiss_lock"})
            with self._lock:
                self._state["child_raw_snapshot"]["simulated_locked"] = False
            self.push_log("[Phụ huynh] Đã xác thực gỡ màn hình khóa mô phỏng.")
            return {"ok": True, "snapshot": self.snapshot()}

        if intent == "close":
            with self._lock:
                self._state["closing"] = True
                self._state["child_locked"] = False
            self.stop_services()
            snap = self.snapshot()
            self.close_push()
            if win is not None:
                Thread(target=lambda: (time.sleep(0.12), win.destroy()), daemon=True).start()
            return {"ok": True, "snapshot": snap}

        with self._lock:
            self._state["child_locked"] = False
            self._state["pending_pair_lock"] = False
        self.push_log("[Phụ huynh] Đã mở khóa quyền điều khiển Trung tâm.")
        return {"ok": True, "snapshot": self.snapshot()}

    def export_child_zip(self) -> dict[str, Any]:
        with self._lock:
            root = self._root_path()
            cfg = dict(self._state["config"])
            self._apply_resolved_trust_locked()
            origin = str(self._state.get("effective_origin") or "")
            pins = list(self._state.get("pins") or [])
            ca_pem = self._state.get("ca_pem")
        info = self._backend.export_child_zip_package(
            root=root,
            zip_path=root / self._backend.child_inst.DEFAULT_CHILD_ZIP_NAME,
            lan_host=str(cfg.get("lan_host") or ""),
            port=int(cfg.get("port") or 8443),
            origin=origin,
            pins=pins,
            ca_pem=ca_pem,
        )
        self.push_log(f"[Đóng gói] Đã tạo gói Máy Con sạch: {info.get('zip_path', '')}")
        self.push_snapshot()
        return {"ok": True, "info": info, "snapshot": self.snapshot()}

    def run_pytest(self, scope: str = "quick") -> dict[str, Any]:
        with self._lock:
            if self._state.get("pytest_running"):
                return self.snapshot()
            self._state["pytest_running"] = True
            root = self._root_path()
        venv_py = self._backend.ensure_venv_python(root)
        args = (
            [str(venv_py), "-m", "pytest", "-q", "tests/test_child_installer.py"]
            if scope == "quick"
            else [str(venv_py), "-m", "pytest", "-v"]
        )
        snap = self.snapshot()

        def worker() -> None:
            rc = 1
            try:
                self.push_log(f"[Kiểm thử] Đang chạy pytest ({scope})...")
                proc = subprocess.Popen(
                    args,
                    cwd=root,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    env=self._backend.child_inst.utf8_subprocess_env(),
                    creationflags=self._backend.child_inst.nowin_creationflags(),
                )
                if proc.stdout is not None:
                    for raw in proc.stdout:
                        clean = self._backend.clean_console_stream_line(raw)
                        if clean:
                            self.push_log(clean)
                rc = proc.wait()
            except Exception as exc:
                self.push_log(f"[LỖI pytest] {exc}")
            finally:
                with self._lock:
                    self._state["pytest_running"] = False
                self.push_log(f"[{'OK' if rc == 0 else 'LỖI'}] pytest kết thúc với mã {rc}.")
                self.push_snapshot()

        Thread(target=worker, daemon=True).start()
        return snap

    def pick_ca_file(self) -> dict[str, Any]:
        with self._lock:
            win = self._state.get("window")
            root = self._root_path()
        if win is None:
            return {"ok": False}
        import webview

        selected = win.create_file_dialog(
            webview.FileDialog.OPEN,
            directory=str(root),
            file_types=("Chứng chỉ PEM/CRT (*.pem;*.crt;*.cer)", "Tất cả tệp (*.*)"),
        )
        if not selected:
            return {"ok": False}
        chosen = str(selected[0])
        with self._lock:
            cfg = save_ui_config(root, {"ca_pem": chosen})
            self._state["config"] = cfg
            self._apply_resolved_trust_locked()
        self.push_log(f"[Chứng chỉ] Đã chọn tệp CA: {chosen}")
        return {"ok": True, "snapshot": self.snapshot()}

    def get_firewall_command(self) -> str:
        with self._lock:
            port = int(self._state["config"].get("port") or 8443)
        return self._backend.firewall_hint_text(port)

    def copy_text(self, text: str, label: str = "nội dung") -> dict[str, Any]:
        ok = copy_text_to_clipboard(text)
        if ok:
            self.push_log(f"[Sao chép] Đã sao chép {label} vào Clipboard.")
        else:
            self.push_log(f"[Thông báo] Không truy cập được Clipboard để sao chép {label}.")
        return {"ok": ok}

    def start_demo_if_enrolled(self) -> None:
        """Auto-start saved child demo session when launched via --demo-child."""
        with self._lock:
            demo = bool(self._state.get("demo_child"))
            saved = bool(self._state.get("child_profile_saved"))
        if demo and saved:
            try:
                self.pair_child_demo("", use_saved=True, lock_console=True)
                self.open_web_url("child")
                self.push_snapshot()
            except Exception as exc:
                self.push_log(f"[Máy Con] Không thể tự động mở hồ sơ đã lưu: {exc}")

    def handle_closing(self) -> bool:
        """Cancel [X] close and prompt Parent Unlock while locked in Child Mode."""
        with self._lock:
            if self._state.get("closing"):
                return True
            if self._state.get("child_locked"):
                self.open_unlock_modal("close")
                return False
            self._state["closing"] = True
        self.stop_services()
        self.close_push()
        return True
