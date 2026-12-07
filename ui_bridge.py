"""Thread-safe pywebview BridgeAPI and Windows native host integration for OpenGuard Kids.

3-layer architecture:
- start_openguardkids.py -> launches the native window cleanly via Rust + ui_bridge
- ui_bridge.py -> thread-safe BridgeAPI, lazy imports, DWM titlebar sync, 55 ms coalescing
- ui/ -> HTML5 + pure CSS3 + Vanilla ES6+ desktop UI
"""

from __future__ import annotations

import threading
from typing import Any

import _ogk_rust

COALESCE_INTERVAL_MS = 55


def load_ui_config(root_path: str | Any) -> dict[str, Any]:
    """Load persistent UI preferences (excluding secrets) from JSON."""
    return _ogk_rust.ui_load_config(str(root_path))


def save_ui_config(root_path: str | Any, patch: dict[str, Any]) -> dict[str, Any]:
    """Validate and atomically persist UI configuration changes."""
    return _ogk_rust.ui_save_config(str(root_path), patch)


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
    """Compute UI capabilities and conditional action descriptors in Rust."""
    return _ogk_rust.ui_build_capabilities(
        mode,
        child_locked=child_locked,
        server_running=server_running,
        server_starting=server_starting,
        child_running=child_running,
        child_profile_saved=child_profile_saved,
        pytest_running=pytest_running,
    )


def apply_dwm_titlebar(window: Any, theme: str, season: str = "default") -> bool:
    """Sync Windows 10/11 titlebar theme and seasonal caption color via DwmSetWindowAttribute."""
    return _ogk_rust.ui_apply_dwm_titlebar(window, theme, season)


def launch_desktop_window(
    launcher_mod: Any,
    *,
    initial_mode: str = "localhost",
    auto_open_browser: bool = True,
    demo_child: bool = False,
) -> int:
    """Create and run the pywebview / Edge WebView2 window lazily."""
    return _ogk_rust.ui_launch_desktop_window(
        launcher_mod,
        initial_mode=initial_mode,
        auto_open_browser=auto_open_browser,
        demo_child=demo_child,
    )


class BridgeAPI:
    """Thread-safe RPC bridge exposed to JavaScript as window.pywebview.api."""

    def __init__(self, initial_mode: str = "localhost", demo_child: bool = False) -> None:
        self._lock = threading.RLock()
        self._coalescer = _ogk_rust.UiCoalescer(COALESCE_INTERVAL_MS)
        self._state: dict[str, Any] = {}
        _ogk_rust.ui_bridge_init_state(self, initial_mode, demo_child=demo_child)

    def get_initial_state(self) -> dict[str, Any]:
        with self._lock:
            return _ogk_rust.ui_bridge_get_initial_state(self)

    def set_theme(self, theme: str, seq: int = 0) -> dict[str, Any]:
        with self._lock:
            return _ogk_rust.ui_bridge_set_theme(self, theme, int(seq))

    def set_season(self, season: str, seq: int = 0) -> dict[str, Any]:
        with self._lock:
            return _ogk_rust.ui_bridge_set_season(self, season, int(seq))

    def select_mode(self, mode: str, seq: int = 0) -> dict[str, Any]:
        with self._lock:
            return _ogk_rust.ui_bridge_select_mode(self, mode, int(seq))

    def update_settings(self, patch: dict[str, Any], seq: int = 0) -> dict[str, Any]:
        with self._lock:
            return _ogk_rust.ui_bridge_update_settings(self, patch, int(seq))

    def start_mode(self, mode: str = "", seq: int = 0) -> dict[str, Any]:
        with self._lock:
            return _ogk_rust.ui_bridge_start_mode(self, mode, int(seq))

    def stop_services(self, seq: int = 0) -> dict[str, Any]:
        with self._lock:
            return _ogk_rust.ui_bridge_stop_services(self, int(seq))

    def restart_server(self, seq: int = 0) -> dict[str, Any]:
        with self._lock:
            return _ogk_rust.ui_bridge_restart_server(self, int(seq))

    def open_web_url(self, target: str = "parent") -> dict[str, Any]:
        with self._lock:
            return _ogk_rust.ui_bridge_open_web_url(self, target)

    def open_child_installer_subprocess(self) -> dict[str, Any]:
        with self._lock:
            return _ogk_rust.ui_bridge_open_child_installer_subprocess(self)

    def open_child_demo_subprocess(self) -> dict[str, Any]:
        with self._lock:
            return _ogk_rust.ui_bridge_open_child_demo_subprocess(self)

    def parent_login(self, username: str, password: str, otp: str = "") -> dict[str, Any]:
        with self._lock:
            return _ogk_rust.ui_bridge_parent_login(self, username, password, otp)

    def generate_pairing_code(
        self,
        child_id: str = "",
        expires_minutes: int = 15,
        consent_ack: bool = False,
    ) -> dict[str, Any]:
        with self._lock:
            return _ogk_rust.ui_bridge_generate_pairing_code(
                self, child_id, int(expires_minutes), bool(consent_ack)
            )

    def list_parent_devices(self) -> dict[str, Any]:
        with self._lock:
            return _ogk_rust.ui_bridge_list_parent_devices(self)

    def pair_child_demo(
        self,
        code: str = "",
        use_saved: bool = False,
        lock_console: bool = True,
    ) -> dict[str, Any]:
        with self._lock:
            return _ogk_rust.ui_bridge_pair_child_demo(self, code, bool(use_saved), bool(lock_console))

    def child_action(self, action: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._lock:
            return _ogk_rust.ui_bridge_child_action(self, action, payload)

    def verify_unlock(
        self,
        username: str,
        password: str,
        otp: str = "",
        intent: str = "unlock",
    ) -> dict[str, Any]:
        with self._lock:
            return _ogk_rust.ui_bridge_verify_unlock(self, username, password, otp, intent)

    def export_child_zip(self) -> dict[str, Any]:
        with self._lock:
            return _ogk_rust.ui_bridge_export_child_zip(self)

    def run_pytest(self, scope: str = "quick") -> dict[str, Any]:
        with self._lock:
            return _ogk_rust.ui_bridge_run_pytest(self, scope)

    def pick_ca_file(self) -> dict[str, Any]:
        return _ogk_rust.ui_bridge_pick_ca_file(self)

    def get_firewall_command(self) -> str:
        with self._lock:
            return _ogk_rust.ui_bridge_get_firewall_command(self)

    def copy_text(self, text: str, label: str = "") -> dict[str, Any]:
        with self._lock:
            return _ogk_rust.ui_bridge_copy_text(self, text, label)

    def clear_logs(self) -> dict[str, Any]:
        with self._lock:
            return _ogk_rust.ui_bridge_clear_logs(self)
