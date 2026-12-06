"""User-Mode Child Runner (EmbeddedChildRunner) powered by the real agent core.

Runs under the current user session inside .venv without requiring Administrator rights,
Windows Service installation, Program Files Python, or modifying host DNS/CA/Firewall.
"""
from __future__ import annotations

from pathlib import Path
import threading
from typing import Callable

import _ogk_rust

from .notices import LOCK_NOTICE, UNLOCK_NOTICE
from .runtime import WORK_ERRORS, Agent, TrayBridge
from .storage import DPAPI, Store
from .transport import Transport

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_RUNTIME_DIR = ROOT / ".ogk-child-runtime"
PROFILE_META_FILE = "profile.json"


def _windows_awake_clock() -> float:
    return _ogk_rust.ur_windows_awake_clock()


def _fallback_tray_sample() -> dict | None:
    return _ogk_rust.ur_fallback_tray_sample()


def _detect_windows_session_and_sid() -> tuple[int, str | None]:
    return _ogk_rust.ur_detect_windows_session_and_sid()


class _UserModeActivityAdapter:
    """Read-only Windows foreground/idle adapter for user-mode screen-time accounting."""

    def __init__(self) -> None:
        _ogk_rust.ur_adapter_init(self)

    def pulse_activity(self) -> dict | None:
        return _ogk_rust.ur_adapter_pulse_activity(self)

    def sample(self, value, session, expected_sid=None):
        return _ogk_rust.ur_adapter_sample(self, value, session, expected_sid)

    def block_group(self, _sample, _session) -> bool:
        return _ogk_rust.ur_adapter_block_group(self, _sample, _session)

    def close(self) -> None:
        return _ogk_rust.ur_adapter_close(self)


def _build_activity_adapter() -> _UserModeActivityAdapter | None:
    return _ogk_rust.ur_build_activity_adapter()


class LocalAESProtector:
    """Fallback protector when DPAPI is unavailable (e.g. non-Windows platforms)."""

    def __init__(self, directory: Path):
        _ogk_rust.ur_aes_init(self, directory)

    def protect(self, data: bytes) -> bytes:
        return _ogk_rust.ur_aes_protect(self, data)

    def unprotect(self, raw: bytes) -> bytes:
        return _ogk_rust.ur_aes_unprotect(self, raw)


def build_user_protector(directory: Path):
    return _ogk_rust.ur_build_user_protector(directory)


def read_runner_profile(runtime_dir: Path = DEFAULT_RUNTIME_DIR) -> dict:
    return _ogk_rust.ur_read_runner_profile(runtime_dir)


def _write_runner_profile(runtime_dir: Path, payload: dict) -> None:
    return _ogk_rust.ur_write_runner_profile(runtime_dir, payload)


class EmbeddedChildRunner:
    """In-process user-mode controller around real Store, Transport, TrayBridge, and Agent."""

    def __init__(
        self,
        origin: str,
        pins: list[str] | tuple[str, ...],
        ca_pem: Path | str | None = None,
        *,
        runtime_dir: Path = DEFAULT_RUNTIME_DIR,
        child_name: str = "",
        session_id: int | None = None,
        on_update: Callable[[dict], None] | None = None,
    ):
        _ogk_rust.ur_runner_init(
            self,
            origin,
            pins,
            ca_pem,
            runtime_dir=runtime_dir,
            child_name=child_name,
            session_id=session_id,
            on_update=on_update,
        )

    def _persist_profile(self) -> None:
        return _ogk_rust.ur_runner_persist_profile(self)

    def _build_pulse(self) -> dict:
        return _ogk_rust.ur_runner_build_pulse(self)

    def _quota_epoch_sig(self, reply: dict) -> tuple:
        return _ogk_rust.ur_runner_quota_epoch_sig(self, reply)

    def enroll(self, code: str, *, child_name: str = "") -> str:
        return _ogk_rust.ur_runner_enroll(self, code, child_name=child_name)

    def start(self, *, wait_sync_seconds: float = 0.0) -> None:
        return _ogk_rust.ur_runner_start(self, wait_sync_seconds=wait_sync_seconds)

    def _run_agent(self) -> None:
        return _ogk_rust.ur_runner_run_agent(self)

    def _sync_child_name_from_view(self, view: dict) -> None:
        return _ogk_rust.ur_runner_sync_child_name_from_view(self, view)

    def _pulse_loop(self) -> None:
        return _ogk_rust.ur_runner_pulse_loop(self)

    def _effective_remaining_sec(self, view: dict | None = None) -> int | None:
        return _ogk_rust.ur_runner_effective_remaining_sec(self, view)

    def _effective_used_sec(self, view: dict | None, remaining_sec: int | None) -> int:
        return _ogk_rust.ur_runner_effective_used_sec(self, view, remaining_sec)

    def wait_until_synced(self, timeout: float = 8.0) -> bool:
        return _ogk_rust.ur_runner_wait_until_synced(self, timeout)

    def dismiss_simulated_lock(self) -> None:
        return _ogk_rust.ur_runner_dismiss_simulated_lock(self)

    def request_more_time(self) -> dict:
        return _ogk_rust.ur_runner_request_more_time(self)

    def report_blocked_domain(self, domain: str) -> dict:
        return _ogk_rust.ur_runner_report_blocked_domain(self, domain)

    def submit_task(self, task_id: str) -> dict:
        return _ogk_rust.ur_runner_submit_task(self, task_id)

    def refresh_view(self) -> dict:
        return _ogk_rust.ur_runner_refresh_view(self)

    def stop(self) -> None:
        return _ogk_rust.ur_runner_stop(self)

    def disconnect(self) -> None:
        return _ogk_rust.ur_runner_disconnect(self)

    def status_snapshot(self) -> dict:
        return _ogk_rust.ur_runner_status_snapshot(self)

    def _emit_update(self) -> None:
        return _ogk_rust.ur_runner_emit_update(self)


def _stdio_loop(runtime_dir: Path) -> int:
    return _ogk_rust.ur_stdio_loop(runtime_dir)


def main(argv: list[str] | None = None) -> int:
    return _ogk_rust.ur_main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
