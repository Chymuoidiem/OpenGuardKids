"""Trung tâm điều khiển một điểm vào (Unified Launcher & Control Center) cho OpenGuard Kids.

Luồng chính:
1. Chọn phương thức chạy hệ thống (Localhost / LAN-Máy Mẹ / Máy Con)
2. Tự động chuẩn bị môi trường & khởi chạy dịch vụ tương ứng
3. Chế độ Máy Con: bắt buộc ghép đôi bằng mã 8 ký tự, tự động khóa Trung Tâm Điều Khiển (cần mật khẩu phụ huynh để mở khóa hoặc tắt), hiển thị Bảng Điều Khiển Của Trẻ và tự mở Web của trẻ"""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import subprocess
import sys
import webbrowser

import _ogk_rust
import install_child_agent as child_inst

ROOT = Path(__file__).resolve().parent
RUN_APP_PS1 = ROOT / "run_app.ps1"
RUN_LAN_PY = ROOT / "run_lan_server.py"
CHILD_INST_PY = ROOT / "install_child_agent.py"
DEFAULT_BUNDLE_DIR = ROOT / "OpenGuardKids-ChildInstaller"
DEFAULT_CHILD_ZIP = ROOT / child_inst.DEFAULT_CHILD_ZIP_NAME
DEFAULT_CHILD_RUNTIME_DIR = ROOT / ".ogk-child-runtime"
MODES = ("localhost", "lan-parent", "lan-child")
MODE_LABELS = {
    "localhost": "Chế độ 1 — Đơn máy (Localhost 127.0.0.1)",
    "lan-parent": "Chế độ 2 — 2 máy LAN/Wi-Fi/VM (Máy Mẹ · Parent Host)",
    "lan-child": "Chế độ 3 — Máy Con (Windows Service và Tray)",
}
PAIR_CODE_RE = re.compile(r"^[23456789A-HJ-NP-Z]{8}$")
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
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
GUI_MODE_OPTIONS = (
    ("localhost", "Chạy đơn máy (Localhost)", "Chạy nhanh Server & mở Web Dashboard ngay trên máy này."),
    ("lan-parent", "Máy Mẹ — LAN / VM", "Bật Server LAN, xuất gói .zip cho Máy Con rồi mở Web."),
    ("lan-child", "Máy Con — Windows Service", "Cài đặt dịch vụ và ghép đôi trong khay hệ thống."),
)
_SELF = sys.modules.get(__name__) or _ogk_rust.GlobalsView(globals())


def clean_console_stream_line(line: str) -> str:
    return _ogk_rust.cli_start_clean_console_stream_line(line)


def _first_existing_path(root: Path, *rel_paths: str) -> Path | None:
    return _ogk_rust.cli_start_first_existing_path(root, *rel_paths)


def _prefer_root_or_data(root: Path, filename: str) -> Path:
    return _ogk_rust.cli_start_prefer_root_or_data(_SELF, root, filename)


def _parse_port(raw: str) -> int:
    return _ogk_rust.cli_start_parse_port(raw)


def find_venv_python(root: Path = ROOT) -> Path | None:
    return _ogk_rust.cli_start_find_venv_python(_SELF, root)


def find_uv_command(root: Path = ROOT) -> list[str] | None:
    return _ogk_rust.cli_start_find_uv_command(_SELF, root)


def ensure_venv_python(root: Path = ROOT) -> Path:
    return _ogk_rust.cli_start_ensure_venv_python(_SELF, root)


def read_child_runner_profile(root: Path = ROOT) -> dict:
    return _ogk_rust.cli_start_read_child_runner_profile(_SELF, root)


def format_duration_vi(seconds: int | None) -> str:
    return _ogk_rust.cli_start_format_duration_vi(seconds)


def format_countdown_clock(seconds: int | None) -> str:
    return _ogk_rust.cli_start_format_countdown_clock(seconds)


def format_child_detail_lines(history: list[dict] | None, tasks: list[dict] | None) -> list[str]:
    return _ogk_rust.cli_start_format_child_detail_lines(_SELF, history, tasks)


def verify_parent_unlock(
    *,
    origin: str,
    pins: list[str] | tuple[str, ...],
    ca_pem: Path | None,
    child_id: str,
    device_id: str,
    username: str,
    password: str,
    otp: str = "",
) -> dict:
    return _ogk_rust.cli_start_verify_parent_unlock(
        _SELF,
        origin=origin,
        pins=pins,
        ca_pem=ca_pem,
        child_id=child_id,
        device_id=device_id,
        username=username,
        password=password,
        otp=otp,
    )


def collect_system_status(root: Path = ROOT) -> dict:
    return _ogk_rust.cli_start_collect_system_status(_SELF, root)


def detect_lan_candidates_safe(root: Path = ROOT) -> list[dict]:
    return _ogk_rust.cli_start_detect_lan_candidates_safe(_SELF, root)


def prepare_parent_lan_via_subprocess(
    public_host: str,
    *,
    port: int = 8443,
    export_dir: Path | None = DEFAULT_BUNDLE_DIR,
    root: Path = ROOT,
) -> dict:
    return _ogk_rust.cli_start_prepare_parent_lan_via_subprocess(
        _SELF,
        public_host,
        port=port,
        export_dir=export_dir,
        root=root,
    )


def firewall_hint_text(port: int = 8443) -> str:
    return _ogk_rust.cli_start_firewall_hint_text(port)


def validate_pairing_code_format(code: str) -> str:
    return _ogk_rust.cli_start_validate_pairing_code_format(code)


def child_view_url(origin: str) -> str:
    return _ogk_rust.cli_start_child_view_url(_SELF, origin)


class PinnedParentClient:
    def __init__(self, origin: str, pins: list[str] | tuple[str, ...], ca_pem: Path | None = None):
        _ogk_rust.cli_start_ppc_init(_SELF, self, origin, pins, ca_pem)

    def _request(self, method: str, path: str, body: dict | None = None, *, csrf: bool = False) -> tuple[int, dict | None]:
        return _ogk_rust.cli_start_ppc_request(_SELF, self, method, path, body, csrf=csrf)

    def login(self, username: str, password: str, otp: str = "") -> dict | None:
        return _ogk_rust.cli_start_ppc_login(self, username, password, otp)

    def get_device(self, device_id: str) -> dict:
        return _ogk_rust.cli_start_ppc_get_device(self, device_id)

    def list_children(self) -> list[dict]:
        return _ogk_rust.cli_start_ppc_list_children(self)

    def create_pairing_code(self, child_id: str, consent_version: str = "privacy-v1") -> dict | None:
        return _ogk_rust.cli_start_ppc_create_pairing_code(self, child_id, consent_version)

    def list_devices(self, child_id: str | None = None) -> list[dict]:
        return _ogk_rust.cli_start_ppc_list_devices(self, child_id)


class ChildRunnerProcess:
    def __init__(self, root: Path = ROOT, runtime_dir: Path | None = None):
        _ogk_rust.cli_start_crp_init(_SELF, self, root, runtime_dir)

    def is_running(self) -> bool:
        return _ogk_rust.cli_start_crp_is_running(self)

    def start(
        self,
        *,
        origin: str,
        pins: list[str] | tuple[str, ...],
        ca_pem: Path | str | None,
        code: str = "",
        child_name: str = "",
        on_event=None,
        on_exit=None,
    ) -> None:
        return _ogk_rust.cli_start_crp_start(
            _SELF,
            self,
            origin=origin,
            pins=pins,
            ca_pem=ca_pem,
            code=code,
            child_name=child_name,
            on_event=on_event,
            on_exit=on_exit,
        )

    def send(self, payload: dict) -> bool:
        return _ogk_rust.cli_start_crp_send(self, payload)

    def _read_loop(self, proc: subprocess.Popen) -> None:
        return _ogk_rust.cli_start_crp_read_loop(self, proc)

    def disconnect(self) -> None:
        return _ogk_rust.cli_start_crp_disconnect(_SELF, self)

    def stop(self) -> None:
        return _ogk_rust.cli_start_crp_stop(_SELF, self)


def infer_server_trust_defaults(root: Path = ROOT, *, include_demo_profile: bool = False) -> dict:
    return _ogk_rust.cli_start_infer_server_trust_defaults(_SELF, root, include_demo_profile=include_demo_profile)


def child_installer_command(
    root: Path = ROOT,
    *,
    origin: str = "",
    pins: tuple[str, ...] | list[str] = (),
    ca_pem: Path | str | None = None,
    cli: bool = False,
) -> list[str]:
    return _ogk_rust.cli_start_child_installer_command(
        _SELF,
        root,
        origin=origin,
        pins=pins,
        ca_pem=ca_pem,
        cli=cli,
    )


def launch_server_process(
    *,
    mode: str,
    public_host: str = "localhost",
    port: int = 8443,
    root: Path = ROOT,
    stream_output: bool = False,
) -> subprocess.Popen:
    return _ogk_rust.cli_start_launch_server_process(
        _SELF,
        mode=mode,
        public_host=public_host,
        port=port,
        root=root,
        stream_output=stream_output,
    )


def stop_server_process(proc: subprocess.Popen | None) -> bool:
    return _ogk_rust.cli_start_stop_server_process(_SELF, proc)


def wait_for_server_ready(
    origin: str,
    *,
    cert_path: Path,
    ca_path: Path,
    pins: list[str] | tuple[str, ...] | None = None,
    proc: subprocess.Popen | None = None,
    timeout: float = 90.0,
) -> dict:
    return _ogk_rust.cli_start_wait_for_server_ready(
        _SELF,
        origin,
        cert_path=cert_path,
        ca_path=ca_path,
        pins=pins,
        proc=proc,
        timeout=timeout,
    )


def execute_mode_pipeline(
    mode: str,
    *,
    host: str = "",
    port: int = 8443,
    ca_pem: Path | None = None,
    pins: list[str] | tuple[str, ...] = (),
    export_dir: Path | None = DEFAULT_BUNDLE_DIR,
    open_browser: bool = True,
    root: Path = ROOT,
    stream_output: bool = False,
    log_fn=None,
) -> dict:
    return _ogk_rust.cli_start_execute_mode_pipeline(
        _SELF,
        mode,
        host=host,
        port=port,
        ca_pem=ca_pem,
        pins=pins,
        export_dir=export_dir,
        open_browser=open_browser,
        root=root,
        stream_output=stream_output,
        log_fn=log_fn,
    )


def export_child_zip_package(
    *,
    root: Path = ROOT,
    zip_path: Path = DEFAULT_CHILD_ZIP,
    lan_host: str = "",
    port: int = 8443,
    origin: str = "",
    pins: list[str] | tuple[str, ...] = (),
    ca_pem: Path | None = None,
    cert_pem: Path | None = None,
) -> dict:
    return _ogk_rust.cli_start_export_child_zip_package(
        _SELF,
        root=root,
        zip_path=zip_path,
        lan_host=lan_host,
        port=port,
        origin=origin,
        pins=pins,
        ca_pem=ca_pem,
        cert_pem=cert_pem,
    )


def launch_gui(initial_mode: str = "localhost", *, auto_open_browser: bool = True, demo_child: bool = False) -> int:
    return _ogk_rust.cli_start_launch_gui(_SELF, initial_mode, auto_open_browser=auto_open_browser, demo_child=demo_child)


def wait_for_server_in_cmd(proc, *, stdin_stream=None, log_fn=print) -> int:
    return _ogk_rust.cli_start_wait_for_server_in_cmd(_SELF, proc, stdin_stream=stdin_stream, log_fn=log_fn)


def run_cli_menu(*, open_browser: bool = True) -> int:
    return _ogk_rust.cli_start_run_cli_menu(_SELF, open_browser=open_browser)


def build_arg_parser() -> argparse.ArgumentParser:
    return _ogk_rust.cli_start_build_arg_parser(_SELF)


def main(argv: list[str] | None = None) -> int:
    return _ogk_rust.cli_start_main(_SELF, argv)


if __name__ == "__main__":
    raise SystemExit(main())
