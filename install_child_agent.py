"""Trình cài đặt và quản lý OpenGuard Kids Agent dành riêng cho máy của trẻ (Windows 10/11 x64)."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import importlib.util
from pathlib import Path
import re
import subprocess
import sys

_rust = sys.modules.get("_ogk_rust")
if _rust is None:
    _here = Path(__file__).resolve()
    _pyd_path = next(
        (p for p in (_here.with_name("_ogk_rust.pyd"), Path.cwd() / "_ogk_rust.pyd") if p.is_file()),
        _here.with_name("_ogk_rust.pyd"),
    )
    _spec = importlib.util.spec_from_file_location("_ogk_rust", _pyd_path)
    if _spec is None or _spec.loader is None:
        raise ImportError(f"Missing _ogk_rust extension at {_pyd_path}")
    _rust = importlib.util.module_from_spec(_spec)
    sys.modules["_ogk_rust"] = _rust
    _spec.loader.exec_module(_rust)

ROOT = Path(__file__).resolve().parent
SCRIPTS_DIR = ROOT / "scripts"
INSTALL_PS1 = SCRIPTS_DIR / "Install-WindowsAgent.ps1"
TEST_VM_PS1 = SCRIPTS_DIR / "Test-WindowsAgentVm.ps1"
F2_NET_PS1 = SCRIPTS_DIR / "Set-F2LabNetwork.ps1"
SERVICE_NAME = "OpenGuardKids"
INSTALL_DIR_NAME = "OpenGuardKids"
SETUP_CONFIG_NAME = "child-setup.json"
PIN_RE = re.compile(r"^[A-Za-z0-9+/]{43}=$")
ORIGIN_RE = re.compile(r"^https://[^/?#]+$")
PEM_CERT_RE = re.compile(rb"-----BEGIN CERTIFICATE-----\s+([A-Za-z0-9+/=\r\n]+?)\s+-----END CERTIFICATE-----")
DEFAULT_CHILD_ZIP_NAME = "OpenGuardKids-ChildPC.zip"
BUNDLE_ROOT_FILES = (
    "pyproject.toml",
    "uv.lock",
    "agent_bootstrap.py",
    "install_child_agent.py",
    "start_openguardkids.py",
)
BUNDLE_SCRIPTS = (
    "Install-WindowsAgent.ps1",
    "Test-WindowsAgentVm.ps1",
    "Set-F2LabNetwork.ps1",
)
FORBIDDEN_BUNDLE_NAMES = frozenset({
    "lab.key",
    "lan.key",
    "demo-master.key",
    "lan-master.key",
    "demo.sqlite3",
    "lan.sqlite3",
})
_SELF = sys.modules.get(__name__) or _rust.GlobalsView(globals())


def _build_bat_launcher(
    *,
    title: str,
    banner: str,
    script_name: str,
    extra_args: str = "",
    missing_python_hint: str,
) -> str:
    return _rust.cli_inst_build_bat_launcher(
        title=title,
        banner=banner,
        script_name=script_name,
        extra_args=extra_args,
        missing_python_hint=missing_python_hint,
    )


CHAY_MAY_CON_BAT = _build_bat_launcher(
    title="OpenGuard Kids - May Con",
    banner="      OPENGUARD KIDS - GHEP DOI VA CHAY MAY CON",
    script_name="start_openguardkids.py",
    extra_args="--panel lan-child",
    missing_python_hint="Hay cai Python 3.11+ (kem Tcl/Tk) hoac uv roi chay lai.",
)
CHILD_LAUNCHER_BAT = _build_bat_launcher(
    title="OpenGuard Kids - Child PC Installer",
    banner="    OPENGUARD KIDS - CAI DAT TREN MAY CUA TRE",
    script_name="install_child_agent.py",
    missing_python_hint='Hay cai Python 3.11+ x64 (chon "Install Python for all users" vao Program Files, kem Tcl/Tk).',
)


@dataclass(frozen=True)
class InstallConfig:
    """Tham số đã kiểm tra hợp lệ để gọi Install-WindowsAgent.ps1."""

    origin: str
    pins: tuple[str, ...]
    child_account: str
    python_exe: Path
    uv_exe: Path
    ca_pem: Path | None = None


def _read_der_element(data: bytes, offset: int) -> tuple[int, int, int, int]:
    return _rust.cli_inst_read_der_element(data, offset)


def extract_spki_der_from_cert_der(cert_der: bytes) -> bytes:
    return _rust.cli_inst_extract_spki_der(cert_der)


def spki_pin_from_cert_bytes(raw: bytes) -> str:
    return _rust.cli_inst_spki_pin_from_cert_bytes(raw)


def spki_pin_from_cert_file(path: Path) -> str:
    return _rust.cli_inst_spki_pin_from_cert_file(path)


def validate_origin(origin: str) -> str:
    return _rust.cli_inst_validate_origin(origin)


def validate_pin(pin: str) -> str:
    return _rust.cli_inst_validate_pin(pin)


def validate_pins(pins: list[str] | tuple[str, ...]) -> tuple[str, ...]:
    return _rust.cli_inst_validate_pins(pins)


def validate_install_config(
    *,
    origin: str,
    pins: list[str] | tuple[str, ...],
    child_account: str,
    python_exe: str | Path,
    uv_exe: str | Path,
    ca_pem: str | Path | None = None,
) -> InstallConfig:
    return _rust.cli_inst_validate_install_config(
        _SELF,
        origin=origin,
        pins=pins,
        child_account=child_account,
        python_exe=python_exe,
        uv_exe=uv_exe,
        ca_pem=ca_pem,
    )


def quote_ps_literal(value: str | Path) -> str:
    return _rust.cli_inst_quote_ps_literal(value)


def encode_ps_command(script: str) -> str:
    return _rust.cli_inst_encode_ps_command(script)


def build_install_ps_script(
    *,
    action: str,
    origin: str = "",
    pins: tuple[str, ...] = (),
    child_account: str = "",
    ca_pem: Path | None = None,
    python_exe: Path | None = None,
    uv_exe: Path | None = None,
    offline_admin_recovery: bool = False,
    apply: bool = False,
    script_path: Path = INSTALL_PS1,
) -> str:
    return _rust.cli_inst_build_install_ps_script(
        _SELF,
        action=action,
        origin=origin,
        pins=pins,
        child_account=child_account,
        ca_pem=ca_pem,
        python_exe=python_exe,
        uv_exe=uv_exe,
        offline_admin_recovery=offline_admin_recovery,
        apply=apply,
        script_path=script_path,
    )


def build_test_ps_script(*, stage: str, child_account: str = "", script_path: Path = TEST_VM_PS1) -> str:
    return _rust.cli_inst_build_test_ps_script(
        _SELF,
        stage=stage,
        child_account=child_account,
        script_path=script_path,
    )


def build_f2_network_ps_script(
    *,
    action: str,
    interface_alias: str = "",
    upstream: str = "",
    upstream_port: int = 53,
    manage_browser_dns: bool = False,
    allow_additional_adapters: bool = False,
    apply: bool = False,
    script_path: Path = F2_NET_PS1,
) -> str:
    return _rust.cli_inst_build_f2_network_ps_script(
        _SELF,
        action=action,
        interface_alias=interface_alias,
        upstream=upstream,
        upstream_port=upstream_port,
        manage_browser_dns=manage_browser_dns,
        allow_additional_adapters=allow_additional_adapters,
        apply=apply,
        script_path=script_path,
    )


VIRTUAL_ADAPTER_TAGS = (
    "virtualbox", "vmware", "vethernet", "hyper-v", "wsl", "loopback", "vpn", "radmin", "hamachi",
    "zerotier", "tailscale", "wireguard", "nordlynx", "openvpn", "tap-", "tun", "wintun",
)


def _is_virtual_adapter(row: dict) -> bool:
    return _rust.cli_inst_is_virtual_adapter(row)


def _usable_resolver(value) -> str:
    return _rust.cli_inst_usable_resolver(value)


def choose_web_filter_defaults(rows: list[dict]) -> dict:
    return _rust.cli_inst_choose_web_filter_defaults(rows)


def detect_web_filter_defaults() -> dict:
    return _rust.cli_inst_detect_web_filter_defaults(_SELF)


def read_web_filter_status(data_dir: Path | None = None) -> dict:
    return _rust.cli_inst_read_web_filter_status(_SELF, data_dir)


def describe_web_filter_status(status: dict) -> str:
    return _rust.cli_inst_describe_web_filter_status(status)


WEB_FILTER_NOTE = (
    "Lọc website đã được lưu. DNS của máy chỉ chuyển sang Agent (127.0.0.1) khi tài khoản trẻ đăng nhập "
    "và biểu tượng chiếc khiên chạy; Service tự khôi phục DNS gốc khi dừng hoặc khi trẻ đăng xuất. "
    "Danh mục mặc định chỉ chứa tên miền mô phỏng (.test): hãy thêm quy tắc chặn tên miền cụ thể trên Dashboard. "
    "Đóng hẳn Chrome/Edge rồi mở lại để chính sách tắt Secure DNS (DoH) có hiệu lực."
)


def is_windows_64bit() -> bool:
    return _rust.cli_inst_is_windows_64bit()


def is_admin() -> bool:
    return _rust.cli_inst_is_admin()


def _powershell_exe() -> str:
    return _rust.cli_inst_powershell_exe()


def _clean_ps_lines(text: str) -> list[str]:
    return _rust.cli_inst_clean_ps_lines(text)


def utf8_subprocess_env() -> dict[str, str]:
    return _rust.cli_inst_utf8_subprocess_env()


def nowin_creationflags() -> int:
    return _rust.cli_inst_nowin_creationflags()


def configure_utf8_console() -> None:
    return _rust.cli_inst_configure_utf8_console()


def run_ps_encoded(script: str, *, cwd: Path = ROOT, timeout: int | None = None, stdout_only: bool = False) -> tuple[int, str]:
    return _rust.cli_inst_run_ps_encoded(_SELF, script, cwd=cwd, timeout=timeout, stdout_only=stdout_only)


def run_ps_interactive_console(script: str, *, cwd: Path = ROOT, new_window: bool = False) -> int:
    return _rust.cli_inst_run_ps_interactive_console(_SELF, script, cwd=cwd, new_window=new_window)


def relaunch_as_admin(extra_args: list[str] | None = None) -> bool:
    return _rust.cli_inst_relaunch_as_admin(_SELF, extra_args)


def probe_python_executable(python_path: Path) -> dict | None:
    return _rust.cli_inst_probe_python_executable(_SELF, python_path)


def find_all_users_pythons() -> list[dict]:
    return _rust.cli_inst_find_all_users_pythons(_SELF)


def find_uv_exe(pythons: list[dict] | None = None) -> Path | None:
    return _rust.cli_inst_find_uv_exe(pythons)


def install_uv_with_python(python_exe: Path) -> Path:
    return _rust.cli_inst_install_uv_with_python(_SELF, python_exe)


def list_standard_user_accounts() -> list[str]:
    return _rust.cli_inst_list_standard_user_accounts(_SELF)


def list_active_network_adapters() -> list[str]:
    return _rust.cli_inst_list_active_network_adapters(_SELF)


def inspect_agent_status() -> dict:
    return _rust.cli_inst_inspect_agent_status(_SELF)


def detect_local_defaults(root: Path = ROOT) -> dict:
    return _rust.cli_inst_detect_local_defaults(_SELF, root)


def _fast_create_connection(address: tuple[str, int], timeout: float = 5.0):
    return _rust.cli_inst_fast_create_connection(address, timeout)


def check_server_connection(origin: str, pins: list[str] | tuple[str, ...], ca_pem: Path | None = None) -> dict:
    return _rust.cli_inst_check_server_connection(_SELF, origin, pins, ca_pem)


def _copy_filtered_tree(src_dir: Path, dst_dir: Path, allowed_names_or_exts: tuple[str, ...]) -> int:
    return _rust.cli_inst_copy_filtered_tree(src_dir, dst_dir, allowed_names_or_exts)


def export_child_bundle(
    dest_dir: Path,
    *,
    origin: str = "",
    pins: list[str] | tuple[str, ...] = (),
    ca_pem: Path | None = None,
    cert_pem: Path | None = None,
    source_root: Path = ROOT,
    overwrite: bool = False,
    launcher_filename: str = "install_child_agent.bat",
    launcher_content: str | None = None,
) -> dict:
    return _rust.cli_inst_export_child_bundle(
        _SELF,
        dest_dir,
        origin=origin,
        pins=pins,
        ca_pem=ca_pem,
        cert_pem=cert_pem,
        source_root=source_root,
        overwrite=overwrite,
        launcher_filename=launcher_filename,
        launcher_content=launcher_content,
    )


def export_child_zip(
    zip_path: Path = ROOT / DEFAULT_CHILD_ZIP_NAME,
    *,
    origin: str = "",
    pins: list[str] | tuple[str, ...] = (),
    ca_pem: Path | None = None,
    cert_pem: Path | None = None,
    source_root: Path = ROOT,
    overwrite: bool = True,
) -> dict:
    return _rust.cli_inst_export_child_zip(
        _SELF,
        zip_path,
        origin=origin,
        pins=pins,
        ca_pem=ca_pem,
        cert_pem=cert_pem,
        source_root=source_root,
        overwrite=overwrite,
    )


def pairing_instructions(child_account: str = "<tai_khoan_tre>") -> str:
    return _rust.cli_inst_pairing_instructions(child_account)


def study_extension_path() -> Path:
    return _rust.cli_inst_study_extension_path(_SELF)


def launch_gui(initial_args: argparse.Namespace | None = None) -> int:
    return _rust.cli_inst_launch_gui(_SELF, initial_args)


def run_web_filter_command(
    *,
    enable: bool,
    apply: bool,
    interface: str | None = None,
    upstream: str | None = None,
    manage_browser_dns: bool = True,
) -> int:
    return _rust.cli_inst_run_web_filter_command(
        _SELF,
        enable=enable,
        apply=apply,
        interface=interface,
        upstream=upstream,
        manage_browser_dns=manage_browser_dns,
    )


def _prompt_with_default(label: str, default: str = "") -> str:
    return _rust.cli_inst_prompt_with_default(label, default)


def run_cli_menu() -> int:
    return _rust.cli_inst_run_cli_menu(_SELF)


def build_arg_parser() -> argparse.ArgumentParser:
    return _rust.cli_inst_build_arg_parser(_SELF)


def main(argv: list[str] | None = None) -> int:
    return _rust.cli_inst_main(_SELF, argv)


if __name__ == "__main__":
    raise SystemExit(main())
