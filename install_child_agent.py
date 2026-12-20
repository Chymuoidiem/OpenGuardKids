"""Trình cài đặt và quản lý OpenGuard Kids Agent dành riêng cho máy của trẻ (Windows 10/11 x64)."""
from __future__ import annotations

import argparse
import base64
import ctypes
from dataclasses import dataclass
import errno
import hashlib
import hmac
import html
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import select
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
from threading import Thread
import time
from urllib.parse import urlsplit
import zipfile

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
PEM_CERT_RE = re.compile(
    rb"-----BEGIN CERTIFICATE-----\s+([A-Za-z0-9+/=\r\n]+?)\s+-----END CERTIFICATE-----"
)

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


def _build_bat_launcher(
    *,
    title: str,
    banner: str,
    script_name: str,
    extra_args: str = "",
    missing_python_hint: str,
) -> str:
    """Build a standalone Windows .bat launcher that discovers Python 3.11+ or uv."""
    arg_suffix = f" {extra_args.strip()}" if extra_args.strip() else ""
    return f"""@echo off
title {title}
setlocal EnableExtensions
chcp 65001 >nul 2>nul
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
cd /d "%~dp0"

echo ========================================================
echo {banner}
echo ========================================================

if not exist "{script_name}" goto :NO_SCRIPT

if not exist ".venv\\Scripts\\python.exe" goto :CHECK_PF
".venv\\Scripts\\python.exe" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>nul
if errorlevel 1 goto :CHECK_PF
".venv\\Scripts\\python.exe" "{script_name}"{arg_suffix} %*
goto :CHECK_ERR

:CHECK_PF
set "PF_PY="
for /f "delims=" %%D in ('dir /b /ad /o-n "%ProgramFiles%\\Python3*" 2^>nul') do call :TRY_PF "%ProgramFiles%\\%%D\\python.exe"
if defined PF_PY goto :USE_PF_PY
if not defined ProgramW6432 goto :CHECK_PYTHON
for /f "delims=" %%D in ('dir /b /ad /o-n "%ProgramW6432%\\Python3*" 2^>nul') do call :TRY_PF "%ProgramW6432%\\%%D\\python.exe"
if defined PF_PY goto :USE_PF_PY
goto :CHECK_PYTHON

:TRY_PF
if defined PF_PY exit /b 0
if not exist "%~1" exit /b 0
"%~1" -I -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>nul
if not errorlevel 1 set "PF_PY=%~1"
exit /b 0

:USE_PF_PY
"%PF_PY%" "{script_name}"{arg_suffix} %*
goto :CHECK_ERR

:CHECK_PYTHON
where python >nul 2>nul
if errorlevel 1 goto :CHECK_PY_LAUNCHER
rem CALL: "python" may be a .bat/.cmd shim (pyenv-win); without CALL it would end this script.
call python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>nul
if errorlevel 1 goto :CHECK_PY_LAUNCHER
call python "{script_name}"{arg_suffix} %*
goto :CHECK_ERR

:CHECK_PY_LAUNCHER
where py >nul 2>nul
if errorlevel 1 goto :CHECK_USER_PY
call py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>nul
if errorlevel 1 goto :CHECK_USER_PY
call py -3 "{script_name}"{arg_suffix} %*
goto :CHECK_ERR

:CHECK_USER_PY
rem Python not on PATH: per-user installs and C:\\PythonXY folders.
for /f "delims=" %%D in ('dir /b /ad /o-n "%LOCALAPPDATA%\\Programs\\Python\\Python3*" 2^>nul') do call :TRY_PF "%LOCALAPPDATA%\\Programs\\Python\\%%D\\python.exe"
if defined PF_PY goto :USE_PF_PY
for /f "delims=" %%D in ('dir /b /ad /o-n "%SystemDrive%\\Python3*" 2^>nul') do call :TRY_PF "%SystemDrive%\\%%D\\python.exe"
if defined PF_PY goto :USE_PF_PY

:CHECK_UV
where uv >nul 2>nul
if not errorlevel 1 goto :USE_UV
if exist "%USERPROFILE%\\.local\\bin\\uv.exe" goto :USE_LOCAL_UV
set "APPDATA_UV="
for /f "delims=" %%D in ('dir /b /ad /o-n "%APPDATA%\\Python\\Python3*" 2^>nul') do if not defined APPDATA_UV if exist "%APPDATA%\\Python\\%%D\\Scripts\\uv.exe" set "APPDATA_UV=%APPDATA%\\Python\\%%D\\Scripts\\uv.exe"
if defined APPDATA_UV goto :USE_APPDATA_UV
goto :NO_PYTHON

:USE_APPDATA_UV
"%APPDATA_UV%" run --no-project python "{script_name}"{arg_suffix} %*
goto :CHECK_ERR

:USE_UV
uv run --no-project python "{script_name}"{arg_suffix} %*
goto :CHECK_ERR

:USE_LOCAL_UV
"%USERPROFILE%\\.local\\bin\\uv.exe" run --no-project python "{script_name}"{arg_suffix} %*
goto :CHECK_ERR

:NO_PYTHON
echo [LOI] Khong tim thay Python 3.11+ tren may nay.
echo {missing_python_hint}
pause
exit /b 1

:NO_SCRIPT
echo [LOI] Khong tim thay file {script_name} trong thu muc hien tai.
pause
exit /b 1

:CHECK_ERR
if not errorlevel 1 exit /b 0
echo.
echo [LOI] Chuong trinh ket thuc voi loi (%ERRORLEVEL%).
pause
exit /b %ERRORLEVEL%
"""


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


def _read_der_element(data: bytes, offset: int) -> tuple[int, int, bytes, int]:
    """Đọc một phần tử ASN.1 DER TLV (tag, start, content, end)."""
    total = len(data)
    if offset >= total:
        raise ValueError("Chứng chỉ DER bị cắt ngắn.")
    tag = data[offset]
    pos = offset + 1
    if (tag & 0x1F) == 0x1F:
        while True:
            if pos >= total:
                raise ValueError("Thẻ ASN.1 DER không hợp lệ.")
            octet = data[pos]
            pos += 1
            if (octet & 0x80) == 0:
                break
    if pos >= total:
        raise ValueError("Thiếu độ dài ASN.1 DER.")
    first_len = data[pos]
    pos += 1
    if first_len < 0x80:
        length = first_len
    elif first_len == 0x80:
        raise ValueError("Không hỗ trợ độ dài không xác định (BER) trong chứng chỉ DER.")
    else:
        num_octets = first_len & 0x7F
        if num_octets > 4 or pos + num_octets > total:
            raise ValueError("Độ dài ASN.1 DER vượt quá giới hạn.")
        length_bytes = data[pos : pos + num_octets]
        if length_bytes[0] == 0:
            raise ValueError("Độ dài ASN.1 DER không ở dạng chuẩn.")
        length = int.from_bytes(length_bytes, "big")
        if length < 0x80:
            raise ValueError("Độ dài ASN.1 DER không ở dạng tối giản.")
        pos += num_octets
    end = pos + length
    if end > total:
        raise ValueError("Nội dung ASN.1 DER bị thiếu byte.")
    return tag, offset, data[pos:end], end


def extract_spki_der_from_cert_der(cert_der: bytes) -> bytes:
    """Trích xuất khối SubjectPublicKeyInfo DER từ chứng chỉ X.509 DER bằng stdlib."""
    outer_tag, _, cert_body, outer_end = _read_der_element(cert_der, 0)
    if outer_tag != 0x30 or outer_end != len(cert_der):
        raise ValueError("Không phải chứng chỉ X.509 DER hợp lệ.")
    tbs_tag, _, tbs_body, _ = _read_der_element(cert_body, 0)
    if tbs_tag != 0x30:
        raise ValueError("Thiếu phần TBSCertificate trong chứng chỉ.")

    pos = 0
    tag, _, _, end = _read_der_element(tbs_body, pos)
    if tag == 0xA0:
        pos = end
        tag, _, _, end = _read_der_element(tbs_body, pos)
    for expected_tag in (0x02, 0x30, 0x30, 0x30, 0x30):
        if tag != expected_tag:
            raise ValueError("Cấu trúc TBSCertificate không đúng chuẩn X.509.")
        pos = end
        tag, _, _, end = _read_der_element(tbs_body, pos)

    if tag != 0x30:
        raise ValueError("Thiếu SubjectPublicKeyInfo trong chứng chỉ.")
    return tbs_body[pos:end]


def spki_pin_from_cert_bytes(raw: bytes) -> str:
    """Tính mã SPKI SHA-256 base64 (khớp agent.transport.spki_pin) từ PEM hoặc DER."""
    match = PEM_CERT_RE.search(raw)
    if match:
        cert_der = base64.b64decode(re.sub(rb"\s+", b"", match.group(1)), validate=True)
    elif b"-----BEGIN " in raw:
        raise ValueError("Tệp PEM không chứa khối CERTIFICATE hợp lệ.")
    else:
        cert_der = raw
    spki_der = extract_spki_der_from_cert_der(cert_der)
    return base64.b64encode(hashlib.sha256(spki_der).digest()).decode("ascii")


def spki_pin_from_cert_file(path: Path) -> str:
    """Đọc tệp chứng chỉ .pem/.crt/.cer và trả về mã SPKI pin."""
    data = Path(path).read_bytes()
    if not data:
        raise ValueError(f"Tệp chứng chỉ rỗng: {path}")
    return spki_pin_from_cert_bytes(data)


def validate_origin(origin: str) -> str:
    """Kiểm tra Origin dạng HTTPS trần, ví dụ https://ogk-lab.local:8443."""
    cleaned = origin.strip().rstrip("/")
    parsed = urlsplit(cleaned)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or not ORIGIN_RE.fullmatch(cleaned)
    ):
        raise ValueError("Origin phải có dạng HTTPS trần, ví dụ: https://ogk-lab.local:8443")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Cổng trong Origin không hợp lệ.") from exc
    if port == 0:
        raise ValueError("Cổng trong Origin không được bằng 0.")
    return cleaned


def validate_pin(pin: str) -> str:
    """Kiểm tra một mã SPKI pin SHA-256 dạng base64 (44 ký tự)."""
    cleaned = pin.strip()
    if not PIN_RE.fullmatch(cleaned):
        raise ValueError("SPKI pin phải gồm 44 ký tự base64 (SHA-256) kết thúc bằng '='.")
    try:
        decoded = base64.b64decode(cleaned, validate=True)
    except Exception as exc:
        raise ValueError("SPKI pin không đúng định dạng base64.") from exc
    if len(decoded) != 32:
        raise ValueError("SPKI pin phải giải mã thành đúng 32 byte SHA-256.")
    return cleaned


def validate_pins(pins: list[str] | tuple[str, ...]) -> tuple[str, ...]:
    """Kiểm tra danh sách 1 hoặc 2 mã SPKI pin không trùng nhau."""
    cleaned = [validate_pin(item) for item in pins if item and item.strip()]
    unique = tuple(dict.fromkeys(cleaned))
    if not 1 <= len(unique) <= 2:
        raise ValueError("Cần nhập 1 hoặc 2 mã SPKI pin hợp lệ.")
    return unique


def validate_install_config(
    *,
    origin: str,
    pins: list[str] | tuple[str, ...],
    child_account: str,
    python_exe: str | Path,
    uv_exe: str | Path,
    ca_pem: str | Path | None = None,
) -> InstallConfig:
    """Kiểm tra toàn bộ tham số trước khi gọi trình cài đặt Windows Service."""
    valid_origin = validate_origin(origin)
    valid_pins = validate_pins(pins)
    account = child_account.strip()
    if not account:
        raise ValueError("Hãy nhập hoặc chọn tài khoản Standard User của trẻ trên máy này.")
    py_path = Path(str(python_exe).strip())
    if not str(python_exe).strip() or not py_path.is_file():
        raise ValueError("Không tìm thấy tệp python.exe (bản cài cho mọi người dùng trong Program Files).")
    uv_path = Path(str(uv_exe).strip())
    if not str(uv_exe).strip() or not uv_path.is_file():
        raise ValueError("Không tìm thấy tệp uv.exe.")
    ca_path: Path | None = None
    if ca_pem is not None and str(ca_pem).strip():
        ca_path = Path(str(ca_pem).strip())
        if not ca_path.is_file():
            raise ValueError(f"Không tìm thấy tệp chứng chỉ CA: {ca_path}")
    return InstallConfig(
        origin=valid_origin,
        pins=valid_pins,
        child_account=account,
        python_exe=py_path,
        uv_exe=uv_path,
        ca_pem=ca_path,
    )


def quote_ps_literal(value: str | Path) -> str:
    """Bọc chuỗi an toàn cho PowerShell single-quoted string."""
    return "'" + str(value).replace("'", "''") + "'"


def encode_ps_command(script: str) -> str:
    """Mã hóa UTF-16LE base64 cho tham số -EncodedCommand của powershell.exe."""
    return base64.b64encode(script.encode("utf-16-le")).decode("ascii")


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
    """Tạo lệnh PowerShell gọi scripts/Install-WindowsAgent.ps1 chính xác với mọi ký tự đặc biệt."""
    if action not in ("Install", "UpdateTrust", "RemoveService"):
        raise ValueError(f"Hành động không hợp lệ: {action}")
    parts = [f"& {quote_ps_literal(script_path)}", "-Action", quote_ps_literal(action)]
    if origin:
        parts.extend(["-Origin", quote_ps_literal(origin)])
    if pins:
        pin_array = "@(" + ", ".join(quote_ps_literal(item) for item in pins) + ")"
        parts.extend(["-Pins", pin_array])
    if child_account:
        parts.extend(["-ChildAccount", quote_ps_literal(child_account)])
    if ca_pem is not None:
        parts.extend(["-CaPem", quote_ps_literal(ca_pem)])
    if python_exe is not None:
        parts.extend(["-PythonExe", quote_ps_literal(python_exe)])
    if uv_exe is not None:
        parts.extend(["-UvExe", quote_ps_literal(uv_exe)])
    if offline_admin_recovery:
        parts.append("-OfflineAdminRecovery")
    if apply:
        parts.append("-Apply")
    return " ".join(parts)


def build_test_ps_script(
    *,
    stage: str,
    child_account: str = "",
    script_path: Path = TEST_VM_PS1,
) -> str:
    """Tạo lệnh PowerShell gọi scripts/Test-WindowsAgentVm.ps1."""
    if stage not in ("CheckService", "CheckChild", "CheckCleanup"):
        raise ValueError(f"Stage không hợp lệ: {stage}")
    parts = [f"& {quote_ps_literal(script_path)}", "-Stage", quote_ps_literal(stage)]
    if child_account:
        parts.extend(["-ChildAccount", quote_ps_literal(child_account)])
    return " ".join(parts)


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
    """Tạo lệnh PowerShell gọi scripts/Set-F2LabNetwork.ps1.

    Enable/Restore đổi DNS ngay (cần Tray của trẻ đang chạy). Auto/AutoOff chỉ lưu hoặc xóa ý định
    lọc website; Service tự chuyển DNS sang Agent khi Tray sẵn sàng và khôi phục khi dừng.
    """
    if action not in ("Enable", "Restore", "Auto", "AutoOff"):
        raise ValueError(f"Hành động DNS không hợp lệ: {action}")
    parts = [f"& {quote_ps_literal(script_path)}", "-Action", quote_ps_literal(action)]
    if action in ("Enable", "Auto"):
        if not interface_alias.strip() or not upstream.strip():
            raise ValueError("Cần tên card mạng (InterfaceAlias) và IP resolver (Upstream).")
        try:
            resolver = ipaddress.ip_address(upstream.strip())
        except ValueError:
            raise ValueError(f"IP resolver không hợp lệ: {upstream.strip()}") from None
        if resolver.is_unspecified or (resolver.is_loopback and int(upstream_port) == 53):
            raise ValueError("Upstream phải là resolver thật (không dùng 0.0.0.0 hay 127.0.0.1:53 của Agent).")
        parts.extend(["-InterfaceAlias", quote_ps_literal(interface_alias.strip())])
        parts.extend(["-Upstream", quote_ps_literal(str(resolver))])
        parts.extend(["-UpstreamPort", str(int(upstream_port))])
        if manage_browser_dns:
            parts.append("-ManageBrowserDns")
        if allow_additional_adapters:
            parts.append("-AllowAdditionalAdapters")
    if apply:
        parts.append("-Apply")
    return " ".join(parts)


VIRTUAL_ADAPTER_TAGS = (
    "virtualbox", "vmware", "vethernet", "hyper-v", "wsl", "loopback", "vpn", "radmin", "hamachi",
    "zerotier", "tailscale", "wireguard", "nordlynx", "openvpn", "tap-", "tun", "wintun",
)


# Card mạng của chính máy khách Hyper-V (VM của trẻ) là card thật duy nhất của máy đó.
# Card phía máy host là "Hyper-V Virtual Ethernet Adapter" / "vEthernet (...)" và vẫn bị loại.
HYPERV_GUEST_ADAPTER = "microsoft hyper-v network adapter"


def _is_virtual_adapter(row: dict) -> bool:
    description = str(row.get("description", "")).strip().lower()
    if description.startswith(HYPERV_GUEST_ADAPTER) and "vethernet" not in str(row.get("name", "")).lower():
        return False
    text = f"{row.get('name', '')} {row.get('description', '')}".lower()
    return any(tag in text for tag in VIRTUAL_ADAPTER_TAGS)


def _usable_resolver(value) -> str:
    try:
        address = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return ""
    if address.version != 4 or address.is_loopback or address.is_unspecified or address.is_link_local:
        return ""
    return str(address)


def choose_web_filter_defaults(rows: list[dict]) -> dict | None:
    """Chọn card mạng thật có default route ưu tiên nhất và resolver gốc của nó làm upstream.

    rows: [{name, description, gateway, metric, dns: [...]}] cho các card đang Up.
    """
    candidates = [
        row for row in rows
        if isinstance(row, dict) and str(row.get("name", "")).strip()
        and _usable_resolver(row.get("gateway")) and not _is_virtual_adapter(row)
    ]
    if not candidates:
        return None
    candidates.sort(key=lambda row: row.get("metric") if isinstance(row.get("metric"), int) else 1 << 30)
    chosen = candidates[0]
    upstream, source = "", "gateway"
    for item in chosen.get("dns") or []:
        upstream = _usable_resolver(item)
        if upstream:
            source = "dns"
            break
    if not upstream:
        upstream = _usable_resolver(chosen.get("gateway"))
    others = [str(row.get("name")) for row in rows
              if isinstance(row, dict) and row.get("name") and row.get("name") != chosen["name"]]
    return {"interface": str(chosen["name"]), "upstream": upstream, "source": source, "others": others}


def detect_web_filter_defaults() -> dict | None:
    """Đọc (chỉ đọc) card mạng đang Up, default route và DNS hiện tại để gợi ý cấu hình lọc website."""
    if sys.platform != "win32":
        return None
    script = (
        "$routes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue); "
        "$rows = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object { "
        "$a = $_; "
        "$if = Get-NetIPInterface -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue; "
        "$r = $routes | Where-Object { $_.ifIndex -eq $a.ifIndex } | Sort-Object RouteMetric | Select-Object -First 1; "
        "$dns = (Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses; "
        "[pscustomobject]@{ name = $a.Name; description = $a.InterfaceDescription; "
        "gateway = $(if ($r) { [string]$r.NextHop } else { '' }); "
        "metric = $(if ($r -and $if) { [int]$r.RouteMetric + [int]$if.InterfaceMetric } else { $null }); "
        "dns = @($dns) } }); "
        "ConvertTo-Json -InputObject $rows -Compress -Depth 4"
    )
    try:
        code, out = run_ps_encoded(script, timeout=20, stdout_only=True)
    except (OSError, subprocess.SubprocessError):
        return None
    if code != 0 or not out:
        return None
    try:
        rows = json.loads(out.strip().splitlines()[-1])
    except ValueError:
        return None
    if isinstance(rows, dict):
        rows = [rows]
    for row in rows if isinstance(rows, list) else []:
        if isinstance(row, dict) and isinstance(row.get("dns"), str):
            row["dns"] = [row["dns"]]
    return choose_web_filter_defaults(rows if isinstance(rows, list) else [])


def read_web_filter_status(data_dir: Path | None = None) -> dict:
    """Đọc trạng thái lọc website từ config.json và bản sao lưu DNS (cần quyền Administrator)."""
    if data_dir is None:
        data_dir = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / INSTALL_DIR_NAME
    status = {"known": False, "configured": False, "active": False, "interface": "", "upstream": ""}
    try:
        raw = (data_dir / "config.json").read_text(encoding="utf-8-sig")
        active = (data_dir / "f2-network-backup.json").is_file()
    except (OSError, UnicodeDecodeError):
        return status
    try:
        settings = json.loads(raw)
    except ValueError:
        return status
    auto = settings.get("dns_auto") if isinstance(settings, dict) else None
    status["known"] = True
    status["active"] = active
    if isinstance(auto, dict):
        status["configured"] = True
        status["interface"] = str(auto.get("interface", ""))
        status["upstream"] = str(auto.get("upstream", ""))
    return status


def describe_web_filter_status(status: dict) -> str:
    if not status.get("known"):
        return "Lọc website: không rõ (cần quyền Admin)"
    if status.get("configured") and status.get("active"):
        return f"Lọc website: ĐANG BẬT ({status.get('interface')})"
    if status.get("configured"):
        return "Lọc website: đã bật, chờ trẻ đăng nhập"
    if status.get("active"):
        return "Lọc website: DNS Lab thủ công"
    return "Lọc website: tắt"


WEB_FILTER_NOTE = (
    "Lọc website đã được lưu. DNS của máy chỉ chuyển sang Agent (127.0.0.1) khi tài khoản trẻ đăng nhập "
    "và biểu tượng chiếc khiên chạy; Service tự khôi phục DNS gốc khi dừng hoặc khi trẻ đăng xuất. "
    "Danh mục mặc định chỉ chứa tên miền mô phỏng (.test): hãy thêm quy tắc chặn tên miền cụ thể trên Dashboard. "
    "Đóng hẳn Chrome/Edge rồi mở lại để chính sách tắt Secure DNS (DoH) có hiệu lực. "
    "Để trang vừa bị chặn tự đóng ngay trong trình duyệt: đăng nhập tài khoản trẻ, mở OpenGuard Kids ở khay "
    "và bấm 'Hướng dẫn cài tiện ích'."
)


def is_windows_64bit() -> bool:
    return sys.platform == "win32" and (
        struct.calcsize("P") == 8 or bool(os.environ.get("ProgramW6432"))
    )


def is_admin() -> bool:
    """Kiểm tra tiến trình hiện tại có quyền Administrator trên Windows hay không."""
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _powershell_exe() -> str:
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    candidate = Path(system_root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    return str(candidate) if candidate.is_file() else "powershell.exe"


_CLIXML_STRING_RE = re.compile(r'<S S="(Error|warning)">(.*?)</S>', re.DOTALL)
_CLIXML_ESCAPE_RE = re.compile(r"_x([0-9A-Fa-f]{4})_")
# Dòng mô tả vị trí lỗi của PowerShell, không giúp người dùng hiểu lỗi.
_PS_ERROR_NOISE_RE = re.compile(r"^(At (line:\d+|.+:\d+ char:\d+)|\+[ \t~]|\+$|CategoryInfo|FullyQualifiedErrorId)")


def _clixml_messages(xml_text: str) -> list[str]:
    """Rút thông báo lỗi/cảnh báo từ khối CLIXML mà powershell.exe ghi ra khi stderr bị chuyển hướng.

    Khi chạy bằng -EncodedCommand, lỗi `throw` chỉ xuất hiện trong XML này; bỏ cả khối sẽ làm
    người dùng chỉ thấy "thất bại" mà không biết lý do.
    """
    errors: list[str] = []
    warnings: list[str] = []
    for kind, body in _CLIXML_STRING_RE.findall(xml_text):
        text = html.unescape(_CLIXML_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), body))
        (errors if kind == "Error" else warnings).append(text)
    messages = [f"[CẢNH BÁO] {item.strip()}" for item in warnings if item.strip()]
    error_lines = [line.strip() for line in "".join(errors).splitlines()]
    detail = [line for line in error_lines if line and not _PS_ERROR_NOISE_RE.match(line)]
    messages.extend(f"[LỖI] {line}" for line in detail)
    return messages


def _clean_ps_lines(text: str) -> list[str]:
    """Bỏ dòng rỗng và khối tiến trình CLIXML (#< CLIXML / <Objs>...</Objs>) nhưng giữ lại lỗi/cảnh báo."""
    if not text:
        return []
    clean: list[str] = []
    xml: list[str] | None = None
    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#< CLIXML"):
            continue
        if xml is None and stripped.startswith("<Objs"):
            xml = []
        if xml is not None:
            xml.append(stripped)
            if "</Objs>" in stripped:
                clean.extend(_clixml_messages("".join(xml)))
                xml = None
            continue
        if stripped.startswith("</Objs"):
            continue
        clean.append(stripped)
    if xml:
        clean.extend(_clixml_messages("".join(xml)))
    return clean


def utf8_subprocess_env() -> dict[str, str]:
    """Return a copy of the environment forcing UTF-8 I/O for Python subprocesses."""
    return {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}


def nowin_creationflags() -> int:
    """Return CREATE_NO_WINDOW on Windows so piped background commands stay hidden."""
    return getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0


def configure_utf8_console() -> None:
    """Switch active Windows console code page and stdio streams to UTF-8."""
    if sys.platform == "win32":
        try:
            kernel32 = ctypes.windll.kernel32
            if sys.stdout and getattr(sys.stdout, "isatty", lambda: False)():
                kernel32.SetConsoleOutputCP(65001)
            if sys.stdin and getattr(sys.stdin, "isatty", lambda: False)():
                kernel32.SetConsoleCP(65001)
        except Exception:
            pass
    for stream in (sys.stdout, sys.stderr):
        if stream is None or not hasattr(stream, "reconfigure"):
            continue
        enc = (getattr(stream, "encoding", "") or "").lower()
        if enc not in {"utf-8", "utf8"}:
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def run_ps_encoded(
    script: str,
    *,
    cwd: Path = ROOT,
    timeout: int | None = None,
    stdout_only: bool = False,
) -> tuple[int, str]:
    """Chạy PowerShell không tương tác với -EncodedCommand và trả về (exit_code, output)."""
    ps = _powershell_exe()
    full_script = (
        "$ProgressPreference = 'SilentlyContinue'; "
        "$__ogkUtf8 = New-Object System.Text.UTF8Encoding($false); "
        "try { [Console]::InputEncoding = $__ogkUtf8; [Console]::OutputEncoding = $__ogkUtf8 } catch {}; "
        "$OutputEncoding = $__ogkUtf8; "
        f"$ErrorActionPreference = 'Stop'; Set-Location -LiteralPath {quote_ps_literal(cwd)}; {script}"
    )
    cmd = [ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encode_ps_command(full_script)]
    completed = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=utf8_subprocess_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=nowin_creationflags(),
    )
    parts = (completed.stdout,) if stdout_only else (completed.stdout, completed.stderr)
    cleaned_parts = ["\n".join(_clean_ps_lines(part)) for part in parts if part and part.strip()]
    combined = "\n".join(item for item in cleaned_parts if item)
    return completed.returncode, combined


def interactive_window_command(script: str, *, cwd: Path = ROOT) -> list[str]:
    """Lệnh mở cửa sổ PowerShell riêng, giữ cửa sổ tới khi người dùng nhấn Enter.

    Gọi thẳng powershell.exe: trước đây lệnh đi qua `cmd.exe /c`, và list2cmdline đổi dấu
    ngoặc kép quanh đường dẫn PowerShell thành \\" nên cmd báo "is not recognized".
    """
    full_script = (
        "$__ogkUtf8 = New-Object System.Text.UTF8Encoding($false); "
        "try { [Console]::InputEncoding = $__ogkUtf8; [Console]::OutputEncoding = $__ogkUtf8 } catch {}; "
        f"$OutputEncoding = $__ogkUtf8; Set-Location -LiteralPath {quote_ps_literal(cwd)}; "
        f"try {{ {script} }} catch {{ Write-Host ('LỖI: ' + $_) -ForegroundColor Red }} "
        "finally { Write-Host ''; [void](Read-Host 'Nhấn Enter để đóng cửa sổ') }"
    )
    return [_powershell_exe(), "-NoProfile", "-ExecutionPolicy", "Bypass",
            "-EncodedCommand", encode_ps_command(full_script)]


def run_ps_interactive_console(script: str, *, cwd: Path = ROOT, new_window: bool = False) -> int:
    """Chạy lệnh PowerShell cần nhập bàn phím trực tiếp (ví dụ RemoveService gọi getpass)."""
    ps = _powershell_exe()
    full_script = (
        "$__ogkUtf8 = New-Object System.Text.UTF8Encoding($false); "
        "try { [Console]::InputEncoding = $__ogkUtf8; [Console]::OutputEncoding = $__ogkUtf8 } catch {}; "
        f"$OutputEncoding = $__ogkUtf8; Set-Location -LiteralPath {quote_ps_literal(cwd)}; {script}"
    )
    encoded = encode_ps_command(full_script)
    if new_window and sys.platform == "win32":
        subprocess.Popen(
            interactive_window_command(script, cwd=cwd),
            cwd=str(cwd),
            env=utf8_subprocess_env(),
            creationflags=subprocess.CREATE_NEW_CONSOLE,
        )
        return 0
    completed = subprocess.run(
        [ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded],
        cwd=str(cwd),
        env=utf8_subprocess_env(),
    )
    return completed.returncode


def relaunch_as_admin(extra_args: list[str] | None = None) -> bool:
    """Yêu cầu UAC mở lại chương trình này với quyền Administrator."""
    if sys.platform != "win32":
        return False
    args = [str(Path(__file__).resolve()), *(extra_args or [])]
    cmdline = subprocess.list2cmdline(args)
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, cmdline, str(ROOT), 1)
    return rc > 32


def probe_python_executable(python_path: Path) -> dict | None:
    """Kiểm tra python.exe có >= 3.11, 64-bit, cài trong Program Files và có Tkinter."""
    pf64 = os.environ.get("ProgramW6432")
    if not python_path.is_file():
        return None
    resolved = str(python_path.resolve())
    in_program_files = bool(pf64 and resolved.lower().startswith(pf64.rstrip("\\").lower() + "\\"))
    try:
        proc = subprocess.run(
            [
                resolved,
                "-I",
                "-c",
                "import json,struct,sys,tkinter; "
                "print(json.dumps({'ver': list(sys.version_info[:3]), 'bits': struct.calcsize('P')*8}))",
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    try:
        info = json.loads(proc.stdout.strip())
    except ValueError:
        return None
    ver = tuple(info.get("ver", (0, 0, 0)))
    bits = int(info.get("bits", 0))
    if ver < (3, 11) or bits != 64:
        return None
    return {
        "path": resolved,
        "version": ".".join(str(x) for x in ver),
        "version_tuple": ver,
        "bits": bits,
        "in_program_files": in_program_files,
        "tk_ok": True,
    }


def find_all_users_pythons() -> list[dict]:
    """Tìm các bản Python x64 >= 3.11 có Tkinter trong Program Files (ProgramW6432)."""
    if sys.platform != "win32":
        return []
    pf64 = os.environ.get("ProgramW6432")
    if not pf64:
        return []
    base = Path(pf64)
    candidates: list[Path] = []
    for pattern in ("Python3*/python.exe", "Python/*/python.exe"):
        candidates.extend(base.glob(pattern))
    current = Path(sys.executable)
    if str(current).lower().startswith(pf64.rstrip("\\").lower() + "\\"):
        candidates.append(current)
    seen: set[str] = set()
    results: list[dict] = []
    for cand in candidates:
        key = str(cand).lower()
        if key in seen:
            continue
        seen.add(key)
        probed = probe_python_executable(cand)
        if probed and probed["in_program_files"]:
            results.append(probed)
    results.sort(key=lambda item: item["version_tuple"], reverse=True)
    return results


def find_uv_exe(pythons: list[dict] | None = None) -> Path | None:
    """Tìm tệp uv.exe khả dụng trên máy."""
    candidates: list[Path] = []
    which_uv = shutil.which("uv")
    if which_uv:
        candidates.append(Path(which_uv))
    home = Path.home()
    candidates.extend([
        home / ".local" / "bin" / "uv.exe",
        home / ".cargo" / "bin" / "uv.exe",
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "uv" / "uv.exe",
    ])
    for item in pythons or []:
        candidates.append(Path(item["path"]).parent / "Scripts" / "uv.exe")
    candidates.append(Path(sys.executable).parent / "uv.exe")
    for cand in candidates:
        if cand.is_file() and cand.name.lower() == "uv.exe":
            return cand
    return None


def install_uv_with_python(python_exe: Path) -> tuple[int, str]:
    """Cài uv qua pip vào Python đã chọn khi người dùng yêu cầu."""
    proc = subprocess.run(
        [str(python_exe), "-m", "pip", "install", "uv"],
        env=utf8_subprocess_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        creationflags=nowin_creationflags(),
    )
    out = "\n".join(part.strip() for part in (proc.stdout, proc.stderr) if part and part.strip())
    return proc.returncode, out


def list_standard_user_accounts() -> list[str]:
    """Liệt kê tài khoản local Standard User đang bật (không thuộc Administrators S-1-5-32-544)."""
    if sys.platform != "win32":
        return []
    ps_script = (
        "$adminSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'); "
        "$admins = @(Get-LocalGroupMember -SID $adminSid -ErrorAction SilentlyContinue | "
        "ForEach-Object { $_.SID.Value }); "
        "Get-LocalUser | Where-Object { "
        "$_.Enabled -and $_.SID.Value -match '^S-1-5-21-' -and "
        "!$_.SID.Value.EndsWith('-500') -and !$_.SID.Value.EndsWith('-501') -and "
        "!$_.SID.Value.EndsWith('-503') -and !$_.SID.Value.EndsWith('-504') -and "
        "($admins -notcontains $_.SID.Value) } | Select-Object -ExpandProperty Name"
    )
    code, out = run_ps_encoded(ps_script, timeout=10, stdout_only=True)
    if code != 0 or not out:
        return []
    return _clean_ps_lines(out)


def list_active_network_adapters() -> list[str]:
    """Liệt kê tên card mạng đang Up để gợi ý cho Set-F2LabNetwork.ps1."""
    if sys.platform != "win32":
        return []
    code, out = run_ps_encoded(
        "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Select-Object -ExpandProperty Name",
        timeout=10,
        stdout_only=True,
    )
    if code != 0 or not out:
        return []
    return _clean_ps_lines(out)


def inspect_agent_status() -> dict:
    """Đọc trạng thái cài đặt hiện tại (read-only) trên máy trẻ."""
    pf = os.environ.get("ProgramFiles", r"C:\Program Files")
    pd = os.environ.get("ProgramData", r"C:\ProgramData")
    install_dir = Path(pf) / INSTALL_DIR_NAME
    data_dir = Path(pd) / INSTALL_DIR_NAME
    install_exists = install_dir.exists()
    try:
        data_exists = data_dir.exists()
        data_note = "Đã tồn tại" if data_exists else "Chưa tồn tại"
    except PermissionError:
        data_exists = True
        data_note = "Đã tồn tại (bị khóa quyền đọc cho tài khoản thường)"

    service_state = "Chưa cài đặt"
    service_account = ""
    if sys.platform == "win32":
        code, out = run_ps_encoded(
            f"$s = Get-CimInstance Win32_Service -Filter \"Name='{SERVICE_NAME}'\" -ErrorAction SilentlyContinue; "
            "if ($s) { \"$($s.State)|$($s.StartName)|$($s.ProcessId)\" }",
            timeout=10,
            stdout_only=True,
        )
        if code == 0 and out:
            clean_lines = _clean_ps_lines(out)
            if clean_lines:
                parts = clean_lines[-1].split("|")
                if len(parts) >= 2:
                    service_state = parts[0]
                    service_account = parts[1]
    return {
        "install_dir": str(install_dir),
        "install_exists": install_exists,
        "data_dir": str(data_dir),
        "data_exists": data_exists,
        "data_note": data_note,
        "service_state": service_state,
        "service_account": service_account,
    }


def detect_local_defaults(root: Path = ROOT) -> dict:
    """Đọc cấu hình gợi ý từ child-setup.json, lab-ca.pem, lab-cert.pem nếu có sẵn."""
    defaults: dict = {"origin": "", "pins": [], "ca_pem": "", "cert_pem": ""}
    setup_file = root / SETUP_CONFIG_NAME
    if setup_file.is_file():
        try:
            loaded = json.loads(setup_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            loaded = {}
        if isinstance(loaded, dict):
            if isinstance(loaded.get("origin"), str):
                defaults["origin"] = loaded["origin"].strip()
            if isinstance(loaded.get("pins"), list):
                defaults["pins"] = [str(p).strip() for p in loaded["pins"] if isinstance(p, str) and p.strip()]
            ca_rel = loaded.get("ca_pem")
            if isinstance(ca_rel, str) and ca_rel.strip():
                ca_candidate = Path(ca_rel) if Path(ca_rel).is_absolute() else (root / ca_rel)
                if ca_candidate.is_file():
                    defaults["ca_pem"] = str(ca_candidate)

    for ca_cand in (root / "lab-ca.pem", root / "data" / "lab-ca.pem"):
        if not defaults["ca_pem"] and ca_cand.is_file():
            defaults["ca_pem"] = str(ca_cand)
            break
    for cert_cand in (root / "lab-cert.pem", root / "data" / "lab-cert.pem"):
        if cert_cand.is_file():
            defaults["cert_pem"] = str(cert_cand)
            if not defaults["pins"]:
                try:
                    defaults["pins"] = [spki_pin_from_cert_file(cert_cand)]
                except ValueError:
                    pass
            break
    return defaults


def _fast_create_connection(address: tuple[str, int], timeout: float = 5.0) -> socket.socket:
    """Fast Happy-Eyeballs TCP connect (avoids 2s Windows localhost ::1 fallback delay)."""
    host, port = address
    addrs = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    if not addrs:
        raise OSError("getaddrinfo returns an empty list")
    if len(addrs) == 1:
        return socket.create_connection(address, timeout=timeout)
    deadline = time.monotonic() + max(0.05, float(timeout))
    in_flight: list[socket.socket] = []
    idx = 0
    last_err: OSError | None = None
    next_start = 0.0
    try:
        while idx < len(addrs) or in_flight:
            now = time.monotonic()
            if idx < len(addrs) and (not in_flight or now >= next_start):
                af, socktype, proto, _, sa = addrs[idx]
                idx += 1
                next_start = now + 0.05
                sock = socket.socket(af, socktype, proto)
                sock.setblocking(False)
                err = sock.connect_ex(sa)
                if err == 0:
                    sock.setblocking(True)
                    sock.settimeout(timeout)
                    return sock
                if err in (errno.EINPROGRESS, errno.EALREADY, errno.EWOULDBLOCK, 10035, 10036):
                    in_flight.append(sock)
                else:
                    last_err = OSError(err, os.strerror(err) if hasattr(os, "strerror") else "connect failed")
                    sock.close()
                continue
            if not in_flight:
                break
            rem = deadline - now
            if rem <= 0:
                last_err = TimeoutError("timed out")
                break
            wait = min(rem, max(0.001, next_start - now) if idx < len(addrs) else 1.0)
            _, writable, exceptional = select.select([], in_flight, in_flight, wait)
            ready: list[socket.socket] = []
            for s in writable + exceptional:
                if s not in ready:
                    ready.append(s)
            for s in ready:
                if s in in_flight:
                    in_flight.remove(s)
                so_err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                if so_err == 0:
                    s.setblocking(True)
                    s.settimeout(timeout)
                    return s
                last_err = OSError(so_err, os.strerror(so_err) if hasattr(os, "strerror") else "connect failed")
                s.close()
        if last_err is not None:
            raise last_err
        raise OSError("failed to connect")
    finally:
        for s in in_flight:
            try:
                s.close()
            except OSError:
                pass


def check_server_connection(origin: str, pins: list[str] | tuple[str, ...], ca_pem: Path | None = None) -> dict:
    """Kiểm tra kết nối HTTPS, chứng chỉ CA/SAN, SPKI pin và endpoint /api/v1/auth/csrf (chỉ đọc)."""
    valid_origin = validate_origin(origin)
    valid_pins = validate_pins(pins)
    if ca_pem is not None and not ca_pem.is_file():
        raise ValueError(f"Không tìm thấy tệp CA: {ca_pem}")

    url = urlsplit(valid_origin)
    host = url.hostname
    port = url.port or 443
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_default_certs()
    if ca_pem is not None:
        ctx.load_verify_locations(cafile=str(ca_pem))

    conn = http.client.HTTPSConnection(host, port, timeout=5, context=ctx)
    try:
        raw_sock = _fast_create_connection((host, port), timeout=5)
        try:
            tls_sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        except BaseException:
            raw_sock.close()
            raise
        conn.sock = tls_sock
        try:
            actual_pin = spki_pin_from_cert_bytes(tls_sock.getpeercert(binary_form=True))
            if not any(hmac.compare_digest(actual_pin, expected) for expected in valid_pins):
                return {
                    "ok": False,
                    "actual_pin": actual_pin,
                    "message": (
                        f"SPKI pin không khớp! Pin của máy chủ là {actual_pin}. "
                        "Hãy kiểm tra lại chứng chỉ qua kênh tin cậy trước khi cập nhật."
                    ),
                }
            conn.request("GET", "/api/v1/auth/csrf", headers={"Accept": "application/json"})
            resp = conn.getresponse()
            resp.read(4096)
            if 200 <= resp.status < 300:
                return {
                    "ok": True,
                    "status": resp.status,
                    "actual_pin": actual_pin,
                    "message": f"Kết nối thành công tới {valid_origin} (HTTP {resp.status}, TLS + SPKI pin khớp).",
                }
            return {
                "ok": False,
                "status": resp.status,
                "actual_pin": actual_pin,
                "message": f"TLS + SPKI pin khớp nhưng server trả HTTP {resp.status}.",
            }
        finally:
            conn.close()
    except ssl.SSLCertVerificationError as exc:
        return {"ok": False, "message": f"Lỗi xác minh chứng chỉ TLS/CA/tên miền: {exc}"}
    except OSError as exc:
        return {"ok": False, "message": f"Không kết nối được tới {valid_origin}: {exc}"}


def _copy_filtered_tree(src_dir: Path, dst_dir: Path, allowed_names_or_exts: tuple[str, ...]) -> int:
    dst_dir.mkdir(parents=True, exist_ok=True)
    count = 0
    for item in src_dir.iterdir():
        if item.is_file() and (item.suffix == ".py" or item.name in allowed_names_or_exts):
            shutil.copy2(item, dst_dir / item.name)
            count += 1
    return count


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
    """Tạo thư mục cài đặt sạch để chép sang máy trẻ (không bao gồm khóa bí mật hay SQLite server)."""
    dest = Path(dest_dir)
    if dest.resolve() == Path(source_root).resolve():
        raise ValueError("Thư mục đích không được trùng với thư mục mã nguồn hiện tại.")
    if dest.exists():
        if any(dest.iterdir()) and not overwrite:
            raise ValueError(f"Thư mục đích đã có dữ liệu: {dest}. Hãy chọn thư mục trống hoặc bật ghi đè.")
    dest.mkdir(parents=True, exist_ok=True)

    valid_origin = validate_origin(origin) if origin.strip() else ""
    computed_pins = list(validate_pins(pins)) if pins else []

    if cert_pem is not None:
        cert_path = Path(cert_pem)
        if not cert_path.is_file() or cert_path.name.lower() in FORBIDDEN_BUNDLE_NAMES or cert_path.suffix.lower() == ".key":
            raise ValueError("Tệp chứng chỉ máy chủ không hợp lệ hoặc là khóa bí mật.")
        shutil.copy2(cert_path, dest / "lab-cert.pem")
        if not computed_pins:
            computed_pins = [spki_pin_from_cert_file(cert_path)]

    ca_rel: str | None = None
    if ca_pem is not None:
        ca_path = Path(ca_pem)
        if not ca_path.is_file() or ca_path.name.lower() in FORBIDDEN_BUNDLE_NAMES or ca_path.suffix.lower() == ".key":
            raise ValueError("Tệp chứng chỉ CA không hợp lệ hoặc là khóa bí mật.")
        shutil.copy2(ca_path, dest / "lab-ca.pem")
        ca_rel = "lab-ca.pem"

    copied_files = 0
    for filename in BUNDLE_ROOT_FILES:
        src = source_root / filename
        if not src.is_file():
            raise FileNotFoundError(f"Thiếu tệp nguồn bắt buộc: {src}")
        shutil.copy2(src, dest / filename)
        copied_files += 1

    bat_body = CHILD_LAUNCHER_BAT if launcher_content is None else launcher_content
    (dest / launcher_filename).write_text(bat_body, encoding="utf-8", newline="\r\n")
    copied_files += 1

    copied_files += _copy_filtered_tree(source_root / "agent", dest / "agent", ("domain_catalog.csv",))
    ext_src = source_root / "agent" / "study_extension"
    ext_dst = dest / "agent" / "study_extension"
    if ext_dst.exists():
        shutil.rmtree(ext_dst)
    shutil.copytree(ext_src, ext_dst)
    copied_files += sum(1 for p in ext_dst.rglob("*") if p.is_file())

    (dest / "server").mkdir(parents=True, exist_ok=True)
    shutil.copy2(source_root / "server" / "__init__.py", dest / "server" / "__init__.py")
    copied_files += 1
    copied_files += _copy_filtered_tree(source_root / "server" / "app", dest / "server" / "app", ())

    (dest / "scripts").mkdir(parents=True, exist_ok=True)
    for script_name in BUNDLE_SCRIPTS:
        shutil.copy2(source_root / "scripts" / script_name, dest / "scripts" / script_name)
        copied_files += 1

    if valid_origin or computed_pins or ca_rel:
        setup_payload = {"origin": valid_origin, "pins": computed_pins, "ca_pem": ca_rel}
        (dest / SETUP_CONFIG_NAME).write_text(json.dumps(setup_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    return {"destination": str(dest), "files": copied_files, "origin": valid_origin, "pins": computed_pins}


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
    """Đóng gói sạch toàn bộ bộ chạy/cài đặt Máy Con thành 1 tệp .zip duy nhất."""
    target = Path(zip_path)
    if target.exists() and not overwrite:
        raise ValueError(f"Tệp .zip đã tồn tại: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)

    archived: list[str] = []
    with tempfile.TemporaryDirectory(prefix="ogk_child_zip_") as tmp_dir:
        stage_dir = Path(tmp_dir) / "stage"
        bundle_info = export_child_bundle(
            stage_dir,
            origin=origin,
            pins=pins,
            ca_pem=ca_pem,
            cert_pem=cert_pem,
            source_root=source_root,
            overwrite=True,
            launcher_filename="Chay_May_Con.bat",
            launcher_content=CHAY_MAY_CON_BAT,
        )
        tmp_zip = target.with_suffix(".zip.tmp")
        with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for item in sorted(stage_dir.rglob("*")):
                if not item.is_file():
                    continue
                rel = item.relative_to(stage_dir).as_posix()
                if item.name.lower() in FORBIDDEN_BUNDLE_NAMES or item.suffix.lower() in {
                    ".key",
                    ".sqlite3",
                    ".sqlite3-shm",
                    ".sqlite3-wal",
                    ".db",
                    ".pyc",
                }:
                    raise ValueError(f"Phát hiện tệp cấm trong gói xuất: {rel}")
                zf.write(item, arcname=rel)
                archived.append(rel)
        tmp_zip.replace(target)

    return {
        "zip_path": str(target),
        "files": len(archived),
        "size_bytes": target.stat().st_size,
        "origin": bundle_info["origin"],
        "pins": bundle_info["pins"],
        "entries": archived,
    }


def pairing_instructions(child_account: str = "<tai_khoan_tre>") -> str:
    return (
        "Các bước tiếp theo trên máy của trẻ để ghép đôi:\n"
        f"1. Đăng nhập trực tiếp (console, không dùng RDP) bằng tài khoản Standard User '{child_account}'.\n"
        "2. Đợi cửa sổ chào và biểu tượng chiếc khiên OpenGuard Kids xuất hiện ở khay hệ thống "
        "(có thể nằm trong mũi tên ^ ở Taskbar).\n"
        "3. Trên Web Dashboard của phụ huynh: chọn hồ sơ trẻ -> tạo mã ghép đôi 8 ký tự (hiệu lực 10 phút).\n"
        "4. Trên Tray ở máy trẻ: bấm 'Ghép đôi với phụ huynh' và nhập mã 8 ký tự."
    )


def study_extension_path() -> Path:
    installed = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / INSTALL_DIR_NAME / "agent" / "study_extension"
    return installed if installed.is_dir() else (ROOT / "agent" / "study_extension")



def _appearance(directory):
    try:
        config = (directory / ".ogk-launcher-config.json").read_text(encoding="utf-8")
        values = json.loads(config)
        if isinstance(values, dict):
            return (str(values.get("theme")).strip().lower() == "dark",
                    str(values.get("season")).strip().lower() == "christmas")
    except (OSError, ValueError):
        pass
    return False, False


def _caption(window, dark, christmas, ink):
    if sys.platform != "win32":
        return
    try:
        window.update_idletasks()
        hwnd = ctypes.windll.user32.GetParent(window.winfo_id()) or window.winfo_id()
        caption = (0x00050604 if christmas else 0) if dark else (0x00EFF4F6 if christmas else 0x00EFF3F4)
        text = int.from_bytes(bytes.fromhex(ink[1:]), "little")

        def apply(attribute, color):
            value = ctypes.c_int(color)
            return ctypes.windll.dwmapi.DwmSetWindowAttribute(
                ctypes.c_void_p(hwnd), attribute, ctypes.byref(value), ctypes.sizeof(value))

        if apply(20, int(dark)):
            apply(19, int(dark))
        apply(35, caption)
        apply(36, text)
    except (AttributeError, OSError, ValueError, ctypes.ArgumentError):
        pass


def _palette(dark, christmas):
    # App, elevated, subtle, ink, muted, button, accent text, border.
    if dark and christmas:
        return "#040B07", "#0A1810", "#0F2217", "#EEF3F0", "#B4CABB", "#1B5C45", "#52AD8E", "#395846"
    if dark:
        return "#000000", "#0D0D0E", "#151517", "#FFFFFF", "#BAC2C8", "#386870", "#92D3D9", "#45454A"
    if christmas:
        return "#F6F4EF", "#FFFFFF", "#FAF9F5", "#16221C", "#495D53", "#165B43", "#165B43", "#D6CBB7"
    return "#F4F3EF", "#FFFFFF", "#F8F8F6", "#18181B", "#50585A", "#166534", "#166534", "#D5D5CE"



def launch_gui(initial_args: argparse.Namespace | None = None) -> int:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    dark, christmas = _appearance(ROOT)
    CANVAS, SURFACE, SUBTLE, INK, MUTED, BUTTON, ACCENT, BORDER = _palette(dark, christmas)
    HEADER = "#103C2F" if christmas else BUTTON
    WARN_BG, WARN_FG = ("#312517", "#F0C479") if dark else ("#FFF3DC", "#853B00")
    OK_BG, OK_FG = ("#142B22", "#9BDDBB") if dark else ("#E6F5ED", "#145338")

    root = tk.Tk()
    root.title("OpenGuard Kids – Trình Cài Đặt Máy Trẻ")
    root.geometry("720x540")
    root.minsize(580, 450)
    root.configure(background=CANVAS)

    _caption(root, dark, christmas, INK)
    style = ttk.Style(root)
    if "clam" in style.theme_names():
        style.theme_use("clam")
    root.option_add("*TCombobox*Listbox.background", SURFACE)
    root.option_add("*TCombobox*Listbox.foreground", INK)
    root.option_add("*TCombobox*Listbox.selectBackground", BUTTON)
    root.option_add("*TCombobox*Listbox.selectForeground", "white")
    for name in ("TButton", "TEntry", "TCombobox", "TCheckbutton"):
        style.configure(name, background=SUBTLE, fieldbackground=SURFACE, foreground=INK,
                        bordercolor=BORDER, lightcolor=SUBTLE, darkcolor=SUBTLE, arrowcolor=INK,
                        insertcolor=INK, selectbackground=BUTTON, selectforeground="white",
                        indicatorbackground=SURFACE, indicatorforeground=ACCENT, font=("Segoe UI", 9))
        style.map(name, background=[("disabled", CANVAS), ("pressed", BORDER), ("active", OK_BG)],
                  foreground=[("disabled", MUTED), ("active", OK_FG)], fieldbackground=[("readonly", SUBTLE)],
                  bordercolor=[("focus", ACCENT)])
    style.configure("Primary.TButton", background=BUTTON, foreground="white", bordercolor=BUTTON,
                    lightcolor=BUTTON, darkcolor=BUTTON)
    style.map("Primary.TButton", background=[("disabled", SUBTLE), ("pressed", "#0C392C"), ("active", "#134C39")],
              foreground=[("disabled", MUTED), ("!disabled", "white")])
    style.configure("Primary.TButton", font=("Segoe UI", 10, "bold"), padding=(14, 8))
    style.configure("Action.TButton", font=("Segoe UI", 10), padding=(10, 7))
    style.configure("Compact.TButton", font=("Segoe UI", 9), padding=(8, 4))

    hdr = tk.Frame(root, bg=HEADER, padx=14, pady=8)
    hdr.pack(fill="x", padx=12, pady=(8, 4))
    if christmas:
        gift = tk.Canvas(hdr, width=44, height=44, bg=HEADER, highlightthickness=0)
        gift.pack(side="right", padx=5)
        gift.create_rectangle(7, 16, 37, 40, fill="#E6414B", outline="")
        gift.create_rectangle(4, 13, 40, 20, fill="#FF6660", outline="")
        gift.create_rectangle(19, 13, 25, 40, fill="#FFDA78", outline="")
        for x in (10, 22):
            gift.create_oval(x, 4, x+12, 13, outline="#FFDA78", width=2)
    tk.Label(hdr, text="OpenGuard Kids – Cài Đặt Trên Máy Của Trẻ", bg=HEADER, fg="white",
             font=("Segoe UI", 13, "bold"), anchor="w").pack(fill="x")
    tk.Label(hdr, text="Tự kiểm tra môi trường, xác minh kết nối Máy Mẹ và cài Windows Service minh bạch",
             bg=HEADER, fg="#E3F3EC", font=("Segoe UI", 9), anchor="w").pack(fill="x", pady=(2, 0))

    defaults = detect_local_defaults(ROOT)
    initial_pins = getattr(initial_args, "pin", None) or defaults["pins"]
    origin_var = tk.StringVar(value=(getattr(initial_args, "origin", None) or defaults["origin"] or "https://ogk-lab.local:8443"))
    pin1_var = tk.StringVar(value=(initial_pins[0] if len(initial_pins) >= 1 else ""))
    pin2_var = tk.StringVar(value=(initial_pins[1] if len(initial_pins) >= 2 else ""))
    ca_var = tk.StringVar(value=getattr(initial_args, "ca", None) or defaults["ca_pem"])
    child_var = tk.StringVar(value=getattr(initial_args, "child_account", None) or "")
    python_var = tk.StringVar(value=getattr(initial_args, "python_exe", None) or "")
    uv_var = tk.StringVar(value=getattr(initial_args, "uv_exe", None) or "")

    ready_title_var = tk.StringVar(value="Đang kiểm tra môi trường trên máy...")
    ready_detail_var = tk.StringVar()
    svc_summary_var = tk.StringVar(value="Service: Đang kiểm tra...")
    iface_var = tk.StringVar()
    upstream_var = tk.StringVar()
    manage_doh_var = tk.BooleanVar(value=True)
    web_filter_var = tk.BooleanVar(value=bool(getattr(initial_args, "web_filter", False)))
    web_filter_hint_var = tk.StringVar(value="Đang dò card mạng...")

    state: dict = {
        "closing": False,
        "log_visible": False,
        "adv_win": None,
        "py_paths": [],
        "adapters": [],
        "service_installed": False,
        "web_defaults": None,
        "web_detected": False,
    }

    main_area = tk.Frame(root, bg=CANVAS)
    main_area.pack(fill="both", expand=True, padx=12, pady=2)

    admin_ok = is_admin()
    ready_box = tk.Frame(main_area, bg=OK_BG, padx=12, pady=6, relief="flat", highlightbackground=BORDER, highlightthickness=1)
    ready_box.pack(fill="x", pady=(2, 6))
    ready_top = tk.Frame(ready_box, bg=OK_BG)
    ready_top.pack(fill="x")
    ready_lbl = tk.Label(ready_top, textvariable=ready_title_var, bg=OK_BG, fg=OK_FG,
                         font=("Segoe UI", 10, "bold"), anchor="w")
    ready_lbl.pack(side="left", fill="x", expand=True)
    quick_fix_frame = tk.Frame(ready_top, bg=OK_BG)
    quick_fix_frame.pack(side="right")

    def on_elevate():
        extra = ["--gui"]
        if origin_var.get().strip():
            extra.extend(["--origin", origin_var.get().strip()])
        if child_var.get().strip():
            extra.extend(["--child-account", child_var.get().strip()])
        if ca_var.get().strip():
            extra.extend(["--ca", ca_var.get().strip()])
        if pin1_var.get().strip():
            extra.extend(["--pin", pin1_var.get().strip()])
        if pin2_var.get().strip():
            extra.extend(["--pin", pin2_var.get().strip()])
        if relaunch_as_admin(extra):
            on_close()
        else:
            messagebox.showerror("OpenGuard Kids", "Không thể yêu cầu quyền Administrator (UAC bị hủy hoặc lỗi hệ thống).", parent=root)

    btn_fix_admin = ttk.Button(quick_fix_frame, text="Mở quyền Admin", style="Compact.TButton", command=on_elevate)
    btn_fix_uv = ttk.Button(quick_fix_frame, text="Cài uv", style="Compact.TButton")

    ready_detail_lbl = tk.Label(ready_box, textvariable=ready_detail_var, bg=OK_BG, fg=WARN_FG,
                                font=("Segoe UI", 9), anchor="w", justify="left", wraplength=580)

    form_card = tk.LabelFrame(main_area, text=" Thông tin kết nối & tài khoản Windows trên máy trẻ ", bg=SURFACE, fg=ACCENT, relief="flat", highlightbackground=BORDER, highlightthickness=1,
                              font=("Segoe UI", 10, "bold"), padx=12, pady=5)
    form_card.pack(fill="x", pady=(0, 5))
    form_card.columnconfigure(1, weight=1)

    tk.Label(form_card, text="Địa chỉ Máy Mẹ (HTTPS):", bg=SURFACE, fg=INK, font=("Segoe UI", 10)).grid(row=0, column=0, sticky="w", pady=2)
    ttk.Entry(form_card, textvariable=origin_var, font=("Segoe UI", 10)).grid(row=0, column=1, columnspan=2, sticky="ew", padx=(8, 0), pady=2)

    tk.Label(form_card, text="Tài khoản Windows (Standard User):", bg=SURFACE, fg=INK, font=("Segoe UI", 10)).grid(row=1, column=0, sticky="w", pady=2)
    child_combo = ttk.Combobox(form_card, textvariable=child_var, font=("Segoe UI", 10))
    child_combo.grid(row=1, column=1, columnspan=2, sticky="ew", padx=(8, 0), pady=2)

    tk.Label(
        form_card,
        text="Tài khoản đăng nhập Windows trên máy trẻ (khác với tên hồ sơ tạo trên Web)",
        bg=SURFACE, fg=MUTED, font=("Segoe UI", 8), anchor="w",
    ).grid(row=2, column=0, columnspan=3, sticky="w", pady=(0, 2))

    ttk.Checkbutton(
        form_card,
        text="Bật lọc website (khi trẻ đăng nhập, đổi DNS máy này sang Agent; tự khôi phục khi dừng)",
        variable=web_filter_var,
    ).grid(row=4, column=0, columnspan=3, sticky="w", pady=(4, 0))
    tk.Label(form_card, textvariable=web_filter_hint_var, bg=SURFACE, fg=MUTED, font=("Segoe UI", 8),
             anchor="w", justify="left", wraplength=560).grid(row=5, column=0, columnspan=3, sticky="w")

    ca_lbl = tk.Label(form_card, text="Chứng chỉ CA (.pem):", bg=SURFACE, fg=INK, font=("Segoe UI", 10))
    ca_entry = ttk.Entry(form_card, textvariable=ca_var, font=("Segoe UI", 10))
    ca_btn = ttk.Button(form_card, text="Chọn tệp...", style="Compact.TButton",
                        command=lambda: _browse_file(ca_var, [("PEM/CRT", "*.pem *.crt *.cer")]))

    act_row = tk.Frame(main_area, bg=CANVAS)
    act_row.pack(fill="x", pady=(0, 6))
    btn_install = ttk.Button(act_row, text="Cài đặt lên máy trẻ", style="Primary.TButton")
    btn_install.pack(side="left", padx=(0, 8))
    btn_check = ttk.Button(act_row, text="Kiểm tra kết nối", style="Action.TButton")
    btn_check.pack(side="left", padx=(0, 8))
    btn_remove = ttk.Button(act_row, text="Gỡ cài đặt", style="Action.TButton", state="disabled")
    btn_remove.pack(side="left")

    bottom_bar = tk.Frame(main_area, bg=SUBTLE, padx=12, pady=7)
    bottom_bar.pack(fill="x", pady=(0, 4))
    tk.Label(bottom_bar, textvariable=svc_summary_var, bg=SUBTLE, fg=INK,
             font=("Segoe UI", 9, "bold"), anchor="w").pack(side="left", fill="x", expand=True)
    btn_adv = ttk.Button(bottom_bar, text="Nâng cao...", style="Compact.TButton")
    btn_adv.pack(side="right", padx=(6, 0))
    btn_toggle_log = ttk.Button(bottom_bar, text="Xem nhật ký", style="Compact.TButton")
    btn_toggle_log.pack(side="right")

    log_box = tk.LabelFrame(main_area, text=" Nhật ký cài đặt & hướng dẫn ", bg=SURFACE, fg=ACCENT, relief="flat", highlightbackground=BORDER, highlightthickness=1,
                            font=("Segoe UI", 9, "bold"), padx=8, pady=6)
    log_scroll = ttk.Scrollbar(log_box, orient="vertical")
    log_text = tk.Text(log_box, height=8, wrap="word", bg="#1f2430", fg="#e6edf3",
                       font=("Consolas", 9), yscrollcommand=log_scroll.set)
    log_scroll.config(command=log_text.yview)
    log_scroll.pack(side="right", fill="y")
    log_text.pack(fill="both", expand=True)
    log_text.configure(state="disabled")

    def set_log_visible(show: bool):
        if state["closing"] or show == state["log_visible"]:
            return
        state["log_visible"] = show
        if show:
            log_box.pack(fill="both", expand=True, pady=(4, 4))
            btn_toggle_log.configure(text="Ẩn nhật ký")
            max_h = max(560, min(620, root.winfo_screenheight() - 80))
            if root.winfo_height() < max_h:
                root.geometry(f"{max(root.winfo_width(), 640)}x{max_h}")
        else:
            log_box.pack_forget()
            btn_toggle_log.configure(text="Xem nhật ký")
            root.geometry(f"{max(root.winfo_width(), 720)}x540")

    def log(message: str):
        if state["closing"]:
            return
        log_text.configure(state="normal")
        log_text.insert("end", message.rstrip() + "\n")
        log_text.see("end")
        log_text.configure(state="disabled")

    def _browse_file(target_var: tk.StringVar, filetypes):
        chosen = filedialog.askopenfilename(parent=root, initialdir=str(ROOT), filetypes=filetypes)
        if chosen:
            target_var.set(chosen)

    def _sync_ca_row():
        has_trust = bool(ca_var.get().strip() or pin1_var.get().strip())
        if has_trust:
            ca_lbl.grid_forget()
            ca_entry.grid_forget()
            ca_btn.grid_forget()
        else:
            ca_lbl.grid(row=3, column=0, sticky="w", pady=3)
            ca_entry.grid(row=3, column=1, sticky="ew", padx=(8, 6), pady=3)
            ca_btn.grid(row=3, column=2, pady=3)

    def refresh_environment():
        if state["closing"]:
            return
        svc = inspect_agent_status()
        installed = bool(svc["install_exists"] or svc["service_state"] != "Chưa cài đặt")
        state["service_installed"] = installed
        btn_remove.configure(state="normal" if installed else "disabled")
        svc_line = f"Service '{SERVICE_NAME}': {svc['service_state']}"
        if svc["service_account"]:
            svc_line += f" ({svc['service_account']})"
        if installed:
            svc_line += " · " + describe_web_filter_status(read_web_filter_status())
        svc_summary_var.set(svc_line)

        pythons = find_all_users_pythons()
        py_paths = [item["path"] for item in pythons]
        state["py_paths"] = py_paths
        if py_paths and not python_var.get().strip():
            python_var.set(py_paths[0])

        uv_found = find_uv_exe(pythons)
        if uv_found and not uv_var.get().strip():
            uv_var.set(str(uv_found))

        users = list_standard_user_accounts()
        child_combo["values"] = users
        if users and not child_var.get().strip():
            child_var.set(users[0])

        adapters = list_active_network_adapters()
        state["adapters"] = adapters
        if not state["web_detected"]:
            state["web_detected"] = True
            web = detect_web_filter_defaults()
            state["web_defaults"] = web
            if web:
                iface_var.set(web["interface"])
                upstream_var.set(web["upstream"])
                origin_label = "DNS hiện tại" if web["source"] == "dns" else "gateway"
                hint = f"Card mạng: {web['interface']} · upstream ({origin_label}): {web['upstream']}"
                if web["others"]:
                    hint += f" · Card khác không được lọc: {', '.join(web['others'])}"
                web_filter_hint_var.set(hint)
            else:
                web_filter_hint_var.set("Không tự nhận được card mạng thật; chỉnh trong 'Nâng cao...' trước khi bật.")
        if adapters and not iface_var.get().strip():
            iface_var.set(adapters[0])

        missing: list[str] = []
        if sys.platform == "win32" and not is_windows_64bit():
            missing.append("Yêu cầu Windows 10/11 64-bit.")
        if sys.platform == "win32" and not admin_ok:
            missing.append("Chưa có quyền Administrator để cài/gỡ Windows Service.")
        if not pythons and not python_var.get().strip():
            missing.append("Thiếu Python x64 >= 3.11 (Install Python for all users trong Program Files).")
        if not uv_found and not uv_var.get().strip():
            missing.append("Thiếu uv.exe.")
        if not users:
            missing.append("Chưa phát hiện tài khoản Standard User cục bộ (hãy nhập tay nếu dùng tài khoản domain).")

        btn_fix_admin.pack_forget()
        btn_fix_uv.pack_forget()
        if sys.platform == "win32" and not admin_ok:
            btn_fix_admin.pack(side="left", padx=(0, 4))
        if (pythons or python_var.get().strip()) and not uv_found and not uv_var.get().strip():
            btn_fix_uv.pack(side="left")

        if not missing:
            bg = OK_BG
            py_ver = pythons[0]["version"] if pythons else "tùy chỉnh"
            ready_title_var.set(f"✓ Sẵn sàng cài đặt · Admin · Python {py_ver} · uv.exe đã sẵn sàng")
            ready_lbl.configure(bg=bg, fg=OK_FG)
            ready_detail_lbl.pack_forget()
        else:
            bg = WARN_BG
            ready_title_var.set("⚠ Cần chuẩn bị trước khi cài đặt lên máy trẻ")
            ready_lbl.configure(bg=bg, fg=WARN_FG)
            ready_detail_var.set(" ".join(missing))
            ready_detail_lbl.configure(bg=bg, fg=WARN_FG)
            ready_detail_lbl.pack(fill="x", pady=(4, 0))

        ready_box.configure(bg=bg)
        ready_top.configure(bg=bg)
        quick_fix_frame.configure(bg=bg)
        _sync_ca_row()

    def on_install_uv():
        py_str = python_var.get().strip()
        if not py_str or not Path(py_str).is_file():
            messagebox.showerror("OpenGuard Kids", "Chưa tìm thấy Python trong Program Files để cài uv.", parent=root)
            return
        set_log_visible(True)
        log(f"> Đang cài uv bằng {py_str} -m pip install uv ...")

        def worker():
            code, out = install_uv_with_python(Path(py_str))

            def done():
                if state["closing"]:
                    return
                if out:
                    log(out)
                if code == 0:
                    uv_found = find_uv_exe([{"path": py_str}])
                    if uv_found:
                        uv_var.set(str(uv_found))
                    log("[OK] Đã cài xong uv.")
                    refresh_environment()
                else:
                    messagebox.showerror("OpenGuard Kids", "Không cài được uv qua pip.", parent=root)
            root.after(0, done)

        Thread(target=worker, daemon=True).start()

    btn_fix_uv.configure(command=on_install_uv)

    def _collect_pins() -> list[str]:
        return [p.strip() for p in (pin1_var.get(), pin2_var.get()) if p.strip()]

    def _run_ps_bg(title: str, script: str, on_success=None):
        set_log_visible(True)
        log(f"\n=== {title} ===")

        def worker():
            code, out = run_ps_encoded(script, cwd=ROOT)

            def done():
                if state["closing"]:
                    return
                if out:
                    log(out)
                if code == 0:
                    log(f"[OK] {title} hoàn tất.")
                    if on_success:
                        on_success()
                else:
                    log(f"[LOI] {title} thất bại (mã thoát {code}).")
                    messagebox.showerror("OpenGuard Kids", f"{title} thất bại (mã {code}). Xem chi tiết trong nhật ký.", parent=root)
                refresh_environment()
            root.after(0, done)

        Thread(target=worker, daemon=True).start()

    def _require_admin_prompt() -> bool:
        if admin_ok:
            return True
        if messagebox.askyesno(
            "OpenGuard Kids",
            "Thao tác này cần quyền Administrator.\nBạn có muốn mở lại trình cài đặt với quyền Administrator (UAC) không?",
            parent=root,
        ):
            on_elevate()
        return False

    def _web_filter_script() -> str:
        return build_f2_network_ps_script(
            action="Auto",
            interface_alias=iface_var.get(),
            upstream=upstream_var.get(),
            manage_browser_dns=manage_doh_var.get(),
            allow_additional_adapters=len(state["adapters"]) > 1,
            apply=True,
        )

    def enable_web_filter(parent=None, *, confirm: bool = True):
        if not _require_admin_prompt():
            return
        try:
            script = _web_filter_script()
        except ValueError as exc:
            messagebox.showerror("OpenGuard Kids", f"{exc}\n(Chỉnh card mạng / upstream trong 'Nâng cao...')", parent=parent or root)
            return
        if confirm and not messagebox.askyesno(
            "Bật lọc website",
            f"Khi tài khoản trẻ đăng nhập, DNS của card '{iface_var.get()}' sẽ chuyển sang Agent (127.0.0.1), "
            f"truy vấn được phép chuyển tiếp tới {upstream_var.get()}.\n"
            f"{'Chrome/Edge sẽ tắt Secure DNS (DoH). ' if manage_doh_var.get() else ''}"
            "Service tự khôi phục DNS gốc khi dừng.\n\nTiếp tục?",
            parent=parent or root,
        ):
            return
        _run_ps_bg("Bật lọc website", script, on_success=lambda: log(WEB_FILTER_NOTE))

    def disable_web_filter(parent=None):
        if not _require_admin_prompt():
            return
        if not messagebox.askyesno("Tắt lọc website", "Tắt lọc website và khôi phục DNS gốc của máy?", parent=parent or root):
            return
        _run_ps_bg("Tắt lọc website", build_f2_network_ps_script(action="AutoOff", apply=True))

    def on_check_server():
        try:
            ca_path = Path(ca_var.get().strip()) if ca_var.get().strip() else None
            pins = _collect_pins()
            origin = validate_origin(origin_var.get())
            validate_pins(pins)
        except ValueError as exc:
            messagebox.showerror("OpenGuard Kids", f"{exc}\n(Có thể chọn chứng chỉ hoặc nhập SPKI Pin trong 'Nâng cao...')", parent=root)
            return
        log(f"\n> Đang kiểm tra kết nối TLS + SPKI pin tới {origin} ...")

        def worker():
            res = check_server_connection(origin, pins, ca_path)

            def done():
                if state["closing"]:
                    return
                log(res["message"])
                if res["ok"]:
                    messagebox.showinfo("OpenGuard Kids", res["message"], parent=root)
                else:
                    set_log_visible(True)
                    messagebox.showwarning("OpenGuard Kids", res["message"], parent=root)
            root.after(0, done)

        Thread(target=worker, daemon=True).start()

    def on_install():
        if not _require_admin_prompt():
            return
        try:
            cfg = validate_install_config(
                origin=origin_var.get(),
                pins=_collect_pins(),
                child_account=child_var.get(),
                python_exe=python_var.get(),
                uv_exe=uv_var.get(),
                ca_pem=ca_var.get(),
            )
        except ValueError as exc:
            messagebox.showerror("OpenGuard Kids", f"{exc}\n(Kiểm tra lại thông số trong 'Nâng cao...' nếu gói chưa kèm child-setup.json)", parent=root)
            return
        summary = (
            f"Xác nhận cài đặt OpenGuard Kids lên máy trẻ?\n\n"
            f"- Máy Mẹ: {cfg.origin}\n"
            f"- Tài khoản trẻ: {cfg.child_account}\n"
            f"- Chứng chỉ CA: {cfg.ca_pem.name if cfg.ca_pem else '(hệ thống)'}\n"
            f"- Lọc website: {'BẬT — card ' + iface_var.get() + ', upstream ' + upstream_var.get() if web_filter_var.get() else 'tắt'}\n\n"
            "Trình cài đặt sẽ cấu hình Windows Service OpenGuardKids (LocalSystem), đồng bộ uv.lock và khởi động dịch vụ."
        )
        want_web_filter = web_filter_var.get()
        if want_web_filter:
            try:
                web_script = _web_filter_script()
            except ValueError as exc:
                messagebox.showerror("OpenGuard Kids", f"Lọc website: {exc}\n(Chỉnh card mạng / upstream trong 'Nâng cao...' hoặc bỏ tick)", parent=root)
                return
        if not messagebox.askyesno("Xác nhận cài đặt", summary, parent=root):
            return
        script = build_install_ps_script(
            action="Install",
            origin=cfg.origin,
            pins=cfg.pins,
            child_account=cfg.child_account,
            ca_pem=cfg.ca_pem,
            python_exe=cfg.python_exe,
            uv_exe=cfg.uv_exe,
            apply=True,
        )

        def after_check():
            log("\n" + pairing_instructions(cfg.child_account))
            if want_web_filter:
                _run_ps_bg("Bật lọc website", web_script, on_success=lambda: log(WEB_FILTER_NOTE))

        def after_install():
            _run_ps_bg(
                "Kiểm tra Service sau cài đặt",
                build_test_ps_script(stage="CheckService"),
                on_success=after_check,
            )

        _run_ps_bg("Cài đặt OpenGuard Kids Agent", script, on_success=after_install)

    def on_remove():
        if not _require_admin_prompt():
            return
        choice = messagebox.askyesnocancel(
            "Gỡ cài đặt OpenGuard Kids",
            "Chọn phương thức gỡ cài đặt:\n\n"
            "- YES: Gỡ chuẩn có xác thực phụ huynh trên máy chủ.\n"
            "- NO: Gỡ khẩn cấp ngoại tuyến (-OfflineAdminRecovery).\n"
            "- CANCEL: Hủy.",
            parent=root,
        )
        if choice is None:
            return
        offline = not choice
        if offline and not messagebox.askyesno(
            "Cảnh báo gỡ ngoại tuyến",
            "Gỡ ngoại tuyến KHÔNG thu hồi thiết bị trên server. Phụ huynh cần thu hồi trong Dashboard sau khi có mạng.\nTiếp tục?",
            parent=root,
        ):
            return
        script = build_install_ps_script(action="RemoveService", offline_admin_recovery=offline, apply=True)
        set_log_visible(True)
        log(f"\n> Đang mở PowerShell tương tác để gỡ cài đặt (offline={offline})...")
        run_ps_interactive_console(script, cwd=ROOT, new_window=True)

    def on_open_advanced():
        existing = state.get("adv_win")
        if existing is not None and existing.winfo_exists():
            existing.lift()
            existing.focus_force()
            return

        adv = tk.Toplevel(root)
        adv.title("OpenGuard Kids – Tùy Chọn Kỹ Thuật & Nâng Cao")
        adv.geometry("780x610")
        adv.minsize(620, 480)
        adv.configure(background=CANVAS)
        adv.transient(root)
        _caption(adv, dark, christmas, INK)
        state["adv_win"] = adv

        cfg_card = tk.LabelFrame(adv, text=" Đường dẫn Python / uv & Tin cậy TLS/SPKI ", bg=SURFACE, fg=ACCENT, relief="flat", highlightbackground=BORDER, highlightthickness=1,
                                 font=("Segoe UI", 10, "bold"), padx=12, pady=8)
        cfg_card.pack(fill="x", padx=12, pady=(10, 6))
        cfg_card.columnconfigure(1, weight=1)

        tk.Label(cfg_card, text="Python x64:", bg=SURFACE, fg=INK).grid(row=0, column=0, sticky="w", pady=3)
        adv_py_combo = ttk.Combobox(cfg_card, textvariable=python_var, values=state["py_paths"])
        adv_py_combo.grid(row=0, column=1, sticky="ew", padx=6, pady=3)
        ttk.Button(cfg_card, text="Chọn...", style="Compact.TButton",
                   command=lambda: _browse_file(python_var, [("Python", "python.exe")])).grid(row=0, column=2, pady=3)

        tk.Label(cfg_card, text="uv.exe:", bg=SURFACE, fg=INK).grid(row=1, column=0, sticky="w", pady=3)
        ttk.Entry(cfg_card, textvariable=uv_var).grid(row=1, column=1, sticky="ew", padx=6, pady=3)
        uv_row_btns = tk.Frame(cfg_card, bg=SURFACE)
        uv_row_btns.grid(row=1, column=2, pady=3)
        ttk.Button(uv_row_btns, text="Chọn...", style="Compact.TButton",
                   command=lambda: _browse_file(uv_var, [("uv.exe", "uv.exe")])).pack(side="left", padx=(0, 4))
        ttk.Button(uv_row_btns, text="Cài uv", style="Compact.TButton", command=on_install_uv).pack(side="left")

        tk.Label(cfg_card, text="Chứng chỉ CA (.pem):", bg=SURFACE, fg=INK).grid(row=2, column=0, sticky="w", pady=3)
        ttk.Entry(cfg_card, textvariable=ca_var).grid(row=2, column=1, sticky="ew", padx=6, pady=3)
        ttk.Button(cfg_card, text="Chọn...", style="Compact.TButton",
                   command=lambda: _browse_file(ca_var, [("PEM/CRT", "*.pem *.crt *.cer")])).grid(row=2, column=2, pady=3)

        def pick_cert_pin():
            chosen = filedialog.askopenfilename(
                parent=adv, initialdir=str(ROOT), title="Chọn chứng chỉ máy chủ (.pem/.crt/.cer)",
                filetypes=[("Chứng chỉ PEM/CRT/CER", "*.pem *.crt *.cer *.der"), ("Tất cả tệp", "*.*")],
            )
            if not chosen:
                return
            try:
                pin = spki_pin_from_cert_file(Path(chosen))
                pin1_var.set(pin)
                _sync_ca_row()
                log(f"[OK] Đã tính SPKI pin từ {chosen}: {pin}")
            except Exception as exc:
                messagebox.showerror("OpenGuard Kids", f"Không đọc được SPKI pin: {exc}", parent=adv)

        tk.Label(cfg_card, text="SPKI Pin chính:", bg=SURFACE, fg=INK).grid(row=3, column=0, sticky="w", pady=3)
        ttk.Entry(cfg_card, textvariable=pin1_var).grid(row=3, column=1, sticky="ew", padx=6, pady=3)
        ttk.Button(cfg_card, text="Tính từ cert...", style="Compact.TButton", command=pick_cert_pin).grid(row=3, column=2, pady=3)

        tk.Label(cfg_card, text="SPKI Pin phụ:", bg=SURFACE, fg=INK).grid(row=4, column=0, sticky="w", pady=3)
        ttk.Entry(cfg_card, textvariable=pin2_var).grid(row=4, column=1, sticky="ew", padx=6, pady=3)
        ttk.Button(cfg_card, text="Quét lại môi trường", style="Compact.TButton", command=refresh_environment).grid(row=4, column=2, pady=3)

        diag_card = tk.LabelFrame(adv, text=" Kiểm tra kỹ thuật & Cập nhật Pin/CA ", bg=SURFACE, fg=ACCENT, relief="flat", highlightbackground=BORDER, highlightthickness=1,
                                  font=("Segoe UI", 10, "bold"), padx=12, pady=8)
        diag_card.pack(fill="x", padx=12, pady=6)

        def do_plan():
            try:
                cfg = validate_install_config(
                    origin=origin_var.get(), pins=_collect_pins(), child_account=child_var.get(),
                    python_exe=python_var.get(), uv_exe=uv_var.get(), ca_pem=ca_var.get(),
                )
            except ValueError as exc:
                messagebox.showerror("OpenGuard Kids", str(exc), parent=adv)
                return
            script = build_install_ps_script(
                action="Install", origin=cfg.origin, pins=cfg.pins, child_account=cfg.child_account,
                ca_pem=cfg.ca_pem, python_exe=cfg.python_exe, uv_exe=cfg.uv_exe, apply=False,
            )
            log(f"Kế hoạch lệnh (Dry-run):\n{script} -Apply")
            _run_ps_bg("Xem trước kế hoạch (Dry-run)", script)

        def do_update_trust():
            if not _require_admin_prompt():
                return
            try:
                origin = validate_origin(origin_var.get())
                pins = validate_pins(_collect_pins())
                ca_path = Path(ca_var.get().strip()) if ca_var.get().strip() else None
                if ca_path is not None and not ca_path.is_file():
                    raise ValueError(f"Không tìm thấy tệp CA: {ca_path}")
            except ValueError as exc:
                messagebox.showerror("OpenGuard Kids", str(exc), parent=adv)
                return
            if not messagebox.askyesno("Xác nhận cập nhật Pin / CA", f"Cập nhật trust cho {origin}?", parent=adv):
                return
            _run_ps_bg("Cập nhật Trust (UpdateTrust)",
                       build_install_ps_script(action="UpdateTrust", origin=origin, pins=pins, ca_pem=ca_path, apply=True))

        def do_check_child():
            account = child_var.get().strip()
            if not account:
                messagebox.showerror("OpenGuard Kids", "Hãy nhập tên tài khoản trẻ (-ChildAccount).", parent=adv)
                return
            _run_ps_bg("Kiểm tra phiên trẻ (CheckChild)", build_test_ps_script(stage="CheckChild", child_account=account))

        d_row = tk.Frame(diag_card, bg=SURFACE)
        d_row.pack(fill="x", pady=2)
        ttk.Button(d_row, text="Xem trước Dry-run", style="Compact.TButton", command=do_plan).pack(side="left", padx=(0, 6))
        ttk.Button(d_row, text="Cập nhật Pin / CA", style="Compact.TButton", command=do_update_trust).pack(side="left", padx=(0, 6))
        ttk.Button(d_row, text="CheckService", style="Compact.TButton",
                   command=lambda: _run_ps_bg("Kiểm tra Service (CheckService)", build_test_ps_script(stage="CheckService"))).pack(side="left", padx=(0, 6))
        ttk.Button(d_row, text="CheckChild", style="Compact.TButton", command=do_check_child).pack(side="left")

        extra_card = tk.LabelFrame(adv, text=" Xuất gói, Tiện ích trình duyệt & DNS Lab F2 ", bg=SURFACE, fg=ACCENT, relief="flat", highlightbackground=BORDER, highlightthickness=1,
                                   font=("Segoe UI", 10, "bold"), padx=12, pady=8)
        extra_card.pack(fill="x", padx=12, pady=(6, 10))

        def do_export_bundle():
            dest = filedialog.askdirectory(parent=adv, title="Chọn thư mục đích để xuất gói cài đặt máy trẻ")
            if not dest:
                return
            try:
                ca_path = Path(ca_var.get().strip()) if ca_var.get().strip() else None
                cert_path = Path(defaults["cert_pem"]) if defaults.get("cert_pem") and Path(defaults["cert_pem"]).is_file() else None
                res = export_child_bundle(
                    Path(dest), origin=origin_var.get().strip(), pins=_collect_pins(),
                    ca_pem=ca_path, cert_pem=cert_path, source_root=ROOT,
                )
                msg = f"Đã tạo gói cài đặt sạch tại:\n{res['destination']}\n({res['files']} tệp; không chứa khóa bí mật hay SQLite server)."
                set_log_visible(True)
                log("\n[OK] " + msg.replace("\n", " "))
                messagebox.showinfo("OpenGuard Kids", msg, parent=adv)
            except Exception as exc:
                messagebox.showerror("OpenGuard Kids", f"Không thể tạo gói cài đặt: {exc}", parent=adv)

        def do_copy_ext():
            ext_path = str(study_extension_path())
            root.clipboard_clear()
            root.clipboard_append(ext_path)
            msg = (
                f"Đã sao chép đường dẫn tiện ích:\n{ext_path}\n\n"
                "Chrome/Edge -> chrome://extensions -> bật Chế độ nhà phát triển -> Tải tiện ích đã giải nén.\n"
                "Cài trong tài khoản của trẻ: tiện ích tính giờ học và đóng ngay tab của trang phụ huynh vừa chặn."
            )
            set_log_visible(True)
            log("\n" + msg)
            messagebox.showinfo("Tiện ích trình duyệt", msg, parent=adv)

        def do_dns_enable():
            if not _require_admin_prompt():
                return
            try:
                script = build_f2_network_ps_script(
                    action="Enable", interface_alias=iface_var.get(), upstream=upstream_var.get(),
                    manage_browser_dns=manage_doh_var.get(),
                    allow_additional_adapters=len(state["adapters"]) > 1, apply=True,
                )
            except ValueError as exc:
                messagebox.showerror("OpenGuard Kids", str(exc), parent=adv)
                return
            if not messagebox.askyesno(
                "Xác nhận đổi DNS Lab F2",
                f"Đổi DNS của card '{iface_var.get()}' về 127.0.0.1 (upstream {upstream_var.get()})?", parent=adv,
            ):
                return
            _run_ps_bg("Bật DNS Lab F2", script)

        def do_dns_restore():
            if not _require_admin_prompt():
                return
            if not messagebox.askyesno("Khôi phục DNS gốc", "Khôi phục cấu hình DNS/DoH từ bản sao lưu F2?", parent=adv):
                return
            _run_ps_bg("Khôi phục DNS gốc", build_f2_network_ps_script(action="Restore", apply=True))

        ex_r1 = tk.Frame(extra_card, bg=SURFACE)
        ex_r1.pack(fill="x", pady=3)
        ttk.Button(ex_r1, text="Tạo gói cài đặt sạch...", style="Compact.TButton", command=do_export_bundle).pack(side="left", padx=(0, 6))
        ttk.Button(ex_r1, text="Chép đường dẫn Tiện ích trình duyệt", style="Compact.TButton", command=do_copy_ext).pack(side="left", padx=(0, 6))
        ttk.Button(ex_r1, text="Khôi phục DNS gốc", style="Compact.TButton", command=do_dns_restore).pack(side="left")

        dns_r = tk.Frame(extra_card, bg=SURFACE)
        dns_r.pack(fill="x", pady=(6, 0))
        tk.Label(dns_r, text="Card mạng:", bg=SURFACE, fg=INK).pack(side="left")
        ttk.Combobox(dns_r, textvariable=iface_var, values=state["adapters"], width=15).pack(side="left", padx=4)
        tk.Label(dns_r, text="Upstream:", bg=SURFACE, fg=INK).pack(side="left")
        ttk.Entry(dns_r, textvariable=upstream_var, width=14).pack(side="left", padx=4)
        ttk.Checkbutton(dns_r, text="Tắt DoH", variable=manage_doh_var).pack(side="left", padx=4)
        ttk.Button(dns_r, text="Bật DNS Lab ngay", style="Compact.TButton", command=do_dns_enable).pack(side="left", padx=4)

        web_r = tk.Frame(extra_card, bg=SURFACE)
        web_r.pack(fill="x", pady=(6, 0))
        ttk.Button(web_r, text="Bật lọc website (tự động)", style="Compact.TButton",
                   command=lambda: enable_web_filter(adv)).pack(side="left", padx=(0, 6))
        ttk.Button(web_r, text="Tắt lọc website", style="Compact.TButton",
                   command=lambda: disable_web_filter(adv)).pack(side="left", padx=(0, 6))
        tk.Label(web_r, text="Tự động: Service bật DNS khi trẻ đăng nhập, khôi phục khi dừng.",
                 bg=SURFACE, fg=MUTED, font=("Segoe UI", 8)).pack(side="left")

    def on_close():
        state["closing"] = True
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_close)

    btn_install.configure(command=on_install)
    btn_check.configure(command=on_check_server)
    btn_remove.configure(command=on_remove)
    btn_toggle_log.configure(command=lambda: set_log_visible(not state["log_visible"]))
    btn_adv.configure(command=on_open_advanced)

    refresh_environment()
    log(pairing_instructions(child_var.get() or "<tai_khoan_tre>"))
    root.mainloop()
    return 0



def run_web_filter_command(
    *,
    enable: bool,
    apply: bool,
    interface: str | None = None,
    upstream: str | None = None,
    manage_browser_dns: bool = True,
) -> int:
    """Bật (Auto) hoặc tắt (AutoOff) lọc website từ dòng lệnh; tự nhận card mạng nếu không chỉ định."""
    if not enable:
        code, out = run_ps_encoded(build_f2_network_ps_script(action="AutoOff", apply=apply), cwd=ROOT)
        if out:
            print(out)
        return code
    detected = detect_web_filter_defaults() if not (interface and upstream) else None
    interface = interface or (detected or {}).get("interface", "")
    upstream = upstream or (detected or {}).get("upstream", "")
    others = (detected or {}).get("others") or [
        name for name in list_active_network_adapters() if name != interface
    ]
    try:
        script = build_f2_network_ps_script(
            action="Auto", interface_alias=interface, upstream=upstream,
            manage_browser_dns=manage_browser_dns, allow_additional_adapters=bool(others), apply=apply,
        )
    except ValueError as exc:
        print(f"[LOI] {exc} Hãy truyền --interface và --upstream.")
        return 2
    print(f"Lọc website: card '{interface}', upstream {upstream}" + (f"; card khác không được lọc: {', '.join(others)}" if others else ""))
    code, out = run_ps_encoded(script, cwd=ROOT)
    if out:
        print(out)
    if code == 0 and apply:
        print(WEB_FILTER_NOTE)
    return code


def _prompt_with_default(label: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    raw = input(f"{label}{suffix}: ").strip()
    return raw or default


def run_cli_menu() -> int:
    """Menu dòng lệnh tương tác bằng tiếng Việt cho máy của trẻ."""
    defaults = detect_local_defaults(ROOT)
    while True:
        pythons = find_all_users_pythons()
        uv_exe = find_uv_exe(pythons)
        users = list_standard_user_accounts()
        svc = inspect_agent_status()
        print("\n====================================================")
        print("   OPENGUARD KIDS - TRÌNH CÀI ĐẶT TRÊN MÁY CỦA TRẺ  ")
        print("====================================================")
        print(f"Quyền hiện tại : {'Administrator' if is_admin() else 'Standard User (chưa nâng quyền)'}")
        print(f"Service        : {svc['service_state']} ({svc['data_note']})")
        print(f"Python PF x64  : {pythons[0]['path'] if pythons else 'Chưa thấy trong Program Files'}")
        print(f"uv.exe         : {uv_exe or 'Chưa thấy'}")
        print(f"Standard Users : {', '.join(users) if users else '(chưa phát hiện / nhập tay)'}")
        print("----------------------------------------------------")
        print("1. Tính SPKI pin từ tệp chứng chỉ (vd lab-cert.pem)")
        print("2. Kiểm tra kết nối TLS + SPKI pin tới Server")
        print("3. Cài đặt Agent lên máy trẻ (Install-WindowsAgent.ps1)")
        print("4. Kiểm tra Service / Phiên trẻ (Test-WindowsAgentVm.ps1)")
        print("5. Gỡ cài đặt Agent (RemoveService)")
        print("6. Tạo gói cài đặt sạch để chép sang máy trẻ")
        print("7. Hiển thị hướng dẫn ghép đôi & Tiện ích trình duyệt")
        print("0. Thoát")
        choice = input("\nChọn chức năng (0-7): ").strip()

        if choice == "0":
            return 0
        if choice == "1":
            default_cert = defaults.get("cert_pem") or (
                "lab-cert.pem"
                if (ROOT / "lab-cert.pem").is_file()
                else ("data/lab-cert.pem" if (ROOT / "data" / "lab-cert.pem").is_file() else "lab-cert.pem")
            )
            path_str = _prompt_with_default("Đường dẫn tệp chứng chỉ", default_cert)
            try:
                pin = spki_pin_from_cert_file(Path(path_str))
                defaults["pins"] = [pin]
                print(f"[OK] SPKI Pin: {pin}")
            except Exception as exc:
                print(f"[LOI] {exc}")
        elif choice == "2":
            origin = _prompt_with_default("Server Origin", defaults.get("origin") or "https://ogk-lab.local:8443")
            pin = _prompt_with_default("SPKI Pin", (defaults.get("pins") or [""])[0])
            ca = _prompt_with_default("CA PEM (bỏ trống nếu dùng CA hệ thống)", defaults.get("ca_pem") or "")
            try:
                res = check_server_connection(origin, [pin], Path(ca) if ca else None)
                print(res["message"])
            except Exception as exc:
                print(f"[LOI] {exc}")
        elif choice == "3":
            if not is_admin():
                print("[CẢNH BÁO] Cần chạy bằng Windows PowerShell / CMD với quyền Administrator để cài Service.")
                continue
            origin = _prompt_with_default("Server Origin", defaults.get("origin") or "https://ogk-lab.local:8443")
            pin = _prompt_with_default("SPKI Pin", (defaults.get("pins") or [""])[0])
            ca = _prompt_with_default("CA PEM (bỏ trống nếu dùng CA hệ thống)", defaults.get("ca_pem") or "")
            child_acc = _prompt_with_default("Tài khoản Standard User của trẻ", users[0] if users else "")
            py_exe = _prompt_with_default("Python x64 trong Program Files", pythons[0]["path"] if pythons else "")
            uv_path = _prompt_with_default("Đường dẫn uv.exe", str(uv_exe) if uv_exe else "")
            try:
                cfg = validate_install_config(
                    origin=origin, pins=[pin], child_account=child_acc,
                    python_exe=py_exe, uv_exe=uv_path, ca_pem=ca or None,
                )
            except ValueError as exc:
                print(f"[LOI] {exc}")
                continue
            dry = build_install_ps_script(
                action="Install", origin=cfg.origin, pins=cfg.pins, child_account=cfg.child_account,
                ca_pem=cfg.ca_pem, python_exe=cfg.python_exe, uv_exe=cfg.uv_exe, apply=False,
            )
            code, out = run_ps_encoded(dry, cwd=ROOT)
            print(out)
            if code != 0:
                continue
            confirm = input("Xác nhận chạy cài đặt thật (-Apply)? Nhập YES để tiếp tục: ").strip()
            if confirm != "YES":
                print("Đã hủy cài đặt.")
                continue
            real = build_install_ps_script(
                action="Install", origin=cfg.origin, pins=cfg.pins, child_account=cfg.child_account,
                ca_pem=cfg.ca_pem, python_exe=cfg.python_exe, uv_exe=cfg.uv_exe, apply=True,
            )
            code, out = run_ps_encoded(real, cwd=ROOT)
            print(out)
            if code == 0:
                _, chk = run_ps_encoded(build_test_ps_script(stage="CheckService"), cwd=ROOT)
                print(chk)
                print("\n" + pairing_instructions(cfg.child_account))
        elif choice == "4":
            stage = _prompt_with_default("Stage (CheckService / CheckChild / CheckCleanup)", "CheckService")
            acc = ""
            if stage == "CheckChild":
                acc = _prompt_with_default("Tài khoản trẻ (-ChildAccount)", users[0] if users else "")
            try:
                code, out = run_ps_encoded(build_test_ps_script(stage=stage, child_account=acc), cwd=ROOT)
                print(out or f"Exit code: {code}")
            except Exception as exc:
                print(f"[LOI] {exc}")
        elif choice == "5":
            if not is_admin():
                print("[CẢNH BÁO] Cần quyền Administrator để gỡ Service.")
                continue
            mode = _prompt_with_default("Gỡ chuẩn (1) hay gỡ khẩn cấp offline (2)?", "1")
            offline = mode == "2"
            confirm = input("Xác nhận gỡ OpenGuard Kids? Nhập YES để tiếp tục: ").strip()
            if confirm != "YES":
                continue
            script = build_install_ps_script(action="RemoveService", offline_admin_recovery=offline, apply=True)
            run_ps_interactive_console(script, cwd=ROOT, new_window=False)
        elif choice == "6":
            dest = _prompt_with_default("Thư mục đích chứa gói cài đặt sạch", str(ROOT.parent / "OpenGuardKids-ChildInstaller"))
            origin = _prompt_with_default("Server Origin", defaults.get("origin") or "https://ogk-lab.local:8443")
            ca = _prompt_with_default("Đường dẫn CA PEM (tùy chọn)", defaults.get("ca_pem") or "")
            cert = _prompt_with_default("Đường dẫn cert PEM để tính pin (tùy chọn)", defaults.get("cert_pem") or "")
            pin = _prompt_with_default("SPKI Pin (bỏ trống nếu tính từ cert PEM)", (defaults.get("pins") or [""])[0])
            try:
                res = export_child_bundle(
                    Path(dest), origin=origin, pins=[pin] if pin else (),
                    ca_pem=Path(ca) if ca else None, cert_pem=Path(cert) if cert else None,
                )
                print(f"[OK] Đã xuất {res['files']} tệp vào {res['destination']}")
            except Exception as exc:
                print(f"[LOI] {exc}")
        elif choice == "7":
            print("\n" + pairing_instructions())
            print(f"\nĐường dẫn Tiện ích trình duyệt (giờ học & chặn web): {study_extension_path()}")
        else:
            print("Lựa chọn không hợp lệ.")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Trình cài đặt OpenGuard Kids dành riêng cho máy của trẻ.")
    parser.add_argument("--gui", action="store_true", help="Mở giao diện đồ họa Tkinter (mặc định).")
    parser.add_argument("--cli", action="store_true", help="Mở menu dòng lệnh tương tác.")
    parser.add_argument("--origin", help="URL HTTPS trần của server phụ huynh.")
    parser.add_argument("--pin", action="append", help="SPKI SHA-256 pin base64 (có thể lặp tối đa 2 lần).")
    parser.add_argument("--ca", help="Đường dẫn tệp CA PEM.")
    parser.add_argument("--child-account", help="Tên tài khoản Windows Standard User của trẻ.")
    parser.add_argument("--python-exe", help="Đường dẫn python.exe x64 trong Program Files.")
    parser.add_argument("--uv-exe", help="Đường dẫn uv.exe.")
    parser.add_argument("--web-filter", action="store_true", help="Tick sẵn ô 'Bật lọc website' trong giao diện.")

    sub = parser.add_subparsers(dest="command")

    p_pin = sub.add_parser("pin", help="Tính SPKI pin từ tệp chứng chỉ .pem/.crt.")
    p_pin.add_argument("--cert", required=True, help="Tệp chứng chỉ.")

    p_chk = sub.add_parser("check-server", help="Kiểm tra TLS + SPKI pin tới server.")
    p_chk.add_argument("--origin", required=True)
    p_chk.add_argument("--pin", action="append", required=True)
    p_chk.add_argument("--ca")

    p_plan = sub.add_parser("plan", help="Kiểm tra tham số và xem trước kế hoạch cài đặt.")
    for p in (p_plan,):
        p.add_argument("--origin", required=True)
        p.add_argument("--pin", action="append", required=True)
        p.add_argument("--child-account", required=True)
        p.add_argument("--python-exe")
        p.add_argument("--uv-exe")
        p.add_argument("--ca")

    p_inst = sub.add_parser("install", help="Cài đặt Agent lên máy trẻ (cần --apply để thực thi).")
    p_inst.add_argument("--origin", required=True)
    p_inst.add_argument("--pin", action="append", required=True)
    p_inst.add_argument("--child-account", required=True)
    p_inst.add_argument("--python-exe")
    p_inst.add_argument("--uv-exe")
    p_inst.add_argument("--ca")
    p_inst.add_argument("--web-filter", action="store_true", help="Bật lọc website tự động sau khi cài.")
    p_inst.add_argument("--apply", action="store_true")

    p_web = sub.add_parser("web-filter", help="Bật/tắt lọc website tự động (cần --apply để thực thi).")
    p_web_mode = p_web.add_mutually_exclusive_group(required=True)
    p_web_mode.add_argument("--enable", action="store_true")
    p_web_mode.add_argument("--disable", action="store_true")
    p_web_mode.add_argument("--status", action="store_true")
    p_web.add_argument("--interface", help="Tên card mạng (mặc định: tự nhận card có default route).")
    p_web.add_argument("--upstream", help="IP resolver gốc (mặc định: DNS hiện tại của card).")
    p_web.add_argument("--keep-browser-doh", action="store_true", help="Không đặt chính sách tắt DoH cho Chrome/Edge.")
    p_web.add_argument("--apply", action="store_true")

    p_ver = sub.add_parser("verify", help="Chạy Test-WindowsAgentVm.ps1.")
    p_ver.add_argument("--stage", choices=("CheckService", "CheckChild", "CheckCleanup"), default="CheckService")
    p_ver.add_argument("--child-account", default="")

    p_rem = sub.add_parser("remove", help="Gỡ cài đặt Agent (cần --apply để thực thi).")
    p_rem.add_argument("--offline-recovery", action="store_true")
    p_rem.add_argument("--apply", action="store_true")

    p_exp = sub.add_parser("export-bundle", help="Xuất thư mục cài đặt sạch cho máy trẻ.")
    p_exp.add_argument("--dest", required=True)
    p_exp.add_argument("--origin", default="")
    p_exp.add_argument("--pin", action="append", default=[])
    p_exp.add_argument("--ca")
    p_exp.add_argument("--cert")
    p_exp.add_argument("--overwrite", action="store_true")

    p_zip = sub.add_parser("export-zip", help="Đóng gói sạch Máy Con thành 1 tệp .zip (OpenGuardKids-ChildPC.zip).")
    p_zip.add_argument("--dest", default=str(ROOT / DEFAULT_CHILD_ZIP_NAME))
    p_zip.add_argument("--origin", default="")
    p_zip.add_argument("--pin", action="append", default=[])
    p_zip.add_argument("--ca")
    p_zip.add_argument("--cert")
    p_zip.add_argument("--overwrite", action="store_true")

    return parser


def main(argv: list[str] | None = None) -> int:
    configure_utf8_console()
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.command == "pin":
        print(spki_pin_from_cert_file(Path(args.cert)))
        return 0
    if args.command == "check-server":
        res = check_server_connection(args.origin, args.pin, Path(args.ca) if args.ca else None)
        print(res["message"])
        return 0 if res["ok"] else 1
    if args.command in ("plan", "install"):
        pythons = find_all_users_pythons()
        py_exe = args.python_exe or (pythons[0]["path"] if pythons else "")
        uv_exe = args.uv_exe or (str(find_uv_exe(pythons) or ""))
        cfg = validate_install_config(
            origin=args.origin, pins=args.pin, child_account=args.child_account,
            python_exe=py_exe, uv_exe=uv_exe, ca_pem=args.ca,
        )
        apply = bool(args.command == "install" and args.apply)
        script = build_install_ps_script(
            action="Install", origin=cfg.origin, pins=cfg.pins, child_account=cfg.child_account,
            ca_pem=cfg.ca_pem, python_exe=cfg.python_exe, uv_exe=cfg.uv_exe, apply=apply,
        )
        code, out = run_ps_encoded(script, cwd=ROOT)
        if out:
            print(out)
        if code == 0 and apply:
            vcode, vout = run_ps_encoded(build_test_ps_script(stage="CheckService"), cwd=ROOT)
            if vout:
                print(vout)
            print("\n" + pairing_instructions(cfg.child_account))
            if vcode == 0 and args.command == "install" and args.web_filter:
                return run_web_filter_command(enable=True, apply=True)
            return vcode
        return code
    if args.command == "web-filter":
        if args.status:
            status = read_web_filter_status()
            print(describe_web_filter_status(status))
            return 0 if status["known"] else 1
        return run_web_filter_command(
            enable=args.enable, apply=args.apply, interface=args.interface,
            upstream=args.upstream, manage_browser_dns=not args.keep_browser_doh,
        )
    if args.command == "verify":
        code, out = run_ps_encoded(build_test_ps_script(stage=args.stage, child_account=args.child_account), cwd=ROOT)
        if out:
            print(out)
        return code
    if args.command == "remove":
        script = build_install_ps_script(
            action="RemoveService", offline_admin_recovery=args.offline_recovery, apply=args.apply,
        )
        if not args.apply:
            code, out = run_ps_encoded(script, cwd=ROOT)
            if out:
                print(out)
            return code
        return run_ps_interactive_console(script, cwd=ROOT, new_window=False)
    if args.command == "export-bundle":
        res = export_child_bundle(
            Path(args.dest),
            origin=args.origin,
            pins=args.pin,
            ca_pem=Path(args.ca) if args.ca else None,
            cert_pem=Path(args.cert) if args.cert else None,
            overwrite=args.overwrite,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    if args.command == "export-zip":
        res = export_child_zip(
            Path(args.dest),
            origin=args.origin,
            pins=args.pin,
            ca_pem=Path(args.ca) if args.ca else None,
            cert_pem=Path(args.cert) if args.cert else None,
            overwrite=True if args.overwrite or Path(args.dest).name == DEFAULT_CHILD_ZIP_NAME else False,
        )
        summary = {k: v for k, v in res.items() if k != "entries"}
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 0

    if args.cli:
        return run_cli_menu()
    try:
        return launch_gui(args)
    except Exception as exc:
        if args.gui:
            raise
        print(f"[THÔNG BÁO] Không mở được giao diện đồ họa ({exc}); chuyển sang chế độ dòng lệnh.")
        return run_cli_menu()


if __name__ == "__main__":
    raise SystemExit(main())
