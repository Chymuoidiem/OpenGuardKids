"""Trình cài đặt và quản lý OpenGuard Kids Agent dành riêng cho máy của trẻ (Windows 10/11 x64)."""
from __future__ import annotations

import argparse
import base64
import ctypes
from dataclasses import dataclass
import hashlib
import hmac
import html
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
from threading import Event, Thread
from urllib.parse import urlsplit
import zipfile

ROOT = Path(__file__).resolve().parent
SCRIPTS_DIR = ROOT / "scripts"
INSTALL_PS1 = SCRIPTS_DIR / "Install-WindowsAgent.ps1"
TEST_VM_PS1 = SCRIPTS_DIR / "Test-WindowsAgentVm.ps1"
F2_NET_PS1 = SCRIPTS_DIR / "Set-F2LabNetwork.ps1"
PREREQ_PS1 = SCRIPTS_DIR / "Install-Prerequisites.ps1"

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
    "Install-Prerequisites.ps1",
)
FORBIDDEN_BUNDLE_NAMES = frozenset({"lab.key", "lan.key", "demo-master.key", "demo.sqlite3"})
CHAY_MAY_CON_BAT = """@echo off
title OpenGuard Kids - May Con
setlocal EnableExtensions
set "PYTHONUTF8=1"
cd /d "%~dp0"

echo ========================================================
echo       OPENGUARD KIDS - GHEP DOI VA CHAY MAY CON
echo ========================================================

if not exist "start_openguardkids.py" goto :NO_SCRIPT

if not exist ".venv\\Scripts\\python.exe" goto :CHECK_PF
".venv\\Scripts\\python.exe" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>nul
if errorlevel 1 goto :CHECK_PF
".venv\\Scripts\\python.exe" "start_openguardkids.py" --panel lan-child %*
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
"%PF_PY%" "start_openguardkids.py" --panel lan-child %*
goto :CHECK_ERR

:CHECK_PYTHON
where python >nul 2>nul
if errorlevel 1 goto :CHECK_PY_LAUNCHER
python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>nul
if errorlevel 1 goto :CHECK_PY_LAUNCHER
python "start_openguardkids.py" --panel lan-child %*
goto :CHECK_ERR

:CHECK_PY_LAUNCHER
where py >nul 2>nul
if errorlevel 1 goto :CHECK_UV
py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>nul
if errorlevel 1 goto :CHECK_UV
py -3 "start_openguardkids.py" --panel lan-child %*
goto :CHECK_ERR

:CHECK_UV
where uv >nul 2>nul
if not errorlevel 1 goto :USE_UV
if exist "%USERPROFILE%\\.local\\bin\\uv.exe" goto :USE_LOCAL_UV
goto :NO_PYTHON

:USE_UV
uv run --no-project python "start_openguardkids.py" --panel lan-child %*
goto :CHECK_ERR

:USE_LOCAL_UV
"%USERPROFILE%\\.local\\bin\\uv.exe" run --no-project python "start_openguardkids.py" --panel lan-child %*
goto :CHECK_ERR

:NO_PYTHON
echo [LOI] Khong tim thay Python 3.11+ tren may nay.
echo Hay cai Python 3.11+ (kem Tcl/Tk) hoac uv roi chay lai.
pause
exit /b 1

:NO_SCRIPT
echo [LOI] Khong tim thay file start_openguardkids.py trong thu muc hien tai.
pause
exit /b 1

:CHECK_ERR
if not errorlevel 1 exit /b 0
echo.
echo [LOI] Chuong trinh ket thuc voi loi (%ERRORLEVEL%).
pause
exit /b %ERRORLEVEL%
"""
CHILD_LAUNCHER_BAT = """@echo off
title OpenGuard Kids - Child PC Installer
setlocal EnableExtensions
set "PYTHONUTF8=1"
cd /d "%~dp0"

echo ========================================================
echo     OPENGUARD KIDS - CAI DAT TREN MAY CUA TRE
echo ========================================================

if not exist "install_child_agent.py" goto :NO_SCRIPT

rem Double-click (no arguments) opens the installer window, which needs Administrator rights.
if not "%~1"=="" goto :FIND_PY
net session >nul 2>nul
if not errorlevel 1 goto :FIND_PY
echo Dang xin quyen Administrator... Hay bam "Yes" trong hop thoai cua Windows.
set "OGK_SELF=%~f0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath $env:OGK_SELF -Verb RunAs" >nul 2>nul
if errorlevel 1 goto :NO_ADMIN
exit /b 0

:FIND_PY
if not exist ".venv\\Scripts\\python.exe" goto :CHECK_PF
".venv\\Scripts\\python.exe" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>nul
if errorlevel 1 goto :CHECK_PF
".venv\\Scripts\\python.exe" "install_child_agent.py" %*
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
"%PF_PY%" "install_child_agent.py" %*
goto :CHECK_ERR

:CHECK_PYTHON
where python >nul 2>nul
if errorlevel 1 goto :CHECK_PY_LAUNCHER
python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>nul
if errorlevel 1 goto :CHECK_PY_LAUNCHER
python "install_child_agent.py" %*
goto :CHECK_ERR

:CHECK_PY_LAUNCHER
where py >nul 2>nul
if errorlevel 1 goto :CHECK_UV
py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>nul
if errorlevel 1 goto :CHECK_UV
py -3 "install_child_agent.py" %*
goto :CHECK_ERR

:CHECK_UV
where uv >nul 2>nul
if not errorlevel 1 goto :USE_UV
if exist "%USERPROFILE%\\.local\\bin\\uv.exe" goto :USE_LOCAL_UV
goto :NO_PYTHON

:USE_UV
uv run --no-project python "install_child_agent.py" %*
goto :CHECK_ERR

:USE_LOCAL_UV
"%USERPROFILE%\\.local\\bin\\uv.exe" run --no-project python "install_child_agent.py" %*
goto :CHECK_ERR

:NO_PYTHON
if not "%~1"=="" goto :NO_PYTHON_MSG
if defined OGK_PREREQ_DONE goto :NO_PYTHON_MSG
if not exist "scripts\\Install-Prerequisites.ps1" goto :NO_PYTHON_MSG
echo.
echo May nay chua co Python 3.11+ (can de chay trinh cai dat OpenGuard Kids).
echo Trinh cai dat co the tu tai ban Python chinh thuc tu python.org (khoang 30 MB,
echo co kiem tra chu ky so) va cai cho moi nguoi dung. Can ket noi Internet.
choice /c YN /m "Tai va cai Python ngay bay gio"
if errorlevel 2 goto :NO_PYTHON_MSG
set "OGK_PREREQ_DONE=1"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "scripts\\Install-Prerequisites.ps1" -Apply
if errorlevel 1 goto :PREREQ_FAIL
goto :CHECK_PF

:NO_PYTHON_MSG
echo [LOI] Khong tim thay Python 3.11+ tren may nay.
echo Hay cai Python 3.11+ x64 (chon "Install Python for all users" vao Program Files, kem Tcl/Tk).
pause
exit /b 1

:PREREQ_FAIL
echo.
echo [LOI] Chua cai duoc Python. Kiem tra ket noi Internet roi chay lai tep nay.
pause
exit /b 1

:NO_ADMIN
echo.
echo [LOI] Can quyen Administrator de cai dat. Hay chay lai va bam "Yes" khi Windows hoi.
pause
exit /b 1

:NO_SCRIPT
echo [LOI] Khong tim thay file install_child_agent.py trong thu muc hien tai.
pause
exit /b 1

:CHECK_ERR
if not errorlevel 1 exit /b 0
echo.
echo [LOI] Chuong trinh cai dat ket thuc voi loi (%ERRORLEVEL%).
pause
exit /b %ERRORLEVEL%
"""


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
    if tag == 0xA0:  # [0] EXPLICIT Version (v2/v3)
        pos = end
        tag, _, _, end = _read_der_element(tbs_body, pos)
    for expected_tag in (0x02, 0x30, 0x30, 0x30, 0x30):  # serial, sig, issuer, validity, subject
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
    apply: bool = False,
    script_path: Path = F2_NET_PS1,
) -> str:
    """Tạo lệnh PowerShell gọi scripts/Set-F2LabNetwork.ps1."""
    if action not in ("Enable", "Restore"):
        raise ValueError(f"Hành động DNS không hợp lệ: {action}")
    parts = [f"& {quote_ps_literal(script_path)}", "-Action", quote_ps_literal(action)]
    if action == "Enable":
        if not interface_alias.strip() or not upstream.strip():
            raise ValueError("Cần tên card mạng (InterfaceAlias) và IP resolver (Upstream).")
        parts.extend(["-InterfaceAlias", quote_ps_literal(interface_alias.strip())])
        parts.extend(["-Upstream", quote_ps_literal(upstream.strip())])
        parts.extend(["-UpstreamPort", str(int(upstream_port))])
        if manage_browser_dns:
            parts.append("-ManageBrowserDns")
    if apply:
        parts.append("-Apply")
    return " ".join(parts)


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
        "[Console]::InputEncoding = [Console]::OutputEncoding = $OutputEncoding = [System.Text.Encoding]::UTF8; "
        f"$ErrorActionPreference = 'Stop'; Set-Location -LiteralPath {quote_ps_literal(cwd)}; {script}"
    )
    cmd = [ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encode_ps_command(full_script)]
    completed = subprocess.run(
        cmd,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    parts = (completed.stdout,) if stdout_only else (completed.stdout, completed.stderr)
    cleaned_parts = ["\n".join(_clean_ps_lines(part)) for part in parts if part and part.strip()]
    combined = "\n".join(item for item in cleaned_parts if item)
    return completed.returncode, combined


def run_ps_interactive_console(script: str, *, cwd: Path = ROOT, new_window: bool = False) -> int:
    """Chạy lệnh PowerShell cần nhập bàn phím trực tiếp (ví dụ RemoveService gọi getpass)."""
    ps = _powershell_exe()
    full_script = f"Set-Location -LiteralPath {quote_ps_literal(cwd)}; {script}"
    encoded = encode_ps_command(full_script)
    if new_window and sys.platform == "win32":
        wrapped = f'"{ps}" -NoProfile -ExecutionPolicy Bypass -EncodedCommand {encoded} & echo. & pause'
        subprocess.Popen(["cmd.exe", "/c", wrapped], cwd=str(cwd), creationflags=subprocess.CREATE_NEW_CONSOLE)
        return 0
    completed = subprocess.run(
        [ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded],
        cwd=str(cwd),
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
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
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


def run_ps_streaming(script: str, on_line, *, cwd: Path = ROOT) -> tuple[int, str]:
    """Như run_ps_encoded nhưng gọi `on_line` cho từng dòng ngay khi có (để hiện tiến trình cài đặt dài).

    Lỗi PowerShell nằm trong CLIXML ở stderr, nên chỉ được giải mã sau khi tiến trình kết thúc.
    """
    full_script = (
        "$ProgressPreference = 'SilentlyContinue'; "
        "[Console]::InputEncoding = [Console]::OutputEncoding = $OutputEncoding = [System.Text.Encoding]::UTF8; "
        f"$ErrorActionPreference = 'Stop'; Set-Location -LiteralPath {quote_ps_literal(cwd)}; {script}"
    )
    proc = subprocess.Popen(
        [_powershell_exe(), "-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encode_ps_command(full_script)],
        cwd=str(cwd), stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
        text=True, encoding="utf-8", errors="replace",
    )
    collected: dict[str, list[str]] = {"out": [], "err": []}

    def pump(stream, key):
        in_xml = False
        for raw in stream:
            collected[key].append(raw)
            stripped = raw.strip()
            if stripped.startswith("#< CLIXML"):
                continue
            if stripped.startswith("<Objs"):
                in_xml = "</Objs>" not in stripped
                continue
            if in_xml:
                in_xml = "</Objs>" not in stripped
                continue
            if stripped:
                on_line(stripped)

    readers = [Thread(target=pump, args=(proc.stdout, "out"), daemon=True),
               Thread(target=pump, args=(proc.stderr, "err"), daemon=True)]
    for reader in readers:
        reader.start()
    code = proc.wait()
    for reader in readers:
        reader.join()
    messages = [line for line in _clean_ps_lines("".join(collected["err"])) if line.startswith(("[LỖI]", "[CẢNH BÁO]"))]
    for line in messages:
        on_line(line)
    combined = _clean_ps_lines("".join(collected["out"])) + _clean_ps_lines("".join(collected["err"]))
    return code, "\n".join(combined)


# Thông báo kỹ thuật (tiếng Anh) từ các script PowerShell -> lời giải thích cho phụ huynh.
FRIENDLY_ERRORS = (
    ("Service is already registered", "OpenGuard Kids đã được cài trên máy này."),
    ("Installation directories already exist", "Còn sót thư mục của lần cài trước. Hãy bấm Cài đặt lại để trình cài đặt dọn dẹp."),
    ("all-users x64 Python", "Cần Python 64-bit cài cho mọi người dùng trong Program Files."),
    ("Python and Tk check", "Bản Python trên máy thiếu Tcl/Tk. Hãy cài lại Python kèm Tcl/Tk."),
    ("Dependency install", "Không tải được thư viện cần thiết. Hãy kiểm tra kết nối Internet rồi thử lại."),
    ("could not be translated", "Không tìm thấy tài khoản Windows này trên máy."),
    ("standard local or domain Windows account", "Tài khoản đã chọn không phải tài khoản thường của trẻ."),
    ("single active network adapter", "Máy đang bật nhiều card mạng (ví dụ Wi-Fi và dây mạng). Hãy tắt bớt rồi bật lọc web lại."),
    ("Windows DNS configuration failed", "Windows không cho đổi cài đặt DNS của card mạng."),
    ("not signed by the Python Software Foundation", "Tệp cài Python tải về không có chữ ký hợp lệ nên đã bị từ chối."),
    ("Python setup failed", "Cài Python không thành công."),
    ("uv install failed", "Không cài được uv. Hãy kiểm tra kết nối Internet rồi thử lại."),
    ("Run the child installer as Administrator", "Cần mở trình cài đặt bằng quyền Administrator."),
    ("Open an elevated Windows PowerShell", "Cần mở trình cài đặt bằng quyền Administrator."),
)


def friendly_error(output: str) -> str:
    """Tóm tắt lỗi cài đặt bằng tiếng Việt dễ hiểu, kèm dòng lỗi gốc để tra cứu."""
    errors = [line[len("[LỖI]"):].strip() for line in output.splitlines() if line.startswith("[LỖI]")]
    detail = errors[0] if errors else next((line for line in reversed(output.splitlines()) if line.strip()), "")
    for needle, message in FRIENDLY_ERRORS:
        if needle.lower() in output.lower():
            return f"{message}\n\nChi tiết: {detail}" if detail else message
    return f"Chi tiết: {detail}" if detail else "Không rõ nguyên nhân. Hãy mở nhật ký để xem thêm."


_ACCOUNT_FORBIDDEN = set('"/\\[]:;|=,+*?<>@')


def validate_windows_account_name(name: str) -> str:
    clean = name.strip()
    if not clean:
        raise ValueError("Hãy nhập tên tài khoản cho trẻ.")
    if len(clean) > 20:
        raise ValueError("Tên tài khoản Windows tối đa 20 ký tự.")
    if any(ch in _ACCOUNT_FORBIDDEN or ord(ch) < 32 for ch in clean) or clean.endswith(".") or clean.strip(". ") == "":
        raise ValueError('Tên tài khoản không được chứa các ký tự " / \\ [ ] : ; | = , + * ? < > @ hoặc kết thúc bằng dấu chấm.')
    return clean


def create_child_account(name: str, password: str, full_name: str = "") -> tuple[int, str]:
    """Tạo tài khoản Windows thường (nhóm Users, không phải Administrators) cho trẻ.

    Mật khẩu đi qua biến môi trường của tiến trình con, không nằm trên dòng lệnh.
    """
    account = validate_windows_account_name(name)
    if not password:
        raise ValueError("Hãy đặt mật khẩu cho tài khoản của trẻ.")
    script = (
        "$secret = ConvertTo-SecureString $env:OGK_CHILD_PASSWORD -AsPlainText -Force; "
        "Remove-Item Env:OGK_CHILD_PASSWORD; "
        f"if (Get-LocalUser -Name {quote_ps_literal(account)} -ErrorAction SilentlyContinue) {{ throw 'Account already exists.' }}; "
        f"New-LocalUser -Name {quote_ps_literal(account)} -Password $secret "
        f"-FullName {quote_ps_literal(full_name.strip() or account)} -PasswordNeverExpires | Out-Null; "
        "$users = (Get-LocalGroup -SID 'S-1-5-32-545').Name; "
        f"Add-LocalGroupMember -Group $users -Member {quote_ps_literal(account)}; "
        f"Write-Output {quote_ps_literal('Đã tạo tài khoản ' + account)}"
    )
    full_script = (
        "$ProgressPreference = 'SilentlyContinue'; "
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        f"$ErrorActionPreference = 'Stop'; {script}"
    )
    env = {**os.environ, "OGK_CHILD_PASSWORD": password}
    completed = subprocess.run(
        [_powershell_exe(), "-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encode_ps_command(full_script)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=60,
    )
    lines = _clean_ps_lines(completed.stdout) + _clean_ps_lines(completed.stderr)
    return completed.returncode, "\n".join(lines)


def agent_data_dir() -> Path:
    return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / INSTALL_DIR_NAME


def dns_filter_enabled() -> bool:
    """Lọc web đã bật khi Set-F2LabNetwork.ps1 còn giữ bản sao lưu cấu hình DNS gốc."""
    try:
        return (agent_data_dir() / "f2-network-backup.json").is_file()
    except OSError:
        return False


def detect_dns_plan() -> dict:
    """Chọn card mạng đang dùng và DNS gốc của nó làm upstream cho bộ lọc (giữ nguyên nhà cung cấp DNS)."""
    code, out = run_ps_encoded(
        "$up = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' }); "
        "if ($up.Count -ne 1) { 'MULTI|' + (($up | ForEach-Object Name) -join ', '); return }; "
        "$dns = @((Get-DnsClientServerAddress -InterfaceIndex $up[0].ifIndex -AddressFamily IPv4).ServerAddresses | "
        "Where-Object { $_ -and $_ -notlike '127.*' }); "
        "'OK|' + $up[0].Name + '|' + ($dns -join ',')",
        timeout=20, stdout_only=True,
    )
    line = next((item for item in _clean_ps_lines(out) if item.startswith(("OK|", "MULTI|"))), "")
    if code != 0 or not line:
        return {"ok": False, "message": "Không đọc được cấu hình mạng của máy."}
    parts = line.split("|")
    if parts[0] == "MULTI":
        names = parts[1] or "không có"
        return {"ok": False, "message": f"Cần đúng một card mạng đang kết nối (hiện có: {names})."}
    servers = [item for item in parts[2].split(",") if item]
    if not servers:
        return {"ok": False, "adapter": parts[1],
                "message": f"Card '{parts[1]}' chưa có DNS IPv4. Hãy nhập DNS gốc trong Nâng cao."}
    return {"ok": True, "adapter": parts[1], "upstream": servers[0]}


def build_cleanup_ps_script() -> str:
    """Dọn thư mục còn sót của lần cài hỏng (chỉ khi dịch vụ không còn đăng ký)."""
    return (
        f"$name = {quote_ps_literal(SERVICE_NAME)}; "
        "if (Get-Service -Name $name -ErrorAction SilentlyContinue) { throw 'Service is already registered.' }; "
        "$data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) $name; "
        "$code = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) $name; "
        "if ((Test-Path -LiteralPath (Join-Path $data 'f2-network-backup.json')) -and "
        "(Test-Path -LiteralPath (Join-Path $data 'config.json'))) { "
        f"& {quote_ps_literal(F2_NET_PS1)} -Action Restore -Apply }}; "
        "foreach ($path in @($data, $code)) { if (Test-Path -LiteralPath $path) { "
        "$item = Get-Item -LiteralPath $path -Force; "
        "if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw \"Unexpected installation path: $path\" }; "
        "Remove-Item -LiteralPath $path -Recurse -Force; Write-Output \"Đã dọn $path\" } }"
    )


def build_prereq_ps_script(*, apply: bool = True, script_path: Path = PREREQ_PS1) -> str:
    return f"& {quote_ps_literal(script_path)}" + (" -Apply" if apply else "")


def parse_prereq_output(output: str) -> tuple[str, str]:
    found = dict(line.split("=", 1) for line in output.splitlines() if line.startswith(("PYTHON=", "UV=")))
    return found.get("PYTHON", ""), found.get("UV", "")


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
        raw_sock = socket.create_connection((host, port), timeout=5)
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
                if item.name.lower() in FORBIDDEN_BUNDLE_NAMES or item.suffix.lower() in {".key", ".sqlite3", ".pyc"}:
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


# ---------------------------------------------------------------------------
# Giao diện đồ họa Tkinter: một nút "Cài đặt" chạy lần lượt các bước có checklist
# ---------------------------------------------------------------------------

INSTALL_STEPS = (
    ("admin", "Quyền quản trị (Administrator)"),
    ("python", "Python 3.11+ và uv"),
    ("account", "Tài khoản Windows của trẻ"),
    ("server", "Kết nối tới Máy Mẹ"),
    ("service", "Cài dịch vụ OpenGuard Kids"),
    ("dns", "Bật lọc web (DNS)"),
)


def local_account_status(name: str) -> str:
    """'standard', 'admin', 'missing' cho tài khoản cục bộ; 'domain' nếu tên có dạng MIỀN\\tên."""
    if "\\" in name.strip("\\") and not name.lower().startswith((".\\", os.environ.get("COMPUTERNAME", "").lower() + "\\")):
        return "domain"
    local = name.split("\\")[-1]
    code, out = run_ps_encoded(
        f"$u = Get-LocalUser -Name {quote_ps_literal(local)} -ErrorAction SilentlyContinue; "
        "if (!$u) { 'missing'; return }; "
        "$admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction SilentlyContinue | ForEach-Object { $_.SID.Value }); "
        "if ($admins -contains $u.SID.Value) { 'admin' } else { 'standard' }",
        timeout=15, stdout_only=True,
    )
    lines = _clean_ps_lines(out)
    return lines[-1] if code == 0 and lines and lines[-1] in ("missing", "admin", "standard") else "unknown"


def launch_gui(initial_args: argparse.Namespace | None = None) -> int:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    CANVAS, SURFACE, INK, MUTED = "#f8f9fc", "#ffffff", "#293042", "#5f687a"
    HEADER, LAVENDER, WARN_BG, OK_BG = "#3c344f", "#eceaf5", "#fff3dc", "#e8f6ee"
    OK_FG, WARN_FG, FAIL_FG, RUN_FG = "#116329", "#8a3c00", "#b42318", "#1f5fbf"
    STEP_LOOK = {
        "pending": ("○", MUTED), "running": ("…", RUN_FG), "ok": ("✓", OK_FG),
        "fail": ("✗", FAIL_FG), "skip": ("–", MUTED),
    }

    root = tk.Tk()
    root.title("OpenGuard Kids – Cài Đặt Trên Máy Của Trẻ")
    root.minsize(620, 1)  # the height follows the content so the buttons are never cut off
    root.configure(background=CANVAS)

    style = ttk.Style(root)
    style.configure("Primary.TButton", font=("Segoe UI", 10, "bold"), padding=(18, 8))
    style.configure("Action.TButton", font=("Segoe UI", 10), padding=(10, 7))
    style.configure("Compact.TButton", font=("Segoe UI", 9), padding=(8, 4))
    style.configure("Form.TCheckbutton", background=SURFACE, font=("Segoe UI", 10))

    hdr = tk.Frame(root, bg=HEADER, padx=14, pady=8)
    hdr.pack(fill="x", padx=12, pady=(8, 4))
    tk.Label(hdr, text="OpenGuard Kids – Cài Đặt Trên Máy Của Trẻ", bg=HEADER, fg=SURFACE,
             font=("Segoe UI", 13, "bold"), anchor="w").pack(fill="x")
    tk.Label(hdr, text="Chọn tài khoản của trẻ rồi bấm Cài đặt. Trình cài đặt tự làm từng bước bên dưới.",
             bg=HEADER, fg=LAVENDER, font=("Segoe UI", 9), anchor="w").pack(fill="x", pady=(2, 0))

    defaults = detect_local_defaults(ROOT)
    initial_pins = getattr(initial_args, "pin", None) or defaults["pins"]
    origin_var = tk.StringVar(value=(getattr(initial_args, "origin", None) or defaults["origin"] or "https://ogk-lab.local:8443"))
    pin1_var = tk.StringVar(value=(initial_pins[0] if len(initial_pins) >= 1 else ""))
    pin2_var = tk.StringVar(value=(initial_pins[1] if len(initial_pins) >= 2 else ""))
    ca_var = tk.StringVar(value=getattr(initial_args, "ca", None) or defaults["ca_pem"])
    child_var = tk.StringVar(value=getattr(initial_args, "child_account", None) or "")
    python_var = tk.StringVar(value=getattr(initial_args, "python_exe", None) or "")
    uv_var = tk.StringVar(value=getattr(initial_args, "uv_exe", None) or "")
    dns_enable_var = tk.BooleanVar(value=True)
    status_var = tk.StringVar(value="Bấm “Cài đặt” để bắt đầu.")
    svc_summary_var = tk.StringVar(value="Dịch vụ: đang kiểm tra...")
    iface_var = tk.StringVar()
    upstream_var = tk.StringVar()
    manage_doh_var = tk.BooleanVar(value=True)

    state: dict = {
        "closing": False,
        "busy": False,
        "log_visible": False,
        "adv_win": None,
        "py_paths": [],
        "adapters": [],
        "users": [],
        "service_installed": False,
    }
    admin_ok = is_admin()

    main_area = tk.Frame(root, bg=CANVAS)
    main_area.pack(fill="both", expand=True, padx=12, pady=2)

    # 1. Biểu mẫu: địa chỉ Máy Mẹ, tài khoản của trẻ, lọc web
    form_card = tk.LabelFrame(main_area, text=" Thông tin cài đặt ", bg=SURFACE, fg=HEADER,
                              font=("Segoe UI", 10, "bold"), padx=12, pady=5)
    form_card.pack(fill="x", pady=(2, 5))
    form_card.columnconfigure(1, weight=1)

    tk.Label(form_card, text="Địa chỉ Máy Mẹ:", bg=SURFACE, fg=INK, font=("Segoe UI", 10)).grid(row=0, column=0, sticky="w", pady=2)
    ttk.Entry(form_card, textvariable=origin_var, font=("Segoe UI", 10)).grid(row=0, column=1, columnspan=2, sticky="ew", padx=(8, 0), pady=2)

    tk.Label(form_card, text="Tài khoản Windows của trẻ:", bg=SURFACE, fg=INK, font=("Segoe UI", 10)).grid(row=1, column=0, sticky="w", pady=2)
    child_combo = ttk.Combobox(form_card, textvariable=child_var, font=("Segoe UI", 10))
    child_combo.grid(row=1, column=1, sticky="ew", padx=(8, 6), pady=2)
    btn_new_account = ttk.Button(form_card, text="Tạo tài khoản...", style="Compact.TButton")
    btn_new_account.grid(row=1, column=2, pady=2)

    tk.Label(
        form_card,
        text="Tài khoản trẻ dùng để đăng nhập Windows (tài khoản thường, khác với tên hồ sơ tạo trên Web).",
        bg=SURFACE, fg=MUTED, font=("Segoe UI", 8), anchor="w",
    ).grid(row=2, column=0, columnspan=3, sticky="w", pady=(0, 2))
    ttk.Checkbutton(form_card, text="Bật lọc web (DNS) cho máy này – khuyến nghị", variable=dns_enable_var,
                    style="Form.TCheckbutton").grid(row=3, column=0, columnspan=3, sticky="w", pady=(2, 0))

    ca_lbl = tk.Label(form_card, text="Chứng chỉ CA (.pem):", bg=SURFACE, fg=INK, font=("Segoe UI", 10))
    ca_entry = ttk.Entry(form_card, textvariable=ca_var, font=("Segoe UI", 10))
    ca_btn = ttk.Button(form_card, text="Chọn tệp...", style="Compact.TButton",
                        command=lambda: _browse_file(ca_var, [("PEM/CRT", "*.pem *.crt *.cer")]))

    # 2. Checklist các bước
    steps_card = tk.LabelFrame(main_area, text=" Các bước cài đặt ", bg=SURFACE, fg=HEADER,
                               font=("Segoe UI", 10, "bold"), padx=12, pady=4)
    steps_card.pack(fill="x", pady=(0, 5))
    steps_card.columnconfigure(2, weight=1)
    step_widgets: dict = {}
    for index, (key, title) in enumerate(INSTALL_STEPS):
        icon = tk.Label(steps_card, text="○", width=2, bg=SURFACE, fg=MUTED, font=("Segoe UI", 11, "bold"))
        icon.grid(row=index, column=0, sticky="w")
        tk.Label(steps_card, text=title, bg=SURFACE, fg=INK, font=("Segoe UI", 10), anchor="w").grid(
            row=index, column=1, sticky="w", padx=(2, 10))
        detail = tk.Label(steps_card, text="", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9), anchor="w")
        detail.grid(row=index, column=2, sticky="ew")
        step_widgets[key] = (icon, detail)

    def set_step(key: str, status: str, detail: str = ""):
        if state["closing"]:
            return
        icon, label = step_widgets[key]
        symbol, color = STEP_LOOK[status]
        icon.configure(text=symbol, fg=color)
        label.configure(text=detail, fg=FAIL_FG if status == "fail" else MUTED)

    status_lbl = tk.Label(main_area, textvariable=status_var, bg=CANVAS, fg=INK, font=("Segoe UI", 10, "bold"),
                          anchor="w", justify="left", wraplength=620)
    status_lbl.pack(fill="x", pady=(0, 4))

    # 3. Nút hành động
    act_row = tk.Frame(main_area, bg=CANVAS)
    act_row.pack(fill="x", pady=(0, 6))
    btn_install = ttk.Button(act_row, text="Cài đặt", style="Primary.TButton")
    btn_install.pack(side="left", padx=(0, 8))
    btn_check = ttk.Button(act_row, text="Kiểm tra kết nối", style="Action.TButton")
    btn_check.pack(side="left", padx=(0, 8))
    btn_remove = ttk.Button(act_row, text="Gỡ cài đặt", style="Action.TButton", state="disabled")
    btn_remove.pack(side="left")

    # 4. Thanh đáy: trạng thái dịch vụ + nhật ký + nâng cao
    bottom_bar = tk.Frame(main_area, bg=LAVENDER, padx=12, pady=7)
    bottom_bar.pack(fill="x", pady=(0, 4))
    tk.Label(bottom_bar, textvariable=svc_summary_var, bg=LAVENDER, fg=INK,
             font=("Segoe UI", 9, "bold"), anchor="w").pack(side="left", fill="x", expand=True)
    btn_adv = ttk.Button(bottom_bar, text="Nâng cao...", style="Compact.TButton")
    btn_adv.pack(side="right", padx=(6, 0))
    btn_toggle_log = ttk.Button(bottom_bar, text="Xem nhật ký", style="Compact.TButton")
    btn_toggle_log.pack(side="right")

    log_box = tk.LabelFrame(main_area, text=" Nhật ký cài đặt ", bg=SURFACE, fg=HEADER,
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
            root.update_idletasks()
            wanted = min(root.winfo_reqheight() + 40, root.winfo_screenheight() - 80)
            if root.winfo_height() < wanted:
                root.geometry(f"{max(root.winfo_width(), 660)}x{wanted}")
        else:
            log_box.pack_forget()
            btn_toggle_log.configure(text="Xem nhật ký")
            root.geometry("")  # back to the natural size of the content

    def log(message: str):
        if state["closing"]:
            return
        log_text.configure(state="normal")
        log_text.insert("end", message.rstrip() + "\n")
        log_text.see("end")
        log_text.configure(state="disabled")

    def post(fn, *args):
        """Đưa thao tác giao diện từ luồng nền về luồng Tk."""
        if state["closing"]:
            return
        try:
            root.after(0, lambda: fn(*args))
        except (RuntimeError, tk.TclError):
            pass

    def ui(fn):
        """Chạy `fn` (ví dụ hộp thoại hỏi ý kiến) trên luồng Tk và chờ kết quả từ luồng cài đặt."""
        box: dict = {}
        done = Event()

        def run():
            try:
                box["value"] = fn()
            except Exception as exc:  # trả lỗi về luồng cài đặt
                box["error"] = exc
            finally:
                done.set()

        if state["closing"]:
            return None
        try:
            root.after(0, run)
        except (RuntimeError, tk.TclError):
            return None
        done.wait()
        if "error" in box:
            raise box["error"]
        return box.get("value")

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
            ca_lbl.grid(row=4, column=0, sticky="w", pady=3)
            ca_entry.grid(row=4, column=1, sticky="ew", padx=(8, 6), pady=3)
            ca_btn.grid(row=4, column=2, pady=3)

    def _account_known(name: str) -> bool:
        return name.strip().lower() in {user.lower() for user in state["users"]}

    def refresh_environment():
        if state["closing"]:
            return
        svc = inspect_agent_status()
        installed = bool(svc["install_exists"] or svc["service_state"] != "Chưa cài đặt")
        state["service_installed"] = installed
        if not state["busy"]:
            btn_remove.configure(state="normal" if installed else "disabled")
        svc_line = f"Dịch vụ OpenGuard Kids: {svc['service_state']}"
        if svc["service_account"]:
            svc_line += f" ({svc['service_account']})"
        svc_summary_var.set(svc_line)

        pythons = find_all_users_pythons()
        state["py_paths"] = [item["path"] for item in pythons]
        if state["py_paths"] and not python_var.get().strip():
            python_var.set(state["py_paths"][0])
        uv_found = find_uv_exe(pythons)
        if uv_found and not uv_var.get().strip():
            uv_var.set(str(uv_found))

        users = list_standard_user_accounts()
        state["users"] = users
        child_combo["values"] = users
        if users and not child_var.get().strip():
            child_var.set(users[0])

        adapters = list_active_network_adapters()
        state["adapters"] = adapters
        if adapters and not iface_var.get().strip():
            iface_var.set(adapters[0])

        _sync_ca_row()
        if state["busy"]:
            return
        if sys.platform == "win32" and not is_windows_64bit():
            set_step("admin", "fail", "Cần Windows 10/11 64-bit")
        elif admin_ok:
            set_step("admin", "ok", "Đang chạy với quyền Administrator")
        else:
            set_step("admin", "fail", "Chưa có quyền – bấm Cài đặt để xin quyền")
        if python_var.get().strip() and uv_var.get().strip():
            version = pythons[0]["version"] if pythons else "tùy chỉnh"
            set_step("python", "ok", f"Python {version} · uv sẵn sàng")
        else:
            set_step("python", "pending", "Chưa có – sẽ tự tải và cài khi bấm Cài đặt")
        update_account_step()
        set_step("server", "pending", "Sẽ kiểm tra khi cài đặt")
        if svc["service_state"] == "Running":
            set_step("service", "ok", "Đã cài và đang chạy")
        elif svc["service_state"] != "Chưa cài đặt":
            set_step("service", "pending", f"Đã cài nhưng đang ở trạng thái {svc['service_state']}")
        elif svc["install_exists"] or svc["data_exists"]:
            set_step("service", "pending", "Còn sót bản cài hỏng – sẽ dọn khi cài lại")
        else:
            set_step("service", "pending", "Chưa cài")
        update_dns_step()

    def update_account_step(*_):
        if state["busy"] or state["closing"]:
            return
        name = child_var.get().strip()
        if not name:
            set_step("account", "pending", "Chọn tài khoản hoặc bấm Tạo tài khoản...")
        elif _account_known(name):
            set_step("account", "ok", name)
        else:
            set_step("account", "pending", f"Chưa thấy '{name}' – sẽ hỏi tạo mới khi cài")

    def update_dns_step(*_):
        if state["busy"] or state["closing"]:
            return
        if dns_filter_enabled():
            set_step("dns", "ok", "Đã bật")
        elif not dns_enable_var.get():
            set_step("dns", "skip", "Bỏ qua (có thể bật sau trong Nâng cao)")
        else:
            set_step("dns", "pending", "Sẽ bật sau khi cài dịch vụ")

    child_var.trace_add("write", update_account_step)
    dns_enable_var.trace_add("write", update_dns_step)

    def ask_new_account(initial: str = ""):
        """Hộp thoại nhập tên + mật khẩu cho tài khoản Windows mới của trẻ. Trả về (tên, mật khẩu) hoặc None."""
        dialog = tk.Toplevel(root)
        dialog.title("Tạo tài khoản Windows cho trẻ")
        dialog.configure(background=SURFACE, padx=16, pady=12)
        dialog.transient(root)
        dialog.resizable(False, False)
        name_var = tk.StringVar(value=initial)
        pass_var = tk.StringVar()
        confirm_var = tk.StringVar()
        result: dict = {}
        tk.Label(dialog, text="Tài khoản thường (không phải Administrator) để trẻ đăng nhập Windows.",
                 bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 8))
        for row, (label, var, secret) in enumerate((("Tên đăng nhập:", name_var, False),
                                                   ("Mật khẩu:", pass_var, True),
                                                   ("Nhập lại mật khẩu:", confirm_var, True)), start=1):
            tk.Label(dialog, text=label, bg=SURFACE, fg=INK, font=("Segoe UI", 10)).grid(row=row, column=0, sticky="w", pady=3)
            entry = ttk.Entry(dialog, textvariable=var, width=28, show="•" if secret else "")
            entry.grid(row=row, column=1, sticky="ew", padx=(8, 0), pady=3)
            if row == 1:
                entry.focus_set()

        def submit():
            try:
                name = validate_windows_account_name(name_var.get())
            except ValueError as exc:
                messagebox.showerror("Tạo tài khoản", str(exc), parent=dialog)
                return
            if not pass_var.get():
                messagebox.showerror("Tạo tài khoản", "Hãy đặt mật khẩu cho tài khoản của trẻ.", parent=dialog)
                return
            if pass_var.get() != confirm_var.get():
                messagebox.showerror("Tạo tài khoản", "Hai lần nhập mật khẩu không khớp.", parent=dialog)
                return
            result["value"] = (name, pass_var.get())
            dialog.destroy()

        buttons = tk.Frame(dialog, bg=SURFACE)
        buttons.grid(row=4, column=0, columnspan=2, sticky="e", pady=(10, 0))
        ttk.Button(buttons, text="Tạo tài khoản", style="Action.TButton", command=submit).pack(side="left", padx=(0, 6))
        ttk.Button(buttons, text="Hủy", style="Action.TButton", command=dialog.destroy).pack(side="left")
        dialog.bind("<Return>", lambda _event: submit())
        dialog.bind("<Escape>", lambda _event: dialog.destroy())
        dialog.grab_set()
        root.wait_window(dialog)
        return result.get("value")

    def create_account_now(initial: str = "") -> str | None:
        """Hỏi thông tin rồi tạo tài khoản (chạy trên luồng Tk). Trả về tên tài khoản đã tạo."""
        answer = ask_new_account(initial)
        if not answer:
            return None
        name, password = answer
        root.configure(cursor="watch")
        root.update_idletasks()
        try:
            code, out = create_child_account(name, password)
        finally:
            root.configure(cursor="")
        if out:
            log(out)
        if code != 0:
            if "already exists" in out:
                messagebox.showerror("Tạo tài khoản", f"Tài khoản '{name}' đã có trên máy này.", parent=root)
            else:
                set_log_visible(True)
                messagebox.showerror("Tạo tài khoản", "Không tạo được tài khoản.\n\n" + friendly_error(out), parent=root)
            return None
        state["users"] = list_standard_user_accounts()
        child_combo["values"] = state["users"]
        child_var.set(name)
        return name

    def on_new_account():
        if not _require_admin_prompt():
            return
        if create_account_now():
            status_var.set(f"Đã tạo tài khoản '{child_var.get()}'. Bấm Cài đặt để tiếp tục.")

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
                    log(f"[LỖI] {title} thất bại (mã thoát {code}).")
                    messagebox.showerror("OpenGuard Kids", f"{title} thất bại.\n\n{friendly_error(out)}", parent=root)
                refresh_environment()
            root.after(0, done)

        Thread(target=worker, daemon=True).start()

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

    def _require_admin_prompt() -> bool:
        if admin_ok:
            return True
        if messagebox.askyesno(
            "OpenGuard Kids",
            "Thao tác này cần quyền Administrator.\nMở lại trình cài đặt với quyền Administrator (UAC)?",
            parent=root,
        ):
            on_elevate()
        return False

    def on_check_server():
        try:
            ca_path = Path(ca_var.get().strip()) if ca_var.get().strip() else None
            pins = _collect_pins()
            origin = validate_origin(origin_var.get())
            validate_pins(pins)
        except ValueError as exc:
            messagebox.showerror("OpenGuard Kids", f"{exc}\n(Có thể chọn chứng chỉ hoặc nhập SPKI Pin trong 'Nâng cao...')", parent=root)
            return
        set_step("server", "running", "Đang kiểm tra...")
        log(f"\n> Đang kiểm tra kết nối TLS + SPKI pin tới {origin} ...")

        def worker():
            res = check_server_connection(origin, pins, ca_path)

            def done():
                if state["closing"]:
                    return
                log(res["message"])
                set_step("server", "ok" if res["ok"] else "fail", "Kết nối tốt" if res["ok"] else "Không kết nối được")
                if res["ok"]:
                    messagebox.showinfo("OpenGuard Kids", res["message"], parent=root)
                else:
                    set_log_visible(True)
                    messagebox.showwarning("OpenGuard Kids", res["message"] + SERVER_HINT, parent=root)
            root.after(0, done)

        Thread(target=worker, daemon=True).start()

    SERVER_HINT = ("\n\nKiểm tra: Máy Mẹ đang chạy run_app.bat --lan, hai máy cùng mạng, "
                   "và tường lửa trên Máy Mẹ cho phép cổng 8443.")

    def set_busy(busy: bool):
        state["busy"] = busy
        for button in (btn_install, btn_check, btn_new_account, btn_adv):
            button.configure(state="disabled" if busy else "normal")
        btn_remove.configure(state="disabled" if busy or not state["service_installed"] else "normal")
        child_combo.configure(state="disabled" if busy else "normal")
        root.configure(cursor="watch" if busy else "")

    def on_install():
        if state["busy"]:
            return
        if not _require_admin_prompt():
            return
        try:
            origin = validate_origin(origin_var.get())
            pins = validate_pins(_collect_pins())
        except ValueError as exc:
            messagebox.showerror("OpenGuard Kids", f"{exc}\n\nGói cài đặt thiếu child-setup.json? Hãy nhập SPKI Pin trong 'Nâng cao...'.", parent=root)
            return
        account = child_var.get().strip()
        if not account:
            if not state["users"] and messagebox.askyesno(
                "Tài khoản của trẻ",
                "Máy chưa có tài khoản Windows thường nào cho trẻ.\nTạo tài khoản mới ngay bây giờ?",
                parent=root,
            ):
                account = create_account_now() or ""
            if not account:
                messagebox.showinfo("OpenGuard Kids", "Hãy chọn tài khoản Windows của trẻ, hoặc bấm 'Tạo tài khoản...'.", parent=root)
                return
        ca_text = ca_var.get().strip()
        params = {
            "origin": origin, "pins": pins, "account": account,
            "ca": Path(ca_text) if ca_text else None,
            "dns": dns_enable_var.get(), "manage_doh": manage_doh_var.get(),
            "iface": iface_var.get().strip(), "upstream": upstream_var.get().strip(),
            "python": python_var.get().strip(), "uv": uv_var.get().strip(),
        }
        set_busy(True)
        status_var.set("Đang cài đặt... Đừng tắt cửa sổ này.")
        log("\n=== Bắt đầu cài đặt ===")
        for key, _ in INSTALL_STEPS:
            set_step(key, "pending", "")
        set_step("admin", "ok", "Đang chạy với quyền Administrator")
        Thread(target=install_worker, args=(params,), daemon=True).start()

    def install_worker(p: dict):
        current = {"step": "python"}

        def begin(key: str, detail: str):
            current["step"] = key
            post(set_step, key, "running", detail)
            post(log, f"\n> {dict(INSTALL_STEPS)[key]}: {detail}")

        def finish_ok(key: str, detail: str):
            post(set_step, key, "ok", detail)
            post(log, f"[OK] {dict(INSTALL_STEPS)[key]}: {detail}")

        def fail(message: str, short: str = "Lỗi – xem thông báo"):
            post(set_step, current["step"], "fail", short)
            post(status_var.set, "Cài đặt chưa xong. Sửa lỗi theo hướng dẫn rồi bấm Cài đặt lại.")
            post(log, "[LỖI] " + message.replace("\n", " "))

            def show():
                set_log_visible(True)
                messagebox.showerror("OpenGuard Kids – " + dict(INSTALL_STEPS)[current["step"]], message, parent=root)
            ui(show)

        def stream(line: str):
            post(log, line)

        try:
            # Python và uv
            begin("python", "Đang kiểm tra...")
            py, uv = p["python"], p["uv"]
            if not (py and Path(py).is_file() and uv and Path(uv).is_file()):
                pythons = find_all_users_pythons()
                py = pythons[0]["path"] if pythons else ""
                found_uv = find_uv_exe(pythons) if pythons else None
                uv = str(found_uv) if found_uv else ""
            if not py or not uv:
                agreed = ui(lambda: messagebox.askyesno(
                    "Chuẩn bị máy",
                    "Máy chưa có Python 3.11+ cho mọi người dùng (kèm Tcl/Tk) hoặc uv.\n\n"
                    "Tự tải bản cài Python chính thức từ python.org (khoảng 30 MB, đã kiểm tra chữ ký) "
                    "và cài uv bây giờ? Cần kết nối Internet, mất vài phút.",
                    parent=root,
                ))
                if not agreed:
                    fail("Cần Python 3.11+ và uv để cài OpenGuard Kids.", "Bị hủy")
                    return
                begin("python", "Đang tải và cài Python/uv (vài phút)...")
                code, out = run_ps_streaming(build_prereq_ps_script(), stream)
                if code != 0:
                    fail("Không chuẩn bị được Python/uv.\n\n" + friendly_error(out))
                    return
                py, uv = parse_prereq_output(out)
                post(python_var.set, py)
                post(uv_var.set, uv)
            probe = probe_python_executable(Path(py)) or {}
            finish_ok("python", f"Python {probe.get('version', '?')} · uv sẵn sàng")

            # Tài khoản của trẻ
            account = p["account"]
            begin("account", account)
            kind = local_account_status(account)
            if kind == "missing":
                created = ui(lambda: create_account_now(account) if messagebox.askyesno(
                    "Tài khoản của trẻ",
                    f"Máy chưa có tài khoản Windows '{account}'.\nTạo tài khoản thường mới với tên này?",
                    parent=root,
                ) else None)
                if not created:
                    fail(f"Chưa có tài khoản Windows '{account}'. Hãy chọn tài khoản khác hoặc tạo mới.", "Chưa có tài khoản")
                    return
                account = created
            elif kind == "admin":
                fail(f"'{account}' là tài khoản Administrator. Trẻ cần dùng tài khoản thường để được bảo vệ – "
                     "hãy chọn tài khoản khác hoặc bấm 'Tạo tài khoản...'.", "Là Administrator")
                return
            finish_ok("account", account)

            # Kết nối Máy Mẹ
            begin("server", p["origin"])
            res = check_server_connection(p["origin"], p["pins"], p["ca"])
            post(log, res["message"])
            if not res["ok"]:
                fail(res["message"] + SERVER_HINT, "Không kết nối được")
                return
            finish_ok("server", "Kết nối tốt")

            # Dịch vụ OpenGuard Kids
            begin("service", "Đang kiểm tra...")
            svc = inspect_agent_status()
            if svc["service_state"] != "Chưa cài đặt":
                finish_ok("service", f"Đã cài sẵn ({svc['service_state']})")
            else:
                if svc["install_exists"] or svc["data_exists"]:
                    agreed = ui(lambda: messagebox.askyesno(
                        "Dọn bản cài cũ",
                        "Còn sót thư mục OpenGuard Kids từ lần cài trước nhưng dịch vụ không còn.\n"
                        "Dọn các thư mục này rồi cài lại?",
                        parent=root,
                    ))
                    if not agreed:
                        fail("Cần dọn bản cài cũ trước khi cài lại.", "Bị hủy")
                        return
                    begin("service", "Đang dọn bản cài cũ...")
                    code, out = run_ps_streaming(build_cleanup_ps_script(), stream)
                    if code != 0:
                        fail("Không dọn được bản cài cũ.\n\n" + friendly_error(out))
                        return
                begin("service", "Đang cài (tải thư viện có thể mất vài phút)...")
                cfg = validate_install_config(origin=p["origin"], pins=p["pins"], child_account=account,
                                              python_exe=py, uv_exe=uv, ca_pem=p["ca"])
                code, out = run_ps_streaming(build_install_ps_script(
                    action="Install", origin=cfg.origin, pins=cfg.pins, child_account=cfg.child_account,
                    ca_pem=cfg.ca_pem, python_exe=cfg.python_exe, uv_exe=cfg.uv_exe, apply=True), stream)
                if code != 0:
                    fail("Cài dịch vụ không thành công.\n\n" + friendly_error(out))
                    return
                code, out = run_ps_streaming(build_test_ps_script(stage="CheckService"), stream)
                if code != 0:
                    fail("Dịch vụ đã cài nhưng chưa chạy.\n\n" + friendly_error(out))
                    return
                finish_ok("service", "Đã cài và đang chạy")

            # Lọc web
            if not p["dns"]:
                post(set_step, "dns", "skip", "Bỏ qua (có thể bật sau trong Nâng cao)")
            elif dns_filter_enabled():
                finish_ok("dns", "Đã bật sẵn")
            else:
                begin("dns", "Đang chọn card mạng...")
                plan = detect_dns_plan()
                iface = plan.get("adapter") or p["iface"]
                upstream = plan.get("upstream") or p["upstream"]
                if not iface or not upstream:
                    fail("Chưa bật được lọc web: " + plan.get("message", "thiếu card mạng hoặc DNS gốc.")
                         + "\n\nDịch vụ đã cài xong. Có thể bật lọc web sau trong 'Nâng cao...'.", "Chưa bật")
                    return
                begin("dns", f"Card {iface} · DNS gốc {upstream}")
                code, out = run_ps_streaming(build_f2_network_ps_script(
                    action="Enable", interface_alias=iface, upstream=upstream,
                    manage_browser_dns=p["manage_doh"], apply=True), stream)
                if code != 0:
                    fail("Chưa bật được lọc web.\n\n" + friendly_error(out)
                         + "\n\nDịch vụ đã cài xong. Có thể bật lọc web sau trong 'Nâng cao...'.", "Chưa bật")
                    return
                finish_ok("dns", f"Card {iface} · DNS gốc {upstream}")

            post(status_var.set, f"✓ Cài đặt xong! Đăng nhập tài khoản '{account}' để ghép đôi với Máy Mẹ.")
            post(log, "\n" + pairing_instructions(account))
            ui(lambda: messagebox.showinfo("Cài đặt xong", pairing_instructions(account), parent=root))
        except Exception as exc:  # lỗi bất ngờ vẫn phải hiện ra cho người dùng
            fail(f"Lỗi không mong muốn: {exc}")
        finally:
            post(set_busy, False)
            post(refresh_environment)

    def on_remove():
        if not _require_admin_prompt():
            return
        choice = messagebox.askyesnocancel(
            "Gỡ cài đặt OpenGuard Kids",
            "Chọn cách gỡ cài đặt:\n\n"
            "- YES: Gỡ chuẩn, cần phụ huynh xác nhận trên máy chủ.\n"
            "- NO: Gỡ khẩn cấp khi mất mạng (-OfflineAdminRecovery).\n"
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
        log(f"\n> Đang mở PowerShell để gỡ cài đặt (offline={offline})...")
        run_ps_interactive_console(script, cwd=ROOT, new_window=True)

    def on_open_advanced():
        existing = state.get("adv_win")
        if existing is not None and existing.winfo_exists():
            existing.lift()
            existing.focus_force()
            return

        adv = tk.Toplevel(root)
        adv.title("OpenGuard Kids – Tùy Chọn Kỹ Thuật & Nâng Cao")
        adv.geometry("700x560")
        adv.minsize(620, 480)
        adv.configure(background=CANVAS)
        adv.transient(root)
        state["adv_win"] = adv
        if not upstream_var.get().strip():
            plan = detect_dns_plan()
            if plan.get("upstream"):
                upstream_var.set(plan["upstream"])
            if plan.get("adapter"):
                iface_var.set(plan["adapter"])

        # 1. Đường dẫn môi trường & Trust
        cfg_card = tk.LabelFrame(adv, text=" Đường dẫn Python / uv & Tin cậy TLS/SPKI ", bg=SURFACE, fg=HEADER,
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

        # 2. Xem trước, Cập nhật Trust & Kiểm tra
        diag_card = tk.LabelFrame(adv, text=" Kiểm tra kỹ thuật & Cập nhật Pin/CA ", bg=SURFACE, fg=HEADER,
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

        # 3. Đóng gói, Tiện ích Giờ học & DNS Lab F2
        extra_card = tk.LabelFrame(adv, text=" Xuất gói, Tiện ích Giờ học & DNS Lab F2 ", bg=SURFACE, fg=HEADER,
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
                "Chrome/Edge -> chrome://extensions -> bật Chế độ nhà phát triển -> Tải tiện ích đã giải nén."
            )
            set_log_visible(True)
            log("\n" + msg)
            messagebox.showinfo("Tiện ích Giờ học", msg, parent=adv)

        def do_dns_enable():
            if not _require_admin_prompt():
                return
            try:
                script = build_f2_network_ps_script(
                    action="Enable", interface_alias=iface_var.get(), upstream=upstream_var.get(),
                    manage_browser_dns=manage_doh_var.get(), apply=True,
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
        ttk.Button(ex_r1, text="Chép đường dẫn Tiện ích Giờ học", style="Compact.TButton", command=do_copy_ext).pack(side="left", padx=(0, 6))
        ttk.Button(ex_r1, text="Khôi phục DNS gốc", style="Compact.TButton", command=do_dns_restore).pack(side="left")

        dns_r = tk.Frame(extra_card, bg=SURFACE)
        dns_r.pack(fill="x", pady=(6, 0))
        tk.Label(dns_r, text="Card mạng:", bg=SURFACE, fg=INK).pack(side="left")
        ttk.Combobox(dns_r, textvariable=iface_var, values=state["adapters"], width=15).pack(side="left", padx=4)
        tk.Label(dns_r, text="Upstream:", bg=SURFACE, fg=INK).pack(side="left")
        ttk.Entry(dns_r, textvariable=upstream_var, width=12).pack(side="left", padx=4)
        ttk.Checkbutton(dns_r, text="Tắt DoH", variable=manage_doh_var).pack(side="left", padx=4)
        ttk.Button(dns_r, text="Bật DNS Lab", style="Compact.TButton", command=do_dns_enable).pack(side="left", padx=4)

    def on_close():
        state["closing"] = True
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_close)

    btn_install.configure(command=on_install)
    btn_check.configure(command=on_check_server)
    btn_remove.configure(command=on_remove)
    btn_new_account.configure(command=on_new_account)
    btn_toggle_log.configure(command=lambda: set_log_visible(not state["log_visible"]))
    btn_adv.configure(command=on_open_advanced)

    refresh_environment()
    log(pairing_instructions(child_var.get() or "<tai_khoan_tre>"))
    root.mainloop()
    return 0


# ---------------------------------------------------------------------------
# Menu CLI tương tác (--cli) & các lệnh dòng lệnh
# ---------------------------------------------------------------------------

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
        print("7. Hiển thị hướng dẫn ghép đôi & Tiện ích Giờ học")
        print("0. Thoát")
        choice = input("\nChọn chức năng (0-7): ").strip()

        if choice == "0":
            return 0
        if choice == "1":
            default_cert = defaults.get("cert_pem") or ("data/lab-cert.pem" if (ROOT / "data" / "lab-cert.pem").is_file() else "lab-cert.pem")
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
            print(f"\nĐường dẫn Tiện ích Giờ học: {study_extension_path()}")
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
    p_inst.add_argument("--apply", action="store_true")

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
            return vcode
        return code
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
