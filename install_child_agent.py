"""Trình cài đặt và quản lý OpenGuard Kids Agent dành riêng cho máy của trẻ (Windows 10/11 x64)."""
from __future__ import annotations

import argparse
import base64
import ctypes
from dataclasses import dataclass
import hashlib
import hmac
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
from threading import Thread
from urllib.parse import urlsplit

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

BUNDLE_ROOT_FILES = (
    "pyproject.toml",
    "uv.lock",
    "agent_bootstrap.py",
    "install_child_agent.py",
    "install_child_agent.bat",
)
BUNDLE_SCRIPTS = (
    "Install-WindowsAgent.ps1",
    "Test-WindowsAgentVm.ps1",
    "Set-F2LabNetwork.ps1",
)
FORBIDDEN_BUNDLE_NAMES = frozenset({"lab.key", "demo-master.key", "demo.sqlite3"})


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


def run_ps_encoded(
    script: str,
    *,
    cwd: Path = ROOT,
    timeout: int | None = None,
) -> tuple[int, str]:
    """Chạy PowerShell không tương tác với -EncodedCommand và trả về (exit_code, output)."""
    ps = _powershell_exe()
    full_script = f"$ErrorActionPreference = 'Stop'; Set-Location -LiteralPath {quote_ps_literal(cwd)}; {script}"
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
    combined = "\n".join(part.strip() for part in (completed.stdout, completed.stderr) if part and part.strip())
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
    code, out = run_ps_encoded(ps_script, timeout=10)
    if code != 0 or not out:
        return []
    return [line.strip() for line in out.splitlines() if line.strip()]


def list_active_network_adapters() -> list[str]:
    """Liệt kê tên card mạng đang Up để gợi ý cho Set-F2LabNetwork.ps1."""
    if sys.platform != "win32":
        return []
    code, out = run_ps_encoded(
        "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Select-Object -ExpandProperty Name",
        timeout=10,
    )
    if code != 0 or not out:
        return []
    return [line.strip() for line in out.splitlines() if line.strip()]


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
        )
        if code == 0 and out:
            parts = out.splitlines()[-1].split("|")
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

    if not defaults["ca_pem"] and (root / "lab-ca.pem").is_file():
        defaults["ca_pem"] = str(root / "lab-ca.pem")
    if (root / "lab-cert.pem").is_file():
        defaults["cert_pem"] = str(root / "lab-cert.pem")
        if not defaults["pins"]:
            try:
                defaults["pins"] = [spki_pin_from_cert_file(root / "lab-cert.pem")]
            except ValueError:
                pass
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
# Giao diện đồ họa Tkinter (mặc định khi nhấp đúp install_child_agent.bat)
# ---------------------------------------------------------------------------

def launch_gui(initial_args: argparse.Namespace | None = None) -> int:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    CANVAS, SURFACE, INK, MUTED = "#f8f9fc", "#ffffff", "#293042", "#5f687a"
    HEADER, LAVENDER, WARN_BG, OK_BG = "#3c344f", "#eceaf5", "#fff3dc", "#e8f6ee"

    root = tk.Tk()
    root.title("OpenGuard Kids – Trình Cài Đặt Máy Trẻ")
    root.geometry("820x780")
    root.minsize(680, 620)
    root.configure(background=CANVAS)

    style = ttk.Style(root)
    style.configure("Primary.TButton", font=("Segoe UI", 10, "bold"), padding=(12, 7))
    style.configure("Action.TButton", font=("Segoe UI", 10), padding=(10, 6))

    # Scrollable container so all controls remain accessible on smaller screens
    outer = tk.Frame(root, bg=CANVAS)
    outer.pack(fill="both", expand=True)
    canvas = tk.Canvas(outer, bg=CANVAS, highlightthickness=0)
    vscroll = ttk.Scrollbar(outer, orient="vertical", command=canvas.yview)
    canvas.configure(yscrollcommand=vscroll.set)
    vscroll.pack(side="right", fill="y")
    canvas.pack(side="left", fill="both", expand=True)
    body = tk.Frame(canvas, bg=CANVAS)
    win_id = canvas.create_window(0, 0, window=body, anchor="nw")
    canvas.bind("<Configure>", lambda e: canvas.itemconfigure(win_id, width=e.width))
    body.bind("<Configure>", lambda _: canvas.configure(scrollregion=canvas.bbox("all")))
    root.bind("<MouseWheel>", lambda e: canvas.yview_scroll(-(e.delta // 120), "units"))

    # Header
    hdr = tk.Frame(body, bg=HEADER, padx=16, pady=12)
    hdr.pack(fill="x", padx=12, pady=(12, 6))
    tk.Label(hdr, text="OpenGuard Kids – Cài Đặt Trên Máy Của Trẻ", bg=HEADER, fg=SURFACE,
             font=("Segoe UI", 15, "bold"), anchor="w").pack(fill="x")
    tk.Label(hdr, text="Cài Windows Service minh bạch (LocalSystem), khay hệ thống (Standard User) và kiểm tra kết nối tới Server",
             bg=HEADER, fg=LAVENDER, font=("Segoe UI", 10), anchor="w").pack(fill="x", pady=(2, 0))

    defaults = detect_local_defaults(ROOT)
    initial_pins = getattr(initial_args, "pin", None) or defaults["pins"]
    origin_var = tk.StringVar(value=(getattr(initial_args, "origin", None) or defaults["origin"] or "https://ogk-lab.local:8443"))
    pin1_var = tk.StringVar(value=(initial_pins[0] if len(initial_pins) >= 1 else ""))
    pin2_var = tk.StringVar(value=(initial_pins[1] if len(initial_pins) >= 2 else ""))
    ca_var = tk.StringVar(value=getattr(initial_args, "ca", None) or defaults["ca_pem"])
    child_var = tk.StringVar(value=getattr(initial_args, "child_account", None) or "")
    python_var = tk.StringVar(value=getattr(initial_args, "python_exe", None) or "")
    uv_var = tk.StringVar(value=getattr(initial_args, "uv_exe", None) or "")
    admin_status_var = tk.StringVar()
    svc_status_var = tk.StringVar()
    env_warn_var = tk.StringVar()

    # Status bar
    admin_ok = is_admin()
    status_box = tk.Frame(body, bg=OK_BG if admin_ok else WARN_BG, padx=14, pady=10, relief="groove", bd=1)
    status_box.pack(fill="x", padx=12, pady=6)
    status_top = tk.Frame(status_box, bg=status_box["bg"])
    status_top.pack(fill="x")
    tk.Label(status_top, textvariable=admin_status_var, bg=status_box["bg"], fg=INK,
             font=("Segoe UI", 10, "bold"), anchor="w").pack(side="left", fill="x", expand=True)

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
            root.destroy()
        else:
            messagebox.showerror("OpenGuard Kids", "Không thể yêu cầu quyền Administrator (UAC bị hủy hoặc lỗi hệ thống).", parent=root)

    if not admin_ok and sys.platform == "win32":
        ttk.Button(status_top, text="Mở lại với quyền Administrator", command=on_elevate).pack(side="right")

    tk.Label(status_box, textvariable=svc_status_var, bg=status_box["bg"], fg=INK,
             font=("Segoe UI", 10), anchor="w", justify="left").pack(fill="x", pady=(4, 0))
    warn_lbl = tk.Label(status_box, textvariable=env_warn_var, bg=status_box["bg"], fg="#8a3c00",
                        font=("Segoe UI", 10), anchor="w", justify="left", wraplength=760)
    warn_lbl.pack(fill="x", pady=(2, 0))

    def card(title: str) -> tk.Frame:
        frame = tk.LabelFrame(body, text=f" {title} ", bg=SURFACE, fg=HEADER,
                              font=("Segoe UI", 10, "bold"), padx=14, pady=10)
        frame.pack(fill="x", padx=12, pady=6)
        frame.columnconfigure(1, weight=1)
        return frame

    # Section 1: Environment
    env_card = card("1. Môi trường trên máy trẻ")
    tk.Label(env_card, text="Python x64 (Program Files):", bg=SURFACE, fg=INK).grid(row=0, column=0, sticky="w", pady=4)
    py_combo = ttk.Combobox(env_card, textvariable=python_var)
    py_combo.grid(row=0, column=1, sticky="ew", padx=6, pady=4)
    ttk.Button(env_card, text="Chọn...", command=lambda: _browse_file(python_var, [("Python", "python.exe")])).grid(row=0, column=2, pady=4)

    tk.Label(env_card, text="Đường dẫn uv.exe:", bg=SURFACE, fg=INK).grid(row=1, column=0, sticky="w", pady=4)
    ttk.Entry(env_card, textvariable=uv_var).grid(row=1, column=1, sticky="ew", padx=6, pady=4)
    uv_btns = tk.Frame(env_card, bg=SURFACE)
    uv_btns.grid(row=1, column=2, pady=4)
    ttk.Button(uv_btns, text="Chọn...", command=lambda: _browse_file(uv_var, [("uv.exe", "uv.exe")])).pack(side="left")

    tk.Label(env_card, text="Tài khoản trẻ (Standard User):", bg=SURFACE, fg=INK).grid(row=2, column=0, sticky="w", pady=4)
    child_combo = ttk.Combobox(env_card, textvariable=child_var)
    child_combo.grid(row=2, column=1, sticky="ew", padx=6, pady=4)
    env_actions = tk.Frame(env_card, bg=SURFACE)
    env_actions.grid(row=2, column=2, pady=4)

    # Section 2: Server & Trust
    srv_card = card("2. Kết nối & Tin cậy Server phụ huynh")
    tk.Label(srv_card, text="Origin (HTTPS):", bg=SURFACE, fg=INK).grid(row=0, column=0, sticky="w", pady=4)
    ttk.Entry(srv_card, textvariable=origin_var).grid(row=0, column=1, sticky="ew", padx=6, pady=4)
    tk.Label(srv_card, text="VD: https://ogk-lab.local:8443", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).grid(row=0, column=2, sticky="w")

    tk.Label(srv_card, text="Chứng chỉ CA (.pem):", bg=SURFACE, fg=INK).grid(row=1, column=0, sticky="w", pady=4)
    ttk.Entry(srv_card, textvariable=ca_var).grid(row=1, column=1, sticky="ew", padx=6, pady=4)
    ttk.Button(srv_card, text="Chọn tệp...", command=lambda: _browse_file(ca_var, [("PEM/CRT", "*.pem *.crt *.cer")])).grid(row=1, column=2, sticky="ew", pady=4)

    tk.Label(srv_card, text="SPKI Pin chính:", bg=SURFACE, fg=INK).grid(row=2, column=0, sticky="w", pady=4)
    ttk.Entry(srv_card, textvariable=pin1_var).grid(row=2, column=1, sticky="ew", padx=6, pady=4)
    ttk.Button(srv_card, text="Tính từ chứng chỉ...", command=lambda: on_pick_cert_for_pin()).grid(row=2, column=2, sticky="ew", pady=4)

    tk.Label(srv_card, text="SPKI Pin phụ (tùy chọn):", bg=SURFACE, fg=INK).grid(row=3, column=0, sticky="w", pady=4)
    ttk.Entry(srv_card, textvariable=pin2_var).grid(row=3, column=1, sticky="ew", padx=6, pady=4)
    ttk.Button(srv_card, text="Kiểm tra kết nối Server", command=lambda: on_check_server()).grid(row=3, column=2, sticky="ew", pady=4)

    # Section 3: Main Actions
    act_card = card("3. Cài đặt, kiểm tra và quản lý Agent")
    btn_row1 = tk.Frame(act_card, bg=SURFACE)
    btn_row1.grid(row=0, column=0, columnspan=3, sticky="ew", pady=3)
    btn_install = ttk.Button(btn_row1, text="Cài đặt Agent lên máy trẻ", style="Primary.TButton")
    btn_install.pack(side="left", padx=(0, 8))
    btn_plan = ttk.Button(btn_row1, text="Xem trước kế hoạch (Dry-run)", style="Action.TButton")
    btn_plan.pack(side="left", padx=(0, 8))
    btn_update_trust = ttk.Button(btn_row1, text="Cập nhật Pin / CA", style="Action.TButton")
    btn_update_trust.pack(side="left")

    btn_row2 = tk.Frame(act_card, bg=SURFACE)
    btn_row2.grid(row=1, column=0, columnspan=3, sticky="ew", pady=4)
    btn_chk_svc = ttk.Button(btn_row2, text="Kiểm tra Service (CheckService)", style="Action.TButton")
    btn_chk_svc.pack(side="left", padx=(0, 8))
    btn_chk_child = ttk.Button(btn_row2, text="Kiểm tra phiên trẻ (CheckChild)", style="Action.TButton")
    btn_chk_child.pack(side="left", padx=(0, 8))
    btn_remove = ttk.Button(btn_row2, text="Gỡ cài đặt (RemoveService)", style="Action.TButton")
    btn_remove.pack(side="left")

    # Section 4: Extra Tools (Bundle + Study Extension + F2 DNS)
    extra_card = card("4. Công cụ đóng gói, Tiện ích giờ học và Mạng lab F2")
    extra_row1 = tk.Frame(extra_card, bg=SURFACE)
    extra_row1.grid(row=0, column=0, columnspan=3, sticky="ew", pady=3)
    btn_bundle = ttk.Button(extra_row1, text="Tạo gói cài đặt sạch cho máy trẻ...", style="Action.TButton")
    btn_bundle.pack(side="left", padx=(0, 8))
    btn_ext = ttk.Button(extra_row1, text="Sao chép đường dẫn Tiện ích Giờ học", style="Action.TButton")
    btn_ext.pack(side="left", padx=(0, 8))
    btn_dns_restore = ttk.Button(extra_row1, text="Khôi phục DNS gốc (Restore)", style="Action.TButton")
    btn_dns_restore.pack(side="left")

    dns_row = tk.Frame(extra_card, bg=SURFACE)
    dns_row.grid(row=1, column=0, columnspan=3, sticky="ew", pady=(6, 2))
    iface_var = tk.StringVar()
    upstream_var = tk.StringVar(value="10.0.2.3")
    manage_doh_var = tk.BooleanVar(value=True)
    tk.Label(dns_row, text="DNS Lab F2 · Card mạng:", bg=SURFACE, fg=INK).pack(side="left")
    iface_combo = ttk.Combobox(dns_row, textvariable=iface_var, width=16)
    iface_combo.pack(side="left", padx=4)
    tk.Label(dns_row, text="Upstream IP:", bg=SURFACE, fg=INK).pack(side="left")
    ttk.Entry(dns_row, textvariable=upstream_var, width=14).pack(side="left", padx=4)
    ttk.Checkbutton(dns_row, text="Tắt DoH trình duyệt", variable=manage_doh_var).pack(side="left", padx=4)
    btn_dns_enable = ttk.Button(dns_row, text="Bật DNS Lab")
    btn_dns_enable.pack(side="left", padx=4)

    # Section 5: Log
    log_card = card("5. Nhật ký & Hướng dẫn ghép đôi")
    log_frame = tk.Frame(log_card, bg=SURFACE)
    log_frame.grid(row=0, column=0, columnspan=3, sticky="nsew")
    log_card.rowconfigure(0, weight=1)
    log_scroll = ttk.Scrollbar(log_frame, orient="vertical")
    log_text = tk.Text(log_frame, height=13, wrap="word", bg="#1f2430", fg="#e6edf3",
                       font=("Consolas", 10), yscrollcommand=log_scroll.set)
    log_scroll.config(command=log_text.yview)
    log_scroll.pack(side="right", fill="y")
    log_text.pack(fill="both", expand=True)
    log_text.configure(state="disabled")

    def log(message: str):
        log_text.configure(state="normal")
        log_text.insert("end", message.rstrip() + "\n")
        log_text.see("end")
        log_text.configure(state="disabled")

    def _browse_file(target_var: tk.StringVar, filetypes):
        chosen = filedialog.askopenfilename(parent=root, initialdir=str(ROOT), filetypes=filetypes)
        if chosen:
            target_var.set(chosen)

    def refresh_environment():
        admin_status_var.set(
            "Quyền hiện tại: Administrator (sẵn sàng cài đặt / gỡ dịch vụ)"
            if admin_ok
            else "Quyền hiện tại: Tài khoản thường (cần Administrator để cài đặt hoặc gỡ dịch vụ)"
        )
        svc = inspect_agent_status()
        svc_line = f"Service '{SERVICE_NAME}': {svc['service_state']}"
        if svc["service_account"]:
            svc_line += f" ({svc['service_account']})"
        svc_line += f"  |  Cài đặt: {'Có' if svc['install_exists'] else 'Chưa'}  |  Dữ liệu: {svc['data_note']}"
        svc_status_var.set(svc_line)

        pythons = find_all_users_pythons()
        py_paths = [item["path"] for item in pythons]
        py_combo["values"] = py_paths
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
        iface_combo["values"] = adapters
        if adapters and not iface_var.get().strip():
            iface_var.set(adapters[0])

        warnings = []
        if not is_windows_64bit():
            warnings.append("Yêu cầu Windows 10/11 64-bit.")
        if not pythons:
            warnings.append(
                "Chưa thấy Python x64 >= 3.11 (có Tcl/Tk) trong Program Files. "
                "Hãy cài Python chính thức và chọn 'Install Python for all users'."
            )
        if not uv_found and not uv_var.get().strip():
            warnings.append("Chưa thấy uv.exe. Bạn có thể bấm 'Cài uv' hoặc cài thủ công.")
        if not users:
            warnings.append("Chưa phát hiện tài khoản Standard User cục bộ nào cho trẻ (có thể tự nhập tên tài khoản nếu là domain user).")
        env_warn_var.set(" ".join(warnings))

    def on_install_uv():
        py_str = python_var.get().strip()
        if not py_str or not Path(py_str).is_file():
            messagebox.showerror("OpenGuard Kids", "Hãy chọn Python trong Program Files trước khi cài uv.", parent=root)
            return
        log(f"> Đang cài uv bằng {py_str} -m pip install uv ...")
        def worker():
            code, out = install_uv_with_python(Path(py_str))
            def done():
                if out:
                    log(out)
                if code == 0:
                    uv_found = find_uv_exe([{"path": py_str}])
                    if uv_found:
                        uv_var.set(str(uv_found))
                    log("[OK] Đã cài uv.")
                    refresh_environment()
                else:
                    messagebox.showerror("OpenGuard Kids", "Không cài được uv qua pip.", parent=root)
            root.after(0, done)
        Thread(target=worker, daemon=True).start()

    ttk.Button(uv_btns, text="Cài uv", command=on_install_uv).pack(side="left", padx=(4, 0))
    ttk.Button(env_actions, text="Quét lại", command=refresh_environment).pack(side="left")

    def on_pick_cert_for_pin():
        chosen = filedialog.askopenfilename(
            parent=root,
            initialdir=str(ROOT),
            title="Chọn chứng chỉ máy chủ (ví dụ lab-cert.pem)",
            filetypes=[("Chứng chỉ PEM/CRT/CER", "*.pem *.crt *.cer *.der"), ("Tất cả tệp", "*.*")],
        )
        if not chosen:
            return
        try:
            pin = spki_pin_from_cert_file(Path(chosen))
            pin1_var.set(pin)
            log(f"[OK] Đã tính SPKI pin từ {chosen}: {pin}")
        except Exception as exc:
            messagebox.showerror("OpenGuard Kids", f"Không đọc được SPKI pin: {exc}", parent=root)

    def _collect_pins() -> list[str]:
        return [p.strip() for p in (pin1_var.get(), pin2_var.get()) if p.strip()]

    def _run_ps_bg(title: str, script: str, on_success=None):
        log(f"\n=== {title} ===")
        def worker():
            code, out = run_ps_encoded(script, cwd=ROOT)
            def done():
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

    def on_check_server():
        try:
            ca_path = Path(ca_var.get().strip()) if ca_var.get().strip() else None
            pins = _collect_pins()
            origin = validate_origin(origin_var.get())
            validate_pins(pins)
        except ValueError as exc:
            messagebox.showerror("OpenGuard Kids", str(exc), parent=root)
            return
        log(f"\n> Đang kiểm tra kết nối TLS + SPKI pin tới {origin} ...")
        def worker():
            res = check_server_connection(origin, pins, ca_path)
            def done():
                log(res["message"])
                if res["ok"]:
                    messagebox.showinfo("OpenGuard Kids", res["message"], parent=root)
                else:
                    messagebox.showwarning("OpenGuard Kids", res["message"], parent=root)
            root.after(0, done)
        Thread(target=worker, daemon=True).start()

    def on_plan():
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
            messagebox.showerror("OpenGuard Kids", str(exc), parent=root)
            return
        script = build_install_ps_script(
            action="Install",
            origin=cfg.origin,
            pins=cfg.pins,
            child_account=cfg.child_account,
            ca_pem=cfg.ca_pem,
            python_exe=cfg.python_exe,
            uv_exe=cfg.uv_exe,
            apply=False,
        )
        log(f"Kế hoạch lệnh sẽ chạy (khi bấm Cài đặt):\n{script} -Apply")
        _run_ps_bg("Xem trước kế hoạch (Dry-run)", script)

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
            messagebox.showerror("OpenGuard Kids", str(exc), parent=root)
            return
        summary = (
            f"Xác nhận cài đặt OpenGuard Kids lên máy trẻ?\n\n"
            f"- Server Origin: {cfg.origin}\n"
            f"- Tài khoản trẻ: {cfg.child_account}\n"
            f"- SPKI Pin: {', '.join(cfg.pins)}\n"
            f"- CA PEM: {cfg.ca_pem or '(dùng kho chứng chỉ hệ thống)'}\n"
            f"- Python: {cfg.python_exe}\n"
            f"- uv: {cfg.uv_exe}\n\n"
            "Script sẽ cài dịch vụ OpenGuardKids (LocalSystem), đồng bộ thư viện từ uv.lock và khởi động dịch vụ."
        )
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
        def after_install():
            _run_ps_bg(
                "Kiểm tra Service sau cài đặt",
                build_test_ps_script(stage="CheckService"),
                on_success=lambda: log("\n" + pairing_instructions(cfg.child_account)),
            )
        _run_ps_bg("Cài đặt OpenGuard Kids Agent", script, on_success=after_install)

    def on_update_trust():
        if not _require_admin_prompt():
            return
        try:
            origin = validate_origin(origin_var.get())
            pins = validate_pins(_collect_pins())
            ca_path = Path(ca_var.get().strip()) if ca_var.get().strip() else None
            if ca_path is not None and not ca_path.is_file():
                raise ValueError(f"Không tìm thấy tệp CA: {ca_path}")
        except ValueError as exc:
            messagebox.showerror("OpenGuard Kids", str(exc), parent=root)
            return
        if not messagebox.askyesno("Xác nhận cập nhật Pin / CA", f"Cập nhật trust cho {origin} với pin:\n{', '.join(pins)}?", parent=root):
            return
        script = build_install_ps_script(action="UpdateTrust", origin=origin, pins=pins, ca_pem=ca_path, apply=True)
        _run_ps_bg("Cập nhật Trust (UpdateTrust)", script)

    def on_check_service():
        _run_ps_bg("Kiểm tra Service (CheckService)", build_test_ps_script(stage="CheckService"))

    def on_check_child():
        account = child_var.get().strip()
        if not account:
            messagebox.showerror("OpenGuard Kids", "Hãy nhập tên tài khoản trẻ (-ChildAccount).", parent=root)
            return
        _run_ps_bg("Kiểm tra phiên trẻ (CheckChild)", build_test_ps_script(stage="CheckChild", child_account=account))

    def on_remove():
        if not _require_admin_prompt():
            return
        choice = messagebox.askyesnocancel(
            "Gỡ cài đặt OpenGuard Kids",
            "Chọn phương thức gỡ cài đặt:\n\n"
            "- YES: Gỡ chuẩn có xác thực phụ huynh trên máy chủ (khuyên dùng; mở cửa sổ dòng lệnh để nhập tài khoản/mật khẩu/TOTP).\n"
            "- NO: Gỡ khẩn cấp ngoại tuyến (-OfflineAdminRecovery, khi server không liên lạc được).\n"
            "- CANCEL: Hủy.",
            parent=root,
        )
        if choice is None:
            return
        offline = not choice
        if offline and not messagebox.askyesno(
            "Cảnh báo gỡ ngoại tuyến",
            "Gỡ ngoại tuyến KHÔNG thu hồi thiết bị trên server. Sau khi có mạng, phụ huynh cần thu hồi thiết bị trong Dashboard.\nTiếp tục?",
            parent=root,
        ):
            return
        script = build_install_ps_script(action="RemoveService", offline_admin_recovery=offline, apply=True)
        log(f"\n> Đang mở cửa sổ PowerShell tương tác để gỡ cài đặt (offline={offline})...")
        run_ps_interactive_console(script, cwd=ROOT, new_window=True)

    def on_export_bundle():
        dest = filedialog.askdirectory(parent=root, title="Chọn thư mục đích để xuất gói cài đặt máy trẻ")
        if not dest:
            return
        try:
            ca_path = Path(ca_var.get().strip()) if ca_var.get().strip() else None
            cert_path = Path(defaults["cert_pem"]) if defaults.get("cert_pem") and Path(defaults["cert_pem"]).is_file() else None
            res = export_child_bundle(
                Path(dest),
                origin=origin_var.get().strip(),
                pins=_collect_pins(),
                ca_pem=ca_path,
                cert_pem=cert_path,
                source_root=ROOT,
            )
            msg = f"Đã tạo gói cài đặt sạch tại:\n{res['destination']}\n({res['files']} tệp; không chứa khóa bí mật hay SQLite server)."
            log("\n[OK] " + msg.replace("\n", " "))
            messagebox.showinfo("OpenGuard Kids", msg, parent=root)
        except Exception as exc:
            messagebox.showerror("OpenGuard Kids", f"Không thể tạo gói cài đặt: {exc}", parent=root)

    def on_copy_ext():
        ext_path = str(study_extension_path())
        root.clipboard_clear()
        root.clipboard_append(ext_path)
        msg = (
            f"Đã sao chép đường dẫn tiện ích:\n{ext_path}\n\n"
            "Mở Chrome/Edge trong hồ sơ của trẻ -> chrome://extensions (hoặc edge://extensions) -> "
            "bật 'Chế độ nhà phát triển' -> 'Tải tiện ích đã giải nén' và dán đường dẫn này."
        )
        log("\n" + msg)
        messagebox.showinfo("Tiện ích Giờ học", msg, parent=root)

    def on_dns_enable():
        if not _require_admin_prompt():
            return
        try:
            script = build_f2_network_ps_script(
                action="Enable",
                interface_alias=iface_var.get(),
                upstream=upstream_var.get(),
                manage_browser_dns=manage_doh_var.get(),
                apply=True,
            )
        except ValueError as exc:
            messagebox.showerror("OpenGuard Kids", str(exc), parent=root)
            return
        if not messagebox.askyesno(
            "Xác nhận đổi DNS Lab F2",
            f"Đổi DNS của card '{iface_var.get()}' về 127.0.0.1 (upstream {upstream_var.get()}) để thử lọc DNS F2?\n"
            "(Script sẽ tự sao lưu cấu hình gốc để khôi phục sau.)",
            parent=root,
        ):
            return
        _run_ps_bg("Bật DNS Lab F2", script)

    def on_dns_restore():
        if not _require_admin_prompt():
            return
        if not messagebox.askyesno("Khôi phục DNS gốc", "Khôi phục cấu hình DNS/DoH từ bản sao lưu F2?", parent=root):
            return
        _run_ps_bg("Khôi phục DNS gốc", build_f2_network_ps_script(action="Restore", apply=True))

    btn_plan.configure(command=on_plan)
    btn_install.configure(command=on_install)
    btn_update_trust.configure(command=on_update_trust)
    btn_chk_svc.configure(command=on_check_service)
    btn_chk_child.configure(command=on_check_child)
    btn_remove.configure(command=on_remove)
    btn_bundle.configure(command=on_export_bundle)
    btn_ext.configure(command=on_copy_ext)
    btn_dns_enable.configure(command=on_dns_enable)
    btn_dns_restore.configure(command=on_dns_restore)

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
            path_str = _prompt_with_default("Đường dẫn tệp chứng chỉ", defaults.get("cert_pem") or "lab-cert.pem")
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
