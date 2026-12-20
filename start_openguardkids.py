"""Trung tâm điều khiển một điểm vào (Unified Launcher & Control Center) cho OpenGuard Kids.

Luồng chính:
1. Chọn phương thức chạy hệ thống (Localhost / LAN-Máy Mẹ / Máy Con)
2. Tự động chuẩn bị môi trường & khởi chạy dịch vụ tương ứng
3. Chế độ Máy Con: bắt buộc ghép đôi bằng mã 8 ký tự, tự động khóa Trung Tâm Điều Khiển (cần mật khẩu phụ huynh để mở khóa hoặc tắt), hiển thị Bảng Điều Khiển Của Trẻ trong ứng dụng Windows
"""
from __future__ import annotations

import argparse
import atexit
from datetime import datetime
import hmac
from http.cookies import SimpleCookie
import http.client
import ipaddress
import json
import os
from pathlib import Path
import queue
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
from threading import Lock, Thread
import time
from urllib.parse import urlsplit
from uuid import UUID
import webbrowser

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


def clean_console_stream_line(line: str) -> str:
    """Strip ANSI CSI sequences and resolve carriage-return progress overwrites."""
    cleaned = _ANSI_ESCAPE_RE.sub("", line.rstrip("\r\n"))
    if "\r" in cleaned:
        parts = [seg for seg in cleaned.split("\r") if seg]
        cleaned = parts[-1] if parts else ""
    return cleaned


def _first_existing_path(root: Path, *rel_paths: str) -> Path | None:
    for rel in rel_paths:
        cand = root / rel
        if cand.is_file():
            return cand
    return None


def _prefer_root_or_data(root: Path, filename: str) -> Path:
    return _first_existing_path(root, filename, f"data/{filename}") or (root / "data" / filename)


def _parse_port(raw: str) -> int:
    text = raw.strip()
    if not text:
        return 8443
    try:
        port = int(text)
    except ValueError as exc:
        raise ValueError("Cổng HTTPS phải là số nguyên từ 1 đến 65535.") from exc
    if not 1 <= port <= 65535:
        raise ValueError("Cổng HTTPS phải nằm trong khoảng 1–65535.")
    return port


def find_venv_python(root: Path = ROOT) -> Path | None:
    cand = root / ".venv" / "Scripts" / "python.exe"
    return cand if cand.is_file() else None


LAN_PASSWORD_LINE = re.compile(r"Mật khẩu LAN mới \(hãy lưu lại\):\s*(\S+)")
LOCAL_DEMO_PASSWORD = "DemoPassword123!"  # run_app.ps1 seeds a new localhost database with this password


def parent_password_from_log(line: str, *, lan: bool) -> str | None:
    """Password that run_app.ps1 prints once when it creates the demo.parent account."""
    found = LAN_PASSWORD_LINE.search(line)
    if found:
        return found.group(1)
    if not lan and line.strip() == "Created: demo.parent":
        return LOCAL_DEMO_PASSWORD
    return None


def redact_parent_password(line: str) -> str:
    """The launcher log never shows the password; the masked password row (Hiện/Sao chép) does."""
    return LAN_PASSWORD_LINE.sub("Mật khẩu LAN mới (hãy lưu lại): •••••••• (xem ở dòng mật khẩu phía trên)", line)


def parent_password_belongs_to(password_lan: bool | None, mode: str) -> bool:
    """A remembered password is shown only for the server it came from (LAN/VM or localhost)."""
    return password_lan is not None and password_lan == (mode != "localhost")


def parent_database_path(root: Path = ROOT, *, lan: bool) -> Path | None:
    """Same choice as run_app.ps1: the project root while it holds older data, else data/.

    Like run_app.ps1, refuse when both places hold data of the same server, instead of
    resetting a database the server would never open."""
    name = "lan" if lan else "demo"
    files = (f"{name}.sqlite3", f"{name}-master.key", f"{name}.sqlite3.deletions.jsonl")
    legacy = any((root / item).exists() for item in files)
    if legacy and any((root / "data" / item).exists() for item in files):
        raise ValueError(f"Dữ liệu {name} nằm ở cả thư mục gốc và data. Hãy kiểm tra bản sao lưu trước khi chạy.")
    candidate = (root if legacy else root / "data") / files[0]
    return candidate if candidate.is_file() else None


def reset_parent_password(root: Path = ROOT, *, lan: bool) -> str:
    """Give demo.parent a new random password (server/seed/reset.py) and return it."""
    database = parent_database_path(root, lan=lan)
    if database is None:
        raise ValueError("Chưa có cơ sở dữ liệu. Hãy bật server một lần trước.")
    python = find_venv_python(root)
    if python is None:
        raise ValueError("Chưa có .venv. Hãy bật server một lần trước.")
    result = subprocess.run(
        [str(python), "-m", "server.seed.reset", "--database-url", "sqlite:///" + database.resolve().as_posix()],
        cwd=str(root), env=child_inst.utf8_subprocess_env(), capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=60, creationflags=child_inst.nowin_creationflags(),
    )
    lines = [line for line in result.stdout.splitlines() if line.strip().startswith("{")]
    try:
        data = json.loads(lines[-1])
    except (IndexError, ValueError):
        raise ValueError((result.stderr or result.stdout or "Không đặt lại được mật khẩu.").strip()[-300:]) from None
    if result.returncode != 0 or "password" not in data:
        raise ValueError(data.get("error") or "Không đặt lại được mật khẩu.")
    return data["password"]


def create_parent_account(root: Path = ROOT, *, lan: bool, login: str, password: str) -> str:
    """Create a parent login in the local server database (server/seed/register.py).

    Replaces the README PowerShell snippet. The password goes through stdin, never argv."""
    database = parent_database_path(root, lan=lan)
    if database is None:
        raise ValueError("Chưa có cơ sở dữ liệu. Hãy bật server một lần trước.")
    key_file = database.with_name(("lan" if lan else "demo") + "-master.key")
    if not key_file.is_file():
        raise ValueError(f"Thiếu tệp khóa {key_file.name} cạnh cơ sở dữ liệu.")
    python = find_venv_python(root)
    if python is None:
        raise ValueError("Chưa có .venv. Hãy bật server một lần trước.")
    result = subprocess.run(
        [str(python), "-m", "server.seed.register", "--database-url", "sqlite:///" + database.resolve().as_posix(),
         "--key-file", str(key_file.resolve())],
        input=json.dumps({"login": login, "password": password}), cwd=str(root),
        env=child_inst.utf8_subprocess_env(), capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=60, creationflags=child_inst.nowin_creationflags(),
    )
    lines = [line for line in result.stdout.splitlines() if line.strip().startswith("{")]
    try:
        data = json.loads(lines[-1])
    except (IndexError, ValueError):
        raise ValueError((result.stderr or result.stdout or "Không tạo được tài khoản.").strip()[-300:]) from None
    if result.returncode != 0 or "login" not in data:
        raise ValueError(data.get("error") or "Không tạo được tài khoản.")
    return data["login"]


def _run_account_tool(root: Path, *, lan: bool, args: list[str], stdin: str | None = None,
                      need_key: bool = False) -> dict:
    """Run server/seed/accounts.py for one server database and return its JSON answer."""
    database = parent_database_path(root, lan=lan)
    if database is None:
        raise LookupError("Chưa có cơ sở dữ liệu. Hãy bật Server này một lần trước.")
    python = find_venv_python(root)
    if python is None:
        raise ValueError("Chưa có .venv. Hãy bật server một lần trước.")
    command = [str(python), "-m", "server.seed.accounts", *args,
               "--database-url", "sqlite:///" + database.resolve().as_posix()]
    if need_key:
        key_file = database.with_name(("lan" if lan else "demo") + "-master.key")
        if not key_file.is_file():
            raise ValueError(f"Thiếu tệp khóa {key_file.name} cạnh cơ sở dữ liệu.")
        command += ["--key-file", str(key_file.resolve())]
    result = subprocess.run(
        command, input=stdin, cwd=str(root), env=child_inst.utf8_subprocess_env(), capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=60, creationflags=child_inst.nowin_creationflags(),
    )
    lines = [line for line in result.stdout.splitlines() if line.strip().startswith("{")]
    try:
        data = json.loads(lines[-1])
    except (IndexError, ValueError):
        raise ValueError((result.stderr or result.stdout or "Không đọc được tài khoản.").strip()[-300:]) from None
    if result.returncode != 0 or "error" in data:
        raise ValueError(data.get("error") or "Không đọc được tài khoản.")
    return data


def list_parent_accounts(root: Path = ROOT) -> dict:
    """Parent accounts of each local server: {"lan": [...] | None, "localhost": [...] | None}.

    None means that server has no database yet. An unreadable database gives {"error": text}."""
    result: dict = {}
    for name, lan in (("lan", True), ("localhost", False)):
        try:
            result[name] = _run_account_tool(root, lan=lan, args=["list"])["accounts"]
        except LookupError:
            result[name] = None
        except ValueError as exc:
            result[name] = {"error": str(exc)}
    return result


def delete_parent_account(root: Path = ROOT, *, lan: bool, login: str) -> str:
    """Delete a parent account without child profiles (see server/seed/accounts.py)."""
    return _run_account_tool(root, lan=lan, args=["delete", "--login", login], need_key=True)["deleted"]


def uv_exe_candidates() -> list[Path]:
    """uv.exe places that are often missing from PATH: the standalone installer (~/.local/bin),
    `pip install uv` into this Python (Scripts) and `pip install --user uv` (%APPDATA%\\Python)."""
    candidates = [Path.home() / ".local" / "bin" / "uv.exe", Path(sys.executable).parent / "Scripts" / "uv.exe",
                  Path(sys.base_prefix) / "Scripts" / "uv.exe"]
    appdata = os.environ.get("APPDATA")
    if appdata:
        candidates.extend(sorted((Path(appdata) / "Python").glob("Python3*/Scripts/uv.exe"), reverse=True))
    return list(dict.fromkeys(candidates))


def find_uv_command(root: Path = ROOT) -> list[str] | None:
    which_uv = shutil.which("uv")
    if which_uv:
        return [which_uv]
    for local_uv in uv_exe_candidates():
        if local_uv.is_file():
            return [str(local_uv)]
    for py in (find_venv_python(root), Path(sys.executable)):
        if py and py.is_file():
            chk = subprocess.run(
                [str(py), "-m", "uv", "--version"],
                env=child_inst.utf8_subprocess_env(),
                capture_output=True,
                creationflags=child_inst.nowin_creationflags(),
            )
            if chk.returncode == 0:
                return [str(py), "-m", "uv"]
    return None


def ensure_venv_python(root: Path = ROOT) -> Path:
    venv_py = find_venv_python(root)
    if venv_py is not None:
        return venv_py
    uv_cmd = find_uv_command(root)
    if uv_cmd is None:
        raise RuntimeError("Chưa có .venv và không tìm thấy 'uv'. Hãy cài uv hoặc chạy run_app.bat một lần trước.")
    res = subprocess.run(
        [*uv_cmd, "sync", "--locked", "--no-install-project"],
        cwd=str(root),
        env=child_inst.utf8_subprocess_env(),
    )
    if res.returncode != 0:
        raise RuntimeError("Không thể đồng bộ thư viện vào .venv bằng uv sync.")
    venv_py = find_venv_python(root)
    if venv_py is None:
        raise RuntimeError("Không tìm thấy .venv\\Scripts\\python.exe sau khi uv sync.")
    return venv_py


def read_child_runner_profile(root: Path = ROOT) -> dict:
    """Đọc metadata không chứa bí mật của bộ chạy Máy Con trong .ogk-child-runtime/."""
    path = root / ".ogk-child-runtime" / "profile.json"
    if not path.is_file():
        return {}
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
        return loaded if isinstance(loaded, dict) else {}
    except (OSError, ValueError):
        return {}


def format_duration_vi(seconds: int | None) -> str:
    if seconds is None:
        return "Không giới hạn"
    total = max(0, int(seconds))
    hours, rem = divmod(total, 3600)
    minutes, secs = divmod(rem, 60)
    parts: list[str] = []
    if hours:
        parts.append(f"{hours} giờ")
    if minutes or (hours and secs):
        parts.append(f"{minutes} phút")
    if secs or not parts:
        parts.append(f"{secs} giây")
    return " ".join(parts)


def format_countdown_clock(seconds: int | None) -> str:
    if seconds is None:
        return "Không giới hạn"
    total = max(0, int(seconds))
    hours, rem = divmod(total, 3600)
    minutes, secs = divmod(rem, 60)
    return f"{hours:02d}:{minutes:02d}:{secs:02d}"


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
) -> tuple[bool, str]:
    cleaned_user = username.strip()
    if not cleaned_user or not password:
        return False, "Hãy nhập đầy đủ tài khoản và mật khẩu phụ huynh."
    try:
        child_id = str(UUID(child_id))
        device_id = str(UUID(device_id))
    except (ValueError, TypeError, AttributeError):
        return False, "Chưa xác định được hồ sơ và thiết bị đã ghép đôi."
    try:
        client = PinnedParentClient(origin, pins, ca_pem)
        if client.login(cleaned_user, password, otp).get("role") != "parent":
            return False, "Cần tài khoản phụ huynh quản lý thiết bị này."
        device = client.get_device(device_id)
        if device.get("id") != device_id or device.get("child_id") != child_id or device.get("status") != "active":
            return False, "Tài khoản này cần quyền quản lý thiết bị và hồ sơ đang ghép đôi."
        return True, "Xác thực phụ huynh thành công."
    except ssl.SSLCertVerificationError as exc:
        return False, f"Lỗi xác minh chứng chỉ TLS/CA hoặc SPKI pin Máy Mẹ: {exc}"
    except OSError:
        return False, "Hãy kết nối lại với Máy Mẹ để kiểm tra quyền quản lý."
    except (RuntimeError, ValueError):
        return False, "Không xác minh được tài khoản, mã TOTP hoặc quyền quản lý thiết bị."


def collect_system_status(root: Path = ROOT) -> dict:
    """Thu thập trạng thái tổng hợp (chỉ đọc) cho cả Máy Mẹ và Máy Con."""
    venv_py = find_venv_python(root)
    lan_ready = (
        all((root / name).is_file() for name in ("lan-ca.pem", "lan-cert.pem", "lan.key"))
        or all((root / "data" / name).is_file() for name in ("lan-ca.pem", "lan-cert.pem", "lan.key"))
    )
    lab_ready = (
        all((root / name).is_file() for name in ("lab-ca.pem", "lab-cert.pem", "lab.key"))
        or all((root / "data" / name).is_file() for name in ("lab-ca.pem", "lab-cert.pem", "lab.key"))
    )
    bundle_setup = root / "OpenGuardKids-ChildInstaller" / "child-setup.json"
    agent_status = child_inst.inspect_agent_status()
    runner_profile = read_child_runner_profile(root)
    return {
        "venv_ready": venv_py is not None,
        "venv_python": str(venv_py) if venv_py else "",
        "demo_db_exists": (
            (root / "demo.sqlite3").is_file()
            or (root / "lan.sqlite3").is_file()
            or (root / "data" / "demo.sqlite3").is_file()
            or (root / "data" / "lan.sqlite3").is_file()
        ),
        "lan_cert_ready": lan_ready,
        "lab_cert_ready": lab_ready,
        "bundle_ready": bundle_setup.is_file(),
        "bundle_dir": str(bundle_setup.parent),
        "child_zip_ready": (root / child_inst.DEFAULT_CHILD_ZIP_NAME).is_file(),
        "user_child_paired": bool(runner_profile.get("device_id")),
        "child_service_state": agent_status["service_state"],
        "child_install_exists": agent_status["install_exists"],
    }


def tailscale_ipv4() -> str:
    """Read only the local Tailscale status. Never connect or change VPN settings."""
    exe = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Tailscale" / "tailscale.exe"
    try:
        result = subprocess.run(
            [str(exe), "status", "--json", "--peers=false"], capture_output=True,
            timeout=5, creationflags=child_inst.nowin_creationflags(), check=True,
        )
        status = json.loads(result.stdout)
    except FileNotFoundError as exc:
        raise ValueError("Chưa tìm thấy Tailscale. Cài từ https://tailscale.com/download/windows "
                         "hoặc nhập IP Tailscale của Máy Mẹ vào ô địa chỉ.") from exc
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        raise ValueError("Không đọc được Tailscale. Mở Tailscale và kiểm tra kết nối.") from exc
    if isinstance(status, dict) and status.get("BackendState") == "Running":
        for raw in status.get("TailscaleIPs") or ():
            try:
                ip = ipaddress.IPv4Address(str(raw))
            except ValueError:
                continue
            if ip in ipaddress.ip_network("100.64.0.0/10"):
                return str(ip)
    raise ValueError("Chưa có IPv4 Tailscale. Hãy đăng nhập, bật kết nối rồi thử lại.")


def detect_lan_candidates_safe(root: Path = ROOT) -> list[dict[str, str]]:
    """Dò IPv4 LAN/VM ưu tiên card mạng LAN thật qua run_lan_server.py hoặc fallback stdlib."""
    venv_py = find_venv_python(root)
    if venv_py is not None and (root / "run_lan_server.py").is_file():
        proc = subprocess.run(
            [str(venv_py), "-c", "import json, run_lan_server; print(json.dumps(run_lan_server.detect_local_ipv4_candidates()))"],
            cwd=str(root),
            env=child_inst.utf8_subprocess_env(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            creationflags=child_inst.nowin_creationflags(),
        )
        if proc.returncode == 0 and proc.stdout.strip():
            try:
                rows = json.loads(proc.stdout.strip().splitlines()[-1])
                if isinstance(rows, list):
                    return rows
            except ValueError:
                pass
    items: list[dict[str, str]] = []
    seen: set[str] = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if not ip.startswith(("127.", "169.254.")) and ip not in seen:
                seen.add(ip)
                items.append({"interface": "Host IPv4", "ip": ip})
    except OSError:
        pass
    return items


def prepare_parent_lan_via_subprocess(
    public_host: str,
    *,
    port: int = 8443,
    export_dir: Path | None = DEFAULT_BUNDLE_DIR,
    root: Path = ROOT,
    for_server: bool = False,
) -> dict:
    """Chuẩn bị chứng chỉ đa SAN và gói cài máy con bằng .venv Python."""
    venv_py = ensure_venv_python(root)
    cmd = [str(venv_py), str(root / "run_lan_server.py"), "--host", public_host, "--port", str(int(port)),
           "--prepare-for-server" if for_server else "--prepare-only"]
    if export_dir is None:
        cmd.append("--no-export")
    else:
        cmd.extend(["--export-dir", str(export_dir)])
    proc = subprocess.run(
        cmd,
        cwd=str(root),
        env=child_inst.utf8_subprocess_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        creationflags=child_inst.nowin_creationflags(),
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or proc.stdout.strip() or "Chuẩn bị cấu hình LAN thất bại.")
    return json.loads(proc.stdout)


def firewall_hint_text(port: int = 8443) -> str:
    return (
        f"New-NetFirewallRule -DisplayName 'OpenGuard Kids Lab HTTPS ({int(port)})' "
        f"-Direction Inbound -Protocol TCP -LocalPort {int(port)} -Profile Domain,Private -RemoteAddress LocalSubnet -Action Allow"
    )


def validate_pairing_code_format(code: str) -> str:
    cleaned = code.strip().upper()
    if not PAIR_CODE_RE.fullmatch(cleaned):
        raise ValueError("Mã ghép đôi phải gồm đúng 8 ký tự hợp lệ (2–9, A–Z trừ I/O/0/1).")
    return cleaned


class PinnedParentClient:
    """Client HTTPS thuần stdlib (xác minh TLS + SPKI pin) dùng cho Máy Mẹ tạo mã ghép đôi và xem thiết bị."""

    def __init__(self, origin: str, pins: list[str] | tuple[str, ...], ca_pem: Path | None = None):
        self.origin = child_inst.validate_origin(origin)
        self.pins = child_inst.validate_pins(pins)
        if ca_pem is not None and not Path(ca_pem).is_file():
            raise ValueError(f"Không tìm thấy tệp CA: {ca_pem}")
        self.ca_pem = Path(ca_pem) if ca_pem is not None else None
        parsed = urlsplit(self.origin)
        self.host = parsed.hostname
        self.port = parsed.port or 443
        self.cookies: dict[str, str] = {}
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self.ctx.load_default_certs()
        if self.ca_pem is not None:
            self.ctx.load_verify_locations(cafile=str(self.ca_pem))

    def _request(self, method: str, path: str, body: dict | None = None, *, csrf: bool = False) -> tuple[int, dict | None]:
        conn = http.client.HTTPSConnection(self.host, self.port, timeout=8, context=self.ctx)
        raw_sock = child_inst._fast_create_connection((self.host, self.port), timeout=8)
        try:
            tls_sock = self.ctx.wrap_socket(raw_sock, server_hostname=self.host)
        except BaseException:
            raw_sock.close()
            raise
        conn.sock = tls_sock
        try:
            actual_pin = child_inst.spki_pin_from_cert_bytes(tls_sock.getpeercert(binary_form=True))
            if not any(hmac.compare_digest(actual_pin, expected) for expected in self.pins):
                raise ssl.SSLCertVerificationError(f"SPKI pin không khớp (server={actual_pin}).")

            headers = {"Accept": "application/json"}
            if self.cookies:
                headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
            if csrf:
                headers["Origin"] = self.origin
                headers["X-CSRF-Token"] = self.cookies.get("__Host-ogk_csrf", "")
            payload = None
            if body is not None:
                payload = json.dumps(body, ensure_ascii=False, allow_nan=False).encode("utf-8")
                headers["Content-Type"] = "application/json"

            conn.request(method, "/api/v1" + path, body=payload, headers=headers)
            resp = conn.getresponse()
            for set_cookie in resp.msg.get_all("Set-Cookie", []):
                parsed_cookie = SimpleCookie()
                parsed_cookie.load(set_cookie)
                for name, morsel in parsed_cookie.items():
                    if morsel["max-age"] == "0":
                        self.cookies.pop(name, None)
                    else:
                        self.cookies[name] = morsel.value
            raw = resp.read(1024 * 1024)
            data = json.loads(raw.decode("utf-8")) if raw else None
            if not 200 <= resp.status < 300:
                msg = (data or {}).get("message_vi") if isinstance(data, dict) else None
                raise RuntimeError(f"HTTP {resp.status}: {msg or 'Yêu cầu thất bại.'}")
            return resp.status, data
        finally:
            conn.close()

    def login(self, username: str, password: str, otp: str = "") -> dict:
        self._request("GET", "/auth/csrf")
        body = {"login": username.strip(), "password": password}
        if otp.strip():
            body["otp"] = otp.strip()
        _, data = self._request("POST", "/auth/login", body, csrf=True)
        return data or {}

    def get_device(self, device_id: str) -> dict:
        _, data = self._request("GET", f"/devices/{device_id}")
        return data or {}

    def list_children(self) -> list[dict]:
        _, data = self._request("GET", "/children")
        return list((data or {}).get("items", []))

    def create_pairing_code(self, child_id: str, consent_version: str = "privacy-v1") -> dict:
        _, data = self._request("POST", "/enroll/create", {"child_id": child_id, "consent_version": consent_version}, csrf=True)
        return data or {}

    def list_devices(self, child_id: str | None = None) -> list[dict]:
        suffix = f"?child_id={child_id}" if child_id else ""
        _, data = self._request("GET", f"/devices{suffix}")
        return list((data or {}).get("items", []))


class ChildRunnerProcess:
    """Quản lý tiến trình con `.venv -m agent.user_runner --stdio` cho chế độ Máy Con người dùng."""

    def __init__(self, root: Path = ROOT, runtime_dir: Path | None = None):
        self.root = Path(root)
        self.runtime_dir = runtime_dir or (self.root / ".ogk-child-runtime")
        self._proc: subprocess.Popen | None = None
        self._write_lock = Lock()
        self._reader: Thread | None = None
        self._on_event = None
        self._on_exit = None

    def is_running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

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
        self.stop()
        venv_py = ensure_venv_python(self.root)
        self._on_event = on_event
        self._on_exit = on_exit
        flags = child_inst.nowin_creationflags()
        env = child_inst.utf8_subprocess_env()
        self._proc = subprocess.Popen(
            [str(venv_py), "-m", "agent.user_runner", "--stdio", "--runtime-dir", str(self.runtime_dir)],
            cwd=str(self.root),
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=flags,
        )
        self._reader = Thread(target=self._read_loop, args=(self._proc,), daemon=True)
        self._reader.start()
        self.send({
            "cmd": "start",
            "origin": child_inst.validate_origin(origin),
            "pins": list(child_inst.validate_pins(pins)),
            "ca_pem": str(ca_pem) if ca_pem else "",
            "code": code.strip().upper(),
            "child_name": child_name.strip(),
        })

    def send(self, payload: dict) -> bool:
        proc = self._proc
        if proc is None or proc.poll() is not None or proc.stdin is None:
            return False
        with self._write_lock:
            proc.stdin.write(json.dumps(payload, ensure_ascii=False) + "\n")
            proc.stdin.flush()
        return True

    def _read_loop(self, proc: subprocess.Popen) -> None:
        if proc.stdout is not None:
            for line in proc.stdout:
                raw = line.strip()
                if not raw:
                    continue
                try:
                    msg = json.loads(raw)
                except ValueError:
                    msg = {"event": "log", "data": raw}
                if self._on_event is not None:
                    self._on_event(msg)
        rc = proc.wait()
        if self._on_exit is not None:
            self._on_exit(rc)

    def disconnect(self) -> None:
        if self.is_running():
            self.send({"cmd": "disconnect"})
            time.sleep(0.2)
            self.stop()
        else:
            if self.runtime_dir.is_dir():
                for name in ("agent.sqlite3", "agent.sqlite3-shm", "agent.sqlite3-wal", "profile.json", ".runner.key"):
                    (self.runtime_dir / name).unlink(missing_ok=True)

    def stop(self) -> None:
        proc = self._proc
        if proc is None:
            return
        if proc.poll() is None:
            try:
                self.send({"cmd": "stop"})
                proc.wait(timeout=5)
            except Exception:
                stop_server_process(proc)
        self._proc = None


def infer_server_trust_defaults(root: Path = ROOT, *, include_demo_profile: bool = False) -> dict:
    """Tìm thông tin kết nối ưu tiên từ gói cài đặt, chứng chỉ LAN, chứng chỉ Lab hoặc runner đã lưu."""
    runner_meta = read_child_runner_profile(root) if include_demo_profile else {}
    bundle_setup = root / "OpenGuardKids-ChildInstaller" / "child-setup.json"
    if bundle_setup.is_file():
        loaded = child_inst.detect_local_defaults(bundle_setup.parent)
        if loaded.get("origin") and loaded.get("pins"):
            return loaded
    lan_cert = _first_existing_path(root, "lan-cert.pem", "data/lan-cert.pem")
    lan_ca = _first_existing_path(root, "lan-ca.pem", "data/lan-ca.pem")
    if lan_cert is not None and lan_ca is not None:
        return {
            "origin": "https://localhost:8443",
            "pins": [child_inst.spki_pin_from_cert_file(lan_cert)],
            "ca_pem": str(lan_ca),
            "cert_pem": str(lan_cert),
        }
    defaults = child_inst.detect_local_defaults(root)
    if (not defaults.get("pins") or not defaults.get("origin")) and runner_meta.get("origin"):
        defaults["origin"] = runner_meta.get("origin", "")
        defaults["pins"] = list(runner_meta.get("pins") or [])
        if runner_meta.get("ca_pem") and Path(runner_meta["ca_pem"]).is_file():
            defaults["ca_pem"] = runner_meta["ca_pem"]
    if not defaults.get("origin"):
        defaults["origin"] = "https://localhost:8443"
    return defaults


def child_installer_command(
    root: Path = ROOT, *, origin: str = "", pins: tuple[str, ...] | list[str] = (),
    ca_pem: Path | str | None = None, cli: bool = False,
) -> list[str]:
    command = [sys.executable, str(root / "install_child_agent.py"), "--cli" if cli else "--gui"]
    if origin.strip():
        command.extend(("--origin", origin.strip()))
    for pin in pins:
        if pin.strip():
            command.extend(("--pin", pin.strip()))
    if ca_pem:
        command.extend(("--ca", str(ca_pem)))
    return command


def launch_server_process(
    *,
    mode: str,
    public_host: str = "localhost",
    listen_host: str | None = None,
    port: int = 8443,
    root: Path = ROOT,
    stream_output: bool = False,
    https: dict | None = None,
) -> subprocess.Popen:
    """Khởi động run_app.ps1 ở chế độ cục bộ hoặc LAN/VM (luôn truyền -NoBrowser để launcher chủ động mở sau khi sẵn sàng).

    `https` carries https_name/https_cert_path/https_key_path from run_lan_server when the
    Tailscale HTTPS certificate is available."""
    ps_args = [
        "powershell.exe",
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(root / "run_app.ps1"),
        "-Port",
        str(int(port)),
        "-NoBrowser",
    ]
    if mode == "lan":
        if not listen_host:
            raise ValueError("Thiếu địa chỉ lắng nghe của Máy Mẹ.")
        ps_args.extend([
            "-ListenHost", listen_host,
            "-PublicHost", public_host,
            "-CertFile", str(_prefer_root_or_data(root, "lan-cert.pem")),
            "-KeyFilePem", str(_prefer_root_or_data(root, "lan.key")),
            "-CaFile", str(_prefer_root_or_data(root, "lan-ca.pem")),
            "-SkipCertGen",
        ])
        if https and https.get("https_name"):
            ps_args.extend(["-HttpsName", https["https_name"], "-HttpsCert", https["https_cert_path"],
                            "-HttpsKey", https["https_key_path"]])
    env = child_inst.utf8_subprocess_env()
    if stream_output:
        flags = child_inst.nowin_creationflags()
        return subprocess.Popen(
            ps_args,
            cwd=str(root),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=flags,
        )
    return subprocess.Popen(ps_args, cwd=str(root), env=env)


def stop_server_process(proc: subprocess.Popen | None) -> bool:
    """Dừng an toàn tiến trình con và các tiến trình cháu."""
    if proc is None or proc.poll() is not None:
        return False
    if sys.platform == "win32":
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True)
    else:
        proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
    return True


def wait_for_server_ready(
    origin: str,
    *,
    cert_path: Path,
    ca_path: Path,
    pins: list[str] | tuple[str, ...] | None = None,
    proc: subprocess.Popen | None = None,
    timeout: float = 90.0,
) -> dict:
    """Chờ tới khi máy chủ HTTPS trả lời /api/v1/auth/csrf hợp lệ với CA và SPKI pin."""
    deadline = time.monotonic() + timeout
    last_message = "Đang chờ server khởi động..."
    cert_candidates = [cert_path]
    ca_candidates = [ca_path]
    if cert_path.parent.name != "data":
        cert_candidates.append(cert_path.parent / "data" / cert_path.name)
    if ca_path.parent.name != "data":
        ca_candidates.append(ca_path.parent / "data" / ca_path.name)

    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f"Server kết thúc sớm với mã {proc.returncode}.")
        active_cert = next((p for p in cert_candidates if p.is_file()), cert_path)
        active_ca = next((p for p in ca_candidates if p.is_file()), ca_path)
        active_pins = list(pins or ())
        if not active_pins and active_cert.is_file():
            try:
                active_pins = [child_inst.spki_pin_from_cert_file(active_cert)]
            except ValueError:
                active_pins = []
        if active_pins and active_ca.is_file():
            res = child_inst.check_server_connection(origin, active_pins, active_ca)
            last_message = res.get("message", last_message)
            if res.get("ok"):
                return {**res, "origin": origin, "pin": active_pins[0], "ca_pem": str(active_ca)}
        time.sleep(0.5)
    raise TimeoutError(f"Quá thời gian chờ server sẵn sàng tại {origin}: {last_message}")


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
    ready_timeout: float = 90.0,
    on_process=None,
    log_fn=None,
) -> dict:
    """Thực thi luồng 3 bước thống nhất: (1) Chế độ -> (2) Chuẩn bị & Khởi chạy -> (3) Mở Web."""
    if mode not in MODES:
        raise ValueError(f"Chế độ không hợp lệ: {mode}")
    emit = log_fn or (lambda _msg: None)
    emit(f"[Bước 1] Đã chọn: {MODE_LABELS[mode]}")

    if mode == "localhost":
        origin = f"https://localhost:{int(port)}"
        emit("[Bước 2] Đang khởi chạy Server cục bộ (127.0.0.1)...")
        proc = launch_server_process(mode="local", port=port, root=root, stream_output=stream_output)
        if on_process:
            on_process(proc)
        ready = wait_for_server_ready(
            origin,
            cert_path=_prefer_root_or_data(root, "lab-cert.pem"),
            ca_path=_prefer_root_or_data(root, "lab-ca.pem"),
            proc=proc,
            timeout=ready_timeout,
        )
        emit(f"[Bước 2] Server cục bộ đã sẵn sàng tại {ready['origin']} (Pin: {ready['pin']}).")
        if open_browser:
            emit(f"[Bước 3] Đang mở Web Dashboard trên trình duyệt: {ready['origin']}")
            webbrowser.open(ready["origin"])
        return {"mode": mode, "proc": proc, **ready}

    if mode == "lan-parent":
        selected_host = host.strip()
        if not selected_host:
            cands = detect_lan_candidates_safe(root)
            selected_host = cands[0]["ip"] if cands else "ogk-lab.local"
        emit(f"[Bước 2] Đang tạo/kiểm tra chứng chỉ đa SAN & gói Máy Con cho {selected_host}:{port}...")
        info = prepare_parent_lan_via_subprocess(selected_host, port=port, export_dir=export_dir, root=root,
                                                 for_server=True)
        emit(f"[Bước 2] Origin LAN: {info['origin']} | SPKI Pin: {info['pin']}")
        if info.get("https_name"):
            emit(f"[Bước 2] HTTPS Tailscale: {info['browser_origin']} (điện thoại không cần cài CA). "
                 f"Máy Con vẫn dùng {info['origin']} với CA riêng.")
        else:
            if info.get("https_note"):
                emit(f"[Bước 2] {info['https_note']}")
            if info.get("phone_ca_path"):
                emit(f"[Bước 2] CA cho điện thoại: {info['phone_ca_path']} | SHA-256: {info['phone_ca_sha256']}")
        if info.get("pin_changed"):
            emit("[CẢNH BÁO] Bộ chứng chỉ cũ không có khóa CA nên đã được tạo lại. Máy Con đã ghép đôi trước đây "
                 "sẽ không kết nối được: hãy cài lại bằng gói Máy Con mới. Từ nay, đổi địa chỉ máy chủ sẽ giữ nguyên SPKI pin.")
        if info.get("export_dir"):
            emit(f"[Bước 2] Đã cập nhật cấu hình gói Máy Con ({info['bundle_files']} tệp)")
        proc = launch_server_process(
            mode="lan",
            public_host=info["public_host"],
            listen_host=info["listen_host"],
            port=info["port"],
            root=root,
            stream_output=stream_output,
            https=info,
        )
        if on_process:
            on_process(proc)
        ready = wait_for_server_ready(
            info["origin"],
            cert_path=Path(info["cert_path"]),
            ca_path=Path(info["ca_path"]),
            pins=[info["pin"]],
            proc=proc,
            timeout=ready_timeout,
        )
        emit(f"[Bước 2] Server Máy Mẹ đã sẵn sàng tại {ready['origin']}.")
        browser_origin = info.get("browser_origin") or ready["origin"]
        if open_browser:
            emit(f"[Bước 3] Đang mở Web Dashboard phụ huynh trên trình duyệt: {browser_origin}")
            webbrowser.open(browser_origin)
        return {"mode": mode, "proc": proc, **info, **ready}

    defaults = infer_server_trust_defaults(root)
    origin = host or defaults.get("origin", "")
    active_pins = pins or defaults.get("pins", [])
    active_ca = ca_pem or defaults.get("ca_pem")
    emit("Mở trình cài đặt Windows Service. Sau khi cài, nhập mã ghép đôi trong biểu tượng khay hệ thống.")
    result = subprocess.run(
        child_installer_command(root, origin=origin, pins=active_pins, ca_pem=active_ca),
        cwd=root, env=child_inst.utf8_subprocess_env(),
    )
    return {"mode": mode, "proc": None, "installer_exit_code": result.returncode}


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
    """Tạo 1 tệp .zip sạch (OpenGuardKids-ChildPC.zip) sẵn sàng chép sang máy khác."""
    active_origin = origin.strip()
    active_pins = [p.strip() for p in pins if p and p.strip()]
    active_ca = ca_pem
    active_cert = cert_pem

    if lan_host.strip():
        info = prepare_parent_lan_via_subprocess(lan_host.strip(), port=port, export_dir=None, root=root)
        active_origin = info["origin"]
        active_pins = [info["pin"]]
        active_ca = Path(info["ca_path"])
        active_cert = Path(info["cert_path"])
    else:
        defaults = infer_server_trust_defaults(root)
        if not active_origin:
            active_origin = defaults.get("origin") or ""
        if not active_pins:
            active_pins = list(defaults.get("pins") or ())
        if active_ca is None and defaults.get("ca_pem") and Path(defaults["ca_pem"]).is_file():
            active_ca = Path(defaults["ca_pem"])
        if active_cert is None and defaults.get("cert_pem") and Path(defaults["cert_pem"]).is_file():
            active_cert = Path(defaults["cert_pem"])

    return child_inst.export_child_zip(
        zip_path,
        origin=active_origin,
        pins=active_pins,
        ca_pem=active_ca,
        cert_pem=active_cert,
        source_root=root,
        overwrite=True,
    )



GUI_MODE_OPTIONS = (
    ("localhost", "Chạy đơn máy (Localhost)", "Chạy nhanh Server & mở Web Dashboard ngay trên máy này."),
    ("lan-parent", "Máy Mẹ — LAN / VM", "Bật Server, xuất thư mục cài Máy Con rồi mở Web."),
    ("lan-child", "Máy Con — Windows Service", "Cài đặt dịch vụ và ghép đôi trong khay hệ thống."),
)


def launch_gui(initial_mode: str = "localhost", *, auto_open_browser: bool = True, demo_child: bool = False) -> int:
    if demo_child or not (ROOT / "ui" / "index.html").is_file():
        return launch_tk_gui(initial_mode=initial_mode, auto_open_browser=auto_open_browser, demo_child=demo_child)
    try:
        import webview  # noqa: F401
        from server.app.desktop_bridge import create_desktop_bridge
        from server.app.desktop_shell import launch_desktop_window
    except ImportError as exc:
        raise RuntimeError(
            "Thiếu pywebview trong .venv để mở giao diện Desktop WebView2. "
            "Hãy chạy 'uv sync --locked --no-install-project' rồi chạy lại run_app.bat."
        ) from exc

    bridge = create_desktop_bridge(
        ROOT,
        initial_mode=initial_mode,
        auto_open_browser=auto_open_browser,
        demo_child=demo_child,
        launcher_module=sys.modules[__name__],
    )
    launch_desktop_window(ROOT, bridge)
    return 0


def launch_tk_gui(initial_mode: str = "localhost", *, auto_open_browser: bool = True, demo_child: bool = False) -> int:
    """Cửa sổ mô phỏng Bảng Máy Trẻ (ChildBoard) gọn nhẹ; không dùng vỏ Launcher Tkinter cũ."""
    if not demo_child and (ROOT / "install_child_agent.py").is_file():
        defaults = infer_server_trust_defaults(ROOT, include_demo_profile=False)
        cmd = child_installer_command(
            ROOT,
            origin=defaults.get("origin", ""),
            pins=defaults.get("pins") or (),
            ca_pem=defaults.get("ca_pem") or None,
            cli=False,
        )
        completed = subprocess.run(cmd, cwd=str(ROOT), env=child_inst.utf8_subprocess_env())
        return int(completed.returncode)

    import tkinter as tk
    from tkinter import messagebox, simpledialog, ttk
    from agent.child_board import (
        ChildBoard,
        apply_tk_dwm_titlebar,
        enable_windows_dpi_awareness,
        get_window_dpr,
        render_shield_photo,
    )

    enable_windows_dpi_awareness()

    CANVAS = "#F8FAFC"
    SURFACE = "#FFFFFF"
    BORDER = "#E2E8F0"
    INK = "#0F172A"
    MUTED = "#475569"
    ACCENT = "#15803D"
    ACCENT_HOVER = "#166534"
    ERR_BG, ERR_FG = "#FEF2F2", "#B91C1C"

    root = tk.Tk()
    root.title("OpenGuard Kids — Bảng Máy Trẻ (Mô phỏng)")
    dpr = max(1.0, min(get_window_dpr(root), 1.5))
    win_w = int(round(980 * min(dpr, 1.25)))
    win_h = int(round(700 * min(dpr, 1.25)))
    root.geometry(f"{win_w}x{win_h}")
    root.minsize(720, 560)
    root.configure(background=CANVAS)
    apply_tk_dwm_titlebar(root, CANVAS, INK, dark=False)

    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except Exception:
        pass
    style.configure(
        "OGK.TEntry",
        fieldbackground="#FFFFFF",
        foreground=INK,
        bordercolor="#CBD5E1",
        lightcolor="#CBD5E1",
        darkcolor="#CBD5E1",
        padding=(8, 6),
    )

    defaults = infer_server_trust_defaults(ROOT, include_demo_profile=True)
    saved_profile = read_child_runner_profile(ROOT)
    start_locked_child = bool(
        saved_profile.get("device_id")
        and saved_profile.get("origin")
        and saved_profile.get("pins")
    )

    origin_var = tk.StringVar(master=root, value=saved_profile.get("origin") or defaults.get("origin") or "https://localhost:8443")
    pin_var = tk.StringVar(
        master=root,
        value=(saved_profile.get("pins") or defaults.get("pins") or [""])[0],
    )
    ca_var = tk.StringVar(master=root, value=saved_profile.get("ca_pem") or defaults.get("ca_pem") or "")
    pair_code_var = tk.StringVar(master=root, value="")
    parent_login_var = tk.StringVar(master=root, value="demo.parent")
    pair_status_var = tk.StringVar(master=root, value="")

    ui_queue: queue.Queue = queue.Queue()
    child_runner = ChildRunnerProcess(root=ROOT)
    state: dict[str, Any] = {
        "closing": False,
        "child_locked": start_locked_child,
        "child_busy": False,
        "pending_pair_lock": False,
        "unlock_win": None,
        "lock_win": None,
        "lock_header_var": None,
        "lock_notice_var": None,
        "last_child_feedback": None,
        "child_snapshot": {
            "running": False,
            "enrolled": start_locked_child,
            "child_id": saved_profile.get("child_id", ""),
            "child_name": saved_profile.get("child_name", ""),
            "device_id": saved_profile.get("device_id", ""),
            "policy_version": 0,
            "online": False,
            "remaining_sec": None,
            "used_sec": 0,
            "simulated_locked": False,
            "lock_notice": "",
        },
    }

    def _schedule_ui(fn):
        if not state["closing"]:
            ui_queue.put(fn)

    def _pump_ui_queue():
        if state["closing"]:
            return
        while True:
            try:
                fn = ui_queue.get_nowait()
            except queue.Empty:
                break
            try:
                fn()
            except tk.TclError:
                return
        if not state["closing"]:
            state["ui_pump_after_id"] = root.after(40, _pump_ui_queue)

    # --- Màn hình ghép đôi gọn sáng (chỉ hiện khi chưa có hồ sơ thử) ---
    pair_area = tk.Frame(root, bg=CANVAS)
    pair_card = tk.Frame(
        pair_area,
        bg=SURFACE,
        highlightbackground=BORDER,
        highlightthickness=1,
        padx=28,
        pady=24,
    )
    pair_card.place(relx=0.5, rely=0.48, anchor="center", width=520)

    hdr_row = tk.Frame(pair_card, bg=SURFACE)
    hdr_row.pack(fill="x", pady=(0, 14))
    shield_img = render_shield_photo(root, int(round(36 * dpr)), bg_hex=SURFACE, fill_hex=ACCENT)
    if shield_img is not None:
        root._ogk_demo_shield = shield_img  # type: ignore[attr-defined]
        tk.Label(hdr_row, image=shield_img, bg=SURFACE, bd=0).pack(side="left", padx=(0, 12))
    hdr_txt = tk.Frame(hdr_row, bg=SURFACE)
    hdr_txt.pack(side="left", fill="x", expand=True)
    tk.Label(
        hdr_txt,
        text="OpenGuard Kids — Mô phỏng Máy Trẻ",
        bg=SURFACE,
        fg=INK,
        font=("Segoe UI", 13, "bold"),
        anchor="w",
    ).pack(fill="x")
    tk.Label(
        hdr_txt,
        text="Nhập mã 8 ký tự tạo từ Trung tâm điều khiển hoặc Web Dashboard để mở Bảng Máy Trẻ.",
        bg=SURFACE,
        fg=MUTED,
        font=("Segoe UI", 9),
        anchor="w",
        wraplength=410,
        justify="left",
    ).pack(fill="x", pady=(2, 0))

    form = tk.Frame(pair_card, bg=SURFACE)
    form.pack(fill="x", pady=(4, 12))
    form.columnconfigure(1, weight=1)

    tk.Label(form, text="Địa chỉ Máy Mẹ (HTTPS):", bg=SURFACE, fg=INK, font=("Segoe UI", 9, "bold")).grid(
        row=0, column=0, sticky="w", pady=6, padx=(0, 10)
    )
    ttk.Entry(form, textvariable=origin_var, style="OGK.TEntry").grid(row=0, column=1, sticky="ew", pady=6)

    tk.Label(form, text="Mã ghép đôi 8 ký tự:", bg=SURFACE, fg=INK, font=("Segoe UI", 9, "bold")).grid(
        row=1, column=0, sticky="w", pady=6, padx=(0, 10)
    )
    code_entry = ttk.Entry(form, textvariable=pair_code_var, width=18, style="OGK.TEntry", font=("Consolas", 11, "bold"))
    code_entry.grid(row=1, column=1, sticky="w", pady=6)

    btn_pair_and_run = tk.Button(
        pair_card,
        text="Ghép đôi hồ sơ thử & chạy mô phỏng",
        bg=ACCENT,
        fg="#FFFFFF",
        activebackground=ACCENT_HOVER,
        activeforeground="#FFFFFF",
        relief="flat",
        bd=0,
        padx=18,
        pady=10,
        font=("Segoe UI", 10, "bold"),
        cursor="hand2",
    )
    btn_pair_and_run.pack(fill="x", pady=(4, 8))

    tk.Label(
        pair_card,
        textvariable=pair_status_var,
        bg=SURFACE,
        fg=MUTED,
        font=("Segoe UI", 9),
        anchor="w",
        wraplength=460,
        justify="left",
    ).pack(fill="x")

    # --- Màn hình Bảng Máy Trẻ (ChildBoard) ---
    child_mode_area = tk.Frame(root, bg=CANVAS)
    c_foot_outer = tk.Frame(child_mode_area, bg=BORDER)
    c_foot_outer.pack(side="bottom", fill="x")
    c_foot = tk.Frame(c_foot_outer, bg=SURFACE, padx=14, pady=7)
    c_foot.pack(fill="x", pady=(1, 0))
    c_foot_lbl = tk.Label(
        c_foot,
        text="Chế độ mô phỏng Máy Trẻ — dùng hồ sơ thử nghiệm, Windows vẫn hoạt động bình thường.",
        bg=SURFACE,
        fg=MUTED,
        font=("Segoe UI", 9),
        anchor="w",
    )
    c_foot_lbl.pack(side="left", fill="x", expand=True)
    btn_parent_unlock = tk.Button(
        c_foot,
        text="Phụ huynh mở khóa...",
        bg="#F1F5F9",
        fg=INK,
        activebackground="#E2E8F0",
        activeforeground=INK,
        relief="flat",
        bd=0,
        padx=12,
        pady=4,
        font=("Segoe UI", 9, "bold"),
        cursor="hand2",
    )
    btn_parent_unlock.pack(side="right")

    def _sync_child_shell_appearance(pal: dict):
        c_canvas = str(pal.get("canvas", CANVAS))
        c_surface = str(pal.get("surface", SURFACE))
        c_border = str(pal.get("border") or BORDER)
        c_muted = str(pal.get("muted", MUTED))
        c_ink = str(pal.get("ink", INK))
        child_mode_area.configure(bg=c_canvas)
        c_foot_outer.configure(bg=c_border)
        c_foot.configure(bg=c_surface)
        c_foot_lbl.configure(bg=c_surface, fg=c_muted)
        if state["child_locked"]:
            root.configure(background=c_canvas)
            apply_tk_dwm_titlebar(root, c_canvas, c_ink, dark=bool(pal.get("dark", False)))

    def _close_simulated_lock_modal():
        lw = state.get("lock_win")
        if lw is not None and lw.winfo_exists():
            lw.destroy()
        state["lock_win"] = None
        state["lock_notice_var"] = None
        state["lock_header_var"] = None

    def _prompt_parent_auth(*, title: str, subtitle: str, on_verified):
        existing = state.get("unlock_win")
        if existing is not None and existing.winfo_exists():
            existing.lift()
            existing.focus_force()
            return

        dlg = tk.Toplevel(root)
        dlg.title(title)
        dlg.geometry("440x285")
        dlg.resizable(False, False)
        dlg.configure(background=CANVAS)
        dlg.transient(root)
        dlg.grab_set()
        apply_tk_dwm_titlebar(dlg, CANVAS, INK, dark=False)
        state["unlock_win"] = dlg

        body = tk.Frame(dlg, bg=SURFACE, padx=18, pady=16, highlightbackground=BORDER, highlightthickness=1)
        body.pack(fill="both", expand=True, padx=14, pady=14)
        body.columnconfigure(1, weight=1)

        tk.Label(body, text=title, bg=SURFACE, fg=INK, font=("Segoe UI", 11, "bold"), anchor="w").grid(
            row=0, column=0, columnspan=2, sticky="ew"
        )
        tk.Label(body, text=subtitle, bg=SURFACE, fg=MUTED, font=("Segoe UI", 8), anchor="w", wraplength=380, justify="left").grid(
            row=1, column=0, columnspan=2, sticky="ew", pady=(2, 10)
        )

        u_var = tk.StringVar(master=dlg, value=parent_login_var.get().strip() or "demo.parent")
        p_var = tk.StringVar(master=dlg)
        o_var = tk.StringVar(master=dlg)
        err_var = tk.StringVar(master=dlg)

        tk.Label(body, text="Tài khoản phụ huynh:", bg=SURFACE, fg=INK, font=("Segoe UI", 9, "bold")).grid(row=2, column=0, sticky="w", pady=4)
        ttk.Entry(body, textvariable=u_var, style="OGK.TEntry").grid(row=2, column=1, sticky="ew", padx=(8, 0), pady=4)
        tk.Label(body, text="Mật khẩu:", bg=SURFACE, fg=INK, font=("Segoe UI", 9, "bold")).grid(row=3, column=0, sticky="w", pady=4)
        p_entry = ttk.Entry(body, textvariable=p_var, style="OGK.TEntry", show="*")
        p_entry.grid(row=3, column=1, sticky="ew", padx=(8, 0), pady=4)
        tk.Label(body, text="Mã TOTP (nếu bật):", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).grid(row=4, column=0, sticky="w", pady=4)
        ttk.Entry(body, textvariable=o_var, style="OGK.TEntry").grid(row=4, column=1, sticky="ew", padx=(8, 0), pady=4)

        tk.Label(body, textvariable=err_var, bg=SURFACE, fg=ERR_FG, font=("Segoe UI", 8, "bold"), wraplength=370, justify="left", anchor="w").grid(
            row=5, column=0, columnspan=2, sticky="ew", pady=(6, 6)
        )

        btn_row = tk.Frame(body, bg=SURFACE)
        btn_row.grid(row=6, column=0, columnspan=2, sticky="e", pady=(4, 0))

        def close_dlg():
            if dlg.winfo_exists():
                dlg.destroy()
            state["unlock_win"] = None

        btn_cancel = tk.Button(
            btn_row, text="Hủy", bg="#F1F5F9", fg=INK, relief="flat", bd=0, padx=12, pady=6,
            font=("Segoe UI", 9), cursor="hand2", command=close_dlg,
        )
        btn_ok = tk.Button(
            btn_row, text="Xác nhận", bg=ACCENT, fg="#FFFFFF", activebackground=ACCENT_HOVER,
            activeforeground="#FFFFFF", relief="flat", bd=0, padx=14, pady=6,
            font=("Segoe UI", 9, "bold"), cursor="hand2",
        )
        btn_cancel.pack(side="right")
        btn_ok.pack(side="right", padx=(0, 8))

        def submit():
            u_val = u_var.get().strip()
            p_val = p_var.get()
            o_val = o_var.get().strip()
            if not u_val or not p_val:
                err_var.set("Hãy nhập tài khoản và mật khẩu phụ huynh.")
                return
            profile = read_child_runner_profile(ROOT)
            snapshot = state["child_snapshot"]
            child_id = snapshot.get("child_id")
            device_id = snapshot.get("device_id")
            if (not child_id or not device_id or profile.get("child_id") != child_id
                    or profile.get("device_id") != device_id or not profile.get("origin")):
                err_var.set("Chưa xác định được thiết bị và hồ sơ đã ghép đôi.")
                return
            btn_ok.configure(text="Đang kiểm tra...", state="disabled")
            err_var.set("")

            def worker():
                ok, msg = verify_parent_unlock(
                    origin=profile["origin"],
                    pins=profile.get("pins", []),
                    ca_pem=Path(profile["ca_pem"]) if profile.get("ca_pem") else None,
                    child_id=child_id,
                    device_id=device_id,
                    username=u_val,
                    password=p_val,
                    otp=o_val,
                )

                def finish():
                    if state["closing"] or not dlg.winfo_exists():
                        return
                    current = state["child_snapshot"]
                    if ok and current.get("child_id") == child_id and current.get("device_id") == device_id:
                        parent_login_var.set(u_val)
                        close_dlg()
                        on_verified(msg)
                    else:
                        btn_ok.configure(text="Xác nhận", state="normal")
                        p_var.set("")
                        err_var.set(msg if not ok else "Thiết bị đã thay đổi. Hãy xác thực lại.")
                        p_entry.focus_set()

                _schedule_ui(finish)

            Thread(target=worker, daemon=True).start()

        btn_ok.configure(command=submit)
        p_entry.bind("<Return>", lambda _e: submit())
        dlg.protocol("WM_DELETE_WINDOW", close_dlg)
        p_entry.focus_set()

    def _show_simulated_lock_modal(notice: str):
        body_text = (notice or "Đã đến giới hạn mô phỏng.") + "\n\nWindows vẫn sử dụng bình thường."
        hdr_text = "Mô phỏng giới hạn thời gian"
        existing = state.get("lock_win")
        if existing is not None and existing.winfo_exists():
            if state.get("lock_notice_var") is not None:
                state["lock_notice_var"].set(body_text)
            if state.get("lock_header_var") is not None:
                state["lock_header_var"].set(hdr_text)
            existing.lift()
            return
        lw = tk.Toplevel(root)
        lw.title("OpenGuard Kids — Mô phỏng giới hạn")
        lw.geometry("500x240")
        lw.configure(background=SURFACE)
        lw.transient(root)
        apply_tk_dwm_titlebar(lw, ERR_BG, ERR_FG, dark=False)
        state["lock_win"] = lw
        hdr_var = tk.StringVar(master=lw, value=hdr_text)
        notice_var = tk.StringVar(master=lw, value=body_text)
        state["lock_header_var"] = hdr_var
        state["lock_notice_var"] = notice_var
        top = tk.Frame(lw, bg=ERR_BG, padx=16, pady=12)
        top.pack(fill="x")
        tk.Label(top, textvariable=hdr_var, bg=ERR_BG, fg=ERR_FG, font=("Segoe UI", 12, "bold"), anchor="w").pack(fill="x")
        tk.Label(lw, textvariable=notice_var, bg=SURFACE, fg=INK, font=("Segoe UI", 10), justify="left", wraplength=460, padx=16, pady=14).pack(fill="x")

        def do_dismiss():
            child_runner.send({"cmd": "dismiss_lock"})
            _close_simulated_lock_modal()

        def request_dismiss():
            if state["child_locked"]:
                _prompt_parent_auth(
                    title="Phụ huynh gỡ khóa tạm thời",
                    subtitle="Nhập tài khoản phụ huynh quản lý hồ sơ thử nghiệm để đóng thông báo mô phỏng.",
                    on_verified=lambda _msg: do_dismiss(),
                )
            else:
                do_dismiss()

        lw.protocol("WM_DELETE_WINDOW", request_dismiss)
        tk.Button(
            lw, text="Phụ huynh gỡ khóa...", bg="#F1F5F9", fg=INK, relief="flat", bd=0,
            padx=14, pady=7, font=("Segoe UI", 9, "bold"), cursor="hand2", command=request_dismiss,
        ).pack(pady=(0, 12))

    def _refresh_child_board():
        snap = state["child_snapshot"]
        child_board.render({
            **snap,
            "state": snap.get("agent_state"),
            "version": snap.get("policy_version"),
            "server_offline": not snap.get("online"),
        })
        notice = snap.get("lock_notice") if snap.get("simulated_locked") else snap.get("notice")
        child_board.banner.set(notice or "Ứng dụng đang chạy công khai theo quy tắc của phụ huynh.")
        if notice and notice != state.get("last_child_notice"):
            child_board.add_log(notice, "lock" if snap.get("simulated_locked") else "notice")
        state["last_child_notice"] = notice
        if snap.get("job_feedback") != state.get("last_child_feedback"):
            state["last_child_feedback"] = snap.get("job_feedback")
            child_board.feedback.set(snap.get("job_feedback") or "")
            if snap.get("job_feedback") and snap["job_feedback"] != "Đã tải dữ liệu mới nhất.":
                child_board.add_log(snap["job_feedback"], "request")

    def _apply_shell_lock_view():
        if state["child_locked"]:
            if pair_area.winfo_manager():
                pair_area.pack_forget()
            if not child_mode_area.winfo_manager():
                child_mode_area.pack(fill="both", expand=True)
            root.title("OpenGuard Kids — Bảng Điều Khiển Của Trẻ")
            root.deiconify()
            root.lift()
            _sync_child_shell_appearance(child_board.palette())
        else:
            if child_mode_area.winfo_manager():
                child_mode_area.pack_forget()
            if not pair_area.winfo_manager():
                pair_area.pack(fill="both", expand=True)
            root.configure(background=CANVAS)
            apply_tk_dwm_titlebar(root, CANVAS, INK, dark=False)
            root.title("OpenGuard Kids — Mô phỏng Máy Trẻ")
        _refresh_child_board()

    def _ensure_trust_for_child() -> tuple[str, list[str], Path | None]:
        target_origin = child_inst.validate_origin(origin_var.get())
        pins = [p.strip() for p in (pin_var.get(),) if p.strip()]
        ca_path = Path(ca_var.get().strip()) if ca_var.get().strip() else None
        if not pins:
            inferred = infer_server_trust_defaults(ROOT, include_demo_profile=True)
            pins = list(inferred.get("pins") or ())
            if pins:
                pin_var.set(pins[0])
            if ca_path is None and inferred.get("ca_pem") and Path(inferred["ca_pem"]).is_file():
                ca_path = Path(inferred["ca_pem"])
                ca_var.set(str(ca_path))
        child_inst.validate_pins(pins)
        return target_origin, pins, ca_path

    def _on_child_runner_event(msg: dict):
        def apply():
            if state["closing"]:
                return
            ev = msg.get("event")
            data = msg.get("data")
            if ev in {"status", "started"} and isinstance(data, dict):
                was_enrolled = bool(state["child_snapshot"].get("enrolled"))
                state["child_snapshot"] = data
                if data.get("simulated_locked"):
                    _show_simulated_lock_modal(data.get("lock_notice", ""))
                else:
                    _close_simulated_lock_modal()
                if state["pending_pair_lock"] and ev == "started":
                    state["pending_pair_lock"] = False
                    state["child_busy"] = False
                    btn_pair_and_run.configure(state="normal", text="Ghép đôi hồ sơ thử & chạy mô phỏng")
                    if data.get("enrolled"):
                        pair_code_var.set("")
                        pair_status_var.set("")
                        state["child_locked"] = True
                        _apply_shell_lock_view()
                        return
                    child_runner.stop()
                    messagebox.showerror("OpenGuard Kids", "Ghép đôi chưa hoàn tất. Hãy kiểm tra lại mã 8 ký tự.", parent=root)
                elif not state["pending_pair_lock"] and was_enrolled and not data.get("enrolled"):
                    _close_simulated_lock_modal()
                    state["child_locked"] = False
                    _apply_shell_lock_view()
                    child_runner.stop()
                _refresh_child_board()
            elif ev == "disconnected":
                _close_simulated_lock_modal()
                state["pending_pair_lock"] = False
                state["child_busy"] = False
                btn_pair_and_run.configure(state="normal", text="Ghép đôi hồ sơ thử & chạy mô phỏng")
                state["child_snapshot"] = {
                    "running": False, "enrolled": False, "child_name": "", "device_id": "",
                    "policy_version": 0, "online": False, "remaining_sec": None, "used_sec": 0,
                    "simulated_locked": False, "lock_notice": "",
                }
                state["child_locked"] = False
                _apply_shell_lock_view()
            elif ev == "error" and isinstance(data, dict):
                err_msg = data.get("message", "Không thể kết nối hoặc mã ghép đôi không hợp lệ.")
                if state["pending_pair_lock"]:
                    state["pending_pair_lock"] = False
                    state["child_busy"] = False
                    btn_pair_and_run.configure(state="normal", text="Ghép đôi hồ sơ thử & chạy mô phỏng")
                    child_runner.stop()
                    pair_status_var.set(err_msg)
                    messagebox.showerror("OpenGuard Kids · Lỗi ghép đôi", err_msg, parent=root)
                elif state["child_locked"]:
                    prefix = "" if data.get("type") == "ValueError" else "Chưa kết nối được Máy Mẹ: "
                    child_board.feedback.set(f"{prefix}{err_msg}")
                else:
                    pair_status_var.set(err_msg)
        _schedule_ui(apply)

    def _on_child_runner_exit(_rc: int):
        def apply():
            if state["closing"]:
                return
            _close_simulated_lock_modal()
            if state["pending_pair_lock"]:
                state["pending_pair_lock"] = False
                state["child_busy"] = False
                btn_pair_and_run.configure(state="normal", text="Ghép đôi hồ sơ thử & chạy mô phỏng")
            state["child_snapshot"] = {
                **state["child_snapshot"],
                "running": False,
                "online": False,
                "simulated_locked": False,
                "lock_notice": "",
            }
            _refresh_child_board()
        _schedule_ui(apply)

    def on_pair_and_run_child():
        try:
            target_origin, pins, ca_path = _ensure_trust_for_child()
        except ValueError as exc:
            messagebox.showerror("OpenGuard Kids", str(exc), parent=root)
            return
        try:
            raw_code = validate_pairing_code_format(pair_code_var.get())
        except ValueError as exc:
            messagebox.showerror("OpenGuard Kids", str(exc), parent=root)
            code_entry.focus_set()
            return

        state["child_busy"] = True
        state["pending_pair_lock"] = True
        btn_pair_and_run.configure(state="disabled", text="Đang ghép đôi...")
        pair_status_var.set(f"Đang kết nối tới {target_origin}...")

        def worker():
            try:
                child_runner.start(
                    origin=target_origin,
                    pins=pins,
                    ca_pem=ca_path,
                    code=raw_code,
                    child_name="",
                    on_event=_on_child_runner_event,
                    on_exit=_on_child_runner_exit,
                )
            except Exception as exc:
                def fail(e=exc):
                    if state["closing"]:
                        return
                    state["child_busy"] = False
                    state["pending_pair_lock"] = False
                    btn_pair_and_run.configure(state="normal", text="Ghép đôi hồ sơ thử & chạy mô phỏng")
                    pair_status_var.set(str(e))
                    messagebox.showerror("OpenGuard Kids", str(e), parent=root)
                _schedule_ui(fail)

        Thread(target=worker, daemon=True).start()

    def _start_saved_child_runner():
        saved_meta = read_child_runner_profile(ROOT)
        try:
            if saved_meta.get("device_id") and saved_meta.get("origin") and saved_meta.get("pins"):
                target_origin = child_inst.validate_origin(saved_meta["origin"])
                pins = child_inst.validate_pins(saved_meta["pins"])
                ca_str = saved_meta.get("ca_pem") or ""
                ca_path = Path(ca_str) if ca_str and Path(ca_str).is_file() else None
            else:
                target_origin, pins, ca_path = _ensure_trust_for_child()
        except ValueError as exc:
            child_board.feedback.set(f"Chưa có cấu hình kết nối Máy Mẹ ({exc}).")
            return
        child_name = state["child_snapshot"].get("child_name", "")

        def worker():
            try:
                child_runner.start(
                    origin=target_origin,
                    pins=pins,
                    ca_pem=ca_path,
                    code="",
                    child_name=child_name,
                    on_event=_on_child_runner_event,
                    on_exit=_on_child_runner_exit,
                )
            except Exception as exc:
                def fail(e=exc):
                    if state["closing"]:
                        return
                    child_board.feedback.set(f"Không thể kết nối Máy Mẹ: {e}")
                _schedule_ui(fail)
                return

            def done():
                if state["closing"]:
                    return
                if state["child_snapshot"].get("enrolled") or child_runner.is_running():
                    state["child_locked"] = True
                    _apply_shell_lock_view()
            _schedule_ui(done)

        Thread(target=worker, daemon=True).start()

    def on_child_submit_task(task_id):
        if not child_runner.send({"cmd": "task_submit", "task_id": task_id}):
            messagebox.showwarning("OpenGuard Kids", "Máy Con chưa kết nối tới Máy Mẹ. Hãy đợi một chút rồi thử lại.", parent=root)
            return
        child_board.feedback.set("Đang gửi nhiệm vụ để bố mẹ duyệt…")

    def on_child_more_time():
        if not child_runner.send({"cmd": "more_time"}):
            messagebox.showwarning("OpenGuard Kids", "Máy Con chưa kết nối tới Máy Mẹ. Hãy đợi một chút rồi thử lại.", parent=root)
            return
        child_board.feedback.set("Đang xin bố mẹ thêm giờ…")

    def on_child_report_domain():
        domain = simpledialog.askstring("Báo trang bị chặn nhầm", "Nhập tên miền (ví dụ: school.example):", parent=root)
        if domain and domain.strip():
            if not child_runner.send({"cmd": "report_domain", "domain": domain.strip()}):
                messagebox.showwarning("OpenGuard Kids", "Máy Con chưa kết nối tới Máy Mẹ.", parent=root)
                return
            child_board.feedback.set("Đang báo trang bị chặn nhầm…")

    def on_child_refresh():
        child_runner.send({"cmd": "refresh_view"})

    def on_child_emergency():
        messagebox.showinfo(
            "OpenGuard Kids · Trợ giúp khẩn cấp",
            "Nếu em cần giúp đỡ, hãy gọi Tổng đài quốc gia bảo vệ trẻ em 111 (tongdai111.vn).\n"
            "Các trang trường học đã xác minh và dịch vụ cứu hộ khẩn cấp luôn được miễn chặn.",
            parent=root,
        )

    def on_request_parent_unlock():
        def unlocked(_msg: str):
            child_runner.stop()
            _close_simulated_lock_modal()
            state["child_locked"] = False
            _apply_shell_lock_view()

        _prompt_parent_auth(
            title="Phụ huynh mở khóa phiên mô phỏng",
            subtitle="Nhập tài khoản và mật khẩu phụ huynh để quay về màn hình ghép đôi.",
            on_verified=unlocked,
        )

    def _force_close():
        state["closing"] = True
        after_id = state.pop("ui_pump_after_id", None)
        if after_id is not None:
            try:
                root.after_cancel(after_id)
            except Exception:
                pass
        child_runner.stop()
        root.destroy()

    child_board = ChildBoard(
        child_mode_area,
        refresh=on_child_refresh,
        more_time=on_child_more_time,
        report_domain=on_child_report_domain,
        submit_task=on_child_submit_task,
        emergency=on_child_emergency,
        on_appearance_change=_sync_child_shell_appearance,
    )
    _sync_child_shell_appearance(child_board.palette())

    btn_pair_and_run.configure(command=on_pair_and_run_child)
    code_entry.bind("<Return>", lambda _e: on_pair_and_run_child())
    btn_parent_unlock.configure(command=on_request_parent_unlock)
    root.protocol("WM_DELETE_WINDOW", _force_close)

    _apply_shell_lock_view()
    _pump_ui_queue()
    if start_locked_child:
        root.after(200, _start_saved_child_runner)
    root.mainloop()
    return 0



def wait_for_server_in_cmd(proc, *, stdin_stream=None, log_fn=print) -> int:
    """Chờ server trong CMD và hỗ trợ dừng an toàn bằng lệnh 'stop'/'q' hoặc Ctrl+C."""
    if proc is None:
        return 0
    stream = sys.stdin if stdin_stream is None else stdin_stream
    stop_requested = {"flag": False}
    interactive = bool(stream is not None and getattr(stream, "isatty", lambda: False)())

    if interactive:
        log_fn("[CMD] Server đang chạy. Gõ 'stop' (hoặc 'q') rồi nhấn Enter, hoặc nhấn Ctrl+C để dừng Server an toàn.")

        def _watch_stop():
            while proc.poll() is None and not stop_requested["flag"]:
                try:
                    line = stream.readline()
                except Exception:
                    break
                if not line:
                    break
                if line.strip().lower() in {"stop", "s", "q", "quit", "exit"}:
                    stop_requested["flag"] = True
                    stop_server_process(proc)
                    log_fn("[OK] Đã dừng Server an toàn.")
                    break

        Thread(target=_watch_stop, daemon=True).start()

    try:
        rc = proc.wait()
        return 0 if stop_requested["flag"] else (0 if rc is None else int(rc))
    except KeyboardInterrupt:
        stop_server_process(proc)
        log_fn("[OK] Đã dừng Server (Ctrl+C).")
        return 0


def run_cli_menu(*, open_browser: bool = True) -> int:
    active_proc: subprocess.Popen | None = None
    atexit.register(lambda: stop_server_process(active_proc))
    try:
        while True:
            st = collect_system_status(ROOT)
            srv_running = active_proc is not None and active_proc.poll() is None
            print("\n====================================================")
            print("  OPENGUARD KIDS - TRUNG TAM DIEU KHIEN & GHEP DOI   ")
            print("====================================================")
            print(f"Server: {'DANG CHAY' if srv_running else 'DUNG'} | .venv: {'Co' if st.get('venv_ready') else 'Chua'} | Zip May Con: {'San sang' if st.get('child_zip_ready') else 'Chua'}")
            print("----------------------------------------------------")
            print("1. [Chế độ 1] Chạy đơn máy (Localhost 127.0.0.1) & Mở Web")
            print("2. [Chế độ 2] Ghép đôi 2 máy LAN/VM — MÁY MẸ (Parent Host) & Mở Web")
            print("3. [Chế độ 3] Máy Con — Mở trình cài Windows Service")
            print("4. [Máy Mẹ] Đăng nhập tạo mã ghép đôi 8 ký tự / xem thiết bị")
            print("5. [VM] Cài cố định Windows Service (install_child_agent.py --cli)")
            print("6. [Điều khiển] Dừng Server đang chạy (hoặc gõ 'stop')")
            print("7. [Đóng gói] Xuất gói OpenGuardKids-ChildPC.zip cho máy khác")
            print("8. [Kiểm thử] Chạy pytest nhanh / toàn bộ bộ test")
            print("0. Thoát (và tự dừng Server nếu đang chạy)")
            try:
                choice = input("\nChọn chức năng (0-8, hoặc 'stop'): ").strip()
            except (EOFError, KeyboardInterrupt):
                return 0
            if choice == "0":
                return 0
            try:
                if choice == "1":
                    stop_server_process(active_proc)
                    res = execute_mode_pipeline("localhost", open_browser=open_browser, root=ROOT, log_fn=print)
                    active_proc = res["proc"]
                elif choice == "2":
                    stop_server_process(active_proc)
                    cands = detect_lan_candidates_safe(ROOT)
                    default_ip = cands[0]["ip"] if cands else "ogk-lab.local"
                    if cands:
                        print("IP gợi ý:", ", ".join(f"{i['ip']} ({i['interface']})" for i in cands))
                    host = input(f"Nhập IP/tên máy chủ [{default_ip}]: ").strip() or default_ip
                    res = execute_mode_pipeline("lan-parent", host=host, open_browser=open_browser, root=ROOT, log_fn=print)
                    active_proc = res["proc"]
                elif choice == "3":
                    defaults = infer_server_trust_defaults(ROOT)
                    origin = input(f"URL Máy Mẹ [{defaults.get('origin', 'https://localhost:8443')}]: ").strip() or defaults.get("origin", "https://localhost:8443")
                    ca = input(f"CA PEM [{defaults.get('ca_pem', '')}]: ").strip() or defaults.get("ca_pem", "")
                    pin = input(f"SPKI Pin [{(defaults.get('pins') or [''])[0]}]: ").strip() or (defaults.get("pins") or [""])[0]
                    execute_mode_pipeline(
                        "lan-child", host=origin, ca_pem=Path(ca) if ca else None,
                        pins=[pin] if pin else [], open_browser=open_browser, root=ROOT, log_fn=print,
                    )
                elif choice == "4":
                    defaults = infer_server_trust_defaults(ROOT)
                    origin = input(f"Origin [{defaults.get('origin', 'https://localhost:8443')}]: ").strip() or defaults.get("origin", "https://localhost:8443")
                    pin = input(f"SPKI Pin [{(defaults.get('pins') or [''])[0]}]: ").strip() or (defaults.get("pins") or [""])[0]
                    ca = input(f"CA PEM [{defaults.get('ca_pem', '')}]: ").strip() or defaults.get("ca_pem", "")
                    user = input("Tài khoản phụ huynh [demo.parent]: ").strip() or "demo.parent"
                    from getpass import getpass
                    pw = getpass("Mật khẩu phụ huynh: ")
                    otp = input("TOTP (bỏ trống nếu không bật): ").strip()
                    client = PinnedParentClient(origin, [pin], Path(ca) if ca else None)
                    client.login(user, pw, otp)
                    kids = client.list_children()
                    for idx, row in enumerate(kids, start=1):
                        print(f"  {idx}. {row['nickname']} ({row['id']})")
                    pick = input("Chọn hồ sơ [1]: ").strip() or "1"
                    kid = kids[int(pick) - 1]
                    if input("Xác nhận đồng ý privacy-v1? Nhập YES: ").strip() == "YES":
                        code_info = client.create_pairing_code(kid["id"])
                        print(f"[OK] Mã ghép đôi: {code_info['code']} (hết hạn {code_info['expires_at']})")
                    print("Thiết bị:", client.list_devices(kid["id"]))
                elif choice == "5":
                    subprocess.run([sys.executable, str(CHILD_INST_PY), "--cli"], cwd=str(ROOT), env=child_inst.utf8_subprocess_env())
                elif choice.lower() in {"6", "s", "stop"}:
                    if stop_server_process(active_proc):
                        active_proc = None
                        print("[OK] Đã dừng Server.")
                    else:
                        print("[THÔNG BÁO] Hiện không có Server nào đang chạy từ phiên CMD này.")
                elif choice == "7":
                    cands = detect_lan_candidates_safe(ROOT)
                    default_ip = cands[0]["ip"] if cands else "ogk-lab.local"
                    host = input(f"Xuất {child_inst.DEFAULT_CHILD_ZIP_NAME} cho IP/tên [{default_ip}] (Enter để xuất, 'n' bỏ qua): ").strip()
                    if host.lower() != "n":
                        res = export_child_zip_package(root=ROOT, lan_host=host or default_ip)
                        print(f"[OK] Đã xuất tại {res['zip_path']} ({res['files']} tệp)")
                elif choice == "8":
                    sub = input("Chọn: (1) Test nhanh, (2) Toàn bộ pytest: ").strip()
                    if sub == "1":
                        subprocess.run([str(ensure_venv_python(ROOT)), "-m", "pytest", "-q", "tests/test_child_installer.py"], cwd=str(ROOT), env=child_inst.utf8_subprocess_env())
                    elif sub == "2":
                        subprocess.run([str(ensure_venv_python(ROOT)), "-m", "pytest", "-v"], cwd=str(ROOT), env=child_inst.utf8_subprocess_env())
                else:
                    print("Lựa chọn không hợp lệ.")
            except Exception as exc:
                print(f"[LOI] {exc}")
    finally:
        stop_server_process(active_proc)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gui", action="store_true", help="Mở giao diện điều khiển pywebview (mặc định).")
    parser.add_argument("--cli", action="store_true", help="Mở menu dòng lệnh tương tác.")
    parser.add_argument("--panel", choices=MODES, help="Mở giao diện GUI/CLI với chế độ được chọn sẵn.")
    parser.add_argument("--mode", choices=MODES, help="Chạy thẳng phương thức ghép đôi (localhost, lan-parent, lan-child).")
    parser.add_argument("--host", default="", help="IP/hostname Máy Mẹ (cho lan-parent) hoặc URL Origin Máy Mẹ (cho lan-child).")
    parser.add_argument("--port", type=int, default=8443, help="Cổng HTTPS (mặc định 8443).")
    parser.add_argument("--ca", help="Đường dẫn tệp CA PEM (cho lan-child).")
    parser.add_argument("--pin", action="append", default=[], help="SPKI SHA-256 pin (cho lan-child).")
    parser.add_argument("--demo-child", action="store_true",
                        help="Thử giao diện và bộ đếm với hồ sơ thử; không thực thi kiểm soát Windows.")
    parser.add_argument("--no-browser", action="store_true", help="Không tự mở trình duyệt web.")
    parser.add_argument("--status", action="store_true", help="In trạng thái hệ thống dạng JSON rồi thoát.")
    return parser


def main(argv: list[str] | None = None) -> int:
    child_inst.configure_utf8_console()
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.status:
        print(json.dumps(collect_system_status(ROOT), ensure_ascii=False, indent=2))
        return 0
    if args.demo_child and (args.cli or args.mode or args.panel not in (None, "lan-child")):
        parser.error("--demo-child mở riêng giao diện mô phỏng Máy Con")
    if args.mode and not args.gui:
        res = execute_mode_pipeline(
            args.mode,
            host=args.host,
            port=args.port,
            ca_pem=Path(args.ca) if args.ca else None,
            pins=args.pin,
            open_browser=not args.no_browser,
            root=ROOT,
            log_fn=print,
        )
        proc = res.get("proc")
        if proc is not None:
            atexit.register(lambda: stop_server_process(proc))
            return wait_for_server_in_cmd(proc)
        return res.get("installer_exit_code", 0)
    if args.cli:
        return run_cli_menu(open_browser=not args.no_browser)
    selected_panel = "lan-child" if args.demo_child else args.mode or args.panel or "localhost"
    if not args.demo_child and (ROOT / "ui" / "index.html").is_file() and os.environ.get("OGK_VENV_HANDOFF") != "1":
        import importlib.util

        if importlib.util.find_spec("webview") is None:
            venv_py = find_venv_python(ROOT)
            has_webview = False
            if venv_py is not None:
                probe = subprocess.run(
                    [str(venv_py), "-c", "import webview"],
                    cwd=str(ROOT),
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                has_webview = probe.returncode == 0
            synced = False
            if not has_webview:
                uv_cmd = find_uv_command(ROOT)
                if uv_cmd is not None and (ROOT / "uv.lock").is_file():
                    print("[THÔNG BÁO] Đang đồng bộ môi trường Desktop WebView2 vào .venv (uv sync)...")
                    sync_res = subprocess.run(
                        [*uv_cmd, "sync", "--locked", "--no-install-project"],
                        cwd=str(ROOT),
                        env=child_inst.utf8_subprocess_env(),
                    )
                    synced = sync_res.returncode == 0
                    venv_py = find_venv_python(ROOT)
            if venv_py is not None:
                try:
                    same_exe = Path(sys.executable).resolve() == venv_py.resolve()
                except OSError:
                    same_exe = False
                if synced or not same_exe:
                    env = child_inst.utf8_subprocess_env()
                    env["OGK_VENV_HANDOFF"] = "1"
                    cmd_args = [str(venv_py), str(Path(__file__).resolve()), *(sys.argv[1:] if argv is None else list(argv))]
                    completed = subprocess.run(cmd_args, cwd=str(ROOT), env=env)
                    return completed.returncode
    try:
        return launch_gui(initial_mode=selected_panel, auto_open_browser=not args.no_browser,
                          demo_child=args.demo_child)
    except Exception as exc:
        if args.gui:
            raise
        print(f"[THÔNG BÁO] Không mở được giao diện đồ họa ({exc}); chuyển sang chế độ dòng lệnh.")
        return run_cli_menu(open_browser=not args.no_browser)


if __name__ == "__main__":
    raise SystemExit(main())
