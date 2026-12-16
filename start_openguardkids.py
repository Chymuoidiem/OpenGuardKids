"""Trung tâm điều khiển một điểm vào (Unified Launcher & Control Center) cho OpenGuard Kids.

Luồng chính:
1. Chọn phương thức chạy hệ thống (Localhost / LAN-Máy Mẹ / Máy Con)
2. Tự động chuẩn bị môi trường & khởi chạy dịch vụ tương ứng
3. Chế độ Máy Con: bắt buộc ghép đôi bằng mã 8 ký tự, tự động khóa Trung Tâm Điều Khiển (cần mật khẩu phụ huynh để mở khóa hoặc tắt), hiển thị Bảng Điều Khiển Của Trẻ và tự mở Web của trẻ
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


def find_uv_command(root: Path = ROOT) -> list[str] | None:
    which_uv = shutil.which("uv")
    if which_uv:
        return [which_uv]
    local_uv = Path.home() / ".local" / "bin" / "uv.exe"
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


def format_child_detail_lines(history: list[dict] | None, tasks: list[dict] | None) -> list[str]:
    lines: list[str] = ["=== Yêu cầu & Phản hồi từ phụ huynh ==="]
    rows = history or []
    if not rows:
        lines.append("Chưa có yêu cầu nào.")
    for row in rows:
        title = "Xin thêm giờ" if row.get("kind") == "more_time" else f"Báo chặn nhầm ({row.get('domain', '')})"
        st_lbl = REQUEST_STATUS_VI.get(row.get("status", ""), row.get("status", ""))
        fb = f" — Phụ huynh: {row['feedback']}" if row.get("feedback") else ""
        lines.append(f"• {title}: {st_lbl}{fb}")

    lines.extend(["", "=== Nhiệm vụ thưởng giờ ==="])
    task_rows = tasks or []
    if not task_rows:
        lines.append("Chưa có nhiệm vụ nào.")
    for t in task_rows:
        st_lbl = TASK_STATE_VI.get(t.get("state", ""), t.get("state", ""))
        lines.append(f"• {t.get('title', '')} ({st_lbl}, +{format_duration_vi(t.get('reward_sec', 0))})")
    return lines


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


def child_view_url(origin: str) -> str:
    """Trả về URL trang gốc để truy cập giao diện xem của trẻ (child-view) trên đúng Origin máy chủ."""
    return child_inst.validate_origin(origin) + "/"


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
    import tkinter as tk
    from tkinter import filedialog, messagebox, simpledialog, ttk

    CANVAS = "#f3f5fa"
    SURFACE = "#ffffff"
    BORDER = "#dfe5f0"
    HEADER = "#2b2546"
    HEADER_SUB = "#cbd5e1"
    ACCENT = "#4f46e5"
    ACCENT_HOVER = "#4338ca"
    ACCENT_ACTIVE = "#3730a3"
    ACCENT_SOFT = "#eef2ff"
    ACCENT_BORDER = "#818cf8"
    INK = "#1e293b"
    MUTED = "#64748b"
    SUBTLE_BG = "#f8fafc"
    OK_BG, OK_BORDER, OK_FG = "#ecfdf5", "#a7f3d0", "#047857"
    WARN_BG, WARN_BORDER, WARN_FG = "#fffbeb", "#fde68a", "#b45309"
    ERR_BG, ERR_BORDER, ERR_FG = "#fef2f2", "#fecaca", "#b91c1c"
    LOG_BG, LOG_FG = "#0f172a", "#e2e8f0"

    BTN_PALETTES = {
        "primary": {
            "bg": ACCENT, "fg": "#ffffff", "hover": ACCENT_HOVER, "active": ACCENT_ACTIVE,
            "border": ACCENT, "dis_bg": "#a5b4fc", "dis_fg": "#f8fafc", "dis_border": "#a5b4fc",
            "font": ("Segoe UI", 10, "bold"), "padx": 14, "pady": 7,
        },
        "secondary": {
            "bg": "#f8fafc", "fg": INK, "hover": "#eef2ff", "active": "#e0e7ff",
            "border": "#cbd5e1", "dis_bg": "#f1f5f9", "dis_fg": "#94a3b8", "dis_border": "#e2e8f0",
            "font": ("Segoe UI", 10), "padx": 11, "pady": 7,
        },
        "ghost": {
            "bg": "#eef2ff", "fg": ACCENT, "hover": "#e0e7ff", "active": "#c7d2fe",
            "border": "#c7d2fe", "dis_bg": "#f1f5f9", "dis_fg": "#94a3b8", "dis_border": "#e2e8f0",
            "font": ("Segoe UI", 10, "bold"), "padx": 11, "pady": 7,
        },
        "safety": {
            "bg": OK_BG, "fg": OK_FG, "hover": "#d1fae5", "active": "#a7f3d0",
            "border": OK_BORDER, "dis_bg": "#f1f5f9", "dis_fg": "#94a3b8", "dis_border": "#e2e8f0",
            "font": ("Segoe UI", 10, "bold"), "padx": 11, "pady": 7,
        },
        "danger": {
            "bg": ERR_BG, "fg": ERR_FG, "hover": "#fee2e2", "active": "#fecaca",
            "border": ERR_BORDER, "dis_bg": "#f8fafc", "dis_fg": "#94a3b8", "dis_border": "#e2e8f0",
            "font": ("Segoe UI", 10, "bold"), "padx": 11, "pady": 7,
        },
        "compact": {
            "bg": "#ffffff", "fg": INK, "hover": "#eef2ff", "active": "#e0e7ff",
            "border": "#cbd5e1", "dis_bg": "#f1f5f9", "dis_fg": "#94a3b8", "dis_border": "#e2e8f0",
            "font": ("Segoe UI", 9, "bold"), "padx": 10, "pady": 4,
        },
        "compact_primary": {
            "bg": ACCENT, "fg": "#ffffff", "hover": ACCENT_HOVER, "active": ACCENT_ACTIVE,
            "border": ACCENT, "dis_bg": "#a5b4fc", "dis_fg": "#f8fafc", "dis_border": "#a5b4fc",
            "font": ("Segoe UI", 9, "bold"), "padx": 11, "pady": 4,
        },
        "compact_ghost": {
            "bg": "#eef2ff", "fg": ACCENT, "hover": "#e0e7ff", "active": "#c7d2fe",
            "border": "#c7d2fe", "dis_bg": "#f1f5f9", "dis_fg": "#94a3b8", "dis_border": "#e2e8f0",
            "font": ("Segoe UI", 9, "bold"), "padx": 10, "pady": 4,
        },
    }

    class StyledButton(tk.Frame):
        """Nút phẳng hiện đại có viền 1px và hiệu ứng hover, tương thích mọi nền tảng."""

        def __init__(self, parent, *, text: str, variant: str = "secondary", command=None, width: int = 0):
            self._pal = BTN_PALETTES[variant]
            super().__init__(parent, bg=self._pal["border"], bd=0, highlightthickness=0)
            btn_kwargs = {
                "text": text,
                "command": command,
                "bg": self._pal["bg"],
                "fg": self._pal["fg"],
                "activebackground": self._pal["active"],
                "activeforeground": self._pal["fg"],
                "disabledforeground": self._pal["dis_fg"],
                "font": self._pal["font"],
                "bd": 0,
                "relief": "flat",
                "padx": self._pal["padx"],
                "pady": self._pal["pady"],
                "cursor": "hand2",
                "highlightthickness": 0,
            }
            if width:
                btn_kwargs["width"] = width
            self.btn = tk.Button(self, **btn_kwargs)
            self.btn.pack(fill="both", expand=True, padx=1, pady=1)
            self.btn.bind("<Enter>", self._on_enter)
            self.btn.bind("<Leave>", self._on_leave)

        def _on_enter(self, _event=None):
            if str(self.btn["state"]) != "disabled":
                self.btn.configure(bg=self._pal["hover"])

        def _on_leave(self, _event=None):
            if str(self.btn["state"]) != "disabled":
                self.btn.configure(bg=self._pal["bg"])

        def configure(self, cnf=None, **kw):
            text = kw.pop("text", None)
            state_val = kw.pop("state", None)
            command = kw.pop("command", None)
            if text is not None:
                self.btn.configure(text=text)
            if command is not None:
                self.btn.configure(command=command)
            if state_val is not None:
                self.btn.configure(state=state_val)
                if state_val == "disabled":
                    super().configure(bg=self._pal["dis_border"])
                    self.btn.configure(bg=self._pal["dis_bg"], cursor="arrow")
                else:
                    super().configure(bg=self._pal["border"])
                    self.btn.configure(bg=self._pal["bg"], cursor="hand2")
            if cnf or kw:
                super().configure(cnf, **kw)

        config = configure

    def make_card(parent, *, badge: str = "", title: str = "", subtitle: str = "", pad=(14, 10)):
        outer = tk.Frame(parent, bg=BORDER, bd=0, highlightthickness=0)
        inner = tk.Frame(outer, bg=SURFACE, padx=pad[0], pady=pad[1])
        inner.pack(fill="both", expand=True, padx=1, pady=1)
        if title or badge:
            head = tk.Frame(inner, bg=SURFACE)
            head.pack(fill="x", pady=(0, 8))
            if badge:
                tk.Label(
                    head, text=badge, bg=ACCENT_SOFT, fg=ACCENT,
                    font=("Segoe UI", 8, "bold"), padx=7, pady=2,
                ).pack(side="left", padx=(0, 8))
            if title:
                tk.Label(
                    head, text=title, bg=SURFACE, fg=INK,
                    font=("Segoe UI", 10, "bold"), anchor="w",
                ).pack(side="left")
            if subtitle:
                tk.Label(
                    head, text=subtitle, bg=SURFACE, fg=MUTED,
                    font=("Segoe UI", 8), anchor="e",
                ).pack(side="right")
        return outer, inner

    def make_shield_icon(master):
        """Tạo icon chiếc khiên 24x24 thuần Tkinter (không cần tệp ảnh)."""
        try:
            img = tk.PhotoImage(master=master, width=24, height=24)
            for y in range(24):
                for x in range(24):
                    dx = abs(x - 11.5)
                    inside = (
                        (2 <= y <= 12 and dx <= 8.5)
                        or (12 < y <= 21 and dx <= 8.5 * (1.0 - ((y - 12) / 10.5) ** 1.35))
                    )
                    if inside:
                        edge = (
                            y == 2
                            or (2 < y <= 12 and dx >= 7.3)
                            or (y > 12 and dx >= 8.5 * (1.0 - ((y - 12) / 10.5) ** 1.35) - 1.3)
                        )
                        img.put("#818cf8" if edge else "#4f46e5", (x, y))
            for px, py in ((8, 12), (9, 13), (10, 14), (11, 13), (12, 12), (13, 11), (14, 10), (15, 9)):
                img.put("#ffffff", (px, py))
                img.put("#ffffff", (px, py + 1))
            return img
        except Exception:
            return None

    root = tk.Tk()
    root.title("OpenGuard Kids – Trung Tâm Điều Khiển")
    BASE_W, BASE_H = 820, 590  # +30 px for the demo.parent password row
    root.geometry(f"{BASE_W}x{BASE_H}")
    root.minsize(720, 510)
    root.configure(background=CANVAS)

    app_icon = make_shield_icon(root)
    if app_icon is not None:
        try:
            root.iconphoto(False, app_icon)
        except Exception:
            pass

    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass
    style.configure("OGK.TEntry", fieldbackground=SURFACE, foreground=INK, bordercolor="#cbd5e1",
                    lightcolor=SURFACE, darkcolor=SURFACE, padding=(8, 5))
    style.map("OGK.TEntry", bordercolor=[("focus", ACCENT)])
    style.configure("OGK.TCombobox", fieldbackground=SURFACE, background="#f1f5f9", foreground=INK,
                    bordercolor="#cbd5e1", arrowcolor=MUTED, padding=(8, 4))
    style.map("OGK.TCombobox",
              fieldbackground=[("readonly", SURFACE)],
              bordercolor=[("focus", ACCENT)],
              selectbackground=[("readonly", ACCENT_SOFT)],
              selectforeground=[("readonly", INK)])
    style.configure("OGK.TCheckbutton", background=SURFACE, foreground=INK, font=("Segoe UI", 9))
    style.map("OGK.TCheckbutton", background=[("active", SURFACE)])
    style.configure("OGK.TNotebook", background=CANVAS, borderwidth=0)
    style.configure("OGK.TNotebook.Tab", background="#e2e8f0", foreground=MUTED,
                    font=("Segoe UI", 9, "bold"), padding=(14, 7), borderwidth=0)
    style.map("OGK.TNotebook.Tab",
              background=[("selected", SURFACE), ("active", "#eef2ff")],
              foreground=[("selected", ACCENT), ("active", INK)])

    defaults = infer_server_trust_defaults(ROOT, include_demo_profile=demo_child)
    saved_profile = read_child_runner_profile(ROOT) if demo_child else {}
    initial_host = urlsplit(defaults.get("origin") or "https://localhost:8443").hostname or "localhost"
    mode_var = tk.StringVar(master=root, value=initial_mode if initial_mode in MODES else "localhost")
    lan_host_var = tk.StringVar(master=root, value=initial_host if initial_host not in {"localhost", "127.0.0.1"} else "")
    port_var = tk.StringVar(master=root, value="8443")
    origin_var = tk.StringVar(master=root, value=defaults.get("origin") or "https://localhost:8443")
    # What browsers open: the server origin, or its Tailscale HTTPS name once the server reports one.
    browser_var = tk.StringVar(master=root, value=origin_var.get())
    origin_var.trace_add("write", lambda *_: browser_var.set(origin_var.get()))
    pin_var = tk.StringVar(master=root, value=(defaults.get("pins") or [""])[0])
    ca_var = tk.StringVar(master=root, value=defaults.get("ca_pem") or "")
    open_browser_var = tk.BooleanVar(master=root, value=auto_open_browser)
    export_bundle_var = tk.BooleanVar(master=root, value=True)
    live_status_var = tk.StringVar(master=root, value="○ Chưa chạy")
    header_title_var = tk.StringVar(master=root, value="OpenGuard Kids — Trung Tâm Điều Khiển")
    header_sub_var = tk.StringVar(master=root, value="Công cụ đồng hành minh bạch · Khởi chạy Server hoặc ghép đôi Máy Con trên cùng ứng dụng")
    header_pill_var = tk.StringVar(master=root, value="○ Sẵn sàng")

    parent_login_var = tk.StringVar(master=root, value="demo.parent")
    pair_code_var = tk.StringVar(master=root)
    child_pair_headline_var = tk.StringVar(master=root, value="● Chưa ghép đôi")
    child_pair_detail_var = tk.StringVar(master=root, value="Chưa kết nối tới Máy Mẹ.")
    child_rem_var = tk.StringVar(master=root, value="Đang tải...")
    child_state_var = tk.StringVar(master=root, value="Đang kết nối với Máy Mẹ...")
    child_notice_var = tk.StringVar(master=root, value="Ứng dụng đang chạy công khai theo quy tắc của phụ huynh.")

    child_runner = ChildRunnerProcess(ROOT)
    already_paired = bool(saved_profile.get("device_id"))
    start_locked_child = bool(mode_var.get() == "lan-child" and already_paired)

    state: dict = {
        "server_proc": None,
        "server_running": False,
        "starting": False,
        "active_mode": mode_var.get(),
        "parent_client": None,
        "children": [],
        "child_busy": False,
        "pending_pair_lock": False,
        "child_locked": start_locked_child,
        "child_snapshot": {
            "running": False,
            "enrolled": already_paired,
            "child_name": saved_profile.get("child_name", ""),
            "child_id": saved_profile.get("child_id", ""),
            "device_id": saved_profile.get("device_id", ""),
            "policy_version": 0,
            "online": False,
            "remaining_sec": None,
            "used_sec": 0,
            "simulated_locked": False,
            "lock_notice": "",
            "notice": "",
            "history": [],
            "tasks": [],
        },
        "lock_win": None,
        "lock_notice_var": None,
        "lock_header_var": None,
        "unlock_win": None,
        "closing": False,
        "log_visible": False,
        "adv_win": None,
        "child_detail_sig": None,
        "last_child_panel_sig": None,
    }

    hdr_wrap = tk.Frame(root, bg=HEADER)
    hdr_wrap.pack(fill="x")
    tk.Frame(hdr_wrap, bg=ACCENT, height=3).pack(fill="x")
    hdr = tk.Frame(hdr_wrap, bg=HEADER, padx=18, pady=12)
    hdr.pack(fill="x")

    shield_cv = tk.Canvas(hdr, width=38, height=38, bg=HEADER, highlightthickness=0)
    shield_cv.pack(side="left", padx=(0, 12))
    shield_cv.create_polygon(
        19, 3, 33, 8, 33, 19, 29, 28, 19, 35, 9, 28, 5, 19, 5, 8,
        fill=ACCENT, outline="#a5b4fc", width=1.6, smooth=False,
    )
    shield_cv.create_line(13, 19, 17, 23, 25, 14, fill="#ffffff", width=2.4, capstyle="round", joinstyle="round")

    hdr_text = tk.Frame(hdr, bg=HEADER)
    hdr_text.pack(side="left", fill="x", expand=True)
    tk.Label(
        hdr_text, textvariable=header_title_var,
        bg=HEADER, fg="#ffffff", font=("Segoe UI", 13, "bold"), anchor="w",
    ).pack(fill="x")
    tk.Label(
        hdr_text, textvariable=header_sub_var,
        bg=HEADER, fg=HEADER_SUB, font=("Segoe UI", 9), anchor="w",
    ).pack(fill="x", pady=(2, 0))

    header_pill = tk.Label(
        hdr, textvariable=header_pill_var, bg="#3b345c", fg="#e2e8f0",
        font=("Segoe UI", 9, "bold"), padx=11, pady=5,
    )
    header_pill.pack(side="right", padx=(10, 0))

    main_area = tk.Frame(root, bg=CANVAS)

    step1_outer, step1_body = make_card(
        main_area, badge="BƯỚC 1", title="Chọn phương thức chạy",
        subtitle="Bấm vào một thẻ để chuyển chế độ", pad=(14, 10),
    )
    step1_outer.pack(fill="x", pady=(0, 10))

    cards_grid = tk.Frame(step1_body, bg=SURFACE)
    cards_grid.pack(fill="x")
    for idx in range(3):
        cards_grid.columnconfigure(idx, weight=1, uniform="mode_cards")

    CARD_META = {
        "localhost": ("💻", "Đơn máy (Localhost)", "Chạy nhanh Server & mở Web ngay trên máy này."),
        "lan-parent": ("📡", "Máy Mẹ (LAN / VM)", "Chọn IP LAN hoặc Tailscale và tạo thư mục cài Máy Con."),
        "lan-child": ("🛡️", "Máy Con (mô phỏng)" if demo_child else "Máy Con (Windows Service)",
                      "Thử bộ đếm với hồ sơ thử nghiệm." if demo_child else "Cài dịch vụ và ghép đôi trong khay hệ thống."),
    }
    mode_cards: dict[str, dict] = {}

    def select_mode(key: str):
        mode_var.set(key)
        sync_mode_panels()
        render_parent_password()

    for col, (key, _short, _desc) in enumerate(GUI_MODE_OPTIONS):
        icon_char, card_title, card_desc = CARD_META[key]
        card_border = tk.Frame(cards_grid, bg=BORDER, cursor="hand2")
        card_border.grid(row=0, column=col, sticky="nsew", padx=(0 if col == 0 else 5, 0 if col == 2 else 5))
        card_inner = tk.Frame(card_border, bg=SURFACE, padx=11, pady=9, cursor="hand2")
        card_inner.pack(fill="both", expand=True, padx=2, pady=2)

        top_row = tk.Frame(card_inner, bg=SURFACE, cursor="hand2")
        top_row.pack(fill="x")
        icon_lbl = tk.Label(top_row, text=icon_char, bg=SURFACE, fg=ACCENT, font=("Segoe UI Emoji", 12), cursor="hand2")
        icon_lbl.pack(side="left", padx=(0, 5))
        badge_lbl = tk.Label(top_row, text="", bg=SURFACE, fg=ACCENT, font=("Segoe UI", 8, "bold"), padx=6, pady=1, cursor="hand2")
        badge_lbl.pack(side="right")

        title_lbl = tk.Label(card_inner, text=card_title, bg=SURFACE, fg=INK, font=("Segoe UI", 10, "bold"), anchor="w", cursor="hand2")
        title_lbl.pack(fill="x", pady=(4, 2))
        desc_lbl = tk.Label(
            card_inner, text=card_desc, bg=SURFACE, fg=MUTED,
            font=("Segoe UI", 8), anchor="w", justify="left", wraplength=215, cursor="hand2",
        )
        desc_lbl.pack(fill="x")

        widgets = (card_border, card_inner, top_row, icon_lbl, badge_lbl, title_lbl, desc_lbl)
        mode_cards[key] = {
            "border": card_border, "inner": card_inner, "top": top_row,
            "icon": icon_lbl, "badge": badge_lbl, "title": title_lbl, "desc": desc_lbl,
        }
        for w in widgets:
            w.bind("<Button-1>", lambda _e, k=key: select_mode(k))
            w.bind("<Enter>", lambda _e, k=key: _hover_mode_card(k, True))
            w.bind("<Leave>", lambda _e, k=key: _hover_mode_card(k, False))

    def _style_mode_card(key: str, *, selected: bool, hovered: bool = False):
        c = mode_cards[key]
        if selected:
            bg, bd, title_fg = ACCENT_SOFT, ACCENT, ACCENT
            c["badge"].configure(text="✓ Đang chọn", bg=ACCENT, fg="#ffffff")
        elif hovered:
            bg, bd, title_fg = "#f8faff", "#a5b4fc", INK
            c["badge"].configure(text="Chọn", bg="#eef2ff", fg=ACCENT)
        else:
            bg, bd, title_fg = SURFACE, BORDER, INK
            c["badge"].configure(text="", bg=SURFACE, fg=MUTED)
        c["border"].configure(bg=bd)
        c["inner"].configure(bg=bg)
        c["top"].configure(bg=bg)
        c["icon"].configure(bg=bg)
        c["title"].configure(bg=bg, fg=title_fg)
        c["desc"].configure(bg=bg)

    def _hover_mode_card(key: str, entering: bool):
        if mode_var.get() != key:
            _style_mode_card(key, selected=False, hovered=entering)

    # demo.parent password: shown when run_app.ps1 creates the account, or after "Đặt lại".
    # The server keeps only an Argon2 hash, so an older password cannot be read back.
    parent_pw_var = tk.StringVar(master=root, value="")
    parent_pw_display = tk.StringVar(master=root, value="chưa biết · bấm Đặt lại")
    # "lan": which server the remembered password belongs to (True = LAN/VM, False = localhost).
    pw_state = {"shown": False, "busy": False, "lan": None}
    pw_buttons: list = []
    pw_toggles: list = []

    def password_mode() -> str:
        running = state["server_proc"] is not None and state["server_proc"].poll() is None
        return (state.get("active_mode") if running else None) or mode_var.get()

    def current_parent_password() -> str:
        value = parent_pw_var.get()
        return value if value and parent_password_belongs_to(pw_state["lan"], password_mode()) else ""

    def render_parent_password():
        value = current_parent_password()
        if not value:
            pw_state["shown"] = False
            parent_pw_display.set("chưa biết · bấm Đặt lại")
        else:
            parent_pw_display.set(value if pw_state["shown"] else "•" * min(len(value), 14))
        for button in pw_buttons:
            button.configure(state="disabled" if pw_state["busy"] else "normal")
        for button in pw_toggles:
            button.configure(text="Ẩn" if pw_state["shown"] and value else "Hiện")

    def set_parent_password(value: str, *, lan: bool):
        parent_pw_var.set(value)
        pw_state["lan"] = lan
        pw_state["shown"] = False  # masked until the parent presses "Hiện"
        render_parent_password()

    def toggle_parent_password():
        pw_state["shown"] = not pw_state["shown"]
        render_parent_password()

    def copy_parent_password():
        value = current_parent_password()
        if value:
            on_copy_text(value, "mật khẩu demo.parent")
        else:
            messagebox.showinfo("OpenGuard Kids", "Chưa biết mật khẩu hiện tại. Bấm 'Đặt lại' để tạo mật khẩu mới.", parent=root)

    def on_reset_parent_password():
        mode = password_mode()
        lan = mode != "localhost"
        which = "Server LAN / VM" if lan else "Server cục bộ (localhost)"
        if not messagebox.askyesno(
            "Đặt lại mật khẩu",
            f"Tạo mật khẩu mới cho demo.parent ({which})?\n\n"
            "Mật khẩu cũ sẽ không dùng được nữa và các phiên đăng nhập Web đang mở sẽ bị đăng xuất.",
            parent=root,
        ):
            return
        pw_state["busy"] = True
        render_parent_password()

        def work():
            try:
                password = reset_parent_password(ROOT, lan=lan)
            except (ValueError, OSError, subprocess.SubprocessError) as exc:
                message = str(exc)

                def failed():
                    pw_state["busy"] = False
                    render_parent_password()
                    log(f"[LỖI] Đặt lại mật khẩu: {message}")
                    messagebox.showerror("OpenGuard Kids", f"Không đặt lại được mật khẩu:\n{message}", parent=root)
                _schedule_ui(failed)
                return

            def done():
                pw_state["busy"] = False
                set_parent_password(password, lan=lan)
                log("[OK] Đã đặt lại mật khẩu demo.parent. Bấm 'Hiện' hoặc 'Sao chép' ở dòng mật khẩu.")
            _schedule_ui(done)

        Thread(target=work, name="ogk-reset-password", daemon=True).start()

    def make_password_row(parent, bg, fg):
        row = tk.Frame(parent, bg=bg)
        tk.Label(row, text="demo.parent · Mật khẩu:", bg=bg, fg=fg, font=("Segoe UI", 9, "bold")).pack(side="left")
        tk.Label(row, textvariable=parent_pw_display, bg=bg, fg=INK, font=("Consolas", 10, "bold")).pack(
            side="left", padx=(8, 10))
        for text, command in (("Đặt lại", on_reset_parent_password), ("Sao chép", copy_parent_password),
                              ("Hiện", toggle_parent_password)):
            button = StyledButton(row, text=text, variant="compact", command=command)
            button.pack(side="right", padx=(5, 0))
            pw_buttons.append(button)
            if command is toggle_parent_password:
                pw_toggles.append(button)
        return row

    step2_outer, step2_body = make_card(
        main_area, badge="BƯỚC 2", title="Khởi chạy & Thao tác", pad=(14, 11),
    )
    step2_outer.pack(fill="x", pady=(0, 10))

    localhost_panel = tk.Frame(step2_body, bg=SURFACE)
    local_info = tk.Frame(localhost_panel, bg=SUBTLE_BG, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=9)
    local_info.pack(fill="x", pady=(0, 10))
    tk.Label(
        local_info,
        text="Khởi chạy Server cục bộ tại https://localhost:8443 và tự mở Web Dashboard.",
        bg=SUBTLE_BG, fg=INK, font=("Segoe UI", 9, "bold"), anchor="w",
    ).pack(fill="x")
    make_password_row(local_info, SUBTLE_BG, MUTED).pack(fill="x", pady=(4, 0))

    local_btn_row = tk.Frame(localhost_panel, bg=SURFACE)
    local_btn_row.pack(fill="x")
    btn_local_start = StyledButton(local_btn_row, text="▶  Bắt đầu & Mở Web", variant="primary")
    btn_local_open = StyledButton(local_btn_row, text="🌐  Mở Web Dashboard", variant="primary")
    btn_local_child = StyledButton(local_btn_row, text="🛡️  Thiết lập Máy Con", variant="secondary")
    btn_local_stop = StyledButton(local_btn_row, text="■  Dừng Server", variant="danger")

    lan_parent_panel = tk.Frame(step2_body, bg=SURFACE)
    lan_parent_panel.columnconfigure(1, weight=1)
    tk.Label(lan_parent_panel, text="IP LAN / Tên máy chủ:", bg=SURFACE, fg=INK, font=("Segoe UI", 9, "bold")).grid(
        row=0, column=0, sticky="w", pady=(0, 10),
    )
    host_combo = ttk.Combobox(lan_parent_panel, textvariable=lan_host_var, style="OGK.TCombobox", font=("Segoe UI", 10))
    host_combo.grid(row=0, column=1, sticky="ew", padx=(10, 8), pady=(0, 10))

    def select_tailscale():
        try:
            address = tailscale_ipv4()
        except ValueError as exc:
            messagebox.showerror("Tailscale", str(exc), parent=root)
            return
        lan_host_var.set(address)
        sync_mode_panels()
        log(f"Đã chọn Tailscale. Máy chủ sẽ chỉ lắng nghe trên {address}.")

    btn_tailscale = StyledButton(lan_parent_panel, text="Dùng IP Tailscale", variant="compact", command=select_tailscale)
    btn_tailscale.grid(row=0, column=2, sticky="e", pady=(0, 10))

    lan_btn_row = tk.Frame(lan_parent_panel, bg=SURFACE)
    lan_btn_row.grid(row=1, column=0, columnspan=2, sticky="w")
    btn_lan_start = StyledButton(lan_btn_row, text="📡  Bật Server LAN & Mở Web", variant="primary")
    btn_lan_open = StyledButton(lan_btn_row, text="🌐  Mở Web Dashboard", variant="primary")
    btn_lan_child = StyledButton(lan_btn_row, text="🛡️  Thiết lập Máy Con", variant="secondary")
    btn_lan_stop = StyledButton(lan_btn_row, text="■  Dừng Server", variant="danger")

    lan_url_strip = tk.Frame(lan_parent_panel, bg=WARN_BG, highlightbackground=WARN_BORDER, highlightthickness=1, padx=12, pady=7)
    lan_url_row = tk.Frame(lan_url_strip, bg=WARN_BG)
    lan_url_row.pack(fill="x")
    tk.Label(lan_url_row, text="Địa chỉ Web LAN:", bg=WARN_BG, fg=WARN_FG, font=("Segoe UI", 9, "bold")).pack(side="left")
    tk.Label(lan_url_row, textvariable=browser_var, bg=WARN_BG, fg=INK, font=("Consolas", 10, "bold")).pack(side="left", padx=(8, 10))
    btn_lan_copy = StyledButton(lan_url_row, text="📋 Sao chép", variant="compact")
    btn_lan_copy.pack(side="right")
    make_password_row(lan_url_strip, WARN_BG, WARN_FG).pack(fill="x", pady=(5, 0))

    try:
        import hyperv_lab
    except ImportError:  # gói Máy Con không kèm công cụ máy ảo
        hyperv_lab = None
    vm_supported = bool(hyperv_lab and not demo_child and hyperv_lab.hyperv_available())
    vm_name_var = tk.StringVar(master=root, value=hyperv_lab.DEFAULT_VM_NAME if hyperv_lab else "")
    vm_status_var = tk.StringVar(master=root, value="Mỗi thao tác hỏi UAC một lần")
    vm_buttons: list = []
    if vm_supported:
        vm_box = tk.Frame(lan_parent_panel, bg=SUBTLE_BG, highlightbackground=BORDER, highlightthickness=1, padx=10, pady=6)
        vm_box.grid(row=3, column=0, columnspan=2, sticky="ew", pady=(8, 0))
        vm_head = tk.Frame(vm_box, bg=SUBTLE_BG)
        vm_head.pack(fill="x")
        tk.Label(vm_head, text="🖥  Máy ảo Hyper-V", bg=SUBTLE_BG, fg=INK,
                 font=("Segoe UI", 9, "bold")).pack(side="left")
        tk.Label(vm_head, textvariable=vm_status_var, bg=SUBTLE_BG, fg=MUTED, font=("Segoe UI", 8),
                 anchor="w").pack(side="left", padx=(8, 0))
        ttk.Entry(vm_head, textvariable=vm_name_var, style="OGK.TEntry", width=14, font=("Consolas", 9)).pack(side="right")
        tk.Label(vm_head, text="Tên VM:", bg=SUBTLE_BG, fg=MUTED, font=("Segoe UI", 8)).pack(side="right", padx=(0, 4))
        vm_btn_row = tk.Frame(vm_box, bg=SUBTLE_BG)
        vm_btn_row.pack(fill="x", pady=(5, 0))
        for text, variant, action in (
            ("▶ Bật VM + chép gói Máy Con", "compact_primary", "start"),
            ("⏪ Về checkpoint", "compact", "restore"),
            ("📸 Tạo checkpoint", "compact", "checkpoint"),
            ("🖥 Mở VM", "compact", "console"),
            ("⏹ Tắt VM", "compact", "stop"),
        ):
            vm_button = StyledButton(vm_btn_row, text=text, variant=variant,
                                     command=lambda a=action: on_vm_action(a))
            vm_button.pack(side="left", padx=(0, 5))
            vm_buttons.append(vm_button)

    lan_child_panel = tk.Frame(step2_body, bg=SURFACE)
    if not demo_child:
        tk.Label(
            lan_child_panel, text="Cài Windows Service rồi đăng nhập tài khoản Windows của trẻ và nhập mã ghép đôi tại biểu tượng OpenGuard Kids.",
            bg=SURFACE, fg=INK, anchor="w", justify="left", wraplength=680,
        ).pack(fill="x", pady=(0, 8))
        setup_actions = tk.Frame(lan_child_panel, bg=SURFACE)
        setup_actions.pack(fill="x")
        StyledButton(setup_actions, text="Mở trình cài đặt Máy Con", variant="primary",
                     command=lambda: on_open_vm_installer()).pack(side="left")
        StyledButton(setup_actions, text="Mở bản mô phỏng", variant="secondary",
                     command=lambda: on_open_child_demo()).pack(side="left", padx=(8, 0))
    child_pair_frame = tk.Frame(lan_child_panel, bg=SURFACE)
    child_pair_frame.columnconfigure(1, weight=1)

    tk.Label(child_pair_frame, text="Địa chỉ Máy Mẹ (HTTPS):", bg=SURFACE, fg=INK, font=("Segoe UI", 9, "bold")).grid(
        row=0, column=0, sticky="w", pady=(0, 8),
    )
    ttk.Entry(child_pair_frame, textvariable=origin_var, style="OGK.TEntry", font=("Consolas", 9)).grid(
        row=0, column=1, sticky="ew", padx=(10, 0), pady=(0, 8),
    )

    code_pair_sub = tk.Frame(child_pair_frame, bg=SUBTLE_BG, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=10)
    code_pair_sub.grid(row=1, column=0, columnspan=2, sticky="ew")
    code_pair_sub.columnconfigure(1, weight=1)
    tk.Label(code_pair_sub, text="Mã ghép đôi 8 ký tự (bắt buộc):", bg=SUBTLE_BG, fg=INK, font=("Segoe UI", 9, "bold")).grid(
        row=0, column=0, sticky="w", pady=2,
    )
    code_entry = ttk.Entry(code_pair_sub, textvariable=pair_code_var, style="OGK.TEntry", width=18, font=("Consolas", 12, "bold"))
    code_entry.grid(row=0, column=1, sticky="w", padx=(10, 0), pady=2)
    tk.Label(
        code_pair_sub,
        text="Phụ huynh tạo mã ghép đôi 8 ký tự (hiệu lực 10 phút) tại Web Dashboard → Thiết bị → Ghép đôi thiết bị, hoặc trong ⚙ Nâng cao...",
        bg=SUBTLE_BG, fg=MUTED, font=("Segoe UI", 8), anchor="w", justify="left", wraplength=690,
    ).grid(row=1, column=0, columnspan=2, sticky="w", pady=(6, 0))

    child_pair_btn_row = tk.Frame(child_pair_frame, bg=SURFACE)
    child_pair_btn_row.grid(row=2, column=0, columnspan=2, sticky="w", pady=(10, 0))
    btn_pair_and_run = StyledButton(child_pair_btn_row, text="🔗  Ghép đôi hồ sơ thử & chạy mô phỏng", variant="primary")
    btn_pair_and_run.pack(side="left", padx=(0, 8))
    btn_pair_open_web = StyledButton(child_pair_btn_row, text="🌐  Mở Web của trẻ", variant="ghost")
    btn_pair_open_web.pack(side="left")

    child_active_frame = tk.Frame(lan_child_panel, bg=SURFACE)
    child_status_box = tk.Frame(child_active_frame, bg=OK_BG, highlightbackground=OK_BORDER, highlightthickness=1, padx=12, pady=10)
    child_status_box.pack(fill="x", pady=(0, 10))
    child_head_lbl = tk.Label(child_status_box, textvariable=child_pair_headline_var, bg=OK_BG, fg=OK_FG, font=("Segoe UI", 10, "bold"), anchor="w")
    child_head_lbl.pack(fill="x")
    child_detail_lbl = tk.Label(child_status_box, textvariable=child_pair_detail_var, bg=OK_BG, fg=INK, font=("Segoe UI", 9), anchor="w")
    child_detail_lbl.pack(fill="x", pady=(3, 0))

    child_active_btns = tk.Frame(child_active_frame, bg=SURFACE)
    child_active_btns.pack(fill="x")
    btn_lock_to_child = StyledButton(child_active_btns, text="🔒  Khóa về Bảng của trẻ", variant="primary")
    btn_child_web = StyledButton(child_active_btns, text="🌐  Mở lại Web của trẻ", variant="ghost")
    btn_child_toggle_run = StyledButton(child_active_btns, text="⏸  Dừng Máy Con", variant="secondary")
    btn_child_disconnect = StyledButton(child_active_btns, text="✕  Ngắt kết nối", variant="danger")
    btn_lock_to_child.pack(side="left", padx=(0, 8))
    btn_child_web.pack(side="left", padx=(0, 8))
    btn_child_toggle_run.pack(side="left", padx=(0, 8))
    btn_child_disconnect.pack(side="left")

    status_outer = tk.Frame(main_area, bg=BORDER)
    status_outer.pack(fill="x", pady=(0, 4))
    status_bar = tk.Frame(status_outer, bg=SURFACE, padx=12, pady=8)
    status_bar.pack(fill="both", expand=True, padx=1, pady=1)

    status_lbl = tk.Label(
        status_bar, textvariable=live_status_var, bg=SURFACE, fg=MUTED,
        font=("Segoe UI", 9, "bold"), anchor="w",
    )
    status_lbl.pack(side="left", fill="x", expand=True)

    btn_adv = StyledButton(status_bar, text="⚙ Nâng cao...", variant="compact")
    btn_adv.pack(side="right", padx=(6, 0))
    btn_toggle_log = StyledButton(status_bar, text="📋 Xem nhật ký", variant="compact")
    btn_toggle_log.pack(side="right")

    log_outer = tk.Frame(main_area, bg=BORDER)
    log_inner = tk.Frame(log_outer, bg=SURFACE, padx=10, pady=8)
    log_inner.pack(fill="both", expand=True, padx=1, pady=1)
    log_hdr = tk.Frame(log_inner, bg=SURFACE)
    log_hdr.pack(fill="x", pady=(0, 5))
    tk.Label(log_hdr, text="Nhật ký hoạt động", bg=SURFACE, fg=INK, font=("Segoe UI", 9, "bold")).pack(side="left")

    log_body = tk.Frame(log_inner, bg=LOG_BG)
    log_body.pack(fill="both", expand=True)
    log_scroll = ttk.Scrollbar(log_body, orient="vertical")
    log_text = tk.Text(
        log_body, height=8, wrap="word", bg=LOG_BG, fg=LOG_FG, insertbackground="#ffffff",
        font=("Consolas", 9), bd=0, padx=8, pady=6, yscrollcommand=log_scroll.set,
    )
    log_scroll.config(command=log_text.yview)
    log_scroll.pack(side="right", fill="y")
    log_text.pack(fill="both", expand=True)
    log_text.configure(state="disabled")

    def on_clear_log():
        log_text.configure(state="normal")
        log_text.delete("1.0", "end")
        log_text.configure(state="disabled")

    StyledButton(log_hdr, text="Xóa", variant="compact", command=on_clear_log).pack(side="right")

    child_mode_area = tk.Frame(root, bg=CANVAS)

    c_quota = tk.Frame(child_mode_area, bg=ACCENT_SOFT, highlightbackground=ACCENT_BORDER, highlightthickness=1, padx=16, pady=11)
    c_quota.pack(fill="x", pady=(0, 9))
    tk.Label(c_quota, text="THỜI GIAN CÒN LẠI HÔM NAY", bg=ACCENT_SOFT, fg=MUTED, font=("Segoe UI", 8, "bold")).pack(anchor="w")
    tk.Label(c_quota, textvariable=child_rem_var, bg=ACCENT_SOFT, fg=ACCENT, font=("Segoe UI", 22, "bold")).pack(anchor="w", pady=(2, 2))
    tk.Label(c_quota, textvariable=child_state_var, bg=ACCENT_SOFT, fg=INK, font=("Segoe UI", 9), anchor="w").pack(fill="x")

    c_notice = tk.Frame(child_mode_area, bg=WARN_BG, highlightbackground=WARN_BORDER, highlightthickness=1, padx=14, pady=8)
    c_notice.pack(fill="x", pady=(0, 9))
    tk.Label(c_notice, textvariable=child_notice_var, bg=WARN_BG, fg=INK, font=("Segoe UI", 9), justify="left", wraplength=740, anchor="w").pack(fill="x")

    c_act = tk.Frame(child_mode_area, bg=CANVAS)
    c_act.pack(fill="x", pady=(0, 9))
    btn_c_more_time = StyledButton(c_act, text="⏱  Xin thêm giờ", variant="primary")
    btn_c_report = StyledButton(c_act, text="⚑  Báo trang bị chặn nhầm", variant="secondary")
    btn_c_web = StyledButton(c_act, text="🌐  Mở lại Web của trẻ", variant="ghost")
    btn_c_111 = StyledButton(c_act, text="📞  Hỗ trợ 111", variant="safety")
    btn_c_refresh = StyledButton(c_act, text="↻ Làm mới", variant="compact")
    btn_c_more_time.pack(side="left", padx=(0, 8))
    btn_c_report.pack(side="left", padx=(0, 8))
    btn_c_web.pack(side="left", padx=(0, 8))
    btn_c_111.pack(side="left", padx=(0, 8))
    btn_c_refresh.pack(side="right")

    c_foot_outer = tk.Frame(child_mode_area, bg=BORDER)
    c_foot_outer.pack(side="bottom", fill="x")
    c_foot = tk.Frame(c_foot_outer, bg=SURFACE, padx=12, pady=8)
    c_foot.pack(fill="both", expand=True, padx=1, pady=1)
    tk.Label(
        c_foot,
        text="🔒 Trung Tâm Điều Khiển đang khóa · Không thể tắt hoặc đổi cài đặt nếu thiếu mật khẩu phụ huynh",
        bg=SURFACE, fg=MUTED, font=("Segoe UI", 9, "bold"), anchor="w",
    ).pack(side="left", fill="x", expand=True)
    btn_parent_unlock = StyledButton(c_foot, text="🔑 Phụ huynh mở khóa", variant="compact_primary")
    btn_parent_unlock.pack(side="right")

    c_det_outer, c_det_inner = make_card(
        child_mode_area, badge="MINH BẠCH", title="Phản hồi từ bố mẹ & Nhiệm vụ thưởng giờ", pad=(12, 8),
    )
    c_det_outer.pack(fill="both", expand=True, pady=(0, 9))
    child_task_pick_var = tk.StringVar(master=root)
    child_open_task_map: dict[str, str] = {}
    c_task_bar = tk.Frame(c_det_inner, bg=SURFACE)
    tk.Label(c_task_bar, text="Nộp nhiệm vụ:", bg=SURFACE, fg=INK, font=("Segoe UI", 9, "bold")).pack(side="left", padx=(0, 6))
    child_task_combo = ttk.Combobox(c_task_bar, textvariable=child_task_pick_var, state="readonly", style="OGK.TCombobox")
    child_task_combo.pack(side="left", fill="x", expand=True, padx=(0, 8))
    btn_c_submit_task = StyledButton(c_task_bar, text="✓  Em đã hoàn thành", variant="compact_primary")
    btn_c_submit_task.pack(side="right")

    c_det_wrap = tk.Frame(c_det_inner, bg=SURFACE)
    c_det_wrap.pack(fill="both", expand=True)
    c_det_scroll = ttk.Scrollbar(c_det_wrap, orient="vertical")
    child_detail_text = tk.Text(
        c_det_wrap, wrap="word", bg=SURFACE, fg=INK, font=("Segoe UI", 9),
        height=4, bd=0, yscrollcommand=c_det_scroll.set,
    )
    c_det_scroll.config(command=child_detail_text.yview)
    c_det_scroll.pack(side="right", fill="y")
    child_detail_text.pack(fill="both", expand=True)
    child_detail_text.configure(state="disabled")

    def _safe_parent(win):
        return win if (win is not None and win.winfo_exists()) else root

    def set_log_visible(show: bool):
        if state["closing"] or show == state["log_visible"] or state["child_locked"]:
            return
        state["log_visible"] = show
        if show:
            log_outer.pack(fill="both", expand=True, pady=(6, 0))
            btn_toggle_log.configure(text="▲ Ẩn nhật ký")
            max_h = max(680, min(720, root.winfo_screenheight() - 80))
            if root.winfo_height() < max_h:
                root.geometry(f"{max(root.winfo_width(), BASE_W)}x{max_h}")
        else:
            log_outer.pack_forget()
            btn_toggle_log.configure(text="📋 Xem nhật ký")
            root.geometry(f"{max(root.winfo_width(), BASE_W)}x{BASE_H}")

    def log(msg: str):
        if state["closing"]:
            return
        log_text.configure(state="normal")
        log_text.insert("end", msg.rstrip() + "\n")
        log_text.see("end")
        log_text.configure(state="disabled")

    def _browse(target: tk.StringVar, filetypes, parent_win=None):
        chosen = filedialog.askopenfilename(parent=_safe_parent(parent_win), initialdir=str(ROOT), filetypes=filetypes)
        if chosen:
            target.set(chosen)

    def _apply_shell_lock_view():
        """Hiển thị duy nhất Bảng Của Trẻ khi child_locked=True, khóa hoàn toàn Trung Tâm Điều Khiển."""
        if state["child_locked"]:
            adv = state.get("adv_win")
            if adv is not None and adv.winfo_exists():
                adv.destroy()
                state["adv_win"] = None
            if main_area.winfo_manager():
                main_area.pack_forget()
            if not child_mode_area.winfo_manager():
                child_mode_area.pack(fill="both", expand=True, padx=16, pady=(12, 10))
            root.title("OpenGuard Kids – Bảng Điều Khiển Của Trẻ")
            header_title_var.set("OpenGuard Kids — Bảng điều khiển trẻ · Mô phỏng")
            header_sub_var.set("Dùng hồ sơ thử nghiệm. Giả lập bộ đếm và cảnh báo; Windows vẫn sử dụng bình thường.")
            root.deiconify()
            root.lift()
        else:
            if child_mode_area.winfo_manager():
                child_mode_area.pack_forget()
            if not main_area.winfo_manager():
                main_area.pack(fill="both", expand=True, padx=16, pady=(12, 10))
            root.title("OpenGuard Kids – Trung Tâm Điều Khiển")
            header_title_var.set("OpenGuard Kids — Trung Tâm Điều Khiển")
            header_sub_var.set("Công cụ đồng hành minh bạch · Khởi chạy Server hoặc ghép đôi Máy Con trên cùng ứng dụng")
        _refresh_child_board()

    def _prompt_parent_auth(*, title: str, subtitle: str, on_verified):
        """Hộp thoại yêu cầu mật khẩu phụ huynh (xác thực qua Máy Mẹ + hỗ trợ TOTP)."""
        existing = state.get("unlock_win")
        if existing is not None and existing.winfo_exists():
            existing.lift()
            existing.focus_force()
            return

        dlg = tk.Toplevel(root)
        dlg.title(title)
        dlg.geometry("450x305")
        dlg.resizable(False, False)
        dlg.configure(background=CANVAS)
        dlg.transient(root)
        dlg.grab_set()
        state["unlock_win"] = dlg

        top = tk.Frame(dlg, bg=HEADER, padx=16, pady=10)
        top.pack(fill="x")
        tk.Label(top, text=f"🔑 {title}", bg=HEADER, fg="#ffffff", font=("Segoe UI", 11, "bold"), anchor="w").pack(fill="x")
        tk.Label(top, text=subtitle, bg=HEADER, fg=HEADER_SUB, font=("Segoe UI", 8), anchor="w", wraplength=410, justify="left").pack(fill="x", pady=(2, 0))

        body = tk.Frame(dlg, bg=SURFACE, padx=16, pady=14, highlightbackground=BORDER, highlightthickness=1)
        body.pack(fill="both", expand=True, padx=14, pady=12)
        body.columnconfigure(1, weight=1)

        u_var = tk.StringVar(master=dlg, value=parent_login_var.get().strip() or "demo.parent")
        p_var = tk.StringVar(master=dlg)
        o_var = tk.StringVar(master=dlg)
        err_var = tk.StringVar(master=dlg)

        tk.Label(body, text="Tài khoản phụ huynh:", bg=SURFACE, fg=INK, font=("Segoe UI", 9, "bold")).grid(row=0, column=0, sticky="w", pady=4)
        ttk.Entry(body, textvariable=u_var, style="OGK.TEntry").grid(row=0, column=1, sticky="ew", padx=(8, 0), pady=4)
        tk.Label(body, text="Mật khẩu:", bg=SURFACE, fg=INK, font=("Segoe UI", 9, "bold")).grid(row=1, column=0, sticky="w", pady=4)
        p_entry = ttk.Entry(body, textvariable=p_var, style="OGK.TEntry", show="*")
        p_entry.grid(row=1, column=1, sticky="ew", padx=(8, 0), pady=4)
        tk.Label(body, text="Mã TOTP (nếu bật):", bg=SURFACE, fg=MUTED, font=("Segoe UI", 9)).grid(row=2, column=0, sticky="w", pady=4)
        ttk.Entry(body, textvariable=o_var, style="OGK.TEntry").grid(row=2, column=1, sticky="ew", padx=(8, 0), pady=4)

        tk.Label(body, textvariable=err_var, bg=SURFACE, fg=ERR_FG, font=("Segoe UI", 8, "bold"), wraplength=380, justify="left", anchor="w").grid(
            row=3, column=0, columnspan=2, sticky="ew", pady=(6, 6),
        )

        btn_row = tk.Frame(body, bg=SURFACE)
        btn_row.grid(row=4, column=0, columnspan=2, sticky="e", pady=(4, 0))

        def close_dlg():
            if dlg.winfo_exists():
                dlg.destroy()
            state["unlock_win"] = None

        btn_ok = StyledButton(btn_row, text="Xác nhận", variant="compact_primary")
        btn_cancel = StyledButton(btn_row, text="Hủy", variant="compact", command=close_dlg)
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

    def on_request_parent_unlock():
        def unlocked(msg: str):
            state["child_locked"] = False
            _apply_shell_lock_view()
            _refresh_action_buttons()
            log(f"[OK] Phụ huynh đã mở khóa Trung Tâm Điều Khiển ({msg}).")

        _prompt_parent_auth(
            title="Mở khóa Trung Tâm Điều Khiển",
            subtitle="Nhập tài khoản & mật khẩu phụ huynh để truy cập cài đặt hệ thống.",
            on_verified=unlocked,
        )

    def on_lock_to_child_mode():
        state["child_locked"] = True
        _apply_shell_lock_view()
        _refresh_action_buttons()
        log("> Đã khóa Trung Tâm Điều Khiển — chỉ cho phép sử dụng Bảng của trẻ.")

    def _close_simulated_lock_modal():
        lw = state.get("lock_win")
        if lw is not None and lw.winfo_exists():
            lw.destroy()
        state["lock_win"] = None
        state["lock_notice_var"] = None
        state["lock_header_var"] = None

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
        lw.title("OpenGuard Kids – Mô phỏng giới hạn")
        lw.geometry("500x245")
        lw.configure(background=SURFACE)
        lw.transient(root)
        state["lock_win"] = lw
        hdr_var = tk.StringVar(master=lw, value=hdr_text)
        notice_var = tk.StringVar(master=lw, value=body_text)
        state["lock_header_var"] = hdr_var
        state["lock_notice_var"] = notice_var
        top = tk.Frame(lw, bg=ERR_BG, padx=16, pady=12)
        top.pack(fill="x")
        tk.Label(
            top, textvariable=hdr_var, bg=ERR_BG, fg=ERR_FG,
            font=("Segoe UI", 12, "bold"), anchor="w",
        ).pack(fill="x")
        tk.Label(
            lw,
            textvariable=notice_var,
            bg=SURFACE, fg=INK, font=("Segoe UI", 10), justify="left", wraplength=460, padx=16, pady=14,
        ).pack(fill="x")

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
        StyledButton(lw, text="🔑 Phụ huynh gỡ khóa...", variant="secondary", command=request_dismiss).pack(pady=(0, 12))

    def _refresh_child_board():
        snap = state["child_snapshot"]
        rem = snap.get("remaining_sec")
        has_quota_data = rem is not None or bool(snap.get("transparency")) or int(snap.get("policy_version") or 0) > 0
        if not has_quota_data:
            child_rem_var.set("Đang tải...")
        elif rem is None:
            child_rem_var.set("Không giới hạn")
        else:
            child_rem_var.set(f"{format_countdown_clock(rem)}  ({format_duration_vi(rem)})")
        now_ts = int(snap.get("server_now") or time.time())
        pause_until = int(snap.get("pause_until") or 0)
        override_until = int(snap.get("override_until") or 0)
        online_txt = "Đang kết nối (Online)" if snap.get("online") else ("Đang đồng bộ..." if snap.get("running") else "Đang dừng")
        if snap.get("simulated_locked"):
            online_txt = f"{online_txt} · 🔒 Đang khóa"
        elif pause_until > now_ts:
            online_txt = f"{online_txt} · ⏸ Tạm dừng giới hạn"
        elif override_until > now_ts:
            online_txt = f"{online_txt} · 🔓 Đã mở khóa"
        used_txt = format_countdown_clock(snap.get("used_sec") or 0)
        child_state_var.set(
            f"Hồ sơ: {snap.get('child_name') or '(chưa rõ)'} · {online_txt} · Đã dùng hôm nay: {used_txt} · Policy v{snap.get('policy_version', 0)}"
        )
        notice_txt = (
            snap.get("lock_notice") if snap.get("simulated_locked")
            else (snap.get("notice") or snap.get("job_feedback") or "Ứng dụng đang chạy công khai theo quy tắc của phụ huynh.")
        )
        child_notice_var.set(notice_txt)

        history = snap.get("history") or []
        tasks = snap.get("tasks") or []
        open_tasks = [t for t in tasks if t.get("state") == "open"]
        open_sig = tuple((t.get("id", ""), t.get("title", ""), t.get("reward_sec", 0)) for t in open_tasks)
        if open_sig != state.get("child_open_tasks_sig"):
            state["child_open_tasks_sig"] = open_sig
            child_open_task_map.clear()
            labels = []
            for t in open_tasks:
                tid = str(t.get("id") or "")
                lbl = f"{t.get('title', 'Nhiệm vụ')} (+{format_duration_vi(t.get('reward_sec', 0))})"
                if lbl in child_open_task_map:
                    lbl = f"{lbl} [{tid[:6]}]"
                child_open_task_map[lbl] = tid
                labels.append(lbl)
            child_task_combo["values"] = labels
            if labels:
                if child_task_pick_var.get() not in child_open_task_map:
                    child_task_pick_var.set(labels[0])
                if not c_task_bar.winfo_manager():
                    c_task_bar.pack(side="bottom", fill="x", pady=(6, 0), before=c_det_wrap)
            else:
                child_task_pick_var.set("")
                if c_task_bar.winfo_manager():
                    c_task_bar.pack_forget()

        detail_sig = json.dumps({"history": history, "tasks": tasks}, ensure_ascii=False, sort_keys=True)
        if detail_sig != state.get("child_detail_sig"):
            state["child_detail_sig"] = detail_sig
            lines = format_child_detail_lines(history, tasks)
            scroll_top, _ = child_detail_text.yview()
            child_detail_text.configure(state="normal")
            child_detail_text.delete("1.0", "end")
            child_detail_text.insert("1.0", "\n".join(lines))
            child_detail_text.configure(state="disabled")
            child_detail_text.yview_moveto(scroll_top)

    def on_child_submit_task():
        selected = child_task_pick_var.get()
        task_id = child_open_task_map.get(selected, "")
        if not task_id:
            return
        if not child_runner.send({"cmd": "task_submit", "task_id": task_id}):
            messagebox.showwarning("OpenGuard Kids", "Máy Con chưa kết nối tới Máy Mẹ. Hãy đợi một chút rồi thử lại.", parent=root)
            return
        child_notice_var.set("Đã gửi hoàn thành nhiệm vụ để bố mẹ duyệt.")
        log(f"> Đã gửi hoàn thành nhiệm vụ '{selected}' tới phụ huynh.")

    def on_child_more_time():
        if not child_runner.send({"cmd": "more_time"}):
            messagebox.showwarning("OpenGuard Kids", "Máy Con chưa kết nối tới Máy Mẹ. Hãy đợi một chút rồi thử lại.", parent=root)
            return
        child_notice_var.set("Đã gửi yêu cầu Xin thêm giờ tới bố mẹ.")
        log("> Đã gửi yêu cầu Xin thêm giờ tới phụ huynh.")

    def on_child_report_domain():
        domain = simpledialog.askstring("Báo trang bị chặn nhầm", "Nhập tên miền (ví dụ: school.example):", parent=root)
        if domain and domain.strip():
            if not child_runner.send({"cmd": "report_domain", "domain": domain.strip()}):
                messagebox.showwarning("OpenGuard Kids", "Máy Con chưa kết nối tới Máy Mẹ.", parent=root)
                return
            child_notice_var.set(f"Đã gửi báo chặn nhầm cho trang '{domain.strip()}' tới bố mẹ.")
            log(f"> Đã gửi báo chặn nhầm cho tên miền '{domain.strip()}'.")

    def on_child_refresh():
        child_runner.send({"cmd": "refresh_view"})

    def on_child_emergency():
        messagebox.showinfo(
            "OpenGuard Kids · Trợ giúp khẩn cấp",
            "Nếu em cần giúp đỡ, hãy gọi Tổng đài quốc gia bảo vệ trẻ em 111 (tongdai111.vn).\n"
            "Các trang trường học đã xác minh và dịch vụ cứu hộ khẩn cấp luôn được miễn chặn.",
            parent=root,
        )

    def _refresh_child_panel():
        if not demo_child:
            return
        snap = state["child_snapshot"]
        enrolled = bool(snap.get("enrolled"))
        running = bool(snap.get("running") and child_runner.is_running())
        if enrolled != state.get("last_child_panel_sig"):
            state["last_child_panel_sig"] = enrolled
            child_pair_frame.pack_forget()
            child_active_frame.pack_forget()
            if enrolled:
                child_active_frame.pack(fill="x")
            else:
                child_pair_frame.pack(fill="x")

        if enrolled:
            dev_short = (snap.get("device_id") or "")[:8] or "—"
            name_str = snap.get("child_name") or snap.get("child_id", "")[:8] or "Hồ sơ trẻ"
            ver = snap.get("policy_version", 0)
            if running:
                prefix = "● Đã ghép đôi"
                bg, bd, fg = OK_BG, OK_BORDER, OK_FG
                online_txt = "Đang kết nối (Online)" if snap.get("online") else "Đang đồng bộ..."
                btn_child_toggle_run.configure(text="⏸  Dừng Máy Con", state="normal")
            else:
                prefix = "○ Đã ghép đôi (tạm dừng)"
                bg, bd, fg = WARN_BG, WARN_BORDER, WARN_FG
                online_txt = "Chế độ chạy người dùng đã dừng"
                btn_child_toggle_run.configure(text="▶  Chạy lại Máy Con", state="normal")
            child_pair_headline_var.set(f"{prefix} · Hồ sơ: {name_str} · Thiết bị: {dev_short} · Policy v{ver}")
            rem = snap.get("remaining_sec")
            rem_txt = (
                f"{format_countdown_clock(rem)} ({format_duration_vi(rem)})"
                if rem is not None
                else ("Không giới hạn" if snap.get("transparency") or int(ver) > 0 else "Đang tải...")
            )
            used_txt = format_countdown_clock(snap.get("used_sec") or 0)
            child_pair_detail_var.set(f"Trạng thái: {online_txt} · Đã dùng: {used_txt} · Còn lại: {rem_txt}")
            child_status_box.configure(bg=bg, highlightbackground=bd)
            child_head_lbl.configure(bg=bg, fg=fg)
            child_detail_lbl.configure(bg=bg)
        else:
            btn_pair_and_run.configure(
                text="⏳  Đang xác thực mã ghép đôi..." if state["child_busy"] else "🔗  Ghép đôi hồ sơ thử & chạy mô phỏng",
                state="disabled" if state["child_busy"] else "normal",
            )
        _refresh_child_board()

    def _refresh_action_buttons():
        proc = state.get("server_proc")
        running = proc is not None and proc.poll() is None
        state["server_running"] = running
        render_parent_password()  # the running/selected server decides which password is shown
        starting = state["starting"]
        child_running = child_runner.is_running()
        host_combo.configure(state="disabled" if running or starting else "normal")
        btn_tailscale.configure(state="disabled" if running or starting else "normal")

        if running != state.get("last_srv_btn_running"):
            state["last_srv_btn_running"] = running
            for w in (btn_local_start, btn_local_open, btn_local_child, btn_local_stop):
                w.pack_forget()
            if running:
                btn_local_open.pack(side="left", padx=(0, 8))
                btn_local_child.pack(side="left", padx=(0, 8))
                btn_local_stop.pack(side="left")
            else:
                btn_local_start.pack(side="left")

            for w in (btn_lan_start, btn_lan_open, btn_lan_child, btn_lan_stop):
                w.pack_forget()
            lan_url_strip.grid_forget()
            if running:
                btn_lan_open.pack(side="left", padx=(0, 8))
                btn_lan_child.pack(side="left", padx=(0, 8))
                btn_lan_stop.pack(side="left")
                lan_url_strip.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(10, 0))
            else:
                btn_lan_start.pack(side="left")

        if not running:
            btn_local_start.configure(
                text="⏳  Đang khởi chạy..." if starting else "▶  Bắt đầu & Mở Web",
                state="disabled" if starting else "normal",
            )
            btn_lan_start.configure(
                text="⏳  Đang bật LAN..." if starting else "📡  Bật Server LAN & Mở Web",
                state="disabled" if starting else "normal",
            )

        _refresh_child_panel()

        if state["child_locked"]:
            snap = state["child_snapshot"]
            if snap.get("online"):
                header_pill_var.set("🔒 Chế độ Trẻ · Online")
                header_pill.configure(bg="#065f46", fg="#d1fae5")
            elif child_running:
                header_pill_var.set("🔒 Chế độ Trẻ · Đang đồng bộ")
                header_pill.configure(bg="#78350f", fg="#fef3c7")
            else:
                header_pill_var.set("🔒 Chế độ Trẻ")
                header_pill.configure(bg="#3b345c", fg="#e2e8f0")
            return

        if starting:
            live_status_var.set("◌ Đang khởi động dịch vụ...")
            status_lbl.configure(fg=WARN_FG)
            header_pill_var.set("◌ Đang khởi động...")
            header_pill.configure(bg="#78350f", fg="#fef3c7")
        elif running and child_running:
            live_status_var.set(f"● Server & Máy Con đang chạy · {origin_var.get().strip()}")
            status_lbl.configure(fg=OK_FG)
            header_pill_var.set("● Server + Máy Con")
            header_pill.configure(bg="#065f46", fg="#d1fae5")
        elif running:
            live_status_var.set(f"● Server đang chạy · {origin_var.get().strip()}")
            status_lbl.configure(fg=OK_FG)
            header_pill_var.set("● Server đang chạy")
            header_pill.configure(bg="#065f46", fg="#d1fae5")
        elif child_running:
            live_status_var.set(f"● Máy Con đang chạy · {origin_var.get().strip()}")
            status_lbl.configure(fg=OK_FG)
            header_pill_var.set("● Máy Con đang chạy")
            header_pill.configure(bg="#065f46", fg="#d1fae5")
        else:
            live_status_var.set("○ Chưa chạy")
            status_lbl.configure(fg=MUTED)
            header_pill_var.set("○ Chưa chạy")
            header_pill.configure(bg="#3b345c", fg="#e2e8f0")

    def refresh_environment():
        cands = detect_lan_candidates_safe(ROOT)
        host_values = [item["ip"] for item in cands] + ["ogk-lab.local", "localhost"]
        host_combo["values"] = list(dict.fromkeys(host_values))
        if not lan_host_var.get().strip() and cands:
            lan_host_var.set(cands[0]["ip"])
        _refresh_action_buttons()

    def sync_mode_panels():
        for panel in (localhost_panel, lan_parent_panel, lan_child_panel):
            panel.pack_forget()
        selected = mode_var.get()
        for k in mode_cards:
            _style_mode_card(k, selected=(k == selected))
        port = port_var.get().strip() or "8443"
        if selected == "localhost":
            localhost_panel.pack(fill="x")
            if not state["server_running"]:
                origin_var.set(f"https://localhost:{port}")
                lab_ca = _first_existing_path(ROOT, "lab-ca.pem", "data/lab-ca.pem")
                lab_cert = _first_existing_path(ROOT, "lab-cert.pem", "data/lab-cert.pem")
                if lab_ca is not None:
                    ca_var.set(str(lab_ca))
                if lab_cert is not None:
                    pin_var.set(child_inst.spki_pin_from_cert_file(lab_cert))
        elif selected == "lan-parent":
            lan_parent_panel.pack(fill="x")
            if not state["server_running"]:
                host = lan_host_var.get().strip() or "ogk-lab.local"
                origin_var.set(f"https://{host}:{port}")
                lan_ca = _first_existing_path(ROOT, "lan-ca.pem", "data/lan-ca.pem")
                lan_cert = _first_existing_path(ROOT, "lan-cert.pem", "data/lan-cert.pem")
                if lan_ca is not None:
                    ca_var.set(str(lan_ca))
                if lan_cert is not None:
                    pin_var.set(child_inst.spki_pin_from_cert_file(lan_cert))
        else:
            lan_child_panel.pack(fill="x")
            if state["child_snapshot"].get("enrolled"):
                saved_meta = read_child_runner_profile(ROOT)
                if saved_meta.get("origin") and saved_meta.get("pins"):
                    origin_var.set(saved_meta["origin"])
                    pin_var.set(saved_meta["pins"][0])
                    if saved_meta.get("ca_pem") and Path(saved_meta["ca_pem"]).is_file():
                        ca_var.set(saved_meta["ca_pem"])
        _refresh_action_buttons()

    def _stream_proc_output(proc: subprocess.Popen):
        if proc.stdout is None:
            return
        in_xml = False
        for line in proc.stdout:
            if state["closing"]:
                break
            text_line = clean_console_stream_line(line)
            stripped = text_line.strip()
            if not stripped or stripped.startswith("#< CLIXML"):
                continue
            if stripped.startswith("<Objs"):
                if "</Objs>" not in stripped:
                    in_xml = True
                continue
            if in_xml:
                if "</Objs>" in stripped:
                    in_xml = False
                continue
            if stripped.startswith("</Objs"):
                continue
            _schedule_ui(lambda l=redact_parent_password(text_line.rstrip()): log(l))
            lan = state.get("active_mode") != "localhost"
            password = parent_password_from_log(stripped, lan=lan)
            if password:
                _schedule_ui(lambda value=password, lan=lan: set_parent_password(value, lan=lan))
        if not state["closing"]:
            _schedule_ui(_refresh_action_buttons)

    def _start_mode(selected: str):
        try:
            port = _parse_port(port_var.get())
        except ValueError as exc:
            messagebox.showerror("OpenGuard Kids", str(exc), parent=root)
            return
        if state["server_proc"] is not None and state["server_proc"].poll() is None:
            messagebox.showinfo("OpenGuard Kids", "Server do Launcher bật đang chạy. Hãy bấm 'Dừng Server' trước.", parent=root)
            return
        state["starting"] = True
        state["active_mode"] = selected
        _refresh_action_buttons()

        def worker():
            try:
                host_val = lan_host_var.get().strip() if selected == "lan-parent" else origin_var.get().strip()
                export_target = DEFAULT_BUNDLE_DIR if (selected == "lan-parent" and export_bundle_var.get()) else None
                ca_path = Path(ca_var.get().strip()) if ca_var.get().strip() else None
                pins = [pin_var.get().strip()] if pin_var.get().strip() else []
                res = execute_mode_pipeline(
                    selected,
                    host=host_val,
                    port=port,
                    ca_pem=ca_path,
                    pins=pins,
                    export_dir=export_target,
                    open_browser=open_browser_var.get(),
                    root=ROOT,
                    stream_output=True,
                    on_process=lambda proc: Thread(target=_stream_proc_output, args=(proc,), daemon=True).start(),
                    log_fn=lambda m: _schedule_ui(lambda msg=m: log(msg)),
                )
            except Exception as exc:
                def fail(e=exc):
                    if state["closing"]:
                        return
                    state["starting"] = False
                    log(f"[LOI] {e}")
                    set_log_visible(True)
                    _refresh_action_buttons()
                    messagebox.showerror("OpenGuard Kids", str(e), parent=root)
                _schedule_ui(fail)
                return

            def done():
                if state["closing"]:
                    return
                state["starting"] = False
                if res.get("proc") is not None:
                    state["server_proc"] = res["proc"]
                if res.get("origin"):
                    origin_var.set(res["origin"])
                if res.get("browser_origin"):
                    browser_var.set(res["browser_origin"])
                if res.get("pin"):
                    pin_var.set(res["pin"])
                if res.get("ca_pem"):
                    ca_var.set(res["ca_pem"])
                refresh_environment()
            _schedule_ui(done)

        Thread(target=worker, daemon=True).start()

    ui_queue: queue.SimpleQueue = queue.SimpleQueue()

    def _schedule_ui(fn):
        if state["closing"]:
            return
        ui_queue.put(fn)

    def _pump_ui_queue():
        if state["closing"]:
            return
        while True:
            try:
                fn = ui_queue.get_nowait()
            except queue.Empty:
                break
            if state["closing"]:
                break
            try:
                fn()
            except Exception:
                pass
        if not state["closing"]:
            try:
                state["ui_pump_after_id"] = root.after(30, _pump_ui_queue)
            except Exception:
                pass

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
                    if data.get("enrolled"):
                        pair_code_var.set("")
                        log("[OK] Ghép đôi thành công — đã khóa Trung Tâm Điều Khiển và mở Bảng của trẻ.")
                        _enter_locked_child_mode(open_web=True)
                        return
                    child_runner.stop()
                    messagebox.showerror("OpenGuard Kids", "Ghép đôi chưa hoàn tất. Hãy kiểm tra lại mã 8 ký tự.", parent=root)
                elif not state["pending_pair_lock"] and was_enrolled and not data.get("enrolled"):
                    _close_simulated_lock_modal()
                    state["child_locked"] = False
                    _apply_shell_lock_view()
                    child_runner.stop()
                    log("[!] Thiết bị đã bị thu hồi hoặc hủy ghép đôi từ Máy Mẹ.")
                _refresh_action_buttons()
            elif ev == "disconnected":
                _close_simulated_lock_modal()
                state["pending_pair_lock"] = False
                state["child_busy"] = False
                state["child_snapshot"] = {
                    "running": False, "enrolled": False, "child_name": "", "device_id": "",
                    "policy_version": 0, "online": False, "remaining_sec": None, "used_sec": 0,
                    "simulated_locked": False, "lock_notice": "",
                }
                state["child_locked"] = False
                _apply_shell_lock_view()
                _refresh_action_buttons()
            elif ev == "error" and isinstance(data, dict):
                err_msg = data.get("message", "Không thể kết nối hoặc mã ghép đôi không hợp lệ.")
                log(f"[LOI May Con] {err_msg}")
                if state["pending_pair_lock"]:
                    state["pending_pair_lock"] = False
                    state["child_busy"] = False
                    child_runner.stop()
                    _refresh_action_buttons()
                    messagebox.showerror("OpenGuard Kids · Lỗi ghép đôi", err_msg, parent=root)
                elif not state["child_locked"]:
                    set_log_visible(True)
                else:
                    prefix = "" if data.get("type") == "ValueError" else "Chưa kết nối được Máy Mẹ: "
                    child_notice_var.set(f"{prefix}{err_msg}")
            elif ev == "log" and isinstance(data, str) and data.strip():
                log(f"[May Con] {data.strip()}")
        _schedule_ui(apply)

    def _on_child_runner_exit(_rc: int):
        def apply():
            if state["closing"]:
                return
            _close_simulated_lock_modal()
            if state["pending_pair_lock"]:
                state["pending_pair_lock"] = False
                state["child_busy"] = False
            state["child_snapshot"] = {
                **state["child_snapshot"],
                "running": False,
                "online": False,
                "simulated_locked": False,
                "lock_notice": "",
            }
            _refresh_action_buttons()
        _schedule_ui(apply)

    def _ensure_trust_for_child() -> tuple[str, list[str], Path | None]:
        target_origin = child_inst.validate_origin(origin_var.get())
        pins = [p.strip() for p in (pin_var.get(),) if p.strip()]
        ca_path = Path(ca_var.get().strip()) if ca_var.get().strip() else None
        if not pins:
            inferred = infer_server_trust_defaults(ROOT)
            pins = list(inferred.get("pins") or ())
            if pins:
                pin_var.set(pins[0])
            if ca_path is None and inferred.get("ca_pem") and Path(inferred["ca_pem"]).is_file():
                ca_path = Path(inferred["ca_pem"])
                ca_var.set(str(ca_path))
        child_inst.validate_pins(pins)
        return target_origin, pins, ca_path

    def _enter_locked_child_mode(*, open_web: bool = True):
        """Khóa Trung Tâm Điều Khiển, chỉ hiển thị Bảng Của Trẻ và mở Web của trẻ."""
        state["child_locked"] = True
        _apply_shell_lock_view()
        _refresh_action_buttons()
        if open_web and open_browser_var.get():
            on_open_child_web()

    def on_one_click_child():
        if not demo_child:
            select_mode("lan-child")
            on_open_vm_installer()
            return
        mode_var.set("lan-child")
        sync_mode_panels()
        if state["child_snapshot"].get("enrolled"):
            log(f"> Tự động chạy Máy Con đã ghép đôi và mở Bảng của trẻ ({origin_var.get().strip()}).")
            if child_runner.is_running():
                _enter_locked_child_mode(open_web=True)
            else:
                _start_saved_child_runner(lock_and_open_web=True)
        else:
            code_entry.focus_set()
            log(f"> Đã chuyển sang chế độ Máy Con — hãy nhập mã ghép đôi 8 ký tự (trỏ về {origin_var.get().strip()}).")

    def on_pair_and_run_child():
        try:
            target_origin, pins, ca_path = _ensure_trust_for_child()
        except ValueError as exc:
            messagebox.showerror("OpenGuard Kids", f"{exc}\nHãy kiểm tra SPKI Pin / CA PEM trong 'Nâng cao...'.", parent=root)
            return

        try:
            raw_code = validate_pairing_code_format(pair_code_var.get())
        except ValueError as exc:
            messagebox.showerror("OpenGuard Kids", str(exc), parent=root)
            code_entry.focus_set()
            return

        state["child_busy"] = True
        state["pending_pair_lock"] = True
        _refresh_child_panel()

        def code_worker():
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
                    log(f"[LOI] Không thể ghép đôi bằng mã: {e}")
                    _refresh_child_panel()
                    messagebox.showerror("OpenGuard Kids", str(e), parent=root)
                _schedule_ui(fail)

        Thread(target=code_worker, daemon=True).start()

    def _start_saved_child_runner(*, lock_and_open_web: bool):
        saved_meta = read_child_runner_profile(ROOT)
        try:
            if (
                saved_meta.get("device_id")
                and saved_meta.get("origin")
                and saved_meta.get("pins")
            ):
                target_origin = child_inst.validate_origin(saved_meta["origin"])
                pins = child_inst.validate_pins(saved_meta["pins"])
                ca_str = saved_meta.get("ca_pem") or ""
                ca_path = Path(ca_str) if ca_str and Path(ca_str).is_file() else None
            else:
                target_origin, pins, ca_path = _ensure_trust_for_child()
        except ValueError as exc:
            if not state["child_locked"]:
                messagebox.showerror("OpenGuard Kids", str(exc), parent=root)
            else:
                child_notice_var.set(f"Chưa có cấu hình kết nối Máy Mẹ ({exc}). Phụ huynh cần mở khóa để thiết lập.")
            return
        child_name = state["child_snapshot"].get("child_name", "")

        def worker():
            try:
                child_runner.start(
                    origin=target_origin, pins=pins, ca_pem=ca_path,
                    code="", child_name=child_name,
                    on_event=_on_child_runner_event, on_exit=_on_child_runner_exit,
                )
            except Exception as exc:
                def fail(e=exc):
                    if state["closing"]:
                        return
                    if state["child_locked"]:
                        child_notice_var.set(f"Không thể kết nối Máy Mẹ: {e}")
                    else:
                        messagebox.showerror("OpenGuard Kids", str(e), parent=root)
                _schedule_ui(fail)
                return

            def done():
                if state["closing"]:
                    return
                log("[OK] Đã khởi động Máy Con.")
                if lock_and_open_web and (state["child_snapshot"].get("enrolled") or child_runner.is_running()):
                    _enter_locked_child_mode(open_web=True)
                else:
                    _refresh_action_buttons()
            _schedule_ui(done)

        Thread(target=worker, daemon=True).start()

    def on_toggle_child_run():
        if child_runner.is_running():
            child_runner.stop()
            _close_simulated_lock_modal()
            state["child_snapshot"] = {
                **state["child_snapshot"],
                "running": False,
                "online": False,
                "simulated_locked": False,
                "lock_notice": "",
            }
            log("[OK] Đã dừng Máy Con.")
            _refresh_action_buttons()
            return
        _start_saved_child_runner(lock_and_open_web=True)

    def on_disconnect_child():
        if not messagebox.askyesno("Ngắt kết nối Máy Con", "Xóa phiên ghép đôi cục bộ trong .ogk-child-runtime để ghép lại bằng mã 8 ký tự mới?", parent=root):
            return
        child_runner.disconnect()
        _close_simulated_lock_modal()
        state["child_locked"] = False
        state["pending_pair_lock"] = False
        state["child_busy"] = False
        pair_code_var.set("")
        state["child_snapshot"] = {
            "running": False, "enrolled": False, "child_name": "", "device_id": "",
            "policy_version": 0, "online": False, "remaining_sec": None, "used_sec": 0,
            "simulated_locked": False, "lock_notice": "",
        }
        _apply_shell_lock_view()
        log("[OK] Đã ngắt kết nối Máy Con. Hãy nhập mã 8 ký tự mới để ghép đôi lại.")
        _refresh_action_buttons()

    def on_stop_server():
        stopped_any = False
        if child_runner.is_running():
            child_runner.stop()
            _close_simulated_lock_modal()
            state["child_snapshot"] = {
                **state["child_snapshot"],
                "running": False,
                "online": False,
                "simulated_locked": False,
                "lock_notice": "",
            }
            log("[OK] Đã dừng Máy Con.")
            stopped_any = True
        if stop_server_process(state.get("server_proc")):
            state["server_proc"] = None
            log("[OK] Đã dừng Server.")
            stopped_any = True
        if stopped_any:
            _refresh_action_buttons()

    def on_open_parent_web():
        url = browser_var.get().strip() or origin_var.get().strip() or "https://localhost:8443"
        log(f"> Mở Web Dashboard: {url}")
        webbrowser.open(url)

    def on_open_child_web():
        try:
            url = child_view_url(origin_var.get().strip() or "https://localhost:8443")
        except ValueError as exc:
            messagebox.showerror("OpenGuard Kids", str(exc), parent=root)
            return
        log(f"> Mở Giao diện Trẻ (child-view): {url}")
        webbrowser.open(url)

    def on_copy_text(value: str, label: str):
        cleaned = value.strip()
        if not cleaned:
            return
        root.clipboard_clear()
        root.clipboard_append(cleaned)
        log(f"[OK] Đã sao chép {label}.")

    def on_open_vm_installer():
        command = child_installer_command(
            origin=origin_var.get(), pins=[pin_var.get()], ca_pem=ca_var.get().strip(),
        )
        try:
            subprocess.Popen(command, cwd=ROOT, env=child_inst.utf8_subprocess_env())
        except OSError as exc:
            messagebox.showerror("OpenGuard Kids", f"Không mở được trình cài đặt: {exc}", parent=root)

    VM_ACTION_TITLES = {
        "start": "Bật VM & chép gói Máy Con",
        "restore": "Làm lại từ checkpoint",
        "checkpoint": "Tạo checkpoint",
        "console": "Mở cửa sổ VM",
        "stop": "Tắt VM",
    }

    def _refresh_vm_buttons():
        busy = bool(state.get("vm_busy"))
        for vm_button in vm_buttons:
            vm_button.configure(state="disabled" if busy else "normal")

    def _ask_vm_checkpoint(action: str, vm_name: str) -> str | None:
        known = state.get("vm_checkpoints") or []
        if action == "restore":
            hint = ("Checkpoint hiện có: " + ", ".join(known) + "\n\n") if known else ""
            name = simpledialog.askstring(
                "Làm lại từ checkpoint", hint + "Tên checkpoint cần khôi phục:",
                initialvalue=hyperv_lab.DEFAULT_CHECKPOINT if not known or hyperv_lab.DEFAULT_CHECKPOINT in known else known[0],
                parent=root,
            )
            if name is None:
                return None
            if not messagebox.askyesno(
                "OpenGuard Kids",
                f"VM {vm_name} sẽ quay về checkpoint '{name.strip()}'.\n"
                "Mọi thay đổi trong VM sau thời điểm đó sẽ mất.\n\nTiếp tục?",
                parent=root,
            ):
                return None
            return name
        return simpledialog.askstring(
            "Tạo checkpoint", "Tên checkpoint mới:",
            initialvalue="ogk-" + datetime.now().strftime("%d%m-%H%M"), parent=root,
        )

    def on_vm_action(action: str):
        if hyperv_lab is None or state.get("vm_busy"):
            return
        try:
            vm_name = hyperv_lab.validate_name(vm_name_var.get(), "Tên VM")
            port = _parse_port(port_var.get())
        except ValueError as exc:
            messagebox.showerror("OpenGuard Kids", str(exc), parent=root)
            return
        checkpoint = ""
        if action in ("restore", "checkpoint"):
            checkpoint = _ask_vm_checkpoint(action, vm_name)
            if checkpoint is None:
                return
            try:
                checkpoint = hyperv_lab.validate_name(checkpoint, "Tên checkpoint")
            except ValueError as exc:
                messagebox.showerror("OpenGuard Kids", str(exc), parent=root)
                return
        elif action == "stop" and not messagebox.askyesno(
                "OpenGuard Kids", f"Tắt Windows trong VM {vm_name}?", parent=root):
            return

        proc = state.get("server_proc")
        lan_running = proc is not None and proc.poll() is None and state.get("active_mode") == "lan-parent"
        origin, pin, ca = origin_var.get().strip(), pin_var.get().strip(), ca_var.get().strip()
        lan_host = lan_host_var.get().strip()
        if action in ("start", "restore") and not lan_running and not lan_host:
            messagebox.showerror("OpenGuard Kids", "Nhập IP LAN của máy này (ô IP LAN / Tên máy chủ) trước.", parent=root)
            return

        state["vm_busy"] = True
        _refresh_vm_buttons()
        set_log_visible(True)
        log(f"\n=== Máy ảo {vm_name}: {VM_ACTION_TITLES[action]} ===")

        def emit(message: str):
            _schedule_ui(lambda m=message: log(m))

        def worker():
            try:
                zip_path = None
                if action in ("start", "restore"):
                    vm_zip = Path(tempfile.gettempdir()) / "ogk-vm" / child_inst.DEFAULT_CHILD_ZIP_NAME
                    emit("Tạo gói Máy Con (.zip) khớp với Server LAN...")
                    if lan_running and origin and pin:
                        info = export_child_zip_package(zip_path=vm_zip, origin=origin, pins=[pin], ca_pem=Path(ca) if ca else None)
                    else:
                        emit("[Lưu ý] Server LAN chưa bật trong Launcher. Nhớ bấm 'Bật Server LAN' trước khi cài ở VM.")
                        info = export_child_zip_package(zip_path=vm_zip, lan_host=lan_host, port=port)
                    zip_path = Path(info["zip_path"])
                    emit(f"[OK] Gói Máy Con: Server {info['origin']} · Pin {(info['pins'] or ['?'])[0]}")
                emit("Hộp thoại UAC sẽ hiện ra: bấm Yes để cho phép điều khiển Hyper-V.")
                result = hyperv_lab.run_action(action, vm_name=vm_name, zip_path=zip_path,
                                               checkpoint=checkpoint, log_fn=emit)
            except Exception as exc:  # gồm cả VmActionCancelled (bấm No ở UAC)
                result = hyperv_lab.VmResult(False, str(exc))
            _schedule_ui(lambda r=result: finish(r))

        def finish(result):
            if state["closing"]:
                return
            state["vm_busy"] = False
            _refresh_vm_buttons()
            if result.checkpoints:
                state["vm_checkpoints"] = result.checkpoints
            if result.state:
                cps = ", ".join(state.get("vm_checkpoints") or []) or "chưa có"
                status = f"{result.state} · checkpoint: {cps}"
                vm_status_var.set(status if len(status) <= 58 else status[:57] + "…")
            if result.ok:
                log(f"[OK] {VM_ACTION_TITLES[action]} hoàn tất.")
            else:
                log(f"[LOI] {VM_ACTION_TITLES[action]}: {result.message}")
                messagebox.showerror("OpenGuard Kids", f"{VM_ACTION_TITLES[action]} thất bại:\n{result.message}", parent=root)

        Thread(target=worker, daemon=True).start()

    def on_open_child_demo():
        try:
            subprocess.Popen(
                [sys.executable, str(ROOT / "start_openguardkids.py"), "--demo-child"],
                cwd=ROOT, env=child_inst.utf8_subprocess_env(),
            )
        except OSError as exc:
            messagebox.showerror("OpenGuard Kids", f"Không mở được bản mô phỏng: {exc}", parent=root)

    def on_open_advanced():
        if state["child_locked"]:
            on_request_parent_unlock()
            return
        existing = state.get("adv_win")
        if existing is not None and existing.winfo_exists():
            existing.lift()
            existing.focus_force()
            return

        adv = tk.Toplevel(root)
        adv.title("OpenGuard Kids – Công Cụ Nâng Cao")
        adv.geometry("680x440")
        adv.minsize(620, 410)
        adv.configure(background=CANVAS)
        adv.transient(root)
        state["adv_win"] = adv

        adv_hdr = tk.Frame(adv, bg=HEADER, padx=16, pady=10)
        adv_hdr.pack(fill="x")
        tk.Label(adv_hdr, text="⚙ Công Cụ Nâng Cao", bg=HEADER, fg="#ffffff", font=("Segoe UI", 12, "bold"), anchor="w").pack(fill="x")
        tk.Label(adv_hdr, text="Cấu hình mạng/chứng chỉ TLS, tạo mã ghép đôi, đóng gói .zip & kiểm thử", bg=HEADER, fg=HEADER_SUB, font=("Segoe UI", 9), anchor="w").pack(fill="x")

        nb = ttk.Notebook(adv, style="OGK.TNotebook")
        nb.pack(fill="both", expand=True, padx=14, pady=12)

        tab_net = tk.Frame(nb, bg=SURFACE, padx=16, pady=14)
        nb.add(tab_net, text="  🌐 Kết nối & Chứng chỉ  ")
        tab_net.columnconfigure(1, weight=1)

        tk.Label(tab_net, text="Cổng HTTPS:", bg=SURFACE, fg=INK, font=("Segoe UI", 9, "bold")).grid(row=0, column=0, sticky="w", pady=5)
        port_row = tk.Frame(tab_net, bg=SURFACE)
        port_row.grid(row=0, column=1, columnspan=2, sticky="ew", pady=5)
        ttk.Entry(port_row, textvariable=port_var, style="OGK.TEntry", width=8).pack(side="left", padx=(6, 14))
        ttk.Checkbutton(port_row, text="Tự mở trình duyệt", variable=open_browser_var, style="OGK.TCheckbutton").pack(side="left", padx=(0, 12))
        ttk.Checkbutton(port_row, text="Tự xuất gói khi bật LAN", variable=export_bundle_var, style="OGK.TCheckbutton").pack(side="left")

        tk.Label(tab_net, text="URL Origin:", bg=SURFACE, fg=INK, font=("Segoe UI", 9, "bold")).grid(row=1, column=0, sticky="w", pady=5)
        ttk.Entry(tab_net, textvariable=origin_var, style="OGK.TEntry").grid(row=1, column=1, sticky="ew", padx=8, pady=5)
        StyledButton(tab_net, text="Chép URL", variant="compact", command=lambda: on_copy_text(origin_var.get(), "URL")).grid(row=1, column=2, pady=5)

        tk.Label(tab_net, text="SPKI Pin:", bg=SURFACE, fg=INK, font=("Segoe UI", 9, "bold")).grid(row=2, column=0, sticky="w", pady=5)
        ttk.Entry(tab_net, textvariable=pin_var, style="OGK.TEntry").grid(row=2, column=1, sticky="ew", padx=8, pady=5)
        StyledButton(tab_net, text="Chép Pin", variant="compact", command=lambda: on_copy_text(pin_var.get(), "SPKI Pin")).grid(row=2, column=2, pady=5)

        tk.Label(tab_net, text="CA PEM:", bg=SURFACE, fg=INK, font=("Segoe UI", 9, "bold")).grid(row=3, column=0, sticky="w", pady=5)
        ttk.Entry(tab_net, textvariable=ca_var, style="OGK.TEntry").grid(row=3, column=1, sticky="ew", padx=8, pady=5)
        StyledButton(
            tab_net, text="Chọn...", variant="compact",
            command=lambda: _browse(ca_var, [("PEM/CRT", "*.pem *.crt *.cer")], adv),
        ).grid(row=3, column=2, pady=5)

        tk.Frame(tab_net, bg=BORDER, height=1).grid(row=4, column=0, columnspan=3, sticky="ew", pady=(14, 12))
        net_btns = tk.Frame(tab_net, bg=SURFACE)
        net_btns.grid(row=5, column=0, columnspan=3, sticky="ew")
        StyledButton(net_btns, text="Mở Giao diện Trẻ (child-view)", variant="compact_ghost", command=on_open_child_web).pack(side="left", padx=(0, 8))
        StyledButton(
            net_btns, text="Khởi động lại Server", variant="compact",
            command=lambda: (on_stop_server(), _start_mode("lan-parent" if mode_var.get() == "lan-child" else mode_var.get())),
        ).pack(side="left", padx=(0, 8))

        def do_copy_firewall():
            try:
                p = _parse_port(port_var.get())
            except ValueError as exc:
                messagebox.showerror("OpenGuard Kids", str(exc), parent=_safe_parent(adv))
                return
            try:
                address = ipaddress.ip_address(lan_host_var.get().strip())
            except ValueError:
                address = None
            if address and address in ipaddress.ip_network("100.64.0.0/10"):
                messagebox.showinfo("Tailscale", "Chỉ cho phép thiết bị tin cậy đến IP Tailscale của Máy Mẹ. "
                                    "Xem docs/TAILSCALE.md.", parent=_safe_parent(adv))
                return
            on_copy_text(firewall_hint_text(p), "lệnh mở Firewall")

        StyledButton(net_btns, text="Chép lệnh Firewall", variant="compact", command=do_copy_firewall).pack(side="left")

        tab_pair = tk.Frame(nb, bg=SURFACE, padx=16, pady=14)
        nb.add(tab_pair, text="  🔑 Tạo mã ghép đôi (Máy Mẹ)  ")
        tab_pair.columnconfigure(1, weight=1)
        tab_pair.columnconfigure(3, weight=1)

        login_var = tk.StringVar(master=tab_pair, value="demo.parent")
        pw_var = tk.StringVar(master=tab_pair)
        otp_var = tk.StringVar(master=tab_pair)
        consent_var = tk.BooleanVar(master=tab_pair, value=True)
        child_pick_adv = tk.StringVar(master=tab_pair)
        generated_code_var = tk.StringVar(master=tab_pair, value="(Chưa tạo mã)")

        tk.Label(tab_pair, text="Tài khoản:", bg=SURFACE, fg=INK, font=("Segoe UI", 9, "bold")).grid(row=0, column=0, sticky="w", pady=4)
        ttk.Entry(tab_pair, textvariable=login_var, style="OGK.TEntry").grid(row=0, column=1, sticky="ew", padx=6, pady=4)
        tk.Label(tab_pair, text="Mật khẩu:", bg=SURFACE, fg=INK, font=("Segoe UI", 9, "bold")).grid(row=0, column=2, sticky="w", pady=4)
        ttk.Entry(tab_pair, textvariable=pw_var, style="OGK.TEntry", show="*").grid(row=0, column=3, sticky="ew", padx=6, pady=4)
        tk.Label(tab_pair, text="Hồ sơ trẻ:", bg=SURFACE, fg=INK, font=("Segoe UI", 9, "bold")).grid(row=1, column=0, sticky="w", pady=4)
        child_pick_combo = ttk.Combobox(tab_pair, textvariable=child_pick_adv, state="readonly", style="OGK.TCombobox")
        child_pick_combo.grid(row=1, column=1, sticky="ew", padx=6, pady=4)
        tk.Label(tab_pair, text="TOTP:", bg=SURFACE, fg=INK, font=("Segoe UI", 9, "bold")).grid(row=1, column=2, sticky="w", pady=4)
        ttk.Entry(tab_pair, textvariable=otp_var, style="OGK.TEntry").grid(row=1, column=3, sticky="ew", padx=6, pady=4)
        ttk.Checkbutton(
            tab_pair, text="Đồng ý quy tắc minh bạch (privacy-v1)", variable=consent_var, style="OGK.TCheckbutton",
        ).grid(row=2, column=0, columnspan=4, sticky="w", pady=(6, 10))

        def adv_login():
            pw = pw_var.get()
            if not login_var.get().strip() or not pw:
                messagebox.showerror("OpenGuard Kids", "Hãy nhập tài khoản và mật khẩu phụ huynh.", parent=_safe_parent(adv))
                return

            def worker():
                try:
                    c = PinnedParentClient(
                        origin_var.get().strip(), [pin_var.get().strip()],
                        Path(ca_var.get().strip()) if ca_var.get().strip() else None,
                    )
                    c.login(login_var.get(), pw, otp_var.get())
                    kids = c.list_children()
                except Exception as exc:
                    _schedule_ui(lambda e=exc: (not state["closing"]) and messagebox.showerror("OpenGuard Kids", f"Không thể đăng nhập: {e}", parent=_safe_parent(adv)))
                    return

                def done():
                    if state["closing"]:
                        return
                    state["parent_client"] = c
                    state["children"] = kids
                    labels = [f"{r['nickname']} ({r['id']})" for r in kids]
                    if adv.winfo_exists():
                        child_pick_combo["values"] = labels
                        if labels:
                            child_pick_combo.current(0)
                    log(f"[OK] Đã đăng nhập Máy Mẹ. Tìm thấy {len(kids)} hồ sơ trẻ.")
                _schedule_ui(done)
            Thread(target=worker, daemon=True).start()

        def _pick_child_id() -> str | None:
            val = child_pick_adv.get().strip()
            for r in state["children"]:
                if val == f"{r['nickname']} ({r['id']})":
                    return r["id"]
            return state["children"][0]["id"] if state["children"] else None

        def adv_gen_code():
            if not consent_var.get():
                messagebox.showwarning("OpenGuard Kids", "Cần xác nhận đồng ý privacy-v1.", parent=_safe_parent(adv))
                return
            c = state.get("parent_client")
            if c is None:
                adv_login()
                return
            cid = _pick_child_id()
            if not cid:
                messagebox.showwarning("OpenGuard Kids", "Chưa chọn hồ sơ trẻ.", parent=_safe_parent(adv))
                return

            def worker():
                try:
                    res = c.create_pairing_code(cid)
                except Exception as exc:
                    _schedule_ui(lambda e=exc: (not state["closing"]) and messagebox.showerror("OpenGuard Kids", str(e), parent=_safe_parent(adv)))
                    return

                def done():
                    if state["closing"]:
                        return
                    code = res.get("code", "")
                    generated_code_var.set(code)
                    log(f"[OK] Mã ghép đôi 8 ký tự: {code} (hết hạn {res.get('expires_at', '')}).")
                _schedule_ui(done)
            Thread(target=worker, daemon=True).start()

        def adv_list_devices():
            c = state.get("parent_client")
            if c is None:
                messagebox.showinfo("OpenGuard Kids", "Hãy bấm 'Đăng nhập & Tải hồ sơ' trước.", parent=_safe_parent(adv))
                return
            cid = _pick_child_id()

            def worker():
                try:
                    devs = c.list_devices(cid)
                except Exception as exc:
                    _schedule_ui(lambda e=exc: (not state["closing"]) and messagebox.showerror("OpenGuard Kids", str(e), parent=_safe_parent(adv)))
                    return

                def done():
                    if state["closing"]:
                        return
                    set_log_visible(True)
                    log("Thiết bị đã ghép: (chưa có)" if not devs else "\n".join(
                        [f"  - {d['id']} | {d['status']} | policy_v={d['current_policy_version']}" for d in devs]
                    ))
                _schedule_ui(done)
            Thread(target=worker, daemon=True).start()

        p_row = tk.Frame(tab_pair, bg=SURFACE)
        p_row.grid(row=3, column=0, columnspan=4, sticky="ew", pady=(0, 12))
        StyledButton(p_row, text="Đăng nhập & Tải hồ sơ", variant="compact_ghost", command=adv_login).pack(side="left", padx=(0, 8))
        StyledButton(p_row, text="Tạo mã ghép đôi", variant="compact_primary", command=adv_gen_code).pack(side="left", padx=(0, 8))
        StyledButton(
            p_row, text="Chép mã", variant="compact",
            command=lambda: on_copy_text(generated_code_var.get() if len(generated_code_var.get().strip()) == 8 else "", "mã ghép đôi"),
        ).pack(side="left", padx=(0, 8))
        StyledButton(p_row, text="Xem thiết bị", variant="compact", command=adv_list_devices).pack(side="left")

        code_strip = tk.Frame(tab_pair, bg=ACCENT_SOFT, highlightbackground=ACCENT_BORDER, highlightthickness=1, padx=14, pady=12)
        code_strip.grid(row=4, column=0, columnspan=4, sticky="ew")
        tk.Label(code_strip, text="MÃ GHÉP ĐÔI 8 KÝ TỰ:", bg=ACCENT_SOFT, fg=MUTED, font=("Segoe UI", 9, "bold")).pack(side="left")
        tk.Label(code_strip, textvariable=generated_code_var, bg=ACCENT_SOFT, fg=ACCENT, font=("Consolas", 16, "bold")).pack(side="left", padx=12)

        tab_tools = tk.Frame(nb, bg=SURFACE, padx=16, pady=14)
        nb.add(tab_tools, text="  📦 Đóng gói, VM & Kiểm thử  ")

        def do_export_zip():
            try:
                port = _parse_port(port_var.get())
            except ValueError as exc:
                messagebox.showerror("OpenGuard Kids", str(exc), parent=_safe_parent(adv))
                return
            target_file = filedialog.asksaveasfilename(
                parent=_safe_parent(adv),
                title="Lưu gói cài đặt Máy Con (.zip)",
                initialdir=str(ROOT),
                initialfile=child_inst.DEFAULT_CHILD_ZIP_NAME,
                defaultextension=".zip",
                filetypes=[("ZIP archive", "*.zip")],
            )
            if not target_file:
                return
            set_log_visible(True)

            def worker():
                try:
                    host = lan_host_var.get().strip() if mode_var.get() == "lan-parent" else ""
                    res = export_child_zip_package(
                        root=ROOT,
                        zip_path=Path(target_file),
                        lan_host=host,
                        port=port,
                        origin=origin_var.get().strip(),
                        pins=[pin_var.get().strip()] if pin_var.get().strip() else (),
                        ca_pem=Path(ca_var.get().strip()) if ca_var.get().strip() else None,
                    )
                except Exception as exc:
                    _schedule_ui(lambda e=exc: (not state["closing"]) and messagebox.showerror("OpenGuard Kids", str(e), parent=_safe_parent(adv)))
                    return

                def done():
                    if state["closing"]:
                        return
                    msg = (
                        f"Đã đóng gói thành công: {res['zip_path']}\n"
                        f"({res['files']} tệp, {res['size_bytes'] / 1024:.1f} KB — không chứa khóa bí mật hay SQLite).\n"
                        "Chép tệp .zip sang máy khác, giải nén và nhấp đúp Chay_May_Con.bat."
                    )
                    log(f"[OK] {msg.replace(chr(10), ' ')}")
                    messagebox.showinfo("OpenGuard Kids", msg, parent=_safe_parent(adv))
                _schedule_ui(done)
            Thread(target=worker, daemon=True).start()

        def do_pytest(*, quick: bool):
            set_log_visible(True)

            def worker():
                try:
                    venv_py = ensure_venv_python(ROOT)
                except Exception as exc:
                    _schedule_ui(lambda e=exc: (not state["closing"]) and messagebox.showerror("OpenGuard Kids", str(e), parent=_safe_parent(adv)))
                    return
                args = [str(venv_py), "-m", "pytest"] + (["-q", "tests/test_child_installer.py"] if quick else ["-v"])
                _schedule_ui(lambda: log(f"> Đang chạy {' '.join(args)} ..."))
                proc = subprocess.Popen(
                    args, cwd=str(ROOT), env=child_inst.utf8_subprocess_env(),
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    text=True, encoding="utf-8", errors="replace",
                    creationflags=child_inst.nowin_creationflags(),
                )
                if proc.stdout:
                    for line in proc.stdout:
                        if state["closing"]:
                            break
                        cleaned = clean_console_stream_line(line)
                        _schedule_ui(lambda l=cleaned.rstrip(): log(l))
                rc = proc.wait()
                _schedule_ui(lambda: log(f"[{'OK' if rc == 0 else 'LOI'}] pytest kết thúc với mã {rc}."))
            Thread(target=worker, daemon=True).start()

        pkg_box = tk.Frame(tab_tools, bg=SUBTLE_BG, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=10)
        pkg_box.pack(fill="x", pady=(0, 12))
        tk.Label(pkg_box, text="Triển khai sang máy trẻ / máy ảo (VM)", bg=SUBTLE_BG, fg=INK, font=("Segoe UI", 10, "bold"), anchor="w").pack(fill="x")
        tk.Label(
            pkg_box,
            text="Xuất 1 tệp .zip sạch (không chứa khóa bí mật) hoặc mở trình cài đặt Windows Service cho máy ảo.",
            bg=SUBTLE_BG, fg=MUTED, font=("Segoe UI", 9), anchor="w",
        ).pack(fill="x", pady=(2, 10))
        t_r1 = tk.Frame(pkg_box, bg=SUBTLE_BG)
        t_r1.pack(fill="x")
        StyledButton(t_r1, text="📦  Xuất gói .zip cho máy khác", variant="compact_primary", command=do_export_zip).pack(side="left", padx=(0, 8))
        StyledButton(t_r1, text="🛠  Cài cố định Windows Service (VM)", variant="compact", command=on_open_vm_installer).pack(side="left")

        qa_box = tk.Frame(tab_tools, bg=SUBTLE_BG, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=10)
        qa_box.pack(fill="x")
        tk.Label(qa_box, text="Kiểm thử tự động (pytest)", bg=SUBTLE_BG, fg=INK, font=("Segoe UI", 10, "bold"), anchor="w").pack(fill="x")
        tk.Label(
            qa_box,
            text="Kết quả chạy pytest sẽ hiển thị trực tiếp trong khung nhật ký.",
            bg=SUBTLE_BG, fg=MUTED, font=("Segoe UI", 9), anchor="w",
        ).pack(fill="x", pady=(2, 10))
        t_r2 = tk.Frame(qa_box, bg=SUBTLE_BG)
        t_r2.pack(fill="x")
        StyledButton(t_r2, text="▶ Chạy Test Nhanh", variant="compact_ghost", command=lambda: do_pytest(quick=True)).pack(side="left", padx=(0, 8))
        StyledButton(t_r2, text="▶ Chạy Toàn Bộ Test", variant="compact", command=lambda: do_pytest(quick=False)).pack(side="left")

    def _force_close():
        state["closing"] = True
        after_id = state.pop("ui_pump_after_id", None)
        if after_id is not None:
            try:
                root.after_cancel(after_id)
            except Exception:
                pass
        child_runner.stop()
        stop_server_process(state.get("server_proc"))
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", _force_close)

    btn_local_start.configure(command=lambda: _start_mode("localhost"))
    btn_local_open.configure(command=on_open_parent_web)
    btn_local_child.configure(command=on_one_click_child)
    btn_local_stop.configure(command=on_stop_server)

    btn_lan_start.configure(command=lambda: _start_mode("lan-parent"))
    btn_lan_open.configure(command=on_open_parent_web)
    btn_lan_child.configure(command=on_one_click_child)
    btn_lan_stop.configure(command=on_stop_server)
    btn_lan_copy.configure(command=lambda: on_copy_text(browser_var.get(), "địa chỉ Web LAN"))

    btn_pair_and_run.configure(command=on_pair_and_run_child)
    btn_pair_open_web.configure(command=on_open_child_web)
    code_entry.bind("<Return>", lambda _e: on_pair_and_run_child())

    btn_lock_to_child.configure(command=on_lock_to_child_mode)
    btn_child_web.configure(command=on_open_child_web)
    btn_child_toggle_run.configure(command=on_toggle_child_run)
    btn_child_disconnect.configure(command=on_disconnect_child)

    btn_toggle_log.configure(command=lambda: set_log_visible(not state["log_visible"]))
    btn_adv.configure(command=on_open_advanced)

    btn_c_more_time.configure(command=on_child_more_time)
    btn_c_report.configure(command=on_child_report_domain)
    btn_c_web.configure(command=on_open_child_web)
    btn_c_111.configure(command=on_child_emergency)
    btn_c_refresh.configure(command=on_child_refresh)
    btn_c_submit_task.configure(command=on_child_submit_task)
    btn_parent_unlock.configure(command=on_request_parent_unlock)

    sync_mode_panels()
    _apply_shell_lock_view()
    refresh_environment()
    _pump_ui_queue()
    if start_locked_child:
        root.after(200, lambda: _start_saved_child_runner(lock_and_open_web=True))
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
    parser.add_argument("--gui", action="store_true", help="Mở giao diện điều khiển Tkinter (mặc định).")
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
