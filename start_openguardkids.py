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
    return _first_existing_path(root, filename, f"data/{filename}") or (root / filename)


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
) -> dict:
    """Chuẩn bị chứng chỉ đa SAN và gói cài máy con bằng .venv Python."""
    venv_py = ensure_venv_python(root)
    cmd = [str(venv_py), str(root / "run_lan_server.py"), "--host", public_host, "--port", str(int(port)), "--prepare-only"]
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
    port: int = 8443,
    root: Path = ROOT,
    stream_output: bool = False,
) -> subprocess.Popen:
    """Khởi động run_app.ps1 ở chế độ cục bộ hoặc LAN/VM (luôn truyền -NoBrowser để launcher chủ động mở sau khi sẵn sàng)."""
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
        host_clean = public_host.strip("[]")
        listen_host = "::" if ":" in host_clean else "0.0.0.0"
        ps_args.extend([
            "-ListenHost", listen_host,
            "-PublicHost", public_host,
            "-CertFile", str(_prefer_root_or_data(root, "lan-cert.pem")),
            "-KeyFilePem", str(_prefer_root_or_data(root, "lan.key")),
            "-CaFile", str(_prefer_root_or_data(root, "lan-ca.pem")),
            "-SkipCertGen",
        ])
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
    log_fn=None,
    ready_timeout: float = 90.0,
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
        info = prepare_parent_lan_via_subprocess(selected_host, port=port, export_dir=export_dir, root=root)
        emit(f"[Bước 2] Origin LAN: {info['origin']} | SPKI Pin: {info['pin']}")
        if info.get("export_dir"):
            emit(f"[Bước 2] Đã cập nhật cấu hình gói Máy Con ({info['bundle_files']} tệp)")
        proc = launch_server_process(
            mode="lan",
            public_host=info["public_host"],
            port=info["port"],
            root=root,
            stream_output=stream_output,
        )
        ready = wait_for_server_ready(
            info["origin"],
            cert_path=Path(info["cert_path"]),
            ca_path=Path(info["ca_path"]),
            pins=[info["pin"]],
            proc=proc,
            timeout=ready_timeout,
        )
        emit(f"[Bước 2] Server Máy Mẹ đã sẵn sàng tại {ready['origin']}.")
        if open_browser:
            emit(f"[Bước 3] Đang mở Web Dashboard phụ huynh trên trình duyệt: {ready['origin']}")
            webbrowser.open(ready["origin"])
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
    ("lan-parent", "Máy Mẹ — LAN / VM", "Bật Server LAN, xuất gói .zip cho Máy Con rồi mở Web."),
    ("lan-child", "Máy Con — Windows Service", "Cài đặt dịch vụ và ghép đôi trong khay hệ thống."),
)


def create_desktop_bridge(
    initial_mode: str = "localhost",
    *,
    auto_open_browser: bool = True,
    demo_child: bool = False,
):
    """Tạo đối tượng BridgeAPI kết nối ui/app.js với logic điều khiển Python."""
    from server.app.desktop_bridge import OpenGuardBridgeAPI

    return OpenGuardBridgeAPI(
        sys.modules[__name__],
        initial_mode=initial_mode,
        auto_open_browser=auto_open_browser,
        demo_child=demo_child,
    )


def launch_gui(initial_mode: str = "localhost", *, auto_open_browser: bool = True, demo_child: bool = False) -> int:
    from server.app.desktop_shell import launch_desktop_window

    api = create_desktop_bridge(
        initial_mode=initial_mode,
        auto_open_browser=auto_open_browser,
        demo_child=demo_child,
    )
    title = (
        "OpenGuard Kids · Máy Con (mô phỏng)"
        if demo_child
        else "OpenGuard Kids · Trung tâm điều khiển"
    )
    try:
        launch_desktop_window(ROOT, api, title=title, on_closing=api.handle_closing)
    finally:
        api.stop_services()
        api.close_push()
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
    parser.add_argument("--gui", action="store_true", help="Mở giao diện điều khiển Desktop (mặc định).")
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
    import importlib.util

    if (
        importlib.util.find_spec("webview") is None
        and "OGK_VENV_REEXEC" not in os.environ
        and (venv_py := find_venv_python(ROOT)) is not None
        and Path(sys.executable).resolve() != venv_py.resolve()
    ):
        env = child_inst.utf8_subprocess_env()
        env["OGK_VENV_REEXEC"] = "1"
        child_argv = list(sys.argv[1:]) if argv is None else list(argv)
        return subprocess.run([str(venv_py), str(Path(__file__).resolve()), *child_argv], cwd=str(ROOT), env=env).returncode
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
