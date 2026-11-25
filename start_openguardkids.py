"""Trung tâm điều khiển một điểm vào (Unified Launcher & Control Center) cho OpenGuard Kids.

Luồng chính:
1. Chọn phương thức chạy hệ thống (Localhost / LAN-Máy Mẹ / Máy Con)
2. Tự động chuẩn bị môi trường & khởi chạy dịch vụ tương ứng
3. Chạy Máy Con 1-Click theo hồ sơ Web hoặc đóng gói 1 tệp .zip sạch cho máy khác
"""
from __future__ import annotations

import argparse
import atexit
from datetime import datetime
from http.cookies import SimpleCookie
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import sys
from threading import Lock, Thread
import time
from urllib.parse import urlsplit
import webbrowser

import install_child_agent as child_inst

ROOT = Path(__file__).resolve().parent
RUN_APP_PS1 = ROOT / "run_app.ps1"
RUN_LAN_PY = ROOT / "run_lan_server.py"
CHILD_INST_PY = ROOT / "install_child_agent.py"
EXPORT_PDF_PY = ROOT / "scripts" / "export_progress_pdf.py"
DEFAULT_BUNDLE_DIR = ROOT / "OpenGuardKids-ChildInstaller"
DEFAULT_CHILD_ZIP = ROOT / child_inst.DEFAULT_CHILD_ZIP_NAME
DEFAULT_CHILD_RUNTIME_DIR = ROOT / ".ogk-child-runtime"

MODES = ("localhost", "lan-parent", "lan-child")
MODE_LABELS = {
    "localhost": "Chế độ 1 — Đơn máy (Localhost 127.0.0.1)",
    "lan-parent": "Chế độ 2 — 2 máy LAN/Wi-Fi/VM (Máy Mẹ · Parent Host)",
    "lan-child": "Chế độ 3 — Máy Con (Ghép đôi & Chạy ngay)",
}
PAIR_CODE_RE = re.compile(r"^[23456789A-HJ-NP-Z]{8}$")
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
            chk = subprocess.run([str(py), "-m", "uv", "--version"], capture_output=True)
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
    res = subprocess.run([*uv_cmd, "sync", "--locked", "--no-install-project"], cwd=str(root))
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
    if minutes:
        parts.append(f"{minutes} phút")
    if not parts:
        parts.append(f"{secs} giây")
    return " ".join(parts)


def collect_system_status(root: Path = ROOT) -> dict:
    """Thu thập trạng thái tổng hợp (chỉ đọc) cho cả Máy Mẹ và Máy Con."""
    venv_py = find_venv_python(root)
    data_dir = root / "data"
    lan_ca = data_dir / "lan-ca.pem"
    lan_cert = data_dir / "lan-cert.pem"
    lab_ca = data_dir / "lab-ca.pem"
    lab_cert = data_dir / "lab-cert.pem"
    bundle_setup = root / "OpenGuardKids-ChildInstaller" / "child-setup.json"
    agent_status = child_inst.inspect_agent_status()
    runner_profile = read_child_runner_profile(root)
    return {
        "venv_ready": venv_py is not None,
        "venv_python": str(venv_py) if venv_py else "",
        "demo_db_exists": (data_dir / "demo.sqlite3").is_file() or (root / "demo.sqlite3").is_file(),
        "lan_cert_ready": lan_ca.is_file() and lan_cert.is_file() and (data_dir / "lan.key").is_file(),
        "lab_cert_ready": lab_ca.is_file() and lab_cert.is_file() and (data_dir / "lab.key").is_file(),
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
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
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
    proc = subprocess.run(cmd, cwd=str(root), capture_output=True, text=True, encoding="utf-8", errors="replace")
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or proc.stdout.strip() or "Chuẩn bị cấu hình LAN thất bại.")
    return json.loads(proc.stdout)


def firewall_hint_text(port: int = 8443) -> str:
    return (
        f"New-NetFirewallRule -DisplayName 'OpenGuard Kids Lab HTTPS ({int(port)})' "
        f"-Direction Inbound -Protocol TCP -LocalPort {int(port)} -Action Allow"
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
        raw_sock = socket.create_connection((self.host, self.port), timeout=8)
        try:
            tls_sock = self.ctx.wrap_socket(raw_sock, server_hostname=self.host)
        except BaseException:
            raw_sock.close()
            raise
        conn.sock = tls_sock
        try:
            actual_pin = child_inst.spki_pin_from_cert_bytes(tls_sock.getpeercert(binary_form=True))
            if not any(actual_pin == expected for expected in self.pins):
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
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0
        env = {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}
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
                proc.wait(timeout=3)
            except Exception:
                stop_server_process(proc)
        self._proc = None


def infer_server_trust_defaults(root: Path = ROOT) -> dict:
    """Tìm thông tin kết nối ưu tiên từ gói cài đặt, chứng chỉ LAN, chứng chỉ Lab hoặc runner đã lưu."""
    runner_meta = read_child_runner_profile(root)
    bundle_setup = root / "OpenGuardKids-ChildInstaller" / "child-setup.json"
    if bundle_setup.is_file():
        loaded = child_inst.detect_local_defaults(bundle_setup.parent)
        if loaded.get("origin") and loaded.get("pins"):
            return loaded
    lan_cert = root / "data" / "lan-cert.pem"
    lan_ca = root / "data" / "lan-ca.pem"
    if lan_cert.is_file() and lan_ca.is_file():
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
        ps_args.extend([
            "-ListenHost", "0.0.0.0",
            "-PublicHost", public_host,
            "-CertFile", str(root / "data" / "lan-cert.pem"),
            "-KeyFilePem", str(root / "data" / "lan.key"),
            "-CaFile", str(root / "data" / "lan-ca.pem"),
            "-SkipCertGen",
        ])
    env = {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}
    if stream_output:
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0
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
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f"Server kết thúc sớm với mã {proc.returncode}.")
        active_pins = list(pins or ())
        if not active_pins and cert_path.is_file():
            try:
                active_pins = [child_inst.spki_pin_from_cert_file(cert_path)]
            except ValueError:
                active_pins = []
        if active_pins and ca_path.is_file():
            res = child_inst.check_server_connection(origin, active_pins, ca_path)
            last_message = res.get("message", last_message)
            if res.get("ok"):
                return {**res, "origin": origin, "pin": active_pins[0], "ca_pem": str(ca_path)}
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
            cert_path=root / "data" / "lab-cert.pem",
            ca_path=root / "data" / "lab-ca.pem",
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
        )
        emit(f"[Bước 2] Server Máy Mẹ đã sẵn sàng tại {ready['origin']}.")
        if open_browser:
            emit(f"[Bước 3] Đang mở Web Dashboard phụ huynh trên trình duyệt: {ready['origin']}")
            webbrowser.open(ready["origin"])
        return {"mode": mode, "proc": proc, **info, **ready}

    # mode == "lan-child"
    defaults = infer_server_trust_defaults(root)
    target_origin = child_inst.validate_origin(host or defaults.get("origin") or "https://localhost:8443")
    active_ca = ca_pem if ca_pem is not None else (Path(defaults["ca_pem"]) if defaults.get("ca_pem") else None)
    active_pins = child_inst.validate_pins(pins or defaults.get("pins") or [])
    emit(f"[Bước 2] Đang kiểm tra kết nối TLS + SPKI pin tới Máy Mẹ {target_origin}...")
    conn_res = child_inst.check_server_connection(target_origin, active_pins, active_ca)
    if not conn_res.get("ok"):
        raise RuntimeError(conn_res.get("message", "Không kết nối được tới Máy Mẹ."))
    emit(f"[Bước 2] {conn_res['message']}")
    target_web = child_view_url(target_origin)
    if open_browser:
        emit(f"[Bước 3] Đang mở giao diện web trỏ về Máy Mẹ: {target_web}")
        webbrowser.open(target_web)
    return {
        "mode": mode,
        "proc": None,
        "origin": target_origin,
        "pin": active_pins[0],
        "ca_pem": str(active_ca) if active_ca else "",
        "child_web_url": target_web,
        **conn_res,
    }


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


def run_export_progress_pdf(root: Path = ROOT) -> Path:
    """Chạy scripts/export_progress_pdf.py bằng .venv hoặc Python hiện tại."""
    py = find_venv_python(root) or Path(sys.executable)
    script = root / "scripts" / "export_progress_pdf.py"
    proc = subprocess.run([str(py), str(script)], cwd=str(root), capture_output=True, text=True, encoding="utf-8", errors="replace")
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or proc.stdout.strip() or "Xuất PDF tiến độ thất bại.")
    return root / "docs" / "PROGRESS.pdf"


# ---------------------------------------------------------------------------
# Giao diện đồ họa Tkinter: Thẻ chọn trực quan, nút phân cấp & 1-Click Máy Con
# ---------------------------------------------------------------------------

GUI_MODE_OPTIONS = (
    ("localhost", "Chạy đơn máy (Localhost)", "Chạy nhanh Server & mở Web Dashboard ngay trên máy này."),
    ("lan-parent", "Máy Mẹ — LAN / VM", "Bật Server LAN, xuất gói .zip cho Máy Con rồi mở Web."),
    ("lan-child", "Máy Con — Child PC", "Ghép đôi qua hồ sơ Web hoặc mã 8 ký tự và chạy ngay."),
)


def launch_gui(initial_mode: str = "localhost", *, auto_open_browser: bool = True) -> int:
    import tkinter as tk
    from tkinter import filedialog, messagebox, simpledialog, ttk

    # Bảng màu đồng bộ nhận diện OpenGuard Kids (Indigo / Slate / Mint / Amber)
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
            "font": ("Segoe UI", 10, "bold"), "padx": 15, "pady": 7,
        },
        "secondary": {
            "bg": "#f8fafc", "fg": INK, "hover": "#eef2ff", "active": "#e0e7ff",
            "border": "#cbd5e1", "dis_bg": "#f1f5f9", "dis_fg": "#94a3b8", "dis_border": "#e2e8f0",
            "font": ("Segoe UI", 10), "padx": 12, "pady": 7,
        },
        "danger": {
            "bg": ERR_BG, "fg": ERR_FG, "hover": "#fee2e2", "active": "#fecaca",
            "border": ERR_BORDER, "dis_bg": "#f8fafc", "dis_fg": "#94a3b8", "dis_border": "#e2e8f0",
            "font": ("Segoe UI", 10, "bold"), "padx": 12, "pady": 7,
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
    BASE_W, BASE_H = 820, 560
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

    # Khởi tạo biến trạng thái
    defaults = infer_server_trust_defaults(ROOT)
    saved_profile = read_child_runner_profile(ROOT)
    initial_host = urlsplit(defaults.get("origin") or "https://localhost:8443").hostname or "localhost"
    mode_var = tk.StringVar(value=initial_mode if initial_mode in MODES else "localhost")
    lan_host_var = tk.StringVar(value=initial_host if initial_host not in {"localhost", "127.0.0.1"} else "")
    port_var = tk.StringVar(value="8443")
    origin_var = tk.StringVar(value=defaults.get("origin") or "https://localhost:8443")
    pin_var = tk.StringVar(value=(defaults.get("pins") or [""])[0])
    ca_var = tk.StringVar(value=defaults.get("ca_pem") or "")
    open_browser_var = tk.BooleanVar(value=auto_open_browser)
    export_bundle_var = tk.BooleanVar(value=True)
    live_status_var = tk.StringVar(value="○ Chưa chạy")
    header_pill_var = tk.StringVar(value="○ Sẵn sàng")

    # Biến ghép đôi Máy Con
    parent_login_var = tk.StringVar(value="demo.parent")
    parent_pw_var = tk.StringVar()
    child_pick_var = tk.StringVar()
    pair_code_var = tk.StringVar()
    child_pair_headline_var = tk.StringVar(value="● Chưa ghép đôi")
    child_pair_detail_var = tk.StringVar(value="Chưa kết nối tới Máy Mẹ.")

    child_runner = ChildRunnerProcess(ROOT)
    state: dict = {
        "server_proc": None,
        "server_running": False,
        "starting": False,
        "active_mode": mode_var.get(),
        "parent_client": None,
        "children": [],
        "child_web_client": None,
        "child_web_rows": [],
        "child_pair_method": "web",  # "web" | "code"
        "child_busy": False,
        "child_snapshot": {
            "running": False,
            "enrolled": bool(saved_profile.get("device_id")),
            "child_name": saved_profile.get("child_name", ""),
            "device_id": saved_profile.get("device_id", ""),
            "policy_version": 0,
            "online": False,
            "remaining_sec": None,
            "simulated_locked": False,
            "lock_notice": "",
            "notice": "",
            "history": [],
            "tasks": [],
        },
        "child_win": None,
        "child_win_widgets": {},
        "lock_win": None,
        "closing": False,
        "log_visible": False,
        "adv_win": None,
    }

    # ------------------------------------------------------------------
    # HEADER BANNER
    # ------------------------------------------------------------------
    hdr_wrap = tk.Frame(root, bg=HEADER)
    hdr_wrap.pack(fill="x")
    tk.Frame(hdr_wrap, bg=ACCENT, height=3).pack(fill="x")
    hdr = tk.Frame(hdr_wrap, bg=HEADER, padx=18, pady=12)
    hdr.pack(fill="x")

    # Logo chiếc khiên vẽ bằng Canvas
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
        hdr_text, text="OpenGuard Kids — Trung Tâm Điều Khiển",
        bg=HEADER, fg="#ffffff", font=("Segoe UI", 13, "bold"), anchor="w",
    ).pack(fill="x")
    tk.Label(
        hdr_text, text="Công cụ đồng hành minh bạch · Khởi chạy Server hoặc ghép đôi Máy Con trên cùng ứng dụng",
        bg=HEADER, fg=HEADER_SUB, font=("Segoe UI", 9), anchor="w",
    ).pack(fill="x", pady=(2, 0))

    header_pill = tk.Label(
        hdr, textvariable=header_pill_var, bg="#3b345c", fg="#e2e8f0",
        font=("Segoe UI", 9, "bold"), padx=11, pady=5,
    )
    header_pill.pack(side="right", padx=(10, 0))

    # Vùng nội dung chính
    main_area = tk.Frame(root, bg=CANVAS)
    main_area.pack(fill="both", expand=True, padx=16, pady=(12, 10))

    # ------------------------------------------------------------------
    # KHỐI 1: 3 THẺ CHỌN CHẾ ĐỘ NGANG TRỰC QUAN
    # ------------------------------------------------------------------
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
        "lan-parent": ("📡", "Máy Mẹ (LAN / VM)", "Bật Server LAN, tạo gói .zip cho Máy Con & mở Web."),
        "lan-child": ("🛡️", "Máy Con (Child PC)", "Ghép đôi qua hồ sơ Web hoặc mã 8 ký tự & chạy ngay."),
    }
    mode_cards: dict[str, dict] = {}

    def select_mode(key: str):
        mode_var.set(key)
        sync_mode_panels()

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

    # ------------------------------------------------------------------
    # KHỐI 2: KHU VỰC THAO TÁC ĐỘNG THEO CHẾ ĐỘ ĐANG CHỌN
    # ------------------------------------------------------------------
    step2_outer, step2_body = make_card(
        main_area, badge="BƯỚC 2", title="Khởi chạy & Thao tác", pad=(14, 11),
    )
    step2_outer.pack(fill="x", pady=(0, 10))

    # --- Panel 1: Localhost ---
    localhost_panel = tk.Frame(step2_body, bg=SURFACE)
    local_info = tk.Frame(localhost_panel, bg=SUBTLE_BG, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=9)
    local_info.pack(fill="x", pady=(0, 10))
    tk.Label(
        local_info,
        text="Khởi chạy Server cục bộ tại https://localhost:8443 và tự mở Web Dashboard.",
        bg=SUBTLE_BG, fg=INK, font=("Segoe UI", 9, "bold"), anchor="w",
    ).pack(fill="x")
    tk.Label(
        local_info,
        text="Tài khoản đăng nhập mẫu: demo.parent · Mật khẩu mặc định in trong nhật ký khởi chạy.",
        bg=SUBTLE_BG, fg=MUTED, font=("Segoe UI", 9), anchor="w",
    ).pack(fill="x", pady=(2, 0))

    local_btn_row = tk.Frame(localhost_panel, bg=SURFACE)
    local_btn_row.pack(fill="x")
    btn_local_start = StyledButton(local_btn_row, text="▶  Bắt đầu & Mở Web", variant="primary")
    btn_local_open = StyledButton(local_btn_row, text="🌐  Mở Web Dashboard", variant="primary")
    btn_local_child = StyledButton(local_btn_row, text="🛡️  Chạy Máy Con ngay (1-Click)", variant="secondary")
    btn_local_stop = StyledButton(local_btn_row, text="■  Dừng Server", variant="danger")

    # --- Panel 2: Máy Mẹ (LAN / VM) ---
    lan_parent_panel = tk.Frame(step2_body, bg=SURFACE)
    lan_parent_panel.columnconfigure(1, weight=1)
    tk.Label(lan_parent_panel, text="IP LAN / Tên máy chủ:", bg=SURFACE, fg=INK, font=("Segoe UI", 9, "bold")).grid(
        row=0, column=0, sticky="w", pady=(0, 10),
    )
    host_combo = ttk.Combobox(lan_parent_panel, textvariable=lan_host_var, style="OGK.TCombobox", font=("Segoe UI", 10))
    host_combo.grid(row=0, column=1, sticky="ew", padx=(10, 0), pady=(0, 10))

    lan_btn_row = tk.Frame(lan_parent_panel, bg=SURFACE)
    lan_btn_row.grid(row=1, column=0, columnspan=2, sticky="w")
    btn_lan_start = StyledButton(lan_btn_row, text="📡  Bật Server LAN & Mở Web", variant="primary")
    btn_lan_open = StyledButton(lan_btn_row, text="🌐  Mở Web Dashboard", variant="primary")
    btn_lan_child = StyledButton(lan_btn_row, text="🛡️  Chạy Máy Con ngay (1-Click)", variant="secondary")
    btn_lan_stop = StyledButton(lan_btn_row, text="■  Dừng Server", variant="danger")

    lan_url_strip = tk.Frame(lan_parent_panel, bg=WARN_BG, highlightbackground=WARN_BORDER, highlightthickness=1, padx=12, pady=7)
    tk.Label(lan_url_strip, text="Địa chỉ Web LAN:", bg=WARN_BG, fg=WARN_FG, font=("Segoe UI", 9, "bold")).pack(side="left")
    tk.Label(lan_url_strip, textvariable=origin_var, bg=WARN_BG, fg=INK, font=("Consolas", 10, "bold")).pack(side="left", padx=(8, 10))
    btn_lan_copy = StyledButton(lan_url_strip, text="📋 Sao chép", variant="compact")
    btn_lan_copy.pack(side="right")

    # --- Panel 3: Máy Con (User-Mode tích hợp) ---
    lan_child_panel = tk.Frame(step2_body, bg=SURFACE)
    child_pair_frame = tk.Frame(lan_child_panel, bg=SURFACE)
    child_pair_frame.columnconfigure(1, weight=1)

    # Hàng 0: Địa chỉ Máy Mẹ
    tk.Label(child_pair_frame, text="Địa chỉ Máy Mẹ (HTTPS):", bg=SURFACE, fg=INK, font=("Segoe UI", 9, "bold")).grid(
        row=0, column=0, sticky="w", pady=(0, 8),
    )
    ttk.Entry(child_pair_frame, textvariable=origin_var, style="OGK.TEntry", font=("Consolas", 9)).grid(
        row=0, column=1, sticky="ew", padx=(10, 0), pady=(0, 8),
    )

    # Hàng 1: Thanh chuyển 2 phương thức ghép đôi dạng Segmented Pill
    seg_row = tk.Frame(child_pair_frame, bg=SURFACE)
    seg_row.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(0, 8))
    seg_pill = tk.Frame(seg_row, bg="#e2e8f0", padx=3, pady=3)
    seg_pill.pack(side="left")

    tab_web_btn = tk.Button(
        seg_pill, text="👤 Chọn hồ sơ từ Web", bd=0, relief="flat", padx=12, pady=4,
        font=("Segoe UI", 9, "bold"), cursor="hand2", highlightthickness=0,
    )
    tab_web_btn.pack(side="left", padx=(0, 2))
    tab_code_btn = tk.Button(
        seg_pill, text="🔑 Nhập mã 8 ký tự", bd=0, relief="flat", padx=12, pady=4,
        font=("Segoe UI", 9, "bold"), cursor="hand2", highlightthickness=0,
    )
    tab_code_btn.pack(side="left")

    # Sub-panel Cách 1: Chọn hồ sơ Web
    web_pair_sub = tk.Frame(child_pair_frame, bg=SUBTLE_BG, highlightbackground=BORDER, highlightthickness=1, padx=10, pady=8)
    web_pair_sub.columnconfigure(1, weight=1)
    web_pair_sub.columnconfigure(3, weight=1)
    tk.Label(web_pair_sub, text="Tài khoản phụ huynh:", bg=SUBTLE_BG, fg=INK, font=("Segoe UI", 9)).grid(row=0, column=0, sticky="w", pady=3)
    ttk.Entry(web_pair_sub, textvariable=parent_login_var, style="OGK.TEntry", width=16, font=("Segoe UI", 9)).grid(
        row=0, column=1, sticky="ew", padx=(6, 10), pady=3,
    )
    tk.Label(web_pair_sub, text="Mật khẩu:", bg=SUBTLE_BG, fg=INK, font=("Segoe UI", 9)).grid(row=0, column=2, sticky="w", pady=3)
    pw_wrap = tk.Frame(web_pair_sub, bg=SUBTLE_BG)
    pw_wrap.grid(row=0, column=3, sticky="ew", padx=(6, 0), pady=3)
    pw_wrap.columnconfigure(0, weight=1)
    pw_entry = ttk.Entry(pw_wrap, textvariable=parent_pw_var, style="OGK.TEntry", show="*", width=16, font=("Segoe UI", 9))
    pw_entry.grid(row=0, column=0, sticky="ew", padx=(0, 6))
    btn_load_profiles = StyledButton(pw_wrap, text="↻ Tải hồ sơ", variant="compact_ghost")
    btn_load_profiles.grid(row=0, column=1)

    tk.Label(web_pair_sub, text="Chọn hồ sơ trẻ:", bg=SUBTLE_BG, fg=INK, font=("Segoe UI", 9)).grid(row=1, column=0, sticky="w", pady=3)
    child_profile_combo = ttk.Combobox(web_pair_sub, textvariable=child_pick_var, state="readonly", style="OGK.TCombobox", font=("Segoe UI", 9))
    child_profile_combo.grid(row=1, column=1, columnspan=3, sticky="ew", padx=(6, 0), pady=3)

    # Sub-panel Cách 2: Nhập mã 8 ký tự
    code_pair_sub = tk.Frame(child_pair_frame, bg=SUBTLE_BG, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=10)
    code_pair_sub.columnconfigure(1, weight=1)
    tk.Label(code_pair_sub, text="Mã ghép đôi (8 ký tự):", bg=SUBTLE_BG, fg=INK, font=("Segoe UI", 9, "bold")).grid(row=0, column=0, sticky="w", pady=2)
    code_entry = ttk.Entry(code_pair_sub, textvariable=pair_code_var, style="OGK.TEntry", width=18, font=("Consolas", 11, "bold"))
    code_entry.grid(row=0, column=1, sticky="w", padx=(10, 0), pady=2)
    tk.Label(
        code_pair_sub,
        text="Lấy mã 8 ký tự (hiệu lực 10 phút) từ Web Dashboard phụ huynh hoặc mục Nâng cao...",
        bg=SUBTLE_BG, fg=MUTED, font=("Segoe UI", 8), anchor="w",
    ).grid(row=1, column=0, columnspan=2, sticky="w", pady=(5, 0))

    child_pair_btn_row = tk.Frame(child_pair_frame, bg=SURFACE)
    child_pair_btn_row.grid(row=3, column=0, columnspan=2, sticky="w", pady=(10, 0))
    btn_pair_and_run = StyledButton(child_pair_btn_row, text="🔗  Ghép đôi & Chạy Máy Con", variant="primary")
    btn_pair_and_run.pack(side="left")

    # Thẻ trạng thái khi Máy Con đã ghép đôi / đang chạy
    child_active_frame = tk.Frame(lan_child_panel, bg=SURFACE)
    child_status_box = tk.Frame(child_active_frame, bg=OK_BG, highlightbackground=OK_BORDER, highlightthickness=1, padx=12, pady=10)
    child_status_box.pack(fill="x", pady=(0, 10))
    child_head_lbl = tk.Label(child_status_box, textvariable=child_pair_headline_var, bg=OK_BG, fg=OK_FG, font=("Segoe UI", 10, "bold"), anchor="w")
    child_head_lbl.pack(fill="x")
    child_detail_lbl = tk.Label(child_status_box, textvariable=child_pair_detail_var, bg=OK_BG, fg=INK, font=("Segoe UI", 9), anchor="w")
    child_detail_lbl.pack(fill="x", pady=(3, 0))

    child_active_btns = tk.Frame(child_active_frame, bg=SURFACE)
    child_active_btns.pack(fill="x")
    btn_child_board = StyledButton(child_active_btns, text="📊  Mở bảng của trẻ", variant="primary")
    btn_child_toggle_run = StyledButton(child_active_btns, text="⏸  Dừng Máy Con", variant="secondary")
    btn_child_disconnect = StyledButton(child_active_btns, text="✕  Ngắt kết nối / Ghép lại", variant="danger")
    btn_child_board.pack(side="left", padx=(0, 8))
    btn_child_toggle_run.pack(side="left", padx=(0, 8))
    btn_child_disconnect.pack(side="left")

    # ------------------------------------------------------------------
    # KHỐI 3: THANH TRẠNG THÁI ĐÁY & NÚT PHỤ
    # ------------------------------------------------------------------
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

    # Khung nhật ký thu gọn (mặc định ẩn)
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

    # ------------------------------------------------------------------
    # CÁC HÀM XỬ LÝ & CẬP NHẬT GIAO DIỆN
    # ------------------------------------------------------------------
    def _safe_parent(win):
        return win if (win is not None and win.winfo_exists()) else root

    def set_log_visible(show: bool):
        if state["closing"] or show == state["log_visible"]:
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

    def _show_simulated_lock_modal(notice: str):
        existing = state.get("lock_win")
        if existing is not None and existing.winfo_exists():
            existing.lift()
            return
        lw = tk.Toplevel(root)
        lw.title("OpenGuard Kids – Mô Phỏng Khóa Máy Con")
        lw.geometry("500x240")
        lw.configure(background=SURFACE)
        lw.transient(root)
        state["lock_win"] = lw
        top = tk.Frame(lw, bg=ERR_BG, padx=16, pady=12)
        top.pack(fill="x")
        tk.Label(
            top, text="🔒 Phụ huynh đã gửi lệnh Khóa ngay", bg=ERR_BG, fg=ERR_FG,
            font=("Segoe UI", 12, "bold"), anchor="w",
        ).pack(fill="x")
        tk.Label(
            lw,
            text=(notice or "Phụ huynh đã chọn Khóa ngay.") + "\n\n(Đang chạy thử chế độ người dùng: hiển thị màn hình mô phỏng an toàn thay vì khóa cứng phiên Windows hiện tại.)",
            bg=SURFACE, fg=INK, font=("Segoe UI", 10), justify="left", wraplength=460, padx=16, pady=14,
        ).pack(fill="x")

        def on_dismiss():
            child_runner.send({"cmd": "dismiss_lock"})
            if lw.winfo_exists():
                lw.destroy()
            state["lock_win"] = None

        StyledButton(lw, text="Gỡ khóa mô phỏng (chỉ chế độ thử)", variant="secondary", command=on_dismiss).pack(pady=(0, 12))

    def _refresh_child_board():
        cw = state.get("child_win")
        if cw is None or not cw.winfo_exists():
            return
        w = state["child_win_widgets"]
        snap = state["child_snapshot"]
        w["rem_var"].set(format_duration_vi(snap.get("remaining_sec")))
        online_txt = "Đang kết nối (Online)" if snap.get("online") else ("Đang đồng bộ..." if snap.get("running") else "Đang dừng")
        w["state_var"].set(
            f"Hồ sơ: {snap.get('child_name') or '(chưa rõ)'} · {online_txt} · Policy v{snap.get('policy_version', 0)}"
        )
        notice_txt = (
            snap.get("lock_notice") if snap.get("simulated_locked")
            else (snap.get("notice") or snap.get("job_feedback") or "Ứng dụng đang chạy công khai theo quy tắc của phụ huynh.")
        )
        w["notice_var"].set(notice_txt)

        lines: list[str] = ["=== Yêu cầu & Phản hồi từ phụ huynh ==="]
        history = snap.get("history") or []
        if not history:
            lines.append("Chưa có yêu cầu nào.")
        for row in history:
            title = "Xin thêm giờ" if row.get("kind") == "more_time" else f"Báo chặn nhầm ({row.get('domain', '')})"
            st_lbl = REQUEST_STATUS_VI.get(row.get("status", ""), row.get("status", ""))
            fb = f" — Phụ huynh: {row['feedback']}" if row.get("feedback") else ""
            lines.append(f"• {title}: {st_lbl}{fb}")

        lines.extend(["", "=== Nhiệm vụ thưởng giờ ==="])
        tasks = snap.get("tasks") or []
        if not tasks:
            lines.append("Chưa có nhiệm vụ nào.")
        for t in tasks:
            st_lbl = TASK_STATE_VI.get(t.get("state", ""), t.get("state", ""))
            lines.append(f"• {t.get('title', '')} ({st_lbl}, +{format_duration_vi(t.get('reward_sec', 0))})")

        txt = w["detail_text"]
        txt.configure(state="normal")
        txt.delete("1.0", "end")
        txt.insert("1.0", "\n".join(lines))
        txt.configure(state="disabled")

    def on_open_child_board():
        existing = state.get("child_win")
        if existing is not None and existing.winfo_exists():
            existing.lift()
            existing.focus_force()
            _refresh_child_board()
            return
        cw = tk.Toplevel(root)
        cw.title("OpenGuard Kids – Bảng Của Trẻ")
        cw.geometry("560x510")
        cw.minsize(480, 440)
        cw.configure(background=CANVAS)
        cw.transient(root)
        state["child_win"] = cw

        rem_var = tk.StringVar(value="Đang tải...")
        state_var = tk.StringVar(value="Đang kết nối...")
        notice_var = tk.StringVar(value="")

        top = tk.Frame(cw, bg=HEADER, padx=16, pady=12)
        top.pack(fill="x")
        tk.Label(top, text="🛡️ OpenGuard Kids · Bảng Của Trẻ", bg=HEADER, fg="#ffffff", font=("Segoe UI", 12, "bold"), anchor="w").pack(fill="x")
        tk.Label(top, textvariable=state_var, bg=HEADER, fg=HEADER_SUB, font=("Segoe UI", 9), anchor="w").pack(fill="x", pady=(2, 0))

        body = tk.Frame(cw, bg=CANVAS, padx=14, pady=12)
        body.pack(fill="both", expand=True)

        q_card = tk.Frame(body, bg=ACCENT_SOFT, highlightbackground=ACCENT_BORDER, highlightthickness=1, padx=14, pady=10)
        q_card.pack(fill="x", pady=(0, 8))
        tk.Label(q_card, text="Thời gian còn lại hôm nay", bg=ACCENT_SOFT, fg=MUTED, font=("Segoe UI", 9, "bold")).pack(anchor="w")
        tk.Label(q_card, textvariable=rem_var, bg=ACCENT_SOFT, fg=ACCENT, font=("Segoe UI", 20, "bold")).pack(anchor="w", pady=(2, 0))

        n_card = tk.Frame(body, bg=WARN_BG, highlightbackground=WARN_BORDER, highlightthickness=1, padx=12, pady=8)
        n_card.pack(fill="x", pady=(0, 10))
        tk.Label(n_card, textvariable=notice_var, bg=WARN_BG, fg=INK, font=("Segoe UI", 9), justify="left", wraplength=500, anchor="w").pack(fill="x")

        act = tk.Frame(body, bg=CANVAS)
        act.pack(fill="x", pady=(0, 10))

        def do_more_time():
            if not child_runner.send({"cmd": "more_time"}):
                messagebox.showwarning("OpenGuard Kids", "Máy Con chưa chạy. Hãy bấm 'Chạy lại Máy Con'.", parent=cw)
                return
            log("> Đã gửi yêu cầu Xin thêm giờ tới phụ huynh.")

        def do_report_domain():
            domain = simpledialog.askstring("Báo trang bị chặn nhầm", "Nhập tên miền (ví dụ: school.example):", parent=cw)
            if domain and domain.strip():
                if not child_runner.send({"cmd": "report_domain", "domain": domain.strip()}):
                    messagebox.showwarning("OpenGuard Kids", "Máy Con chưa chạy.", parent=cw)
                    return
                log(f"> Đã gửi báo chặn nhầm cho tên miền '{domain.strip()}'.")

        def do_refresh():
            child_runner.send({"cmd": "refresh_view"})

        StyledButton(act, text="⏱  Xin thêm giờ", variant="primary", command=do_more_time).pack(side="left", padx=(0, 8))
        StyledButton(act, text="⚑  Báo chặn nhầm", variant="secondary", command=do_report_domain).pack(side="left", padx=(0, 8))
        StyledButton(act, text="↻ Làm mới", variant="compact", command=do_refresh).pack(side="right")

        det_outer, det_inner = make_card(body, title="Phản hồi & Nhiệm vụ", pad=(10, 8))
        det_outer.pack(fill="both", expand=True)
        det_wrap = tk.Frame(det_inner, bg=SURFACE)
        det_wrap.pack(fill="both", expand=True)
        det_scroll = ttk.Scrollbar(det_wrap, orient="vertical")
        detail_text = tk.Text(
            det_wrap, wrap="word", bg=SURFACE, fg=INK, font=("Segoe UI", 9),
            height=9, bd=0, yscrollcommand=det_scroll.set,
        )
        det_scroll.config(command=detail_text.yview)
        det_scroll.pack(side="right", fill="y")
        detail_text.pack(fill="both", expand=True)
        detail_text.configure(state="disabled")

        state["child_win_widgets"] = {
            "rem_var": rem_var,
            "state_var": state_var,
            "notice_var": notice_var,
            "detail_text": detail_text,
        }
        _refresh_child_board()

    def _set_pair_method(method: str):
        state["child_pair_method"] = method
        _refresh_child_panel()

    def _refresh_child_panel():
        snap = state["child_snapshot"]
        enrolled = bool(snap.get("enrolled"))
        running = bool(snap.get("running") and child_runner.is_running())
        child_pair_frame.pack_forget()
        child_active_frame.pack_forget()

        if enrolled:
            child_active_frame.pack(fill="x")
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
            rem_txt = (
                format_duration_vi(snap.get("remaining_sec"))
                if snap.get("remaining_sec") is not None or snap.get("transparency")
                else "Đang tải..."
            )
            child_pair_detail_var.set(f"Trạng thái: {online_txt} · Thời gian còn lại: {rem_txt}")
            child_status_box.configure(bg=bg, highlightbackground=bd)
            child_head_lbl.configure(bg=bg, fg=fg)
            child_detail_lbl.configure(bg=bg)
        else:
            child_pair_frame.pack(fill="x")
            web_pair_sub.grid_forget()
            code_pair_sub.grid_forget()
            if state["child_pair_method"] == "code":
                code_pair_sub.grid(row=2, column=0, columnspan=2, sticky="ew")
                tab_code_btn.configure(bg=SURFACE, fg=ACCENT)
                tab_web_btn.configure(bg="#e2e8f0", fg=MUTED)
            else:
                web_pair_sub.grid(row=2, column=0, columnspan=2, sticky="ew")
                tab_web_btn.configure(bg=SURFACE, fg=ACCENT)
                tab_code_btn.configure(bg="#e2e8f0", fg=MUTED)
            btn_pair_and_run.configure(
                text="⏳  Đang ghép đôi..." if state["child_busy"] else "🔗  Ghép đôi & Chạy Máy Con",
                state="disabled" if state["child_busy"] else "normal",
            )
            btn_load_profiles.configure(state="disabled" if state["child_busy"] else "normal")
        _refresh_child_board()

    def _refresh_action_buttons():
        proc = state.get("server_proc")
        running = proc is not None and proc.poll() is None
        state["server_running"] = running
        starting = state["starting"]
        child_running = child_runner.is_running()

        # Localhost buttons
        for w in (btn_local_start, btn_local_open, btn_local_child, btn_local_stop):
            w.pack_forget()
        if running:
            btn_local_open.pack(side="left", padx=(0, 8))
            btn_local_child.pack(side="left", padx=(0, 8))
            btn_local_stop.pack(side="left")
        else:
            btn_local_start.configure(
                text="⏳  Đang khởi chạy..." if starting else "▶  Bắt đầu & Mở Web",
                state="disabled" if starting else "normal",
            )
            btn_local_start.pack(side="left")

        # LAN Parent buttons
        for w in (btn_lan_start, btn_lan_open, btn_lan_child, btn_lan_stop):
            w.pack_forget()
        lan_url_strip.grid_forget()
        if running:
            btn_lan_open.pack(side="left", padx=(0, 8))
            btn_lan_child.pack(side="left", padx=(0, 8))
            btn_lan_stop.pack(side="left")
            lan_url_strip.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(10, 0))
        else:
            btn_lan_start.configure(
                text="⏳  Đang bật LAN..." if starting else "📡  Bật Server LAN & Mở Web",
                state="disabled" if starting else "normal",
            )
            btn_lan_start.pack(side="left")

        _refresh_child_panel()

        # Status line & Header Pill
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
                lab_ca = ROOT / "data" / "lab-ca.pem"
                lab_cert = ROOT / "data" / "lab-cert.pem"
                if lab_ca.is_file():
                    ca_var.set(str(lab_ca))
                if lab_cert.is_file():
                    pin_var.set(child_inst.spki_pin_from_cert_file(lab_cert))
        elif selected == "lan-parent":
            lan_parent_panel.pack(fill="x")
            if not state["server_running"]:
                host = lan_host_var.get().strip() or "ogk-lab.local"
                origin_var.set(f"https://{host}:{port}")
        else:
            lan_child_panel.pack(fill="x")
        _refresh_action_buttons()

    def _stream_proc_output(proc: subprocess.Popen):
        if proc.stdout is None:
            return
        in_xml = False
        for line in proc.stdout:
            if state["closing"]:
                break
            stripped = line.strip()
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
            root.after(0, log, line.rstrip())
        if not state["closing"]:
            root.after(0, _refresh_action_buttons)

    def _start_mode(selected: str):
        port = int(port_var.get().strip() or "8443")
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
                    log_fn=lambda m: root.after(0, log, m),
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
                root.after(0, fail)
                return

            def done():
                if state["closing"]:
                    return
                state["starting"] = False
                if res.get("proc") is not None:
                    state["server_proc"] = res["proc"]
                    Thread(target=_stream_proc_output, args=(res["proc"],), daemon=True).start()
                if res.get("origin"):
                    origin_var.set(res["origin"])
                if res.get("pin"):
                    pin_var.set(res["pin"])
                if res.get("ca_pem"):
                    ca_var.set(res["ca_pem"])
                refresh_environment()
            root.after(0, done)

        Thread(target=worker, daemon=True).start()

    def _on_child_runner_event(msg: dict):
        def apply():
            if state["closing"]:
                return
            ev = msg.get("event")
            data = msg.get("data")
            if ev in {"status", "started"} and isinstance(data, dict):
                state["child_snapshot"] = data
                if data.get("simulated_locked"):
                    _show_simulated_lock_modal(data.get("lock_notice", ""))
                else:
                    lw = state.get("lock_win")
                    if lw is not None and lw.winfo_exists():
                        lw.destroy()
                        state["lock_win"] = None
                _refresh_action_buttons()
            elif ev == "disconnected":
                state["child_snapshot"] = {
                    "running": False, "enrolled": False, "child_name": "", "device_id": "",
                    "policy_version": 0, "online": False, "remaining_sec": None,
                }
                _refresh_action_buttons()
            elif ev == "error" and isinstance(data, dict):
                log(f"[LOI May Con] {data.get('message', '')}")
                set_log_visible(True)
        root.after(0, apply)

    def _on_child_runner_exit(_rc: int):
        def apply():
            if state["closing"]:
                return
            state["child_snapshot"] = {**state["child_snapshot"], "running": False, "online": False}
            _refresh_action_buttons()
        root.after(0, apply)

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

    def on_one_click_child():
        """1-Click chuyển sang Máy Con với sẵn URL, CA, Pin của Server đang chạy."""
        mode_var.set("lan-child")
        sync_mode_panels()
        if not state["child_snapshot"].get("enrolled"):
            pw_entry.focus_set()
        log(f"> Đã chuyển sang chế độ Máy Con (trỏ về {origin_var.get().strip()}).")

    def on_load_web_profiles():
        pw = parent_pw_var.get()
        user = parent_login_var.get().strip()
        if not user or not pw:
            messagebox.showerror("OpenGuard Kids", "Hãy nhập tài khoản và mật khẩu phụ huynh.", parent=root)
            return
        try:
            target_origin, pins, ca_path = _ensure_trust_for_child()
        except ValueError as exc:
            messagebox.showerror("OpenGuard Kids", f"{exc}\nHãy kiểm tra SPKI Pin / CA PEM trong 'Nâng cao...'.", parent=root)
            return

        state["child_busy"] = True
        _refresh_child_panel()

        def worker():
            try:
                client = PinnedParentClient(target_origin, pins, ca_path)
                client.login(user, pw)
                kids = client.list_children()
            except Exception as exc:
                def fail(e=exc):
                    if state["closing"]:
                        return
                    state["child_busy"] = False
                    log(f"[LOI] Không tải được hồ sơ từ Web: {e}")
                    _refresh_child_panel()
                    messagebox.showerror("OpenGuard Kids", f"Không tải được hồ sơ trẻ: {e}", parent=root)
                root.after(0, fail)
                return

            def done():
                if state["closing"]:
                    return
                state["child_busy"] = False
                state["child_web_client"] = client
                state["child_web_rows"] = kids
                labels = [f"{r['nickname']} ({r['id'][:8]})" for r in kids]
                child_profile_combo["values"] = labels
                if labels:
                    child_profile_combo.current(0)
                log(f"[OK] Đã tải {len(kids)} hồ sơ trẻ từ Web Dashboard.")
                _refresh_child_panel()
                if not kids:
                    messagebox.showinfo("OpenGuard Kids", "Chưa có hồ sơ trẻ nào. Hãy tạo hồ sơ trên Web Dashboard trước.", parent=root)
            root.after(0, done)

        Thread(target=worker, daemon=True).start()

    def _selected_web_child() -> dict | None:
        val = child_pick_var.get().strip()
        for row in state["child_web_rows"]:
            if val == f"{row['nickname']} ({row['id'][:8]})":
                return row
        return state["child_web_rows"][0] if state["child_web_rows"] else None

    def on_pair_and_run_child():
        try:
            target_origin, pins, ca_path = _ensure_trust_for_child()
        except ValueError as exc:
            messagebox.showerror("OpenGuard Kids", f"{exc}\nHãy kiểm tra SPKI Pin / CA PEM trong 'Nâng cao...'.", parent=root)
            return

        method = state["child_pair_method"]
        if method == "code":
            try:
                raw_code = validate_pairing_code_format(pair_code_var.get())
            except ValueError as exc:
                messagebox.showerror("OpenGuard Kids", str(exc), parent=root)
                return
            state["child_busy"] = True
            _refresh_child_panel()

            def code_worker():
                try:
                    child_runner.start(
                        origin=target_origin, pins=pins, ca_pem=ca_path,
                        code=raw_code, child_name="",
                        on_event=_on_child_runner_event, on_exit=_on_child_runner_exit,
                    )
                except Exception as exc:
                    def fail(e=exc):
                        if state["closing"]:
                            return
                        state["child_busy"] = False
                        log(f"[LOI] Không thể ghép đôi bằng mã: {e}")
                        _refresh_child_panel()
                        messagebox.showerror("OpenGuard Kids", str(e), parent=root)
                    root.after(0, fail)
                    return

                def done():
                    if state["closing"]:
                        return
                    state["child_busy"] = False
                    pair_code_var.set("")
                    log("[OK] Đã gửi yêu cầu ghép đôi bằng mã 8 ký tự và khởi động Máy Con.")
                    _refresh_action_buttons()
                root.after(0, done)

            Thread(target=code_worker, daemon=True).start()
            return

        # Cách 1: Ghép đôi theo Hồ sơ trẻ trên Web
        user = parent_login_var.get().strip()
        pw = parent_pw_var.get()
        picked = _selected_web_child()
        if picked is None and (not user or not pw):
            messagebox.showerror("OpenGuard Kids", "Hãy nhập tài khoản/mật khẩu phụ huynh rồi bấm 'Tải hồ sơ'.", parent=root)
            return

        state["child_busy"] = True
        _refresh_child_panel()

        def web_worker():
            kid_name = ""
            try:
                client = state.get("child_web_client")
                if client is None or client.origin != target_origin or not state["child_web_rows"] or picked is None:
                    client = PinnedParentClient(target_origin, pins, ca_path)
                    client.login(user, pw)
                    kids = client.list_children()
                    if not kids:
                        raise RuntimeError("Chưa có hồ sơ trẻ nào trên Web Dashboard.")
                    target_kid = kids[0]
                    root.after(0, lambda ks=kids, cl=client: (
                        state.update({"child_web_client": cl, "child_web_rows": ks}),
                        child_profile_combo.configure(values=[f"{r['nickname']} ({r['id'][:8]})" for r in ks]),
                        child_profile_combo.current(0),
                    ))
                else:
                    target_kid = picked
                kid_name = target_kid["nickname"]
                created = client.create_pairing_code(target_kid["id"], consent_version="privacy-v1")
                child_runner.start(
                    origin=target_origin,
                    pins=pins,
                    ca_pem=ca_path,
                    code=created["code"],
                    child_name=kid_name,
                    on_event=_on_child_runner_event,
                    on_exit=_on_child_runner_exit,
                )
            except Exception as exc:
                def fail(e=exc):
                    if state["closing"]:
                        return
                    state["child_busy"] = False
                    log(f"[LOI] Ghép đôi Máy Con thất bại: {e}")
                    _refresh_child_panel()
                    messagebox.showerror("OpenGuard Kids", str(e), parent=root)
                root.after(0, fail)
                return

            def done(name=kid_name):
                if state["closing"]:
                    return
                state["child_busy"] = False
                parent_pw_var.set("")
                log(f"[OK] Đã ghép đôi hồ sơ '{name}' và khởi động Máy Con.")
                _refresh_action_buttons()
            root.after(0, done)

        Thread(target=web_worker, daemon=True).start()

    def on_toggle_child_run():
        if child_runner.is_running():
            child_runner.stop()
            state["child_snapshot"] = {**state["child_snapshot"], "running": False, "online": False}
            log("[OK] Đã dừng Máy Con.")
            _refresh_action_buttons()
            return
        try:
            target_origin, pins, ca_path = _ensure_trust_for_child()
        except ValueError as exc:
            messagebox.showerror("OpenGuard Kids", str(exc), parent=root)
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
                root.after(0, lambda e=exc: (not state["closing"]) and messagebox.showerror("OpenGuard Kids", str(e), parent=root))
                return
            root.after(0, lambda: (not state["closing"]) and (log("[OK] Đã khởi động lại Máy Con."), _refresh_action_buttons()))

        Thread(target=worker, daemon=True).start()

    def on_disconnect_child():
        if not messagebox.askyesno("Ngắt kết nối Máy Con", "Xóa phiên ghép đôi cục bộ trong .ogk-child-runtime để ghép lại với hồ sơ khác?", parent=root):
            return
        child_runner.disconnect()
        state["child_web_client"] = None
        state["child_web_rows"] = []
        child_profile_combo["values"] = []
        child_pick_var.set("")
        parent_pw_var.set("")
        state["child_snapshot"] = {
            "running": False, "enrolled": False, "child_name": "", "device_id": "",
            "policy_version": 0, "online": False, "remaining_sec": None,
        }
        cw = state.get("child_win")
        if cw is not None and cw.winfo_exists():
            cw.destroy()
            state["child_win"] = None
        log("[OK] Đã ngắt kết nối Máy Con. Bạn có thể ghép đôi lại.")
        _refresh_action_buttons()

    def on_stop_server():
        stopped_any = False
        if child_runner.is_running():
            child_runner.stop()
            state["child_snapshot"] = {**state["child_snapshot"], "running": False, "online": False}
            log("[OK] Đã dừng Máy Con.")
            stopped_any = True
        if stop_server_process(state.get("server_proc")):
            state["server_proc"] = None
            log("[OK] Đã dừng Server.")
            stopped_any = True
        if stopped_any:
            _refresh_action_buttons()

    def on_open_parent_web():
        url = origin_var.get().strip() or "https://localhost:8443"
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
        extra = ["--gui"]
        if origin_var.get().strip():
            extra.extend(["--origin", origin_var.get().strip()])
        if pin_var.get().strip():
            extra.extend(["--pin", pin_var.get().strip()])
        if ca_var.get().strip():
            extra.extend(["--ca", ca_var.get().strip()])
        subprocess.Popen([sys.executable, str(CHILD_INST_PY), *extra], cwd=str(ROOT))

    # ------------------------------------------------------------------
    # CỬA SỔ CÔNG CỤ NÂNG CAO (3 TAB GỌN GÀNG)
    # ------------------------------------------------------------------
    def on_open_advanced():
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

        # --- TAB 1: Cấu hình Server, Chứng chỉ & Web ---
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
        StyledButton(
            net_btns, text="Chép lệnh Firewall", variant="compact",
            command=lambda: on_copy_text(firewall_hint_text(int(port_var.get().strip() or "8443")), "lệnh mở Firewall"),
        ).pack(side="left")

        # --- TAB 2: Tạo mã ghép đôi 8 ký tự (Máy Mẹ) ---
        tab_pair = tk.Frame(nb, bg=SURFACE, padx=16, pady=14)
        nb.add(tab_pair, text="  🔑 Tạo mã ghép đôi (Máy Mẹ)  ")
        tab_pair.columnconfigure(1, weight=1)
        tab_pair.columnconfigure(3, weight=1)

        login_var = tk.StringVar(value="demo.parent")
        pw_var = tk.StringVar()
        otp_var = tk.StringVar()
        consent_var = tk.BooleanVar(value=True)
        child_pick_adv = tk.StringVar()
        generated_code_var = tk.StringVar(value="(Chưa tạo mã)")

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
                    root.after(0, lambda e=exc: (not state["closing"]) and messagebox.showerror("OpenGuard Kids", f"Không thể đăng nhập: {e}", parent=_safe_parent(adv)))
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
                root.after(0, done)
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
                    root.after(0, lambda e=exc: (not state["closing"]) and messagebox.showerror("OpenGuard Kids", str(e), parent=_safe_parent(adv)))
                    return

                def done():
                    if state["closing"]:
                        return
                    code = res.get("code", "")
                    generated_code_var.set(code)
                    log(f"[OK] Mã ghép đôi 8 ký tự: {code} (hết hạn {res.get('expires_at', '')}).")
                root.after(0, done)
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
                    root.after(0, lambda e=exc: (not state["closing"]) and messagebox.showerror("OpenGuard Kids", str(e), parent=_safe_parent(adv)))
                    return

                def done():
                    if state["closing"]:
                        return
                    set_log_visible(True)
                    log("Thiết bị đã ghép: (chưa có)" if not devs else "\n".join(
                        [f"  - {d['id']} | {d['status']} | policy_v={d['current_policy_version']}" for d in devs]
                    ))
                root.after(0, done)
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

        # --- TAB 3: Đóng gói .zip, VM & Kiểm thử ---
        tab_tools = tk.Frame(nb, bg=SURFACE, padx=16, pady=14)
        nb.add(tab_tools, text="  📦 Đóng gói, VM & Kiểm thử  ")

        def do_export_zip():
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
                    port = int(port_var.get().strip() or "8443")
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
                    root.after(0, lambda e=exc: (not state["closing"]) and messagebox.showerror("OpenGuard Kids", str(e), parent=_safe_parent(adv)))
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
                root.after(0, done)
            Thread(target=worker, daemon=True).start()

        def do_pytest(*, quick: bool):
            set_log_visible(True)

            def worker():
                try:
                    venv_py = ensure_venv_python(ROOT)
                except Exception as exc:
                    root.after(0, lambda e=exc: (not state["closing"]) and messagebox.showerror("OpenGuard Kids", str(e), parent=_safe_parent(adv)))
                    return
                args = [str(venv_py), "-m", "pytest"] + (["-q", "tests/test_child_installer.py"] if quick else ["-v"])
                root.after(0, lambda: log(f"> Đang chạy {' '.join(args)} ..."))
                proc = subprocess.Popen(
                    args, cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    text=True, encoding="utf-8", errors="replace",
                )
                if proc.stdout:
                    for line in proc.stdout:
                        if state["closing"]:
                            break
                        root.after(0, log, line.rstrip())
                rc = proc.wait()
                root.after(0, lambda: log(f"[{'OK' if rc == 0 else 'LOI'}] pytest kết thúc với mã {rc}."))
            Thread(target=worker, daemon=True).start()

        def do_export_pdf():
            set_log_visible(True)

            def worker():
                try:
                    pdf_path = run_export_progress_pdf(ROOT)
                except Exception as exc:
                    root.after(0, lambda e=exc: (not state["closing"]) and messagebox.showerror("OpenGuard Kids", str(e), parent=_safe_parent(adv)))
                    return
                root.after(0, lambda: log(f"[OK] Đã xuất PDF: {pdf_path}"))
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
        tk.Label(qa_box, text="Kiểm thử tự động & Xuất tài liệu tiến độ", bg=SUBTLE_BG, fg=INK, font=("Segoe UI", 10, "bold"), anchor="w").pack(fill="x")
        tk.Label(
            qa_box,
            text="Kết quả chạy pytest và xuất PROGRESS.pdf sẽ hiển thị trực tiếp trong khung nhật ký.",
            bg=SUBTLE_BG, fg=MUTED, font=("Segoe UI", 9), anchor="w",
        ).pack(fill="x", pady=(2, 10))
        t_r2 = tk.Frame(qa_box, bg=SUBTLE_BG)
        t_r2.pack(fill="x")
        StyledButton(t_r2, text="▶ Chạy Test Nhanh", variant="compact_ghost", command=lambda: do_pytest(quick=True)).pack(side="left", padx=(0, 8))
        StyledButton(t_r2, text="▶ Chạy Toàn Bộ Test", variant="compact", command=lambda: do_pytest(quick=False)).pack(side="left", padx=(0, 8))
        StyledButton(t_r2, text="📄 Xuất PROGRESS.pdf", variant="compact", command=do_export_pdf).pack(side="left")

    def on_close():
        state["closing"] = True
        child_runner.stop()
        stop_server_process(state.get("server_proc"))
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_close)

    # Gán sự kiện nút & phím tắt Enter
    btn_local_start.configure(command=lambda: _start_mode("localhost"))
    btn_local_open.configure(command=on_open_parent_web)
    btn_local_child.configure(command=on_one_click_child)
    btn_local_stop.configure(command=on_stop_server)

    btn_lan_start.configure(command=lambda: _start_mode("lan-parent"))
    btn_lan_open.configure(command=on_open_parent_web)
    btn_lan_child.configure(command=on_one_click_child)
    btn_lan_stop.configure(command=on_stop_server)
    btn_lan_copy.configure(command=lambda: on_copy_text(origin_var.get(), "địa chỉ Web LAN"))

    tab_web_btn.configure(command=lambda: _set_pair_method("web"))
    tab_code_btn.configure(command=lambda: _set_pair_method("code"))
    btn_load_profiles.configure(command=on_load_web_profiles)
    btn_pair_and_run.configure(command=on_pair_and_run_child)
    pw_entry.bind("<Return>", lambda _e: on_load_web_profiles())
    code_entry.bind("<Return>", lambda _e: on_pair_and_run_child())

    btn_child_board.configure(command=on_open_child_board)
    btn_child_toggle_run.configure(command=on_toggle_child_run)
    btn_child_disconnect.configure(command=on_disconnect_child)

    btn_toggle_log.configure(command=lambda: set_log_visible(not state["log_visible"]))
    btn_adv.configure(command=on_open_advanced)

    sync_mode_panels()
    refresh_environment()
    root.mainloop()
    return 0


# ---------------------------------------------------------------------------
# Menu CLI tương tác (--cli) theo đúng luồng 3 bước
# ---------------------------------------------------------------------------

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
            print("3. [Chế độ 3] Ghép đôi 2 máy LAN/VM — MÁY CON (Kiểm tra & Mở Web Trẻ)")
            print("4. [Máy Mẹ] Đăng nhập tạo mã ghép đôi 8 ký tự / xem thiết bị")
            print("5. [VM] Cài cố định Windows Service (install_child_agent.py --cli)")
            print("6. [Điều khiển] Dừng Server đang chạy (hoặc gõ 'stop')")
            print("7. [Đóng gói] Xuất gói OpenGuardKids-ChildPC.zip cho máy khác")
            print("8. [Test & PDF] Chạy pytest nhanh / toàn bộ hoặc xuất PROGRESS.pdf")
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
                    subprocess.run([sys.executable, str(CHILD_INST_PY), "--cli"], cwd=str(ROOT))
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
                    sub = input("Chọn: (1) Test nhanh, (2) Toàn bộ pytest, (3) Xuất PROGRESS.pdf: ").strip()
                    if sub == "1":
                        subprocess.run([str(ensure_venv_python(ROOT)), "-m", "pytest", "-q", "tests/test_child_installer.py"], cwd=str(ROOT))
                    elif sub == "2":
                        subprocess.run([str(ensure_venv_python(ROOT)), "-m", "pytest", "-v"], cwd=str(ROOT))
                    elif sub == "3":
                        print(f"[OK] Đã xuất {run_export_progress_pdf(ROOT)}")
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
    parser.add_argument("--no-browser", action="store_true", help="Không tự mở trình duyệt web.")
    parser.add_argument("--status", action="store_true", help="In trạng thái hệ thống dạng JSON rồi thoát.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.status:
        print(json.dumps(collect_system_status(ROOT), ensure_ascii=False, indent=2))
        return 0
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
        return 0
    if args.cli:
        return run_cli_menu(open_browser=not args.no_browser)
    selected_panel = args.mode or args.panel or "localhost"
    try:
        return launch_gui(initial_mode=selected_panel, auto_open_browser=not args.no_browser)
    except Exception as exc:
        if args.gui:
            raise
        print(f"[THÔNG BÁO] Không mở được giao diện đồ họa ({exc}); chuyển sang chế độ dòng lệnh.")
        return run_cli_menu(open_browser=not args.no_browser)


if __name__ == "__main__":
    raise SystemExit(main())