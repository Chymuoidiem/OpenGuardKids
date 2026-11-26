"""Receive short-lived active-tab signals. Hostnames stay in memory on this device."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import socket
from threading import Lock, Thread
import time

import psutil

from server.app.json_input import parse_json
from server.app.schemas import normalize_domain


PORT = 47871
ORIGIN = "chrome-extension://piifeldikphgnlcmijpimcbbjfchhapj"
STUDY_BROWSERS = frozenset({"chrome.exe", "msedge.exe"})
SIGNAL_TTL = 1.6


class BrowserStudy:
    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.guard = Lock()
        self.identity = None
        self.host = None
        self.received = 0
        self.blocked = None

    def update(self, identity, host):
        with self.guard:
            if (self.identity, self.host) != (identity, host):
                self.blocked = None
            self.identity, self.host, self.received = identity, host, self.clock()
            return self.blocked == (identity, host)

    def current(self, identity):
        with self.guard:
            if self.clock() - self.received >= SIGNAL_TTL:
                self.host = self.blocked = None
                return None
            if identity and identity == self.identity:
                return (identity, self.host)
            return None

    def connected(self, session, pid):
        with self.guard:
            return (self.identity is not None and self.identity[:2] == (session, pid)
                    and self.clock() - self.received < SIGNAL_TTL)

    def restrict(self, signal, blocked):
        with self.guard:
            if signal == (self.identity, self.host):
                self.blocked = signal if blocked else None

    def clear(self):
        with self.guard:
            self.identity = self.host = self.blocked = None


def browser_roots(path):
    roots = tuple(Path(os.environ[name]) for name in ("ProgramFiles", "ProgramFiles(x86)") if os.environ.get(name))
    browser = {
        "chrome.exe": Path("Google/Chrome/Application/chrome.exe"),
        "msedge.exe": Path("Microsoft/Edge/Application/msedge.exe"),
    }.get(path.name.casefold())
    return tuple(root for root in roots if browser and path == root / browser)


def browser_peer(remote, local, foreground_pid, *, session=None, sid=None):
    """Check the TCP peer and its ancestry against the managed foreground process."""
    from .activity_windows import Identity, protected_image
    from .ipc import managed_handle
    import pywintypes
    import win32api
    import win32con
    import win32ts

    if not foreground_pid:
        return None
    process = psutil.Process(foreground_pid)
    created = process.create_time()
    path = Path(process.exe())
    roots = browser_roots(path)
    if not roots or not protected_image(path, roots):
        return None
    if session is not None:
        try:
            if win32ts.ProcessIdToSessionId(foreground_pid) != session:
                return None
            with managed_handle(win32api.OpenProcess(win32con.PROCESS_QUERY_LIMITED_INFORMATION, False, foreground_pid)) as handle:
                if Identity.user_sid(handle) != sid:
                    return None
        except pywintypes.error:
            return None
    owner = next((row.pid for row in psutil.net_connections(kind="tcp4")
                  if row.laddr == remote and row.raddr == local), None)
    if not owner:
        return None
    sender = psutil.Process(owner)
    # Chromium can originate a request from its network-service subprocess.
    for candidate in (sender, sender.parent()):
        if candidate and candidate.pid == foreground_pid and candidate.create_time() == created:
            if Path(sender.exe()) == path:
                return (foreground_pid, created)
    return None


class StudySignalHandler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(0.6)
        super().setup()

    def log_message(self, *_):
        pass

    def allowed_request(self):
        return (self.path == "/study" and self.headers.get_all("Origin") == [ORIGIN]
                and self.headers.get_all("Host") == [f"127.0.0.1:{self.server.server_port}"])

    def reply(self, status, payload=b""):
        self.send_response(status)
        self.send_header("Access-Control-Allow-Origin", ORIGIN)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if payload:
            self.wfile.write(payload)

    def do_OPTIONS(self):
        if not self.allowed_request() or self.headers.get("Access-Control-Request-Method") != "POST":
            self.reply(403)
            return
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", ORIGIN)
        self.send_header("Access-Control-Allow-Methods", "POST")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Max-Age", "600")
        self.end_headers()

    def do_POST(self):
        if not self.allowed_request() or self.headers.get("Content-Type") != "application/json":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if 0 < length <= 512 and not self.headers.get("Transfer-Encoding"):
                    self.rfile.read(length)
            except (ValueError, OSError):
                pass
            self.reply(403)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 512 or self.headers.get("Transfer-Encoding"):
                raise ValueError("Invalid message length")
            data = parse_json(self.rfile.read(length), max_bytes=512)
            if not isinstance(data, dict) or data.keys() != {"host"}:
                raise ValueError("Invalid browser signal")
            value = data["host"]
            if value is not None and (not isinstance(value, str) or len(value) > 253):
                raise ValueError("Invalid domain")
            host = normalize_domain(value) if value is not None else None
        except (ValueError, OSError):
            self.reply(400)
            return
        state = self.server.update(self.client_address, self.connection.getsockname(), host)
        self.reply(200, json.dumps(state).encode("ascii"))


class StudySignalServer(HTTPServer):
    allow_reuse_address = False

    def __init__(self, update, port=PORT):
        self.update = update
        super().__init__(("127.0.0.1", port), StudySignalHandler)
        self.thread = Thread(target=self.serve_forever, name="ogk-study-browser", daemon=True)
        self.thread.start()

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def handle_error(self, *_):
        # HTTP errors must not write request information to an agent log.
        pass

    def close(self):
        self.shutdown()
        self.server_close()
        self.thread.join()
