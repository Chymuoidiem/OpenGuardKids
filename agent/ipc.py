"""Versioned, local-only named pipe between the service and its own tray."""
from contextlib import contextmanager
import hmac
import json
import re
import time
from uuid import UUID

import pywintypes
import win32api
import win32con
import win32file
import win32pipe
import win32security
import win32service
import win32ts

from server.app.json_input import parse_json

NAME = "OpenGuardKids"
SYSTEM = "S-1-5-18"
MAX_MESSAGE = 128 * 1024
PIPE_TIMEOUT = 0.65
# Explicitly omit FILE_CREATE_PIPE_INSTANCE (which GENERIC_WRITE would grant).
PIPE_USER_ACCESS = 0x00120183
PIPE_READ_WRITE = PIPE_USER_ACCESS
SECURITY_IDENTIFICATION = 0x00010000
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PIPE_REJECT_REMOTE_CLIENTS = 0x8
FIRST_PIPE_INSTANCE = 0x00080000


@contextmanager
def managed_handle(handle):
    try:
        yield handle
    finally:
        handle.Close()


def pipe_name(session):
    return rf"\\.\pipe\OpenGuardKids.Tray.v1.{session}"


def token_sid(token):
    sid, _ = win32security.GetTokenInformation(token, win32security.TokenUser)
    return win32security.ConvertSidToStringSid(sid)


def security_attributes(sddl):
    sa = pywintypes.SECURITY_ATTRIBUTES()
    sa.SECURITY_DESCRIPTOR = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, 1)
    return sa


def pack(data):
    raw = json.dumps(data, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
    if len(raw) > MAX_MESSAGE:
        raise ValueError("IPC message exceeds size limit")
    return raw


def read(pipe, deadline):
    while time.monotonic() < deadline:
        try:
            status, data = win32file.ReadFile(pipe, MAX_MESSAGE)
            if status != 0 or not data:
                raise ValueError("Invalid IPC message")
            value = parse_json(data, max_bytes=MAX_MESSAGE)
            if not isinstance(value, dict):
                raise ValueError("Expected IPC object")
            return value
        except pywintypes.error as exc:
            if exc.winerror != 232:  # ERROR_NO_DATA on a nonblocking empty pipe
                raise
            time.sleep(0.01)
    raise TimeoutError("IPC read deadline")


def write(pipe, value):
    raw = pack(value)
    status, size = win32file.WriteFile(pipe, raw)
    if status != 0 or size != len(raw):
        raise OSError("Incomplete IPC write")


def validate(body):
    if body == {"op": "pulse"}:
        return body
    if body.keys() == {"op", "activity"} and body["op"] == "pulse":
        value = body["activity"]
        if (not isinstance(value, dict) or value.keys() != {"idle_sec", "pid"}
                or type(value["pid"]) is not int or not 0 <= value["pid"] < 2**32
                or type(value["idle_sec"]) not in (int, float) or not 0 <= value["idle_sec"] <= 86400):
            raise ValueError("Invalid activity sample")
        return body
    if not isinstance(body.get("id"), str) or str(UUID(body["id"])) != body["id"]:
        raise ValueError("Invalid IPC request ID")
    op = body.get("op")
    allowed = {"id", "op"}
    if op == "enroll":
        allowed.add("code")
        if not isinstance(body.get("code"), str) or not re.fullmatch(r"[A-Z2-9]{8}", body["code"]):
            raise ValueError("Invalid pairing code")
    elif op == "submit":
        allowed |= {"kind", "domain"}
        if body.get("kind") not in ("more_time", "blocked_by_mistake"):
            raise ValueError("Unknown request")
        domain = body.get("domain")
        if domain is not None and (not isinstance(domain, str) or len(domain) > 253):
            raise ValueError("Invalid domain")
    elif op == "task_submit":
        allowed.add("task_id")
        if str(UUID(body["task_id"])) != body["task_id"]:
            raise ValueError("Invalid task ID")
    elif op != "refresh_view":
        raise ValueError("Unknown IPC operation")
    if body.keys() != allowed:
        raise ValueError("Unexpected IPC fields")
    return body


def peer_is_tray(pipe, pid, sid, session):
    if (win32pipe.GetNamedPipeClientProcessId(pipe) != pid
            or win32pipe.GetNamedPipeClientSessionId(pipe) != session):
        return False
    with managed_handle(win32api.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)) as process:
        with managed_handle(win32security.OpenProcessToken(process, win32con.TOKEN_QUERY)) as token:
            return (token_sid(token) == sid and
                    win32security.GetTokenInformation(token, win32security.TokenSessionId) == session)


def open_listener(session, sid):
    if not re.fullmatch(r"S-1-(?:\d+-)*\d+", sid):
        raise ValueError("Expected Windows SID")
    sa = security_attributes(f"O:SYG:SYD:P(A;;GA;;;SY)(A;;0x{PIPE_USER_ACCESS:08x};;;{sid})")
    return win32pipe.CreateNamedPipe(
        pipe_name(session), win32pipe.PIPE_ACCESS_DUPLEX | FIRST_PIPE_INSTANCE,
        win32pipe.PIPE_TYPE_MESSAGE | win32pipe.PIPE_READMODE_MESSAGE | win32pipe.PIPE_NOWAIT |
        PIPE_REJECT_REMOTE_CLIENTS, 1, MAX_MESSAGE, MAX_MESSAGE, 100, sa)


def accept(pipe):
    try:
        # In PIPE_NOWAIT mode a zero result may only put a disconnected
        # instance back into listening state. A client is present at 535.
        return win32pipe.ConnectNamedPipe(pipe, None) == 535
    except pywintypes.error as exc:
        if exc.winerror == 535:  # ERROR_PIPE_CONNECTED
            return True
        if exc.winerror == 536:  # ERROR_PIPE_LISTENING
            return False
        if exc.winerror == 232:
            win32pipe.DisconnectNamedPipe(pipe)
            return False
        raise


def serve_once(pipe, pid, sid, session, capability, dispatch):
    import secrets

    if not accept(pipe):
        return
    try:
        if not peer_is_tray(pipe, pid, sid, session):
            return
        nonce = secrets.token_hex(32)
        deadline = time.monotonic() + PIPE_TIMEOUT
        write(pipe, {"challenge": nonce, "version": 1})
        request = read(pipe, deadline)
        if not isinstance(request.get("proof"), str) or request.keys() != {"proof", "body"}:
            return
        body = request["body"]
        expected = hmac.digest(capability, nonce.encode() + b"\0" + pack(body), "sha256").hex()
        if not request["proof"].isascii() or not hmac.compare_digest(request["proof"], expected):
            return
        if not isinstance(body, dict):
            return
        try:
            result = dispatch(session, validate(body))
        except (ValueError, TypeError, AttributeError):
            result = {"error": "Dữ liệu không hợp lệ. Em hãy kiểm tra lại."}
        write(pipe, result)
        # Keep the pipe connected until the client consumes the response, within a bounded deadline.
        read(pipe, deadline)
    except (OSError, pywintypes.error, ValueError, RecursionError):
        pass
    finally:
        try:
            win32pipe.DisconnectNamedPipe(pipe)
        except pywintypes.error:
            pass


def scm_pid():
    manager = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
    try:
        service = win32service.OpenService(manager, NAME, win32service.SERVICE_QUERY_STATUS)
        try:
            return win32service.QueryServiceStatusEx(service)["ProcessId"]
        finally:
            win32service.CloseServiceHandle(service)
    finally:
        win32service.CloseServiceHandle(manager)


def exchange(session, capability, body):
    with managed_handle(win32file.CreateFile(
            pipe_name(session), PIPE_READ_WRITE, 0, None, win32con.OPEN_EXISTING,
            win32con.SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, None)) as pipe:
        owner = win32security.GetSecurityInfo(
            pipe, win32security.SE_KERNEL_OBJECT, win32security.OWNER_SECURITY_INFORMATION).GetSecurityDescriptorOwner()
        pid = win32pipe.GetNamedPipeServerProcessId(pipe)
        if (win32security.ConvertSidToStringSid(owner) != SYSTEM or not pid or pid != scm_pid()
                or win32pipe.GetNamedPipeServerSessionId(pipe) != 0):
            raise PermissionError("IPC peer is not the OpenGuard Kids service")
        win32pipe.SetNamedPipeHandleState(pipe, win32pipe.PIPE_READMODE_MESSAGE | win32pipe.PIPE_NOWAIT, None, None)
        deadline = time.monotonic() + PIPE_TIMEOUT
        challenge = read(pipe, deadline)
        nonce = challenge.get("challenge")
        if challenge.get("version") != 1 or not isinstance(nonce, str) or not re.fullmatch(r"[0-9a-f]{64}", nonce):
            raise ValueError("Invalid service challenge")
        proof = hmac.digest(capability, nonce.encode() + b"\0" + pack(body), "sha256").hex()
        write(pipe, {"proof": proof, "body": body})
        result = read(pipe, deadline)
        write(pipe, {"received": True})
        return result
