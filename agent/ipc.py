"""Versioned, local-only named pipe between the service and its own tray."""
import _ogk_rust

NAME = "OpenGuardKids"
SYSTEM = "S-1-5-18"
MAX_MESSAGE = 128 * 1024
PIPE_TIMEOUT = 0.65
PIPE_USER_ACCESS = 0x00120183
PIPE_READ_WRITE = PIPE_USER_ACCESS
SECURITY_IDENTIFICATION = 0x00010000
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PIPE_REJECT_REMOTE_CLIENTS = 0x8
FIRST_PIPE_INSTANCE = 0x00080000


def managed_handle(handle):
    return _ogk_rust.ManagedHandle(handle)


def pipe_name(session):
    return _ogk_rust.ipc_pipe_name(session)


def token_sid(token):
    return _ogk_rust.ipc_token_sid(token)


def security_attributes(sddl):
    return _ogk_rust.ipc_security_attributes(sddl)


def pack(data):
    return _ogk_rust.ipc_pack(data)


def read(pipe, deadline):
    return _ogk_rust.ipc_read(pipe, deadline)


def write(pipe, value):
    return _ogk_rust.ipc_write(pipe, value)


def validate(body):
    return _ogk_rust.ipc_validate(body)


def peer_is_tray(pipe, pid, sid, session):
    return _ogk_rust.ipc_peer_is_tray(pipe, pid, sid, session)


def open_listener(session, sid):
    return _ogk_rust.ipc_open_listener(session, sid)


def accept(pipe):
    return _ogk_rust.ipc_accept(pipe)


def serve_once(pipe, pid, sid, session, capability, dispatch):
    return _ogk_rust.ipc_serve_once(pipe, pid, sid, session, capability, dispatch)


def scm_pid():
    return _ogk_rust.ipc_scm_pid()


def exchange(session, capability, body):
    return _ogk_rust.ipc_exchange(session, capability, body)
