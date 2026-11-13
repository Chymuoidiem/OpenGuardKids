"""Native, unprivileged Windows pipe transport; no service or OS settings."""
from queue import Queue
import secrets
import sys
from threading import Event, Thread
import time
from uuid import uuid4

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Win32 named pipe required")


def test_named_pipe_round_trip_and_bad_challenge():
    import hmac

    import pywintypes
    import win32api
    import win32con
    import win32file
    import win32pipe
    import win32security
    import win32ts

    from agent import ipc

    name = rf"\\.\pipe\OpenGuardKids.Test.{uuid4()}"
    pid = win32api.GetCurrentProcessId()
    session = win32ts.ProcessIdToSessionId(pid)
    with ipc.managed_handle(win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)) as token:
        sid = ipc.token_sid(token)
    capability = secrets.token_bytes(32)
    acl = ipc.security_attributes(f"O:{sid}D:P(A;;0x{ipc.PIPE_USER_ACCESS:08x};;;{sid})")
    seen = Queue()
    stop = Event()

    def dispatch(peer, data):
        seen.put((peer, data))
        return {"echo": data["op"]}

    with ipc.managed_handle(win32pipe.CreateNamedPipe(name, win32pipe.PIPE_ACCESS_DUPLEX | ipc.FIRST_PIPE_INSTANCE,
                                   win32pipe.PIPE_TYPE_MESSAGE | win32pipe.PIPE_READMODE_MESSAGE |
                                   win32pipe.PIPE_NOWAIT | ipc.PIPE_REJECT_REMOTE_CLIENTS,
                                   1, ipc.MAX_MESSAGE, ipc.MAX_MESSAGE, 100, acl)) as listener:
        def run():
            while not stop.is_set():
                ipc.serve_once(listener, pid, sid, session, capability, dispatch)
                stop.wait(0.01)

        worker = Thread(target=run, daemon=True)
        worker.start()

        def open_pipe():
            deadline = time.monotonic() + 1
            while True:
                try:
                    return win32file.CreateFile(name, ipc.PIPE_READ_WRITE, 0, None, win32con.OPEN_EXISTING, 0, None)
                except pywintypes.error as exc:
                    if exc.winerror not in (2, 231) or time.monotonic() >= deadline:
                        raise
                    time.sleep(0.01)

        try:
            with ipc.managed_handle(open_pipe()) as handle:
                assert win32pipe.GetNamedPipeServerProcessId(handle) == pid
                owner = win32security.GetSecurityInfo(
                    handle, win32security.SE_KERNEL_OBJECT, win32security.OWNER_SECURITY_INFORMATION
                ).GetSecurityDescriptorOwner()
                assert win32security.ConvertSidToStringSid(owner) == sid
                win32pipe.SetNamedPipeHandleState(handle, win32pipe.PIPE_READMODE_MESSAGE | win32pipe.PIPE_NOWAIT,
                                                  None, None)
                end = time.monotonic() + 1
                nonce = ipc.read(handle, end)["challenge"]
                body = {"op": "pulse"}
                proof = hmac.digest(capability, nonce.encode() + b"\0" + ipc.pack(body), "sha256").hex()
                ipc.write(handle, {"proof": proof, "body": body})
                assert ipc.read(handle, end) == {"echo": "pulse"}
                ipc.write(handle, {"received": True})
            assert seen.get(timeout=1) == (session, {"op": "pulse"})

            with ipc.managed_handle(open_pipe()) as handle:
                win32pipe.SetNamedPipeHandleState(handle, win32pipe.PIPE_READMODE_MESSAGE | win32pipe.PIPE_NOWAIT,
                                                  None, None)
                end = time.monotonic() + 1
                assert ipc.read(handle, end)["challenge"] != nonce
                ipc.write(handle, {"proof": proof, "body": body})
                with pytest.raises((pywintypes.error, TimeoutError)):
                    ipc.read(handle, end)
            assert seen.empty()
        finally:
            stop.set()
            worker.join(timeout=2)
        assert not worker.is_alive()
