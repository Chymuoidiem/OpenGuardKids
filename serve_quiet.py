import asyncio
import asyncio.proactor_events
import runpy
import sys
from functools import wraps


def patch_proactor_winerror_10054():
    if sys.platform != "win32":
        return

    transport_cls = asyncio.proactor_events._ProactorBasePipeTransport
    orig_call_connection_lost = transport_cls._call_connection_lost

    @wraps(orig_call_connection_lost)
    def _patched_call_connection_lost(self, *args, **kwargs):
        try:
            return orig_call_connection_lost(self, *args, **kwargs)
        except ConnectionResetError as exc:
            if getattr(exc, "winerror", None) != 10054:
                raise
            sock = getattr(self, "_sock", None)
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
                self._sock = None
            server = getattr(self, "_server", None)
            if server is not None:
                detach = getattr(server, "_detach", None)
                if callable(detach):
                    try:
                        detach()
                    except Exception:
                        pass
                self._server = None

    transport_cls._call_connection_lost = _patched_call_connection_lost


if __name__ == "__main__":
    patch_proactor_winerror_10054()
    try:
        runpy.run_module("server.app.serve", run_name="__main__", alter_sys=True)
    except (KeyboardInterrupt, asyncio.CancelledError):
        print("\n[OK] Da dung OpenGuard Kids Server.", flush=True)
        sys.exit(0)