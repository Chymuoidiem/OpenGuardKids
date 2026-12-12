import argparse
import asyncio
import asyncio.proactor_events
import ssl
import sys
from functools import wraps

import uvicorn

from .main import create_app


def tls_config(app, host, port, cert, key):
    config = uvicorn.Config(app, host=host, port=port,
                            ssl_certfile=str(cert), ssl_keyfile=str(key),
                            ssl_version=ssl.PROTOCOL_TLS_SERVER,
                            proxy_headers=False, access_log=False,
                            ws="websockets-sansio", ws_max_size=4096, timeout_graceful_shutdown=4)
    config.load()
    config.ssl.minimum_version = ssl.TLSVersion.TLSv1_2
    return config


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


def main():
    parser = argparse.ArgumentParser(description="Serve the OpenGuard Kids API over HTTPS.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", default=8443, type=int)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    args = parser.parse_args()
    uvicorn.Server(tls_config(create_app(), args.host, args.port, args.cert, args.key)).run()


if __name__ == "__main__":
    patch_proactor_winerror_10054()
    try:
        main()
    except (KeyboardInterrupt, asyncio.CancelledError):
        print("\n[OK] Da dung OpenGuard Kids Server.", flush=True)
