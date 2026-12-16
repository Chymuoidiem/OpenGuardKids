import argparse
import asyncio
import asyncio.proactor_events
from datetime import timedelta
import os
from pathlib import Path
import ssl
import subprocess
import sys
from functools import wraps
from threading import Event, Lock, Thread

import uvicorn

from .certificates import cert_covers_sans
from .main import create_app


TAILSCALE_RENEW_SECONDS = 12 * 3600


def server_context(cert, key):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(str(cert), str(key))
    return context


class NamedCertificate:
    """A second certificate served only to clients that ask for `name` by SNI.

    Browsers opening https://<name>:<port> get it (for example a Let's Encrypt certificate from
    `tailscale cert`). Agents connect by IP address, which sends no SNI, and keep the pinned LAN
    certificate. The files are reloaded when they change; a pair that fails to load (for example
    halfway through a renewal) leaves the last good certificate in use and is retried on the next
    handshake."""

    def __init__(self, name, cert, key):
        self.name = name.strip().rstrip(".").lower()
        if not self.name or "/" in self.name or ":" in self.name:
            raise ValueError("SNI name must be a DNS name")
        self.cert, self.key = Path(cert), Path(key)
        self._lock = Lock()
        self._stamp = None
        self.context = None
        if not self.reload():
            raise ValueError(f"Cannot load the certificate for {self.name}")

    def _current_stamp(self):
        return tuple((path.stat().st_mtime_ns, path.stat().st_size) for path in (self.cert, self.key))

    def reload(self):
        """Load the files if they changed; True when a usable certificate is in place."""
        with self._lock:
            try:
                stamp = self._current_stamp()
                if stamp == self._stamp:
                    return True
                if not cert_covers_sans(self.cert, (self.name,), min_remaining=timedelta(0)):
                    return self.context is not None
                context = server_context(self.cert, self.key)
                # A renewal can replace either file between validation and loading.
                if stamp != self._current_stamp():
                    return self.context is not None
            except (OSError, ValueError):
                return self.context is not None
            self.context, self._stamp = context, stamp
        return True

    def select(self, ssl_object, server_name, _context):
        if server_name and server_name.rstrip(".").lower() == self.name:
            self.reload()
            ssl_object.context = self.context
        return None


def tailscale_cert_command(name, cert, key, exe=None):
    tailscale = exe or os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Tailscale", "tailscale.exe")
    return [tailscale, "cert", "--cert-file", str(cert), "--key-file", str(key), name]


def renew_tailscale_cert(named, stop, interval=TAILSCALE_RENEW_SECONDS, run=subprocess.run):
    """Ask Tailscale to renew the certificate while the server runs. `tailscale cert` returns the
    cached certificate until it is close to expiry, so calling it twice a day is cheap."""
    command = tailscale_cert_command(named.name, named.cert, named.key)
    while not stop.wait(interval):
        try:
            result = run(command, capture_output=True, text=True, timeout=120)
        except (OSError, subprocess.SubprocessError) as exc:
            print(f"[CẢNH BÁO] Không gia hạn được chứng chỉ Tailscale: {exc}", flush=True)
            continue
        if result.returncode != 0:
            print(f"[CẢNH BÁO] Không gia hạn được chứng chỉ Tailscale: {(result.stderr or result.stdout).strip()}",
                  flush=True)
        named.reload()


def tls_config(app, host, port, cert, key, named=None):
    config = uvicorn.Config(app, host=host, port=port,
                            ssl_certfile=str(cert), ssl_keyfile=str(key),
                            ssl_version=ssl.PROTOCOL_TLS_SERVER,
                            proxy_headers=False, access_log=False,
                            ws="websockets-sansio", ws_max_size=4096, timeout_graceful_shutdown=4)
    config.load()
    config.ssl.minimum_version = ssl.TLSVersion.TLSv1_2
    if named is not None:
        config.ssl.sni_callback = named.select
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
    parser.add_argument("--sni-name", help="DNS name served with --sni-cert/--sni-key (e.g. the Tailscale HTTPS name).")
    parser.add_argument("--sni-cert")
    parser.add_argument("--sni-key")
    parser.add_argument("--tailscale-renew", action="store_true",
                        help="Renew --sni-cert/--sni-key with 'tailscale cert' every 12 hours.")
    args = parser.parse_args()
    named = None
    if args.sni_name:
        if not (args.sni_cert and args.sni_key):
            parser.error("--sni-name needs --sni-cert and --sni-key")
        named = NamedCertificate(args.sni_name, args.sni_cert, args.sni_key)
    stop = Event()
    if named is not None and args.tailscale_renew:
        Thread(target=renew_tailscale_cert, args=(named, stop), daemon=True).start()
    try:
        uvicorn.Server(tls_config(create_app(), args.host, args.port, args.cert, args.key, named)).run()
    finally:
        stop.set()


if __name__ == "__main__":
    patch_proactor_winerror_10054()
    try:
        main()
    except (KeyboardInterrupt, asyncio.CancelledError):
        print("\n[OK] Da dung OpenGuard Kids Server.", flush=True)
