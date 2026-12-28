"""Direct HTTPS and WSS, both pinned before any application bytes are sent."""
import base64
import errno
import hashlib
import hmac
import http.client
import json
import os
import re
import select
import socket
import ssl
import time
from threading import Event
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from websockets.sync.client import ClientConnection, connect

from server.app.json_input import parse_json

API = "/api/v1"
TIMEOUT = 4
MAX_RESPONSE = 1024 * 1024


class HTTPError(OSError):
    def __init__(self, status, detail=None):
        self.status = status
        self.detail = detail or {}
        super().__init__(f"HTTP {status}")


def spki_pin(der):
    public = x509.load_der_x509_certificate(der).public_key()
    return base64.b64encode(hashlib.sha256(
        public.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)).digest()).decode("ascii")


class PinnedTLS(ssl.SSLContext):
    def __new__(cls, pins, ca_file=None):
        return super().__new__(cls, ssl.PROTOCOL_TLS_CLIENT)

    def __init__(self, pins, ca_file=None):
        if (not isinstance(pins, list) or not 1 <= len(pins) <= 2
                or any(not isinstance(pin, str) or not re.fullmatch(r"[A-Za-z0-9+/]{43}=", pin)
                       for pin in pins)):
            raise ValueError("Configure one or two trusted base64 SHA-256 SPKI pins")
        self.pins = tuple(pins)
        self.minimum_version = ssl.TLSVersion.TLSv1_2
        self.load_default_certs()
        if ca_file:
            self.load_verify_locations(cafile=ca_file)

    def wrap_socket(self, *args, **kwargs):
        if kwargs.get("do_handshake_on_connect", True) is not True:
            raise ValueError("Pin validation requires an immediate TLS handshake")
        sock = super().wrap_socket(*args, **kwargs)
        try:
            pin = spki_pin(sock.getpeercert(binary_form=True))
            if not any(hmac.compare_digest(pin, expected) for expected in self.pins):
                raise ssl.SSLCertVerificationError("OpenGuard Kids SPKI pin mismatch")
            return sock
        except BaseException:
            sock.close()
            raise


def _fast_create_connection(address, timeout=TIMEOUT, source_address=None):
    """Fast Happy-Eyeballs TCP connect (avoids 2s Windows localhost ::1 fallback delay)."""
    host, port = address
    addrs = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    if not addrs:
        raise OSError("getaddrinfo returns an empty list")
    if len(addrs) == 1:
        return socket.create_connection(address, timeout=timeout, source_address=source_address)
    t = TIMEOUT if timeout is socket._GLOBAL_DEFAULT_TIMEOUT else (None if timeout is None else float(timeout))
    deadline = None if t is None else time.monotonic() + max(0.05, t)
    in_flight = []
    idx = 0
    last_err = None
    next_start = 0.0
    try:
        while idx < len(addrs) or in_flight:
            now = time.monotonic()
            if idx < len(addrs) and (not in_flight or now >= next_start):
                af, socktype, proto, _, sa = addrs[idx]
                idx += 1
                next_start = now + 0.02
                sock = socket.socket(af, socktype, proto)
                try:
                    if source_address is not None:
                        sock.bind(source_address)
                    sock.setblocking(False)
                    err = sock.connect_ex(sa)
                    if err == 0:
                        sock.setblocking(True)
                        sock.settimeout(t)
                        return sock
                    if err in (errno.EINPROGRESS, errno.EALREADY, errno.EWOULDBLOCK, 10035, 10036):
                        in_flight.append(sock)
                    else:
                        last_err = OSError(err, os.strerror(err) if hasattr(os, "strerror") else "connect failed")
                        sock.close()
                except BaseException:
                    sock.close()
                    raise
                continue
            if not in_flight:
                break
            rem = 1.0 if deadline is None else deadline - now
            if rem <= 0:
                last_err = TimeoutError("timed out")
                break
            wait = min(rem, max(0.001, next_start - now) if idx < len(addrs) else 1.0)
            _, writable, exceptional = select.select([], in_flight, in_flight, wait)
            ready = []
            for s in writable + exceptional:
                if s not in ready:
                    ready.append(s)
            for s in ready:
                if s in in_flight:
                    in_flight.remove(s)
                so_err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                if so_err == 0:
                    s.setblocking(True)
                    s.settimeout(t)
                    return s
                last_err = OSError(so_err, os.strerror(so_err) if hasattr(os, "strerror") else "connect failed")
                s.close()
        if last_err is not None:
            raise last_err
        raise OSError("failed to connect")
    finally:
        for s in in_flight:
            try:
                s.close()
            except OSError:
                pass


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._create_connection = _fast_create_connection


class _WSSClientConnection(ClientConnection):
    """Finish writing the HTTP Upgrade before starting reads on the TLS socket."""

    def __init__(self, *args, **kwargs):
        # websockets starts the reader in __init__, before calling handshake().
        # A concurrent TLS read can process session tickets during the first write.
        self._reader_ready = Event()
        super().__init__(*args, **kwargs)

    def recv_events(self):
        self._reader_ready.wait()
        super().recv_events()

    def send_data(self):
        super().send_data()
        if self.response is None:
            self._reader_ready.set()

    def close_socket(self):
        # connect() joins the reader even when setup fails before the first write.
        try:
            super().close_socket()
        finally:
            self._reader_ready.set()


class Transport:
    def __init__(self, origin, pins, ca_file=None):
        url = urlsplit(origin)
        if (url.scheme != "https" or not url.hostname or url.username is not None or
                origin != f"https://{url.netloc}" or url.port == 0):
            raise ValueError("Configure a bare HTTPS origin")
        self.origin = origin
        self.url = url
        self.tls = PinnedTLS(pins, ca_file)
        self.timeout = TIMEOUT

    def http(self, method, path, *, body=None, token=None):
        headers = {"Accept": "application/json"}
        if body is not None:
            body = json.dumps(body, ensure_ascii=False, allow_nan=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = "Bearer " + token
        conn = _PinnedHTTPSConnection(self.url.hostname, self.url.port, timeout=self.timeout, context=self.tls)
        try:
            conn.request(method, API + path, body=body, headers=headers)
            response = conn.getresponse()
            if not 200 <= response.status < 300:
                raw = response.read(MAX_RESPONSE + 1)
                try:
                    detail = parse_json(raw, max_bytes=MAX_RESPONSE)
                except ValueError:
                    detail = {}
                raise HTTPError(response.status, detail)
            raw = response.read(MAX_RESPONSE + 1)
            return parse_json(raw, max_bytes=MAX_RESPONSE) if raw else None
        finally:
            conn.close()

    def socket(self, device_id, token):
        t = self.timeout
        sock = _fast_create_connection((self.url.hostname, self.url.port or 443), timeout=t)
        try:
            return connect("wss://" + self.url.netloc + API + "/ws/device/" + device_id,
                           sock=sock, ssl=self.tls, proxy=None, create_connection=_WSSClientConnection,
                           additional_headers={"Authorization": "Bearer " + token},
                           open_timeout=t, close_timeout=1, max_size=4096, max_queue=4)
        except Exception:
            try:
                sock.close()
            except OSError:
                pass
            raise

    def close(self):
        pass
