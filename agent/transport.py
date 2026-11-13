"""Direct HTTPS and WSS, both pinned before any application bytes are sent."""
import base64
import hashlib
import hmac
import http.client
import json
import re
import ssl
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from websockets.sync.client import connect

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


class Transport:
    def __init__(self, origin, pins, ca_file=None):
        url = urlsplit(origin)
        if (url.scheme != "https" or not url.hostname or url.username is not None or
                origin != f"https://{url.netloc}" or url.port == 0):
            raise ValueError("Configure a bare HTTPS origin")
        self.origin = origin
        self.url = url
        self.tls = PinnedTLS(pins, ca_file)

    def http(self, method, path, *, body=None, token=None):
        headers = {"Accept": "application/json"}
        if body is not None:
            body = json.dumps(body, ensure_ascii=False, allow_nan=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = "Bearer " + token
        conn = http.client.HTTPSConnection(self.url.hostname, self.url.port, timeout=TIMEOUT, context=self.tls)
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
        return connect("wss://" + self.url.netloc + API + "/ws/device/" + device_id,
                       ssl=self.tls, proxy=None, additional_headers={"Authorization": "Bearer " + token},
                       open_timeout=TIMEOUT, close_timeout=1, max_size=4096, max_queue=4)
