"""A TLS CONNECT proxy restricted to one explicitly configured lab origin."""
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler

import _ogk_rust


class LabOrigin(HTTPConnection):
    def __init__(self, domain, address, port, context):
        _ogk_rust.lab_origin_init(self, domain, address, port, context)

    def connect(self):
        _ogk_rust.lab_origin_connect(self)


class QuietHandler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        return _ogk_rust.bs_noop()


class LabRequest(QuietHandler):
    def do_GET(self):
        return _ogk_rust.lab_request_serve_path(self)

    def do_HEAD(self):
        return _ogk_rust.lab_request_serve_path(self)

    def serve_path(self):
        _ogk_rust.lab_request_serve_path(self)


class Tunnel(QuietHandler):
    rbufsize = 0
    timeout = 5

    def do_CONNECT(self):
        _ogk_rust.lab_tunnel_do_connect(self)


class LabHTTPS:
    def __init__(self, domain, address, origin_port, cert, key, origin_ca, active, blocked, port=8443):
        _ogk_rust.lab_https_init(
            self, domain, address, origin_port, cert, key, origin_ca, active, blocked, port=port
        )

    def close(self):
        _ogk_rust.lab_https_close(self)

