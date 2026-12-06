"""Receive short-lived active-tab signals. Hostnames stay in memory on this device."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import time

import _ogk_rust

PORT = 47871
ORIGIN = "chrome-extension://piifeldikphgnlcmijpimcbbjfchhapj"
STUDY_BROWSERS = frozenset({"chrome.exe", "msedge.exe"})
SIGNAL_TTL = 1.6


class BrowserStudy:
    def __init__(self, clock=time.monotonic):
        _ogk_rust.bs_init(self, clock)

    def update(self, identity, host):
        return _ogk_rust.bs_update(self, identity, host)

    def current(self, identity):
        return _ogk_rust.bs_current(self, identity)

    def connected(self, session, pid):
        return _ogk_rust.bs_connected(self, session, pid)

    def restrict(self, signal, blocked):
        return _ogk_rust.bs_restrict(self, signal, blocked)

    def clear(self):
        return _ogk_rust.bs_clear(self)


def browser_roots(path):
    return _ogk_rust.bs_browser_roots(path)


def browser_peer(remote, local, foreground_pid, *, session=None, sid=None):
    """Check the TCP peer and its ancestry against the managed foreground process."""
    return _ogk_rust.bs_browser_peer(remote, local, foreground_pid, session=session, sid=sid)


class StudySignalHandler(BaseHTTPRequestHandler):
    def setup(self):
        return _ogk_rust.bs_handler_setup(self)

    def log_message(self, *_):
        return _ogk_rust.bs_noop()

    def allowed_request(self):
        return _ogk_rust.bs_handler_allowed_request(self)

    def reply(self, status, payload=b""):
        return _ogk_rust.bs_handler_reply(self, status, payload)

    def do_OPTIONS(self):
        return _ogk_rust.bs_handler_do_options(self)

    def do_POST(self):
        return _ogk_rust.bs_handler_do_post(self)


class StudySignalServer(HTTPServer):
    allow_reuse_address = False

    def __init__(self, update, port=PORT):
        _ogk_rust.bs_server_init(self, update, port=port)

    def server_bind(self):
        return _ogk_rust.bs_server_bind(self)

    def handle_error(self, *_):
        return _ogk_rust.bs_noop()

    def close(self):
        return _ogk_rust.bs_server_close(self)
