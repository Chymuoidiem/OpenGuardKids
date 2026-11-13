"""A TLS CONNECT proxy restricted to one explicitly configured lab origin."""
from html import escape
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler
import ipaddress
import socket
import ssl
from urllib.parse import urlsplit
from threading import Thread

from server.app.schemas import normalize_domain
from .dns_proxy import TCPServer
from .filter_policy import Decision


class LabOrigin(HTTPConnection):
    def __init__(self, domain, address, port, context):
        super().__init__(domain, 443, timeout=3)
        self.address, self.origin_port, self.context = address, port, context

    def connect(self):
        with socket.create_connection((self.address, self.origin_port), self.timeout) as raw:
            self.sock = self.context.wrap_socket(raw, server_hostname=self.host)


class QuietHandler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass


class LabRequest(QuietHandler):
    def do_GET(self):
        self.serve_path()

    def do_HEAD(self):
        self.serve_path()

    def serve_path(self):
        proxy = self.server.proxy
        if self.headers.get_all("Host") not in ([proxy.domain], [proxy.domain + ":443"]):
            self.send_error(421)
            return
        try:
            parsed = urlsplit(self.path)
        except ValueError:
            self.send_error(400)
            return
        if parsed.scheme or parsed.netloc or parsed.path not in {"/allowed", "/blocked"}:
            self.send_error(404)
            return
        if parsed.path == "/blocked" and proxy.active():
            decision = Decision("block", "Đường dẫn này bị chặn trong lab.", "Quy tắc HTTPS lab")
            proxy.blocked(proxy.domain, decision)
            content = ("<!doctype html><html lang=vi><meta charset=utf-8><title>OpenGuard Kids</title>"
                       f"<h1>{escape(proxy.domain)} đã bị chặn</h1><p>{decision.reason}</p>"
                       f"<p>{decision.rule} · {decision.actor}</p>"
                       "<p>Trong khay OpenGuard Kids, chọn “Em nghĩ trang này bị chặn nhầm”.</p>").encode()
            self.send_response(403)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(content)
            return

        origin = LabOrigin(proxy.domain, proxy.address, proxy.origin_port, proxy.upstream_tls)
        try:
            # This lab route never sends browser query parameters, credentials or request bodies.
            origin.request(self.command, parsed.path)
            response = origin.getresponse()
        except (OSError, HTTPException, ValueError):
            origin.close()
            self.send_error(502)
            return
        try:
            self.send_response(response.status)
            for header in ("Content-Type", "Content-Length"):
                if response.getheader(header):
                    self.send_header(header, response.getheader(header))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if self.command != "HEAD":
                while chunk := response.read(65536):
                    self.wfile.write(chunk)
        finally:
            origin.close()


class Tunnel(QuietHandler):
    # Avoid reading TLS bytes ahead of the CONNECT headers.
    rbufsize = 0
    timeout = 5

    def do_CONNECT(self):
        proxy = self.server.proxy
        if self.path.lower() != proxy.domain + ":443":
            self.send_error(403)
            return
        if not proxy.active():
            self.send_error(503)
            return
        self.send_response(200)
        self.end_headers()
        try:
            with proxy.browser_tls.wrap_socket(self.connection, server_side=True) as tunnel:
                LabRequest(tunnel, self.client_address, self.server)
        except (OSError, ValueError):
            pass


class LabHTTPS:
    def __init__(self, domain, address, origin_port, cert, key, origin_ca, active, blocked, port=8443):
        self.domain = normalize_domain(domain)
        self.address = str(ipaddress.ip_address(address))
        self.origin_port, self.active, self.blocked = origin_port, active, blocked
        self.browser_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.browser_tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self.browser_tls.load_cert_chain(cert, key)
        self.browser_tls.set_servername_callback(
            lambda _socket, name, _context: None if name == self.domain else ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME)
        self.upstream_tls = ssl.create_default_context(cafile=origin_ca)
        self.upstream_tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self.server = TCPServer(("127.0.0.1", port), Tunnel)
        self.server.proxy = self
        self.port = self.server.server_address[1]
        self.thread = Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.1},
                             daemon=True, name="ogk-https-lab")
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

