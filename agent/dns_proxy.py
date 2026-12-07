"""Loopback DNS proxy with policy applied ahead of the upstream cache."""
from random import sample
import socketserver
import time

import _ogk_rust


class Resolver:
    def __init__(self, address, port=53, *, timeout=2, capacity=512, clock=time.monotonic):
        _ogk_rust.dns_resolver_init(self, address, port, timeout=timeout, capacity=capacity, clock=clock)

    def resolve(self, request):
        return _ogk_rust.dns_resolver_resolve(self, request)


TIMED_CATEGORIES = frozenset({"entertainment", "games"})
TIMED_TTL = 30


def clamp_ttl(response, limit):
    return _ogk_rust.dns_clamp_ttl(response, limit)


class DNSProxy:
    def __init__(self, upstream, decide, blocked, queried=None):
        _ogk_rust.dns_proxy_init(self, upstream, decide, blocked, queried)

    @staticmethod
    def error(request, code):
        return _ogk_rust.dns_proxy_error(request, code)

    def rewrite(self, request, response, target):
        return _ogk_rust.dns_proxy_rewrite(self, request, response, target)

    def answer(self, wire, *, tcp=False):
        return _ogk_rust.dns_proxy_answer(self, wire, tcp=tcp)


class BoundedServer(socketserver.ThreadingMixIn):
    daemon_threads = True

    def server_activate(self):
        _ogk_rust.dns_bounded_server_activate(self)

    def process_request(self, request, address):
        _ogk_rust.dns_bounded_process_request(self, request, address)

    def process_request_thread(self, request, address):
        _ogk_rust.dns_bounded_process_request_thread(self, request, address)

    def handle_error(self, request, address):
        return _ogk_rust.bs_noop()


class UDPServer(BoundedServer, socketserver.UDPServer):
    pass


class TCPServer(BoundedServer, socketserver.TCPServer):
    pass


class UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        _ogk_rust.dns_udp_handler_handle(self)


class TCPHandler(socketserver.StreamRequestHandler):
    timeout = 3

    def handle(self):
        _ogk_rust.dns_tcp_handler_handle(self)


class DNSListeners:
    def __init__(self, proxy, port=53):
        _ogk_rust.dns_listeners_init(self, proxy, port=port)

    def close(self):
        _ogk_rust.dns_listeners_close(self)


_ORIG_UDP_SERVER = UDPServer
_ORIG_TCP_SERVER = TCPServer
_ORIG_SAMPLE = sample

