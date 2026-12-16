"""Loopback DNS proxy with policy applied ahead of the upstream cache."""
from collections import OrderedDict
from errno import EACCES, EADDRINUSE
import ipaddress
from random import sample
import socketserver
import struct
from threading import BoundedSemaphore, Lock, Thread
import time

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.opcode
import dns.query
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from server.app.schemas import normalize_domain


class Resolver:
    def __init__(self, address, port=53, *, timeout=2, capacity=512, clock=time.monotonic):
        self.address = str(ipaddress.ip_address(address))
        self.port = port
        if ipaddress.ip_address(address).is_loopback and port == 53:
            raise ValueError("Configure an upstream resolver separate from the loopback DNS listener")
        self.timeout, self.capacity, self.clock = timeout, capacity, clock
        self.cache = OrderedDict()
        self.guard = Lock()

    def resolve(self, request):
        q = request.question[0]
        query = dns.message.make_query(q.name.canonicalize(), q.rdtype, q.rdclass, use_edns=0, payload=1232,
                                       want_dnssec=bool(request.ednsflags & dns.flags.DO),
                                       flags=request.flags & (dns.flags.RD | dns.flags.CD))
        key = (q.name, q.rdtype, q.rdclass, query.flags, query.ednsflags)
        with self.guard:
            entry = self.cache.pop(key, None)
            if entry and self.clock() < entry[1]:
                self.cache[key] = entry
        if entry and self.clock() < entry[1]:
            response = dns.message.from_wire(entry[2])
            age = int(self.clock() - entry[0])
            for section in (response.answer, response.authority, response.additional):
                for rrset in section:
                    rrset.ttl = max(0, rrset.ttl - age)
            return response
        deadline = self.clock() + self.timeout
        response = dns.query.udp(query, self.address, port=self.port, timeout=self.timeout,
                                 ignore_unexpected=True, ignore_errors=True)
        if response.flags & dns.flags.TC:
            response = dns.query.tcp(query, self.address, port=self.port,
                                     timeout=max(0, deadline - self.clock()))
        if response.rcode() == dns.rcode.NOERROR and response.answer:
            ttl = min([300] + [rrset.ttl for section in
                      (response.answer, response.authority, response.additional) for rrset in section])
            if ttl and self.capacity:
                with self.guard:
                    now = self.clock()
                    self.cache[key] = (now, now + ttl, response.to_wire(max_size=65535))
                    while len(self.cache) > self.capacity:
                        self.cache.popitem(last=False)
        return response


TIMED_CATEGORIES = frozenset({"entertainment", "games"})
TIMED_TTL = 30
# Every other answer is capped too, so a parent's newly added block reaches the OS/browser
# cache within a minute even when the system cache could not be flushed.
ANSWER_TTL = 60


def clamp_ttl(response, limit):
    for section in (response.answer, response.authority, response.additional):
        for rrset in section:
            rrset.ttl = min(rrset.ttl, limit)
    return response


def flush_system_cache():
    """Drop the Windows DNS client cache so a new policy applies to the next lookup
    (including names that were answered NXDOMAIN before a parent unblocked them)."""
    import ctypes

    if not ctypes.WinDLL("dnsapi").DnsFlushResolverCache():
        raise OSError("DnsFlushResolverCache failed")


class DNSProxy:
    def __init__(self, upstream, decide, blocked, queried=None, resolved=None):
        self.upstream = upstream
        self.decide, self.blocked, self.queried = decide, blocked, queried
        # resolved(domain, ipv4_addresses): lets the agent reset connections once a site turns blocked.
        # With it set, filtered names get no AAAA answers, because only IPv4 connections can be reset.
        self.resolved = resolved

    @staticmethod
    def error(request, code):
        result = dns.message.make_response(request, recursion_available=True)
        result.set_rcode(code)
        return result

    def rewrite(self, request, response, target, domain):
        q = request.question[0]
        target_name = dns.name.from_text(target)
        if q.rdtype not in (dns.rdatatype.A, dns.rdatatype.AAAA, dns.rdatatype.CNAME):
            return response
        if q.rdtype == dns.rdatatype.CNAME:
            response.answer.append(dns.rrset.from_text(q.name, 30, "IN", "CNAME", target_name.to_text()))
            return response
        lookup = dns.message.make_query(target_name, q.rdtype)
        mapped = self.upstream.resolve(lookup)
        response.set_rcode(mapped.rcode())
        if mapped.rcode() == dns.rcode.NOERROR:
            response.answer.append(dns.rrset.from_text(q.name, 30, "IN", "CNAME", target_name.to_text()))
            response.answer.extend(mapped.answer)
            if self.resolved and q.rdtype == dns.rdatatype.A:
                # A SafeSearch site (YouTube) can be timed too: its connections must be resettable
                # once its time runs out, like any other filtered site.
                self.resolved(domain, [item.address for rrset in mapped.answer
                                       if rrset.rdtype == dns.rdatatype.A for item in rrset])
        return response

    def answer(self, wire, *, tcp=False):
        try:
            request = dns.message.from_wire(wire)
        except (dns.exception.DNSException, ValueError):
            if len(wire) < 2:
                return b""
            invalid = dns.message.Message(struct.unpack_from("!H", wire)[0])
            invalid.flags = dns.flags.QR
            invalid.set_rcode(dns.rcode.FORMERR)
            return invalid.to_wire()
        if request.flags & dns.flags.QR:
            return b""
        response = self.error(request, dns.rcode.NOERROR)
        if request.opcode() != dns.opcode.QUERY:
            response.set_rcode(dns.rcode.NOTIMP)
        elif len(request.question) != 1:
            response.set_rcode(dns.rcode.FORMERR)
        elif request.question[0].rdclass != dns.rdataclass.IN:
            response.set_rcode(dns.rcode.REFUSED)
        else:
            try:
                q = request.question[0]
                try:
                    domain = normalize_domain(q.name.to_text())
                except ValueError:
                    domain = None
                reverse = q.rdtype == dns.rdatatype.PTR and (
                    q.name.is_subdomain(dns.name.from_text("in-addr.arpa."))
                    or q.name.is_subdomain(dns.name.from_text("ip6.arpa.")))
                if domain is None or reverse:
                    if reverse or q.rdtype == dns.rdatatype.SRV:
                        upstream = self.upstream.resolve(request)
                        response.set_rcode(upstream.rcode())
                        response.answer = upstream.answer
                        response.authority = upstream.authority
                        response.additional = upstream.additional
                    else:
                        response.set_rcode(dns.rcode.NXDOMAIN)
                else:
                    decision = self.decide(domain)
                    if decision and self.queried:
                        self.queried(domain)
                    if decision and decision.action == "block":
                        response.set_rcode(dns.rcode.NXDOMAIN)
                        self.blocked(domain, decision)
                    elif decision and self.resolved and q.rdtype == dns.rdatatype.AAAA:
                        pass  # NOERROR without records: the browser connects over IPv4.
                    elif decision and decision.action == "rewrite":
                        response = self.rewrite(request, response, decision.target, domain)
                    else:
                        upstream = self.upstream.resolve(request)
                        response.set_rcode(upstream.rcode())
                        response.flags |= upstream.flags & dns.flags.RA
                        response.answer = upstream.answer
                        response.authority = upstream.authority
                        response.additional = upstream.additional
                        if decision and self.resolved and q.rdtype == dns.rdatatype.A:
                            self.resolved(domain, [item.address for rrset in response.answer
                                                   if rrset.rdtype == dns.rdatatype.A for item in rrset])
                    if decision and decision.action != "block" and (decision.timed or decision.category in TIMED_CATEGORIES):
                        clamp_ttl(response, TIMED_TTL)
                    else:
                        clamp_ttl(response, ANSWER_TTL)
            except (OSError, EOFError, ValueError, dns.exception.DNSException):
                response = self.error(request, dns.rcode.SERVFAIL)
        limit = 65535 if tcp else max(512, min(request.payload, 1232))
        return response.to_wire(max_size=limit, prefer_truncation=True)


class BoundedServer(socketserver.ThreadingMixIn):
    daemon_threads = True

    def server_activate(self):
        self.slots = BoundedSemaphore(32)
        super().server_activate()

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()

    def handle_error(self, request, address):
        pass


class UDPServer(BoundedServer, socketserver.UDPServer):
    pass


class TCPServer(BoundedServer, socketserver.TCPServer):
    pass


class UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        wire, sock = self.request
        response = self.server.proxy.answer(wire)
        if response:
            sock.sendto(response, self.client_address)


class TCPHandler(socketserver.StreamRequestHandler):
    timeout = 3

    def handle(self):
        for _ in range(32):
            size = self.rfile.read(2)
            if len(size) != 2:
                return
            length = struct.unpack("!H", size)[0]
            wire = self.rfile.read(length)
            if len(wire) != length:
                return
            response = self.server.proxy.answer(wire, tcp=True)
            if not response:
                return
            self.wfile.write(struct.pack("!H", len(response)) + response)


class DNSListeners:
    def __init__(self, proxy, port=53):
        self.servers = []
        self.threads = []
        candidates = [port] if port else [0, *sample(range(49152, 65536), 15)]
        for attempt, candidate in enumerate(candidates):
            try:
                udp = UDPServer(("127.0.0.1", candidate), UDPHandler)
                self.servers.append(udp)
                selected = udp.server_address[1]
                self.servers.append(TCPServer(("127.0.0.1", selected), TCPHandler))
                self.port = selected
                break
            except OSError as error:
                for server in self.servers:
                    server.server_close()
                self.servers.clear()
                port_conflict = (error.errno in {EACCES, EADDRINUSE}
                                 or getattr(error, "winerror", None) in {10013, 10048})
                if not port_conflict or attempt == len(candidates) - 1:
                    raise
        for server in self.servers:
            server.proxy = proxy
            thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1},
                            daemon=True, name="ogk-dns")
            thread.start()
            self.threads.append(thread)

    def close(self):
        for server, thread in zip(self.servers, self.threads):
            server.shutdown()
            thread.join()
        for server in self.servers:
            server.server_close()

