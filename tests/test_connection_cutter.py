"""Resetting open connections to newly blocked sites. Connection table, reset and firewall are faked."""
from collections import namedtuple
from pathlib import Path
import socket
from threading import Event as Signal
from uuid import uuid4

import dns.message
import dns.rcode
import dns.rdatatype
import dns.rrset
import pytest

from agent.connection_cutter import (DNS_RULE, MIB_TCP_STATE_DELETE_TCB, QUIC_RULE, ConnectionCutter, allow_direct_dns,
                                     allow_quic, block_direct_dns, block_quic, tcp_row)
from agent.dns_proxy import DNSProxy
from agent.filter_policy import Decision, DomainFilter, load_catalog
from agent.runtime import Agent, TrayBridge
from agent.storage import Store
from test_f2 import STAMP, PlainProtector, policy

Conn = namedtuple("Conn", "laddr raddr status pid")
BLOCK = Decision("block", "test", "rule")
ALLOW = Decision("allow", "test", "rule")


class Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


class Harness:
    def __init__(self, decisions):
        self.decisions = decisions
        self.clock = Clock()
        self.session = 2
        self.table = []
        self.sessions = {}
        self.resets = []
        self.cutter = ConnectionCutter(lambda domain: self.decisions.get(domain), lambda: self.session,
                                       clock=self.clock, connections=lambda: list(self.table),
                                       reset=lambda local, remote: self.resets.append((local, remote)),
                                       session_of=lambda pid: self.sessions[pid], window=90)

    def tick(self, advance=1.0):
        self.clock.now += advance
        return self.cutter.tick()


def test_newly_blocked_site_connections_are_reset_in_the_child_session_only():
    h = Harness({"wikipedia.org": ALLOW, "example.net": ALLOW})
    h.cutter.resolved("wikipedia.org", ["185.15.59.224", "2a02:ec80::1", "10.0.0.5", "bad"])
    h.cutter.resolved("example.net", ["93.184.215.14"])
    h.sessions = {11: 2, 12: 2, 13: 1, 14: 2}
    h.table = [
        Conn(("192.168.2.50", 50001), ("185.15.59.224", 443), "ESTABLISHED", 11),  # child's Edge: reset
        Conn(("192.168.2.50", 50002), ("185.15.59.224", 443), "TIME_WAIT", 11),    # already closing
        Conn(("192.168.2.50", 50003), ("185.15.59.224", 443), "ESTABLISHED", 13),  # admin session
        Conn(("192.168.2.50", 50004), ("185.15.59.224", 22), "ESTABLISHED", 14),   # not web traffic
        Conn(("192.168.2.50", 50005), ("93.184.215.14", 443), "ESTABLISHED", 12),  # still allowed site
        Conn(("192.168.2.50", 50006), ("185.15.59.224", 80), "SYN_SENT", 14),      # reconnect attempt: reset
    ]
    assert h.tick() == 0 and h.resets == []
    h.decisions["wikipedia.org"] = BLOCK  # parent saves a block rule
    assert h.tick() == 2
    assert h.resets == [(("192.168.2.50", 50001), ("185.15.59.224", 443)),
                        (("192.168.2.50", 50006), ("185.15.59.224", 80))]


def test_reconnects_are_reset_until_the_window_ends():
    h = Harness({"wikipedia.org": ALLOW})
    h.cutter.resolved("wikipedia.org", ["185.15.59.224"])
    h.sessions = {11: 2}
    h.table = [Conn(("192.168.2.50", 50001), ("185.15.59.224", 443), "ESTABLISHED", 11)]
    h.tick()
    h.decisions["wikipedia.org"] = BLOCK
    assert h.tick() == 1
    assert h.tick(0.5) == 0  # at most one pass per second
    assert h.tick(0.5) == 1  # the browser reconnected from its own DNS cache: reset again
    assert h.tick(80) == 1
    assert h.tick(10) == 0   # window over: the browser's capped DNS entry has expired by now
    assert h.cutter.targets == {}


def test_unblock_and_reblock_and_filter_pauses():
    h = Harness({"wikipedia.org": BLOCK})
    h.cutter.resolved("wikipedia.org", ["185.15.59.224"])
    h.sessions = {11: 2}
    h.table = [Conn(("192.168.2.50", 50001), ("185.15.59.224", 443), "ESTABLISHED", 11)]
    assert h.tick() == 1
    h.decisions["wikipedia.org"] = ALLOW  # "Ngưng chặn": the reset window is not extended any more
    h.tick(100)
    assert h.tick() == 0
    h.decisions["wikipedia.org"] = None   # filter inactive (pause, fail-open): never counts as a block
    assert h.tick() == 0
    h.decisions["wikipedia.org"] = BLOCK
    assert h.tick() == 1
    h.session = None                      # child signed out or tray gone
    assert h.tick() == 0


def test_resolutions_are_bounded_and_forgotten():
    h = Harness({})
    h.cutter.capacity, h.cutter.retention = 2, 60
    for name in ("a.example", "b.example", "c.example"):
        h.cutter.resolved(name, ["93.184.215.14"])
    assert list(h.cutter.seen) == ["b.example", "c.example"]
    h.tick(61)
    assert not h.cutter.seen


def test_reset_errors_skip_only_that_connection():
    h = Harness({"wikipedia.org": BLOCK})
    h.cutter.resolved("wikipedia.org", ["185.15.59.224"])
    h.sessions = {11: 2}
    h.table = [Conn(("192.168.2.50", 50001), ("185.15.59.224", 443), "ESTABLISHED", 11),
               Conn(("192.168.2.50", 50002), ("185.15.59.224", 443), "ESTABLISHED", 99)]  # process exited
    h.cutter.session_of = lambda pid: {11: 2}[pid] if pid == 11 else (_ for _ in ()).throw(OSError())
    assert h.tick() == 1


def test_tcp_row_uses_network_byte_order():
    row = tcp_row(("192.168.2.50", 50001), ("185.15.59.224", 443))
    raw = bytes(row)
    assert row.dwState == MIB_TCP_STATE_DELETE_TCB
    assert raw[4:8] == socket.inet_aton("192.168.2.50")
    assert raw[8:10] == (50001).to_bytes(2, "big")
    assert raw[12:16] == socket.inet_aton("185.15.59.224")
    assert raw[16:18] == (443).to_bytes(2, "big")


def test_quic_rule_commands():
    calls = []
    block_quic(lambda *args, check: calls.append((args, check)))
    allow_quic(lambda *args, check: calls.append((args, check)))
    assert calls == [
        (("delete", "rule", f"name={QUIC_RULE}"), False),
        (("add", "rule", f"name={QUIC_RULE}", "dir=out", "action=block", "protocol=UDP", "remoteport=443",
          "profile=any", "enable=yes"), True),
        (("delete", "rule", f"name={QUIC_RULE}"), False),
    ]


def test_direct_dns_rule_is_bound_to_the_child_only():
    sid, calls, scripts = "S-1-5-21-1-22-333-1001", [], []
    block_direct_dns(sid, lambda *args, check: calls.append(args), scripts.append)
    allow_direct_dns(lambda *args, check: calls.append(args))
    assert calls == [("delete", "rule", f"name={DNS_RULE}")] * 2
    assert len(scripts) == 1 and "-RemotePort 53,853" in scripts[0] and "'UDP','TCP'" in scripts[0]
    assert f"-LocalUser 'D:(A;;CC;;;{sid})'" in scripts[0] and "-Action Block" in scripts[0]
    for bad in ("", "S-1-5-18", "S-1-1-0", sid + "'; exit #"):
        with pytest.raises(ValueError):
            block_direct_dns(bad, lambda *args, check: None, scripts.append)
    root = Path(__file__).resolve().parents[1]
    assert f"name={DNS_RULE}" in (root / "scripts/Install-WindowsAgent.ps1").read_text(encoding="utf-8")


class Upstream:
    def __init__(self):
        self.queries = []

    def resolve(self, request):
        q = request.question[0]
        self.queries.append(q.rdtype)
        response = dns.message.make_response(request)
        if q.rdtype == dns.rdatatype.A:
            response.answer.append(dns.rrset.from_text(q.name, 300, "IN", "CNAME", "dyna.wikimedia.org."))
            response.answer.append(dns.rrset.from_text("dyna.wikimedia.org.", 300, "IN", "A", "185.15.59.224"))
        else:
            response.answer.append(dns.rrset.from_text(q.name, 300, "IN", "AAAA", "2a02:ec80::1"))
        return response


def ask(proxy, name, rdtype):
    return dns.message.from_wire(proxy.answer(dns.message.make_query(name, rdtype).to_wire()))


def test_proxy_reports_ipv4_answers_and_withholds_ipv6_while_filtering():
    upstream, seen = Upstream(), []
    decisions = {"wikipedia.org": ALLOW, "blocked.example": BLOCK}
    proxy = DNSProxy(upstream, decisions.get, lambda *_: None, resolved=lambda d, a: seen.append((d, a)))
    answer = ask(proxy, "wikipedia.org.", "A")
    assert answer.rcode() == dns.rcode.NOERROR and seen == [("wikipedia.org", ["185.15.59.224"])]
    empty = ask(proxy, "wikipedia.org.", "AAAA")
    assert empty.rcode() == dns.rcode.NOERROR and not empty.answer
    assert upstream.queries == [dns.rdatatype.A]
    assert ask(proxy, "blocked.example.", "A").rcode() == dns.rcode.NXDOMAIN
    assert len(seen) == 1
    # Filter inactive (no decision): answers pass through untouched, nothing recorded.
    assert ask(proxy, "other.example.", "AAAA").answer and len(seen) == 1
    # Without a cutter, IPv6 answers are kept as before.
    plain = DNSProxy(Upstream(), decisions.get, lambda *_: None)
    assert ask(plain, "wikipedia.org.", "AAAA").answer


def test_safesearch_rewrite_is_reported_and_ipv4_only_while_filtering():
    # YouTube is answered through the SafeSearch rewrite and is usually timed: when its time runs
    # out, open YouTube tabs must be cut like any other filtered site.
    upstream, seen = Upstream(), []
    youtube = Decision("rewrite", "test", "SafeSearch youtube", target="restrict.youtube.com", timed=True)
    proxy = DNSProxy(upstream, {"www.youtube.com": youtube}.get, lambda *_: None,
                     resolved=lambda d, a: seen.append((d, a)))
    answer = ask(proxy, "www.youtube.com.", "A")
    assert answer.rcode() == dns.rcode.NOERROR
    assert answer.answer[0].rdtype == dns.rdatatype.CNAME
    assert seen == [("www.youtube.com", ["185.15.59.224"])]
    empty = ask(proxy, "www.youtube.com.", "AAAA")
    assert empty.rcode() == dns.rcode.NOERROR and not empty.answer
    assert upstream.queries == [dns.rdatatype.A]
    # Without a cutter the rewrite still answers IPv6 as before.
    plain = DNSProxy(Upstream(), {"www.youtube.com": youtube}.get, lambda *_: None)
    assert any(rrset.rdtype == dns.rdatatype.AAAA for rrset in ask(plain, "www.youtube.com.", "AAAA").answer)


def test_agent_cuts_wikipedia_when_parent_blocks_it(tmp_path):
    bridge = TrayBridge(clock=lambda: 5)
    bridge.attach(2)
    bridge.receive(2, {"op": "pulse"})
    agent = Agent(Store(tmp_path, PlainProtector()), None, bridge, Signal(), clock=lambda: 5)
    agent.domain_filter = DomainFilter(load_catalog())
    agent.anchor = (STAMP, 0)
    rules = [{"id": str(uuid4()), "domain": "wikipedia.org", "action": "allow", "include_subdomains": True,
              "category": "education", "reason": None}]
    agent.policy = policy() | {"domain_rules": rules}
    agent.state["credentials"] = {"child_id": str(uuid4()), "device_id": str(uuid4())}
    clock, resets = Clock(), []
    table = [Conn(("192.168.2.50", 50001), ("185.15.59.224", 443), "ESTABLISHED", 11)]
    agent.connection_cutter = ConnectionCutter(agent.domain_decision, agent.child_session, clock=clock,
                                               connections=lambda: table, session_of=lambda pid: 2,
                                               reset=lambda local, remote: resets.append(remote))
    proxy = DNSProxy(Upstream(), agent.domain_decision, agent.domain_blocked,
                     resolved=agent.connection_cutter.resolved)
    assert ask(proxy, "en.wikipedia.org.", "A").answer
    agent.cut_blocked_connections()
    assert resets == []
    agent.policy = agent.policy | {"version": 2, "domain_rules": [rules[0] | {"action": "block"}]}
    clock.now += 1
    agent.cut_blocked_connections()
    assert resets == [("185.15.59.224", 443)]


def test_agent_loop_survives_cutter_failures(tmp_path):
    class Broken:
        def tick(self):
            raise RuntimeError("psutil exploded")

    agent = Agent(Store(tmp_path, PlainProtector()), None, TrayBridge(), Signal())
    agent.connection_cutter = Broken()
    agent.cut_blocked_connections()
    agent.cut_blocked_connections()
    assert agent.cutter_warned
