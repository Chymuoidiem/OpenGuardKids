"""F2 tests use inert files, real loopback sockets and test-only CAs."""
import csv
from collections import Counter
from errno import EACCES
import hashlib
from pathlib import Path
import socket
import ssl
from threading import Event as Signal, Thread
from unittest.mock import Mock
from uuid import uuid4

import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rrset
import pytest
import trustme

from agent import dns_proxy
from agent.dns_proxy import DNSListeners, DNSProxy, Resolver
from agent.executable import file_identity, hash_file
from agent.filter_policy import CATEGORY_NAMES, Decision, DomainFilter, decide_app, event_domain, load_catalog
from agent.lab_https import LabHTTPS, QuietHandler
from agent.protocol import Event
from agent.runtime import Agent, TrayBridge
from agent.storage import Store
from server.app.policy import default_draft
from server.app.security import new_id
from conftest import API, bearer, child, enroll, expect, mutation, parent
from test_policy_device_integration import draft, verify

STAMP = 1_789_000_000
FIXTURES = Path(__file__).with_name("f2_domains.csv")
CATALOG = load_catalog()


def policy():
    class Child:
        timezone = "UTC"

    return default_draft(Child()).model_dump(mode="json") | {"policy_id": new_id(), "version": 1}


def test_executable_rename_and_replacement(tmp_path):
    original = tmp_path / "notepad.exe"
    original.write_bytes(b"inert executable fixture")
    digest = hash_file(original, file_identity(original.stat()))
    assert digest == hashlib.sha256(original.read_bytes()).hexdigest()
    renamed = original.rename(tmp_path / "game.exe")
    state = file_identity(renamed.stat())
    rules = [
        {"name": "game.exe", "sha256": None, "action": "allow"},
        {"name": "notepad.exe", "sha256": digest, "action": "block"},
    ]
    data = policy() | {"application_rules": rules}
    assert decide_app(data, renamed.name, hash_file(renamed, state)).action == "block"
    renamed.write_bytes(b"replaced")
    assert hash_file(renamed, state) is None
    assert decide_app(data, renamed.name, hash_file(renamed, file_identity(renamed.stat()))).action == "allow"
    renamed.unlink()
    with pytest.raises(FileNotFoundError):
        hash_file(renamed, state)


def test_hash_read_access_error(tmp_path, monkeypatch):
    path = tmp_path / "restricted.exe"
    path.write_bytes(b"fixture")
    stat = file_identity(path.stat())

    def fail(*args):
        raise PermissionError

    monkeypatch.setattr(Path, "open", fail)
    with pytest.raises(PermissionError):
        hash_file(path, stat)


def test_app_priority_and_safety():
    rules = [
        {"name": "game.exe", "sha256": None, "action": "block"},
        {"name": "old.exe", "sha256": "a"*64, "action": "allow"},
        {"name": "explorer.exe", "sha256": None, "action": "block"},
    ]
    p = policy() | {"application_rules": rules, "f2": {"default_app_action": "block"}}
    assert decide_app(p, "explorer.exe", None).action == "allow"
    assert decide_app(p, "game.exe", "a"*64).action == "allow"
    assert decide_app(p, "game.exe", "b"*64).action == "block"
    assert decide_app(p, "old.exe", None).rule == "Danh sách cho phép"
    assert decide_app(p, "other.exe", None).action == "block"
    rules.append({"name": "other.exe", "sha256": "a"*64, "action": "block"})
    assert decide_app(p, "game.exe", "a"*64).action == "block"


def test_catalog_safety_and_metadata():
    path = Path(__file__).parents[1] / "agent" / "domain_catalog.csv"
    with path.open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert len(rows) == len(CATALOG) >= 200
    assert set(CATALOG.values()) == set(CATEGORY_NAMES)
    assert all(row["source"] and row["verification"] and row["updated_on"] for row in rows)
    sensitive = {"age_inappropriate", "adult", "gambling", "violence"}
    assert all(row["domain"].endswith(".test") for row in rows if row["category"] in sensitive)


def test_label_boundaries_and_school_priority():
    p = policy()
    p["default_unknown_domain_action"] = "allow"
    p["domain_rules"] = [
        {"domain": "example.com", "include_subdomains": True, "action": "block", "category": "uncategorized"},
        {"domain": "ok.example.com", "include_subdomains": False, "action": "allow", "category": "education"},
        {"domain": "tongdai111.vn", "include_subdomains": True, "action": "block", "category": "uncategorized"},
    ]
    p["f2"] = {"verified_schools": ["school.example.com"]}
    filter_ = DomainFilter(CATALOG, "ogk.example.com")
    for name, expected in {
        "example.com": "block", "www.example.com": "block", "abc.example.com": "block",
        "notexample.com": "allow", "example.com.other-domain.test": "allow",
        "ok.example.com": "allow", "sub.ok.example.com": "block",
        "www.school.example.com": "allow", "www.tongdai111.vn": "allow", "ogk.example.com": "allow",
    }.items():
        assert filter_.decide(p, name, STAMP, lambda _: True).action == expected


def test_schedule_group_budget_and_doh_configuration():
    p = policy()
    filter_ = DomainFilter(CATALOG)
    assert filter_.decide(p, "roblox.com", STAMP, lambda group: group != "games").action == "block"
    p["schedule"]["days"] = [[False]*48 for _ in range(7)]
    assert filter_.decide(p, "pbskids.org", STAMP, lambda _: True).action == "block"
    assert filter_.decide(p, "khanacademy.org", STAMP, lambda _: False).action == "allow"
    p["f2"] = {"doh_endpoints": ["resolver.example"], "block_doh": True}
    assert filter_.decide(p, "new.resolver.example", STAMP, lambda _: True).rule == "Điểm cuối DoH"
    p["default_unknown_domain_action"] = "allow"
    p["f2"]["block_doh"] = False
    assert filter_.decide(p, "use-application-dns.net", STAMP, lambda _: True).action == "allow"


def answer(request):
    response = dns.message.make_response(request)
    query = request.question[0]
    if query.rdtype == dns.rdatatype.A:
        response.answer.append(dns.rrset.from_text(query.name, 120, "IN", "A", "192.0.2.1"))
    if query.rdtype == dns.rdatatype.AAAA:
        response.answer.append(dns.rrset.from_text(query.name, 120, "IN", "AAAA", "2001:db8::1"))
    return response


class LabResolver:
    def __init__(self):
        self.queries = []
        self.truncate = False

    def handle(self, wire, *, tcp=False):
        request = dns.message.from_wire(wire)
        self.queries.append((request.question[0].name.to_text(), tcp))
        response = answer(request)
        if self.truncate and not tcp:
            response.answer.clear()
            response.flags |= dns.flags.TC
        return response.to_wire()


@pytest.fixture
def network():
    lab = LabResolver()
    lab.answer = lab.handle
    upstream = DNSListeners(lab, 0)
    stamp = [100]
    resolver = Resolver("127.0.0.1", upstream.port, timeout=.25, clock=lambda: stamp[0])
    current = [policy()]
    blocked = []
    filter_ = DomainFilter(CATALOG)
    proxy = DNSProxy(resolver, lambda name: filter_.decide(current[0], name, STAMP, lambda _: True),
                     lambda name, decision: blocked.append((name, decision)))
    endpoint = DNSListeners(proxy, 0)
    try:
        yield lab, stamp, current[0], blocked, endpoint.port
    finally:
        endpoint.close()
        upstream.close()


def ask(port, name, kind="A", *, tcp=False):
    method = dns.query.tcp if tcp else dns.query.udp
    return method(dns.message.make_query(name, kind), "127.0.0.1", port=port, timeout=2)


def test_dns_ephemeral_port_retries_outside_the_tcp_exclusion(monkeypatch):
    failed_udp = Mock(server_address=("127.0.0.1", 55141))
    udp = Mock(server_address=("127.0.0.1", 60000))
    tcp = Mock(server_address=udp.server_address)
    bind_udp = Mock(side_effect=[failed_udp, udp])
    bind_tcp = Mock(side_effect=[PermissionError(EACCES, "TCP port excluded"), tcp])
    monkeypatch.setattr(dns_proxy, "UDPServer", bind_udp)
    monkeypatch.setattr(dns_proxy, "TCPServer", bind_tcp)
    monkeypatch.setattr(dns_proxy, "sample", lambda ports, count: [60000])

    listeners = DNSListeners(object(), port=0)
    try:
        assert listeners.port == 60000
        assert [call.args[0][1] for call in bind_udp.call_args_list] == [0, 60000]
        assert [call.args[0][1] for call in bind_tcp.call_args_list] == [55141, 60000]
        failed_udp.server_close.assert_called_once()
    finally:
        listeners.close()
    udp.server_close.assert_called_once()
    tcp.server_close.assert_called_once()


def test_dns_fixed_port_preserves_bind_error(monkeypatch):
    udp = Mock(server_address=("127.0.0.1", 53))
    bind_udp = Mock(return_value=udp)
    bind_tcp = Mock(side_effect=PermissionError(EACCES, "TCP port excluded"))
    monkeypatch.setattr(dns_proxy, "UDPServer", bind_udp)
    monkeypatch.setattr(dns_proxy, "TCPServer", bind_tcp)

    with pytest.raises(PermissionError, match="TCP port excluded"):
        DNSListeners(object(), port=53)

    bind_udp.assert_called_once()
    bind_tcp.assert_called_once()
    udp.server_close.assert_called_once()


def test_dns_udp_tcp_cache_ttl_and_policy_change(network):
    lab, now, policy, blocked, port = network
    # The upstream TTL is 120 s; clients see at most ANSWER_TTL so new rules reach their caches soon.
    first = ask(port, "KHANACADEMY.org.")
    assert first.answer[0].ttl == dns_proxy.ANSWER_TTL
    now[0] += 12
    second = ask(port, "khanacademy.org", tcp=True)
    assert second.answer[0].ttl == dns_proxy.ANSWER_TTL
    assert len(lab.queries) == 1
    now[0] += 120
    assert ask(port, "khanacademy.org").answer[0].ttl == dns_proxy.ANSWER_TTL
    assert len(lab.queries) == 2
    policy["domain_rules"] = [{"domain": "khanacademy.org", "include_subdomains": True, "action": "block",
                                "category": "education"}]
    assert ask(port, "khanacademy.org", tcp=True).rcode() == dns.rcode.NXDOMAIN
    assert blocked[0][0] == "khanacademy.org"
    assert len(lab.queries) == 2


def test_resolver_cache_ages_upstream_ttl():
    lab = LabResolver()
    lab.answer = lab.handle
    upstream = DNSListeners(lab, 0)
    now = [100]
    try:
        resolver = Resolver("127.0.0.1", upstream.port, timeout=.25, clock=lambda: now[0])
        query = dns.message.make_query("khanacademy.org", "A")
        assert resolver.resolve(query).answer[0].ttl == 120
        now[0] += 12
        assert resolver.resolve(query).answer[0].ttl == 108
        assert len(lab.queries) == 1
    finally:
        upstream.close()


def test_new_policy_version_flushes_system_dns_cache(tmp_path):
    agent = Agent(Store(tmp_path, PlainProtector()), None, TrayBridge(), Signal(), clock=lambda: 5)
    agent.state["credentials"] = {"child_id": str(uuid4()), "device_id": str(uuid4())}
    versions = iter([1, 1, 2])
    agent._api = lambda *_: {}
    agent.verify = lambda *_, **__: {**policy(), "version": next(versions)}
    flushes = []
    agent.flush_dns = lambda: flushes.append(agent.policy["version"])
    for _ in range(3):
        agent.fetch_policy()
    assert flushes == [1, 2]

    def failing():
        raise OSError("dnsapi unavailable")
    agent.flush_dns = failing
    agent.verify = lambda *_, **__: {**policy(), "version": 3}
    agent.fetch_policy()
    assert agent.policy["version"] == 3


def test_dns_truncation_fallback(network):
    lab, _, _, _, port = network
    lab.truncate = True
    assert ask(port, "wikipedia.org").answer
    assert lab.queries == [("wikipedia.org.", False), ("wikipedia.org.", True)]


@pytest.mark.parametrize("domain,target", [
    ("www.google.com", "forcesafesearch.google.com."),
    ("www.bing.com", "strict.bing.com."),
    ("www.youtube.com", "restrict.youtube.com."),
])
def test_dns_safesearch_warm_cache(network, domain, target):
    lab, _, policy, _, port = network
    policy["safesearch"]["enabled"] = False
    policy["default_unknown_domain_action"] = "allow"
    assert ask(port, domain).answer[0].rdtype == dns.rdatatype.A
    policy["safesearch"]["enabled"] = True
    for kind in ("A", "AAAA", "CNAME"):
        response = ask(port, domain, kind, tcp=True)
        assert response.answer[0][0].target.to_text() == target
    assert not ask(port, domain, "HTTPS").answer
    assert all(qname == target for qname, _ in lab.queries[-2:])


def test_dns_canary_timeout_and_malformed(network):
    _, _, _, _, port = network
    assert ask(port, "use-application-dns.net").rcode() == dns.rcode.NXDOMAIN
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as quiet:
        quiet.bind(("127.0.0.1", 0))
        proxy = DNSProxy(Resolver("127.0.0.1", quiet.getsockname()[1], timeout=.05),
                         lambda _: None, lambda *_: None)
        wire = dns.message.make_query("example.test", "A").to_wire()
        assert dns.message.from_wire(proxy.answer(wire)).rcode() == dns.rcode.SERVFAIL
        assert dns.message.from_wire(proxy.answer(b"ab")).rcode() == dns.rcode.FORMERR
        assert proxy.answer(b"x") == b""


with FIXTURES.open(encoding="utf-8", newline="") as stream:
    CASES = list(csv.DictReader(stream))


@pytest.mark.parametrize("case", CASES, ids=[f"{row['suite']}-{row['domain']}" for row in CASES])
def test_domain_case(case, network, record_property):
    _, _, _, blocked, port = network
    result = ask(port, case["domain"], tcp=case["suite"] == "extra")
    actual = {dns.rcode.NOERROR: "allow", dns.rcode.NXDOMAIN: "block"}.get(result.rcode(), "error")
    if blocked:
        reason = blocked[-1][1].reason
    else:
        decision = DomainFilter(CATALOG).decide(policy(), case["domain"], STAMP, lambda _: True)
        reason = decision.reason
    for field, value in (case | {"actual": actual, "reason": reason}).items():
        record_property(field, value)
    assert actual == case["expected"]


def test_domain_suite_sizes():
    assert Counter(case["suite"] for case in CASES) == {"main": 50, "extra": 10}
    assert Counter(case["category"] for case in CASES if case["suite"] == "main") == {
        "education": 20, "entertainment": 10, "social": 8, "games": 7, "age_inappropriate": 5}
    assert Counter(case["category"] for case in CASES if case["suite"] == "extra") == {
        "doh": 5, "age_inappropriate": 5}


class PlainProtector:
    protect = unprotect = staticmethod(lambda data: data)


def test_live_dns_to_tray_and_queue_with_offline_policy(tmp_path):
    bridge = TrayBridge(clock=lambda: 5)
    bridge.attach(2)
    bridge.receive(2, {"op": "pulse"})
    agent = Agent(Store(tmp_path, PlainProtector()), None, bridge, Signal(), clock=lambda: 5)
    agent.domain_filter = DomainFilter(CATALOG)
    agent.anchor = (STAMP, 0)
    agent.policy = policy()
    agent.state["credentials"] = {"child_id": str(uuid4()), "device_id": str(uuid4())}
    assert not agent.ws_ready.is_set()
    proxy = DNSProxy(None, agent.domain_decision, agent.domain_blocked)
    query = dns.message.make_query("PRIVATE-SESSION.FACEBOOK.COM.", "A").to_wire()
    assert dns.message.from_wire(proxy.answer(query)).rcode() == dns.rcode.NXDOMAIN
    tray = bridge.receive(2, {"op": "pulse"})["block"]
    assert tray["subject"] == "facebook.com" and tray["reason"] and tray["actor"] and tray["rule"]
    event = agent.store.batch(STAMP + 5)["events"][0]
    assert set(event) == set(Event.model_fields)
    assert event["type"] == "blocked_domain" and event["subject"] == "facebook.com"
    assert event_domain("class.private.example.com.vn") == "example.com.vn"
    proxy.answer(query)
    assert agent.store.count() == 1
    bridge.attach(None)
    assert agent.domain_decision("facebook.com") is None


@pytest.mark.parametrize("hash_state,terminated,expected", [
    ("pending", True, False), ("failed", True, False),
    ("ready", False, False), ("ready", True, True),
])
def test_process_dispatch_needs_verified_identity_and_success(tmp_path, hash_state, terminated, expected):
    bridge = TrayBridge(clock=lambda: 5)
    bridge.attach(2)
    bridge.receive(2, {"op": "pulse"})
    agent = Agent(Store(tmp_path, PlainProtector()), None, bridge, Signal(), clock=lambda: 5, sid="child")
    agent.anchor = (STAMP, 0)
    agent.policy = policy() | {"application_rules": [
        {"name": "notepad.exe", "action": "block", "sha256": "a"*64}
    ]}
    agent.state["credentials"] = {"child_id": new_id(), "device_id": new_id()}

    class Adapter:
        def block_group(self, sample, session):
            assert sample["sid"] == "child" and session == 2
            return terminated

    agent.activity_adapter = Adapter()
    sample = {"app": "game.exe", "sid": "child", "hash_state": hash_state,
              "sha256": "a"*64 if hash_state == "ready" else None}
    assert agent.enforce_application(sample, agent.filter_context()) is expected
    assert agent.store.count() == int(expected)
    assert not agent.enforce_application(sample | {"sid": "other"}, agent.filter_context())
    if expected:
        event = agent.store.batch(STAMP+5)["events"][0]
        assert event["type"] == "blocked_app" and event["subject"] == "game.exe"
        assert set(event) == set(Event.model_fields)


def test_signed_policy_and_request_flow(client):
    parent(client)
    profile = child(client)
    device = enroll(client, profile["id"])
    child_id = profile["id"]
    path = "/policy/" + child_id
    old = expect(client.get(API + path, headers=bearer(device)), 200)
    assert verify(old, device)
    edited = draft(old["payload"])
    edited["f2"] = {"default_app_action": "block", "verified_schools": ["School.Example."]}
    expect(mutation(client, "PUT", path, edited, headers={"If-Match": '"1"'}), 200)
    signed = expect(client.get(API + path, headers=bearer(device)), 200)
    assert verify(signed, device)
    assert signed["payload"]["f2"]["verified_schools"] == ["school.example"]
    signed["payload"]["f2"]["default_app_action"] = "allow"
    assert not verify(signed, device)
    body = {"kind": "blocked_by_mistake", "domain": "facebook.com", "operation_id": new_id()}
    request = expect(client.post(API + "/agent/requests", json=body, headers=bearer(device)), 201)
    expect(mutation(client, "PATCH", "/agent/requests/" + request["id"],
                    {"status": "reviewed", "feedback": "Bố mẹ sẽ kiểm tra."}), 200)
    assert expect(client.get(API + "/children/" + child_id + "/agent-requests", headers=bearer(device)),
                  200)["items"][0]["status"] == "reviewed"


class LabPage(QuietHandler):
    def do_GET(self):
        self.server.seen.append((self.path, self.headers.get("Cookie"), self.headers.get("Authorization")))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"lab origin")


def test_lab_https_connect_tls_and_privacy(tmp_path):
    from http.server import HTTPServer

    origin_ca, browser_ca = trustme.CA(), trustme.CA()
    name = "controlled.example.test"
    origin_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    origin_ca.issue_cert(name).configure_cert(origin_context)
    origin = HTTPServer(("127.0.0.1", 0), LabPage)
    origin.seen = []
    origin.socket = origin_context.wrap_socket(origin.socket, server_side=True)
    thread = Thread(target=origin.serve_forever, daemon=True)
    thread.start()

    cert = browser_ca.issue_cert(name)
    leaf, key, upstream = [tmp_path / part for part in ("leaf.pem", "key.pem", "origin.pem")]
    cert.cert_chain_pems[0].write_to_path(leaf)
    cert.private_key_pem.write_to_path(key)
    origin_ca.cert_pem.write_to_path(upstream)
    events = []
    proxy = LabHTTPS(name, "127.0.0.1", origin.server_port, leaf, key, upstream, lambda: True,
                     lambda domain, _: events.append(domain), port=0)

    def connect(path, *, trusted=True, host=name, sni=name):
        import http.client

        context = ssl.create_default_context()
        if trusted:
            browser_ca.configure_trust(context)
        with socket.create_connection(("127.0.0.1", proxy.port), 2) as raw:
            raw.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode())
            with raw.makefile("rb", buffering=0) as stream:
                response = stream.readline()
                while stream.readline().strip():
                    pass
            if b"200" not in response:
                return int(response.split()[1]), b""
            with context.wrap_socket(raw, server_hostname=sni) as tls:
                tls.sendall((f"GET {path} HTTP/1.1\r\nHost: {name}\r\n"
                             "Cookie: private=yes\r\nAuthorization: Bearer private\r\n\r\n").encode())
                response = http.client.HTTPResponse(tls)
                response.begin()
                return response.status, response.read()

    try:
        assert connect("/allowed?secret=red") == (200, b"lab origin")
        status, body = connect("/blocked?secret=blue")
        assert status == 403 and b"OpenGuard Kids" in body and b"secret" not in body
        assert origin.seen == [("/allowed", None, None)]
        assert events == [name]
        assert connect("/allowed", host="outside.example.test")[0] == 403
        with pytest.raises(ssl.SSLError):
            connect("/allowed", sni="outside.example.test")
        with pytest.raises(ssl.SSLCertVerificationError):
            connect("/allowed", trusted=False)
        proxy.upstream_tls = ssl.create_default_context()
        assert connect("/allowed")[0] == 502
        proxy.active = lambda: False
        assert connect("/allowed")[0] == 503
    finally:
        proxy.close()
        origin.shutdown()
        origin.server_close()
        thread.join()
    with pytest.raises(OSError):
        connect("/allowed")

