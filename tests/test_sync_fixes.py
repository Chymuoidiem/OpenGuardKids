from __future__ import annotations

from datetime import UTC, datetime, timedelta
import ipaddress
import json
from pathlib import Path
import secrets
import socket
import ssl
from threading import Event, Thread
import time
from uuid import uuid4
from zoneinfo import ZoneInfo

from alembic import command
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
import pytest
import uvicorn

from agent.quota import Counter
from agent.runtime import FRESH_SECONDS, Agent, TrayBridge
from agent.storage import DPAPI, Store
from agent.transport import Transport, spki_pin
from agent.user_runner import EmbeddedChildRunner
from server.app.config import Settings
from server.app.main import create_app
from server.app.security import CSRF_COOKIE, digest
from tests.conftest import API, ORIGIN, PASSWORD, child, create_code, expect, migration_config, parent
from tests.test_f1 import family as family


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _issue_localhost_cert(directory: Path) -> tuple[Path, Path, Path, str]:
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(UTC)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "OGK Test CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )

    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    san = x509.SubjectAlternativeName(
        [
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
        ]
    )
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(san, critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    ca_pem = directory / "ca.pem"
    cert_pem = directory / "cert.pem"
    key_pem = directory / "key.pem"
    ca_pem.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    cert_pem.write_bytes(leaf_cert.public_bytes(serialization.Encoding.PEM))
    key_pem.write_bytes(
        leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    pin = spki_pin(leaf_cert.public_bytes(serialization.Encoding.DER))
    return ca_pem, cert_pem, key_pem, pin


class _LiveTLSServer:
    def __init__(self, app, port: int, cert_pem: Path, key_pem: Path):
        self.config = uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            ssl_certfile=str(cert_pem),
            ssl_keyfile=str(key_pem),
            log_level="warning",
            access_log=False,
        )
        self.server = uvicorn.Server(self.config)
        self.server.install_signal_handlers = lambda: None
        self.thread = Thread(target=self.server.run, daemon=True)

    def __enter__(self):
        self.thread.start()
        deadline = time.monotonic() + 10.0
        while not getattr(self.server, "started", False):
            assert self.thread.is_alive(), "Uvicorn test server exited prematurely"
            assert time.monotonic() < deadline, "Timed out waiting for TLS test server"
            time.sleep(0.02)
        return self

    def __exit__(self, *_):
        self.server.should_exit = True
        self.thread.join(timeout=8.0)


class _TestClientTransport:
    """In-process Transport backed by FastAPI TestClient for deterministic unit tests."""

    def __init__(self, client: TestClient):
        self.client = client

    def http(self, method: str, path: str, *, body=None, token=None):
        headers = {"Accept": "application/json"}
        if token:
            headers["Authorization"] = "Bearer " + token
        kwargs = {"headers": headers}
        if body is not None:
            kwargs["json"] = body
        response = self.client.request(method, API + path, **kwargs)
        if not 200 <= response.status_code < 300:
            from agent.transport import HTTPError

            detail = response.json() if response.content else {}
            raise HTTPError(response.status_code, detail)
        return response.json() if response.content else None

    def socket(self, *_args, **_kwargs):
        raise OSError("ws disabled in TestClient transport")

    def close(self):
        pass


def _mut(client: TestClient, method: str, path: str, body=None, *, origin: str = ORIGIN, headers: dict | None = None):
    selected = {"Origin": origin, "X-CSRF-Token": client.cookies.get(CSRF_COOKIE, "")}
    options = {"headers": selected | (headers or {})}
    if body is not None:
        options["json"] = body
    return client.request(method, API + path, **options)


def _parent_for(client: TestClient, name: str, origin: str):
    expect(client.get(API + "/auth/csrf"), 200)
    expect(_mut(client, "POST", "/auth/register", {"login": name, "password": PASSWORD}, origin=origin), 201)
    expect(_mut(client, "POST", "/auth/login", {"login": name, "password": PASSWORD}, origin=origin), 200)


def _put_policy(client: TestClient, child_id: str, quota_sec: int | None, *, origin: str = ORIGIN) -> int:
    current = client.get(f"{API}/policy/{child_id}")
    expect(current, 200)
    etag = current.headers["ETag"]
    res = expect(_mut(client, "PUT", f"/policy/{child_id}", _policy_draft(quota_sec), origin=origin, headers={"If-Match": etag}), 200)
    return int(res["version"])


def _enroll_via_client(app, client: TestClient, kid: dict, origin: str = ORIGIN) -> dict:
    code = expect(_mut(client, "POST", "/enroll/create", {"child_id": kid["id"], "consent_version": "privacy-v1"}, origin=origin), 201)["code"]
    proof = secrets.token_bytes(32)
    resp = client.post(
        API + "/enroll/complete",
        json={
            "code": code,
            "device_proof": proof.hex(),
            "installation_id_hash": digest(proof),
        },
    )
    return expect(resp, 201)


def _policy_draft(quota_sec: int | None = 600) -> dict:
    return {
        "timezone": "Asia/Ho_Chi_Minh",
        "quota": {"weekday_sec": quota_sec, "weekend_sec": quota_sec},
        "schedule": {"days": [[True] * 48 for _ in range(7)]},
    }


def test_transport_localhost_happy_eyeballs_and_pin_enforcement(tmp_path: Path):
    port = _free_port()
    origin = f"https://localhost:{port}"
    ca_pem, cert_pem, key_pem, pin = _issue_localhost_cert(tmp_path)
    cfg = Settings(
        f"sqlite:///{(tmp_path / 'db.sqlite3').as_posix()}",
        secrets.token_bytes(32),
        origin,
        allow_registration=True,
    )
    command.upgrade(migration_config(cfg.database_url), "head")
    app = create_app(cfg, clock=lambda: int(time.time()))

    with TestClient(app, base_url=origin) as client:
        _parent_for(client, "parent.transport", origin)
        kid = expect(_mut(client, "POST", "/children", {"nickname": "Bé Speed"}, origin=origin), 201)
        tokens = _enroll_via_client(app, client, kid, origin)

    transport = Transport(origin, [pin], ca_pem)
    bad_transport = Transport(origin, ["A" * 43 + "="], ca_pem)

    with _LiveTLSServer(app, port, cert_pem, key_pem):
        started = time.monotonic()
        for _ in range(5):
            transport.http("GET", "/auth/csrf")
        http_elapsed = time.monotonic() - started
        assert http_elapsed < 1.5, f"Happy Eyeballs should avoid ~2s/call IPv6 stall, took {http_elapsed:.2f}s"

        ws_started = time.monotonic()
        with transport.socket(tokens["device_id"], tokens["access_token"]) as ws:
            frame = json.loads(ws.recv(timeout=2.0))
        ws_elapsed = time.monotonic() - ws_started
        assert frame["type"] == "control_changed"
        assert ws_elapsed < 1.5, f"WSS Happy Eyeballs took {ws_elapsed:.2f}s"

        with pytest.raises(ssl.SSLCertVerificationError):
            bad_transport.socket(tokens["device_id"], tokens["access_token"])


def test_sync_quota_keeps_72h_deadline_while_advancing_server_floor(app, client, clock, tmp_path: Path):
    parent(client, "parent.anchor")
    kid = child(client, "Bé Anchor")
    _put_policy(client, kid["id"], 600)
    tokens = _enroll_via_client(app, client, kid)
    key_info = tokens.pop("policy_key")

    mono = [100.0]
    store = Store(tmp_path, DPAPI())
    agent = Agent(store, _TestClientTransport(client), TrayBridge(clock=lambda: mono[0]), Event(), clock=lambda: mono[0])
    agent.state = {
        "credentials": tokens,
        "active_key": key_info["key_id"],
        "keys": {key_info["key_id"]: key_info["key"]},
    }
    agent._controls(heartbeat=True)
    agent.fetch_policy()
    initial_anchor = agent.anchor
    assert initial_anchor == (clock(), 100.0)

    # Advance near the 72h freshness boundary and let a renewal return valid_from = now + 1.
    mono[0] = 100.0 + FRESH_SECONDS - 5
    now_before = agent.now()
    assert now_before == clock() + FRESH_SECONDS - 5
    agent.counter.ready = True
    agent.counter.step(
        mono=mono[0],
        stamp=now_before,
        policy=agent.policy,
        credentials=tokens,
        sample={"app": "game.exe", "idle_sec": 0},
        online=True,
    )
    clock.advance(FRESH_SECONDS - 4)  # server clock rolled 1 second ahead of truncated monotonic now()
    agent.sync_quota()

    # server_floor advances to valid_from, but anchor.started stays at 100.0 (72h deadline unchanged).
    assert agent.server_floor == clock()
    assert agent.anchor == initial_anchor
    assert agent.now() == clock()

    # Exact 72h mark must still fail-open.
    mono[0] = 100.0 + FRESH_SECONDS
    assert agent.now() is None


def test_counter_elapsed_gap_recovery_and_offline_empty_wallet(app, client, clock, tmp_path: Path):
    parent(client, "parent.gap")
    kid = child(client, "Bé Recovery")
    _put_policy(client, kid["id"], 300)
    tokens = _enroll_via_client(app, client, kid)
    key_info = tokens.pop("policy_key")

    # 1. Unit checks on Counter: elapsed_gap flag, offline empty-wallet bound, common exhaustion cross-context.
    unit_dir = tmp_path / "unit"
    unit_dir.mkdir(parents=True, exist_ok=True)
    c = Counter(Store(unit_dir, DPAPI()))
    c.ready = True
    env = expect(client.get(f"{API}/policy/{kid['id']}", headers={"Authorization": "Bearer " + tokens["access_token"]}), 200)
    policy = env["payload"]

    # Offline empty wallet must NOT stay stuck in waiting_budget=True.
    off_res = c.step(mono=0.0, stamp=clock(), policy=policy, credentials=tokens, sample={"app": "game.exe", "idle_sec": 0}, online=False)
    assert off_res["reason"] == "quota"
    assert off_res["waiting_budget"] is False
    assert off_res["elapsed_gap"] is False

    # elapsed_gap fires ONLY on the gap tick (>2s or <0), NOT forever on subsequent ticks while ready=False.
    gap_res = c.step(mono=5.0, stamp=clock() + 5, policy=policy, credentials=tokens, sample={"app": "game.exe", "idle_sec": 0}, online=True)
    assert gap_res["time_uncertain"] is True
    assert gap_res["elapsed_gap"] is True
    after_res = c.step(mono=5.1, stamp=clock() + 5, policy=policy, credentials=tokens, sample={"app": "game.exe", "idle_sec": 0}, online=True)
    assert after_res["time_uncertain"] is True
    assert after_res["elapsed_gap"] is False

    neg_res = c.step(mono=4.0, stamp=clock() + 5, policy=policy, credentials=tokens, sample={"app": "game.exe", "idle_sec": 0}, online=True)
    assert neg_res["elapsed_gap"] is True

    # Common exhaustion in a group clears remaining=0 even if foreground changed to None group mid-request.
    from agent.transport import HTTPError

    c.ready = True
    day_str = datetime.fromtimestamp(clock(), ZoneInfo(policy["timezone"])).date().isoformat()
    c.context = (day_str, "games", policy["version"])
    c.remaining = 120

    def fake_exhaust(*_args, **_kwargs):
        c.context = (day_str, None, policy["version"])
        raise HTTPError(409, {"code": "quota_exhausted", "message_vi": "Quỹ common hôm nay đã hết."})

    c.renew(fake_exhaust, tokens, {key_info["key_id"]: key_info["key"]}, clock(), policy | {"version": policy["version"]})
    assert c.remaining == 0

    # sync_server_remaining updates remaining when no live common lease is open/unacked, and honors exhaustion.
    c.server_exhausted.clear()
    c.sync_server_remaining(day_str, policy["version"], 240, c.data["daily_consumed"].get(day_str, 0))
    assert c.remaining == 240
    # Unrelated day/version does not clobber active remaining.
    c.sync_server_remaining("2099-01-01", policy["version"], 10, 0)
    assert c.remaining == 240

    # 2. Live Agent thread test: elapsed_gap recovers cleanly instead of deadlocking anchor=None forever.
    class _FixedAdapter:
        def sample(self, *_):
            return {"app": "game.exe", "idle_sec": 0}

        def block_group(self, *_):
            return False

    bridge = TrayBridge()
    bridge.attach(1)
    bridge.receive(1, {"op": "pulse", "activity": {"pid": 1, "idle_sec": 0}})
    stop = Event()
    live_dir = tmp_path / "live"
    live_dir.mkdir(parents=True, exist_ok=True)
    agent = Agent(Store(live_dir, DPAPI()), _TestClientTransport(client), bridge, stop, activity=_FixedAdapter())
    agent.state = {
        "credentials": tokens,
        "active_key": key_info["key_id"],
        "keys": {key_info["key_id"]: key_info["key"]},
    }
    worker = Thread(target=agent.run, daemon=True)
    worker.start()
    try:
        deadline = time.monotonic() + 6.0
        while time.monotonic() < deadline:
            if agent.counter.ready and agent.anchor is not None and agent.policy is not None:
                break
            time.sleep(0.05)
        assert agent.counter.ready and agent.anchor is not None

        # Inject a 12-second elapsed_gap on counter.last and ensure Agent self-recovers cleanly.
        with agent.counter.guard:
            agent.counter.last = time.monotonic() - 12.0

        gap_seen = time.monotonic() + 2.0
        while time.monotonic() < gap_seen:
            with agent.counter.guard:
                if any(a["code"] == "elapsed_gap" for a in agent.counter.data["alerts"]):
                    break
            time.sleep(0.05)
        assert any(a["code"] == "elapsed_gap" for a in agent.counter.data["alerts"])

        rec_deadline = time.monotonic() + 8.0
        while time.monotonic() < rec_deadline:
            with agent.counter.guard:
                recovered = agent.counter.ready and all(a.get("synced") for a in agent.counter.data["alerts"])
            if recovered and agent.anchor is not None:
                break
            time.sleep(0.05)
        assert agent.counter.ready is True
        assert agent.anchor is not None
        with agent.counter.guard:
            assert all(a.get("synced") for a in agent.counter.data["alerts"])
    finally:
        stop.set()
        worker.join(timeout=6.0)


def test_embedded_runner_countdown_conservation_and_quota_change_sync(tmp_path: Path):
    port = _free_port()
    origin = f"https://localhost:{port}"
    ca_pem, cert_pem, key_pem, pin = _issue_localhost_cert(tmp_path)
    cfg = Settings(
        f"sqlite:///{(tmp_path / 'e2e.sqlite3').as_posix()}",
        secrets.token_bytes(32),
        origin,
        allow_registration=True,
    )
    command.upgrade(migration_config(cfg.database_url), "head")
    app = create_app(cfg, clock=lambda: int(time.time()))

    with TestClient(app, base_url=origin) as client:
        _parent_for(client, "parent.e2e", origin)
        kid = expect(_mut(client, "POST", "/children", {"nickname": "Bé Đồng Bộ"}, origin=origin), 201)
        init_ver = _put_policy(client, kid["id"], 600, origin=origin)
        code = expect(_mut(client, "POST", "/enroll/create", {"child_id": kid["id"], "consent_version": "privacy-v1"}, origin=origin), 201)["code"]

        runner_dir = tmp_path / "child-runtime"
        runner = EmbeddedChildRunner(origin, [pin], ca_pem, runtime_dir=runner_dir, child_name="Bé Đồng Bộ")

        class _ActiveGameAdapter:
            def pulse_activity(self):
                return {"pid": 1, "idle_sec": 0}

            def sample(self, *_):
                return {"app": "game.exe", "idle_sec": 0}

            def block_group(self, *_):
                return False

            def close(self):
                pass

        runner._activity = _ActiveGameAdapter()
        runner.agent.activity_adapter = runner._activity

        with _LiveTLSServer(app, port, cert_pem, key_pem):
            runner.enroll(code, child_name="Bé Đồng Bộ")
            try:
                runner.start(wait_sync_seconds=4.0)
                assert runner.wait_until_synced(timeout=0.5) is True

                # Verify clean validation + normalization in report_blocked_domain.
                with pytest.raises(ValueError, match="Tên miền không hợp lệ"):
                    runner.report_blocked_domain("not a domain")
                ack = runner.report_blocked_domain("School.Example.")
                assert isinstance(ack, dict) and ack.get("queued")

                time.sleep(2.2)
                snap = runner.status_snapshot()
                assert snap["online"] is True
                assert snap["policy_version"] == init_ver
                assert snap["remaining_sec"] is not None
                assert 595 <= snap["remaining_sec"] <= 600
                assert snap["remaining_sec"] + snap["used_sec"] == 600

                # Test exact 0.1s fractional conservation directly across rounding edge values (eliminates banker's skip).
                day_str = (snap["transparency"]["report"]["today"])["day"]
                with runner.agent.counter.guard:
                    runner.agent.counter.context = (day_str, None, init_ver)
                    saved_credit = runner.agent.counter.credit
                    saved_snap_local = runner.agent.snapshot_local_consumed
                    runner.agent.snapshot_local_consumed = {day_str: 540}
                    try:
                        for idx in range(11):
                            c_frac = (10 - idx) / 10.0
                            runner.agent.counter.credit = c_frac
                            rem_val = 59.0 + c_frac
                            fake_view = {
                                "state": "active",
                                "version": init_ver,
                                "f1": {
                                    "remaining": rem_val,
                                    "time_uncertain": False,
                                    "local_consumed": {day_str: 541},
                                },
                                "transparency": {
                                    "bonus_seconds_today": 0,
                                    "report": {
                                        "policy_version": init_ver,
                                        "today": {
                                            "day": day_str,
                                            "quota_sec": 600,
                                            "reward_sec": 0,
                                            "study_used_sec": 0,
                                            "used_sec": 540,
                                        },
                                    },
                                },
                            }
                            r_sec = runner._effective_remaining_sec(fake_view)
                            u_sec = runner._effective_used_sec(fake_view, r_sec)
                            assert r_sec + u_sec == 600, f"Mismatch at c={c_frac}: r={r_sec}, u={u_sec}"

                        # Stale snapshot while live policy already bumped (reduced to 120s) must NOT spike used_sec!
                        next_ver = init_ver + 1
                        runner.agent.policy = {**runner.agent.policy, "version": next_ver}
                        runner.agent.counter.credit = 0.2
                        runner.agent.snapshot_local_consumed = {day_str: 10}
                        stale_view = {
                            "state": "active",
                            "version": next_ver,
                            "f1": {
                                "remaining": 109.2,
                                "time_uncertain": False,
                                "local_consumed": {day_str: 11},
                            },
                            "transparency": {
                                "bonus_seconds_today": 0,
                                "report": {
                                    "policy_version": init_ver,
                                    "today": {
                                        "day": day_str,
                                        "quota_sec": 600,
                                        "reward_sec": 0,
                                        "study_used_sec": 0,
                                        "used_sec": 10,
                                    },
                                },
                            },
                        }
                        rem_v2 = runner._effective_remaining_sec(stale_view)
                        used_v2 = runner._effective_used_sec(stale_view, rem_v2)
                        assert used_v2 == 10

                        # Midnight rollover: counter moved to next day while snapshot still reports yesterday.
                        runner.agent.counter.context = ("2099-01-02", None, next_ver)
                        runner.agent.counter.credit = 0.0
                        midnight_view = {
                            "state": "active",
                            "version": next_ver,
                            "f1": {"remaining": 600.0, "time_uncertain": False, "local_consumed": {"2099-01-02": 0}},
                            "transparency": stale_view["transparency"],
                        }
                        assert runner._effective_used_sec(midnight_view, 600) == 0
                    finally:
                        runner.agent.policy = {**runner.agent.policy, "version": init_ver}
                        runner.agent.counter.context = (day_str, None, init_ver)
                        runner.agent.counter.credit = saved_credit
                        runner.agent.snapshot_local_consumed = saved_snap_local

                # Parent reduces quota to 120s AND grants +15m reward (+900s => total 1020s).
                updated_ver = _put_policy(client, kid["id"], 120, origin=origin)
                expect(
                    _mut(
                        client,
                        "POST",
                        "/commands",
                        {"operation_id": str(uuid4()), "device_id": runner.agent.credentials["device_id"], "kind": "add_15_minutes"},
                        origin=origin,
                    ),
                    201,
                )

                sync_deadline = time.monotonic() + 8.0
                synced_snap = None
                while time.monotonic() < sync_deadline:
                    cur = runner.status_snapshot()
                    if cur["policy_version"] == updated_ver and cur["reward_sec"] == 900:
                        synced_snap = cur
                        break
                    time.sleep(0.1)
                assert synced_snap is not None
                assert synced_snap["remaining_sec"] is not None
                assert synced_snap["remaining_sec"] + synced_snap["used_sec"] == 1020
            finally:
                runner.stop()

        # Verify server DB & parent report reconciled cleanly after runner stop.
        server_report = expect(client.get(f"{API}/reports/{kid['id']}"), 200)
        assert server_report["today"]["quota_sec"] == 120
        assert server_report["today"]["reward_sec"] == 900
        assert server_report["today"]["remaining_sec"] + server_report["today"]["used_sec"] == 1020
        assert server_report["today"]["used_sec"] >= 2


def test_fast_create_connection_accepts_global_default_timeout():
    from agent.transport import TIMEOUT, _fast_create_connection

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = int(srv.getsockname()[1])
        conn = _fast_create_connection(("127.0.0.1", port))
        try:
            assert conn.gettimeout() == TIMEOUT
        finally:
            conn.close()


def test_renew_skips_ineligible_offline_and_prefetch_cap_no_429_storm(app, client, clock, tmp_path: Path):
    from agent.transport import HTTPError
    from server.app.quota import local_day

    parent(client, "parent.storm")
    kid = child(client, "Bé Storm")
    _put_policy(client, kid["id"], 15)
    tokens = _enroll_via_client(app, client, kid)
    key_info = tokens.pop("policy_key")
    keys = {key_info["key_id"]: key_info["key"]}
    policy = expect(client.get(f"{API}/policy/{kid['id']}", headers={"Authorization": "Bearer " + tokens["access_token"]}), 200)["payload"]

    lease_calls = 0

    def api(method, path, body=None):
        nonlocal lease_calls
        if path == "/quota/leases" and method == "POST":
            lease_calls += 1
        resp = client.request(method, API + path, headers={"Authorization": "Bearer " + tokens["access_token"]}, json=body)
        if resp.status_code >= 400:
            raise HTTPError(resp.status_code, resp.json())
        return resp.json()

    storm_dir = tmp_path / "storm"
    storm_dir.mkdir(parents=True, exist_ok=True)
    c = Counter(Store(storm_dir, DPAPI()))
    c.reconcile(api, tokens, keys, clock(), policy)
    c.step(mono=0.0, stamp=clock(), policy=policy, credentials=tokens, sample={"app": "game.exe", "idle_sec": 0})
    c.renew(api, tokens, keys, clock(), policy)
    assert lease_calls == 1

    # While paused, locked, idle>=300, or outside schedule, renew() must NOT spam POST /quota/leases.
    c.step(mono=1.0, stamp=clock() + 1, policy=policy, credentials=tokens, sample=None, pause_until=clock() + 3600)
    c.renew(api, tokens, keys, clock() + 1, policy)
    c.step(mono=2.0, stamp=clock() + 2, policy=policy, credentials=tokens, sample=None, locked=True)
    c.renew(api, tokens, keys, clock() + 2, policy)
    c.step(mono=3.0, stamp=clock() + 3, policy=policy, credentials=tokens, sample={"app": "game.exe", "idle_sec": 305})
    c.renew(api, tokens, keys, clock() + 3, policy)
    assert lease_calls == 1

    # Test exact cap case: set quota to 10s -> 0s unreserved while open lease has 4s balance!
    _put_policy(client, kid["id"], 10)
    policy2 = expect(client.get(f"{API}/policy/{kid['id']}", headers={"Authorization": "Bearer " + tokens["access_token"]}), 200)["payload"]
    cap_dir = tmp_path / "cap10"
    cap_dir.mkdir(parents=True, exist_ok=True)
    c2 = Counter(Store(cap_dir, DPAPI()))
    lease_calls = 0
    clock.value += 4
    c2.reconcile(api, tokens, keys, clock(), policy2)
    c2.step(mono=0.0, stamp=clock(), policy=policy2, credentials=tokens, sample={"app": "game.exe", "idle_sec": 0})
    c2.renew(api, tokens, keys, clock(), policy2)  # grabs 10s lease
    for t in range(1, 7):
        clock.value += 1
        c2.step(mono=float(t), stamp=clock(), policy=policy2, credentials=tokens, sample={"app": "game.exe", "idle_sec": 0})
    assert c2.remaining == 5.0

    # Prefetch with balance=4 hits 409 quota_exhausted while 4s remain inside open lease -> must NOT poison remaining/server_exhausted.
    c2.renew(api, tokens, keys, clock(), policy2)
    assert lease_calls == 2
    assert c2.remaining == 5.0
    assert not c2.server_exhausted

    # Subsequent renew calls while same lease is open make ZERO HTTP calls (prefetch_capped).
    c2.renew(api, tokens, keys, clock(), policy2)
    c2.renew(api, tokens, keys, clock(), policy2)
    assert lease_calls == 2

    # Lock (seals open lease with 6s consumed -> 4s refunded on server!), reconcile, unlock -> must lease the remaining 4s!
    clock.value += 1
    c2.step(mono=7.0, stamp=clock(), policy=policy2, credentials=tokens, sample=None, locked=True)
    c2.reconcile(api, tokens, keys, clock(), policy2)
    clock.value += 1
    res_unlock = c2.step(mono=8.0, stamp=clock(), policy=policy2, credentials=tokens, sample={"app": "game.exe", "idle_sec": 0})
    assert res_unlock["reason"] is None and res_unlock["waiting_budget"]
    c2.renew(api, tokens, keys, clock(), policy2)
    assert lease_calls == 3
    res_after = c2.step(mono=8.1, stamp=clock() + 1, policy=policy2, credentials=tokens, sample={"app": "game.exe", "idle_sec": 0})
    assert res_after["reason"] is None
    assert local_day(clock(), policy2)

    # Offline grant in active wallet prevents renew() from requesting online leases.
    from tests.test_f1 import issue

    _put_policy(client, kid["id"], 60)
    policy3 = expect(client.get(f"{API}/policy/{kid['id']}", headers={"Authorization": "Bearer " + tokens["access_token"]}), 200)["payload"]
    off_dir = tmp_path / "offline_grant"
    off_dir.mkdir(parents=True, exist_ok=True)
    off_counter = Counter(Store(off_dir, DPAPI()))
    off_counter.ready = True
    off_grant = issue(app, tokens | {"policy_key": key_info}, policy3, clock(), seconds=10, mode="offline")
    off_counter.accept(off_grant, tokens, keys)
    calls_before = lease_calls
    off_counter.step(mono=0.0, stamp=clock(), policy=policy3, credentials=tokens, sample={"app": "game.exe", "idle_sec": 0})
    off_counter.renew(api, tokens, keys, clock(), policy3)
    assert lease_calls == calls_before


def test_conservation_with_in_flight_credit_and_post_offline_lock_recovery(app, client, clock, tmp_path: Path):
    parent(client, "parent.cons")
    kid = child(client, "Bé Cons")
    _put_policy(client, kid["id"], 600)
    tokens = _enroll_via_client(app, client, kid)
    tokens.pop("policy_key")
    policy = expect(client.get(f"{API}/policy/{kid['id']}", headers={"Authorization": "Bearer " + tokens["access_token"]}), 200)["payload"]
    day_str = datetime.fromtimestamp(clock(), ZoneInfo(policy["timezone"])).date().isoformat()

    bridge = TrayBridge()
    bridge.attach(1)
    bridge.receive(1, {"op": "pulse", "activity": {"pid": 1, "idle_sec": 0}})
    bridge.set_quota_view({"remaining": 597.5, "time_uncertain": False})
    pulsed = bridge.receive(1, {"op": "pulse", "activity": {"pid": 1, "idle_sec": 0}})
    assert pulsed["f1"]["remaining"] == 597.5

    runner = EmbeddedChildRunner("https://127.0.0.1:8443", ["A" * 43 + "="], runtime_dir=tmp_path / "cons_runner", child_name="Bé Cons")
    runner.agent.policy = policy
    runner.agent.last_credit = 0
    runner.agent.counter.ready = True
    runner.agent.counter.context = (day_str, None, policy["version"])
    runner.agent.counter.credit = 0.5
    runner.agent.counter.data["daily_consumed"][day_str] = 3
    runner.agent.snapshot_local_consumed = {day_str: 3}

    # In-flight prepaid second reported by server (used_sec=3 while credit=0.5 leaves 597.5 -> ceil 598) keeps 598 + 2 == 600!
    view_inflight = {
        "state": "active",
        "version": policy["version"],
        "f1": {"remaining": 597.5, "time_uncertain": False, "local_consumed": {day_str: 3}},
        "transparency": {
            "bonus_seconds_today": 0,
            "report": {
                "policy_version": policy["version"],
                "today": {"day": day_str, "quota_sec": 600, "reward_sec": 0, "used_sec": 3, "study_used_sec": 0, "remaining_sec": 597},
            },
        },
    }
    rem = runner._effective_remaining_sec(view_inflight)
    used = runner._effective_used_sec(view_inflight, rem)
    assert rem == 598 and used == 2 and (rem + used) == 600

    # Quota reduced below already-consumed today (quota=300, server used_sec=400, remaining=0) never shrinks used_sec!
    view_reduced = {
        "state": "active",
        "version": policy["version"],
        "f1": {"remaining": 0.0, "time_uncertain": False, "local_consumed": {day_str: 400}},
        "transparency": {
            "bonus_seconds_today": 0,
            "report": {
                "policy_version": policy["version"],
                "today": {"day": day_str, "quota_sec": 300, "reward_sec": 0, "used_sec": 400, "study_used_sec": 0, "remaining_sec": 0},
            },
        },
    }
    runner.agent.counter.credit = 0.0
    runner.agent.counter.data["daily_consumed"][day_str] = 400
    runner.agent.snapshot_local_consumed = {day_str: 400}
    assert runner._effective_used_sec(view_reduced, 0) == 400

    # Post-offline funding_checked recovery when sync_server_remaining confirms positive remaining.
    c = runner.agent.counter
    ctx = (day_str, None, policy["version"])
    c.funding_checked.add(ctx)
    c.sync_server_remaining(day_str, policy["version"], 120, 400)
    assert ctx not in c.funding_checked


def test_embedded_runner_clean_stop_flushes_open_lease_and_events(tmp_path: Path):
    from sqlalchemy import select
    from sqlalchemy.orm import Session
    from server.app.quota_models import QuotaAccount

    port = _free_port()
    origin = f"https://localhost:{port}"
    ca_pem, cert_pem, key_pem, pin = _issue_localhost_cert(tmp_path)
    db_path = tmp_path / "cleanstop.sqlite3"
    cfg = Settings(
        f"sqlite:///{db_path.as_posix()}",
        secrets.token_bytes(32),
        origin,
        allow_registration=True,
    )
    command.upgrade(migration_config(cfg.database_url), "head")
    app = create_app(cfg, clock=lambda: int(time.time()))

    with TestClient(app, base_url=origin) as client:
        _parent_for(client, "parent.cleanstop", origin)
        kid = expect(_mut(client, "POST", "/children", {"nickname": "Bé Flush"}, origin=origin), 201)
        _put_policy(client, kid["id"], 300, origin=origin)
        code = expect(_mut(client, "POST", "/enroll/create", {"child_id": kid["id"], "consent_version": "privacy-v1"}, origin=origin), 201)["code"]

        class _FlushAdapter:
            def pulse_activity(self):
                return {"pid": 1, "idle_sec": 0}

            def sample(self, *_):
                return {"app": "game.exe", "idle_sec": 0}

            def block_group(self, *_):
                return False

            def close(self):
                pass

        with _LiveTLSServer(app, port, cert_pem, key_pem):
            runner = EmbeddedChildRunner(
                origin,
                [pin],
                ca_pem,
                runtime_dir=tmp_path / "runner",
                child_name="Bé Flush",
            )
            runner._activity = _FlushAdapter()
            runner.agent.activity_adapter = runner._activity
            runner.enroll(code, child_name="Bé Flush")
            runner.start(wait_sync_seconds=5.0)
            try:
                assert runner.wait_until_synced(5.0)
                time.sleep(2.4)
            finally:
                runner.stop()

        assert runner.agent.store.count() == 0
        report = expect(client.get(f"{API}/reports/{kid['id']}"), 200)
        assert report["today"]["used_sec"] >= 2
        assert report["today"]["remaining_sec"] + report["today"]["used_sec"] == 300

        with Session(app.state.engine) as db:
            rows = db.scalars(select(QuotaAccount).where(QuotaAccount.child_id == kid["id"])).all()
            assert rows
            assert all(r.reserved_sec == 0 for r in rows)


@pytest.mark.parametrize("group", [None, "games"])
def test_returned_shared_quota_is_available_to_second_device(app, client, clock, family, tmp_path, group):
    from agent.quota import EXHAUSTED_RETRY_SECONDS
    from agent.transport import HTTPError
    from server.app.db import transaction
    from server.app.models import Child
    from server.app.policy import current_revision, save_revision
    from server.app.quota import local_day
    from server.app.schemas import AppRule, GroupBudget, PolicyDraft
    from tests.conftest import bearer
    from tests.test_f1 import balance, finish, issue, step

    kid, (device_a, device_b), policy = family
    if group:
        with transaction(app.state.engine) as db:
            current = current_revision(db, kid["id"])
            draft = PolicyDraft.model_validate({
                key: value for key, value in current.payload.items() if key in PolicyDraft.model_fields
            })
            draft.group_budgets = [GroupBudget(group_id=group, daily_limit_sec=30)]
            draft.application_rules = [AppRule(id=uuid4(), name="game.exe", action="allow", group_id=group)]
            policy = save_revision(db, db.get(Child, kid["id"]), draft, kid["id"], clock(), current).payload
    day = local_day(clock(), policy)
    samples = {"sample": {"app": "game.exe", "idle_sec": 0}}
    key = device_b["policy_key"]
    keys = {key["key_id"]: key["key"]}
    status = []

    def call(method, path, body=None):
        response = client.request(method, API + path, headers=bearer(device_b), json=body)
        if method == "POST" and path == "/quota/leases":
            status.append(response.status_code)
        if response.status_code >= 400:
            raise HTTPError(response.status_code, response.json())
        return response.json()

    held = issue(app, device_a, policy, clock(), seconds=180 if group is None else 30, mode="offline", group=group)
    agent = Agent(Store(tmp_path, DPAPI()), None, TrayBridge(), Event())
    agent.state["credentials"] = device_b
    agent._api = call
    agent.policy = policy
    counter = agent.counter
    counter.ready = True
    step(counter, device_b, policy, clock(), 0.0, **samples)
    counter.renew(call, device_b, keys, clock(), policy)
    assert status == [409]

    agent.refresh_view()
    assert agent.snapshot["report"]["policy_version"] == policy["version"]
    clock.advance(1)
    step(counter, device_b, policy, clock(), 1.0, **samples)
    counter.renew(call, device_b, keys, clock(), policy)
    assert status == [409]

    finish(app, device_a, held, clock(), 20)
    assert balance(app, kid, day, "common") == (20, 0, 160)
    if group is None:
        agent.refresh_view()
        assert agent.snapshot["report"]["today"]["available_sec"] == 160
        assert agent.quota_needed.is_set()
    else:
        clock.advance(EXHAUSTED_RETRY_SECONDS - 1)
    counter.renew(call, device_b, keys, clock(), policy)
    assert status == [409, 200]
    assert not counter.server_exhausted
    result = step(counter, device_b, policy, clock(), 1.1, **samples)
    assert result["reason"] is None
    assert counter.active


def test_demo_runner_never_confirms_windows_lock(tmp_path):
    from types import SimpleNamespace

    runner = EmbeddedChildRunner("https://localhost:8443", ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="],
                                 runtime_dir=tmp_path, session_id=7)
    try:
        runner.agent.state["credentials"] = {"child_id": str(uuid4()), "device_id": str(uuid4())}
        command_id = uuid4()
        runner.bridge.attach(7)
        runner.bridge.receive(7, {"op": "pulse"})
        runner.agent._command(SimpleNamespace(id=command_id, kind="lock_now"))
        runner.agent._tick_lock()
        assert runner.agent.state["results"][str(command_id)]["result"] == "failed"
        assert runner.bridge.presence() == (True, False, 7)
        assert runner.bridge.changes() == []
        assert runner.bridge.receive(7, {"op": "pulse"})["action"] is None
        assert runner.store.count() == 0

        runner._simulated_locked = True
        assert runner.status_snapshot()["agent_state"] == "simulated_lock"
        assert runner.status_snapshot()["simulated_locked"]
        assert runner.bridge.presence() == (True, False, 7)
    finally:
        runner.stop()
