"""Agent contracts exercised against SQLite, FastAPI, and real HTTPS/WSS."""
from contextlib import closing, contextmanager
import copy
import secrets
import socket
import ssl
import sys
from threading import Event, Thread
import time
from types import SimpleNamespace
from uuid import uuid4

import pytest
from alembic import command
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session
import trustme
import uvicorn
from websockets.exceptions import InvalidStatus

from agent.protocol import AGENT_APP_NAME, Event as ActivityEvent
from agent.runtime import Agent, FRESH_SECONDS, TRAY_LEASE_SECONDS, TrayBridge
from agent.storage import DPAPI, Store
from agent.transport import Transport, spki_pin
from server.app.models import events
from server.app.policy import default_draft
from server.app.serve import tls_config

from conftest import API, bearer, child, create_code, enroll, expect, migration_config, mutation, parent


@pytest.fixture
def store(tmp_path):
    if sys.platform == "win32":
        return Store(tmp_path, DPAPI())

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    class TestProtector:
        key = AESGCM(AESGCM.generate_key(bit_length=256))

        def protect(self, raw):
            nonce = secrets.token_bytes(12)
            return nonce + self.key.encrypt(nonce, raw, None)

        def unprotect(self, raw):
            return self.key.decrypt(raw[:12], raw[12:], None)

    return Store(tmp_path, TestProtector())


@contextmanager
def tls_server(app, directory):
    ca = trustme.CA()
    cert = ca.issue_cert("127.0.0.1")
    leaf, key, ca_path = directory / "leaf.pem", directory / "leaf.key", directory / "ca.pem"
    cert.cert_chain_pems[0].write_to_path(leaf)
    cert.private_key_pem.write_to_path(key)
    ca.cert_pem.write_to_path(ca_path)
    pin = spki_pin(ssl.PEM_cert_to_DER_cert(leaf.read_text()))
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        host, port = listener.getsockname()
        config = tls_config(app, host, port, leaf, key)
        server = uvicorn.Server(config)
        worker = Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        worker.start()
        try:
            deadline = time.monotonic() + 8
            while not server.started and worker.is_alive() and time.monotonic() < deadline:
                time.sleep(0.01)
            assert server.started
            yield f"https://127.0.0.1:{port}", pin, ca_path
        finally:
            server.should_exit = True
            worker.join(timeout=8)
            assert not worker.is_alive()


@pytest.fixture
def live_bridge():
    bridge = TrayBridge()
    bridge.attach(9)
    stop = Event()

    def pulse():
        while not stop.is_set():
            bridge.receive(9, {"op": "pulse"})
            stop.wait(0.25)

    worker = Thread(target=pulse, daemon=True)
    worker.start()
    try:
        yield bridge
    finally:
        stop.set()
        worker.join(1)


def test_wss_reconnect_writes_upgrade_before_reading_tls(app, client, tmp_path, monkeypatch):
    app.state.clock = time.time
    parent(client)
    device = enroll(client, child(client)["id"])
    with tls_server(app, tmp_path) as (origin, pin, ca_path):
        transport = Transport(origin, [pin], ca_path)
        wrap = transport.tls.wrap_socket
        traces = []

        def observe(*args, **kwargs):
            sock = wrap(*args, **kwargs)
            trace = []
            traces.append(trace)
            sendall, recv = sock.sendall, sock.recv

            def write(*args, **kwargs):
                sendall(*args, **kwargs)
                trace.append("sent")

            def read(*args, **kwargs):
                trace.append("reading")
                return recv(*args, **kwargs)

            sock.sendall, sock.recv = write, read
            return sock

        monkeypatch.setattr(transport.tls, "wrap_socket", observe)
        for _ in range(5):
            with transport.socket(device["device_id"], device["access_token"]) as ws:
                assert ws.recv(timeout=2) == '{"type":"control_changed"}'
            assert traces[-1][:2] == ["sent", "reading"]


def test_wss_close_before_upgrade_releases_reader():
    from websockets.client import ClientProtocol
    from websockets.uri import parse_uri

    from agent.transport import _WSSClientConnection

    local, peer = socket.socketpair()
    with local, peer:
        ws = _WSSClientConnection(local, ClientProtocol(parse_uri("wss://localhost/")))
        ws.close_socket()
        ws.recv_events_thread.join(timeout=2)
        assert not ws.recv_events_thread.is_alive()


def test_real_enrollment_pin_policy_wss_command_and_event(app, client, tmp_path, store, live_bridge):
    app.state.clock = time.time
    parent(client)
    child_id = child(client)["id"]
    code = create_code(client, child_id)
    with tls_server(app, tmp_path) as (origin, pin, ca_path):
        good = Transport(origin, [pin], ca_path)
        wrong = Transport(origin, ["A" * 43 + "="], ca_path)
        with pytest.raises(ssl.SSLCertVerificationError, match="pin mismatch"):
            wrong.http("POST", "/enroll/complete", body={"code": code})
        with pytest.raises(ssl.SSLCertVerificationError):
            Transport(origin.replace("127.0.0.1", "localhost"), [pin], ca_path).http("GET", "/auth/csrf")
        with pytest.raises(ssl.SSLCertVerificationError):
            Transport(origin, [pin]).http("GET", "/auth/csrf")

        bridge = live_bridge
        bridge.receive(9, {"op": "pulse"})
        agent = Agent(store, good, bridge, Event())
        agent.enroll(code)
        assert agent.credentials["child_id"] == child_id
        device_id = agent.credentials["device_id"]
        access = agent.credentials["access_token"]
        assert access.encode() not in (tmp_path / "agent.sqlite3").read_bytes()
        bridge.receive(9, {"op": "pulse"})
        agent._controls(heartbeat=True)
        assert agent.policy["version"] == 1
        bridge.receive(9, {"op": "pulse"})

        invalid = copy.deepcopy(agent.state["envelope"])
        invalid["payload"]["quota"]["weekday_sec"] = 0
        with pytest.raises(ValueError, match="signature"):
            agent.verify(invalid)

        with pytest.raises(ssl.SSLCertVerificationError, match="pin mismatch"):
            wrong.socket(device_id, access)
        with pytest.raises(InvalidStatus):
            good.socket(str(uuid4()), access)
        with good.socket(device_id, access) as ws:
            assert ws.recv(timeout=2) == '{"type":"control_changed"}'
            issue_at = time.monotonic()
            body = {"operation_id": str(uuid4()), "device_id": device_id, "kind": "lock_now"}
            lock = expect(mutation(client, "POST", "/commands", body), 201)
            assert lock["status"] == "pending"
            assert ws.recv(timeout=3) == '{"type":"control_changed"}'
            bridge.receive(9, {"op": "pulse"})
            agent._controls(heartbeat=False)
            assert time.monotonic() - issue_at < 5
            assert bridge.receive(9, {"op": "pulse"})["action"]["type"] == "lock"
            bridge.session_change(9, True)
            agent._tick_lock()
            first_batch = store.batch(agent.now())
            assert first_batch["events"][0]["type"] == "locked"
            assert first_batch["events"][0]["subject"] == AGENT_APP_NAME
            assert store.batch(agent.now()) == first_batch
            agent._send_pending()
            assert store.count() == 0
            assert expect(client.get(f"{API}/commands/{lock['id']}"), 200)["status"] == "applied"
            assert expect(mutation(client, "POST", "/commands", body), 201)["status"] == "applied"
            good.http("POST", "/events/batch", body=first_batch, token=agent.credentials["access_token"])
            with Session(app.state.engine) as db:
                assert db.scalar(select(func.count()).select_from(events)) == 1

            assert agent.state["active_lock"] is not None
            cancel_body = {**body, "kind": "cancel_lock", "operation_id": str(uuid4())}
            cancel = expect(mutation(client, "POST", "/commands", cancel_body), 201)
            assert ws.recv(timeout=3)
            agent._controls(heartbeat=False)
            agent._send_pending()
            assert expect(client.get(f"{API}/commands/{cancel['id']}"), 200)["status"] == "applied"
            assert agent.state["active_lock"] is None
            assert not agent.state.get("override_until"), "Cancelling Lock now must not lift time limits"
            assert bridge.receive(9, {"op": "pulse"})["action"] is None
            assert bridge.presence()[1], "Cancelling Lock now must not unlock Windows"

            unlock_body = {**body, "kind": "unlock", "operation_id": str(uuid4())}
            unlock = expect(mutation(client, "POST", "/commands", unlock_body), 201)
            assert ws.recv(timeout=3)
            agent._controls(heartbeat=False)
            agent._send_pending()
            assert expect(client.get(f"{API}/commands/{unlock['id']}"), 200)["status"] == "applied"
            assert agent.state["active_lock"] is None
            assert bridge.presence()[1], "Removing the OGK limit must not unlock Windows"
            credit = {**body, "kind": "add_15_minutes", "operation_id": str(uuid4())}
            expect(mutation(client, "POST", "/commands", credit), 201)
            assert ws.recv(timeout=3)
            agent._controls(heartbeat=False)
            assert agent.last_credit == 900 and "đã cộng" in agent.notice
            agent._send_pending()
            assert expect(client.get(f"{API}/commands/{credit['operation_id']}"), 200)["status"] == "applied"

        prior = agent.state["envelope"]
        draft = default_draft(type("Child", (), {"timezone": "Asia/Ho_Chi_Minh"})()).model_dump(mode="json")
        expect(mutation(client, "PUT", f"/policy/{child_id}", draft, headers={"If-Match": '"1"'}), 200)
        bridge.receive(9, {"op": "pulse"})
        agent._controls(heartbeat=False)
        assert agent.policy["version"] == 2
        with pytest.raises(ValueError, match="revision"):
            agent.verify(prior)

        agent._save(rotation_due=agent.now())
        agent.rotate_policy_key()
        assert agent.state["active_key"] != prior["key_id"]
        assert agent.state["envelope"]["key_id"] == agent.state["active_key"]


def test_scoped_credit_feedback_commands_and_event_schema(client, app, clock):
    parent(client)
    child_id = child(client)["id"]
    own, second = enroll(client, child_id), enroll(client, child_id)
    other_id = child(client, "Hồ sơ khác")["id"]
    other = enroll(client, other_id)
    command = {"operation_id": str(uuid4()), "device_id": own["device_id"], "kind": "add_15_minutes"}
    for _ in range(2):
        expect(mutation(client, "POST", "/commands", command), 201)
    expect(mutation(client, "POST", "/commands", {**command, "kind": "unlock"}), 409)

    path = f"{API}/children/{child_id}/transparency"
    assert expect(client.get(path), 200)["bonus_seconds_today"] == 900
    assert expect(client.get(path, headers=bearer(second)), 200) == expect(client.get(path), 200)
    expect(client.get(path, headers=bearer(other)), 404)

    request = {"operation_id": str(uuid4()), "kind": "blocked_by_mistake", "domain": "school.example"}
    view = expect(client.post(API + "/agent/requests", json=request, headers=bearer(second)), 201)
    expect(client.post(API + "/agent/requests", json={**request, "domain": "https://school.example/path"},
                       headers=bearer(second)), 422)
    expect(mutation(client, "PATCH", f"/agent/requests/{view['id']}",
                    {"status": "reviewed", "feedback": "Bố đã kiểm tra trang này."}), 200)
    rows = expect(client.get(f"{API}/children/{child_id}/agent-requests", headers=bearer(own)), 200)["items"]
    assert rows[0]["feedback"] == "Bố đã kiểm tra trang này."

    policy = expect(client.get(f"{API}/policy/{child_id}", headers=bearer(own)), 200)["payload"]
    batch = {"batch_id": str(uuid4()), "events": [{
        "ts": clock(), "device_id": own["device_id"], "child_id": child_id,
        "type": "domain_query", "subject": "https://school.example/path",
        "duration_sec": 0, "policy_id": policy["policy_id"],
    }]}
    expect(client.post(API + "/events/batch", json=batch, headers=bearer(own)), 422)
    batch["events"][0]["subject"] = "school.example"
    expect(client.post(API + "/events/batch", json=batch, headers=bearer(other)), 422)
    batch["events"][0]["url"] = "https://school.example/"
    expect(client.post(API + "/events/batch", json=batch, headers=bearer(own)), 422)

    lock = expect(mutation(client, "POST", "/commands", {
        "operation_id": str(uuid4()), "kind": "lock_now", "device_id": own["device_id"], "ttl_seconds": 30,
    }), 201)
    expect(client.post(f"{API}/commands/{lock['id']}/ack", json={"result": "applied"}, headers=bearer(second)), 404)
    clock.advance(30)
    heartbeat = {"device_id": own["device_id"], "nonce": secrets.token_hex(16), "boot_id": str(uuid4()),
                 "sequence": 1, "policy_version": 1, "agent_state": "active",
                 "tray_present": True, "queued_events": 0}
    response = expect(client.post(API + "/heartbeat", json=heartbeat, headers=bearer(own)), 200)
    assert response["nonce"] == heartbeat["nonce"]
    assert [row["id"] for row in response["commands"]] == [command["operation_id"]]
    expect(client.post(f"{API}/commands/{command['operation_id']}/ack",
                       json={"result": "applied"}, headers=bearer(own)), 200)
    expect(client.post(API + "/heartbeat", json=heartbeat, headers=bearer(own)), 409)
    clock.advance(60)
    expect(client.post(API + "/heartbeat", json={**heartbeat, "sequence": 2}, headers=bearer(own)), 200)
    status = expect(client.get(f"{API}/devices/{own['device_id']}/agent-status"), 200)
    assert status["last_heartbeat"] - status["previous_heartbeat"] == 60
    assert status["quota_used_sec"] is None
    update_body = {**heartbeat, "sequence": 3, "quota_used_sec": 7}
    expect(client.post(API + "/heartbeat", json={**update_body, "quota_used_sec": -1}, headers=bearer(own)), 422)
    expect(client.post(API + "/heartbeat", json=update_body, headers=bearer(own)), 200)
    status = expect(client.get(f"{API}/devices/{own['device_id']}/agent-status"), 200)
    assert status["quota_used_sec"] == 7
    assert expect(client.get(f"{API}/commands/{lock['id']}"), 200)["status"] == "expired"


def test_legacy_activity_subject_migration_preserves_batch_replay(client, config, app, clock, store):
    parent(client)
    child_id = child(client)["id"]
    tokens = enroll(client, child_id)
    headers = bearer(tokens)
    policy = expect(client.get(f"{API}/policy/{child_id}", headers=headers), 200)["payload"]
    old_event = {"ts": clock(), "device_id": tokens["device_id"], "child_id": child_id, "type": "locked",
                 "subject": "parent_command", "duration_sec": 0, "policy_id": policy["policy_id"]}
    batch_id = str(uuid4())
    old_batch = {"batch_id": batch_id, "events": [old_event]}
    expect(client.post(API + "/events/batch", json=old_batch, headers=headers), 200)
    migration = migration_config(config.database_url)
    command.downgrade(migration, "0004")
    with Session(app.state.engine) as db, db.begin():
        db.execute(update(events).values(subject=old_event["subject"]))
    with closing(store.connection()) as db, db:
        db.executemany("INSERT INTO queued(ts, batch_id, blob) VALUES (?, ?, ?)", [
            (clock(), batch_id, store.seal(old_event)),
            (clock(), None, store.seal({**old_event, "type": "quota_warning", "subject": "OpenGuardKids"})),
        ])
    command.upgrade(migration, "head")
    assert store.batch(clock()) == old_batch
    expect(client.post(API + "/events/batch", json=store.batch(clock()), headers=headers), 200)
    with Session(app.state.engine) as db:
        assert db.scalars(select(events.c.subject)).all() == [AGENT_APP_NAME]
    store.ack(batch_id)
    new_batch = store.batch(clock())
    assert new_batch["events"][0]["subject"] == AGENT_APP_NAME
    expect(client.post(API + "/events/batch", json=new_batch, headers=headers), 200)
    with pytest.raises(ValueError, match="application name"):
        ActivityEvent.model_validate(old_event)
    invalid = {**old_event, "subject": "https://school.example/private"}
    expect(client.post(API + "/events/batch", json={"batch_id": str(uuid4()), "events": [invalid]}, headers=headers), 422)
    with Session(app.state.engine) as db:
        assert db.scalars(select(events.c.subject)).all() == [AGENT_APP_NAME] * 2


class _Handle:
    def Close(self):
        pass


def _console_harness(monkeypatch, script, sessions=lambda: 9, locked=False):
    """Drive Console.run with a fake clock. script(launch_number, serve_number, dispatch, console)
    is called on every IPC poll and returns seconds to advance; it may pulse via dispatch."""
    from agent import windows_service

    monkeypatch.setattr(windows_service, "session_locked", lambda session: locked)

    state = SimpleNamespace(stamp=0, launches=0, serves=0, terminated=0)
    bridge = TrayBridge(clock=lambda: state.stamp)
    stop = Event()
    console = windows_service.Console("test-sid", bridge, stop)

    def launch(*_):
        state.launches += 1
        state.serves = 0
        return _Handle(), 100 + state.launches

    def serve_once(_pipe, _pid, _sid, session, _capability, dispatch):
        state.serves += 1
        state.stamp += script(state.launches, state.serves, lambda: dispatch(session, {"op": "pulse"}), console)

    monkeypatch.setattr(windows_service, "time", SimpleNamespace(monotonic=lambda: state.stamp))
    monkeypatch.setattr(windows_service.win32ts, "WTSGetActiveConsoleSessionId", sessions)
    monkeypatch.setattr(windows_service.win32event, "WaitForSingleObject",
                        lambda *_: windows_service.win32event.WAIT_TIMEOUT)
    monkeypatch.setattr(windows_service.win32process, "TerminateProcess",
                        lambda *_: setattr(state, "terminated", state.terminated + 1))
    monkeypatch.setattr(console, "token", lambda session: _Handle() if session == 9 else None)
    monkeypatch.setattr(console, "launch", launch)
    monkeypatch.setattr(windows_service.ipc, "open_listener", lambda *_: _Handle())
    monkeypatch.setattr(windows_service.ipc, "serve_once", serve_once)
    return windows_service, console, bridge, stop, state


@pytest.mark.skipif(sys.platform != "win32", reason="Windows tray supervisor")
@pytest.mark.parametrize("slow", [False, True], ids=["no-icon-at-start", "slow-sign-in-then-no-icon"])
def test_console_stops_when_tray_never_appears(monkeypatch, slow):
    def script(launch, serve, pulse, console):
        assert not console.ready.is_set()
        return 20 if slow and serve == 1 else 60

    windows_service, console, bridge, stop, state = _console_harness(monkeypatch, script)
    console.run()
    assert stop.is_set() and console.unavailable.is_set() and not console.ready.is_set()
    assert state.launches == 1
    assert bridge.presence() == (False, False, None)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows tray supervisor")
def test_console_restarts_a_tray_that_stops_answering(monkeypatch):
    """A frozen Tray (seen on a laptop while Windows switched Wi-Fi) used to stop the service."""
    def script(launch, serve, pulse, console):
        if launch == 1:
            if serve == 1:
                pulse()
                return 1
            return TRAY_LEASE_SECONDS  # frozen: no pulses, lease runs out
        pulse()
        if serve == 3:
            stop.set()
        return 1

    windows_service, console, bridge, stop, state = _console_harness(monkeypatch, script)
    console.run()
    assert state.launches == 2 and state.terminated == 1
    assert console.ready.is_set() and not console.unavailable.is_set()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows tray supervisor")
def test_console_stops_after_repeated_tray_loss(monkeypatch):
    def script(launch, serve, pulse, console):
        if serve == 1:
            pulse()
            return 1
        return TRAY_LEASE_SECONDS

    windows_service, console, bridge, stop, state = _console_harness(monkeypatch, script)
    console.run()
    assert state.launches == windows_service.TRAY_RESTART_LIMIT + 1
    assert stop.is_set() and console.unavailable.is_set()
    assert bridge.presence() == (False, False, None)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows tray supervisor")
def test_console_waits_for_the_child_after_a_session_switch(monkeypatch):
    """Switching to the parent's account pauses monitoring instead of stopping the service."""
    active = SimpleNamespace(session=9)

    def script(launch, serve, pulse, console):
        if launch == 1:
            pulse()
            if serve == 2:
                active.session = 4  # the admin signs in on the console
            return 1
        pulse()
        stop.set()
        return 1

    windows_service, console, bridge, stop, state = _console_harness(
        monkeypatch, script, sessions=lambda: active.session)
    original_wait = stop.wait

    def wait(seconds):
        if seconds >= 1 and active.session == 4:
            active.session = 9  # the child comes back while the service waits for a token
        return original_wait(0)

    monkeypatch.setattr(stop, "wait", wait)
    console.run()
    assert state.launches == 2 and state.terminated == 0
    assert not console.unavailable.is_set()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows notification area")
def test_tray_waits_for_explorer_before_ipc(monkeypatch):
    from agent import tray

    callbacks, started = [], []
    icon = tray.Tray.__new__(tray.Tray)
    icon.session, icon.visible, icon.start_deadline = 9, Event(), 60
    icon.root = SimpleNamespace(after=lambda delay, fn: callbacks.append((delay, fn)), quit=lambda: None)
    icon.install_icon = lambda: None
    icon.balloon = lambda message: started.append(message)
    monkeypatch.setattr(tray, "time", SimpleNamespace(monotonic=lambda: 20))
    monkeypatch.setattr(tray.win32ts, "WTSGetActiveConsoleSessionId", lambda: 9)
    monkeypatch.setattr(tray, "Thread", lambda **kw: SimpleNamespace(start=lambda: started.append(kw["target"])))
    icon.start_when_visible()
    assert callbacks.pop() == (500, icon.start_when_visible)
    assert not started
    icon.install_icon = icon.visible.set
    icon.start_when_visible()
    assert icon.last_reply == 20
    assert started == [tray.STARTUP, icon.ipc_loop]
    assert callbacks.pop() == (100, icon.update)
    icon.start_deadline = 20
    icon.start_when_visible()
    assert callbacks == [(0, icon.root.quit)]


@pytest.mark.skipif(sys.platform != "win32", reason="Windows service module needs pywin32")
def test_service_validates_auto_dns_intent_and_builds_enable_arguments():
    from agent import windows_service

    good = {"dns_auto": {"interface": "Wi-Fi 2", "upstream": "10.73.158.90", "port": 53,
                         "manage_browser_dns": True, "allow_additional_adapters": True}}
    auto = windows_service.auto_dns_settings(good)
    assert auto == {"interface": "Wi-Fi 2", "upstream": "10.73.158.90", "port": 53,
                    "manage_browser_dns": True, "allow_additional_adapters": True}
    assert windows_service.auto_dns_arguments(auto) == [
        "-Action", "Enable", "-InterfaceAlias", "Wi-Fi 2", "-Upstream", "10.73.158.90",
        "-UpstreamPort", "53", "-Apply", "-SkipRestart", "-ManageBrowserDns", "-AllowAdditionalAdapters",
    ]
    plain = windows_service.auto_dns_settings({"dns_auto": {"interface": "Wi-Fi", "upstream": "1.1.1.1"}})
    assert windows_service.auto_dns_arguments(plain)[-2:] == ["-Apply", "-SkipRestart"]

    for bad in (
        {}, {"dns_auto": "on"},
        {"dns_auto": {"interface": "", "upstream": "1.1.1.1"}},
        {"dns_auto": {"interface": "Wi-Fi", "upstream": "127.0.0.1"}},
        {"dns_auto": {"interface": "Wi-Fi", "upstream": "0.0.0.0"}},
        {"dns_auto": {"interface": "Wi-Fi", "upstream": "dns.example"}},
        {"dns_auto": {"interface": "Wi-Fi", "upstream": "1.1.1.1", "port": True}},
        {"dns_auto": {"interface": "Wi-Fi", "upstream": "1.1.1.1", "port": 70000}},
    ):
        assert windows_service.auto_dns_settings(bad) is None


def test_freshness_and_tray_loss_suppress_lock(store):
    class Monotonic:
        stamp = 100.0

        def __call__(self):
            return self.stamp

    clock = Monotonic()
    bridge = TrayBridge(clock)
    bridge.attach(5)
    assert bridge.receive(6, {"op": "pulse"}) == {"error": "Phiên người dùng đã thay đổi."}
    bridge.receive(5, {"op": "pulse"})
    runtime = Agent(store, None, bridge, Event(), clock=clock)
    runtime.anchor = (1000, clock())
    runtime.policy = {"version": 1}
    runtime._save(active_lock={"id": str(uuid4()), "expires_at": 1000 + FRESH_SECONDS + 10})
    runtime._tick_lock()
    assert bridge.action is not None
    clock.stamp += 3
    assert not bridge.presence()[0]
    assert bridge.receive(5, {"op": "pulse"})["action"] is None
    clock.stamp += FRESH_SECONDS
    bridge.receive(5, {"op": "pulse"})
    runtime._tick_lock()
    assert runtime.now() is None and bridge.action is None
    assert Agent(store, None, bridge, Event(), clock=clock).now() is None


@pytest.mark.skipif(sys.platform != "win32", reason="Windows pywin32 and user DPAPI")
def test_windows_ipc_validation_and_dpapi(store, tmp_path):
    from agent.ipc import validate

    assert validate({"op": "pulse"}) == {"op": "pulse"}
    for body in ({"op": "pulse", "token": "x"}, {"op": "lock", "id": str(uuid4())},
                 {"op": "enroll", "id": str(uuid4()), "code": "../test"}):
        with pytest.raises(ValueError):
            validate(body)
    store.write({"private": "local-credential-test"})
    assert b"local-credential-test" not in (tmp_path / "agent.sqlite3").read_bytes()
    assert store.read() == {"private": "local-credential-test"}


def test_bridge_takes_the_lock_state_windows_reports_at_attach():
    # Lock/unlock events only report changes: after a restart while the screen is locked, the
    # state read from Windows must be used instead of assuming "unlocked".
    bridge = TrayBridge(clock=lambda: 0)
    bridge.attach(9)
    bridge.initial_lock(9, True)
    assert bridge.presence()[1] is True
    bridge.initial_lock(9, None)              # unknown keeps what is known
    assert bridge.presence()[1] is True
    bridge.attach(9)
    bridge.initial_lock(4, True)              # another session's state is ignored
    assert bridge.presence()[1] is False
    bridge.session_change(9, False)           # an event that arrived first is newer and wins
    bridge.initial_lock(9, True)
    assert bridge.presence()[1] is False
    bridge.attach(9)                          # a new attach reads the state again
    bridge.initial_lock(9, True)
    assert bridge.presence()[1] is True


@pytest.mark.skipif(sys.platform != "win32", reason="Windows tray supervisor")
def test_console_starts_a_tray_in_an_already_locked_session_as_locked(monkeypatch):
    seen = []

    def script(launch, serve, pulse, console):
        pulse()
        seen.append(bridge.presence()[1])
        stop.set()
        return 1

    windows_service, console, bridge, stop, state = _console_harness(monkeypatch, script, locked=True)
    console.run()
    assert seen == [True]


@pytest.mark.skipif(sys.platform != "win32", reason="Windows Terminal Services API")
def test_session_lock_state_from_windows():
    import ctypes
    import os
    from ctypes import wintypes

    from agent import windows_service

    session = wintypes.DWORD()
    assert ctypes.windll.kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(session))
    assert windows_service.session_locked(session.value) is False   # the test runs in an unlocked session
    assert windows_service.session_locked(0xFFFF) is None          # no such session
