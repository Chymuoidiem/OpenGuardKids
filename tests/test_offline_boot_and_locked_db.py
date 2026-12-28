"""D109 a locked SQLite file must not end the service; D110 filtering starts after an offline boot."""
from contextlib import closing, contextmanager
import sqlite3
import subprocess
import sys
from threading import Event, Thread
import time
from types import SimpleNamespace
from uuid import uuid4

import pytest

from agent import runtime, storage
from agent.runtime import Agent, TrayBridge
from agent.storage import Store, StoreBusy
from tests.test_f2 import PlainProtector, policy

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="Windows service module needs pywin32")


@pytest.fixture(autouse=True)
def short_busy_timeout(monkeypatch):
    monkeypatch.setattr(storage, "BUSY_TIMEOUT_MS", 50)


@contextmanager
def locked(path):
    with closing(sqlite3.connect(path / "agent.sqlite3", isolation_level=None)) as db:
        db.execute("BEGIN IMMEDIATE")
        try:
            yield
        finally:
            db.execute("ROLLBACK")


def _event(stamp):
    return {"ts": stamp, "device_id": str(uuid4()), "child_id": str(uuid4()), "policy_id": str(uuid4()),
            "type": "blocked_domain", "subject": "simulated-block-1.test", "duration_sec": 0}


def _until(check, seconds=5):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return
        time.sleep(0.02)
    raise AssertionError(f"condition not met in {seconds} s")


def test_locked_database_is_an_os_error_and_keeps_queued_events(tmp_path):
    store, stamp = Store(tmp_path, PlainProtector()), int(time.time())
    store.write({"value": 1})
    assert store.add_event(_event(stamp))
    with locked(tmp_path):
        for call in (lambda: store.write({"value": 2}), lambda: store.batch(stamp),
                     lambda: store.write_quota({}), store.clear, lambda: store.add_event(_event(stamp))):
            with pytest.raises(StoreBusy) as caught:
                call()
            assert isinstance(caught.value, OSError)
    assert store.read() == {"value": 1}
    assert len(store.batch(stamp)["events"]) == 1


def test_other_sqlite_errors_are_not_hidden(tmp_path):
    store = Store(tmp_path, PlainProtector())
    with pytest.raises(sqlite3.OperationalError):
        with store.transaction() as db:
            db.execute("SELECT * FROM missing_table")


def test_agent_loop_survives_a_locked_database_and_is_not_offline(tmp_path, monkeypatch):
    stamp = int(time.time())
    bridge = TrayBridge()
    agent = Agent(Store(tmp_path, PlainProtector()), None, bridge, Event())
    agent.state = {"credentials": {"device_id": str(uuid4()), "child_id": str(uuid4())}, "results": {}}
    agent.anchor = (stamp, agent.clock())
    agent.store.add_event(_event(stamp))
    sent, warnings = [], []
    for name in ("_controls", "rotate_policy_key", "sync_quota", "_set_identity", "socket_loop", "quota_loop"):
        monkeypatch.setattr(agent, name, lambda *a, **k: None)

    def api(method, path, body=None):
        sent.append(body)
        return {"batch_id": body["batch_id"], "accepted": len(body["events"]), "duplicate": False}

    monkeypatch.setattr(agent, "_api", api)
    monkeypatch.setattr(runtime, "EventReceipt",
                        SimpleNamespace(model_validate=lambda value: SimpleNamespace(**value)))
    monkeypatch.setattr(runtime.LOG, "warning", lambda text, *args: warnings.append(text))
    with locked(tmp_path):
        worker = Thread(target=agent.run, daemon=True)
        worker.start()
        _until(lambda: any("Local database is locked" in text for text in warnings))
        time.sleep(1.2)
        assert worker.is_alive() and not sent and agent.offline_since is None
        assert sum("Local database is locked" in text for text in warnings) == 1
    try:
        _until(lambda: agent.store.count() == 0)
        assert [len(body["events"]) for body in sent] == [1]
    finally:
        agent.stop.set()
        worker.join(5)
    assert not worker.is_alive()


def test_quota_loop_survives_a_locked_database(tmp_path, monkeypatch):
    bridge = TrayBridge()
    bridge.attach(9)
    agent = Agent(Store(tmp_path, PlainProtector()), None, bridge, Event())
    agent.state = {"credentials": {"device_id": str(uuid4()), "child_id": str(uuid4())}, "results": {}}
    agent.policy = policy()
    calls = []

    def step(**_):
        calls.append(1)
        agent.store.write_quota({"n": len(calls)})
        return {"reason": None, "notices": []}

    monkeypatch.setattr(agent.counter, "step", step)
    with locked(tmp_path):
        worker = Thread(target=agent.quota_loop, daemon=True)
        worker.start()
        _until(lambda: len(calls) >= 2)
        assert worker.is_alive()
    try:
        _until(lambda: agent.store.read_quota().get("n", 0) > 2)
    finally:
        agent.stop.set()
        worker.join(3)


def test_rotated_token_is_kept_when_the_database_is_locked(tmp_path, monkeypatch):
    device = str(uuid4())
    new = {"device_id": device, "access_token": "new-access", "refresh_token": "new-refresh"}
    agent = Agent(Store(tmp_path, PlainProtector()), SimpleNamespace(http=lambda *a, **k: new), TrayBridge(), Event())
    agent._save(credentials={"device_id": device, "access_token": "old", "refresh_token": "old"})
    monkeypatch.setattr(runtime, "DeviceTokens", SimpleNamespace(
        model_validate=lambda value: SimpleNamespace(device_id=device, model_dump=lambda mode: value)))
    with locked(tmp_path):
        agent._refresh()
    assert agent.credentials["refresh_token"] == "new-refresh"
    assert agent.store.read()["credentials"]["refresh_token"] == "old"
    agent.unsaved()
    assert agent.store.read()["credentials"]["refresh_token"] == "new-refresh"


def test_deletion_is_not_acknowledged_until_local_data_is_gone(tmp_path):
    paths = []

    def http(method, path, body=None, token=None):
        paths.append(path)
        return {"job_id": str(uuid4())}

    agent = Agent(Store(tmp_path, PlainProtector()), SimpleNamespace(http=http), TrayBridge(), Event())
    agent._save(proof="ab" * 32, credentials={"device_id": str(uuid4()), "child_id": str(uuid4())})
    agent.store.add_event(_event(int(time.time())))
    with locked(tmp_path):
        with pytest.raises(StoreBusy):
            agent._deletion_control()
    assert paths == ["/device-control/check"] and agent.store.count() == 1
    agent.unsaved()
    assert agent.store.count() == 0
    assert agent._deletion_control() and paths[-1] == "/device-control/deletion-ack"


@windows_only
def test_filtering_starts_when_the_network_returns_after_an_offline_boot(monkeypatch):
    from agent import windows_service

    up, scripts, stop = Event(), [], Event()
    monkeypatch.setattr(windows_service.psutil, "net_if_stats",
                        lambda: {"Ethernet": SimpleNamespace(isup=up.is_set())})

    def script(arguments, timeout):
        scripts.append(arguments)
        if len(scripts) == 1:
            raise subprocess.CalledProcessError(1, "powershell")

    monkeypatch.setattr(windows_service, "run_network_script", script)
    monkeypatch.setattr(windows_service, "DNS_RETRY_SECONDS", (0.05,))
    auto = windows_service.auto_dns_settings({"dns_auto": {"interface": "Ethernet", "upstream": "192.0.2.1"}})
    worker = Thread(target=windows_service.keep_auto_dns, args=(auto, stop), daemon=True)
    worker.start()
    time.sleep(0.3)
    assert not scripts and worker.is_alive()  # no PowerShell while there is no network
    up.set()
    worker.join(4)
    assert not worker.is_alive()
    assert scripts == [windows_service.auto_dns_arguments(auto)] * 2  # one failure, then success


@windows_only
def test_waiting_for_the_network_ends_with_the_service(monkeypatch):
    from agent import windows_service

    stop = Event()
    monkeypatch.setattr(windows_service.psutil, "net_if_stats", dict)
    monkeypatch.setattr(windows_service, "run_network_script", lambda *a: pytest.fail("no adapter"))
    worker = Thread(target=windows_service.keep_auto_dns, args=({"interface": "Ethernet"}, stop), daemon=True)
    worker.start()
    stop.set()
    worker.join(2)
    assert not worker.is_alive()


@windows_only
def test_dns_does_not_wait_for_the_firewall_rule(monkeypatch):
    from agent import windows_service

    release, enabled = Event(), Event()
    monkeypatch.setattr(windows_service, "block_direct_dns", lambda sid: release.wait(5))
    monkeypatch.setattr(windows_service, "keep_auto_dns", lambda auto, stop: enabled.set())
    worker = Thread(target=windows_service.start_filtering, args=({"interface": "x"}, "S", Event()), daemon=True)
    worker.start()
    assert enabled.wait(2) and worker.is_alive()  # the service still waits for the rule before cleanup
    release.set()
    worker.join(2)
    assert not worker.is_alive()
