"""D105 timed "Khóa máy ngay" and the D106 snow layer of a maximized child board."""
from threading import Event, Thread
import time
from types import SimpleNamespace
from uuid import uuid4

from agent.child_board import _Win32SnowOverlay
from agent.notices import LOCK_ENDED_NOTICE
from agent.runtime import Agent, TrayBridge
from agent.storage import Store
from tests.conftest import API, bearer, child, enroll, expect, mutation, parent
from tests.test_f2 import PlainProtector, policy


def _agent(tmp_path, stamp):
    bridge = TrayBridge()
    bridge.attach(9)
    agent = Agent(Store(tmp_path, PlainProtector()), None, bridge, Event())
    agent.state = {"credentials": {"device_id": str(uuid4()), "child_id": str(uuid4())}, "results": {}}
    agent.policy = policy()
    agent.anchor = (stamp, agent.clock())
    return agent, bridge


def _pulse(bridge):
    return bridge.receive(9, {"op": "pulse", "activity": None})["action"]


def _wait_action(bridge, wanted, seconds=2.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        action = _pulse(bridge)
        if bool(action) is wanted:
            return action
        time.sleep(0.02)
    raise AssertionError(f"lock action present={not wanted} after {seconds} s")


def _confirm_first_lock(agent, bridge, stamp, seconds):
    command = SimpleNamespace(id=uuid4(), kind="lock_now", created_at=stamp, expires_at=stamp + seconds)
    _pulse(bridge)
    agent._command(command)
    assert agent.lock_held() is None  # not held before Windows confirms the first lock
    agent._tick_lock()
    assert "đến" in _pulse(bridge)["notice"]
    bridge.session_change(9, True)
    agent._tick_lock()
    assert agent.state["results"][str(command.id)]["result"] == "applied"
    return command


def test_every_sign_in_is_locked_again_until_the_parent_cancels(tmp_path):
    stamp = int(time.time())
    agent, bridge = _agent(tmp_path, stamp)
    _confirm_first_lock(agent, bridge, stamp, 7200)
    worker = Thread(target=agent.quota_loop, daemon=True)
    worker.start()
    try:
        seen = set()
        for _ in range(3):
            bridge.session_change(9, False)  # the child signs in again
            action = _wait_action(bridge, True)
            assert action["type"] == "lock" and action["immediate"] and action["id"] not in seen
            seen.add(action["id"])
            agent._tick_lock()
            bridge.session_change(9, True)
            _wait_action(bridge, False)
        agent._command(SimpleNamespace(id=uuid4(), kind="cancel_lock", created_at=stamp, expires_at=stamp + 60))
        bridge.session_change(9, False)
        _wait_action(bridge, False)
        time.sleep(0.3)
        assert _pulse(bridge) is None and agent.lock_held() is None
    finally:
        agent.stop.set()
        worker.join(3)


def test_lock_ends_on_time_and_survives_an_offline_restart(tmp_path):
    stamp = int(time.time())
    agent, bridge = _agent(tmp_path, stamp)
    _confirm_first_lock(agent, bridge, stamp, 7200)
    active = agent.state["active_lock"]

    agent.anchor = None  # restarted, no server contact yet: the Windows clock decides
    assert agent.now() is None and agent.lock_held() == active
    agent.state["active_lock"] = {**active, "created_at": stamp + 600}
    assert agent.lock_held() is None  # clock earlier than the command: not trusted
    agent.state["active_lock"] = {**active, "created_at": stamp - 7200, "expires_at": stamp - 1}
    assert agent.lock_held() is None

    agent.anchor = (stamp, agent.clock())
    _pulse(bridge)
    agent._tick_lock()
    assert agent.state["active_lock"] is None and agent.notice == LOCK_ENDED_NOTICE


def test_only_lock_now_may_last_up_to_twelve_hours(client, clock):
    parent(client)
    device = enroll(client, child(client)["id"])

    def issue(kind, seconds, status):
        return expect(mutation(client, "POST", "/commands", {
            "operation_id": str(uuid4()), "device_id": device["device_id"],
            "kind": kind, "ttl_seconds": seconds}), status)

    issue("lock_now", 43201, 422)
    issue("unlock", 3601, 422)
    lock = issue("lock_now", 43200, 201)
    assert lock["expires_at"] == clock() + 43200
    # A device that reconnects later still receives the lock, for the time that is left.
    clock.advance(600)
    control = expect(client.post(API + "/agent/control", headers=bearer(device),
                                 json={"device_id": device["device_id"], "nonce": "0" * 32}), 200)
    assert [(row["kind"], row["expires_at"]) for row in control["commands"]] == [("lock_now", lock["expires_at"])]


def test_snow_layer_follows_a_recreated_window():
    windows, styled, owners = {1: 100, 2: 50}, [], []

    class User32:
        GetAncestor = staticmethod(lambda wid, _: windows[wid])
        GetWindowLongW = staticmethod(lambda hwnd, _: 0)
        SetWindowLongW = staticmethod(lambda hwnd, index, value: styled.append((hwnd, value)))
        SetWindowLongPtrW = staticmethod(lambda hwnd, index, value: owners.append((hwnd, index, value)))

    overlay = _Win32SnowOverlay(SimpleNamespace(winfo_id=lambda: 2))
    overlay._u, overlay._win = User32, SimpleNamespace(winfo_id=lambda: 1)
    overlay._sync_hwnd()
    overlay._sync_hwnd()
    windows[1] = 101  # Tk recreates the window on maximize
    overlay._sync_hwnd()
    assert overlay._hwnd == 101 and owners == [(100, -8, 50), (101, -8, 50)]
    assert [hwnd for hwnd, _ in styled] == [100, 101]
    assert all(value & 0x00080020 == 0x00080020 for _, value in styled)  # layered + click-through
