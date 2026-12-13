"""The browser extension's active-tab signal also closes tabs of sites the website filter blocks."""
from threading import Event as Signal
from uuid import uuid4

import pytest

from agent import runtime
from agent.browser_study import BrowserStudy
from agent.filter_policy import DomainFilter, load_catalog
from agent.runtime import Agent, TrayBridge
from agent.storage import Store
from test_f2 import STAMP, PlainProtector, policy

REMOTE, LOCAL = ("127.0.0.1", 50123), ("127.0.0.1", 47871)


def rule(domain, action="block"):
    return {"id": str(uuid4()), "domain": domain, "action": action, "include_subdomains": True,
            "category": "uncategorized", "reason": "Bố mẹ muốn em tập trung làm bài."}


@pytest.fixture
def agent(tmp_path, monkeypatch):
    bridge = TrayBridge(clock=lambda: 5)
    bridge.attach(2)
    bridge.receive(2, {"op": "pulse", "activity": {"pid": 4321, "idle_sec": 0}})
    agent = Agent(Store(tmp_path, PlainProtector()), None, bridge, Signal(), clock=lambda: 5)
    agent.domain_filter = DomainFilter(load_catalog())
    agent.browser_study = BrowserStudy(clock=lambda: 5)
    agent.web_filter_active = True
    agent.anchor = (STAMP, 0)
    agent.policy = policy() | {"domain_rules": [rule("wikipedia.org")]}
    agent.state["credentials"] = {"child_id": str(uuid4()), "device_id": str(uuid4())}
    peers = []

    def fake_peer(remote, local, pid, *, session=None, sid=None):
        peers.append((remote, local, pid, session))
        return (pid, 1000.0) if pid == 4321 and remote == REMOTE else None

    monkeypatch.setattr(runtime, "browser_peer", fake_peer)
    agent.peers = peers
    return agent


def test_open_tab_of_a_blocked_site_is_replaced_with_the_blocked_page(agent):
    state = agent.browser_update(REMOTE, LOCAL, "en.wikipedia.org")
    assert state == {"enabled": True, "blocked": True, "page": {
        "kind": "site", "site": "wikipedia.org", "reason": "Bố mẹ muốn em tập trung làm bài."}}
    assert agent.peers == [(REMOTE, LOCAL, 4321, 2)]  # only the child's own foreground browser counts
    notice = agent.bridge.receive(2, {"op": "pulse"})["block"]
    assert notice["subject"] == "wikipedia.org" and notice["kind"] == "domain"
    assert agent.store.batch(STAMP + 5)["events"][0]["type"] == "blocked_domain"


def test_allowed_sites_and_empty_tabs_are_left_alone(agent):
    assert agent.browser_update(REMOTE, LOCAL, "www.google.com") == {"enabled": True, "blocked": False}
    assert agent.browser_update(REMOTE, LOCAL, None) == {"enabled": True, "blocked": False}
    agent.policy = agent.policy | {"version": 2, "domain_rules": [rule("wikipedia.org", "allow")]}
    assert agent.browser_update(REMOTE, LOCAL, "en.wikipedia.org") == {"enabled": True, "blocked": False}


def test_signals_from_anything_but_the_childs_foreground_browser_are_ignored(agent):
    assert agent.browser_update(("127.0.0.1", 9999), LOCAL, "en.wikipedia.org") == {"enabled": False, "blocked": False}
    agent.bridge.receive(2, {"op": "pulse", "activity": {"pid": 4321, "idle_sec": 600}})
    assert agent.browser_update(REMOTE, LOCAL, "en.wikipedia.org") == {"enabled": False, "blocked": False}


def test_without_website_filtering_the_extension_stays_off_as_before(agent):
    agent.web_filter_active = False
    assert agent.browser_update(REMOTE, LOCAL, "en.wikipedia.org") == {"enabled": False, "blocked": False}
    assert agent.peers == []


def test_filter_paused_or_child_signed_out(agent):
    agent.state["pause_until"] = STAMP + 60
    assert agent.browser_update(REMOTE, LOCAL, "en.wikipedia.org") == {"enabled": False, "blocked": False}
    agent.state["pause_until"] = 0
    agent.bridge.attach(None)
    assert agent.browser_update(REMOTE, LOCAL, "en.wikipedia.org") == {"enabled": False, "blocked": False}


def test_unlock_override_does_not_lift_website_blocks(agent):
    # Same as the DNS filter: "Mở khóa 15 phút" ends the lock, it does not unblock websites.
    agent.state["override_until"] = STAMP + 900
    assert agent.browser_update(REMOTE, LOCAL, "en.wikipedia.org")["blocked"]


def test_tray_learns_whether_the_extension_is_connected(agent):
    agent.policy = agent.policy | {"permanent_exceptions": []}  # present in every signed policy

    def extension():
        agent.publish()
        pulse = {"op": "pulse", "activity": {"pid": 4321, "idle_sec": 0}}  # the tray always sends its sample
        return agent.bridge.receive(2, pulse)["browser_extension"]

    assert extension() == {"needed": True, "seen": False}
    agent.browser_update(("127.0.0.1", 9999), LOCAL, None)  # not the child's browser: does not count
    assert extension() == {"needed": True, "seen": False}
    agent.browser_update(REMOTE, LOCAL, None)
    assert extension() == {"needed": True, "seen": True}
    agent.web_filter_active = False
    assert extension()["needed"] is False
