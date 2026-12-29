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
    agent.clock = lambda: 5 + runtime.EXTENSION_SEEN_SECONDS - 1
    assert extension()["seen"] is True
    # Extension removed or disabled: no report for a minute, so the tray stops saying "connected".
    agent.clock = lambda: 5 + runtime.EXTENSION_SEEN_SECONDS
    assert extension() == {"needed": True, "seen": False}
    agent.web_filter_active = False
    assert extension()["needed"] is False


EXTENSION_HARNESS = r"""
const fs = require('fs');
const [file, tabUrl, blocked] = process.argv.slice(2);
const hosts = [], updates = [];
const tab = {id: 7, url: tabUrl, status: 'complete', active: true};
const win = {id: 1, focused: true, state: 'normal', incognito: false};
const listener = {addListener() {}};
globalThis.chrome = {
  runtime: {getURL: path => 'chrome-extension://test/' + path, onStartup: listener, onInstalled: listener},
  tabs: {query: async () => [tab], update: async (id, props) => { updates.push([id, props.url]); },
         onActivated: listener, onRemoved: listener, onUpdated: listener},
  windows: {getLastFocused: async () => win, onFocusChanged: listener},
};
globalThis.setInterval = () => 0;
globalThis.fetch = async (url, options) => {
  const host = JSON.parse(options.body).host;
  hosts.push(host);
  const now = blocked === '1' && host !== null;
  return {ok: true, json: async () => ({enabled: true, blocked: now,
                                       page: now ? {kind: 'site', site: host, reason: 'test'} : undefined})};
};
new Function(fs.readFileSync(file, 'utf8'))();
setTimeout(() => console.log(JSON.stringify({hosts, updates})), 300);
"""


def run_extension(tmp_path, url, blocked):
    import json
    import shutil
    import subprocess
    from pathlib import Path

    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is needed to run the browser extension script")
    harness = tmp_path / "harness.js"
    harness.write_text(EXTENSION_HARNESS, encoding="utf-8")
    script = Path(runtime.__file__).with_name("study_extension") / "study.js"
    result = subprocess.run([node, str(harness), str(script), url, "1" if blocked else "0"],
                            capture_output=True, text=True, timeout=30, check=True)
    return json.loads(result.stdout)


def test_extension_closes_newly_blocked_http_and_https_tabs(tmp_path):
    for url in ("http://www.blocked-example.com/page", "https://www.blocked-example.com/page"):
        state = run_extension(tmp_path, url, blocked=True)
        assert state["hosts"] == [None, "www.blocked-example.com"]
        [(tab_id, page)] = state["updates"]
        assert tab_id == 7 and page.startswith("chrome-extension://test/blocked.html?kind=site")
    assert run_extension(tmp_path, "http://www.allowed-example.com/", blocked=False)["updates"] == []


def test_extension_sends_only_site_names(tmp_path):
    # IP addresses, single-label hosts and non-web pages are not sites; the agent would reject them.
    for url in ("http://192.168.1.1/", "http://localhost:8080/", "https://[::1]/", "file:///C:/notes.html",
                "chrome://settings/"):
        state = run_extension(tmp_path, url, blocked=True)
        assert state["hosts"] == [None, None] and state["updates"] == [], url
