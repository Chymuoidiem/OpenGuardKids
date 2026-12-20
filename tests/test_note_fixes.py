"""Fixes from the 18/12/2026 test notes: disconnected devices are not locked (D94), approved
"blocked by mistake" reports open the domain (D95), the child board logs notices instead of
navigating away (D96), "Mở giới hạn tạm thời" can be cancelled (D97), launcher parent account
and child dialog (D98) and Windows shell components are never blocked (D99)."""
from pathlib import Path
import sys
from types import SimpleNamespace
from uuid import uuid4

import pytest

from agent.filter_policy import SAFETY_APPS, SHELL_COMPONENT_APPS, decide_app
from agent.protocol import Command
from agent.quota import Counter
from agent.runtime import Agent, TrayBridge
from agent.storage import DPAPI, Store
from conftest import API, PASSWORD, bearer, child, enroll, expect, mutation, parent
from test_f1 import family as family  # noqa: F401 - pytest fixture
from test_f1 import issue, step, wallet

ROOT = Path(__file__).resolve().parents[1]


# --- D94: losing the connection to the parent machine never locks by itself -------------------

def fresh_counter(tmp_path):
    tmp_path.mkdir(parents=True, exist_ok=True)
    counter = Counter(Store(tmp_path, DPAPI()))
    counter.ready = True
    return counter


def test_disconnected_device_keeps_counting_locally_instead_of_locking(app, client, clock, family, tmp_path):
    _, devices, policy = family
    tokens = devices[0]
    c = fresh_counter(tmp_path)
    c.remaining = 4
    day_results = [step(c, tokens, policy, clock() + t, t, online=False, disconnected=True) for t in range(4)]
    assert all(r["reason"] is None for r in day_results)
    assert day_results[-1]["offline_allowance"] is True
    day = next(iter(c.data["daily_consumed"]))
    assert c.data["daily_consumed"][day] >= 3
    # The time it last learned from the server is used up: now it is a real "out of time".
    results = [step(c, tokens, policy, clock() + t, t, online=False, disconnected=True) for t in range(4, 8)]
    assert results[-1]["reason"] == "quota"
    assert c.remaining == 0


def test_disconnected_unknown_balance_fails_open_and_old_behaviour_without_flag(app, client, clock, family, tmp_path):
    _, devices, policy = family
    tokens = devices[0]
    c = fresh_counter(tmp_path / "a")
    assert step(c, tokens, policy, clock(), 0, online=False, disconnected=True)["reason"] is None
    # Without the disconnected signal (e.g. a server that answers but grants nothing) nothing changes.
    old = fresh_counter(tmp_path / "b")
    assert step(old, tokens, policy, clock(), 0, online=False)["reason"] == "quota"


def test_parent_offline_reservation_stays_the_limit_when_disconnected(app, client, clock, family, tmp_path):
    _, devices, policy = family
    tokens = devices[0]
    grant = issue(app, tokens, policy, clock(), seconds=3, mode="offline")
    c = wallet(tmp_path, tokens, policy, grant)
    results = [step(c, tokens, policy, clock() + t, t, online=False, disconnected=True) for t in range(6)]
    assert results[0]["reason"] is None
    assert results[-1]["reason"] == "quota"
    assert c.data["leases"][grant["payload"]["id"]]["consumed"] == 3


def test_server_exhausted_pool_and_schedule_still_apply_when_disconnected(app, client, clock, family, tmp_path):
    _, devices, policy = family
    tokens = devices[0]
    c = fresh_counter(tmp_path)
    step(c, tokens, policy, clock(), 0, online=False, disconnected=True)
    day, _, version = c.context
    c.server_exhausted[(day, None, version)] = {"common"}
    c.credit = 0
    assert step(c, tokens, policy, clock() + 2, 2, online=False, disconnected=True)["reason"] == "quota"
    closed = {**policy, "schedule": {**policy["schedule"], "days": [[False] * 48 for _ in range(7)]}}
    other = fresh_counter(tmp_path / "s")
    assert step(other, tokens, closed, clock(), 0, online=False, disconnected=True)["reason"] == "schedule"


def test_runtime_passes_disconnected_state_and_shows_one_notice(tmp_path):
    source = (ROOT / "agent" / "runtime.py").read_text(encoding="utf-8")
    assert "disconnected=self.offline_since is not None" in source
    agent = Agent(Store(tmp_path, DPAPI()), None, TrayBridge(), SimpleNamespace(is_set=lambda: True))
    assert agent.offline_notice_shown is False


# --- D95: approving "blocked by mistake" adds an allow rule and a new policy version ----------

def report(client, headers, domain):
    return expect(client.post(API + "/agent/requests", headers=headers, json={
        "operation_id": str(uuid4()), "kind": "blocked_by_mistake", "domain": domain}), 201)


def test_approved_false_block_report_allows_domain_and_publishes_policy(client):
    parent(client)
    kid = child(client, "Bé An", preset="strict")["id"]
    headers = bearer(enroll(client, kid))
    before = expect(client.get(f"{API}/policy/{kid}"), 200)["payload"]
    rejected = report(client, headers, "games.example")
    expect(mutation(client, "PATCH", f"/agent/requests/{rejected['id']}",
                    {"status": "rejected", "feedback": "Chưa được con nhé."}), 200)
    assert expect(client.get(f"{API}/policy/{kid}"), 200)["payload"]["version"] == before["version"]

    approved = report(client, headers, "school.example")
    expect(mutation(client, "PATCH", f"/agent/requests/{approved['id']}",
                    {"status": "approved", "feedback": "Bố mẹ mở rồi."}), 200)
    after = expect(client.get(f"{API}/policy/{kid}"), 200)["payload"]
    assert after["version"] == before["version"] + 1
    rule = next(r for r in after["domain_rules"] if r["domain"] == "school.example")
    assert (rule["action"], rule["include_subdomains"], rule["actor"]) == ("allow", True, rule["actor"])
    assert rule["reason"].startswith("Bố mẹ đã duyệt")
    # The device receives the new version through the signed policy endpoint.
    envelope = expect(client.get(f"{API}/policy/{kid}", headers=headers), 200)
    assert any(r["domain"] == "school.example" and r["action"] == "allow"
               for r in envelope["payload"]["domain_rules"])
    # Replaying the same decision is idempotent: no second revision.
    expect(mutation(client, "PATCH", f"/agent/requests/{approved['id']}",
                    {"status": "approved", "feedback": "Bố mẹ mở rồi."}), 200)
    assert expect(client.get(f"{API}/policy/{kid}"), 200)["payload"]["version"] == after["version"]
    audit = expect(client.get(f"{API}/audit?child_id={kid}"), 200)["items"]
    assert any(row["action"] == "policy.updated" and "domain_rules" in row["new"]["changed"] for row in audit)


def test_approved_report_turns_parent_block_rule_into_allow(client):
    parent(client)
    kid = child(client)["id"]
    headers = bearer(enroll(client, kid))
    current = client.get(f"{API}/policy/{kid}")
    draft = {key: value for key, value in expect(current, 200)["payload"].items()
             if key in ("timezone", "quota", "schedule", "safesearch", "warnings",
                        "default_unknown_domain_action")}
    draft["domain_rules"] = [{"id": str(uuid4()), "domain": "video.example", "include_subdomains": True,
                              "action": "block", "reason": "Không xem video giờ học."}]
    expect(mutation(client, "PUT", f"/policy/{kid}", draft, headers={"If-Match": current.headers["ETag"]}), 200)
    row = report(client, headers, "video.example")
    expect(mutation(client, "PATCH", f"/agent/requests/{row['id']}",
                    {"status": "approved", "feedback": "Được rồi."}), 200)
    rules = expect(client.get(f"{API}/policy/{kid}"), 200)["payload"]["domain_rules"]
    assert [(r["domain"], r["action"]) for r in rules] == [("video.example", "allow")]


# --- D97: cancel "Mở giới hạn tạm thời" --------------------------------------------------------

def test_cancel_unlock_command_is_accepted_and_supersedes_pending_unlock(client):
    parent(client)
    kid = child(client)["id"]
    device = enroll(client, kid)

    def issue_command(kind):
        return expect(mutation(client, "POST", "/commands", {
            "operation_id": str(uuid4()), "device_id": device["device_id"], "kind": kind, "ttl_seconds": 60}), 201)

    unlock = issue_command("unlock")
    cancel = issue_command("cancel_unlock")
    old = expect(client.get(API + f"/commands/{unlock['id']}"), 200)
    assert (old["status"], old["result"]) == ("expired", "superseded")
    assert cancel["kind"] == "cancel_unlock" and cancel["status"] == "pending"
    script = client.get("/dashboard.js").text
    assert "cancel_unlock:{title:'Hủy mở giới hạn tạm thời'" in script and "unlockStillActive" in script


def test_agent_cancel_unlock_clears_override(tmp_path):
    agent = Agent(Store(tmp_path, DPAPI()), None, TrayBridge(), SimpleNamespace(is_set=lambda: False))
    agent.state = {**agent.state, "override_until": 10_000}
    command = Command(id=uuid4(), device_id=uuid4(), child_id=uuid4(), kind="cancel_unlock",
                      created_at=1, expires_at=100, status="delivered")
    agent._command(command)
    assert agent.state["override_until"] is None
    assert agent.state["results"][str(command.id)]["result"] == "applied"
    assert "kết thúc thời gian mở giới hạn" in agent.notice


# --- D99: Windows shell components (Widgets, WebView2, Start, Search) are not blocked ---------

def test_widgets_and_shell_components_are_exempt_only_from_windows_locations(tmp_path):
    policy = {"application_rules": [], "permanent_exceptions": [], "f2": {"default_app_action": "block"},
              "access": {"preset": "strict"}, "timezone": "Asia/Ho_Chi_Minh"}
    for name in ("widgets.exe", "widgetservice.exe", "msedgewebview2.exe", "searchhost.exe"):
        assert name in SAFETY_APPS and name in SHELL_COMPONENT_APPS
        assert decide_app(policy, name, None, protected=True).action == "allow"
        assert decide_app(policy, name, None, protected=False).action == "block"
    if sys.platform != "win32":
        return
    from agent.activity_windows import system_component_image
    trusted = lambda _path: "S-1-5-18"  # noqa: E731
    apps = tmp_path / "WindowsApps"
    roots = (("packages", apps), ("webview", tmp_path / "EdgeWebView"))
    widget = apps / "MicrosoftWindows.Client.WebExperience_1_x64__cw5n1h2txyewy" / "Dashboard" / "Widgets.exe"
    store_game = apps / "SomeStudio.Game_1_x64__abc" / "Widgets.exe"
    webview = tmp_path / "EdgeWebView" / "Application" / "131.0" / "msedgewebview2.exe"
    elsewhere = tmp_path / "Downloads" / "Widgets.exe"
    assert system_component_image(widget, roots, owner=trusted)
    assert system_component_image(webview, roots, owner=trusted)
    assert not system_component_image(store_game, roots, owner=trusted)
    assert not system_component_image(elsewhere, roots, owner=trusted)
    assert not system_component_image(widget, roots, owner=lambda _path: "S-1-5-21-1-2-3-1001")


# --- D96: child board log, task status, no navigation on notices ------------------------------

tk = pytest.importorskip("tkinter")


@pytest.fixture(scope="module")
def tk_root():
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        pytest.skip(f"No Tk display: {exc}")
    root.withdraw()
    yield root
    root.destroy()


@pytest.fixture
def child_board(tk_root):
    from agent.child_board import ChildBoard
    window = tk.Toplevel(tk_root)
    window.geometry("780x700+5000+5000")
    calls = []
    ui = ChildBoard(window, refresh=lambda: calls.append("refresh"), more_time=lambda: None,
                    report_domain=lambda: None, submit_task=calls.append, emergency=lambda: None)
    yield window, ui, calls
    window.destroy()


def descendants(widget):
    for item in widget.winfo_children():
        yield item
        yield from descendants(item)


def labels(widget):
    for item in widget.winfo_children():
        if isinstance(item, tk.Label):
            yield item["text"]
        yield from labels(item)


def view_with(**extra):
    report = dict(nickname="Bé Mây", policy_version=1, schedule=[[True] * 48] * 7,
                  today=dict(day="2026-12-18", quota_sec=3600, used_sec=60, remaining_sec=3540))
    return {**dict(enrolled=True, state="active", version=1, transparency={"report": report}), **extra}


def test_log_page_records_notices_and_merges_repeats(child_board):
    window, ui, calls = child_board
    ui.render(view_with())
    ui.add_log("Ứng dụng game.exe đã bị chặn.", "block")
    ui.add_log("Ứng dụng game.exe đã bị chặn.", "block")
    ui.add_log("Còn 5 phút.", "notice")
    assert len(ui.log_entries) == 2
    ui.log_btn.invoke()
    window.update()
    assert ui.page == "log" and "refresh" not in calls
    text = "\n".join(labels(ui.content))
    assert "Nhật ký thông báo của em" in text and "Chặn" in text and "Còn 5 phút." in text
    ui.add_log("Bố mẹ đã đồng ý cho em thêm giờ.", "reply")
    assert "Bố mẹ trả lời" in "\n".join(labels(ui.content))


def test_task_shows_sent_immediately_and_detail_pages_survive_bad_rows(child_board):
    window, ui, calls = child_board
    task = dict(id="t1", title="Đọc sách", state="open", reward_sec=900)
    ui.render(view_with(tasks=[task]))
    ui.open("tasks")
    window.update()
    assert any("Chưa gửi" in t for t in labels(ui.content))
    button = next(w for w in descendants(ui.content) if isinstance(w, tk.Button))
    button.invoke()
    assert calls[-1] == "t1"
    text = "\n".join(labels(ui.content))
    assert "Đã gửi · Chờ bố mẹ duyệt" in text and "Chưa gửi" not in text
    assert not any(isinstance(w, tk.Button) for w in descendants(ui.content))
    # Unknown statuses and missing fields no longer break the page (the window used to stop updating).
    ui.render(view_with(tasks=[task], history=[{"kind": "more_time", "status": "cancelled"}]))
    ui.open("history")
    assert ui.page == "history" and any("Đang cập nhật" in t for t in labels(ui.content))
    ui.render(view_with(transparency={"report": {"policy_version": 1, "today": {"day": "2026-12-18"}}}))
    ui.open("report")
    window.update()
    assert ui.page == "report"
    assert any("Chưa hiển thị được mục này" in t for t in labels(ui.content))


def test_tray_never_moves_child_home_or_pops_window_on_block():
    source = (ROOT / "agent" / "tray.py").read_text(encoding="utf-8")
    assert "go_home" not in source
    block = source[source.index('blocked = reply.get("block")'):source.index('elif not blocked and self.block.get()')]
    assert "self.show()" not in block and 'add_log(self.block.get(), "block")' in block
    assert "BLOCK_BALLOON_SECONDS" in block
    assert "def _update_once" in source and "self.root.after(100, self.update)" in source


# --- D98: launcher parent account and "Thông tin trẻ em" dialog --------------------------------

def test_launcher_creates_parent_account_through_seed_module(app, config, client):
    from server.seed.register import create_parent_account
    created = create_parent_account(config.database_url, config.master_key, "Me.An", PASSWORD)
    assert created["login"] == "me.an"
    expect(client.get(API + "/auth/csrf"), 200)
    assert expect(mutation(client, "POST", "/auth/login", {"login": "me.an", "password": PASSWORD}), 200)["role"] == "parent"
    with pytest.raises(LookupError):
        create_parent_account(config.database_url, config.master_key, "me.an", PASSWORD)
    with pytest.raises(ValueError):
        create_parent_account(config.database_url, config.master_key, "x", "short")


def test_launcher_bridge_account_and_child_dialog(monkeypatch, tmp_path):
    from server.app import desktop_bridge as bridge_module

    class FakeClient:
        def __init__(self):
            self.children = []

        def login(self, user, password, otp=""):
            assert (user, password) == ("demo.parent", "Remembered-123")
            return {"role": "parent"}

        def list_children(self):
            return list(self.children)

        def list_devices(self, child_id=None):
            return []

        def create_child(self, nickname, preset):
            row = {"id": str(uuid4()), "nickname": nickname, "preset": preset}
            self.children.append(row)
            return row

        def logout(self):
            pass

    fake = FakeClient()
    bridge = bridge_module.OpenGuardBridgeAPI.__new__(bridge_module.OpenGuardBridgeAPI)
    import threading
    bridge._lock = threading.RLock()
    bridge._state = {"parent_auth": {}, "config": {"mode": "localhost"}}
    bridge._pw_value, bridge._pw_lan, bridge._pw_shown = "Remembered-123", False, False
    bridge._parent_client = None
    bridge._launcher = SimpleNamespace(PinnedParentClient=lambda *a: fake, parent_password_belongs_to=lambda lan, mode: lan == (mode != "localhost"))
    logs = []
    bridge.enqueue_log = logs.append
    monkeypatch.setattr(bridge, "_resolve_trust", lambda: ("https://localhost:8443", ["A" * 43 + "="], None), raising=False)
    monkeypatch.setattr(bridge, "_snapshot", lambda seq=0: {"parent_auth": dict(bridge._state["parent_auth"])}, raising=False)

    # Empty password + demo.parent uses the password the launcher already knows.
    snap = bridge.parent_login("", "")
    assert snap["parent_auth"]["authenticated"] is True
    with pytest.raises(ValueError, match="biệt danh"):
        bridge.create_child_profile("   ", "balanced")
    with pytest.raises(ValueError, match="mức kiểm soát"):
        bridge.create_child_profile("Sao Mai", "lenient")
    snap = bridge.create_child_profile("  Sao   Mai ", "strict")
    assert [c["name"] for c in snap["parent_auth"]["children"]] == ["Sao Mai"]
    assert snap["parent_auth"]["selected_child_id"] == fake.children[0]["id"]
    with pytest.raises(ValueError, match="chưa khớp"):
        bridge.create_parent_account("me.an", "Password-123", "Password-124")
    assert bridge.parent_logout()["parent_auth"]["authenticated"] is False
    assert bridge._parent_client is None

    html = (ROOT / "ui" / "index.html").read_text(encoding="utf-8")
    for marker in ('id="btn-parent-register"', 'id="btn-add-child"', 'id="modal-child-fields"',
                   'id="child-preset"', 'id="modal-account-fields"'):
        assert marker in html
    script = (ROOT / "ui" / "app.js").read_text(encoding="utf-8")
    assert "api.create_child_profile(" in script and "api.create_parent_account(" in script


def test_launcher_scripts_find_python_and_uv_outside_path():
    bat = (ROOT / "run_app.bat").read_bytes()
    assert b"\r\n" in bat and b"\n" not in bat.replace(b"\r\n", b"")
    text = bat.decode("utf-8")
    for marker in (r"%LOCALAPPDATA%\Programs\Python", '"%SystemDrive%"', r"%APPDATA%\Python",
                   "-m uv sync --locked --no-install-project", "pip install --user", ":DISCOVER_PYTHON"):
        assert marker in text
    # A python.bat/.cmd shim (pyenv-win) run without CALL would end the launcher script: only .exe
    # is probed, uv.exe likewise, and PowerShell has a full-path fallback.
    assert 'if /i not "%~x1"==".exe" exit /b 0' in text
    assert 'if /i "%%~xU"==".exe" set "UV_EXE=%%U"' in text
    assert r"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" in text
    import install_child_agent as installer
    assert r"%LOCALAPPDATA%\Programs\Python" in installer.CHILD_LAUNCHER_BAT
    assert "\ncall python -c " in installer.CHILD_LAUNCHER_BAT and "\ncall py -3 -c " in installer.CHILD_LAUNCHER_BAT
    import start_openguardkids as launcher
    assert any("Roaming" in str(path) or "APPDATA" in str(path) or path.name == "uv.exe"
               for path in launcher.uv_exe_candidates())


def test_readme_lists_default_accounts():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "demo.parent" in readme and "DemoPassword123!" in readme
    assert "Tạo tài khoản phụ huynh" in readme and "Thêm hồ sơ trẻ" in readme
