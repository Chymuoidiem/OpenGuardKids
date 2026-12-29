"""Child desktop dashboard, using test profiles and no Windows service or activity sampling."""
from uuid import uuid4

import pytest

tk = pytest.importorskip("tkinter")

from agent.child_board import ChildBoard, periods, quota_display, scrollable
from conftest import API, bearer, child, enroll, expect, mutation, parent


def test_schedule_and_quota_display():
    assert periods([False] * 48) == "Không có khung giờ"
    assert periods([True] * 48) == "Cả ngày"
    assert periods([True, False] + [True] * 46) == "00:00–00:30, 01:00–24:00"
    today = dict(quota_sec=900, reward_sec=300, common_used_sec=600, used_sec=900, remaining_sec=600)
    view = dict(state="active", f1={"remaining": 598.2})
    assert quota_display(view, today) == ("00:09:59", 0.5, 1200, True)
    view["f1"]["time_uncertain"] = True
    assert quota_display(view, today) == ("00:10:00", 0.5, 1200, False)
    assert quota_display(dict(state="active", remaining_sec=501), today)[0] == "00:08:21"
    assert quota_display({}, {})[0] == "—"
    assert quota_display({}, dict(quota_sec=None, remaining_sec=None))[:3] == ("∞", 0, None)
    assert quota_display({}, dict(quota_sec=0, remaining_sec=0))[:3] == ("00:00:00", 1, 0)


def test_device_receives_same_child_summary_and_parent_response(client):
    parent(client)
    own = child(client, "Bé An")["id"]
    other = child(client, "Hồ sơ khác")["id"]
    headers = bearer(enroll(client, own))
    path = f"{API}/children/{own}"
    expect(client.get(f"{API}/children/{other}/transparency", headers=headers), 404)
    report = expect(client.get(path + "/transparency", headers=headers), 200)["report"]
    web = expect(client.get(f"{API}/reports/{own}"), 200)
    policy = expect(client.get(f"{API}/policy/{own}"), 200)["payload"]
    assert report["nickname"] == "Bé An"
    assert report["schedule"] == policy["schedule"]["days"]
    for field in ("today", "days", "weeks", "top_apps", "top_domains"):
        assert report[field] == web[field]
    assert [r["allowed"] for r in report["web_groups"]] == [r["allowed"] for r in web["allowed_categories_today"]]
    assert "devices" not in report
    request = expect(client.post(API + "/agent/requests", headers=headers,
                                 json={"operation_id": str(uuid4()), "kind": "more_time"}), 201)
    expect(mutation(client, "PATCH", f"/agent/requests/{request['id']}",
                    {"status": "approved", "feedback": "Con đọc sách nhé!"}), 200)
    response = expect(client.get(path + "/agent-requests", headers=headers), 200)["items"][0]
    assert response["status"] == "approved" and response["feedback"] == "Con đọc sách nhé!"
    assert expect(client.get(path + "/transparency", headers=headers), 200)["bonus_seconds_today"] == 900


@pytest.fixture(scope="module")
def tk_app():
    # Reuse one Tcl interpreter, with a separate window for each board.
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        if "display" not in str(exc).lower():
            raise
        pytest.skip("No Tk display")
    root.withdraw()
    try:
        yield root
    finally:
        root.destroy()


def test_time_warning_replaces_hidden_board_reminder(tk_app):
    from types import SimpleNamespace
    import sys
    if sys.platform != "win32":
        pytest.skip("Windows tray")
    from agent.tray import Tray

    tray = SimpleNamespace(root=tk_app)
    Tray.time_warning(tray, "Còn 5 phút.")
    first = tray._time_warning
    try:
        Tray.time_warning(tray, "Còn 1 phút.")
        tk_app.update_idletasks()
        assert not first.winfo_exists()
        assert tray._time_warning.winfo_viewable()
        assert "Còn 1 phút." in tray._time_warning.winfo_children()[0].cget("text")
    finally:
        tray._time_warning.destroy()


def test_wide_window_keeps_the_board_centred(tk_app):
    window = tk.Toplevel(tk_app)
    try:
        window.geometry("1000x300+5000+5000")
        frame = scrollable(window, max_width=600)
        tk.Label(frame, text="x").pack()
        window.update()
        canvas = frame.master
        item = canvas.find_all()[0]
        assert frame.winfo_width() == 600 and canvas.coords(item)[0] == (canvas.winfo_width() - 600) // 2
        assert canvas.xview() == (0.0, 1.0)
        window.geometry("500x300")
        window.update()
        assert frame.winfo_width() == canvas.winfo_width() and canvas.coords(item)[0] == 0
    finally:
        window.destroy()


@pytest.fixture
def board(tk_app):
    root = tk.Toplevel(tk_app)
    root.geometry("780x700+5000+5000")
    calls = []
    ui = ChildBoard(root, refresh=lambda: calls.append("refresh"), more_time=lambda: calls.append("time"),
                    report_domain=lambda: calls.append("domain"), submit_task=calls.append,
                    emergency=lambda: calls.append("help"), pair=lambda: calls.append("pair"))
    try:
        yield root, ui, calls
    finally:
        root.destroy()


def descendants(widget):
    for item in widget.winfo_children():
        yield item
        yield from descendants(item)


def test_child_board_uses_classic_star_and_purple_timer(board):
    _, ui, _ = board
    assert ui.greeting["bg"] == "#eee8ff"
    assert ui.actions[0]["bg"] == ui.pair["bg"] == "#603cb5"
    assert ui.ring.itemcget(ui.arc, "outline") == "#7554d5"
    assert ui.ring.itemcget(ui.clock, "fill") == "#5037ad"
    assert any(widget.itemcget(item, "fill") == "#ffda62"
               for widget in descendants(ui.frame) if isinstance(widget, tk.Canvas)
               for item in widget.find_all() if widget.type(item) == "polygon")


def test_board_navigation_and_updates(board):
    root, ui, calls = board
    ui.render({"enrolled": False})
    root.update()
    assert ui.pair.tile.winfo_ismapped()
    ui.actions[0].invoke()
    ui.pair.invoke()
    assert calls == ["pair"]
    report = dict(nickname="Bé Mây", policy_version=1, schedule=[[True] * 48] * 7,
                  today=dict(day="2026-12-16", quota_sec=3600, used_sec=1800, remaining_sec=1800))
    view = dict(enrolled=True, state="active", version=1, transparency={"report": report},
                tasks=[dict(id="task1", title="Đọc sách", state="open", reward_sec=900)])
    ui.render(view)
    root.update()
    assert not ui.pair.tile.winfo_ismapped()
    assert ui.greeting["text"] == "Xin chào, Bé Mây!"
    assert ui.ring.itemcget(ui.clock, "text") == "00:30:00"
    ui.actions[0].invoke()
    ui.actions[1].invoke()
    ui.actions[2].invoke()
    assert calls[-3:] == ["time", "domain", "refresh"]
    ui.render({**view, "server_offline": True, "history": [
        dict(kind="more_time", status="approved", feedback="Đồng ý")]})
    assert "lần trước" in ui.connection["text"]
    assert any("Đồng ý" in w["text"] for w in descendants(ui.content) if isinstance(w, tk.Label))
    ui.back.invoke()
    ui.actions[4].invoke()
    submit = next(w for w in descendants(ui.content) if isinstance(w, tk.Button))
    submit.invoke()
    assert calls[-1] == "task1"
    ui.render({**view, "tasks": [{**view["tasks"][0], "state": "submitted"}]})
    assert not any(isinstance(w, tk.Button) for w in descendants(ui.content))
    for page in ("rules", "report", "privacy"):
        ui.open(page)
        root.update()
        assert ui.content.winfo_ismapped() and not ui.home.winfo_ismapped()
        ui.back.invoke()
    assert ui.page == "home"


def test_actions_reflow_without_clipping(board):
    root, ui, _ = board
    ui.render({"enrolled": True, "version": 1, "state": "active"})
    for width, columns in ((780, 2), (420, 1), (1040, 3), (780, 2)):
        root.geometry(f"{width}x690")
        root.update()
        assert ui.columns == columns
        for button in ui.actions:
            assert button.winfo_ismapped()
            assert button.winfo_width() >= button.winfo_reqwidth() - 5
            assert button.winfo_height() >= button.winfo_reqheight()


def test_access_uses_profile_schedule_and_masks_technical_rules(client, clock):
    from datetime import datetime, timezone
    from agent.child_board import app_details, web_detail
    from test_policy_device_integration import draft
    from zoneinfo import ZoneInfo

    clock.value = int(datetime(2027, 1, 4, 8, 45, tzinfo=timezone.utc).timestamp())
    parent(client)
    kid = child(client, timezone="Asia/Ho_Chi_Minh")["id"]
    path = f"/policy/{kid}"
    previous = client.get(API + path)
    body = draft(expect(previous, 200)["payload"])
    body["access"] = {"category_windows": {"entertainment": {"start_slot": 32, "end_slot": 36}},
                      "category_actions": {"social": "block"}, "study": "shared_schedule"}
    body["group_budgets"] = [{"group_id": "games", "daily_limit_sec": 0},
                             {"group_id": "education", "daily_limit_sec": 1200}]
    body["application_rules"] = [
        {"id": str(uuid4()), "name": "game.exe", "action": "block", "reason": "Hẹn cuối tuần nhé!"},
        {"id": str(uuid4()), "name": "learn.exe", "action": "allow", "sha256": "d"*64, "group_id": "education"},
    ]
    body["domain_rules"] = [
        {"id": str(uuid4()), "domain": "test.example", "action": "block", "reason": "Trang đang bảo trì."},
        {"id": str(uuid4()), "domain": "study.example", "action": "allow", "include_subdomains": False},
    ]
    expect(mutation(client, "PUT", path, body, headers={"If-Match": previous.headers["etag"]}), 200)
    headers = bearer(enroll(client, kid))
    report = expect(client.get(f"{API}/children/{kid}/transparency", headers=headers), 200)["report"]
    change = next(row for row in report["changes"] if row["action"] == "policy.updated")
    assert set(change) == {"ts", "action", "version", "changed"}
    assert {"domain_rules", "application_rules", "group_budgets"} <= set(change["changed"])
    assert change["version"] == report["policy_version"]
    zone = ZoneInfo(report["timezone"])
    web = {row["category"]: row for row in report["web_groups"]}
    assert "16:00" in web_detail(web["entertainment"], zone)
    assert web["social"]["actor"] == "Bố mẹ"
    assert "hết thời gian" in web_detail(web["games"], zone)
    access = report["access"]
    assert "sha256" not in str(access) and "d"*64 not in str(report)
    assert {r["name"]: r["action"] for r in access["sites"]} == {"test.example": "block", "study.example": "allow"}
    assert any(r["reason"] == "Trang đang bảo trì." for r in access["sites"])
    lines = "\n".join(app_details(report))
    assert "20 phút giờ học riêng" in lines
    assert "Tùy phiên bản" in lines and "Hẹn cuối tuần nhé!" in lines
    assert "Trò chơi · Đã hết" in lines


def test_access_cards_and_details_follow_sync_state(board):
    root, ui, _ = board
    report = dict(policy_version=5, today=dict(day="2026-12-16", used_sec=0, remaining_sec=600, quota_sec=600),
                  schedule=[[True]*48]*7, web_groups=[
                      dict(name="giáo dục", allowed=True, state="allowed", remaining_sec=600, remaining_basis="study"),
                      dict(name="trò chơi", allowed=False, state="exhausted")],
                  access=dict(groups={}, paused=False, open=True, slot=21, default_block=False,
                              apps=[dict(name="draw.exe", action="allow")],
                              sites=[dict(name="play.example", action="block", subdomains=True, reason="Ngoài giờ chơi.")]))
    view = dict(enrolled=True, version=5, state="active", transparency=dict(report=report))
    ui.render(view)
    for width in (780, 420, 1040):
        root.geometry(f"{width}x720")
        root.update()
        yes, no = ui.web_names[True], ui.web_names[False]
        assert yes.winfo_ismapped() and no.winfo_ismapped()
        assert yes["text"] == "Giáo dục" and no["text"] == "Trò chơi"
        assert (no.winfo_rooty() > yes.winfo_rooty()) == (width == 420)
    ui.access_button.invoke()
    root.update()
    text = "\n".join(w["text"] for w in descendants(ui.content) if isinstance(w, tk.Label))
    assert all(s in text for s in ("10 phút giờ học riêng", "Đã hết thời gian", "draw.exe", "play.example", "Ngoài giờ chơi."))
    ui.render({**view, "server_offline": True})
    assert "lần trước" in ui.access_note["text"]
    ui.render({**view, "version": 6})
    assert not any("play.example" in w["text"] for w in descendants(ui.content) if isinstance(w, tk.Label))
    ui.back.invoke()
    root.update()
    assert not ui.web_cards.winfo_ismapped()
    ui.render(view)
    root.update()
    assert ui.web_cards.winfo_ismapped()


def test_large_display_rules_keep_tray_reply_within_limit():
    import json
    pytest.importorskip("win32pipe")
    from agent.ipc import MAX_MESSAGE, pack_reply

    rules = [dict(name="x"*240, reason="ệ"*160)] * 200
    access = dict(apps=rules, sites=rules)
    view = {"action": {"id": "example"}, "transparency": {"report": {"access": access}}}
    raw = pack_reply(view)
    result = json.loads(raw)
    assert len(raw) <= MAX_MESSAGE and result["action"] == view["action"]
    assert result["transparency"]["report"]["access"]["shortened"]
    assert len(access["apps"]) == 200 and "shortened" not in access


@pytest.mark.parametrize("saved", [False, True])
def test_child_pairing_and_resume_stay_in_windows(monkeypatch, saved, tk_app):
    """Drive the actual launcher callbacks without starting a browser, service or runner."""
    import time
    from tkinter import ttk, messagebox
    import start_openguardkids as launcher

    meta = {"origin": "https://localhost:8443", "pins": ["A"*43 + "="]}
    starts, opened, errors = [], [], []

    def start(self, *, code, on_event, **kwargs):
        starts.append(code)
        on_event({"event": "started", "data": {"running": True, "enrolled": True,
                  "device_id": "demo", "child_name": "Bé Mai", "online": True, "policy_version": 1}})

    def drive(root):
        try:
            root.geometry("820x650+5000+5000")
            root.update()
            if not saved:
                code = next(w for w in descendants(root) if isinstance(w, ttk.Entry) and int(w["width"]) == 18)
                code.insert(0, "ABCD2345")
                next(w for w in descendants(root) if isinstance(w, tk.Button) and "Ghép đôi hồ sơ thử" in w["text"]).invoke()
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline and not errors:
                root.update()
                if any(isinstance(w, tk.Label) and w.winfo_ismapped() and "Bé Mai" in w["text"]
                       for w in descendants(root)):
                    break
                time.sleep(.01)
            else:
                pytest.fail(f"Child board unavailable: {errors}")
            assert starts == ([""] if saved else ["ABCD2345"])
            assert not opened
        finally:
            root.destroy()

    monkeypatch.setattr(launcher, "infer_server_trust_defaults", lambda *a, **kw: meta)
    monkeypatch.setattr(launcher, "read_child_runner_profile", lambda _: dict(meta, device_id="demo") if saved else {})
    monkeypatch.setattr(launcher, "detect_lan_candidates_safe", lambda _: [])
    monkeypatch.setattr(launcher.ChildRunnerProcess, "start", start)
    monkeypatch.setattr(launcher.ChildRunnerProcess, "is_running", lambda self: bool(starts))
    monkeypatch.setattr(launcher.webbrowser, "open", opened.append)
    monkeypatch.setattr(messagebox, "showerror", lambda *a, **kw: errors.append(a))
    monkeypatch.setattr(tk.Toplevel, "mainloop", drive)
    monkeypatch.setattr(tk, "Tk", lambda: tk.Toplevel(tk_app))
    assert launcher.launch_gui("lan-child", demo_child=True, auto_open_browser=True) == 0


def test_long_task_and_request_history_keeps_control_messages():
    import json
    pytest.importorskip("win32pipe")
    from agent.ipc import MAX_MESSAGE, pack_reply

    tasks = [dict(id=str(uuid4()), title="ệ"*80, description="ệ"*400)] * 100
    history = [dict(domain="x"*240, feedback="ệ"*240)] * 50
    view = {"action": {"id": "keep"}, "tasks": tasks, "history": history, "f1": {"remaining": 12}}
    raw = pack_reply(view)
    result = json.loads(raw)
    assert len(raw) <= MAX_MESSAGE
    assert result["action"] == view["action"] and result["f1"] == view["f1"]
    assert result["tasks_shortened"] and result["tasks"] == tasks[:len(result["tasks"])]
    assert len(view["tasks"]) == 100 and "tasks_shortened" not in view


def test_child_report_and_changes_render_from_real_api(board, client, clock):
    root, ui, _ = board
    parent(client)
    scope = child(client)["id"]
    headers = bearer(enroll(client, scope))
    expect(mutation(client, "POST", f"/children/{scope}/tasks", {
        "operation_id": str(uuid4()), "title": "Đọc sách", "deadline": clock()+360, "reward_sec": 600}), 200)
    data = expect(client.get(f"{API}/children/{scope}/transparency", headers=headers), 200)
    ui.render(dict(enrolled=True, state="active", version=data["report"]["policy_version"], transparency=data))
    for page, expected in (("report", "Số lượt truy vấn DNS"), ("rules", "Bố mẹ giao nhiệm vụ")):
        ui.open(page)
        root.update()
        assert any(expected in w["text"] for w in descendants(ui.content) if isinstance(w, tk.Label))


def test_unpaired_view_discards_last_profile_and_messages(board):
    _, ui, _ = board
    view = dict(enrolled=True, version=1, state="active", history=[dict(kind="more_time", status="pending")],
                tasks=[dict(id="test", title="Đọc sách", reward_sec=60, state="open")],
                transparency=dict(report=dict(nickname="Bé An")))
    ui.render(view)
    ui.open("tasks")
    ui.feedback.set("Đã gửi")
    ui.render({**view, "enrolled": False})
    assert ui.page == "home" and "Bé An" not in ui.greeting["text"] and not ui.feedback.get()
    assert not any(key in ui.view for key in ("tasks", "transparency", "history"))
    ui.open("tasks")
    assert not any(isinstance(w, tk.Button) for w in descendants(ui.content))


def test_child_board_independent_christmas_toggle_persistence_snow_and_fallback(tk_app, tmp_path):
    """Verify Gói 1: header Christmas toggle outside ui.content, independent prefs, AA/palettes, snow cleanup, fallback."""
    import json
    from agent.child_board import PALETTES, load_child_ui_prefs

    launcher_cfg = tmp_path / ".ogk-launcher-config.json"
    launcher_cfg.write_text(json.dumps({"season": "default", "theme": "light"}), encoding="utf-8")
    prefs_file = tmp_path / "child_ui_prefs.json"
    missing_assets = tmp_path / "empty_assets"

    root = tk.Toplevel(tk_app)
    root.geometry("780x700+5000+5000")
    ui = ChildBoard(
        root,
        refresh=lambda: None,
        more_time=lambda: None,
        report_domain=lambda: None,
        submit_task=lambda _t: None,
        emergency=lambda: None,
        pair=lambda: None,
        prefs_path=prefs_file,
        asset_root=missing_assets,
    )
    try:
        root.update()
        # 1. Button exists on header, completely outside ui.content, always clickable even when unpaired
        assert ui.season_button.winfo_exists()
        assert ui.season_button not in list(descendants(ui.content))
        assert str(ui.season_button["state"]) == "normal"
        assert ui.season_button["text"] == "❄ Giáng sinh: Tắt"
        assert not ui.christmas
        assert not ui.snow_banner.winfo_ismapped()
        assert ui._snow_after_id is None

        # 2. Toggle ON -> Bright Snow-White + Pine Green & Crimson Red Christmas (Light Mode Only)
        ui.season_button.invoke()
        root.update()
        assert ui.christmas is True
        assert ui.season_button["text"] == "❄ Giáng sinh: Bật"
        assert str(ui.season_button["state"]) == "normal"
        assert not hasattr(ui, "theme_button")
        assert ui.child_theme == "light"
        assert ui.frame["bg"] == PALETTES["christmas"]["canvas"] == "#F9FBF9"
        assert ui.season_button["bg"] == "#C81E1E"
        assert ui.reload["bg"] == "#15803D"
        assert int(ui.reload["wraplength"]) == 0
        assert int(ui.season_button["wraplength"]) == 0
        assert ui.actions[0]["bg"] == "#C81E1E"
        assert ui.actions[1]["bg"] == "#15803D"
        assert ui.actions[2]["bg"] == "#FEE2E2"
        assert ui.actions[3]["bg"] == "#DCFCE7"
        assert ui.actions[4]["bg"] == "#166534"
        assert ui.actions[5]["bg"] == "#B91C1C"
        assert ui.ring.itemcget(ui.arc, "outline") == "#15803D"
        assert ui.ring.itemcget(ui.clock, "fill") == "#C81E1E"
        assert ui.snow_banner.winfo_ismapped()
        assert prefs_file.is_file()
        assert load_child_ui_prefs(prefs_file) == {"child_christmas": True, "child_theme": "light"}
        # Must NEVER overwrite root launcher config
        assert json.loads(launcher_cfg.read_text(encoding="utf-8"))["season"] == "default"

        # 3. Zero non-BMP emoji characters (> U+FFFF) in any Tk widget text (Windows Tcl/Tk 8.6 safety)
        for widget in descendants(ui.frame):
            if isinstance(widget, (tk.Button, tk.Label)):
                txt = str(widget.cget("text") or "")
                assert all(ord(ch) <= 0xFFFF for ch in txt), f"Non-BMP char in {txt!r}"

        # 4. Toggle OFF -> restores 100% original default palette & cancels snow cleanly (0% CPU)
        ui.season_button.invoke()
        root.update()
        assert ui.christmas is False
        assert ui.season_button["text"] == "❄ Giáng sinh: Tắt"
        assert ui.greeting["bg"] == "#eee8ff"
        assert ui.actions[0]["bg"] == "#603cb5"
        assert ui.ring.itemcget(ui.arc, "outline") == "#7554d5"
        assert ui.ring.itemcget(ui.clock, "fill") == "#5037ad"
        assert not ui.snow_banner.winfo_ismapped()
        assert ui._snow_after_id is None
        assert ui.snow_banner.find_withtag("snow") == ()
        assert load_child_ui_prefs(prefs_file)["child_christmas"] is False

        # 5. Turning Christmas ON then destroying cancels timer cleanly without TclError
        ui.season_button.invoke()
        root.update()
    finally:
        root.destroy()
    assert ui._snow_after_id is None

