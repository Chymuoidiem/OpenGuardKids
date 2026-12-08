from __future__ import annotations

import asyncio
import json
from pathlib import Path
import re
import sys
import time
from types import SimpleNamespace
from uuid import uuid4

import pytest

from server.app.desktop_bridge import (
    OpenGuardBridgeAPI,
    build_capabilities,
    normalize_child_snapshot,
)
from server.app.desktop_shell import (
    COALESCE_INTERVAL_MS,
    BaseBridgeAPI,
    _dwm_caption_colorref,
    apply_dwm_titlebar,
    load_ui_config,
    save_ui_config,
    web_background_hex,
)
from server.app.festive_sync import (
    FestiveAudioCoordinator,
    HANDOFF_GRACE_SEC,
    LEASE_TTL_SEC,
    resolve_safe_theme_file,
)


ROOT = Path(__file__).resolve().parents[1]


def test_ui_dashboard_and_audio_assets_and_privacy_sinks():
    for rel in (
        "ui/index.html",
        "ui/tokens.css",
        "ui/styles.css",
        "ui/components.js",
        "ui/festive.js",
        "ui/app.js",
        "dashboard/index.html",
        "dashboard/dashboard.js",
        "audio/themes/christmas/christmas-1.mp3",
        "audio/themes/christmas/christmas-2.mp3",
        "audio/themes/christmas/christmas-3.mp3",
        "audio/themes/classic/README.txt",
        "svg/desktop-festive-symbols.svg",
        "svg/web-icons-and-festive-symbols.svg",
    ):
        assert (ROOT / rel).is_file(), rel

    ui_html = (ROOT / "ui" / "index.html").read_text(encoding="utf-8")
    assert "fonts.googleapis.com" not in ui_html
    assert "fonts.gstatic.com" not in ui_html

    for sym in (
        "art-festive-tree",
        "art-festive-holly",
        "art-festive-baubles",
        "art-festive-bell",
        "art-festive-hat",
        "art-festive-stocking",
        "art-festive-flake",
        "art-text-merry-christmas",
        "art-text-happy-holidays",
        "art-text-winter-season",
        "art-text-best-wishes",
        "art-text-merry-stacked",
        "art-banner-holidays",
        "art-tag-frame",
    ):
        assert f'id="{sym}"' in ui_html, sym

    for js_path in (
        ROOT / "ui" / "components.js",
        ROOT / "ui" / "festive.js",
        ROOT / "ui" / "app.js",
        ROOT / "dashboard" / "dashboard.js",
    ):
        src = js_path.read_text(encoding="utf-8")
        assert not re.search(
            r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(|new Function",
            src,
        ), js_path


def test_festive_routes_playlist_traversal_and_lease_handoff(client, tmp_path):
    res = client.get("/festive-audio/playlist")
    assert res.status_code == 200
    body = res.json()
    assert body["themes"]["christmas"] == [
        "/festive-audio/themes/christmas/christmas-1.mp3",
        "/festive-audio/themes/christmas/christmas-2.mp3",
        "/festive-audio/themes/christmas/christmas-3.mp3",
    ]
    assert body["themes"]["classic"] == []

    mp3 = client.get("/festive-audio/themes/christmas/christmas-1.mp3")
    assert mp3.status_code == 200
    assert mp3.headers["content-type"].startswith("audio/mpeg")
    assert mp3.headers["x-content-type-options"] == "nosniff"
    assert len(mp3.content) > 1000

    for bad_path in (
        "/festive-audio/themes/christmas/..%2f..%2fpyproject.toml",
        "/festive-audio/themes/classic/README.txt",
        "/festive-audio/themes/unknown/christmas-1.mp3",
        "/festive-audio/themes/christmas/missing.mp3",
    ):
        assert client.get(bad_path).status_code == 404, bad_path

    # Switching season via Web POST /festive-audio/lease grants Web speaker lease.
    web_lease = client.post(
        "/festive-audio/lease",
        json={"client_id": "web-tab-1", "kind": "web", "action": "set_season", "season": "christmas", "want_play": True},
    )
    assert web_lease.status_code == 200
    wdata = web_lease.json()
    assert wdata["season"] == "christmas"
    assert wdata["season_seq"] == 1
    assert wdata["granted"] is True
    assert wdata["lease_owner"] == "web"
    assert wdata["track_url"] in body["themes"]["christmas"]

    # Desktop on same host must yield to Web while Web holds the lease.
    desk_lease = client.post(
        "/festive-audio/lease",
        json={"client_id": "desktop-1", "kind": "desktop", "action": "sync", "season_hint": "christmas", "want_play": True},
    )
    assert desk_lease.status_code == 200
    ddata = desk_lease.json()
    assert ddata["season"] == "christmas"
    assert ddata["granted"] is False
    assert ddata["lease_owner"] == "web"

    rel = client.post("/festive-audio/release", json={"client_id": "web-tab-1", "kind": "web"})
    assert rel.status_code == 200
    assert rel.json()["lease_owner"] is None

    # Watch endpoint returns immediately when since_ver < current state_ver.
    watch_res = client.post(
        "/festive-audio/watch",
        json={"since_ver": 0, "timeout_sec": 0.2, "kind": "desktop", "client_id": "desk-1"},
    )
    assert watch_res.status_code == 200
    assert watch_res.json()["season"] == "christmas"

    # SSE stream emits initial event: festive payload cleanly.
    with client.stream("GET", "/festive-audio/stream?client_id=web-tab-1&kind=web") as stream:
        assert stream.status_code == 200
        seen = []
        for line in stream.iter_lines():
            if line:
                seen.append(line)
            if line.startswith("data: "):
                break
        assert any(l == "event: festive" for l in seen)
        assert any('"season": "christmas"' in l for l in seen)


def test_festive_coordinator_clock_handoff_grace_and_hot_rescan(tmp_path):
    now = [100.0]
    christmas_dir = tmp_path / "christmas"
    christmas_dir.mkdir(parents=True)
    (christmas_dir / "christmas-1.mp3").write_bytes(b"ID3" + b"\x00" * 64)
    (christmas_dir / "christmas-2.mp3").write_bytes(b"ID3" + b"\x00" * 64)

    coord = FestiveAudioCoordinator(clock=lambda: now[0], themes_dir=tmp_path)
    try:
        # Desktop claims lease first when Web isn't active.
        d1 = coord.handle_lease(
            {"client_id": "desk-1", "kind": "desktop", "action": "set_season", "season": "christmas", "want_play": True},
            client_host="127.0.0.1",
        )
        assert d1["granted"] is True and d1["lease_owner"] == "desktop"

        # Web on same host initiates Web-priority handoff; Desktop sees yield_requested and releases.
        w_early = coord.handle_lease(
            {"client_id": "web-a", "kind": "web", "action": "sync", "want_play": True},
            client_host="127.0.0.1",
        )
        assert w_early["granted"] is False and w_early["handoff_target"] == "web"

        d_yield = coord.handle_lease(
            {"client_id": "desk-1", "kind": "desktop", "action": "sync", "want_play": True},
            client_host="127.0.0.1",
        )
        assert d_yield["granted"] is False and d_yield["yield_requested"] is True

        # Web immediately wins speaker lease cleanly once Desktop yields.
        w_ok = coord.handle_lease(
            {"client_id": "web-a", "kind": "web", "action": "sync", "want_play": True},
            client_host="127.0.0.1",
        )
        assert w_ok["granted"] is True and w_ok["lease_owner"] == "web"

        # Remote Web on LAN does NOT steal or conflict with same-host desktop after Web releases.
        coord.handle_release({"client_id": "web-a", "kind": "web"}, client_host="127.0.0.1")
        d_ok = coord.handle_lease(
            {"client_id": "desk-1", "kind": "desktop", "action": "sync", "want_play": True},
            client_host="127.0.0.1",
        )
        assert d_ok["granted"] is True and d_ok["lease_owner"] == "desktop"

        remote_web = coord.handle_lease(
            {"client_id": "web-lan", "kind": "web", "action": "sync", "want_play": True},
            client_host="192.168.1.99",
        )
        assert remote_web["granted"] is True

        # Waiter wakes cleanly on season change.
        ver_before = coord.state_ver()

        async def wait_and_trigger():
            task = asyncio.create_task(coord.wait_for_update_async(ver_before, timeout=2.0))
            await asyncio.sleep(0.02)
            coord.handle_lease(
                {"client_id": "desk-1", "kind": "desktop", "action": "set_season", "season": "default", "want_play": False},
                client_host="127.0.0.1",
            )
            return await task

        woke = asyncio.run(wait_and_trigger())
        assert woke is True

        # Lease expiration frees desktop owner.
        now[0] += LEASE_TTL_SEC + 1.0
        snap = coord.snapshot_for_client(kind="desktop", client_id="desk-1", client_host="127.0.0.1")
        assert snap["lease_owner"] is None

        assert resolve_safe_theme_file(tmp_path, "christmas", "../secret.mp3") is None
        assert resolve_safe_theme_file(tmp_path, "christmas", "christmas-1.mp3") is not None
    finally:
        coord.close()


def test_desktop_shell_dwm_config_and_coalesced_push(tmp_path, monkeypatch):
    assert web_background_hex("light", "default") == "#F4F3EF"
    assert web_background_hex("dark", "default") == "#000000"
    assert web_background_hex("light", "christmas") == "#F6F4EF"
    assert web_background_hex("dark", "christmas") == "#040605"

    assert _dwm_caption_colorref("light", "default") == 0x00EFF3F4
    assert _dwm_caption_colorref("dark", "default") == 0x001C1918
    assert _dwm_caption_colorref("light", "christmas") == 0x00EFF4F6
    assert _dwm_caption_colorref("dark", "christmas") == 0x00131C16

    cfg = save_ui_config(tmp_path, {"theme": "dark", "season": "christmas", "port": 99999, "mode": "bad"})
    assert cfg["theme"] == "dark"
    assert cfg["season"] == "christmas"
    assert cfg["port"] == 65535
    assert cfg["mode"] == "localhost"
    assert load_ui_config(tmp_path)["season"] == "christmas"

    # Mock DWM Win32 attribute calls.
    calls: list[tuple[int, int]] = []
    if sys.platform == "win32":
        import ctypes

        class FakeDwmapi:
            def DwmSetWindowAttribute(self, _hwnd, attr, val_ptr, _size):
                val = ctypes.cast(val_ptr, ctypes.POINTER(ctypes.c_uint)).contents.value
                calls.append((attr.value, val))
                return 0

        fake_win = SimpleNamespace(background_color="#000000", native=SimpleNamespace(Handle=12345))
        monkeypatch.setattr(ctypes.windll, "dwmapi", FakeDwmapi(), raising=False)
        assert apply_dwm_titlebar(fake_win, "dark", "christmas") is True
        assert fake_win.background_color == "#040605"
        assert (20, 1) in calls and (35, 0x00131C16) in calls

    # Test 55ms push coalescing.
    js_calls: list[str] = []

    class FakeWindow:
        background_color = "#FFFFFF"

        def evaluate_js(self, script):
            js_calls.append(script)

    api = BaseBridgeAPI(tmp_path)
    api.attach_window(FakeWindow())
    try:
        api.push_log("line 1")
        api.push_log("line 2")
        api.push_snapshot(seq=4)
        time.sleep((COALESCE_INTERVAL_MS / 1000.0) + 0.08)
        assert len(js_calls) == 1
        assert "line 1" in js_calls[0] and "line 2" in js_calls[0]
        assert '"seq": 4' in js_calls[0]
    finally:
        api.close_push()


def test_child_bundle_includes_desktop_ui_and_excludes_dashboard(tmp_path):
    import install_child_agent as installer

    dest = tmp_path / "child-bundle"
    installer.export_child_bundle(dest, origin="https://ogk-lab.local:8443", source_root=ROOT)
    for rel in (
        "server/app/festive_sync.py",
        "server/app/desktop_shell.py",
        "server/app/desktop_bridge.py",
        "ui/index.html",
        "ui/tokens.css",
        "ui/styles.css",
        "ui/components.js",
        "ui/festive.js",
        "ui/app.js",
    ):
        assert (dest / rel).is_file(), rel
    assert not (dest / "dashboard").exists()
    assert not (dest / "audio").exists()


def test_openguard_bridge_api_modes_actions_and_unlock(tmp_path, monkeypatch):
    import start_openguardkids as launcher

    fake_root = tmp_path / "ws"
    fake_root.mkdir()
    monkeypatch.setattr(launcher, "ROOT", fake_root)
    monkeypatch.setattr(launcher, "detect_lan_candidates_safe", lambda _r: [{"ip": "192.168.1.42", "adapter": "Wi-Fi"}])
    monkeypatch.setattr(launcher, "collect_system_status", lambda _r: {"venv_ready": True, "child_service_state": "Chưa cài đặt"})

    api = OpenGuardBridgeAPI(launcher, initial_mode="localhost", auto_open_browser=False)
    try:
        init = api.get_initial_state()
        for key in (
            "theme",
            "season",
            "mode",
            "child_locked",
            "server_running",
            "server_starting",
            "child_running",
            "child_profile_saved",
            "pytest_running",
            "config",
            "capabilities",
            "system_status",
            "lan_candidates",
            "effective_origin",
            "effective_pin",
            "child_web_url",
            "child_snapshot",
            "child_profile",
            "parent_auth",
            "logs",
        ):
            assert key in init, key
        assert init["capabilities"]["genre"] == "localhost"
        assert init["config"]["lan_host"] == "192.168.1.42"

        s1 = api.select_mode("lan-parent", seq=7)
        assert s1["seq"] == 7
        assert s1["mode"] == "lan-parent"
        assert s1["capabilities"]["needs_lan_host"] is True
        assert s1["effective_origin"] == "https://192.168.1.42:8443"

        s2 = api.update_settings({"port": 9443, "origin": "https://parent.local:9443"}, seq=8)
        assert s2["seq"] == 8
        assert s2["effective_origin"] == "https://parent.local:9443"

        # Normalize tasks/history correctly for ui/app.js.
        norm = normalize_child_snapshot({
            "enrolled": True,
            "online": True,
            "tasks": [{"id": "t1", "title": "Đọc sách", "state": "open", "reward_sec": 900}],
            "history": [{"kind": "more_time", "status": "approved", "feedback": "OK con"}],
        })
        assert norm["tasks"][0]["status"] == "open"
        assert norm["tasks"][0]["reward_minutes"] == 15
        assert "Xin thêm giờ" in norm["history"][0]["summary"]
        assert norm["history"][0]["status"] == "Đã duyệt"

        # All icon IDs referenced by build_capabilities exist in ui/components.js.
        comp_icons = set(re.findall(r"^  ([a-z_]+): \[", (ROOT / "ui" / "components.js").read_text(encoding="utf-8"), re.M))
        for m in ("localhost", "lan-parent", "lan-child"):
            for locked in (False, True):
                caps = build_capabilities(
                    m,
                    child_locked=locked,
                    server_running=True,
                    server_starting=False,
                    child_running=True,
                    child_profile_saved=True,
                    demo_child=True,
                )
                assert caps["primary_action"]["icon"] in comp_icons
                for act in caps["secondary_actions"]:
                    assert act["icon"] in comp_icons

        # Mock parent login + pairing code + child runner + unlock + close guard.
        class FakeParentClient:
            def __init__(self, origin, pins, ca):
                self.origin = origin

            def login(self, u, p, o=""):
                return {"role": "parent"}

            def list_children(self):
                return [{"id": str(uuid4()), "nickname": "Bé An"}]

            def list_devices(self, child_id=None):
                return [{"id": str(uuid4()), "status": "active", "current_policy_version": 3}]

            def create_pairing_code(self, cid):
                return {"code": "ABCD2345", "expires_at": "2026-12-08T20:00:00Z"}

        monkeypatch.setattr(launcher, "PinnedParentClient", FakeParentClient)
        pa_snap = api.parent_login("parent.one", "DemoPassword123!")
        assert pa_snap["parent_auth"]["authenticated"] is True
        assert pa_snap["parent_auth"]["children"][0]["name"] == "Bé An"

        with pytest.raises(ValueError):
            api.generate_pairing_code(pa_snap["parent_auth"]["children"][0]["id"], 15, False)
        code_snap = api.generate_pairing_code(pa_snap["parent_auth"]["children"][0]["id"], 15, True)
        assert code_snap["parent_auth"]["pairing_code"] == "ABCD2345"

        sent_cmds: list[dict] = []

        class FakeRunner:
            def __init__(self, _root):
                self.running = False

            def is_running(self):
                return self.running

            def start(self, *, origin, pins, ca_pem, code="", child_name="", on_event=None):
                self.running = True
                if on_event:
                    on_event({"event": "started", "data": {"enrolled": True, "online": True, "child_name": "Bé An"}})

            def send(self, payload):
                sent_cmds.append(payload)
                return True

            def stop(self):
                self.running = False

        monkeypatch.setattr(launcher, "ChildRunnerProcess", FakeRunner)
        paired = api.pair_child_demo("ABCD2345", False, True)
        assert paired["child_locked"] is True
        assert paired["child_snapshot"]["child_name"] == "Bé An"

        api.child_action("more_time")
        api.child_action("report_domain", {"domain": "khanacademy.org"})
        api.child_action("task_submit", {"task_id": "t1"})
        assert [c["cmd"] for c in sent_cmds] == ["more_time", "report_domain", "task_submit"]

        # Closing while locked cancels window close and opens Parent Unlock modal.
        eval_calls: list[str] = []
        destroyed: list[bool] = []
        api.attach_window(SimpleNamespace(background_color="#F4F3EF", evaluate_js=lambda js: eval_calls.append(js), destroy=lambda: destroyed.append(True)))
        assert api.handle_closing() is False
        assert any("__ogkOpenUnlockModal" in c for c in eval_calls)

        monkeypatch.setattr(launcher, "verify_parent_unlock", lambda **kw: (kw["password"] == "right", "Sai mật khẩu" if kw["password"] != "right" else ""))
        assert api.verify_unlock("parent", "wrong")["ok"] is False
        res_ok = api.verify_unlock("parent", "right", intent="unlock")
        assert res_ok["ok"] is True and res_ok["snapshot"]["child_locked"] is False

        res_close = api.verify_unlock("parent", "right", intent="close")
        assert res_close["ok"] is True
        time.sleep(0.2)
        assert destroyed == [True]
    finally:
        api.stop_services()
        api.close_push()


def test_launch_gui_uses_pywebview_edgechromium_and_storage_path(tmp_path, monkeypatch):
    import start_openguardkids as launcher
    import webview

    ui_dir = tmp_path / "ui"
    ui_dir.mkdir(parents=True)
    (ui_dir / "index.html").write_text("<html></html>", encoding="utf-8")
    monkeypatch.setattr(launcher, "ROOT", tmp_path)
    monkeypatch.setattr(launcher, "detect_lan_candidates_safe", lambda _r: [])
    monkeypatch.setattr(launcher, "collect_system_status", lambda _r: {})

    captured: dict = {}

    class FakeEvents:
        def __init__(self):
            self.shown = []
            self.closing = []

    class FakeEventList(list):
        def __iadd__(self, item):
            self.append(item)
            return self

    class FakeWin:
        def __init__(self):
            self.background_color = "#FFFFFF"
            self.events = SimpleNamespace(shown=FakeEventList(), closing=FakeEventList())

    fake_win = FakeWin()

    def fake_create_window(**kwargs):
        captured["window_kwargs"] = kwargs
        return fake_win

    def fake_start(**kwargs):
        captured["start_kwargs"] = kwargs
        for fn in fake_win.events.shown:
            fn()

    monkeypatch.setattr(webview, "create_window", fake_create_window)
    monkeypatch.setattr(webview, "start", fake_start)

    assert launcher.launch_gui("lan-parent", auto_open_browser=False) == 0
    assert captured["window_kwargs"]["width"] == 1120
    assert captured["window_kwargs"]["height"] == 760
    assert captured["window_kwargs"]["min_size"] == (920, 660)
    assert captured["start_kwargs"]["gui"] == "edgechromium"
    assert captured["start_kwargs"]["private_mode"] is False
    assert captured["start_kwargs"]["storage_path"] == str((tmp_path / ".ogk-webview-cache").resolve())
    assert len(fake_win.events.closing) == 1


def test_all_js_bridge_methods_and_festive_sync_over_pinned_tls(app, tmp_path, monkeypatch):
    import socket
    import ssl
    from threading import Thread
    import trustme
    import uvicorn
    import start_openguardkids as launcher
    from agent.transport import spki_pin
    from server.app.serve import tls_config

    fake_root = tmp_path / "ws"
    fake_root.mkdir()
    monkeypatch.setattr(launcher, "ROOT", fake_root)
    monkeypatch.setattr(launcher, "detect_lan_candidates_safe", lambda _r: [])
    monkeypatch.setattr(launcher, "collect_system_status", lambda _r: {})

    api = OpenGuardBridgeAPI(launcher, initial_mode="localhost", auto_open_browser=False)
    try:
        # 1. Every api.<method> invoked by ui/app.js or ui/festive.js must exist and be callable.
        referenced: set[str] = set()
        for rel in ("ui/app.js", "ui/festive.js"):
            src = (ROOT / rel).read_text(encoding="utf-8")
            for name in re.findall(r"\bapi\.([A-Za-z_][A-Za-z0-9_]*)\b", src):
                if name != "apply":
                    referenced.add(name)
        assert "watch_festive_audio" in referenced and "sync_festive_audio" in referenced
        for method_name in sorted(referenced):
            assert callable(getattr(api, method_name, None)), f"Missing BridgeAPI method: {method_name}"

        # 2. Offline watch + sync (closing unused port) returns standalone payload cleanly without AttributeError.
        with socket.socket() as unused:
            unused.bind(("127.0.0.1", 0))
            dead_port = unused.getsockname()[1]
        api.update_settings({"origin": f"https://localhost:{dead_port}", "port": dead_port})
        offline_watch = api.watch_festive_audio(0, 1.0)
        assert offline_watch["ok"] is True and offline_watch["standalone"] is True
        offline_sync = api.sync_festive_audio({"action": "sync", "want_play": False})
        assert offline_sync["ok"] is True and offline_sync["standalone"] is True

        # 3. Real HTTPS + SPKI pinning against local FastAPI server.
        ca = trustme.CA()
        leaf = ca.issue_cert("localhost", "127.0.0.1")
        ca_pem = tmp_path / "ca.pem"
        cert_pem = tmp_path / "cert.pem"
        key_pem = tmp_path / "key.pem"
        ca.cert_pem.write_to_path(ca_pem)
        leaf.cert_chain_pems[0].write_to_path(cert_pem)
        leaf.private_key_pem.write_to_path(key_pem)
        pin = spki_pin(ssl.PEM_cert_to_DER_cert(cert_pem.read_text(encoding="utf-8")))

        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            _, port = listener.getsockname()
            server = uvicorn.Server(tls_config(app, "127.0.0.1", port, cert_pem, key_pem))
            worker = Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
            worker.start()
            try:
                deadline = time.monotonic() + 8
                while not server.started and worker.is_alive() and time.monotonic() < deadline:
                    time.sleep(0.02)
                assert server.started

                with api._lock:
                    api._state["server_proc"] = SimpleNamespace(poll=lambda: None)
                    api._state["server_origin"] = f"https://localhost:{port}"
                    api._state["server_pins"] = [pin]
                    api._state["server_ca"] = ca_pem
                    api._state["_festive_last_fail"] = 0.0
                    api._apply_resolved_trust_locked()

                synced = api.sync_festive_audio({"action": "set_season", "season": "christmas", "want_play": True})
                assert synced["ok"] is True and synced["server_online"] is True
                assert synced["season"] == "christmas"

                watched = api.watch_festive_audio(0, 1.0)
                assert watched["ok"] is True and watched["server_online"] is True
                assert watched["season"] == "christmas"
            finally:
                server.should_exit = True
                worker.join(timeout=8)
                assert not worker.is_alive()
    finally:
        with api._lock:
            api._state["server_proc"] = None
        api.stop_services()
        api.close_push()
