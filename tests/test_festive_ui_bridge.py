"""Tests for pure-Python festive UI assets, /festive-audio/* routes, desktop shell, and BridgeAPI."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import re
import socket
import ssl
import sys
import threading
import time
import types
from types import SimpleNamespace

import pytest
import trustme

import install_child_agent as installer
from agent.transport import spki_pin
from server.app import desktop_bridge, desktop_shell, festive_sync, main as server_main
from server.app.desktop_bridge import (
    OpenGuardBridgeAPI,
    build_capabilities,
    create_desktop_bridge,
    normalize_child_snapshot,
    normalize_parent_children,
    normalize_parent_devices,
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
    DEFAULT_AUDIO_THEMES_DIR,
    FestiveAudioCoordinator,
    HANDOFF_GRACE_SEC,
    _post_local_festive_https,
    _spki_pin_sha256_b64,
    resolve_safe_theme_file,
)
import start_openguardkids as launcher
from tests.test_windows_agent import tls_server

ROOT = Path(__file__).resolve().parents[1]

EXPECTED_UI_FILES = (
    "index.html",
    "tokens.css",
    "styles.css",
    "components.js",
    "festive.js",
    "app.js",
)
EXPECTED_API_METHODS = {
    "get_initial_state",
    "set_theme",
    "set_season",
    "select_mode",
    "update_settings",
    "start_mode",
    "stop_services",
    "restart_server",
    "open_web_url",
    "open_child_installer_subprocess",
    "pair_child_demo",
    "child_action",
    "parent_login",
    "generate_pairing_code",
    "list_parent_devices",
    "verify_unlock",
    "export_child_zip",
    "run_pytest",
    "pick_ca_file",
    "get_firewall_command",
    "copy_text",
    "clear_logs",
    "sync_festive_audio",
    "watch_festive_audio",
}
HTML_SINK_RE = re.compile(
    r"\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write|new\s+Function)\b|\beval\s*\("
)


def _parse_icon_names() -> set[str]:
    text = (ROOT / "ui" / "components.js").read_text(encoding="utf-8")
    match = re.search(r"const ICON_PATHS\s*=\s*\{(.*?)\n\};", text, re.S)
    assert match is not None
    icons: set[str] = set()
    for quoted, bare in re.findall(r'^\s*(?:"([a-z0-9-]+)"|([a-z0-9-]+))\s*:', match.group(1), re.M):
        icons.add(quoted or bare)
    return icons


def test_static_assets_offline_csp_and_zero_html_sinks(client):
    for name in EXPECTED_UI_FILES:
        assert (ROOT / "ui" / name).is_file(), name
    for name in ("index.html", "dashboard.js"):
        assert (ROOT / "dashboard" / name).is_file(), name
    for idx in (1, 2, 3):
        p = ROOT / "audio" / "themes" / "christmas" / f"christmas-{idx}.mp3"
        assert p.is_file() and p.stat().st_size > 1000, p
    assert (ROOT / "audio" / "themes" / "classic" / "README.txt").is_file()
    assert (ROOT / "svg" / "desktop-festive-symbols.svg").is_file()
    assert (ROOT / "svg" / "web-icons-and-festive-symbols.svg").is_file()

    ui_html = (ROOT / "ui" / "index.html").read_text(encoding="utf-8")
    assert "fonts.googleapis.com" not in ui_html
    assert "fonts.gstatic.com" not in ui_html

    for folder, names in (
        (ROOT / "ui", EXPECTED_UI_FILES),
        (ROOT / "dashboard", ("index.html", "dashboard.js")),
    ):
        for name in names:
            content = (folder / name).read_text(encoding="utf-8")
            assert not HTML_SINK_RE.search(content), f"Found unsafe sink in {folder.name}/{name}"

    csp = server_main.DASHBOARD_CSP
    assert "default-src 'none'" in csp
    assert "connect-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    resp = client.get("/")
    assert resp.status_code == 200
    assert resp.headers["content-security-policy"] == csp


def test_festive_sync_defaults_and_spki_pin_uses_agent_transport():
    assert DEFAULT_AUDIO_THEMES_DIR == ROOT / "audio" / "themes"
    ca = trustme.CA()
    cert = ca.issue_cert("localhost")
    pem = cert.cert_chain_pems[0].bytes().decode("ascii")
    der = ssl.PEM_cert_to_DER_cert(pem)
    assert _spki_pin_sha256_b64(der) == spki_pin(der)


def test_festive_routes_playlist_traversal_watch_and_sse(client, app):
    schema_paths = app.openapi()["paths"]
    for p in (
        "/festive-audio/playlist",
        "/festive-audio/themes/{theme}/{filename}",
        "/festive-audio/lease",
        "/festive-audio/release",
        "/festive-audio/watch",
        "/festive-audio/stream",
    ):
        assert p not in schema_paths

    pl = client.get("/festive-audio/playlist")
    assert pl.status_code == 200
    assert pl.headers["x-content-type-options"] == "nosniff"
    body = pl.json()
    assert body["ok"] is True
    assert len(body["themes"]["christmas"]) == 3

    mp3 = client.get("/festive-audio/themes/christmas/christmas-1.mp3")
    assert mp3.status_code == 200
    assert mp3.headers["content-type"] == "audio/mpeg"
    assert mp3.headers["x-content-type-options"] == "nosniff"

    # Path traversal and disallowed files must return 404
    for bad_path in (
        "/festive-audio/themes/classic/README.txt",
        "/festive-audio/themes/christmas/..%5C..%5Cpyproject.toml",
        "/festive-audio/themes/christmas/.hidden.mp3",
        "/festive-audio/themes/bad%0atheme/christmas-1.mp3",
        "/festive-audio/themes/christmas/missing.mp3",
    ):
        res = client.get(bad_path)
        assert res.status_code == 404, bad_path

    assert resolve_safe_theme_file(DEFAULT_AUDIO_THEMES_DIR, "../secret", "a.mp3") is None
    assert resolve_safe_theme_file(DEFAULT_AUDIO_THEMES_DIR, "christmas", "../christmas-1.mp3") is None
    assert resolve_safe_theme_file(DEFAULT_AUDIO_THEMES_DIR, "christmas", "a\x00.mp3") is None

    # Lease / handoff / release / season sync
    r1 = client.post(
        "/festive-audio/lease",
        json={"kind": "desktop", "client_id": "desktop-ui", "action": "set_season", "season": "christmas"},
    )
    assert r1.status_code == 200
    assert r1.headers["x-content-type-options"] == "nosniff"
    d1 = r1.json()
    assert d1["season"] == "christmas"
    assert d1["granted"] is True
    assert d1["lease_owner"] == "desktop"
    seq1 = d1["season_seq"]

    # Web requests same-host lease -> triggers desktop yield request
    w1 = client.post(
        "/festive-audio/lease",
        json={"kind": "web", "client_id": "tab-1", "action": "sync", "season_hint": "christmas"},
    ).json()
    assert w1["granted"] is False
    assert w1["handoff_target"] == "web"

    d2 = client.post(
        "/festive-audio/watch",
        json={"kind": "desktop", "client_id": "desktop-ui", "since_ver": 0, "timeout_sec": 0.4},
    ).json()
    assert d2["yield_requested"] is True

    rel = client.post(
        "/festive-audio/release",
        json={"kind": "desktop", "client_id": "desktop-ui"},
    )
    assert rel.status_code == 200
    assert rel.headers["x-content-type-options"] == "nosniff"

    w2 = client.post(
        "/festive-audio/lease",
        json={"kind": "web", "client_id": "tab-1", "action": "sync"},
    ).json()
    assert w2["granted"] is True
    assert w2["lease_owner"] == "web"
    assert w2["season_seq"] == seq1

    # SSE stream emits event: festive and exits cleanly on shutdown event
    app.state.shutdown = asyncio.Event()

    async def _read_sse():
        chunks = []
        async with asyncio.timeout(3):
            with client.stream("GET", "/festive-audio/stream?client_id=tab-1") as stream:
                assert stream.headers["content-type"].startswith("text/event-stream")
                assert stream.headers["x-content-type-options"] == "nosniff"
                for line in stream.iter_lines():
                    chunks.append(line)
                    if line.startswith("data: "):
                        app.state.shutdown.set()
                        break
        return chunks

    lines = asyncio.run(_read_sse())
    assert any(line == "event: festive" for line in lines)
    data_line = next(line for line in lines if line.startswith("data: "))
    parsed = json.loads(data_line.removeprefix("data: "))
    assert parsed["season"] == "christmas"
    assert parsed["granted"] is True
    app.state.shutdown = None


def test_coordinator_handoff_grace_and_remote_host_independence():
    now = [100.0]
    coord = FestiveAudioCoordinator(clock=lambda: now[0], themes_dir=DEFAULT_AUDIO_THEMES_DIR)
    try:
        # Desktop sets season and acquires lease
        d1 = coord.handle_lease(
            {"kind": "desktop", "client_id": "desktop-ui", "action": "set_season", "season": "christmas"},
            client_host="127.0.0.1",
        )
        assert d1["granted"] is True

        # Remote host web client gets independent playback
        remote = coord.handle_lease(
            {"kind": "web", "client_id": "remote-1", "action": "sync"},
            client_host="192.0.2.55",
        )
        assert remote["same_host"] is False
        assert remote["granted"] is True

        # Same-host web client takes over after HANDOFF_GRACE_SEC
        w1 = coord.handle_lease(
            {"kind": "web", "client_id": "local-1", "action": "sync"},
            client_host="127.0.0.1",
        )
        assert w1["granted"] is False
        assert w1["handoff_target"] == "web"

        now[0] += HANDOFF_GRACE_SEC + 0.05
        w2 = coord.handle_lease(
            {"kind": "web", "client_id": "local-1", "action": "sync"},
            client_host="127.0.0.1",
        )
        assert w2["granted"] is True
        assert w2["lease_owner"] == "web"

        # Bidirectional season flip from web increments season_seq
        w3 = coord.handle_lease(
            {"kind": "web", "client_id": "local-1", "action": "set_season", "season": "default"},
            client_host="127.0.0.1",
        )
        assert w3["season"] == "default"
        assert w3["season_seq"] > d1["season_seq"]
    finally:
        coord.close()


def test_desktop_shell_palettes_dwm_config_and_coalesced_push(tmp_path, monkeypatch):
    assert COALESCE_INTERVAL_MS == 55
    assert web_background_hex("light", "default") == "#F4F3EF"
    assert web_background_hex("dark", "default") == "#000000"
    assert web_background_hex("light", "christmas") == "#F6F4EF"
    assert web_background_hex("dark", "christmas") == "#040605"
    assert _dwm_caption_colorref("light", "default") == 0x00EFF3F4
    assert _dwm_caption_colorref("dark", "default") == 0x001C1918
    assert _dwm_caption_colorref("light", "christmas") == 0x00EFF4F6
    assert _dwm_caption_colorref("dark", "christmas") == 0x00131C16

    # Atomic config normalization strips unknown secrets and clamps numeric fields
    cfg = save_ui_config(
        tmp_path,
        {
            "mode": "invalid-mode",
            "theme": "dark",
            "season": "christmas",
            "port": 99999,
            "ready_timeout": 1,
            "expires_minutes": 500,
            "pytest_scope": "weird",
            "secret_token": "should-not-persist",
        },
    )
    loaded = load_ui_config(tmp_path)
    assert loaded == cfg
    assert loaded["mode"] == "localhost"
    assert loaded["theme"] == "dark"
    assert loaded["season"] == "christmas"
    assert loaded["port"] == 65535
    assert loaded["ready_timeout"] == 15
    assert loaded["expires_minutes"] == 120
    assert loaded["pytest_scope"] == "quick"
    raw_json = json.loads((tmp_path / ".ogk-launcher-config.json").read_text(encoding="utf-8"))
    assert "secret_token" not in raw_json

    # DWM fallback from attr 20 to attr 19 + attr 35
    if sys.platform == "win32":
        calls = []

        def fake_dwm(hwnd, attr, ptr, size):
            calls.append(attr.value)
            return -1 if attr.value == 20 else 0

        fake_dwmapi = SimpleNamespace(DwmSetWindowAttribute=fake_dwm)
        monkeypatch.setattr(desktop_shell.ctypes, "windll", SimpleNamespace(dwmapi=fake_dwmapi))
        monkeypatch.setattr(desktop_shell, "_resolve_win32_hwnd", lambda _w: 12345)
        assert apply_dwm_titlebar(object(), "dark", "christmas") is True
        assert calls == [20, 19, 35]

    # BaseBridgeAPI 55ms coalescing + _resolve_festive_connection in watch_festive_audio
    js_calls: list[str] = []
    done = threading.Event()

    class FakeWin:
        def evaluate_js(self, code: str):
            js_calls.append(code)
            done.set()

    api = BaseBridgeAPI(tmp_path)
    api._state["window"] = FakeWin()
    api.enqueue_log("line-1")
    api.enqueue_log("line-2")
    api.enqueue_patch({"snapshot": {"mode": "localhost"}})
    assert done.wait(timeout=1.0)
    assert len(js_calls) == 1
    assert "__ogkPush" in js_calls[0]
    assert "line-1" in js_calls[0] and "line-2" in js_calls[0]
    api.stop_pusher()

    called = {"resolve": 0}

    def fake_resolve():
        called["resolve"] += 1
        return ("https://127.0.0.1:9", [], None)

    monkeypatch.setattr(api, "_resolve_festive_connection", fake_resolve)
    res = api.watch_festive_audio(since_ver=0, timeout_sec=0.5)
    assert called["resolve"] == 1
    assert res["server_online"] is False


def test_export_child_bundle_copies_ui_and_excludes_sensitive_dirs(tmp_path):
    ca = trustme.CA()
    cert = ca.issue_cert("ogk-lab.local")
    ca_file = tmp_path / "ca.pem"
    cert_file = tmp_path / "cert.pem"
    ca.cert_pem.write_to_path(ca_file)
    cert.cert_chain_pems[0].write_to_path(cert_file)

    dest = tmp_path / "bundle"
    installer.export_child_bundle(
        dest,
        origin="https://ogk-lab.local:8443",
        ca_pem=ca_file,
        cert_pem=cert_file,
        source_root=ROOT,
    )
    for name in EXPECTED_UI_FILES:
        assert (dest / "ui" / name).is_file(), name
    for forbidden in ("dashboard", "audio", "tests", "lab.key", "demo-master.key", "demo.sqlite3"):
        assert not (dest / forbidden).exists(), forbidden


def test_bridge_api_contract_icons_normalization_and_close_guard(tmp_path, monkeypatch):
    # Verify UI calls exactly 24 api.* methods and OpenGuardBridgeAPI implements all of them
    ui_js = (ROOT / "ui" / "app.js").read_text(encoding="utf-8") + "\n" + (
        ROOT / "ui" / "festive.js"
    ).read_text(encoding="utf-8")
    used_methods = set(re.findall(r"\bapi\.([a-zA-Z0-9_]+)\s*\(", ui_js))
    assert used_methods == EXPECTED_API_METHODS
    for method in EXPECTED_API_METHODS:
        assert callable(getattr(OpenGuardBridgeAPI, method, None)), f"Missing {method}"

    # Every icon in build_capabilities must exist in ui/components.js
    valid_icons = _parse_icon_names()
    assert "lock" in valid_icons and "key" not in valid_icons
    for mode in ("localhost", "lan-parent", "lan-child"):
        for locked in (False, True):
            for running in (False, True):
                for saved in (False, True):
                    caps = build_capabilities(
                        mode,
                        child_locked=locked,
                        server_running=running,
                        server_starting=False,
                        child_running=running,
                        child_profile_saved=saved,
                    )
                    assert caps["primary_action"]["icon"] in valid_icons
                    for sec in caps["secondary_actions"]:
                        assert sec["icon"] in valid_icons

    # Normalization helpers
    cs = normalize_child_snapshot(
        {
            "tasks": [{"id": "t1", "title": "Đọc sách", "state": "open", "reward_sec": 600}],
            "history": [{"kind": "more_time", "status": "pending", "feedback": "Chờ mẹ"}],
        }
    )
    assert cs["tasks"][0]["status"] == "open"
    assert cs["tasks"][0]["reward_minutes"] == 10
    assert "Xin thêm giờ" in cs["history"][0]["summary"]
    assert cs["history"][0]["status"] == "Đang chờ duyệt"

    children = normalize_parent_children([{"id": "c1", "nickname": "Bé An"}])
    assert children[0]["name"] == "Bé An"
    devices = normalize_parent_devices([{"id": "12345678-abcd", "name": "PC-1", "applied_version": 4}])
    assert devices[0]["device_name"] == "PC-1"
    assert devices[0]["current_policy_version"] == 4

    # Bridge method return shapes and close guard
    eval_calls: list[str] = []

    class FakeWindow:
        def evaluate_js(self, script: str):
            eval_calls.append(script)

        def destroy(self):
            eval_calls.append("DESTROY")

    monkeypatch.setattr(launcher, "detect_lan_candidates_safe", lambda _root=ROOT: [])
    monkeypatch.setattr(launcher, "collect_system_status", lambda _root=ROOT: {"venv_ready": True})
    monkeypatch.setattr(launcher, "verify_parent_unlock", lambda **_kw: (False, "Sai mật khẩu"))
    monkeypatch.setattr(desktop_bridge, "copy_text_win32", lambda _txt: True)

    bridge = create_desktop_bridge(tmp_path, launcher_module=launcher)
    bridge._state["window"] = FakeWindow()
    assert bridge.select_mode("lan-parent", seq=7)["seq"] == 7
    assert bridge.update_settings({"port": 9443}, seq=9)["seq"] == 9
    assert bridge.stop_services(seq=11)["seq"] == 11
    assert "9443" in bridge.get_firewall_command()
    assert bridge.copy_text("hello", "test")["ok"] is True

    bad_unlock = bridge.verify_unlock("u", "wrong", "", "unlock")
    assert bad_unlock["ok"] is False and "Sai mật khẩu" in bad_unlock["message"]

    bridge._state["child_locked"] = True
    assert bridge.handle_closing() is False
    assert any('__ogkOpenUnlockModal("close")' in c for c in eval_calls)

    bridge._state["child_locked"] = False
    assert bridge.handle_closing() is True


def test_launch_gui_wires_webview_edgechromium_without_private_mode(tmp_path, monkeypatch):
    recorded: dict[str, object] = {}

    class EventSlot:
        def __init__(self):
            self.handlers = []

        def __iadd__(self, fn):
            self.handlers.append(fn)
            return self

    class FakeWindow:
        def __init__(self):
            self.events = SimpleNamespace(shown=EventSlot(), closing=EventSlot(), closed=EventSlot())

    fake_win = FakeWindow()
    fake_webview = types.SimpleNamespace(
        create_window=lambda **kw: (recorded.update({"create": kw}) or fake_win),
        start=lambda **kw: recorded.update({"start": kw}),
    )
    monkeypatch.setitem(sys.modules, "webview", fake_webview)
    monkeypatch.setattr(launcher, "ROOT", tmp_path)
    monkeypatch.setattr(launcher, "detect_lan_candidates_safe", lambda _root=tmp_path: [])
    monkeypatch.setattr(launcher, "collect_system_status", lambda _root=tmp_path: {})

    assert launcher.launch_gui("localhost", auto_open_browser=False) == 0
    create_kw = recorded["create"]
    start_kw = recorded["start"]
    assert create_kw["width"] == 1120
    assert create_kw["height"] == 760
    assert create_kw["min_size"] == (920, 660)
    assert start_kw["gui"] == "edgechromium"
    assert start_kw["private_mode"] is False
    assert str(start_kw["storage_path"]).endswith(".ogk-webview-cache")
    assert len(fake_win.events.shown.handlers) == 1
    assert len(fake_win.events.closing.handlers) == 1
    assert len(fake_win.events.closed.handlers) == 1


def test_bridge_festive_sync_and_watch_over_real_https_spki_pin(app, tmp_path, monkeypatch):
    with tls_server(app, tmp_path) as (origin, pin, ca_path):
        # Fast mismatch rejection on wrong SPKI pin
        with pytest.raises(ssl.SSLCertVerificationError):
            _post_local_festive_https(
                origin,
                ["A" * 43 + "="],
                ca_path,
                "/festive-audio/lease",
                {"kind": "desktop", "client_id": "desktop-ui", "action": "sync"},
                timeout=1.5,
            )

        monkeypatch.setattr(launcher, "detect_lan_candidates_safe", lambda _root=ROOT: [])
        monkeypatch.setattr(launcher, "collect_system_status", lambda _root=ROOT: {})
        bridge = create_desktop_bridge(tmp_path, launcher_module=launcher)
        bridge._server_info = {"origin": origin, "pin": pin, "ca_pem": str(ca_path)}
        bridge._state["server_running"] = True
        try:
            synced = bridge.sync_festive_audio(
                {"action": "set_season", "season": "christmas", "want_play": True}
            )
            assert synced["ok"] is True
            assert synced["server_online"] is True
            assert synced["season"] == "christmas"
            assert synced["granted"] is True

            # Trigger external web season change in background and verify watch receives it
            def _flip_from_web():
                time.sleep(0.15)
                _post_local_festive_https(
                    origin,
                    [pin],
                    ca_path,
                    "/festive-audio/lease",
                    {"kind": "web", "client_id": "web-1", "action": "set_season", "season": "default"},
                    timeout=2.0,
                )

            t = threading.Thread(target=_flip_from_web, daemon=True)
            t.start()
            watched = bridge.watch_festive_audio(since_ver=synced["state_ver"], timeout_sec=3.0)
            t.join(timeout=2.0)
            assert watched["server_online"] is True
            assert watched["season"] == "default"
            assert load_ui_config(tmp_path)["season"] == "default"
        finally:
            bridge.stop_pusher()

        # Verify offline fallback is fast when port is closed
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            closed_port = sock.getsockname()[1]
        bridge2 = create_desktop_bridge(tmp_path, launcher_module=launcher)
        bridge2._server_info = {"origin": f"https://127.0.0.1:{closed_port}", "pin": pin, "ca_pem": str(ca_path)}
        start = time.monotonic()
        offline = bridge2.sync_festive_audio({"action": "sync"})
        elapsed = time.monotonic() - start
        bridge2.stop_pusher()
        assert offline["server_online"] is False
        assert offline["standalone"] is True
        assert elapsed < 1.5
