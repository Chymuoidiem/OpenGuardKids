"""Tests for pure-Python festive UI assets, /festive-audio/* routes, desktop shell, and BridgeAPI."""

from __future__ import annotations

import asyncio
import io
import json
from pathlib import Path
import re
import shutil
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
from server.app import desktop_bridge, desktop_shell, main as server_main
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
    "select_tailscale_ip",
    "toggle_parent_password",
    "copy_parent_password",
    "reset_demo_parent_password",
    "start_mode",
    "stop_services",
    "restart_server",
    "open_web_url",
    "open_child_installer_subprocess",
    "open_child_demo_subprocess",
    "pair_child_demo",
    "child_action",
    "parent_login",
    "generate_pairing_code",
    "list_parent_devices",
    "verify_unlock",
    "export_child_zip",
    "run_vm_action",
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
INLINE_EVENT_RE = re.compile(r"\son[a-z]+\s*=", re.I)


def _parse_icon_names() -> set[str]:
    text = (ROOT / "ui" / "components.js").read_text(encoding="utf-8")
    match = re.search(r"const ICON_PATHS\s*=\s*\{(.*?)\n\};", text, re.S)
    assert match is not None
    icons: set[str] = set()
    for quoted, bare in re.findall(r'^\s*(?:"([a-z0-9-]+)"|([a-z0-9-]+))\s*:', match.group(1), re.M):
        icons.add(quoted or bare)
    return icons


def test_static_assets_offline_csp_zero_html_sinks_and_palettes(client):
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
    dash_html = (ROOT / "dashboard" / "index.html").read_text(encoding="utf-8")
    for html_name, html_text in (("ui/index.html", ui_html), ("dashboard/index.html", dash_html)):
        assert "fonts.googleapis.com" not in html_text, html_name
        assert "fonts.gstatic.com" not in html_text, html_name
        assert not INLINE_EVENT_RE.search(html_text), f"Inline event handler in {html_name}"

    for folder, names in (
        (ROOT / "ui", EXPECTED_UI_FILES),
        (ROOT / "dashboard", ("index.html", "dashboard.js")),
    ):
        for name in names:
            content = (folder / name).read_text(encoding="utf-8")
            assert not HTML_SINK_RE.search(content), f"Found unsafe sink in {folder.name}/{name}"

    tokens_css = (ROOT / "ui" / "tokens.css").read_text(encoding="utf-8")
    styles_css = (ROOT / "ui" / "styles.css").read_text(encoding="utf-8")
    for css_name, css_text in (("tokens.css", tokens_css), ("styles.css", styles_css)):
        assert css_text.count("{") == css_text.count("}"), f"Unbalanced braces in {css_name}"
    for selector_re in (
        r":root\b",
        r'\[data-theme=(?:"dark"|dark)\]',
        r'\[data-season=(?:"christmas"|christmas)\]',
        r'\[data-theme=(?:"dark"|dark)\]\[data-season=(?:"christmas"|christmas)\]',
    ):
        assert re.search(selector_re, tokens_css), f"Missing {selector_re} in ui/tokens.css"
        assert re.search(selector_re, dash_html), f"Missing {selector_re} in dashboard/index.html"

    csp = server_main.DASHBOARD_CSP
    assert "default-src 'none'" in csp
    assert "connect-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    resp = client.get("/")
    assert resp.status_code == 200
    assert resp.headers["content-security-policy"] == csp

    node_bin = shutil.which("node")
    if node_bin:
        import subprocess

        for js_path in (
            ROOT / "dashboard" / "dashboard.js",
            ROOT / "ui" / "app.js",
            ROOT / "ui" / "components.js",
            ROOT / "ui" / "festive.js",
        ):
            chk = subprocess.run([node_bin, "--check", str(js_path)], capture_output=True, text=True)
            assert chk.returncode == 0, f"JS syntax error in {js_path}: {chk.stderr}"


def test_ui_dom_ids_match_app_js_element_references():
    ui_html = (ROOT / "ui" / "index.html").read_text(encoding="utf-8")
    app_js = (ROOT / "ui" / "app.js").read_text(encoding="utf-8")
    html_ids = set(re.findall(r'\bid="([^"]+)"', ui_html))
    referenced_ids = set(re.findall(r'document\.getElementById\("([^"]+)"\)', app_js))
    missing = referenced_ids - html_ids
    assert not missing, f"IDs referenced in ui/app.js missing from ui/index.html: {sorted(missing)}"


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


def test_coordinator_handoff_grace_track_rollover_and_remote_host_independence():
    now = [100.0]
    coord = FestiveAudioCoordinator(clock=lambda: now[0], themes_dir=DEFAULT_AUDIO_THEMES_DIR)
    try:
        # Desktop sets season and acquires lease
        d1 = coord.handle_lease(
            {"kind": "desktop", "client_id": "desktop-ui", "action": "set_season", "season": "christmas"},
            client_host="127.0.0.1",
        )
        assert d1["granted"] is True
        assert 0 <= d1["track_index"] < 3

        # Explicit advance and elapsed duration rollover both move to a distinct track & bump track_epoch
        prev_idx = d1["track_index"]
        prev_epoch = d1["track_epoch"]
        adv = coord.handle_lease(
            {
                "kind": "desktop",
                "client_id": "desktop-ui",
                "action": "advance",
                "track_epoch": prev_epoch,
                "duration_sec": 30.0,
            },
            client_host="127.0.0.1",
        )
        assert 0 <= adv["track_index"] < 3
        assert adv["track_index"] != prev_idx
        assert adv["track_epoch"] == prev_epoch + 1

        # Report duration on current track, then advance clock past duration -> automatic rollover
        with_dur = coord.handle_lease(
            {
                "kind": "desktop",
                "client_id": "desktop-ui",
                "action": "sync",
                "track_epoch": adv["track_epoch"],
                "duration_sec": 20.0,
            },
            client_host="127.0.0.1",
        )
        now[0] += 21.0
        rolled = coord.handle_lease(
            {"kind": "desktop", "client_id": "desktop-ui", "action": "sync"},
            client_host="127.0.0.1",
        )
        assert 0 <= rolled["track_index"] < 3
        assert rolled["track_index"] != with_dur["track_index"]
        assert rolled["track_epoch"] == adv["track_epoch"] + 1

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
    assert _dwm_caption_colorref("dark", "default") == 0x00000000
    assert _dwm_caption_colorref("light", "christmas") == 0x00EFF4F6
    assert _dwm_caption_colorref("dark", "christmas") == 0x00050604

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
            "vm_name": "  OGK-Child-A  ",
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
    assert loaded["vm_name"] == "OGK-Child-A"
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
    for mod in ("desktop_shell.py", "desktop_bridge.py", "festive_sync.py"):
        assert (dest / "server" / "app" / mod).is_file(), mod
    for forbidden in ("dashboard", "audio", "tests", "lab.key", "demo-master.key", "demo.sqlite3"):
        assert not (dest / forbidden).exists(), forbidden


def test_bridge_api_contract_icons_normalization_and_close_guard(tmp_path, monkeypatch):
    # Verify UI calls all 30 api.* methods and OpenGuardBridgeAPI implements all of them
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
                    for hv in (False, True):
                        caps = build_capabilities(
                            mode,
                            child_locked=locked,
                            server_running=running,
                            server_starting=False,
                            child_running=running,
                            child_profile_saved=saved,
                            hyperv_supported=hv,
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
    try:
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
    finally:
        bridge.stop_pusher()


def test_bridge_demo_parent_password_tailscale_saved_pin_unlock_and_hyperv(tmp_path, monkeypatch):
    copied: list[str] = []
    opened_urls: list[str] = []
    unlock_calls: list[dict[str, object]] = []

    monkeypatch.setattr(launcher, "detect_lan_candidates_safe", lambda _root=ROOT: [])
    monkeypatch.setattr(launcher, "collect_system_status", lambda _root=ROOT: {"venv_ready": True})
    monkeypatch.setattr(launcher, "tailscale_ipv4", lambda: "100.88.12.34")
    monkeypatch.setattr(launcher, "reset_parent_password", lambda _root, *, lan=False: "NewResetPass!9" if lan else "LocalResetPass!1")
    monkeypatch.setattr(
        launcher,
        "verify_parent_unlock",
        lambda **kw: (unlock_calls.append(kw) or (True, "OK")),
    )
    monkeypatch.setattr(desktop_bridge, "copy_text_win32", lambda txt: (copied.append(txt) or True))
    monkeypatch.setattr(desktop_bridge.webbrowser, "open", lambda url: (opened_urls.append(url) or True))

    bridge = create_desktop_bridge(tmp_path, launcher_module=launcher)
    try:
        # 1. Server stream filters CLIXML, redacts LAN demo.parent password in logs, and captures masked password
        bridge.select_mode("lan-parent")
        fake_stdout = io.StringIO(
            "#< CLIXML\n"
            "<Objs Version=\"1.1.0.1\">\n"
            "  <S S=\"Error\">noise</S>\n"
            "</Objs>\n"
            "Mật khẩu LAN mới (hãy lưu lại): SecretBootPassword123\n"
        )
        fake_proc = SimpleNamespace(stdout=fake_stdout, wait=lambda: 0, poll=lambda: 0)
        bridge._stream_server_output(fake_proc, lan=True)

        snap = bridge.get_initial_state()
        assert all("SecretBootPassword123" not in line for line in snap["logs"])
        assert all("CLIXML" not in line and "<Objs" not in line for line in snap["logs"])
        assert any("••••••••" in line for line in snap["logs"])
        assert snap["demo_password"]["known"] is True
        assert snap["demo_password"]["shown"] is False
        assert snap["demo_password"]["display"].startswith("•")

        # Toggle reveal & copy
        shown_snap = bridge.toggle_parent_password()
        assert shown_snap["demo_password"]["shown"] is True
        assert shown_snap["demo_password"]["display"] == "SecretBootPassword123"
        assert bridge.copy_parent_password()["ok"] is True
        assert copied[-1] == "SecretBootPassword123"

        # Switching to localhost scopes out the LAN password; "Created: demo.parent" seeds LOCAL_DEMO_PASSWORD
        local_snap = bridge.select_mode("localhost")
        assert local_snap["demo_password"]["known"] is False
        with pytest.raises(ValueError):
            bridge.copy_parent_password()

        local_proc = SimpleNamespace(stdout=io.StringIO("Created: demo.parent\n"), wait=lambda: 0, poll=lambda: 0)
        bridge._stream_server_output(local_proc, lan=False)
        assert bridge.get_initial_state()["demo_password"]["known"] is True
        bridge.copy_parent_password()
        assert copied[-1] == launcher.LOCAL_DEMO_PASSWORD

        # Switching back to lan-parent and resetting sets the new LAN password asynchronously
        bridge.select_mode("lan-parent")
        bridge.reset_demo_parent_password()
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            cur = bridge.get_initial_state()
            if cur["demo_password"]["known"] and not cur["demo_password"]["busy"]:
                break
            time.sleep(0.02)
        cur = bridge.get_initial_state()
        assert cur["demo_password"]["known"] is True
        assert cur["demo_password"]["shown"] is False
        bridge.copy_parent_password()
        assert copied[-1] == "NewResetPass!9"

        # 2. Tailscale IP selection + CGNAT firewall hint + public browser_origin
        ts_snap = bridge.select_tailscale_ip()
        assert ts_snap["config"]["lan_host"] == "100.88.12.34"
        assert ts_snap["lan_candidates"][0]["ip"] == "100.88.12.34"
        bridge.get_firewall_command()
        assert any("docs/TAILSCALE.md" in line for line in bridge.get_initial_state()["logs"])

        bridge._server_info = {
            "origin": "https://100.88.12.34:8443",
            "browser_origin": "https://parent.tailnet.ts.net:8443",
            "pin": "P" * 43 + "=",
            "ca_pem": "",
        }
        pub_snap = bridge.get_initial_state()
        assert pub_snap["effective_origin"] == "https://100.88.12.34:8443"
        assert pub_snap["browser_origin"] == "https://parent.tailnet.ts.net:8443"
        bridge.open_web_url("parent")
        assert opened_urls[-1] == "https://parent.tailnet.ts.net:8443"

        # 3. verify_unlock enforces saved child profile origin + SPKI pins
        bridge._state["config"] = save_ui_config(
            tmp_path,
            {"origin": "https://attacker.example:8443", "pin": "X" * 43 + "="},
        )
        bridge._server_info = {}
        bridge._state["child_profile"] = {
            "enrolled": True,
            "origin": "https://trusted-parent.local:8443",
            "pins": ["T" * 43 + "="],
            "child_id": "child-1",
            "device_id": "dev-1",
        }
        bridge._state["child_locked"] = True
        res = bridge.verify_unlock("demo.parent", "pw", "", "unlock")
        assert res["ok"] is True
        assert unlock_calls[-1]["origin"] == "https://trusted-parent.local:8443"
        assert unlock_calls[-1]["pins"] == ["T" * 43 + "="]
        assert unlock_calls[-1]["child_id"] == "child-1"
        assert unlock_calls[-1]["device_id"] == "dev-1"

        # 4. Hyper-V VM runner integration
        vm_actions: list[tuple[str, str, str]] = []
        fake_hv = SimpleNamespace(
            DEFAULT_VM_NAME="OGK-Child-A",
            DEFAULT_CHECKPOINT="CleanReady",
            validate_name=lambda val, _label: val,
            VmResult=lambda ok, message, state="", checkpoints=(): SimpleNamespace(
                ok=ok, message=message, state=state, checkpoints=list(checkpoints)
            ),
            run_action=lambda act, *, vm_name, zip_path=None, checkpoint="", log_fn=None: (
                vm_actions.append((act, vm_name, checkpoint))
                or SimpleNamespace(ok=True, message="done", state="Running", checkpoints=["CleanReady"])
            ),
        )
        bridge._hyperv = fake_hv
        bridge._hyperv_supported = True
        bridge.run_vm_action("checkpoint", "OGK-Child-B", "Snap1")
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and (not vm_actions or bridge._vm_busy):
            time.sleep(0.02)
        hv_snap = bridge.get_initial_state()
        assert vm_actions == [("checkpoint", "OGK-Child-B", "Snap1")]
        assert hv_snap["hyperv"]["vm_name"] == "OGK-Child-B"
        assert hv_snap["hyperv"]["checkpoints"] == ["CleanReady"]
        assert "Running" in hv_snap["hyperv"]["status"]
    finally:
        bridge.stop_pusher()


def test_launch_gui_wires_webview_and_preserves_demo_child_tk_board(tmp_path, monkeypatch):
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
    (tmp_path / "ui").mkdir(parents=True, exist_ok=True)
    (tmp_path / "ui" / "index.html").write_text("<!doctype html><title>ogk</title>", encoding="utf-8")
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

    # demo_child=True OR missing ui/index.html (e.g. exported child bundle) delegates cleanly to launch_tk_gui
    tk_called: list[tuple[str, bool, bool]] = []
    monkeypatch.setattr(
        launcher,
        "launch_tk_gui",
        lambda initial_mode="localhost", *, auto_open_browser=True, demo_child=False: (
            tk_called.append((initial_mode, auto_open_browser, demo_child)) or 0
        ),
    )
    assert launcher.launch_gui("lan-child", auto_open_browser=True, demo_child=True) == 0
    (tmp_path / "ui" / "index.html").unlink()
    assert launcher.launch_gui("lan-child", auto_open_browser=False, demo_child=False) == 0
    assert tk_called == [("lan-child", True, True), ("lan-child", False, False)]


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


def test_dashboard_atmospheric_edge_blur_preserves_background_and_csp():
    """Verify Gói 2: Edge Atmospheric Snow-Blur overlay, z-index layering, preserved backgrounds, and CSP safety."""
    html = (ROOT / "dashboard" / "index.html").read_text(encoding="utf-8")
    js = (ROOT / "dashboard" / "dashboard.js").read_text(encoding="utf-8")

    # Atmospheric blur DOM & CSS contract
    assert '<div id="festiveEdgeBlur" class="festive-edge-blur" aria-hidden="true"></div>' in html
    assert ".festive-edge-blur" in html
    assert "backdrop-filter: blur(2.5px)" in html
    assert "mask-image: radial-gradient(ellipse 78% 74% at 50% 48%, transparent 56%" in html
    assert "[data-season=christmas]:not([data-tab-hidden=true]) .festive-edge-blur" in html
    assert "z-index: 19;" in html
    assert ":is(dialog, .confirmation-dialog, .header-popover, .notification-toast, #sidebarDrawer)" in html
    assert "z-index: 45;" in html
    assert "transition: opacity 350ms cubic-bezier(0.22, 1, 0.36, 1)" in html

    # Redesigned Dashboard backgrounds remain 100% preserved
    assert '--winter-art: url("/winter-light.webp");' in html
    assert "linear-gradient(#e6f1ff, #f3f7fd 56%, #eff5ff) fixed;" in html
    assert "linear-gradient(#040a07, #07140e, #0c1f16) fixed;" in html

    # Foreground depth-of-field bokeh snow + smooth fade-out in existing RAF loop
    assert "buildFgBokehSprite" in js
    assert "fgBokehs" in js
    assert "finishStop" in js
    assert "tabHidden" in js

    # Zero forbidden HTML/eval sinks
    for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "eval(", "new Function"):
        assert forbidden not in js
        assert forbidden not in html


def test_two_way_season_sync_central_config_ping_pong_and_child_isolation(tmp_path):
    """Verify Gói 3: Web <-> Central (.ogk-launcher-config.json + FestiveAudioCoordinator) <-> Desktop sync,
    ping-pong guard, stale localStorage override in Web, and 100% Child UI independence."""
    import json
    import os
    from agent.child_board import load_child_ui_prefs, save_child_ui_prefs

    themes_dir = tmp_path / "themes"
    (themes_dir / "christmas").mkdir(parents=True)
    (themes_dir / "christmas" / "carol.mp3").write_bytes(b"ID3" + b"\x00" * 32)

    # 1. Start with central config on christmas (rev 1)
    save_ui_config(tmp_path, {"season": "christmas"})
    coord = FestiveAudioCoordinator(themes_dir=themes_dir, config_root=tmp_path)
    pl = coord.list_playlists()
    assert pl["season"] == "christmas"
    assert pl["season_seq"] >= 1

    # 2. Web toggles Christmas OFF -> updates coordinator AND persists .ogk-launcher-config.json
    res_off = coord.handle_lease(
        {"client_id": "web-1", "kind": "web", "action": "set_season", "season": "default", "want_play": False},
        client_host="127.0.0.1",
    )
    assert res_off["season"] == "default"
    seq_after_off = res_off["season_seq"]
    assert load_ui_config(tmp_path)["season"] == "default"

    # 3. Ping-pong guard: identical set_season does NOT increment season_seq
    res_dup = coord.handle_lease(
        {"client_id": "web-1", "kind": "web", "action": "set_season", "season": "default", "want_play": False},
        client_host="127.0.0.1",
    )
    assert res_dup["season_seq"] == seq_after_off

    # 4. Desktop (Root UI) toggles Christmas ON via BaseBridgeAPI -> updates .ogk-launcher-config.json
    #    and coordinator adopts it on refresh_active_theme() / list_playlists()
    api = BaseBridgeAPI(tmp_path)
    try:
        api.set_season("christmas", seq=1)
        assert load_ui_config(tmp_path)["season"] == "christmas"
        # Touch mtime slightly forward if filesystem granularity matched
        cfg_file = tmp_path / ".ogk-launcher-config.json"
        st = cfg_file.stat()
        os.utime(cfg_file, ns=(st.st_atime_ns, st.st_mtime_ns + 2_000_000))
        assert coord.refresh_active_theme() is True
        assert coord.list_playlists()["season"] == "christmas"
    finally:
        api.stop_pusher()

    # 5. Web seasonPreference.setExternal always overwrites stale localStorage (no stuck Christmas)
    html = (ROOT / "dashboard" / "index.html").read_text(encoding="utf-8")
    assert "if (manual) return;" not in html
    assert "if (localStorage.getItem(key) !== null) return;" not in html
    assert "ogk-season-rev" in html

    # 6. Child UI prefs remain 100% isolated from root season toggles (and locked to Light Mode Only)
    child_prefs = tmp_path / "child_ui_prefs.json"
    save_child_ui_prefs(True, "light", prefs_path=child_prefs)
    save_ui_config(tmp_path, {"season": "default"})
    assert load_ui_config(tmp_path)["season"] == "default"
    assert load_child_ui_prefs(child_prefs) == {"child_christmas": True, "child_theme": "light"}
    assert json.loads(child_prefs.read_text(encoding="utf-8"))["child_christmas"] is True

