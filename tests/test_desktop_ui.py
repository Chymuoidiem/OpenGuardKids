from __future__ import annotations

import ast
import json
import re
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

import _ogk_rust
import start_openguardkids as launcher
import ui_bridge

ROOT = Path(__file__).resolve().parent.parent
UI_DIR = ROOT / "ui"


def test_lazy_imports_at_ui_startup() -> None:
    code = (
        "import sys, start_openguardkids, ui_bridge; "
        "heavy = {'tkinter','webview','torch','numpy','pandas','cv2','tensorflow','fastapi','sqlalchemy','uvicorn'}; "
        "found = sorted(m for m in heavy if m in sys.modules); "
        "assert not found, f'Heavy modules loaded eagerly: {found}'; "
        "print('CLEAN_LAZY_STARTUP')"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    assert "CLEAN_LAZY_STARTUP" in proc.stdout


def test_forbidden_css_html_js_guardrails() -> None:
    html = (UI_DIR / "index.html").read_text(encoding="utf-8")
    tokens = (UI_DIR / "tokens.css").read_text(encoding="utf-8")
    styles = (UI_DIR / "styles.css").read_text(encoding="utf-8")
    comps = (UI_DIR / "components.js").read_text(encoding="utf-8")
    appjs = (UI_DIR / "app.js").read_text(encoding="utf-8")
    festivejs = (UI_DIR / "festive.js").read_text(encoding="utf-8")
    combined_css = tokens + "\n" + styles
    combined_ui = html + "\n" + combined_css + "\n" + comps + "\n" + appjs + "\n" + festivejs

    forbidden_css = [
        r"linear-gradient",
        r"radial-gradient",
        r"backdrop-filter",
        r"text-transform\s*:\s*uppercase",
        r"clip-path\s*:\s*circle",
        r"transition\s*:[^;]*(box-shadow|filter)\b",
        r"cubic-bezier\(\s*[^,]+,\s*-\d|cubic-bezier\(\s*[^,]+,\s*1\.[1-9]",
    ]
    for pat in forbidden_css:
        assert not re.search(pat, combined_css, re.IGNORECASE), f"Forbidden CSS pattern matched: {pat}"

    forbidden_markup_js = [
        r"<select\b",
        r'type=["\']checkbox["\']',
        r'type=["\']range["\']',
        r"feTurbulence",
        r"\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write)\b",
        r"\beval\s*\(",
        r"\bnew\s+Function\b",
        r"\b01\s*/\s*",
        r"[\U0001F300-\U0001FAFF]",
    ]
    for pat in forbidden_markup_js:
        assert not re.search(pat, combined_ui), f"Forbidden UI pattern matched: {pat}"

    # Verify required tokens, anti-FOUC script, async fonts, unhydrated genre, and performance primitives
    for expected in [
        "--bg-app: #F4F3EF",
        "--bg-app: #000000",
        "--primary-bg: #166534",
        "--primary-bg: #386870",
        "--log-bg: #F7F7F5",
        "--log-bg: #070708",
        "--ease-enter:",
        "--ease-exit:",
        "--dur-micro:",
        "--dur-switch:",
        "--dur-panel:",
        "--dur-theme:",
        "@keyframes theme-dissolve-in",
        "is-theme-transitioning",
        "prefers-reduced-motion",
        '[data-theme="light"][data-season="christmas"]',
        '[data-theme="dark"][data-season="christmas"]',
        "--festive-accent:",
        "--festive-gold:",
        "--festive-snow:",
        "--art-snow:",
        "--art-snow-edge:",
    ]:
        assert expected in tokens, f"Missing token/rule in tokens.css: {expected}"

    assert 'media="print"' in html and 'onload="this.media=\'all\'"' in html
    assert "<noscript>" in html
    assert 'data-genre="none"' in html
    assert "localStorage.getItem" in html
    assert 'id="season-switch"' in html
    assert "ogk-season" in html
    assert "dataset.season" in html
    for art_id in [
        "art-festive-tree",
        "art-festive-bell",
        "art-festive-stocking",
        "art-festive-hat",
        "art-festive-baubles",
        "art-festive-holly",
        "art-festive-flake",
        "art-text-merry-christmas",
        "art-text-happy-holidays",
        "art-text-winter-season",
        "art-text-best-wishes",
        "art-text-merry-stacked",
        "art-banner-holidays",
        "art-tag-frame",
    ]:
        assert f'id="{art_id}"' in html, f"Missing festive symbol {art_id} in ui/index.html"
    for art_ref in [
        'href="#art-festive-holly"',
        'href="#art-festive-hat"',
        'href="#art-festive-baubles"',
        'href="#art-text-merry-christmas"',
        'href="#art-text-merry-stacked"',
        'href="#art-text-winter-season"',
    ]:
        assert art_ref in html, f"Missing festive symbol usage {art_ref} in ui/index.html"
    assert ".festive-art" in styles
    assert ".festive-topbar-greeting" in styles
    assert ".desktop-sidebar-festive" in styles
    assert ".festive-log-art" in styles
    assert "forced-colors" in styles

    for expected_js in [
        "MAX_LOG_NODES = 500",
        "createDocumentFragment",
        "startViewTransition",
        "ResizeObserver",
        "pywebviewready",
        "reqSeq",
        "is-hydrated",
        "is-no-thumb-anim",
        "is-log-enter",
        "festive.js",
        "applySeasonVisual",
        "set_season",
    ]:
        assert expected_js in appjs, f"Missing mechanism in app.js: {expected_js}"

    for expected_festive in [
        "createFestiveSnowController",
        "--festive-gold",
        "prefers-reduced-motion",
        "visibilitychange",
        "requestAnimationFrame",
        "cancelAnimationFrame",
    ]:
        assert expected_festive in festivejs, f"Missing mechanism in festive.js: {expected_festive}"

    assert "1fr auto 1fr" in styles
    assert "ps-thumb-slot" in styles and "ps-thumb-slot" in comps
    assert 'stroke-width", "1.55"' in comps or 'stroke-width="1.55"' in html
    for fn_name in [
        "createEditorialSelect",
        "createTactileToggle",
        "createNumericStepper",
        "createSegmentedControl",
        "createPrecisionSlider",
        "createKbdCap",
    ]:
        assert fn_name in comps


def test_ui_config_persistence_and_no_secrets(tmp_path: Path) -> None:
    saved = ui_bridge.save_ui_config(
        tmp_path,
        {
            "theme": "dark",
            "season": "christmas",
            "mode": "lan-parent",
            "port": 9443,
            "ready_timeout": 999,
            "expires_minutes": 1,
            "password": "should-never-be-saved",
            "token": "secret-jwt",
        },
    )
    assert saved["theme"] == "dark"
    assert saved["season"] == "christmas"
    assert saved["port"] == 9443
    assert saved["port_preset"] == "9443"
    assert saved["ready_timeout"] == 120
    assert saved["expires_minutes"] == 5

    ignored_invalid = ui_bridge.save_ui_config(tmp_path, {"season": "invalid-season"})
    assert ignored_invalid["season"] == "christmas"

    raw = json.loads((tmp_path / ".ogk-launcher-config.json").read_text(encoding="utf-8"))
    assert "password" not in raw
    assert "token" not in raw
    reloaded = ui_bridge.load_ui_config(tmp_path)
    assert reloaded["theme"] == "dark"
    assert reloaded["season"] == "christmas"
    assert reloaded["mode"] == "lan-parent"


def test_capabilities_hide_unsupported_controls() -> None:
    c_local = ui_bridge.build_capabilities("localhost")
    assert c_local["genre"] == "localhost"
    assert c_local["needs_port"] is True
    assert c_local["needs_lan_host"] is False
    assert c_local["needs_auto_export_lan"] is False
    assert c_local["needs_child_setup"] is False
    assert len(c_local["secondary_actions"]) == 1

    c_lan = ui_bridge.build_capabilities("lan-parent", server_running=True)
    assert c_lan["needs_lan_host"] is True
    assert c_lan["needs_auto_export_lan"] is True
    assert c_lan["stop_action"]["enabled"] is True
    assert len(c_lan["secondary_actions"]) == 2

    c_child = ui_bridge.build_capabilities("lan-child")
    assert c_child["needs_port"] is False
    assert c_child["needs_child_setup"] is True
    assert c_child["needs_pairing_admin"] is False
    assert c_child["primary_action"]["id"] == "open_child_installer"

    c_locked = ui_bridge.build_capabilities("lan-child", child_locked=True, child_running=True)
    assert c_locked["genre"] == "child-locked"
    assert c_locked["show_mode_sidebar"] is False
    assert c_locked["stop_action"]["visible"] is False
    assert c_locked["needs_child_console"] is True


def test_coalescing_throttler_and_sequence_guard() -> None:
    c = _ogk_rust.UiCoalescer(55)
    assert c.interval_ms() == 55
    assert c.bump_seq() == 1
    assert c.bump_seq() == 2
    assert c.current_seq() == 2

    assert c.push_log("\x1b[32m[OK]\x1b[0m line 1") is True
    assert c.push_log("line 2") is False
    assert c.push_patch_json("snapshot", '{"a":1}') is False
    assert c.push_patch_json("snapshot", '{"a":2}') is False
    assert 0.0 < c.flush_delay_sec() <= 0.056

    payload_s = c.drain_json()
    assert payload_s is not None
    payload = json.loads(payload_s)
    assert payload["logs"] == ["[OK] line 1", "line 2"]
    assert payload["patches"] == {"snapshot": {"a": 2}}
    assert c.drain_json() is None


def test_dwm_titlebar_safe_fallback() -> None:
    assert ui_bridge.apply_dwm_titlebar(SimpleNamespace(), "dark") is False
    assert ui_bridge.apply_dwm_titlebar(0, "light") is False
    assert ui_bridge.apply_dwm_titlebar(SimpleNamespace(), "dark", "christmas") is False
    assert ui_bridge.apply_dwm_titlebar(0, "light", "christmas") is False


def test_bridge_api_set_season_persists_and_normalizes(tmp_path: Path) -> None:
    api = ui_bridge.BridgeAPI("localhost", demo_child=False)
    api._state["root_str"] = str(tmp_path)
    api._state["config"] = ui_bridge.load_ui_config(tmp_path)

    res = api.set_season("christmas", 7)
    assert res["ok"] is True
    assert res["season"] == "christmas"
    assert res["seq"] == 7

    snap = api.get_initial_state()
    assert snap["season"] == "christmas"
    assert snap["config"]["season"] == "christmas"

    res_norm = api.set_season("unexpected", 8)
    assert res_norm["ok"] is True
    assert res_norm["season"] == "default"
    assert res_norm["seq"] == 8
    assert ui_bridge.load_ui_config(tmp_path)["season"] == "default"


def test_bridge_api_spawns_installer_subprocess_without_tkinter() -> None:
    script = (
        "import sys, start_openguardkids as launcher, ui_bridge; "
        "from types import SimpleNamespace; "
        "captured = []; "
        "api = ui_bridge.BridgeAPI('lan-child', demo_child=False); "
        "launcher.subprocess.Popen = lambda cmd, **kw: (captured.append(list(cmd)), SimpleNamespace(pid=12345))[1]; "
        "res = api.open_child_installer_subprocess(); "
        "assert res['ok'] is True; "
        "assert captured and '--gui' in captured[0]; "
        "assert 'tkinter' not in sys.modules, 'tkinter leaked into main UI process'; "
        "print('ZERO_TKINTER_VERIFIED')"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    assert "ZERO_TKINTER_VERIFIED" in proc.stdout


def test_bridge_api_child_lock_and_unlock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        launcher,
        "verify_parent_unlock",
        lambda **kw: (kw.get("password") == "ParentPass!23", "OK" if kw.get("password") == "ParentPass!23" else "Sai mật khẩu"),
    )
    api = ui_bridge.BridgeAPI("lan-child", demo_child=True)
    snap = api.get_initial_state()
    assert snap["child_locked"] is True
    assert snap["capabilities"]["genre"] == "child-locked"

    with pytest.raises(RuntimeError):
        api.select_mode("localhost", 1)

    fail_res = api.verify_unlock("parent", "wrong", "", "unlock")
    assert fail_res["ok"] is False
    assert api._state["child_locked"] is True

    ok_res = api.verify_unlock("parent", "ParentPass!23", "", "unlock")
    assert ok_res["ok"] is True
    assert api._state["child_locked"] is False


def test_bridge_modules_delegate_to_rust() -> None:
    for rel in ("start_openguardkids.py", "ui_bridge.py"):
        tree = ast.parse((ROOT / rel).read_text(encoding="utf-8"), filename=rel)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                src = ast.get_source_segment((ROOT / rel).read_text(encoding="utf-8"), node) or ""
                assert "_ogk_rust." in src, f"{rel}:{node.name} must delegate to _ogk_rust"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows asyncio proactor patch")
def test_serve_quiet_proactor_patch_binds_and_suppresses_10054(monkeypatch: pytest.MonkeyPatch) -> None:
    import asyncio.proactor_events as pe
    import serve_quiet

    orig = pe._ProactorBasePipeTransport._call_connection_lost
    monkeypatch.setattr(pe._ProactorBasePipeTransport, "_call_connection_lost", orig)

    called_with = []

    def fake_orig(self, exc):
        called_with.append((self, exc))
        err = ConnectionResetError("reset")
        err.winerror = 10054
        raise err

    monkeypatch.setattr(pe._ProactorBasePipeTransport, "_call_connection_lost", fake_orig)
    serve_quiet.patch_proactor_winerror_10054()

    class DummySock:
        def __init__(self):
            self.closed = False

        def close(self):
            self.closed = True

    dummy = pe._ProactorBasePipeTransport.__new__(pe._ProactorBasePipeTransport)
    sock = DummySock()
    dummy._sock = sock
    dummy._server = None
    dummy._call_connection_lost(None)
    assert len(called_with) == 1 and called_with[0][0] is dummy
    assert sock.closed is True and dummy._sock is None
