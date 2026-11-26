from __future__ import annotations

import http.client
import json
from pathlib import Path
import secrets
import ssl
import time
from uuid import uuid4

from alembic import command
from fastapi.testclient import TestClient
import trustme

from agent.transport import spki_pin
from agent.user_runner import EmbeddedChildRunner
from install_child_agent import spki_pin_from_cert_file
from server.app.config import Settings
from server.app.main import create_app
from server.app.security import COOKIE, CSRF_COOKIE
from tests.conftest import API, ORIGIN, PASSWORD, ROOT, child, enroll, expect, login, migration_config, mutation, parent
from tests.test_dashboard_shell import DashboardMarkup
from tests.test_sync_fixes import _LiveTLSServer, _free_port, _mut, _parent_for, _put_policy


def _issue_trustme_localhost(directory: Path) -> tuple[Path, Path, Path, str]:
    ca = trustme.CA()
    leaf = ca.issue_cert("localhost", "127.0.0.1")
    ca_pem = directory / "ca.pem"
    cert_pem = directory / "cert.pem"
    key_pem = directory / "key.pem"
    ca.cert_pem.write_to_path(ca_pem)
    leaf.cert_chain_pems[0].write_to_path(cert_pem)
    leaf.private_key_pem.write_to_path(key_pem)
    return ca_pem, cert_pem, key_pem, spki_pin_from_cert_file(cert_pem)


def _read_sse_event(response, *, deadline: float) -> tuple[str, dict]:
    event_name = "message"
    data_lines: list[str] = []
    while time.monotonic() < deadline:
        raw = response.fp.readline()
        if not raw:
            raise EOFError("SSE stream closed unexpectedly")
        line = raw.decode("utf-8").rstrip("\r\n")
        if line == "":
            if data_lines:
                return event_name, json.loads("\n".join(data_lines))
            event_name = "message"
            continue
        if line.startswith(":"):
            continue
        if line.startswith("event:"):
            event_name = line[6:].strip()
        elif line.startswith("data:"):
            data_lines.append(line[5:].strip())
    raise TimeoutError("Timed out waiting for SSE event")


def test_live_report_scope_parity_and_auth(app, client):
    parent(client, "live.owner")
    own = child(client, "Bé Live")
    own_id = own["id"]

    with TestClient(app, base_url=ORIGIN) as anon:
        expect(anon.get(f"{API}/reports/{own_id}/live"), 401)
        expect(anon.get(f"{API}/reports/{own_id}/stream"), 401)

    with TestClient(app, base_url=ORIGIN) as stranger:
        parent(stranger, "live.stranger")
        expect(stranger.get(f"{API}/reports/{own_id}/live"), 404)
        expect(stranger.get(f"{API}/reports/{own_id}/stream"), 404)

    device = enroll(client, own_id)
    live = expect(client.get(f"{API}/reports/{own_id}/live"), 200)
    full = expect(client.get(f"{API}/reports/{own_id}"), 200)
    quota = expect(client.get(f"{API}/quota/{own_id}"), 200)

    assert live["today"] == full["today"]
    assert live["allowed_categories_today"] == full["allowed_categories_today"]
    assert live["devices"] == full["devices"]
    assert live["pools"] == quota["pools"]
    assert live["reservations"] == quota["reservations"]
    assert live["pending_requests"] == 0
    assert device["device_id"] in {item["id"] for item in live["devices"]}

    with TestClient(app, base_url=ORIGIN) as child_browser:
        expect(login(child_browser, "live.owner"), 200)
        expect(mutation(child_browser, "POST", "/auth/child-session", {"child_id": own_id}), 201)
        child_live = expect(child_browser.get(f"{API}/reports/{own_id}/live"), 200)
        assert child_live["today"] == full["today"]
        for hidden_key in ("devices", "pools", "reservations", "pending_requests"):
            assert hidden_key not in child_live


def test_live_sse_streams_1s_usage_pause_reward_and_logout_close(tmp_path: Path):
    port = _free_port()
    origin = f"https://localhost:{port}"
    ca_pem, cert_pem, key_pem, pin = _issue_trustme_localhost(tmp_path)
    cfg = Settings(
        f"sqlite:///{(tmp_path / 'sse.sqlite3').as_posix()}",
        secrets.token_bytes(32),
        origin,
        allow_registration=True,
    )
    command.upgrade(migration_config(cfg.database_url), "head")
    app = create_app(cfg, clock=lambda: int(time.time()))

    with TestClient(app, base_url=origin) as client:
        _parent_for(client, "parent.sse", origin)
        kid = expect(_mut(client, "POST", "/children", {"nickname": "Bé Realtime"}, origin=origin), 201)
        _put_policy(client, kid["id"], 180, origin=origin)
        code = expect(_mut(client, "POST", "/enroll/create", {"child_id": kid["id"], "consent_version": "privacy-v1"}, origin=origin), 201)["code"]

        class _ActiveAdapter:
            def pulse_activity(self):
                return {"pid": 1, "idle_sec": 0}

            def sample(self, *_):
                return {"app": "game.exe", "idle_sec": 0}

            def block_group(self, *_):
                return False

            def close(self):
                pass

        tls_ctx = ssl.create_default_context(cafile=str(ca_pem))
        with _LiveTLSServer(app, port, cert_pem, key_pem):
            # Log in over HTTPS to obtain a valid session cookie for raw SSE streaming.
            conn_api = http.client.HTTPSConnection("127.0.0.1", port, context=tls_ctx, timeout=5)
            conn_api.request("GET", f"{API}/auth/csrf")
            csrf_resp = conn_api.getresponse()
            csrf_data = json.loads(csrf_resp.read())
            csrf_cookie = ""
            for hdr in csrf_resp.headers.get_all("Set-Cookie", []):
                if hdr.startswith(CSRF_COOKIE + "="):
                    csrf_cookie = hdr.split(";", 1)[0]
            conn_api.request(
                "POST",
                f"{API}/auth/login",
                body=json.dumps({"login": "parent.sse", "password": PASSWORD}),
                headers={
                    "Content-Type": "application/json",
                    "Origin": origin,
                    "X-CSRF-Token": csrf_data["csrf_token"],
                    "Cookie": csrf_cookie,
                },
            )
            login_resp = conn_api.getresponse()
            login_body = json.loads(login_resp.read())
            assert login_resp.status == 200
            session_cookie = ""
            for hdr in login_resp.headers.get_all("Set-Cookie", []):
                if hdr.startswith(COOKIE + "="):
                    session_cookie = hdr.split(";", 1)[0]
            assert session_cookie
            csrf_header = login_body["csrf_token"]
            csrf_cookie_val = f"{CSRF_COOKIE}={csrf_header}"
            auth_cookie = f"{session_cookie}; {csrf_cookie_val}"

            sse_conn = http.client.HTTPSConnection("127.0.0.1", port, context=tls_ctx, timeout=6)
            sse_conn.request(
                "GET",
                f"{API}/reports/{kid['id']}/stream",
                headers={"Cookie": auth_cookie, "Accept": "text/event-stream"},
            )
            sse_resp = sse_conn.getresponse()
            assert sse_resp.status == 200
            assert sse_resp.getheader("content-type", "").startswith("text/event-stream")

            try:
                ev, initial = _read_sse_event(sse_resp, deadline=time.monotonic() + 3.0)
                assert ev == "snapshot"
                assert initial["today"]["quota_sec"] == 180
                assert initial["today"]["remaining_sec"] == 180
                assert initial["today"]["used_sec"] == 0

                runner = EmbeddedChildRunner(origin, [pin], ca_pem, runtime_dir=tmp_path / "runner", child_name="Bé Realtime")
                runner._activity = _ActiveAdapter()
                runner.agent.activity_adapter = runner._activity
                runner.enroll(code, child_name="Bé Realtime")
                runner.start(wait_sync_seconds=5.0)
                try:
                    seen_used: list[int] = []
                    wait_until = time.monotonic() + 6.0
                    while time.monotonic() < wait_until and len(seen_used) < 3:
                        ev, snap = _read_sse_event(sse_resp, deadline=wait_until)
                        assert ev == "snapshot"
                        used = snap["today"]["used_sec"]
                        rem = snap["today"]["remaining_sec"]
                        assert used + rem == 180
                        if not seen_used or used > seen_used[-1]:
                            seen_used.append(used)
                    assert len(seen_used) >= 3
                    assert any(b - a == 1 for a, b in zip(seen_used, seen_used[1:])), f"Expected 1s increments, got {seen_used}"

                    # Issuing +15m reward immediately wakes SSE and pushes reward_sec == 900.
                    conn_api.request(
                        "POST",
                        f"{API}/commands",
                        body=json.dumps({
                            "operation_id": str(uuid4()),
                            "device_id": runner.agent.credentials["device_id"],
                            "kind": "add_15_minutes",
                        }),
                        headers={
                            "Content-Type": "application/json",
                            "Origin": origin,
                            "X-CSRF-Token": csrf_header,
                            "Cookie": auth_cookie,
                        },
                    )
                    cmd_resp = conn_api.getresponse()
                    cmd_resp.read()
                    assert cmd_resp.status == 201

                    reward_deadline = time.monotonic() + 2.0
                    got_reward = None
                    while time.monotonic() < reward_deadline:
                        ev, snap = _read_sse_event(sse_resp, deadline=reward_deadline)
                        if snap["today"]["reward_sec"] == 900:
                            got_reward = snap
                            break
                    assert got_reward is not None
                    assert got_reward["today"]["remaining_sec"] + got_reward["today"]["used_sec"] == 1080
                finally:
                    runner.stop()

                # Logging out ends the parent session; SSE emits unauthorized and closes cleanly.
                conn_api.request(
                    "POST",
                    f"{API}/auth/logout",
                    headers={"Origin": origin, "X-CSRF-Token": csrf_header, "Cookie": auth_cookie},
                )
                logout_resp = conn_api.getresponse()
                logout_resp.read()
                assert logout_resp.status == 204

                unauth_deadline = time.monotonic() + 3.0
                got_unauth = False
                while time.monotonic() < unauth_deadline:
                    ev, _ = _read_sse_event(sse_resp, deadline=unauth_deadline)
                    if ev == "unauthorized":
                        got_unauth = True
                        break
                assert got_unauth is True
            finally:
                sse_conn.close()
                conn_api.close()


def test_parent_dashboard_wires_sse_stream_and_preserves_hh_mm(client):
    for route in ("/", "/f1"):
        html = client.get(route).text
        markup = DashboardMarkup()
        markup.feed(html)
        assert "renderQuotaData(quota.data)" in html
        assert "resetParentActivity();" in html
    js = (ROOT / "dashboard" / "dashboard.js").read_text(encoding="utf-8")
    assert "new EventSource('/api/v1/reports/' + encodeURIComponent(id) + '/stream')" in js
    assert "function applyLiveSnapshot(live)" in js
    assert "Math.ceil : Math.floor)(seconds / 60)" in js
    assert "String(Math.floor(minutes / 60)).padStart(2, '0') + ':' + String(minutes % 60).padStart(2, '0')" in js
