"""Task 6 audit fixes: erasure across backup restore, spoofed safety names, DNS cache
lifetime for budgeted sites, queue headroom, crash recovery and scoped transparency."""
from contextlib import closing
import json
from pathlib import Path, PureWindowsPath
import re
import shutil
import sqlite3
import tomllib
from uuid import uuid4

from fastapi.testclient import TestClient
import dns.message
import dns.rrset
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from agent import storage
from agent.dns_proxy import ANSWER_TTL, DNSProxy, TIMED_TTL
from agent.filter_policy import Decision, decide_app
from agent.quota import Counter
from agent.storage import DPAPI, Store
from conftest import (API, ORIGIN, PASSWORD, ROOT, bearer, child, create_code, enroll, enrollment_body,
                      expect, login, mutation, parent)
from server.app.main import create_app
from server.app.models import Child
from server.app.privacy import prune_journal, read_journal
from server.app.privacy_models import DeletionJob
from server.app.quota import local_day
from test_f1 import family, issue, step, wallet  # noqa: F401 - pytest fixture import
from test_task5 import capability


def sqlite_path(config):
    return Path(config.database_url.removeprefix("sqlite:///"))


def test_erasure_journal_replays_after_restoring_older_backup(client, app, config, clock, tmp_path):
    parent(client)
    kid, sibling = child(client), child(client, "Em khác")
    bodies = [enrollment_body(create_code(client, kid["id"])) for _ in range(2)]
    for body in bodies:
        expect(client.post(API + "/enroll/complete", json=body), 201)
    backup = tmp_path / "backup.sqlite3"
    with closing(sqlite3.connect(sqlite_path(config))) as source, closing(sqlite3.connect(backup)) as target:
        source.backup(target)

    job = expect(mutation(client, "POST", "/privacy/deletion",
                          {"child_id": kid["id"], "confirm": True, **capability(client, "data-delete")}), 202)
    clock.advance(5)
    expect(client.post(API + "/device-control/deletion-ack",
                       json={"job_id": job["id"], "proof": bodies[0]["device_proof"]}), 204)
    records = read_journal(config.journal_path)
    assert [row["type"] for row in records] == ["deletion", "ack"]
    # Pseudonymous identifiers only: no nickname, timezone or activity in the journal.
    assert "Bé Mây" not in config.journal_path.read_text(encoding="utf-8")

    # Restore the pre-deletion backup over the live database, as an operator would.
    app.state.engine.dispose()
    database = sqlite_path(config)
    for suffix in ("-wal", "-shm"):
        Path(str(database) + suffix).unlink(missing_ok=True)
    shutil.copyfile(backup, database)
    with closing(sqlite3.connect(database)) as restored:
        assert restored.execute("SELECT count(*) FROM children WHERE id=?", (kid["id"],)).fetchone()[0] == 1

    restarted = create_app(config, clock=clock)
    with TestClient(restarted, base_url=ORIGIN) as fresh:
        with Session(restarted.state.engine) as db:
            assert db.get(Child, kid["id"]) is None and db.get(Child, sibling["id"]) is not None
            assert db.get(DeletionJob, job["id"]).completed_at is None
        expect(login(fresh, "parent.one"), 200)
        expect(fresh.get(API + "/children/" + kid["id"]), 404)
        status = expect(fresh.get(API + "/privacy/deletion/" + job["id"]), 200)
        # Labels follow enrollment order (same instant here), so compare as a multiset.
        assert sorted(row["acked_at"] is not None for row in status["devices"]) == [False, True]
        # The second, still offline installation can finish erasure after the restore.
        expect(fresh.post(API + "/device-control/deletion-ack",
                          json={"job_id": job["id"], "proof": bodies[1]["device_proof"]}), 204)
        assert expect(fresh.get(API + "/privacy/deletion/" + job["id"]), 200)["completed_at"] is not None
        # A restored backup must not let an erased installation pair again.
        code = create_code(fresh, sibling["id"])
        expect(fresh.post(API + "/enroll/complete", json={**bodies[0], "code": code}), 400)


def test_journal_torn_tail_corrupt_middle_and_pruning(tmp_path):
    path = tmp_path / "journal.jsonl"
    row = {"v": 1, "type": "ack", "job_id": str(uuid4()), "proof_hash": "a" * 64, "acked_at": 1000}
    path.write_text(json.dumps(row) + "\n" + '{"v": 1, "type": "del', encoding="utf-8")
    assert read_journal(path) == [row]
    path.write_text('{"v": 1\n' + json.dumps(row) + "\n", encoding="utf-8")
    with pytest.raises(RuntimeError):
        read_journal(path)
    old = {**row, "acked_at": 1000}
    recent = {**row, "acked_at": 1000 + 91 * 86400}
    path.write_text("".join(json.dumps(item) + "\n" for item in (old, recent)), encoding="utf-8")
    prune_journal(path, 1000 + 91 * 86400)
    assert read_journal(path) == [recent]


def test_dashboard_is_same_origin_only(client):
    response = client.get("/")
    assert response.status_code == 200 and "/dashboard.js" in response.text
    policy = response.headers["content-security-policy"]
    assert "connect-src 'self'" in policy and "default-src 'none'" in policy
    assert "frame-ancestors 'none'" in policy
    assert client.get("/dashboard.js").status_code == 200
    assert not (ROOT / "server" / "app" / "f1.html").exists()


def test_framework_telemetry_cannot_be_enabled_by_environment(config, monkeypatch):
    monkeypatch.setenv("FASTAPI_OTEL_AUTO_CONFIGURE", "true")
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "https://collector.invalid")
    built = create_app(config)
    assert built._telemetry["auto_configure"] is False
    assert not built._native_telemetry.enabled()


def test_child_sees_parent_rule_decisions_but_not_security_internals(client, app):
    parent(client)
    kid = child(client)
    enroll(client, kid["id"])
    expect(mutation(client, "POST", "/children/" + kid["id"] + "/pause", {"operation_id": str(uuid4())}), 200)
    expect(mutation(client, "DELETE", "/children/" + kid["id"] + "/pause"), 200)
    with TestClient(app, base_url=ORIGIN) as child_browser:
        expect(login(child_browser, "parent.one"), 200)
        expect(mutation(child_browser, "POST", "/auth/child-session", {"child_id": kid["id"]}), 201)
        rows = expect(child_browser.get(API + "/audit?child_id=" + kid["id"]), 200)["items"]
    actions = {row["action"] for row in rows}
    assert {"quota.pause", "quota.pause_cancelled"} <= actions
    assert not actions & {"device.enrolled", "enrollment.created", "child.created", "auth.login"}
    assert all("source_ip" not in row for row in rows)


def test_balance_reads_cannot_create_far_ledger_days(client, app, clock):
    parent(client)
    kid = child(client)
    today = expect(client.get(API + "/quota/" + kid["id"]), 200)["day"]
    expect(client.get(API + "/quota/" + kid["id"] + "?day=2099-01-01"), 422)
    expect(client.get(API + "/quota/" + kid["id"] + "?day=" + today), 200)


def test_agent_security_signal_is_rate_limited(client, app):
    parent(client)
    tokens = enroll(client, child(client)["id"])
    for index in range(21):
        response = client.post(API + "/agent/security", headers=bearer(tokens),
                               json={"operation_id": str(uuid4()), "code": "clock_tamper", "ts": index})
    assert response.status_code == 429


def policy_with(rules, default="allow"):
    return {"application_rules": rules, "permanent_exceptions": [], "f2": {"default_app_action": default}}


def test_renamed_executable_cannot_borrow_safety_exemption():
    game = "c" * 64
    blocked = policy_with([{"name": "game.exe", "sha256": game, "action": "block"}])
    # Real Windows image: always exempt. Renamed copy outside trusted roots: matched by hash.
    assert decide_app(blocked, "explorer.exe", game, True).action == "allow"
    assert decide_app(blocked, "explorer.exe", game, False).action == "block"
    allowlist = policy_with([], default="block")
    assert decide_app(allowlist, "python.exe", None, False).action == "block"
    assert decide_app(allowlist, "python.exe", None, True).action == "allow"


@pytest.mark.skipif(not Path(r"C:\Windows\System32\notepad.exe").exists(), reason="Windows image required")
def test_protected_image_requires_trusted_root_and_owner():
    from agent.activity_windows import TRUSTED_OWNERS, protected_image

    windows = (Path(r"C:\Windows"),)
    child_sid = "S-1-5-21-1-2-3-1001"
    temp_copy = Path(r"C:\Windows\Temp\explorer.exe")
    assert not protected_image(temp_copy, windows, owner=lambda _: child_sid)
    assert protected_image(temp_copy, windows, owner=lambda _: next(iter(TRUSTED_OWNERS)))
    assert not protected_image(Path(r"C:\Users\kid\explorer.exe"), windows, owner=lambda _: "S-1-5-18")
    # Case-insensitive Windows comparison and a real TrustedInstaller-owned image.
    assert protected_image(Path(r"c:\windows\system32\notepad.exe"), windows)
    assert PureWindowsPath(r"C:\WINDOWS\x.exe").is_relative_to(PureWindowsPath(r"c:\windows"))


class StaticUpstream:
    def resolve(self, request):
        response = dns.message.make_response(request)
        response.answer.append(dns.rrset.from_text(request.question[0].name, 3600, "IN", "A", "192.0.2.10"))
        return response


@pytest.mark.parametrize("category, expected", [("games", TIMED_TTL), ("entertainment", TIMED_TTL),
                                                ("education", ANSWER_TTL)])
def test_budgeted_categories_get_short_dns_ttl(category, expected):
    decision = Decision("allow", "ok", "Lịch và ngân sách", "Phụ huynh", category)
    proxy = DNSProxy(StaticUpstream(), lambda _: decision, lambda *_: None)
    answer = dns.message.from_wire(proxy.answer(dns.message.make_query("play.example", "A").to_wire()))
    assert [rrset.ttl for rrset in answer.answer] == [expected]


def test_dns_queries_leave_room_for_enforcement_events(tmp_path, monkeypatch):
    monkeypatch.setattr(storage, "MAX_EVENTS", 5)
    monkeypatch.setattr(storage, "DNS_QUERY_LIMIT", 3)
    store = Store(tmp_path, DPAPI())
    ids = {"device_id": str(uuid4()), "child_id": str(uuid4()), "policy_id": str(uuid4())}
    query = {"ts": 1, "type": "domain_query", "subject": "example.com", "duration_sec": 0, **ids}
    assert [store.add_event(query) for _ in range(4)] == [True, True, True, False]
    lock = {**query, "type": "locked", "subject": "parent_command"}
    assert [store.add_event(lock) for _ in range(3)] == [True, True, False]


def test_crash_recovers_open_foreground_segment(app, client, clock, family, tmp_path):
    _, devices, policy = family
    token = devices[0]
    grant = issue(app, token, policy, clock(), seconds=60, mode="offline")
    counter = wallet(tmp_path, token, policy, grant)
    sample = {"app": "draw.exe", "idle_sec": 0}
    for t in range(12):
        step(counter, token, policy, clock() + t, t, sample=sample)
    checkpoint = counter.store.read_quota()["open_segment"]
    assert checkpoint["app"] == "draw.exe" and checkpoint["seconds"] >= 9
    # Simulated crash: the in-memory segment is lost, the durable checkpoint is not.
    restarted = Counter(counter.store)
    assert "open_segment" not in counter.store.read_quota()
    events = counter.store.batch(clock() + 20)["events"]
    stops = [row for row in events if row["type"] == "app_stop"]
    assert len(stops) == 1 and stops[0]["subject"] == "draw.exe"
    assert stops[0]["duration_sec"] >= 9 and stops[0]["ts"] == checkpoint["ts"]
    assert restarted.data["leases"][grant["payload"]["id"]]["consumed"] >= 9
    # An ordinary segment end clears the checkpoint without a crash.
    (tmp_path / "other").mkdir()
    second = wallet(tmp_path / "other", token, policy, issue(app, token, policy, clock(), seconds=20, mode="offline"))
    for t in range(4):
        step(second, token, policy, clock() + t, t, sample=sample)
    step(second, token, policy, clock() + 4, 4, sample={"app": "draw.exe", "idle_sec": 400})
    assert "open_segment" not in second.store.read_quota()


def test_requirements_files_match_lock():
    locked = {row["name"].lower(): row["version"]
              for row in tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))["package"]}
    for name in ("agent/requirements.txt", "server/requirements.txt"):
        pins = re.findall(r"^([A-Za-z0-9_.-]+)==([^\s;\\]+)", (ROOT / name).read_text(encoding="utf-8"), re.M)
        assert pins, name
        for package, version in pins:
            assert locked[package.lower().replace("_", "-")] == version, (name, package)


def test_m4_collectors_record_raw_samples(client, app, tmp_path):
    import importlib.util

    spec = importlib.util.spec_from_file_location("benchmark_m4", ROOT / "scripts" / "benchmark_m4.py")
    bench = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bench)
    from agent.dns_proxy import DNSListeners
    from server.app.policy import policy_digest

    assert bench.percentile([5, 1, 3, 2, 4], 0.5) == 3 and bench.percentile(list(range(1, 101)), 0.95) == 95
    listeners = DNSListeners(DNSProxy(StaticUpstream(), lambda _: None, lambda *_: None), port=0)
    try:
        names = tmp_path / "names.txt"
        names.write_text("play.example\nlearn.example\n", encoding="utf-8")
        out = tmp_path / "dns.csv"
        result = bench.main(["dns", "--port", str(listeners.port), "--names", str(names), "--out", str(out)])
    finally:
        listeners.close()
    assert result["n"] == 30 and len(out.read_text(encoding="utf-8").splitlines()) == 31

    parent(client)
    kid = child(client)
    tokens = enroll(client, kid["id"])
    device = tokens["device_id"]

    def api(method, path, body=None, headers=None):
        if method == "GET" and path == "/devices/" + device:  # simulated agent applies and ACKs
            envelope = expect(client.get(API + "/policy/" + kid["id"], headers=bearer(tokens)), 200)
            payload = envelope["payload"]
            expect(client.post(API + "/policy/" + kid["id"] + "/ack", headers=bearer(tokens), json={
                "version": payload["version"], "digest": policy_digest(payload), "result": "applied"}), 204)
        if method == "GET" and path.startswith("/commands/"):
            expect(client.post(API + "/agent/control", headers=bearer(tokens),
                               json={"device_id": device, "nonce": "0" * 32}), 200)
            client.post(API + path + "/ack", headers=bearer(tokens), json={"result": "applied"})
        response = mutation(client, method, path, body, headers=headers)
        return response.status_code, response.json() if response.content else None, dict(response.headers)

    rows = bench.policy_samples(api, kid["id"], device, 3, sleep=lambda _: None)
    assert [row[3] for row in rows] == [True] * 3 and all(row[2] != "" for row in rows)
    rules = expect(client.get(API + "/policy/" + kid["id"]), 200)["payload"]["domain_rules"]
    assert all(rule["action"] == "allow" for rule in rules)
    rows = bench.command_samples(api, device, "unlock", 2, sleep=lambda _: None)
    assert [row[3] for row in rows] == ["applied", "applied"]


def test_sql_metacharacters_are_data_and_dashboard_has_no_html_sinks(client, app):
    parent(client)
    hostile = "Bé'); DROP TABLE children;--"
    kid = child(client, hostile)
    assert expect(client.get(API + "/children/" + kid["id"]), 200)["nickname"] == hostile
    assert len(expect(client.get(API + "/children"), 200)["items"]) == 1
    expect(login(client, "parent.one' OR '1'='1", "x"), 422)
    for name in ("index.html", "dashboard.js"):
        source = (ROOT / "dashboard" / name).read_text(encoding="utf-8")
        assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(|new Function", source)
