"""Launcher tab "Tài khoản phụ huynh": list and delete parent accounts of a local server database."""
from pathlib import Path
from types import SimpleNamespace
import threading

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from conftest import API, PASSWORD, child, enroll, expect, login, mutation, parent
from server.app.models import Audit
from server.seed.accounts import delete_parent_account, list_parent_accounts
from server.seed.register import create_parent_account
from test_task5 import capability

ROOT = Path(__file__).resolve().parents[1]


def accounts(config):
    return {row["login"]: row for row in list_parent_accounts(config.database_url)}


def test_list_shows_accounts_profiles_and_devices_without_secrets(app, client, config):
    parent(client, "me.an")
    kid = child(client, "Bé An")
    enroll(client, kid["id"])
    create_parent_account(config.database_url, config.master_key, "bo.minh", PASSWORD)
    rows = accounts(config)
    assert set(rows) == {"me.an", "bo.minh"}
    assert (rows["me.an"]["children"], rows["me.an"]["devices"]) == (1, 1)
    assert rows["me.an"]["last_login"] is not None and rows["bo.minh"]["last_login"] is None
    assert rows["bo.minh"]["children"] == 0 and rows["bo.minh"]["demo"] is False
    assert not any("hash" in key or "password" in key for row in rows.values() for key in row)


def test_delete_account_signs_out_open_sessions_and_allows_the_name_again(app, client, config):
    create_parent_account(config.database_url, config.master_key, "abc", PASSWORD)
    expect(login(client, "abc"), 200)
    expect(client.get(API + "/children"), 200)
    assert delete_parent_account(config.database_url, config.master_key, "ABC") == {"deleted": "abc"}
    assert "abc" not in accounts(config)
    expect(client.get(API + "/children"), 401)          # the open dashboard is signed out
    expect(login(client, "abc"), 401)
    with Session(app.state.engine) as db:
        entry = db.scalar(select(Audit).where(Audit.action == "parent.deleted"))
        assert entry.new_redacted == {"login": "abc", "by": "local-launcher"}
    create_parent_account(config.database_url, config.master_key, "abc", PASSWORD)
    assert "abc" in accounts(config)


def test_delete_refuses_accounts_children_still_depend_on(app, client, config):
    parent(client, "me.an")
    kid = child(client, "Bé An")
    with pytest.raises(PermissionError, match="còn 1 hồ sơ trẻ"):
        delete_parent_account(config.database_url, config.master_key, "me.an")
    with pytest.raises(PermissionError, match="tài khoản mẫu"):
        delete_parent_account(config.database_url, config.master_key, "demo.parent")
    with pytest.raises(LookupError):
        delete_parent_account(config.database_url, config.master_key, "khong.co")
    # After the parent erases the profile on the web (no paired device: the erasure completes at once),
    # the account can go.
    expect(mutation(client, "POST", "/privacy/deletion",
                    {"child_id": kid["id"], "confirm": True, **capability(client, "data-delete")}), 202)
    assert accounts(config)["me.an"]["children"] == 0
    assert delete_parent_account(config.database_url, config.master_key, "me.an") == {"deleted": "me.an"}


def test_delete_waits_for_devices_to_acknowledge_an_erasure(app, client, config):
    parent(client, "me.an")
    kid = child(client, "Bé An")
    enroll(client, kid["id"])
    job = expect(mutation(client, "POST", "/privacy/deletion",
                          {"child_id": kid["id"], "confirm": True, **capability(client, "data-delete")}), 202)
    assert job["completed_at"] is None
    with pytest.raises(PermissionError, match="chờ Máy Con xác nhận"):
        delete_parent_account(config.database_url, config.master_key, "me.an")


def test_launcher_bridge_lists_and_deletes_with_typed_confirmation(monkeypatch, tmp_path):
    from server.app import desktop_bridge as bridge_module

    calls = []
    servers = {"lan": [{"login": "abc", "children": 0}], "localhost": None}
    bridge = bridge_module.OpenGuardBridgeAPI.__new__(bridge_module.OpenGuardBridgeAPI)
    bridge._lock = threading.RLock()
    bridge._root = tmp_path
    bridge._launcher = SimpleNamespace(
        list_parent_accounts=lambda root: servers,
        delete_parent_account=lambda root, *, lan, login: calls.append((lan, login)) or login)
    logs = []
    bridge.enqueue_log = logs.append
    assert bridge.list_parent_accounts() == {"ok": True, "servers": servers}
    with pytest.raises(ValueError, match="gõ đúng"):
        bridge.delete_parent_account("lan", "abc", "ab")
    with pytest.raises(ValueError, match="Server"):
        bridge.delete_parent_account("cloud", "abc", "abc")
    assert calls == []
    assert bridge.delete_parent_account("lan", "abc", " ABC ")["servers"] == servers
    assert calls == [(True, "abc")] and "Đã xóa tài khoản abc trên Server LAN / VM" in logs[-1]

    html = (ROOT / "ui" / "index.html").read_text(encoding="utf-8")
    for marker in ('id="account-list"', 'id="btn-refresh-accounts"', 'id="modal-delete-fields"',
                   'id="delete-account-confirm"'):
        assert marker in html
    script = (ROOT / "ui" / "app.js").read_text(encoding="utf-8")
    assert "api.list_parent_accounts(" in script and "api.delete_parent_account(" in script


def test_launcher_runs_the_account_tool_on_a_real_database(app, client, config, tmp_path, monkeypatch):
    import shutil
    import start_openguardkids as launcher

    parent(client, "me.an")
    create_parent_account(config.database_url, config.master_key, "abc", PASSWORD)
    root = tmp_path / "root"
    (root / "data").mkdir(parents=True)
    database = Path(config.database_url.removeprefix("sqlite:///"))
    for suffix in ("", "-wal", "-shm"):
        source = database.with_name(database.name + suffix)
        if source.exists():
            shutil.copy(source, root / "data" / ("lan.sqlite3" + suffix))
    import base64
    (root / "data" / "lan-master.key").write_bytes(base64.urlsafe_b64encode(config.master_key))
    monkeypatch.setattr(launcher, "find_venv_python", lambda _root: Path(__import__("sys").executable))
    monkeypatch.setattr(launcher.subprocess, "run", _run_in(ROOT, launcher.subprocess.run))
    listed = launcher.list_parent_accounts(root)
    assert listed["localhost"] is None
    assert {row["login"] for row in listed["lan"]} == {"me.an", "abc"}
    assert launcher.delete_parent_account(root, lan=True, login="abc") == "abc"
    assert {row["login"] for row in launcher.list_parent_accounts(root)["lan"]} == {"me.an"}
    with pytest.raises(ValueError, match="tài khoản mẫu"):
        launcher.delete_parent_account(root, lan=True, login="demo.parent")


def _run_in(project_root, real_run):
    """Run the account tool from the project root so `-m server.seed.accounts` resolves."""
    def run(command, *args, **kwargs):
        kwargs["cwd"] = str(project_root)
        return real_run(command, *args, **kwargs)
    return run
