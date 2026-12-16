"""Trung tâm điều khiển shows the demo.parent password and can reset it (server/seed/reset.py)."""
from dataclasses import replace
import json
import os
import sys

from sqlalchemy import select
from sqlalchemy.orm import Session

import start_openguardkids as launcher
from server.app.db import make_engine
from server.app.models import User
from server.app.security import password_ok
from server.seed import DEMO_LOGIN, seed_demo
from server.seed.reset import main as reset_main, reset_demo_password
from conftest import API, PASSWORD, ROOT, expect, login, migration_config


def seeded(config, clock):
    loopback = replace(config, origin="https://localhost:8443", demo=True)
    assert seed_demo(loopback, PASSWORD, timestamp=clock())


def test_reset_gives_a_new_password_and_signs_out_open_sessions(config, clock, app, client):
    seeded(config, clock)
    expect(login(client, DEMO_LOGIN), 200)
    expect(client.get(API + "/auth/me"), 200)
    with Session(app.state.engine) as db:
        user = db.scalar(select(User).where(User.login_normalized == DEMO_LOGIN))
        user.failed_count, user.locked_until = 5, clock() + 3600
        db.commit()

    password = reset_demo_password(config.database_url, timestamp=clock())
    assert len(password) == 16 and password != PASSWORD
    assert client.get(API + "/auth/me").status_code == 401  # the open dashboard session is signed out
    assert login(client, DEMO_LOGIN).status_code == 401      # old password no longer works
    expect(login(client, DEMO_LOGIN, password), 200)          # new one does, lock cleared


def test_reset_command_reports_missing_demo_account(config, app, capsys):
    assert reset_main(["--database-url", config.database_url]) == 1
    assert "demo.parent" in json.loads(capsys.readouterr().out)["error"]


def test_launcher_reads_the_password_from_the_start_log():
    lan_line = "Mật khẩu LAN mới (hãy lưu lại): Abc-123_xyz"
    assert launcher.parent_password_from_log(lan_line, lan=True) == "Abc-123_xyz"
    assert launcher.parent_password_from_log("Created: demo.parent", lan=False) == launcher.LOCAL_DEMO_PASSWORD
    assert launcher.parent_password_from_log("Created: demo.parent", lan=True) is None
    assert launcher.parent_password_from_log("Already exists: demo.parent", lan=False) is None


def test_launcher_uses_the_same_database_as_run_app(tmp_path):
    import pytest

    assert launcher.parent_database_path(tmp_path, lan=True) is None
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "lan.sqlite3").write_bytes(b"")
    assert launcher.parent_database_path(tmp_path, lan=True) == tmp_path / "data" / "lan.sqlite3"
    assert launcher.parent_database_path(tmp_path, lan=False) is None
    # Data in both places: run_app.ps1 refuses to start, so the launcher must not reset either copy.
    (tmp_path / "lan.sqlite3").write_bytes(b"")
    with pytest.raises(ValueError, match="cả thư mục gốc và data"):
        launcher.parent_database_path(tmp_path, lan=True)
    with pytest.raises(ValueError):
        launcher.reset_parent_password(tmp_path, lan=True)
    # Older layout only in the project root (database, or just its key) is used, as in run_app.ps1.
    (tmp_path / "data" / "lan.sqlite3").unlink()
    assert launcher.parent_database_path(tmp_path, lan=True) == tmp_path / "lan.sqlite3"
    (tmp_path / "demo-master.key").write_bytes(b"")
    (tmp_path / "data" / "demo.sqlite3").write_bytes(b"")
    with pytest.raises(ValueError):
        launcher.parent_database_path(tmp_path, lan=False)


def test_launcher_log_never_shows_the_password():
    line = "Mật khẩu LAN mới (hãy lưu lại): Abc-123_xyz"
    redacted = launcher.redact_parent_password(line)
    assert "Abc-123_xyz" not in redacted and "••••" in redacted
    assert launcher.parent_password_from_log(redacted, lan=True) != "Abc-123_xyz"
    assert launcher.redact_parent_password("[3/6] Khởi tạo cơ sở dữ liệu") == "[3/6] Khởi tạo cơ sở dữ liệu"


def test_launcher_shows_a_password_only_for_its_own_server():
    assert launcher.parent_password_belongs_to(True, "lan-parent")
    assert not launcher.parent_password_belongs_to(True, "localhost")   # LAN password after switching
    assert launcher.parent_password_belongs_to(False, "localhost")
    assert not launcher.parent_password_belongs_to(False, "lan-parent")
    assert not launcher.parent_password_belongs_to(None, "localhost")


def test_launcher_reset_runs_the_reset_command(config, clock, tmp_path, monkeypatch):
    from alembic import command

    database = tmp_path / "data" / "lan.sqlite3"
    database.parent.mkdir()
    lan = replace(config, database_url="sqlite:///" + database.as_posix(), origin="https://localhost:8443", demo=True)
    command.upgrade(migration_config(lan.database_url), "head")
    assert seed_demo(lan, PASSWORD, timestamp=clock())
    monkeypatch.setattr(launcher, "find_venv_python", lambda root: sys.executable)
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    monkeypatch.setattr(launcher.child_inst, "utf8_subprocess_env", lambda: env)

    password = launcher.reset_parent_password(tmp_path, lan=True)
    assert len(password) == 16
    engine = make_engine(lan.database_url)
    try:
        with Session(engine) as db:
            user = db.scalar(select(User).where(User.login_normalized == DEMO_LOGIN))
            assert password_ok(user.password_hash, password) and not password_ok(user.password_hash, PASSWORD)
    finally:
        engine.dispose()


def test_launcher_reset_explains_a_missing_database(tmp_path):
    try:
        launcher.reset_parent_password(tmp_path, lan=True)
    except ValueError as exc:
        assert "bật server" in str(exc)
    else:
        raise AssertionError("expected ValueError")
