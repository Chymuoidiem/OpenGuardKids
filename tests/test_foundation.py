import copy
from datetime import datetime, timezone
import json
from types import SimpleNamespace
from uuid import uuid4

from alembic import command
from cryptography.exceptions import InvalidTag
from pydantic import ValidationError
import pytest
from sqlalchemy import inspect, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from server.app.db import make_engine
from server.app.models import Child, PolicyVersion
from server.app.policy import build_payload, canonical, default_draft, policy_digest, signature, verify_policy_json
from server.app.schemas import AppRule, DomainRule, SlotMatrix
from server.app.security import decrypt, encrypt
from server.seed import DEMO_LOGIN, seed_demo

from conftest import API, ORIGIN, PASSWORD, expect, login, migration_config


def test_migration_wal_foreign_keys_and_event_contract(config):
    cfg = migration_config(config.database_url)
    command.upgrade(cfg, "head")
    command.check(cfg)
    engine = make_engine(config.database_url)
    try:
        with engine.connect() as conn:
            assert conn.scalar(text("PRAGMA journal_mode")) == "wal"
            assert conn.scalar(text("PRAGMA foreign_keys")) == 1
            schema = inspect(conn)
            assert [column["name"] for column in schema.get_columns("events")] == [
                "ts", "device_id", "child_id", "type", "subject", "duration_sec", "policy_id",
            ]
            assert len(schema.get_foreign_keys("events")) == 3
            assert {item["name"] for item in schema.get_check_constraints("events")} == {
                "ck_event_type", "ck_event_duration",
            }
            with pytest.raises(IntegrityError):
                conn.execute(text("INSERT INTO children VALUES ('id','missing','Demo','6-11','UTC','active',1)"))
    finally:
        engine.dispose()
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")
    command.check(cfg)


def test_seed_idempotent_and_login(config, clock, app, client):
    from dataclasses import replace

    with pytest.raises(ValueError):
        seed_demo(config, PASSWORD)
    loopback = replace(config, origin="https://localhost:8443", demo=True)
    assert seed_demo(loopback, PASSWORD, timestamp=clock())
    assert not seed_demo(loopback, "should not overwrite the demo password", timestamp=clock())
    expect(login(client, DEMO_LOGIN), 200)
    assert len(expect(client.get(API + "/children"), 200)["items"]) == 2
    with Session(app.state.engine) as db:
        assert len(db.scalars(select(Child)).all()) == len(db.scalars(select(PolicyVersion)).all()) == 2
        with pytest.raises(IntegrityError, match="immutable"):
            db.execute(text("UPDATE policy_versions SET digest = 'modified'"))


def test_openapi_and_https_required(app, client):
    from fastapi.testclient import TestClient

    schema = expect(client.get("/openapi.json"), 200)
    assert schema["components"]["schemas"]["PolicyEnvelope"]["additionalProperties"] is False
    assert schema["components"]["schemas"]["EnrollComplete"]["additionalProperties"] is False
    assert "201" in schema["paths"][API + "/enroll/complete"]["post"]["responses"]
    with TestClient(app, base_url=ORIGIN.replace("https", "http")) as plain:
        assert expect(plain.get(API + "/auth/csrf"), 400)["code"] == "https_required"


def test_rfc8785_canonical_order_and_string_encoding():
    assert canonical({"\uffff": "a", "😀": "á", "a": [True, None, 1]}) == (
        '{"a":[true,null,1],"😀":"á","\uffff":"a"}'.encode()
    )


def test_verify_tamper_wrong_identity_duplicate_json_and_expiry():
    child = SimpleNamespace(id=str(uuid4()), timezone="Asia/Ho_Chi_Minh")
    device_id, key_id, revision, actor = (str(uuid4()) for _ in range(4))
    timestamp = int(datetime(2026, 11, 13, tzinfo=timezone.utc).timestamp())
    payload = build_payload(default_draft(child), child.id, revision, 2, timestamp, actor)
    envelope = {"schema_version": 1, "device_id": device_id, "credential_epoch": 1,
                "key_id": key_id, "payload": payload}
    key = bytes(range(32))
    envelope["mac"] = signature(key, envelope)
    binding = dict(device_id=device_id, child_id=child.id, credential_epoch=1, key_id=key_id,
                   previous_version=2, previous_digest=policy_digest(payload))
    raw = json.dumps(envelope).encode()
    assert verify_policy_json(raw, key, **binding, trusted_now=timestamp)
    assert not verify_policy_json(raw, key, **binding, trusted_now=timestamp - 1)
    for name, value in (("device_id", str(uuid4())), ("child_id", str(uuid4())),
                        ("credential_epoch", 2), ("key_id", str(uuid4())), ("previous_version", 3),
                        ("previous_digest", "0" * 64)):
        assert not verify_policy_json(raw, key, **(binding | {name: value}))
    assert not verify_policy_json(raw, b"\xff" * 32, **binding)
    assert not verify_policy_json(b'{"schema_version":1,' + raw[1:], key, **binding)
    edited = copy.deepcopy(envelope)
    edited["payload"]["quota"]["weekday_sec"] = 30
    assert not verify_policy_json(json.dumps(edited).encode(), key, **binding)
    edited.pop("mac")
    edited["payload"]["schedule"]["days"] = []
    edited["mac"] = signature(key, edited)
    assert not verify_policy_json(json.dumps(edited).encode(), key, **(binding | {"previous_version": 0}))


def test_policy_rule_normalization_and_strict_schedule():
    fields = dict(id=str(uuid4()), action="block")
    rule = DomainRule(domain="Ví-dụ.EXAMPLE.", **fields)
    assert rule.domain.startswith("xn--") and rule.domain.endswith(".example")
    for domain in ("example.com/path", "https://example.com", "127.0.0.1", "example.com.."):
        with pytest.raises(ValidationError):
            DomainRule(domain=domain, **fields)
    with pytest.raises(ValidationError):
        SlotMatrix(days=[[1] * 48] * 7)
    with pytest.raises(ValidationError):
        AppRule(name="ß" * 32 + ".exe", **fields)


def test_aes_gcm_rejects_tampering_and_wrong_purpose():
    key = bytes(range(32))
    first = encrypt(key, "record/1", b"material")
    second = encrypt(key, "record/1", b"material")
    assert first != second
    assert decrypt(key, "record/1", first) == b"material"
    with pytest.raises(InvalidTag):
        decrypt(key, "record/2", first)
    with pytest.raises(InvalidTag):
        decrypt(key, "record/1", first[:-1] + bytes([first[-1] ^ 1]))


def test_failed_privacy_maintenance_is_logged_and_shuts_down_cleanly(app, monkeypatch, caplog):
    # Any failure of one 90-day cleanup run (here a corrupt deletion journal) is logged; it must
    # not kill the maintenance task, whose error used to surface only when the server stopped.
    from fastapi.testclient import TestClient
    from server.app import privacy

    from threading import Event

    ran = Event()

    def broken(*args):
        ran.set()
        raise RuntimeError("Deletion journal is corrupt; refusing to start without erasure history")

    monkeypatch.setattr(privacy, "clean_expired", broken)
    with TestClient(app, base_url=ORIGIN) as client:
        assert ran.wait(10)
        expect(client.get(API + "/auth/csrf"), 200)
    assert "Privacy maintenance failed" in caplog.text
