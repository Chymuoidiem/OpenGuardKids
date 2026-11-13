import hmac

import rfc8785
from sqlalchemy import select

from .json_input import parse_json
from .models import Outbox, Policy, PolicyVersion
from .schemas import PolicyDraft, PolicyEnvelope, Quota, SlotMatrix, utc_text
from .security import digest, encode, new_id


# The server adds actor and revision metadata to a request body of up to 256 KiB.
MAX_ENVELOPE_BYTES = 512 * 1024


def canonical(value):
    return rfc8785.dumps(value)


def policy_digest(payload):
    return digest(canonical(payload))


def signature(key, envelope):
    return encode(hmac.digest(key, b"OGK:policy:v1\0" + canonical(envelope), "sha256"))


def signed_envelope(revision, device, key_id, key):
    envelope = {
        "schema_version": 1,
        "device_id": device.id,
        "credential_epoch": device.credential_epoch,
        "key_id": key_id,
        "payload": revision.payload,
    }
    return {**envelope, "mac": signature(key, envelope)}


def verify_envelope(envelope, key, *, device_id, child_id, credential_epoch, key_id,
                    previous_version=0, previous_digest=None, trusted_now=None):
    fields = {"schema_version", "device_id", "credential_epoch", "key_id", "payload", "mac"}
    if not isinstance(envelope, dict) or envelope.keys() != fields:
        return False
    unsigned = {name: value for name, value in envelope.items() if name != "mac"}
    payload = envelope["payload"]
    mac = envelope["mac"]
    if not isinstance(payload, dict) or not isinstance(mac, str) or not mac.isascii():
        return False
    version = payload.get("version")
    if (type(envelope["schema_version"]) is not int or envelope["schema_version"] != 1
            or envelope["device_id"] != device_id or envelope["key_id"] != key_id
            or type(envelope["credential_epoch"]) is not int
            or envelope["credential_epoch"] != credential_epoch
            or payload.get("child_id") != child_id or type(version) is not int
            or not 1 <= version <= 2**53 - 1 or version < previous_version):
        return False
    try:
        if version == previous_version and previous_digest != policy_digest(payload):
            return False
        if not hmac.compare_digest(mac, signature(key, unsigned)):
            return False
        validated = PolicyEnvelope.model_validate(envelope)
        normalized = validated.model_dump(mode="json")
        if "f2" not in payload:
            normalized["payload"].pop("f2")
        if normalized != envelope:
            return False
        return trusted_now is None or validated.payload.effective_at <= utc_text(trusted_now)
    except (ValueError, TypeError, RecursionError):
        return False


def verify_policy_json(raw, key, **binding):
    try:
        return verify_envelope(parse_json(raw, max_bytes=MAX_ENVELOPE_BYTES), key, **binding)
    except (ValueError, RecursionError):
        return False


def current_revision(db, child_id):
    return db.scalar(
        select(PolicyVersion).join(
            Policy, (Policy.child_id == PolicyVersion.child_id)
            & (Policy.current_version == PolicyVersion.version),
        ).where(Policy.child_id == child_id)
    )


def default_draft(child):
    return PolicyDraft(
        timezone=child.timezone, quota=Quota(),
        schedule=SlotMatrix(days=[[True] * 48 for _ in range(7)]),
    )


def build_payload(draft, child_id, policy_id, version, now, actor, previous=None):
    payload = draft.model_dump(mode="json")
    if payload["f2"] is None:
        del payload["f2"]
    for field, keys in (
        ("application_rules", ("id",)),
        ("domain_rules", ("id", "domain")),
        ("group_budgets", ("group_id",)),
    ):
        rules = payload[field]
        for key in keys:
            if len({item[key] for item in rules}) != len(rules):
                raise ValueError(f"Duplicate {field}.{key}")
        old_by_id = {item["id"]: item for item in (previous or {}).get(field, []) if "id" in item}
        for rule in rules:
            if "id" in rule:
                old = old_by_id.get(rule["id"])
                rule["actor"] = old["actor"] if old and all(old[k] == v for k, v in rule.items()) else actor
        rules.sort(key=lambda item: item[keys[-1]])
    payload["safesearch"]["providers"] = sorted(set(payload["safesearch"]["providers"]))
    payload["warnings"]["thresholds_sec"] = sorted(set(payload["warnings"]["thresholds_sec"]), reverse=True)
    return {
        **payload, "policy_id": policy_id, "child_id": child_id, "version": version,
        "issued_at": utc_text(now), "effective_at": utc_text(now),
        "freshness": {"max_offline_sec": 259200, "behavior": "fail_open"},
        "offline_grant_refs": [], "permanent_exceptions": [],
    }


def save_revision(db, child, draft, actor, now, previous=None):
    version = 1 if previous is None else previous.version + 1
    revision_id = new_id()
    payload = build_payload(draft, child.id, revision_id, version, now, actor,
                            None if previous is None else previous.payload)
    if previous is None:
        db.add(Policy(child_id=child.id, current_version=version))
        db.flush()
    else:
        db.get(Policy, child.id).current_version = version
    revision = PolicyVersion(
        id=revision_id, child_id=child.id, version=version, payload=payload,
        digest=policy_digest(payload), created_at=now, effective_at=now,
    )
    db.add(revision)
    db.add(Outbox(id=new_id(), topic="policy.updated", target=child.id,
                  payload={"version": version}, created_at=now))
    return revision
