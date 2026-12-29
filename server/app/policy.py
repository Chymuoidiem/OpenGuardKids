import hmac

import rfc8785
from sqlalchemy import select

from .json_input import parse_json
from .models import Outbox, Policy, PolicyVersion
from .schemas import PolicyDraft, PolicyEnvelope, Quota, SlotMatrix, utc_text
from .security import digest, encode, new_id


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
        for field in ("f2", "access"):
            if field not in payload:
                normalized["payload"].pop(field)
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


def study_setting(policy):
    return (policy.get("access") or {}).get("study")


def apply_preset(draft, preset):
    """Apply the preset defaults while keeping independently configured rules."""
    minutes = {"strict": (60, 90), "balanced": (120, 120), "relaxed": (None, None)}
    weekday, weekend = minutes[preset]
    draft["quota"] = {"weekday_sec": None if weekday is None else 60 * weekday,
                      "weekend_sec": None if weekend is None else 60 * weekend}
    access = draft.get("access") or {}
    draft["access"] = {
        "preset": preset,
        "category_windows": access.get("category_windows", {}),
        "study": access.get("study"),
        "category_filter_enabled": True,
        "category_actions": {
            "education": "allow",
            "entertainment": {"strict": "block", "balanced": "timed", "relaxed": "allow"}[preset],
            "games": {"strict": "block", "balanced": "timed", "relaxed": "allow"}[preset],
            "social": {"strict": "block", "balanced": "timed", "relaxed": "allow"}[preset],
        },
    }
    draft["f2"] = (draft.get("f2") or {}) | {
        "default_app_action": "block" if preset == "strict" else "allow",
    }
    draft["default_unknown_domain_action"] = "allow" if preset == "relaxed" else "block_with_review"
    if preset == "relaxed":
        draft["schedule"] = {"days": [[True] * 48 for _ in range(7)]}
        draft["group_budgets"] = [row for row in draft["group_budgets"]
                                  if row["group_id"] == "education" and study_setting(draft) is not None]
    return PolicyDraft.model_validate(draft)


def draft_from_payload(payload):
    draft = {field: payload[field] for field in PolicyDraft.model_fields if field in payload}
    for field in ("application_rules", "domain_rules"):
        draft[field] = [{name: value for name, value in rule.items() if name != "actor"}
                        for rule in draft[field]]
    return draft


def policy_document(draft):
    payload = draft.model_dump(mode="json")
    for field in ("f2", "access"):
        if payload[field] is None:
            del payload[field]
    return payload


def build_payload(draft, child_id, policy_id, version, now, actor, previous=None):
    payload = policy_document(draft)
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
                # A reason explains one decision. Unless the parent rewrote it, it must not survive the
                # opposite one: the child would read why a site was allowed on the page that blocks it (D114).
                if (old and rule.get("reason") and old["action"] != rule["action"]
                        and old.get("reason") == rule["reason"]):
                    rule["reason"] = None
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
