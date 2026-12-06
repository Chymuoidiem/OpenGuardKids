import _ogk_rust

from .models import Outbox, Policy, PolicyVersion
from .schemas import PolicyDraft, PolicyEnvelope, Quota, SlotMatrix


MAX_ENVELOPE_BYTES = 512 * 1024


def canonical(value):
    return _ogk_rust.canonical(value)


def policy_digest(payload):
    return _ogk_rust.policy_digest(payload)


def signature(key, envelope):
    return _ogk_rust.policy_signature(key, envelope)


def signed_envelope(revision, device, key_id, key):
    return _ogk_rust.signed_envelope(revision, device, key_id, key)


def verify_envelope(envelope, key, *, device_id, child_id, credential_epoch, key_id,
                    previous_version=0, previous_digest=None, trusted_now=None):
    return _ogk_rust.verify_envelope(
        PolicyEnvelope, envelope, key,
        device_id=device_id, child_id=child_id, credential_epoch=credential_epoch,
        key_id=key_id, previous_version=previous_version,
        previous_digest=previous_digest, trusted_now=trusted_now,
    )


def verify_policy_json(raw, key, **binding):
    return _ogk_rust.verify_policy_json(PolicyEnvelope, raw, key, **binding)


def current_revision(db, child_id):
    return _ogk_rust.current_revision(db, Policy, PolicyVersion, child_id)


def default_draft(child):
    return _ogk_rust.default_draft(PolicyDraft, Quota, SlotMatrix, child)


def study_setting(policy):
    return _ogk_rust.study_setting(policy)


def apply_preset(draft, preset):
    """Apply the preset defaults while keeping independently configured rules."""
    return _ogk_rust.apply_preset(PolicyDraft, draft, preset)


def draft_from_payload(payload):
    return _ogk_rust.draft_from_payload(PolicyDraft.model_fields, payload)


def policy_document(draft):
    return _ogk_rust.policy_document(draft)


def build_payload(draft, child_id, policy_id, version, now, actor, previous=None):
    return _ogk_rust.build_payload(draft, child_id, policy_id, version, now, actor, previous)


def save_revision(db, child, draft, actor, now, previous=None):
    return _ogk_rust.save_revision(db, Policy, PolicyVersion, Outbox, child, draft, actor, now, previous)
