"""Profile erasure with proof-bound cleanup on an agent's next connection."""
from threading import RLock
from typing import Annotated, Literal
from uuid import UUID

import _ogk_rust
from fastapi import APIRouter, Request
from pydantic import StringConstraints

from .schemas import Capability, Closed

router = APIRouter(tags=["privacy"])
ACTIVITY_AGE = 90 * 86400
JOURNAL_GUARD = RLock()


def append_journal(path, record):
    """Durably append one pseudonymous erasure record before the database commit."""
    return _ogk_rust.append_journal(path, record)


def read_journal(path):
    return _ogk_rust.read_journal(path)


def reapply_deletions(database, path):
    """Replay erasures and device ACKs recorded after the restored backup was taken."""
    return _ogk_rust.privacy_reapply_deletions(database, path)


def prune_journal(path, stamp):
    return _ogk_rust.prune_journal(path, stamp)


class Deletion(Capability):
    child_id: UUID
    confirm: Literal[True]


class InstallationProof(Closed):
    proof: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]


class DeletionAck(InstallationProof):
    job_id: UUID


def proof_hash(key, fingerprint):
    return _ogk_rust.privacy_proof_hash(key, fingerprint)


def job_view(db, job):
    return _ogk_rust.privacy_job_view(db, job)


def purge_child(db, child_id, devices):
    return _ogk_rust.privacy_purge_child(db, child_id, devices)


@router.post("/privacy/deletion", status_code=202)
def start_deletion(body: Deletion, request: Request):
    return _ogk_rust.privacy_start_deletion(body, request)


@router.get("/privacy/deletion")
def list_deletions(request: Request):
    return _ogk_rust.privacy_list_deletions(request)


@router.get("/privacy/deletion/{job_id}")
def read_deletion(job_id: UUID, request: Request):
    return _ogk_rust.privacy_read_deletion(job_id, request)


def target_for(db, request, proof):
    return _ogk_rust.privacy_target_for(db, request, proof)


@router.post("/device-control/check")
def check(body: InstallationProof, request: Request):
    return _ogk_rust.privacy_check(body, request)


@router.post("/device-control/deletion-ack", status_code=204)
def ack(body: DeletionAck, request: Request):
    return _ogk_rust.privacy_ack(body, request)


def clean_expired(database, stamp, journal=None):
    """Prune raw activity and expired operational metadata on every maintenance run."""
    return _ogk_rust.privacy_clean_expired(database, stamp, journal)


def main():
    """Operator command after restoring a database backup; the server also replays on start."""
    return _ogk_rust.privacy_main()


if __name__ == "__main__":
    main()
