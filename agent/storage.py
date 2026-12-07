"""Atomic encrypted state and durable, idempotent SQLite event batches."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3
from uuid import uuid4

import _ogk_rust

from .protocol import AGENT_APP_NAME, LEGACY_AGENT_SUBJECTS, Event

MAX_EVENTS = 20000
DNS_QUERY_LIMIT = MAX_EVENTS - 4000
MAX_AGE = 90 * 86400


class DPAPI:
    """User-scoped DPAPI. The production caller is always LocalSystem."""
    entropy = b"OpenGuard Kids agent state v1"

    def protect(self, data):
        return _ogk_rust.dpapi_protect(self.entropy, data)

    def unprotect(self, data):
        return _ogk_rust.dpapi_unprotect(self.entropy, data)


_ORIG_DPAPI_PROTECT = DPAPI.protect
_ORIG_DPAPI_UNPROTECT = DPAPI.unprotect


class Store:
    def __init__(self, directory: Path, protector, *, publish_removal_proof=False):
        _ogk_rust.store_init(self, directory, protector, publish_removal_proof=publish_removal_proof)

    def connection(self):
        return _ogk_rust.store_connection(self)

    def seal(self, data):
        return _ogk_rust.store_seal(self, data)

    def unseal(self, raw):
        return _ogk_rust.store_unseal(self, raw)

    def read(self):
        return _ogk_rust.store_read(self)

    @staticmethod
    def installation_proof(directory):
        return _ogk_rust.store_installation_proof(directory)

    def write_removal_proof(self, proof):
        return _ogk_rust.store_write_removal_proof(self, proof)

    def write(self, data):
        return _ogk_rust.store_write(self, data)

    def add_event(self, value):
        return _ogk_rust.store_add_event(self, value)

    def count(self):
        return _ogk_rust.store_count(self)

    @staticmethod
    def _prune(db, stamp):
        return _ogk_rust.store_prune_sql(db, stamp)

    def prune(self, stamp):
        return _ogk_rust.store_prune(self, stamp)

    def batch(self, trusted_now):
        return _ogk_rust.store_batch(self, trusted_now)

    def ack(self, batch_id):
        return _ogk_rust.store_ack(self, batch_id)

    def clear(self, pending=None):
        return _ogk_rust.store_clear(self, pending=pending)

    def read_quota(self):
        return _ogk_rust.store_read_quota(self)

    def write_quota(self, value):
        return _ogk_rust.store_write_quota(self, value)
