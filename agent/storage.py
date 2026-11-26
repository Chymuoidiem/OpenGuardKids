"""Atomic encrypted state and durable, idempotent SQLite event batches."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3
from uuid import uuid4

from .protocol import AGENT_APP_NAME, LEGACY_AGENT_SUBJECTS, Event

MAX_EVENTS = 20000
# High-volume DNS query counts stop first, keeping room for app usage, blocks,
# warnings and locks so a long offline period cannot halt quota enforcement.
DNS_QUERY_LIMIT = MAX_EVENTS - 4000
MAX_AGE = 90 * 86400


class DPAPI:
    """User-scoped DPAPI. The production caller is always LocalSystem."""
    entropy = b"OpenGuard Kids agent state v1"

    def protect(self, data):
        import win32crypt

        return win32crypt.CryptProtectData(data, "OpenGuard Kids", self.entropy, None, None, 1)

    def unprotect(self, data):
        import win32crypt

        return win32crypt.CryptUnprotectData(data, self.entropy, None, None, 1)[1]


class Store:
    def __init__(self, directory: Path, protector, *, publish_removal_proof=False):
        self.path = directory
        self.protector = protector
        self.publish_removal_proof = publish_removal_proof
        with closing(self.connection()) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("""CREATE TABLE IF NOT EXISTS agent_state (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1), blob BLOB NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS queued (
                id INTEGER PRIMARY KEY, ts INTEGER NOT NULL,
                batch_id TEXT, blob BLOB NOT NULL)""")
            db.execute("CREATE TABLE IF NOT EXISTS quota_state (singleton INTEGER PRIMARY KEY CHECK(singleton=1), blob BLOB NOT NULL)")

    def connection(self):
        db = sqlite3.connect(self.path / "agent.sqlite3")
        db.execute("PRAGMA busy_timeout=3000")
        db.execute("PRAGMA secure_delete=ON")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def seal(self, data):
        return self.protector.protect(json.dumps(data, ensure_ascii=False, allow_nan=False).encode())

    def unseal(self, raw):
        return json.loads(self.protector.unprotect(raw))

    def read(self):
        with closing(self.connection()) as db:
            row = db.execute("SELECT blob FROM agent_state WHERE singleton=1").fetchone()
            return self.unseal(row[0]) if row else {}

    @staticmethod
    def installation_proof(directory):
        import win32crypt

        path = directory / "removal-proof.dpapi"
        if path.is_file():
            return win32crypt.CryptUnprotectData(path.read_bytes(), None, None, None, 1)[1].decode("ascii")
        return None

    def write_removal_proof(self, proof):
        if not self.publish_removal_proof or not proof:
            return
        path = self.path / "removal-proof.dpapi"
        if path.exists() and self.installation_proof(self.path) == proof:
            return
        import win32crypt

        pending = path.with_suffix(".pending")
        pending.write_bytes(win32crypt.CryptProtectData(proof.encode("ascii"), "OpenGuard Kids",
                                                       None, None, None, 5))
        pending.replace(path)

    def write(self, data):
        self.write_removal_proof(data.get("proof"))
        sealed = self.seal(data)
        with closing(self.connection()) as db, db:
            db.execute("""INSERT INTO agent_state(singleton, blob) VALUES(1, ?)
                          ON CONFLICT(singleton) DO UPDATE SET blob=excluded.blob""", (sealed,))

    def add_event(self, value):
        event = Event.model_validate(value)
        limit = DNS_QUERY_LIMIT if event.type == "domain_query" else MAX_EVENTS
        with closing(self.connection()) as db, db:
            if db.execute("SELECT count(*) FROM queued").fetchone()[0] >= limit:
                return False
            db.execute("INSERT INTO queued(ts, blob) VALUES (?, ?)",
                       (event.ts, self.seal(event.model_dump(mode="json"))))
            return True

    def count(self):
        with closing(self.connection()) as db:
            return db.execute("SELECT count(*) FROM queued").fetchone()[0]

    @staticmethod
    def _prune(db, stamp):
        # Never change the contents under a retry ID, even if one item ages out.
        db.execute("""DELETE FROM queued WHERE ts <= ? OR batch_id IN
                      (SELECT batch_id FROM queued WHERE ts <= ?)""",
                   (stamp - MAX_AGE,) * 2)

    def prune(self, stamp):
        with closing(self.connection()) as db, db:
            self._prune(db, stamp)

    def batch(self, trusted_now):
        with closing(self.connection()) as db, db:
            self._prune(db, trusted_now)
            head = db.execute("SELECT batch_id FROM queued ORDER BY id LIMIT 1").fetchone()
            if head is None:
                return None
            batch_id = head[0]
            if batch_id is None:
                batch_id = str(uuid4())
                events = []
                rows = db.execute("SELECT id, blob FROM queued WHERE batch_id IS NULL ORDER BY id LIMIT 100").fetchall()
                for identity, blob in rows:
                    value = self.unseal(blob)
                    if value["subject"] in LEGACY_AGENT_SUBJECTS:
                        value["subject"] = AGENT_APP_NAME
                        blob = self.seal(Event.model_validate(value).model_dump(mode="json"))
                        db.execute("UPDATE queued SET blob=? WHERE id=?", (blob, identity))
                    events.append(value)
                db.execute("""UPDATE queued SET batch_id=? WHERE id IN
                              (SELECT id FROM queued WHERE batch_id IS NULL ORDER BY id LIMIT 100)""", (batch_id,))
                return {"batch_id": batch_id, "events": events}
            # A batch with an assigned ID may already have a server receipt.
            rows = db.execute("SELECT blob FROM queued WHERE batch_id=? ORDER BY id", (batch_id,)).fetchall()
            return {"batch_id": batch_id, "events": [self.unseal(row[0]) for row in rows]}

    def ack(self, batch_id):
        with closing(self.connection()) as db, db:
            db.execute("DELETE FROM queued WHERE batch_id=?", (batch_id,))

    def clear(self, pending=None):
        with closing(self.connection()) as db, db:
            db.execute("DELETE FROM queued")
            db.execute("DELETE FROM agent_state")
            db.execute("DELETE FROM quota_state")
            if pending:
                db.execute("INSERT INTO agent_state VALUES (1, ?)", (self.seal(pending),))
        if self.publish_removal_proof:
            if not pending or not pending.get("retired_proof"):
                for name in ("removal-proof.dpapi", "removal-proof.pending"):
                    (self.path / name).unlink(missing_ok=True)
        with closing(self.connection()) as db:
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    def read_quota(self):
        with closing(self.connection()) as db:
            row = db.execute("SELECT blob FROM quota_state WHERE singleton=1").fetchone()
            return self.unseal(row[0]) if row else {}

    def write_quota(self, value):
        sealed = self.seal(value)
        with closing(self.connection()) as db, db:
            db.execute("INSERT INTO quota_state VALUES (1, ?) ON CONFLICT(singleton) DO UPDATE SET blob=excluded.blob", (sealed,))
