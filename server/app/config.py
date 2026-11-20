from dataclasses import dataclass, field
import base64
import os
from urllib.parse import urlsplit


@dataclass(frozen=True)
class Settings:
    database_url: str
    master_key: bytes = field(repr=False)
    origin: str = "https://localhost:8443"
    allow_registration: bool = False
    demo: bool = False
    # Append-only erasure journal kept outside database backups. It is replayed on
    # startup so restoring an older database cannot resurrect an erased profile.
    deletion_journal: str | None = None

    @property
    def journal_path(self):
        from pathlib import Path

        if self.deletion_journal:
            return Path(self.deletion_journal)
        return Path(self.database_url.removeprefix("sqlite:///") + ".deletions.jsonl")

    def __post_init__(self):
        origin = urlsplit(self.origin)
        if (origin.scheme != "https" or not origin.hostname or origin.username is not None
                or origin.path or origin.query or origin.fragment or self.origin != f"https://{origin.netloc}"):
            raise ValueError("OGK_ORIGIN must be a bare HTTPS origin")
        if len(self.master_key) != 32 or not self.database_url.startswith("sqlite:///"):
            raise ValueError("A 32-byte master key and file-backed SQLite URL are required")
        if self.database_url in ("sqlite:///", "sqlite:///:memory:") or "mode=memory" in self.database_url:
            raise ValueError("Use file-backed SQLite")

    @classmethod
    def from_env(cls):
        return cls(
            os.getenv("OGK_DATABASE_URL", "sqlite:///openguard.sqlite3"),
            base64.b64decode(os.environ["OGK_MASTER_KEY"], altchars=b"-_", validate=True),
            os.getenv("OGK_ORIGIN", "https://localhost:8443"),
            os.getenv("OGK_ALLOW_REGISTRATION") == "1",
            os.getenv("OGK_DEMO") == "1",
            os.getenv("OGK_DELETION_JOURNAL") or None,
        )
