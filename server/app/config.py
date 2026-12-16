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
    deletion_journal: str | None = None
    # Browser origins accepted besides `origin`, e.g. the Tailscale HTTPS name of the same server.
    extra_origins: tuple[str, ...] = ()

    @property
    def journal_path(self):
        from pathlib import Path

        if self.deletion_journal:
            return Path(self.deletion_journal)
        return Path(self.database_url.removeprefix("sqlite:///") + ".deletions.jsonl")

    @property
    def browser_origins(self):
        return (self.origin, *self.extra_origins)

    def __post_init__(self):
        if not isinstance(self.extra_origins, tuple):
            raise ValueError("extra_origins must be a tuple")
        for value in self.browser_origins:
            origin = urlsplit(value)
            if (origin.scheme != "https" or not origin.hostname or origin.username is not None
                    or origin.path or origin.query or origin.fragment or value != f"https://{origin.netloc}"):
                raise ValueError("OGK_ORIGIN and OGK_EXTRA_ORIGINS must be bare HTTPS origins")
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
            tuple(item.strip() for item in os.getenv("OGK_EXTRA_ORIGINS", "").split(",") if item.strip()),
        )
