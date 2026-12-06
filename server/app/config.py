from dataclasses import dataclass, field

import _ogk_rust


@dataclass(frozen=True)
class Settings:
    database_url: str
    master_key: bytes = field(repr=False)
    origin: str = "https://localhost:8443"
    allow_registration: bool = False
    demo: bool = False
    deletion_journal: str | None = None

    @property
    def journal_path(self):
        return _ogk_rust.settings_journal_path(self.deletion_journal, self.database_url)

    def __post_init__(self):
        _ogk_rust.validate_settings(self.origin, self.master_key, self.database_url)

    @classmethod
    def from_env(cls):
        return _ogk_rust.settings_from_env(cls)
