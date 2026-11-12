"""Populate an explicitly enabled local demo with synthetic profiles."""
import getpass
import os
import time
from urllib.parse import urlsplit

from sqlalchemy import select

from ..app.auth import create_parent, find_user
from ..app.config import Settings
from ..app.db import make_engine, transaction
from ..app.models import Child
from ..app.policy import default_draft, save_revision
from ..app.security import new_id, passwords


DEMO_LOGIN = "demo.parent"


def seed_demo(settings, password, *, timestamp=None):
    if not settings.demo or urlsplit(settings.origin).hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("Demo seed requires OGK_DEMO=1 and a loopback origin.")
    if not 10 <= len(password) <= 128:
        raise ValueError("Use a demo password from 10 to 128 characters.")
    database = make_engine(settings.database_url)
    timestamp = int(time.time()) if timestamp is None else timestamp
    try:
        password_hash = passwords.hash(password)
        with transaction(database) as db:
            existing = find_user(db, DEMO_LOGIN)
            if existing:
                if existing.role != "parent":
                    raise ValueError("The demo login is occupied by another role.")
                return False
            user = create_parent(db, DEMO_LOGIN, password_hash, "Phụ huynh demo", timestamp)
            for nickname in ("Sao Mai", "Mây"):
                child = Child(id=new_id(), parent_id=user.id, nickname=nickname,
                              age_band="6-11", timezone="Asia/Ho_Chi_Minh")
                db.add(child)
                db.flush()
                save_revision(db, child, default_draft(child), user.id, timestamp)
            return True
    finally:
        database.dispose()


def main():
    settings = Settings.from_env()
    password = os.getenv("OGK_DEMO_PASSWORD") or getpass.getpass("Demo password: ")
    created = seed_demo(settings, password)
    print(f"{'Created' if created else 'Already exists'}: {DEMO_LOGIN}")


if __name__ == "__main__":
    main()
