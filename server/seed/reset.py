"""Give the local demo parent account a new random password (Trung tâm điều khiển "Đặt lại mật khẩu").

Only the demo login is touched. The old password stops working, failed-login locks are cleared and every
open dashboard session of that account is signed out. Prints one JSON line: {"login": ..., "password": ...}.
"""
import argparse
import json
import secrets
import time

from sqlalchemy import update

from ..app.auth import find_user
from ..app.db import make_engine, transaction
from ..app.models import AuthSession
from ..app.security import passwords
from . import DEMO_LOGIN

ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"


def new_password(length=16):
    return "".join(secrets.choice(ALPHABET) for _ in range(length))


def reset_demo_password(database_url, *, password=None, timestamp=None):
    password = password or new_password()
    if not 10 <= len(password) <= 128:
        raise ValueError("Use a demo password from 10 to 128 characters.")
    timestamp = int(time.time()) if timestamp is None else timestamp
    database = make_engine(database_url)
    try:
        with transaction(database) as db:
            user = find_user(db, DEMO_LOGIN)
            if user is None or user.role != "parent":
                raise LookupError("Chưa có tài khoản demo.parent trong cơ sở dữ liệu này.")
            user.password_hash = passwords.hash(password)
            user.failed_count = 0
            user.locked_until = None
            db.execute(update(AuthSession).where(
                AuthSession.user_id == user.id, AuthSession.revoked_at.is_(None),
            ).values(revoked_at=timestamp))
    finally:
        database.dispose()
    return password


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database-url", required=True, help="Ví dụ sqlite:///data/lan.sqlite3")
    args = parser.parse_args(argv)
    try:
        password = reset_demo_password(args.database_url)
    except (LookupError, ValueError) as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False))
        return 1
    print(json.dumps({"login": DEMO_LOGIN, "password": password}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
