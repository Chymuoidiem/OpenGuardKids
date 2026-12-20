"""Create a parent account in the local server database (Trung tâm điều khiển "Tạo tài khoản").

Same rules as POST /api/v1/auth/register: login 3-120 characters [a-zA-Z0-9_.@+-], password 10-128
characters, stored as an Argon2 hash. The launcher passes the password on stdin, never on the command
line. Reads one JSON object {"login": ..., "password": ...} from stdin and prints one JSON line.
"""
import argparse
import base64
import json
import sys
import time

from pydantic import ValidationError

from ..app.auth import create_parent, find_user
from ..app.db import make_engine, transaction
from ..app.models import Audit
from ..app.schemas import Register
from ..app.security import encrypt, new_id, passwords


def create_parent_account(database_url, master_key, login, password, *, timestamp=None):
    try:
        body = Register(login=login, password=password)
    except ValidationError:
        raise ValueError("Tên đăng nhập cần 3–120 ký tự (chữ, số, . _ @ + -) và mật khẩu cần 10–128 ký tự.") from None
    normalized = body.login.lower()
    timestamp = int(time.time()) if timestamp is None else timestamp
    password_hash = passwords.hash(body.password)
    database = make_engine(database_url)
    try:
        with transaction(database) as db:
            if find_user(db, normalized):
                raise LookupError("Tên đăng nhập này đã có. Hãy chọn tên khác hoặc đăng nhập.")
            user = create_parent(db, normalized, password_hash, normalized, timestamp)
            entry = new_id()
            db.add(Audit(id=entry, actor=user.id, action="parent.registered", target=user.id,
                         timestamp=timestamp,
                         source_ip_cipher=encrypt(master_key, f"audit/{entry}/ip", b"local-launcher")))
            return {"login": normalized, "user_id": user.id}
    finally:
        database.dispose()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database-url", required=True, help="Ví dụ sqlite:///data/lan.sqlite3")
    parser.add_argument("--key-file", required=True, help="Tệp *-master.key của cùng cơ sở dữ liệu")
    args = parser.parse_args(argv)
    try:
        with open(args.key_file, "rb") as stream:
            key = base64.urlsafe_b64decode(stream.read().strip())
        request = json.loads(sys.stdin.read() or "{}")
        result = create_parent_account(args.database_url, key, str(request.get("login", "")),
                                       str(request.get("password", "")))
    except (LookupError, ValueError, OSError) as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False))
        return 1
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
