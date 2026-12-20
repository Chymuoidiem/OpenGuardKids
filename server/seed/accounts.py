"""List and delete parent accounts of a local server database (Trung tâm điều khiển, tab Tài khoản phụ huynh).

`list` prints {"accounts": [...]}: login, creation time, child profiles, active devices, two-step
verification and last sign-in. No password hashes or secrets leave this module.

`delete --login NAME` removes a parent account only when nothing of a child still depends on it:
- the account has no child profile (child data is erased on the web, "Xóa dữ liệu hồ sơ này", which
  also tells the child's devices to erase their copy);
- no erasure is still waiting for a device acknowledgement;
- it is not demo.parent, which the launcher seeds again on every server start.
Its sessions (open dashboards are signed out), two-step verification, recovery codes and finished
erasure records are removed in the same transaction, and a `parent.deleted` audit entry is written.
"""
import argparse
import base64
import json
import sys
import time

from sqlalchemy import delete, func, select

from ..app.db import make_engine, transaction
from ..app.models import (Audit, AuthSession, Child, Device, Enrollment, ParentProfile, Reauth,
                          RecoveryCode, Totp, User)
from ..app.privacy_models import DeletionJob, DeletionTarget
from ..app.security import encrypt, new_id
from . import DEMO_LOGIN


def list_parent_accounts(database_url):
    database = make_engine(database_url)
    try:
        with transaction(database) as db:
            users = db.scalars(select(User).where(User.role == "parent").order_by(User.created_at)).all()
            result = []
            for user in users:
                children = db.scalar(select(func.count()).select_from(Child).where(Child.parent_id == user.id))
                devices = db.scalar(select(func.count()).select_from(Device).join(Child, Device.child_id == Child.id)
                                    .where(Child.parent_id == user.id, Device.status == "active"))
                totp = db.get(Totp, user.id)
                last_login = db.scalar(select(func.max(AuthSession.created_at)).where(AuthSession.user_id == user.id))
                result.append({
                    "login": user.login_normalized, "created_at": user.created_at, "children": children,
                    "devices": devices, "two_step": bool(totp and totp.enabled), "last_login": last_login,
                    "demo": user.login_normalized == DEMO_LOGIN,
                })
            return result
    finally:
        database.dispose()


def delete_parent_account(database_url, master_key, login, *, timestamp=None):
    login = str(login or "").strip().lower()
    if login == DEMO_LOGIN:
        raise PermissionError("demo.parent là tài khoản mẫu, được tạo lại mỗi lần bật Server nên không xóa. "
                              "Bấm Đặt lại ở dòng mật khẩu để đổi mật khẩu của nó.")
    timestamp = int(time.time()) if timestamp is None else timestamp
    database = make_engine(database_url)
    try:
        with transaction(database) as db:
            user = db.scalar(select(User).where(User.login_normalized == login))
            if user is None or user.role != "parent":
                raise LookupError(f"Không có tài khoản phụ huynh {login} trên Server này.")
            children = db.scalar(select(func.count()).select_from(Child).where(Child.parent_id == user.id))
            if children:
                raise PermissionError(
                    f"Tài khoản {login} còn {children} hồ sơ trẻ. Hãy đăng nhập web bằng tài khoản này và xóa từng hồ sơ "
                    "(Quyền riêng tư → Xóa dữ liệu hồ sơ này) trước, để dữ liệu và Máy Con được xóa đúng quy trình.")
            jobs = select(DeletionJob.id).where(DeletionJob.owner_id == user.id)
            waiting = db.scalar(select(func.count()).select_from(DeletionJob).where(
                DeletionJob.owner_id == user.id, DeletionJob.completed_at.is_(None)))
            if waiting:
                raise PermissionError(f"Tài khoản {login} còn yêu cầu xóa dữ liệu đang chờ Máy Con xác nhận. "
                                      "Hãy thử lại sau khi Máy Con kết nối và xác nhận.")
            sessions = select(AuthSession.token_hash).where(AuthSession.user_id == user.id)
            db.execute(delete(Reauth).where(Reauth.session_hash.in_(sessions)))
            db.execute(delete(AuthSession).where(AuthSession.user_id == user.id))
            db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
            db.execute(delete(Totp).where(Totp.user_id == user.id))
            db.execute(delete(DeletionTarget).where(DeletionTarget.job_id.in_(jobs)))
            db.execute(delete(DeletionJob).where(DeletionJob.owner_id == user.id))
            db.execute(delete(Enrollment).where(Enrollment.parent_id == user.id))
            db.execute(delete(ParentProfile).where(ParentProfile.user_id == user.id))
            user_id = user.id
            db.delete(user)
            entry = new_id()
            db.add(Audit(id=entry, actor=user_id, action="parent.deleted", target=user_id, timestamp=timestamp,
                         new_redacted={"login": login, "by": "local-launcher"},
                         source_ip_cipher=encrypt(master_key, f"audit/{entry}/ip", b"local-launcher")))
            return {"deleted": login}
    finally:
        database.dispose()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("list", "delete"))
    parser.add_argument("--database-url", required=True, help="Ví dụ sqlite:///data/lan.sqlite3")
    parser.add_argument("--key-file", help="Tệp *-master.key của cùng cơ sở dữ liệu (cần cho delete)")
    parser.add_argument("--login", help="Tài khoản cần xóa")
    args = parser.parse_args(argv)
    try:
        if args.command == "list":
            result = {"accounts": list_parent_accounts(args.database_url)}
        else:
            with open(args.key_file, "rb") as stream:
                key = base64.urlsafe_b64decode(stream.read().strip())
            result = delete_parent_account(args.database_url, key, args.login)
    except (LookupError, PermissionError, ValueError, OSError) as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False))
        return 1
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
