"""Elevated local parent authorization over the agent's pinned HTTPS transport."""
from contextlib import closing
from getpass import getpass
import os
from pathlib import Path

from server.app.json_input import parse_json

from .storage import Store
from .transport import HTTPError, Transport


def authorize():
    directory = Path(os.environ["ProgramData"]) / "OpenGuardKids"
    settings = parse_json((directory / "config.json").read_bytes(), max_bytes=8192)
    ca = directory / "ca.pem"
    transport = Transport(settings["origin"], settings["pins"], ca if ca.is_file() else None)
    proof = Store.installation_proof(directory)
    if proof is None:
        store = Store(directory, None)
        with closing(store.connection()) as db:
            if db.execute("SELECT 1 FROM agent_state LIMIT 1").fetchone():
                raise SystemExit("Thiết bị chưa có bằng chứng cài đặt. Hãy khởi động lại dịch vụ rồi thử lại.")
        return
    body = {"login": input("Tài khoản phụ huynh: ").strip(),
            "password": getpass("Mật khẩu phụ huynh: "), "installation_proof": proof}
    second = getpass("Mã TOTP hoặc mã khôi phục (bỏ trống nếu chưa bật): ").strip()
    if second:
        body["otp" if len(second) == 6 and second.isdecimal() else "recovery_code"] = second
    try:
        result = transport.http("POST", "/devices/authorize-uninstall", body=body)
    except (HTTPError, OSError):
        raise SystemExit("Chưa xác thực được với máy chủ. Kiểm tra kết nối và thông tin phụ huynh.") from None
    if result != {"authorized": True}:
        raise SystemExit("Máy chủ chưa xác nhận gỡ thiết bị.")
