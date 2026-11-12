# Chạy backend và dùng API

Chạy tại thư mục gốc với Python 3.11+ và uv. Dùng cơ sở dữ liệu demo riêng. Các lệnh sau dùng PowerShell.

```powershell
uv sync --locked --no-install-project
$env:OGK_DATABASE_URL = 'sqlite:///demo.sqlite3'
$env:OGK_MASTER_KEY = uv run --locked --no-install-project python -c "import base64,secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"
$env:OGK_ORIGIN = 'https://localhost:8443'
$env:OGK_DEMO = '1'
uv run --locked --no-install-project alembic upgrade head
uv run --locked --no-install-project python -m server.seed
```

Seed yêu cầu nhập mật khẩu demo tối thiểu 10 ký tự. Đăng nhập bằng `demo.parent` và mật khẩu đã nhập. Chạy lại seed giữ mật khẩu và hồ sơ hiện có. Giữ nguyên `OGK_MASTER_KEY` khi mở lại cùng database vì khóa dùng để giải mã dữ liệu đã lưu. Đăng ký parent qua API mặc định tắt, bật bằng `OGK_ALLOW_REGISTRATION=1` khi cần môi trường lab.

Để thử HTTPS loopback, tạo CA/chứng chỉ lab riêng hoặc dùng PEM của lab có SAN `localhost`. Lệnh mẫu dưới đây tạo khóa và CA ngay trong thư mục hiện tại. Cấu hình client tin CA ở cấp ứng dụng, ví dụ `curl.exe --cacert .\lab-ca.pem https://localhost:8443/openapi.json` với client có hỗ trợ tùy chọn đó.

```powershell
uv run --locked --no-install-project python -c "import trustme; ca=trustme.CA(); leaf=ca.issue_cert('localhost'); ca.cert_pem.write_to_path('lab-ca.pem'); leaf.cert_chain_pems[0].write_to_path('lab-cert.pem'); leaf.private_key_pem.write_to_path('lab.key')"
uv run --locked --no-install-project python -m server.app.serve --cert lab-cert.pem --key lab.key
uv run --locked --no-install-project python -m pytest -q
```

OpenAPI có ở `/openapi.json`. Mọi đường dẫn trong bảng dùng tiền tố `/api/v1`. Browser lấy cookie và token CSRF từ `GET /auth/csrf`, gửi lại cookie cùng header `Origin` trùng `OGK_ORIGIN` và `X-CSRF-Token` cho các thao tác ghi. Đăng nhập hoặc chuyển child-view cấp token CSRF mới.

| API | Quyền và kết quả |
|---|---|
| `GET /auth/csrf`, `POST /auth/register`, `POST /auth/login`, `GET /auth/me`, `POST /auth/logout` | Phiên browser 12 giờ, rotation khi đăng nhập, logout thu hồi phía server |
| `POST /auth/reauth`, `POST /auth/totp/setup`, `POST /auth/totp/verify`, `DELETE /auth/totp` | Parent. Capability theo mục đích dùng một lần trong 5 phút. Setup cấp URI để render QR cục bộ. Đăng nhập bằng `otp` hoặc `recovery_code` sau khi bật TOTP |
| `POST /auth/child-session` | Parent sở hữu hồ sơ, chuyển phiên hiện tại thành child-view 30 phút |
| `GET/POST /children`, `GET/PATCH /children/{id}` | Parent quản lý hồ sơ của mình, child-view chỉ đọc hồ sơ được gán |
| `GET /devices`, `GET/DELETE /devices/{id}` | Đọc trạng thái theo hồ sơ được phép. Parent thu hồi credential với capability `device-revoke` |
| `POST /enroll/create`, `POST /enroll/complete` | Parent tạo mã và ghi phiên bản thông báo đồng ý. Client ghép đôi bằng mã và chứng minh định danh cài đặt ngẫu nhiên |
| `POST /auth/device/refresh` | Thay cặp access/refresh token. Phát hiện token cũ phát lại sẽ thu hồi cả họ token |
| `GET/PUT /policy/{child_id}`, `GET /policy/{child_id}/history` | Parent hoặc child-view đọc theo scope. Thiết bị dùng Bearer để tải policy hiện hành có MAC. Parent sửa với `If-Match` |
| `POST /policy/{child_id}/ack` | Thiết bị xác nhận version và digest. Chỉ kết quả `applied` tăng phiên bản đã áp dụng |
| `POST /devices/{id}/policy-key/prepare`, `POST /devices/{id}/policy-key/{key_id}/activate` | Thiết bị xác thực bằng access token, nhận khóa kế tiếp rồi xác nhận đã lưu |
| `GET /audit?child_id=...` | Parent xem audit hồ sơ thuộc quyền sở hữu. Child-view xem thay đổi policy của mình với IP đã ẩn |

Để ghép đôi, tạo 32 byte ngẫu nhiên cho từng cài đặt. Gửi biểu diễn hex dưới `device_proof` và SHA-256 của 32 byte đó dưới `installation_id_hash`. Cất credential và khóa trả về qua kênh lưu bí mật của client. Mã có 8 ký tự, hết hạn đúng 10 phút, giới hạn 5 lần thử đối với mã còn hiệu lực. Access token có hạn 15 phút, refresh token mới có hạn 30 ngày.

`POST /children` và `PUT /policy/{child_id}` hỗ trợ `Idempotency-Key` trong 24 giờ. Phản hồi token và mã ghép đôi chỉ cấp trong lần thành công để tránh lưu plaintext có thể phát lại. Khi PUT policy, gửi ETag hiện tại (ví dụ `If-Match: "1"`) và `PolicyDraft` theo OpenAPI. Lược bỏ metadata revision và trường `actor` trong từng rule khi chuyển từ payload đọc sang draft chỉnh sửa.
