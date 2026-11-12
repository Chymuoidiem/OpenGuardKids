# Backend nền tảng

FastAPI phục vụ API dưới `/api/v1`. SQLAlchemy làm việc với SQLite file-backed. Alembic quản lý lược đồ, còn `server.seed` tạo dữ liệu giả khi chạy riêng. Uvicorn phục vụ HTTPS với TLS 1.2 trở lên.

| Thành phần | Trách nhiệm |
|---|---|
| `server/app/auth.py` | Argon2id, cookie phiên, CSRF, TOTP, mã khôi phục và xác thực lại |
| `server/app/devices.py` | Ghép đôi có ghi nhận đồng ý, vòng đời thiết bị, refresh và khóa ký từng thiết bị |
| `server/app/resources.py` | Hồ sơ, policy version, lịch sử, xác nhận áp dụng và audit |
| `server/app/http.py` | Truy vấn theo danh tính và quyền sở hữu, giới hạn tốc độ, lỗi API |
| `server/app/policy.py` | Revision, canonical JSON, HMAC và xác minh policy |
| `server/migrations/` | Migration cố định và trigger bảo vệ revision khỏi cập nhật trực tiếp |

Bật foreign keys, WAL, busy timeout và secure delete trên kết nối SQLite. Transaction ghi dùng `BEGIN IMMEDIATE` với retry hữu hạn khi tranh khóa. Một transaction commit cả ghép đôi, thiết bị, credential, khóa ký và audit. Một transaction khác commit revision, con trỏ hiện hành, audit và outbox. Bảng `events` chỉ có bảy cột theo đề bài. API nhập events, receipt và đối soát thuộc P06.

Cookie phiên, mã khôi phục và credential thiết bị được lưu bằng hash. Mã ghép đôi dùng hash có khóa. Khóa HMAC theo thiết bị, secret TOTP và IP audit dùng AES-GCM với AAD theo mục đích và bản ghi. Server lấy khóa chính từ môi trường. Audit của phụ huynh truy vấn theo hồ sơ sở hữu. Phiên child-view đọc các thay đổi policy của trẻ được gán và IP được ẩn. Vai trò admin không có quyền mặc định trên hồ sơ, thiết bị hoặc policy của trẻ.

Outbox đã lưu thông báo sau khi cập nhật policy và thu hồi thiết bị. Thành phần giao nhận WS, fallback polling, cleanup phía agent và đo SLA sẽ được tích hợp ở các phase tương ứng. Lược đồ nghiệp vụ mở rộng theo migration của các phase sau.

Xem [API và cách chạy](API.md), [giao thức policy](POLICY_PROTOCOL.md) và [tiến độ](PROGRESS.md).
