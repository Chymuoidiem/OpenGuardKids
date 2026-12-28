# Mô hình mối đe dọa OpenGuard Kids

Cập nhật 2026-11-14 (Task 6) theo kết quả rà soát mã thực tế. Ranh giới tin cậy: trình duyệt phụ huynh, phiên child-view, API HTTPS/WSS, SQLite server và nhật ký xóa, agent LocalSystem, Tray Standard User, named pipe, DNS proxy loopback, proxy HTTPS lab. Kho cục bộ nằm trong ProgramData có ACL riêng. Mọi kiểm thử dùng người dùng giả trên thiết bị được ủy quyền.

Likelihood: **C** cao, **TB** trung bình, **T** thấp (đánh giá cho bối cảnh gia đình có trẻ 6–11 tuổi). Cột kiểm thử ghi test tự động đã chạy; mục Windows ghi ID trong [danh sách E2E](WINDOWS_E2E_CHECKLIST.md) (đều **BLOCKED**).

## Mười bốn mối đe dọa bắt buộc

| # | STRIDE | Kẻ tấn công | Tài sản | Kịch bản | Tác động | Khả năng | Biện pháp | Rủi ro còn lại | Kiểm thử |
|---|---|---|---|---|---|---|---|---|---|
| 1 | T | Trẻ | Quota | Lùi đồng hồ Windows 3 giờ để có ngày mới | Thêm giờ dùng | C | Thời lượng đo bằng đồng hồ đơn điệu, ngày lấy từ mốc heartbeat đã xác thực, grant gắn ngày/phiên bản, lệch > 120 s ghi audit `agent.clock_tamper` | Reboot offline làm mất mốc → fail-open theo thiết kế (D16, C04) | `test_f1.py` (clock_tamper, reboot); W-F1-05 |
| 2 | T/E | Trẻ | Lọc DNS | Đổi DNS adapter sang 8.8.8.8 | Vượt lọc web | TB | Trẻ là Standard User, script lab đặt DNS bằng quyền Admin, phục hồi khi gỡ; firewall chặn cổng 53/853 ra ngoài với SID của trẻ (D111, đã đo trên VM 28/12/2026) | DoH tùy chỉnh qua cổng 443, VPN và proxy vẫn đi vòng được | `test_f2.py`; W-F2-MANUAL |
| 3 | T | Trẻ | Lọc DNS | Bật DoH trong trình duyệt | Vượt lọc web | C | Chặn endpoint DoH phổ biến, canary `use-application-dns.net` NXDOMAIN, chính sách Chrome/Edge `DnsOverHttpsMode=off` | DoH tùy chỉnh/IP cứng, VPN, trình duyệt không theo chính sách | `test_f2.py` (10/10 bổ sung); W-F2-DOH |
| 4 | D/E | Trẻ | Minh bạch, kiểm soát | Kết thúc Tray UI | Agent mất minh bạch | C | Lease Tray 3 s; mất Tray thì dừng kiểm soát và ghi nhận (NT1), Service khởi chạy lại Tray công khai | Trong lúc chưa có Tray, trẻ dùng máy không giới hạn (đúng NT1) | `test_windows_agent.py`; V-AG04 |
| 5 | T | Trẻ | Policy cache | Sửa SQLite/policy cục bộ | Nới quy tắc | T | ACL chỉ SYSTEM/Administrators, DPAPI LocalSystem, HMAC từng thiết bị trên JSON canonical, chống rollback version/digest | Administrator máy có thể thay mã agent | `test_foundation.py`, `test_windows_agent.py`; V-AG01 |
| 6 | S/E | Kẻ ngoài | Token thiết bị | Đánh cắp access/refresh token | Giả thiết bị | T | Access 15 phút, refresh xoay vòng, phát lại refresh thu hồi cả họ, server chỉ lưu hash, client lưu DPAPI | Kẻ có LocalSystem đọc được token đang dùng | `test_policy_device_integration.py` |
| 7 | I/E | Phụ huynh khác | Dữ liệu trẻ | Đổi `child_id`/`device_id`/`job_id` trong URL (IDOR) | Lộ dữ liệu | TB | Mọi truy vấn lọc theo owner ở tầng SQL, trả 404 thống nhất | Tài khoản phụ huynh bị chiếm vẫn xem được hồ sơ của chính họ | `test_task5.py`, `test_policy_device_integration.py` |
| 8 | I | Người lạm dụng | Quyền riêng tư người lớn | Dùng như stalkerware để theo dõi người lớn | Theo dõi trái phép | TB | Không chế độ ẩn: Tray bắt buộc, không ẩn tiến trình/service; SID trẻ cố định khi cài; dữ liệu tối thiểu (không URL, tiêu đề, phím, ảnh); trẻ xem cùng báo cáo; gỡ có xác thực | Người có quyền Admin có thể khai sai mục đích | `test_windows_agent.py` (Tray lease); V-AG01/02 |
| 9 | T/R | Trẻ/thiết bị | Báo cáo, quota | Gửi lại event/usage để tăng hoặc giảm thời lượng | Sai báo cáo | TB | Receipt theo batch, usage cộng dồn đơn điệu theo sequence, xung đột nội dung trả 409 | Thiết bị bị chiếm có thể bịa dữ liệu trong scope của nó | `test_f1.py`, `test_task5.py` |
| 10 | S/T | Kẻ ngoài | Lệnh khẩn | Lệnh giả qua WebSocket | Khóa/mở trái phép | T | WSS chỉ là tín hiệu đánh thức; lệnh lấy qua HTTPS có bearer, kiểm `device_id`/`child_id`/TTL, ID chống lặp, ACK bền | — | `test_windows_agent.py` |
| 11 | T | Trang web độc | Phiên phụ huynh | CSRF đổi policy/xóa hồ sơ | Đổi luật trái phép | TB | Cookie `__Host-` Secure/HttpOnly/Lax, kiểm Origin + token CSRF mọi thao tác ghi, xác thực lại cho thao tác nguy hiểm | Mã JS cùng origin bị chiếm | `test_auth_integration.py`, `test_task5.py` |
| 12 | T/I | Kẻ ngoài | Database | SQL injection / IDOR | Lộ/sửa dữ liệu | T | SQLAlchemy tham số hóa (không có SQL ghép chuỗi), schema Pydantic đóng, ownership ở truy vấn | — | `test_task6.py::test_sql_metacharacters...` |
| 13 | D | Môi trường | Tính sẵn sàng | Service bị dừng, server sập, mất mạng | Mất kiểm soát | TB | SCM recovery restart, cache policy đã ký, ngân sách offline đã giữ chỗ, fail-open sau 72 giờ có thông báo | Không có phép đo thời gian phục hồi thật (M5) | `test_f1.py`; M5 BLOCKED |
| 14 | S | Kẻ ngoài | Kênh agent–server | Thay chứng chỉ (MITM) | Đọc/sửa giao tiếp | T | TLS 1.2+, kiểm CA/hostname, SPKI pin trước khi gửi byte ứng dụng, không tắt verify | Lộ đồng thời private key và CA | `test_tls_integration.py`, `test_windows_agent.py`; V-AG06 |

## Phát hiện thực tế trong Task 6

| # | STRIDE | Kẻ tấn công | Tài sản | Kịch bản | Khả năng | Xử lý | Trạng thái | Kiểm thử |
|---|---|---|---|---|---|---|---|---|
| 15 | E | Trẻ | Chặn ứng dụng | Đổi tên game bị chặn thành `explorer.exe`/`python.exe` để được miễn theo tên | C | Miễn chặn theo tên chỉ áp dụng khi tệp nằm dưới Windows hoặc trình thông dịch của agent **và** thuộc SYSTEM/Administrators/TrustedInstaller | Đã sửa | `test_task6.py`; W-T6-04 |
| 16 | E | Trẻ | Chặn ứng dụng | Chép game vào `C:\Windows\Temp` (Standard User ghi được) — trước đây mọi tệp dưới `SystemRoot` không bao giờ bị kết thúc | TB | Chỉ bỏ qua ảnh hệ thống có chủ sở hữu tin cậy; tệp của trẻ dưới Windows vẫn bị xử lý | Đã sửa | `test_task6.py`; W-T6-04 |
| 17 | I | Người vận hành | Dữ liệu đã xóa | Khôi phục backup cũ làm hồ sơ đã xóa xuất hiện lại (tombstone nằm cùng DB) | TB | Nhật ký xóa append-only ngoài DB, ghi trước commit, áp lại khi khởi động; từ chối khởi động nếu nhật ký hỏng | Đã sửa | `test_task6.py` (kiểm tra ngược: tắt bản sửa thì test thất bại) |
| 18 | I | Cấu hình sai | Dữ liệu trẻ | Biến môi trường `FASTAPI_OTEL_AUTO_CONFIGURE` + OTLP endpoint làm FastAPI xuất request ra collector bên ngoài | T | Cố định tắt telemetry trong `create_app` | Đã sửa | `test_task6.py` |
| 19 | D | Trẻ/thời gian | Kiểm soát offline | Duyệt web lâu khi offline làm đầy hàng đợi 20.000 event bằng `domain_query`, khiến bộ đếm quota dừng và lệnh khóa bị bỏ | TB | `domain_query` dừng ở 16.000, giữ 4.000 chỗ cho event sử dụng/chặn/khóa | Đã sửa | `test_task6.py` |
| 20 | E | Trẻ | Quota trò chơi web | DNS cache/kết nối đang mở sau khi hết ngân sách trò chơi | C | TTL phản hồi cho nhóm giải trí/trò chơi rút xuống 30 s | Giảm nhẹ; kết nối TCP/QUIC đã mở vẫn có thể tiếp tục (giới hạn của lọc DNS) | `test_task6.py`; W-T6-05 |
| 21 | R | Thiết bị | Audit | Spam tín hiệu bảo mật vào audit | T | Rate limit 20/phút/thiết bị | Đã sửa | `test_task6.py` |
| 22 | I | Child-view | Ledger | `GET /quota/{id}?day=` ngày tùy ý tạo bản ghi ledger | T | Giới hạn ngày trong [hôm nay − 7, hôm nay + 2] | Đã sửa | `test_task6.py` |
| 23 | T | Trẻ có kỹ năng | Bộ đếm | Can thiệp tiến trình Tray của chính mình (cùng SID) để báo idle/foreground giả | T | IPC kiểm PID/SID/session + HMAC; dữ liệu idle bắt buộc đến từ phiên người dùng | Còn tồn tại (giới hạn kiến trúc Session 0) | — |
| 24 | E | Trẻ | Quota nhóm | Đổi tên game thành tên ứng dụng học tập để đổi nhóm khi quy tắc chỉ theo tên | TB | Khuyến nghị dùng quy tắc SHA-256 cho nhóm | Còn tồn tại | W-F1-03 |
| 25 | E | Trẻ | Toàn bộ kiểm soát | Rút mạng rồi khởi động lại để mất mốc thời gian tin cậy | TB | Thiết kế fail-open (không khóa vô thời hạn khi không có thời gian tin cậy), có thông báo | Còn tồn tại, cần nêu trong M3/M6 | `test_f1.py`; W-F1-05 |

## Checklist OWASP ASVS 5.0.0

Các mục áp dụng cho phạm vi đồ án ([OWASP ASVS 5.0.0](https://asvs.owasp.org/)).

- [x] V1/V2 — Schema đóng, kiểm tra ở server, escaping CSV, chỉ dùng DOM text (test quét dashboard không có sink HTML).
- [x] V3/V4 — Origin + CSRF cho thao tác ghi, JSON giới hạn kích thước, API chỉ HTTPS, CSP cùng origin cho dashboard.
- [x] V6 — Argon2id, khóa 15 phút sau 5 lần sai, rate limit IP/tài khoản, xác thực lại, TOTP, mã khôi phục một lần.
- [x] V7 — Cookie bảo mật, xoay phiên khi đăng nhập, hạn 12 giờ, thu hồi phía server.
- [x] V8 — Phân quyền theo tài khoản/hồ sơ/thiết bị ở tầng truy vấn; admin không đọc dữ liệu gia đình mặc định.
- [x] V11/V12 — AES-GCM, HMAC, khóa ngoài repository, TLS 1.2+, SPKI pinning.
- [x] V14/V16 — Tối thiểu dữ liệu, IP audit mã hóa, giới hạn lưu 90 ngày, xóa có xác nhận, nhật ký xóa chống phục hồi dữ liệu, không telemetry bên thứ ba, log agent chỉ ghi loại lỗi.
- [ ] V13/V15 — Xác minh ACL LocalSystem, đường gỡ và cấu hình VM Windows sạch (BLOCKED).
- [ ] V14 — Diễn tập backup/restore trên máy chủ triển khai (đã có test tự động; chưa diễn tập).
