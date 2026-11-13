# Mô hình mối đe dọa OpenGuard Kids

Ranh giới tin cậy gồm trình duyệt phụ huynh, phiên child-view, API HTTPS/WSS, SQLite server, agent LocalSystem, Tray Standard User và named pipe. Kho cục bộ nằm trong ProgramData có ACL riêng. Các kiểm thử VM dưới đây dùng người dùng giả và thiết bị được ủy quyền.

| STRIDE | Mối đe dọa | Biện pháp giảm thiểu | Rủi ro còn lại | Kiểm thử |
|---|---|---|---|---|
| S | Đoán tài khoản phụ huynh | Argon2id, thông báo chung, giới hạn IP và tài khoản, khóa 15 phút sau 5 lần sai | Mật khẩu dùng lại, khóa gây gián đoạn | `test_auth_integration.py` |
| S | Dùng lại OTP hoặc mã khôi phục | TOTP chống phát lại, recovery code hash và dùng một lần, QR sinh tại server | Ứng dụng xác thực bị chiếm hoặc người dùng lưu mã không an toàn | `test_auth_integration.py`, `test_task5.py` |
| S/E | Thiết bị giả mạo hoặc đánh cắp token | Access 15 phút, refresh xoay vòng, scope thiết bị và thu hồi cả họ khi replay | Kẻ có LocalSystem có thể đọc bí mật đang hoạt động | `test_policy_device_integration.py`, V-AG07 |
| S/T | Giả chứng chỉ hoặc WebSocket | TLS 1.2+, xác minh CA/hostname, SPKI pin, bearer scope và WSS | Lộ đồng thời private key và quyền phát hành | `test_tls_integration.py`, `test_windows_agent.py` |
| T | Sửa hoặc rollback policy cache | HMAC canonical JSON, key riêng, version/digest bền, freshness dựa vào monotonic | Administrator có thể thay mã agent | `test_foundation.py`, `test_windows_agent.py` |
| T | Trẻ chỉnh giờ để được thêm quota | Đồng hồ đơn điệu và mốc heartbeat, lease gắn ngày, cảnh báo riêng | Mất mốc sau reboot dẫn đến fail-open theo thiết kế | `test_f1.py`, W-F1-06 BLOCKED |
| T/E | Trẻ cố đổi DNS, bật DoH hoặc dùng VPN | Standard User, DNS proxy minh bạch, canary và chính sách trình duyệt lab, ngoại lệ an toàn | DoH tùy chỉnh, VPN, truy vấn trực tiếp và quyền quản trị | `test_f2.py`, ca Windows F2 BLOCKED |
| E | Trẻ gửi IPC từ tiến trình giả hoặc thoát Tray | PID/SID/session, HMAC challenge, kiểm soát quyền, lease hiển thị và dừng ghi nhận | Người có quyền quản trị có thể can thiệp service | `test_named_pipe_windows.py`, V-AG07 BLOCKED |
| E/I | IDOR qua child, thiết bị, CSV, request hoặc audit | Truy vấn scope theo owner, child-view chỉ đọc/gửi yêu cầu của mình, admin không mặc nhiên đọc | Tài khoản phụ huynh bị chiếm vẫn xem được hồ sơ của họ | `test_task5.py`, `test_policy_device_integration.py` |
| T/E | CSRF làm đổi chính sách hoặc xóa hồ sơ | Cookie HttpOnly/Secure/Lax, Origin và CSRF, reauth một lần theo mục đích | Mã JavaScript cùng origin bị chiếm có thể dùng phiên còn hiệu lực | `test_auth_integration.py`, `test_task5.py` |
| T/R | Gửi lại event hoặc lệnh qua mất ACK | Receipt atomic theo batch, grant cumulative, command ID/TTL/ACK, audit tách | Thiết bị đã bị chiếm có thể bịa báo cáo trong scope của nó | `test_f1.py`, `test_task5.py`, `test_windows_agent.py` |
| I | Dùng sản phẩm để theo dõi người lớn | Tray bắt buộc, không ẩn tiến trình, ghép đôi có xác nhận, SID cố định, dữ liệu tối thiểu, lịch sử hai chiều và gỡ có xác thực | Người quản trị máy có thể khai sai mục đích hoặc lạm dụng quyền truy cập vật lý | V-AG01/03, kiểm tra minh bạch NT1–NT6 và gỡ trên VM BLOCKED |
| I | Lộ dữ liệu qua CSV, log hoặc backup | CSV trung hòa ô công thức, log chỉ metadata vận hành, AES-GCM, DPAPI/ACL, backup mã hóa và áp lại nhật ký xóa khi phục hồi | File CSV đã tải và bản backup ngoài quy trình không kiểm soát được từ ứng dụng | `test_task5.py`, `test_foundation.py`, diễn tập backup NOT TESTED |
| T/I | Máy offline gửi dữ liệu sau khi hồ sơ đã xóa | Xóa credential trong cùng transaction, tombstone gắn proof, purge cục bộ trước ACK, retry bền | Máy không kết nối lại thì không thể xác nhận xóa | `test_task5.py`, hai VM BLOCKED |
| D | Server hoặc agent mất kết nối, cache đầy | Backoff, ngân sách offline giữ chỗ, đệm có giới hạn, fail-open khi quá freshness | Thiết bị có thể không cập nhật lệnh trong lúc mất mạng | `test_f1.py`, kiểm thử lỗi thật M5 BLOCKED |

## Checklist OWASP ASVS 5.0.0

Đây là checklist các mục áp dụng cho phạm vi đồ án. Đối chiếu theo [OWASP ASVS 5.0.0](https://asvs.owasp.org/).

- [x] V1 và V2. Schema đóng, kiểm tra nội dung ở server, escaping khi xuất CSV và dùng DOM text cho nội dung động.
- [x] V3 và V4. Origin và CSRF cho browser mutation, JSON giới hạn kích thước, API chỉ qua HTTPS.
- [x] V6. Argon2id, giới hạn số lần, xác thực lại, TOTP và mã khôi phục dùng một lần.
- [x] V7. Cookie bảo mật, rotation, thời hạn 12 giờ và thu hồi session ở server.
- [x] V8. Quyền gắn với tài khoản, hồ sơ và thiết bị tại tầng truy vấn.
- [x] V11 và V12. AES-GCM, HMAC, khóa tách khỏi repository, TLS và pinning.
- [x] V14 và V16. Tối thiểu dữ liệu, audit đã mã hóa IP, giới hạn lưu và luồng xóa có xác nhận.
- [ ] V13 và V15. Xác minh ACL LocalSystem, đường gỡ và cấu hình VM Windows sạch.
- [ ] V14. Diễn tập backup/restore với việc áp lại nhật ký xóa trong môi trường triển khai.
