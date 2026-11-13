# Giao thức policy v1

Mỗi hồ sơ bắt đầu ở version 1. `PUT /api/v1/policy/{child_id}` dùng ETag của phiên bản hiện hành. Một lần lưu hợp lệ tăng version, ghi revision bất biến, audit và outbox trong cùng transaction. Stale ETag trả 412. Version cũ xem bằng `?version=N` và lịch sử có phân trang. Schedule dùng 7 hàng từ thứ Hai và 48 boolean theo nửa giờ mỗi hàng. Quota tính bằng giây nguyên, `null` biểu thị không giới hạn, và 0 biểu thị không có ngân sách.

Thiết bị tải `GET /api/v1/policy/{child_id}` với access token của chính nó. Envelope gồm `schema_version`, `device_id`, `credential_epoch`, `key_id`, `payload` và `mac`. MAC là HMAC-SHA256 của tiền tố byte `OGK:policy:v1\0` nối với JSON canonical của envelope sau khi bỏ trường `mac`. MAC và khóa bootstrap dùng base64url bỏ padding. Digest revision là SHA-256 dạng hex của canonical payload. [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.html)

Verifier trong `server/app/policy.py` kiểm tra JSON trùng khóa, schema, MAC, thiết bị, trẻ, epoch, khóa ký và version. Cùng version yêu cầu cùng digest. Caller có thể cung cấp thời điểm UTC đã tin cậy để kiểm tra hiệu lực. `ACK` gửi version, digest và kết quả mà thiết bị báo. Test tầng backend xác minh xử lý ACK. Thử nghiệm áp dụng thực tế trên Windows thuộc phase agent.

Khóa HMAC bootstrap riêng theo thiết bị. Khi xoay, client đã xác thực chuẩn bị khóa kế tiếp, lưu vào nơi bảo vệ bí mật, rồi gọi activate. Server chuyển sang ký bằng khóa mới sau activate và ghi deadline nghỉ khóa cũ là 72 giờ. Client có trách nhiệm giữ khóa cũ theo cửa sổ chuyển đổi và tôn trọng deadline. ETag của thiết bị đổi cả khi khóa thay đổi.

Freshness của policy khai báo 259200 giây và `fail_open`. Agent sẽ xác lập mốc bằng trao đổi xác thực theo thiết kế. GET policy hoặc 304 tự nó không gia hạn mốc offline. Trước khi ghép đôi, agent phải xác minh hostname và chain TLS rồi kiểm pin từ cấu hình tin cậy đã cấp sẵn. Agent P07 dùng pin SPKI (tối đa current/next), bảo vệ state/khóa bằng DPAPI và ACL, chống rollback version/digest. Trên lần chạy mới phải lấy heartbeat nonce qua TLS đã pin trước khi kích hoạt cache. Agent chuẩn bị và lưu khóa kế tiếp trước khi activate, sau đó tải envelope mới và loại khóa cũ sau tối đa 72 giờ. Các phase quota và enforcement cấp dữ liệu thật cho offline grant references và danh sách miễn chặn.


## Trường lọc F2

Bản sửa policy có thể chứa `f2.default_app_action`, `f2.block_doh`, `f2.doh_endpoints` và `f2.verified_schools`. Domain được chuẩn hóa và sắp xếp trước khi ký. Các revision cũ thiếu toàn bộ `f2` giữ đúng biểu diễn ban đầu khi gửi hoặc xác thực. Agent áp mặc định tương thích cho revision cũ, và danh sách SafeSearch giữ đúng các provider đã ký trong revision. Dashboard lưu cấu hình F2 qua cùng PUT, ETag, outbox và audit.
