# Quyền riêng tư của OpenGuard Kids

OpenGuard Kids hỗ trợ phụ huynh quản lý thời gian dùng máy của trẻ 6–11 tuổi trên thiết bị được ghép đôi. Chỉ cài đặt trên máy được phép quản lý, với sự đồng ý phù hợp và thông báo rõ ràng cho người dùng. Không dùng sản phẩm để theo dõi người lớn, nhân viên hoặc thiết bị của người khác. Tray hiển thị công khai trong phiên trẻ. Khi không xác nhận được Tray, agent ngừng ghi nhận và kiểm soát phiên.

## Sự kiện hoạt động

Bảng và payload sự kiện có đúng bảy trường. Mỗi batch có ID vận chuyển riêng. Báo cáo DNS đếm câu hỏi tên miền qua proxy, kể cả truy vấn từ ứng dụng nền. Truy vấn DNS không chứng minh trẻ đã mở hoặc xem một trang.

| Dữ liệu | Mục đích | Thời hạn lưu | Người được xem | Cách xóa |
|---|---|---|---|---|
| `ts` | Phân ngày và tuần theo múi giờ hồ sơ | 90 ngày | Phụ huynh và trẻ trong phạm vi hồ sơ, agent của hồ sơ | Tác vụ định kỳ hoặc xóa hồ sơ |
| `device_id` | Gắn nguồn thiết bị và kiểm tra scope | 90 ngày trong event | Backend và agent, phụ huynh xem trạng thái thiết bị | Như trên |
| `child_id` | Cách ly dữ liệu và cộng thời lượng nhiều máy của cùng hồ sơ | 90 ngày trong event | Backend và agent, phiên được cấp quyền hồ sơ | Như trên |
| `type` | Phân biệt dùng ứng dụng, hỏi DNS, chặn, cảnh báo và khóa | 90 ngày | Phụ huynh và trẻ theo hồ sơ | Như trên |
| `subject` | Tên tệp thực thi, tên miền theo Public Suffix List, hoặc tên ứng dụng OpenGuard Kids đối với sự kiện do chính ứng dụng tạo | 90 ngày | Phụ huynh và trẻ theo hồ sơ | Như trên |
| `duration_sec` | Thời lượng đoạn foreground, chỉ ở `app_stop` | 90 ngày | Phụ huynh và trẻ theo hồ sơ | Như trên |
| `policy_id` | Đối chiếu phiên bản quy tắc lúc ghi nhận | 90 ngày trong event | Backend và agent | Như trên |

Ứng dụng không thu thập URL đầy đủ, tiêu đề cửa sổ, phím gõ, hình ảnh màn hình, microphone, camera, tin nhắn hoặc nội dung tài liệu. Proxy HTTPS chỉ dùng với origin lab đã cấu hình. Đường dẫn được xử lý trong bộ nhớ để quyết định lọc. Danh mục website và Public Suffix List được đóng gói cục bộ. Không có dịch vụ phân tích bên thứ ba.

Khi bật hạn mức học riêng và cài tiện ích trên hồ sơ Chrome hoặc Edge của trẻ, tiện ích đọc địa chỉ tab đang xem để tách tên miền. Chỉ tên miền được truyền qua loopback đến Agent trên cùng máy và giữ tạm trong bộ nhớ để chọn hạn mức. Tín hiệu này không được xuất thành lịch sử tab, ghi vào sự kiện hoặc gửi lên server. Tiện ích không chạy trong cửa sổ ẩn danh.

## Hồ sơ, bảo mật và nghiệp vụ

| Dữ liệu | Mục đích | Thời hạn lưu | Người được xem | Cách xóa |
|---|---|---|---|---|
| Tên đăng nhập, tên hiển thị, vai trò, thời điểm tạo và bộ đếm khóa | Định danh phụ huynh, phân quyền, chống đoán mật khẩu | Suốt vòng đời tài khoản | Chủ tài khoản và backend | Quản trị xóa tài khoản theo quy trình vận hành |
| Hash Argon2id, TOTP mã hóa, mốc OTP đã dùng, hash mã khôi phục | Xác thực, chống phát lại | Suốt vòng đời credential, TOTP chưa kích hoạt hết hiệu lực sau 5 phút | Backend, phụ huynh thấy mã thiết lập/khôi phục lúc cấp | Tắt TOTP bằng xác thực lại hoặc xóa tài khoản |
| Hash session và CSRF, vai trò, scope, thời điểm tạo/hết hạn/thu hồi, capability mục đích hẹp | Đăng nhập, chống CSRF, xác thực lại | Parent 12 giờ, child-view 30 phút, capability 5 phút. Dọn bản ghi hết hạn trong tác vụ server | Backend | Logout thu hồi, xóa hồ sơ xóa phiên child-view |
| Biệt danh, nhóm tuổi, múi giờ, parent ID, trạng thái và epoch | Chọn hồ sơ, giới hạn, phân ngày | Đến khi xóa hồ sơ | Phụ huynh và trẻ theo scope, agent dùng scope và chính sách | Nút xóa hồ sơ |
| Device ID, hash fingerprint, mốc ghép đôi/heartbeat, phiên bản, trạng thái và epoch | Nhận diện thiết bị, hiển thị đồng bộ, thu hồi | Đến khi xóa hồ sơ hoặc xử lý theo vòng đời thiết bị | Phụ huynh theo scope và backend | Gỡ ghép đôi thu hồi quyền, xóa hồ sơ dọn bản ghi |
| Số giây hạn mức chung đã dùng của thiết bị trong heartbeat gần nhất | Đối chiếu thiết bị có cập nhật mức sử dụng | Ghi đè mỗi heartbeat và xóa khi xóa hồ sơ | Phụ huynh, trẻ trong phạm vi hồ sơ và backend | Xóa cùng bản ghi trạng thái thiết bị |
| Hash mã ghép đôi, mốc hết hạn/lần thử, phiên bản đồng ý và mốc sử dụng | Ghép đôi một lần, ghi đồng ý | Mã hiệu lực 10 phút, ghép thành công giữ bằng chứng đến khi xóa hồ sơ | Phụ huynh nhận mã lúc tạo, backend giữ hash | Tự dọn mã hết hạn chưa dùng, xóa hồ sơ |
| Hash access/refresh, thời điểm phát/hết hạn/xoay, họ token, khóa HMAC mã hóa | Xác thực thiết bị, chống phát lại, ký policy | Access 15 phút, refresh 30 ngày, khóa HMAC đến khi đổi hoặc xóa | Backend và agent được cấp | Gỡ thiết bị thu hồi, xóa hồ sơ dọn dữ liệu server |
| Policy, revision, chữ ký và scope | Áp dụng quy tắc, xem lịch sử, xác thực cache và grant | Policy hiện hành đến khi xóa hồ sơ. Lịch sử cần cho tham chiếu kỹ thuật, màn hình audit giữ 90 ngày | Phụ huynh, trẻ và agent theo scope | Xóa hồ sơ |
| Ledger, lease, phân bổ, ngày, số giây, receipt | Tính quota chính xác và đối soát giữa các thiết bị | Báo cáo giới hạn 90 ngày. Server dọn tài khoản và lease cũ với biên UTC bảo thủ tối đa thêm hai ngày để bao phủ các múi giờ. Grant đã dọn không còn được đối soát | Phụ huynh theo scope, agent xem lease của mình | Tác vụ định kỳ, xóa hồ sơ |
| Yêu cầu, miền rút gọn, trạng thái, phản hồi, nhiệm vụ, thưởng và pause | Để trẻ gửi yêu cầu và phụ huynh phản hồi hoặc cộng giờ | 90 ngày, nhiệm vụ đang hoạt động giữ đến hạn | Phụ huynh, trẻ và agent cùng hồ sơ | Tác vụ định kỳ, xóa hồ sơ |
| Lệnh, ID, loại, hạn, kết quả và ACK | Truyền lệnh và xác nhận từ đúng thiết bị | 90 ngày | Phụ huynh và agent đích | Tác vụ định kỳ, xóa hồ sơ |
| Audit gồm người thao tác, đối tượng, mốc giờ, IP mã hóa, giá trị cũ/mới | Kiểm toán thay đổi, giới hạn và gỡ thiết bị | 90 ngày | Phụ huynh theo scope, trẻ xem thay đổi luật với trường bảo mật đã ẩn | Tác vụ định kỳ, xóa hồ sơ |
| Dấu vết giao nhận, digest, ID xử lý, hạn và bucket rate limit | Chống đếm lặp, chống spam và thông báo đồng bộ | Receipt từ 24 giờ đến tối đa tuổi dữ liệu tương ứng. Bucket đến hết cửa sổ | Backend | Tác vụ định kỳ hoặc xóa hồ sơ |
| ID việc xóa, chủ yêu cầu, mốc xóa/ACK, thứ tự thiết bị và HMAC fingerprint | Báo đúng tiến độ và chặn cài đặt cũ gửi lại | Giữ tối thiểu để theo dõi thiết bị chưa xác nhận và chặn phát lại | Phụ huynh chỉ thấy trạng thái và số thứ tự, backend giữ HMAC | Xử lý theo vòng đời tài khoản và chính sách backup |
| Nhật ký xóa (`*.deletions.jsonl`): ID việc xóa, ID phụ huynh, ID hồ sơ đã xóa, mốc yêu cầu/ACK, HMAC fingerprint và thứ tự thiết bị. Không có biệt danh, múi giờ hay hoạt động | Áp lại việc xóa khi khôi phục backup cũ để dữ liệu đã xóa không xuất hiện lại | 90 ngày kể từ mốc yêu cầu/ACK (bằng giới hạn tuổi backup); server tự dọn | Backend và người vận hành server | Tự dọn định kỳ; không phục hồi tệp này từ backup |
| Đoạn ứng dụng đang mở trong ví quota cục bộ (tên tệp thực thi, mốc bắt đầu, số giây) | Ghi lại `app_stop` nếu agent bị dừng đột ngột | Đến khi đoạn kết thúc hoặc lần khởi động kế tiếp | Windows Service LocalSystem | Tự xóa khi đoạn kết thúc; xóa hồ sơ/gỡ cài đặt xóa cả kho |
| SQLite local, policy, hàng đợi và credential DPAPI | Hoạt động khi offline và đối soát | Event 90 ngày, credential/policy theo vòng đời ghép đôi | Windows Service LocalSystem | Tự dọn định kỳ khi chạy, xóa qua lệnh khi kết nối lại hoặc gỡ cài đặt hợp pháp |
| Dấu vết chẩn đoán agent, cấu hình mạng và bản sao phục hồi | Vận hành và phục hồi thiết lập do ứng dụng thay đổi | Log giới hạn dung lượng, cấu hình đến khi gỡ hoặc khôi phục | Quản trị viên cục bộ | Gỡ cài đặt hoặc khôi phục trong lab |

## Báo cáo và yêu cầu xóa

Báo cáo dùng tổng đã đối soát trong quota chung. Hai máy dùng đồng thời 10 phút tạo 20 phút sử dụng. Xếp hạng ứng dụng dùng các đoạn foreground đã tải lên, khử chồng lấn trên cùng máy và giới hạn bởi số giây đã đối soát của máy đó. Một phiên đang mở hoặc máy offline có thể khiến xếp hạng cập nhật muộn. Tên miền trong CSV đã được bảo vệ trước cách Excel đọc ô công thức. Phụ huynh quản lý các bản CSV đã tải xuống.

Nút **Xóa toàn bộ dữ liệu của con tôi** yêu cầu xác thực lại, xóa hồ sơ và dữ liệu liên quan trên server, thu hồi quyền thiết bị và chờ agent xóa cache. Dashboard báo số thiết bị đang chờ xác nhận. Agent offline xử lý khi kết nối lại. Thiết bị vĩnh viễn không kết nối sẽ tiếp tục hiện đang chờ. SQLite dùng secure delete và checkpoint. Việc này không bảo đảm xóa pháp chứng trên mọi thiết bị lưu trữ.

Bản sao lưu do đơn vị triển khai tạo cần được mã hóa và giới hạn tối đa 90 ngày. Server ghi mỗi yêu cầu xóa và mỗi ACK của thiết bị vào **nhật ký xóa** (mặc định `<database>.deletions.jsonl`, đổi bằng `OGK_DELETION_JOURNAL`) *trước khi* commit. Mỗi lần khởi động, server áp lại nhật ký này trước khi phục vụ yêu cầu; người vận hành cũng có thể chạy `python -m server.app.privacy` ngay sau khi khôi phục. Vì vậy:

1. Không đưa tệp nhật ký vào cùng bộ backup với database và không bao giờ khôi phục nó từ backup.
2. Quy trình khôi phục: dừng server → chép database từ backup → giữ nguyên nhật ký hiện tại → khởi động server (hoặc chạy lệnh trên) → kiểm tra trang xóa dữ liệu.
3. Nếu nhật ký hỏng ở giữa, server từ chối khởi động thay vì phục vụ dữ liệu có thể đã bị xóa.

Đã có kiểm thử tự động cho quy trình này trên SQLite; chưa diễn tập trên máy chủ triển khai. Triển khai lab không tự tạo hoặc gửi backup ra ngoài.

Server không bật telemetry của framework: FastAPI được cấu hình tắt OpenTelemetry, nên biến môi trường không thể làm request hoặc nội dung bị gửi tới collector bên ngoài. Dashboard có Content-Security-Policy chỉ cho phép kết nối cùng origin. [Phiên bản dành cho trẻ](PRIVACY_CHILD.md)
