# Kiểm chứng báo cáo và điều khiển OpenGuard Kids

## Cách tính báo cáo

- API `GET /api/v1/reports/{child_id}?week=YYYY-MM-DD` nhận ngày trong tuần, chuẩn hóa về thứ Hai theo múi giờ hồ sơ. Biểu đồ ngày có bảy ngày, biểu đồ tuần có bốn tuần kết thúc ở tuần được chọn.
- Tổng dùng lấy từ `quota_accounts` pool common theo ngày đã đối soát. Không cộng pool nhóm, `app_start`, DNS hoặc thời gian chưa upload. Hai thiết bị dùng đồng thời 10 phút tính 20 phút. Quota còn lại trừ thời gian đã dùng. Số dư có thể cấp tiếp còn trừ các khoản đang giữ chỗ.
- Top app dùng đoạn `app_stop` có thời điểm bắt đầu và duration, cắt ở ranh giới ngày. Các đoạn trùng trên cùng máy chỉ được tính một lần trong khoảng chồng lấn. Mỗi máy/ngày bị giới hạn bởi thời gian common đã được ledger chấp nhận. Agent đã được xác thực vẫn là nguồn tên app. Một thiết bị bị chiếm có thể khai sai tên trong phần quota của nó.
- Mỗi sự kiện `domain_query` được chấp nhận là một câu hỏi DNS đi qua proxy, tính cả bản ghi A và AAAA. Chỉ giữ tên miền theo PSL. Câu hỏi DNS có thể đến từ tiến trình nền. Một lần chặn tính theo event sau cửa sổ gộp 10 giây trên thiết bị, phạm vi rule và subject. Retry cùng ID batch không tăng bộ đếm.
- CSV `/api/v1/reports/{child_id}/weekly.csv?week=YYYY-MM-DD` lấy cùng một ảnh chụp giao dịch với API. Có BOM, số giây/ngày, top 10, số lần chặn và escape ô có thể bị Excel diễn giải thành công thức. Kết quả có thể thay đổi khi agent đồng bộ thêm.
- Hoạt động chưa đồng bộ và đoạn foreground chưa kết thúc có thể xuất hiện muộn. Dữ liệu từng đoạn đã có từ trước Task 5 có thể thiếu truy vấn DNS được cho phép vì agent cũ chỉ phát block event.

## Nghiệm thu Windows còn chờ

| Mã | Bài đo hoặc quan sát | Trạng thái |
|---|---|---|
| W-T5-01 | Cài SCM LocalSystem và Tray Standard User trên Windows sạch. Xác nhận SID, ACL, IPC, DPAPI dưới LocalSystem, ghép đôi và khởi động lại. | BLOCKED |
| W-T5-02 | Từ dashboard lưu chính sách, ghi mốc tới khi đúng agent áp dụng. Thu ít nhất 30 mẫu trong điều kiện bình thường và báo p50/p95. Tiêu chí ≤60 giây. | BLOCKED |
| W-T5-03 | Từ dashboard gửi lock/unlock override/add15, quan sát hành vi và ACK. Lock cần WTS xác nhận đã khóa đúng phiên. Mục tiêu dưới 5 giây. | BLOCKED |
| W-T5-04 | Hai agent cùng hồ sơ, một offline. Xóa hồ sơ, kiểm tra server fence, queue và cache trên máy offline sau reconnect, rồi kiểm tra tiến độ từng ACK. | BLOCKED |
| W-T5-05 | Gỡ từ máy trẻ bằng xác thực parent, kiểm tra audit/thu hồi, SCM/Tray, DNS/DoH cấu hình được quản lý và hoàn nguyên proxy/CA cấu hình thủ công trong lab. Kiểm tra quyền Admin phục hồi offline. | BLOCKED |
| W-T5-06 | Tray hiển thị báo cáo, phiên bản, giải thích chặn, phản hồi yêu cầu, tạm dừng 2 giờ, tự áp lại và nhắc mắt trong phiên Windows. | BLOCKED |

Các bài Windows F1/F2 trong runbook tương ứng vẫn còn nguyên. Bằng chứng HTTPS/WSS loopback dùng agent thật và adapter khóa mô phỏng ở ranh giới Windows. Không suy ra SLA hoặc nghiệm thu WTS từ các bài loopback.
