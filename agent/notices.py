"""Plain Vietnamese text shown to the child in the interactive session."""

import _ogk_rust

STARTUP = "OpenGuard Kids đang chạy. Bấm vào biểu tượng chiếc khiên để xem ứng dụng làm gì."
PRIVACY = """Chiếc khiên ở khay Windows cho em biết OpenGuard Kids đang chạy công khai. Nếu ứng dụng không thể hiện thông báo cho em, ứng dụng sẽ dừng kiểm soát.

Ứng dụng ghi nhận
• Tên phần mềm em dùng.
• Tên miền website, ví dụ school.example.
• Em dùng máy vào lúc nào và trong bao lâu.

Ứng dụng không đọc tin nhắn, email hay tài liệu. Ứng dụng không chụp màn hình, ghi phím em gõ, lưu địa chỉ trang đầy đủ hay theo dõi em bí mật.

Em có thể xin thêm giờ, báo chặn nhầm, xem câu trả lời của bố mẹ, xem báo cáo và xem các lần thay đổi quy tắc. Dùng hai máy cùng lúc trong 10 phút sẽ tính 20 phút.

Thông báo chặn cho em biết điều gì bị chặn, lý do, ai đặt quy tắc và em có thể làm gì.

Khi bật lọc web, trang trường học đã xác minh và trang hỗ trợ khẩn cấp như Tổng đài 111 được miễn lọc. Khi Windows khóa, em cần đăng nhập trước khi mở trình duyệt. Em cũng có thể gọi 111 từ điện thoại."""
LOCK_NOTICE = ("Phiên Windows sẽ khóa. Phụ huynh đã chọn Khóa ngay. "
               "Em có thể đăng nhập bằng mật khẩu hoặc mã PIN Windows và gửi yêu cầu thêm giờ.")
UNLOCK_NOTICE = ("Phụ huynh đã gỡ lệnh Khóa ngay của OpenGuard Kids. "
                 "Em vẫn đăng nhập Windows như bình thường.")


def friendly_notice(message):
    return _ogk_rust.notices_friendly_notice(message)


def block_message(block):
    return _ogk_rust.notices_block_message(block)
