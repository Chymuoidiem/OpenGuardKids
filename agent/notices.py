"""Plain Vietnamese text shown to the child in the interactive session."""

STARTUP = "OpenGuard Kids đang chạy. Bấm vào biểu tượng chiếc khiên để xem ứng dụng làm gì."
PRIVACY = """Chiếc khiên ở khay Windows cho em biết OpenGuard Kids đang chạy công khai. Nếu ứng dụng không thể hiện thông báo cho em, ứng dụng sẽ dừng kiểm soát.

Ứng dụng ghi nhận
• Tên phần mềm em dùng.
• Tên miền website, ví dụ school.example.
• Em dùng máy vào lúc nào và trong bao lâu.

Ứng dụng không đọc tin nhắn, email hay tài liệu. Ứng dụng không chụp màn hình, ghi phím em gõ, lưu địa chỉ trang đầy đủ hay theo dõi em bí mật.

Em có thể xin thêm giờ, báo chặn nhầm, xem câu trả lời của bố mẹ, xem báo cáo và xem các lần thay đổi quy tắc. Dùng hai máy cùng lúc trong 10 phút sẽ tính 20 phút.

Thông báo chặn cho em biết điều gì bị chặn, lý do, ai đặt quy tắc và em có thể làm gì.

Khi bật lọc web, trang trường học đã xác minh và trang hỗ trợ khẩn cấp như Tổng đài 111 được miễn lọc. Khi Windows khóa, em cần đăng nhập trước khi mở trình duyệt. Em cũng có thể gọi 111 từ điện thoại.

Nếu tiện ích OpenGuard Kids được cài trong trình duyệt, tiện ích chỉ gửi tên miền của tab đang mở cho ứng dụng trên chính máy này, để tính giờ học và đóng ngay trang bố mẹ vừa chặn. Tiện ích không gửi địa chỉ trang đầy đủ hay nội dung trang."""
LOCK_NOTICE = ("Phiên Windows sẽ khóa. Phụ huynh đã chọn Khóa ngay. "
               "Em có thể đăng nhập bằng mật khẩu hoặc mã PIN Windows và gửi yêu cầu thêm giờ.")
UNLOCK_NOTICE = ("Phụ huynh đã gỡ lệnh Khóa ngay của OpenGuard Kids. "
                 "Em vẫn đăng nhập Windows như bình thường.")
CANCEL_UNLOCK_NOTICE = ("Phụ huynh đã kết thúc thời gian mở giới hạn tạm thời. "
                        "Lịch và hạn mức dùng máy áp dụng lại như bình thường.")
DISCONNECTED_NOTICE = ("Máy đang mất kết nối với máy của bố mẹ. Máy không bị khóa vì mất kết nối: "
                       "thời gian vẫn được tính trên máy này và sẽ cập nhật khi kết nối lại.")
RECONNECTED_NOTICE = "Đã kết nối lại với máy của bố mẹ. Thời gian dùng máy đã được đồng bộ."


def friendly_notice(message):
    if message.startswith("Còn "):
        return f"{message} Đây là giờ dùng máy theo quy tắc bố mẹ đặt."
    if message.startswith("Em hãy nhìn một vật"):
        return "Đến lúc nghỉ mắt 20-20-20. " + message
    if message.startswith("Đã hết khung giờ"):
        return "Ngoài giờ dùng máy theo lịch bố mẹ đặt. Em có thể xem lịch hoặc xin thêm giờ."
    if message.startswith("Đã hết ngân sách"):
        return "Đã hết thời gian được cấp cho máy này. Em hãy kết nối để cập nhật thời gian hoặc xin thêm giờ."
    if message.startswith("Nhóm ứng dụng này đã hết giờ"):
        return "Đã hết thời gian của nhóm ứng dụng theo quy tắc bố mẹ đặt. Em có thể chọn ứng dụng khác được phép."
    return message


def block_message(block):
    is_website = block["kind"] == "domain"
    subject = "Website" if is_website else "Ứng dụng"
    guidance = ("Em có thể bấm Báo trang bị chặn nhầm." if is_website else
                "Em có thể nhờ bố mẹ xem lại quy tắc hoặc xin thêm giờ nếu đã hết giờ.")
    return (f"{subject} {block['subject']} đã bị chặn. {block['reason']}\n"
            f"{block['rule']} · {block['actor']}. {guidance}")
