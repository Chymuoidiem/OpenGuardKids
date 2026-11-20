# Checklist demo D1 (chưa quay video)

Kịch bản theo MASTER_PROMPT §XXX. Chỉ dùng VM được ủy quyền, tài khoản Windows giả và domain an toàn. Mỗi bước ghi kết quả thực tế và đường dẫn bằng chứng vào cột cuối khi thực hiện; ô trống nghĩa là **chưa thực hiện**, không phải đạt.

| # | Bước | Kết quả mong đợi | Bài E2E liên quan | Kết quả thực tế / bằng chứng |
|---|---|---|---|---|
| 1 | Phụ huynh đăng nhập dashboard | Phiên HTTPS, cookie Secure/HttpOnly | — | |
| 2 | Tạo hồ sơ trẻ | Hồ sơ mới, policy v1 | — | |
| 3 | Ghép Windows agent bằng mã 8 ký tự | Thiết bị active, Tray thông báo ghép đôi | W-T5-01 | |
| 4 | Trẻ thấy icon khay và màn hình NT1–NT6 | Icon chiếc khiên, thông báo khởi động | V-AG01, V-AG02 | |
| 5 | Đặt quota 3 phút | Policy mới áp dụng ≤ 60 s | W-T5-02 | |
| 6 | Trẻ dùng máy | Bộ đếm tăng, idle > 5 phút không tính | W-F1-02 | |
| 7 | Cảnh báo còn 1 phút | Thông báo tại ~120 s | W-F1-01 | |
| 8 | Khóa tại deadline 180 s | WTS báo khóa đúng phiên | W-F1-01 | |
| 9 | Ngoài lịch | Khóa trong ≤ 5 s | W-F1-06 | |
| 10 | Chặn app theo SHA-256 (Notepad đổi tên `game.exe`) | Tiến trình bị kết thúc, Tray giải thích | W-F2-APP | |
| 11 | Chặn domain qua DNS | NXDOMAIN, Tray giải thích, event `blocked_domain` | W-F2-DNS | |
| 12 | SafeSearch | CNAME forcesafesearch/strict/restrict | W-F2-SAFE | |
| 13 | Xin thêm giờ → phụ huynh duyệt | +15 phút một lần, Tray báo phản hồi | V-AG02 | |
| 14 | Lệnh khẩn (khóa ngay/gỡ khóa/cộng 15 phút) | Áp dụng < 5 s | W-T5-03 | |
| 15 | Offline rồi đồng bộ lại | Không đếm trùng, event gửi một lần | W-F1-04 | |
| 16 | Quota hai thiết bị (hai VM) | Không vượt ngân sách chung | W-F1-04 | |
| 17 | HTTPS proxy lab `/allowed` và `/blocked` | 200 và trang giải thích 403 | W-F2-HTTPS | |
| 18 | Xem báo cáo phụ huynh và "Hôm nay em đã dùng gì" | Cùng số liệu | W-T5-06 | |
| 19 | Xuất CSV tuần | UTF-8 BOM, khớp dashboard | — | |
| 20 | Gỡ cài đặt và phục hồi mạng | Thu hồi thiết bị, DNS/proxy như ban đầu | W-T5-05 | |

Danh sách đầy đủ các bài Windows còn chờ: [docs/WINDOWS_E2E_CHECKLIST.md](../docs/WINDOWS_E2E_CHECKLIST.md).
