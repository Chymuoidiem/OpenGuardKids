# Khai báo sử dụng công cụ AI

Tài liệu này khai báo phần nào của dự án có sự hỗ trợ của công cụ AI, công cụ nào, và nhóm đã kiểm chứng ra sao. Nguyên tắc chung: mọi đầu ra của AI được coi là bản nháp cho tới khi có kiểm thử chạy thật hoặc người trong nhóm đã đọc lại; không đánh dấu PASS chỉ vì AI báo đã làm.

## Theo giai đoạn

| Giai đoạn | Công cụ | Phần được hỗ trợ | Cách kiểm chứng | Ghi chú |
|---|---|---|---|---|
| P00 → Task 5 (2026-11-12 → 2026-11-13) | Agent lập trình AI làm việc theo `AGENTS.md` và `docs/MASTER_PROMPT.md` | Phân tích DOCX, ma trận yêu cầu, kế hoạch, mã server/agent/dashboard, test, script và tài liệu | Pytest (regression cuối Task 5: 142 PASS), [JUnit của lần chạy trước](https://github.com/Chymuoidiem/OpenGuardKids/blob/8d2e43514f12bf405b6dee1aee8fd7146e168e57/docs/evidence/task5-regression.xml), migration trên DB sạch, kiểm tra Chrome với API thật | **Nhóm cần ghi rõ tên công cụ/phiên bản đã dùng ở các phiên này**; repository không lưu thông tin đó |
| Task 6 — tổng kiểm tra (2026-11-14) | Claude Code (mô hình Claude Opus 5.5, Anthropic) | Rà soát mã và kiến trúc, đối chiếu yêu cầu, tìm và sửa lỗi, viết test bổ sung, công cụ đo M4, cập nhật tài liệu | Chạy lại toàn bộ test trên môi trường cài từ `uv.lock`; mỗi bản sửa có test riêng trong `tests/test_task6.py`; bản sửa nhật ký xóa được kiểm tra ngược (tắt bản sửa thì test thất bại) | Không chạy được Windows E2E vì máy làm việc không có VM |
| 13/12/2026 | OpenAI Codex | Đối chiếu đề bài, xử lý lỗi khởi động Tray và nhật ký Hyper-V, tích hợp chọn IP Tailscale, gộp launcher, tách thư mục dữ liệu, sửa hướng dẫn cài đặt và kiểm thử | 268 ca pytest đạt, thử nút Tk và HTTPS qua IP Tailscale cục bộ trên bản cài tạm | Chưa nghiệm thu lại VM, máy thứ hai hay 4G/5G |
| 17/12/2026 | OpenAI Codex | Đối chiếu đề Word, rà soát API, đồng bộ dashboard và bảng Tk, bổ sung kiểm thử | Pytest trên Windows và Playwright trên Chrome với FastAPI HTTPS, SQLite và hồ sơ giả | Chưa nghiệm thu bản mới trên hai máy thật |

## Những gì AI không được dùng để làm

- Không tạo số liệu benchmark, ảnh chụp Wireshark, ảnh màn hình hay kết quả VM. Các mục đó vẫn **NOT TESTED / BLOCKED** cho tới khi nhóm đo thật.
- Không thay thế vấn đáp: từng thành viên phải tự giải thích được thiết kế và mã thuộc phần mình phụ trách.
- Không dùng dữ liệu của trẻ thật; dữ liệu trong test là giả lập.

## Việc nhóm cần làm trước khi nộp

1. Bổ sung tên công cụ, phiên bản và người dùng cho các phiên P00 → Task 5.
2. Ghi người trong nhóm đã đọc lại từng module (server, agent, dashboard, scripts) và ngày đọc.
3. Đính kèm bằng chứng VM khi chạy xong danh sách [Windows E2E](TEST_PLAN.md#nghiệm-thu-trên-windows).
