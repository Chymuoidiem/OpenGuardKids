# Khai báo sử dụng AI trong đồ án OpenGuard Kids

Nhóm sử dụng OpenAI Codex và Claude Code để hỗ trợ lập kế hoạch làm việc cho ba thành viên, soạn bản đặc tả chi tiết hệ thống OpenGuard Kids và xác định các bước triển khai. AI giúp tạo khung mã nguồn ban đầu cho máy chủ FastAPI, ứng dụng trên Máy Con và giao diện quản lý của phụ huynh. Trong quá trình hoàn thiện, nhóm dùng AI để rà soát mã, đề xuất cách sửa lỗi, bổ sung kiểm thử và soạn tài liệu.

Nhóm kiểm chứng các đề xuất bằng cách đối chiếu với đề bài và mã nguồn, sau đó chạy [bộ kiểm thử pytest](../tests/) với dữ liệu giả lập để kiểm tra việc ghép đôi, phân quyền, tính thời gian, lọc tên miền và xóa hồ sơ.

## Phần có dùng AI, công cụ và cách kiểm chứng

| Thời gian | Phần trong đồ án | Công cụ | Đã kiểm chứng bằng |
|---|---|---|---|
| 12–13/11/2026 | Kế hoạch ba thành viên, bản đặc tả, khung mã nguồn máy chủ, Agent và dashboard | OpenAI Codex, Claude Code | Đối chiếu từng mục của đề trong [ma trận yêu cầu](REQUIREMENTS_MATRIX.md), chạy pytest sau mỗi giai đoạn |
| 14/11/2026 | Rà soát toàn bộ mã, sửa lỗi bảo mật và bổ sung ca kiểm thử (Task 6) | Claude Code | `tests/test_task6.py` và lần chạy lại toàn bộ pytest ghi trong [tiến độ](PROGRESS.md) |
| 13/12 và 17/12/2026 | Đọc nhật ký Tray và máy ảo, IP Tailscale, gộp launcher, đồng bộ báo cáo giữa API và dashboard | OpenAI Codex | Pytest, chạy thử trên máy phát triển và trình duyệt |
| 19–29/12/2026 | Sửa lỗi theo ghi chú kiểm thử, launcher, khóa máy theo thời gian, sửa bộ đếm giờ, lỗi SQLite bị khóa, chặn DNS trực tiếp | Claude Code | Pytest cho từng lỗi, sau đó đo lại trên máy ảo Windows 11 với bản Agent đã sửa |
| 20–29/12/2026 | Kịch bản đo tự động, chạy phép đo trên máy ảo và soạn bản nháp báo cáo kỹ thuật mạng M1–M6 | Claude Code | Dữ liệu thô, nhật ký và ảnh trong [docs/evidence/vm](evidence/vm/README.md). Mỗi con số trong báo cáo dẫn về một tệp ở đó |
| 29/12/2026 | Soạn bản nháp báo cáo chính `BaoCao.docx`, sửa theo góp ý, bổ sung hai loại sự kiện và sửa lời giải thích chặn (D113, D114) | Claude Code | Đối chiếu với mã nguồn, nhật ký đo và lịch sử Git, chạy lại toàn bộ pytest |
| 29/12/2026 | Đo lại trên Windows, sửa lỗi D115–D119 và cập nhật báo cáo | OpenAI Codex | [Mẫu trước và sau, kiểm thử, ảnh trang chặn](evidence/windows/2026-12-29/README.md) |

## Cách dùng kết quả của AI

- Số đo do kịch bản ghi trực tiếp trên máy ảo hoặc Windows cục bộ, có ghi rõ môi trường. Phép đo hỏng được giữ lại và ghi `INVALID` hoặc `NOT TESTED`, không thay bằng số ước lượng.
- Lỗi do phép đo phát hiện được ghi trong [tiến độ](PROGRESS.md) và [quyết định kỹ thuật](DECISIONS.md) trước khi sửa.
- Các phép đo dùng tài khoản và hồ sơ giả lập, máy ảo hoặc thư mục thử nghiệm riêng trên Windows. Không đưa dữ liệu của trẻ thật vào công cụ AI.
- Từng thành viên phải giải thích được phần mã mình phụ trách, kể cả phần AI viết nháp.
