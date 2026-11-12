# Tiến độ OpenGuard Kids

Ngày cập nhật: 2026-11-12. Giai đoạn hiện tại: **P00 — hoàn tất phân tích và thiết kế**. Phạm vi công việc chỉ là bốn tài liệu kế hoạch. Chưa bắt đầu P01 hoặc lập trình tính năng. Chưa có chức năng nào được nghiệm thu PASS.

## Đã hoàn thành trong P00

- Kiểm tra đọc được `AGENTS.md`, `docs/MASTER_PROMPT.md`, `docs/requirements/DoAn_UD_QL_SD_PC_TreEm.docx` tại đúng thư mục Bright người dùng chỉ định.
- Đọc đầy đủ MASTER_PROMPT (2.436 dòng) và AGENTS; kiểm tra thư mục cha không có AGENTS bổ sung được tìm thấy.
- Đọc DOCX bằng `python-docx` và kiểm tra OOXML/lxml trong ZIP, duyệt tuần tự paragraph/table và từng ô, không chỉ dùng `Document.paragraphs`.
- Kiểm kê 80 đoạn body, 9 bảng, 200 ô, 278 text nodes. Đã đọc cả kiến trúc ASCII, tiêu chí F1–F5, NT1–NT6, M1–M6, danh mục cấm, bảng bàn giao và phụ lục 60 mục.
- Kiểm tra header/footer/footnote/endnote, hình/textbox/tracked changes/altChunk. Không có media, textbox, tracked insertion/deletion hoặc altChunk; footnote/endnote không chứa văn bản yêu cầu bổ sung.
- Đối chiếu DOCX với tất cả chương I–XXXIV MASTER_PROMPT; giữ mọi mức và hạng mục học thuật bị hoãn, không giảm scope thành MVP.
- Thiết kế component boundaries, database/transaction/retention, API/RBAC/validation, policy/HMAC/version, quota escrow đa thiết bị, offline sync/deletion protocol, 15 phase cùng dependency và acceptance.
- Ghi nhận quyết định đã chốt và các cách diễn giải mới, cùng mâu thuẫn/giới hạn phải kiểm chứng ở VM.

## File được tạo

| File | Nội dung |
|---|---|
| [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) | Blueprint kiến trúc, dữ liệu/API/protocol, quota/offline, security và P00–P14 |
| [REQUIREMENTS_MATRIX.md](REQUIREMENTS_MATRIX.md) | Tất cả yêu cầu bốn mức, source locator, module, phase và test acceptance |
| [DECISIONS.md](DECISIONS.md) | D01–D26 và C01–C20, ranh giới đã chốt/lựa chọn mới/giới hạn |
| [PROGRESS.md](PROGRESS.md) | Kết quả P00, kiểm tra thực tế, điều chưa làm và bước tiếp theo |

Không sửa ba file nguồn. Không tạo code tính năng, database/migration, seed, cấu hình OS, Word/PDF báo cáo cuối hoặc video. Không push/deploy. Không khởi tạo Git: `git status --short` tại Bright trả `not a git repository`; inventory thư mục được dùng thay Git diff để kiểm tra phạm vi thay đổi.

## Kiểm chứng thực tế và giới hạn

| Kiểm tra | Kết quả thực tế | Ý nghĩa |
|---|---|---|
| Get-Item và đọc ba file nguồn | Đọc thành công | Xác nhận đúng input, không chỉ suy từ tên file |
| python-docx + OOXML traversal | Đã trích đủ body/table và extra parts | Có nội dung ô bảng, sơ đồ kiến trúc và phụ lục |
| SHA-256 nguồn | Ghi trong REQUIREMENTS_MATRIX | Dùng đối chiếu nguồn không bị sửa trước/sau tạo docs |
| Render DOCX bằng skill renderer | Không chạy được: `FileNotFoundError: LibreOffice soffice.exe was not found on PATH` | Chưa kiểm tra bố cục trang bằng PNG; không suy số trang từ footer cached. Không ảnh hưởng việc trích text vì file không có hình/textbox/embedded requirement |
| Git status | Thư mục chưa là Git repository | Không có diff/branch để báo; không tự init |
| Tài liệu kỹ thuật ngoài | Đối chiếu Microsoft LockWorkStation, SQLite transaction, RFC8785 | Chỉ hỗ trợ tính khả thi; không thay nguồn yêu cầu đồ án |
| Tests sản phẩm/unit/integration/Windows/network/benchmark | **NOT TESTED — chưa có implementation** | Không tuyên bố service/DNS/quota/72h/SLA đã hoạt động |

Kiểm tra cấu trúc Markdown, link tương đối, ID yêu cầu/phase/test, coverage cả 9 bảng và toàn bộ chapter MASTER_PROMPT được chạy trước bàn giao. Kết quả chi tiết lần kiểm tra cuối được bổ sung ở cuối tài liệu; chỉ là kiểm tra kế hoạch, không phải nghiệm thu sản phẩm.

## Quyết định quan trọng

- N=3 ngày/72 giờ, fail-open, không ghi app/domain hoặc truy thu khoảng fail-open. Reboot mất nguồn thời gian có safe-open sớm và giới hạn ghi rõ.
- Quota thuộc trẻ, dùng đồng thời cộng dồn; offline chỉ dùng grant đã giữ chỗ. Không hoàn ngân sách chỉ do timeout.
- Timezone hồ sơ Asia/Ho_Chi_Minh; timestamps UTC. Bài quota 3 phút hard deadline 180s, 60s cuối để lưu bài.
- Event F3 đúng bảy trường/chín type. Idempotency, security alerts, uninstall, audit nằm ngoài event schema.
- Lock_now có TTL để không mâu thuẫn fail-open; unlock không mở Windows từ xa. Không có tray thì dừng giám sát và phục hồi mạng.
- Tất cả bonus được phép vẫn trong kế hoạch. HTTPS path filter chỉ domain lab; xuất tuần CSV; ba báo cáo/video cuối hoãn riêng.

## Công việc còn lại và điểm cần kiểm chứng

P01–P14 đều **NOT STARTED**. Chưa tạo ARCHITECTURE/API/POLICY_PROTOCOL/TEST_PLAN/PRIVACY/THREATMODEL/AI_USAGE/README vì thuộc các phase triển khai sau. Chưa thử VM, cài service, đổi DNS/proxy/CA/firewall, pairing, TLS, workload hoặc benchmark.

Các rủi ro đáng chú ý: 72h qua reboot/RTC không tin cậy; tray visibility trong Windows shell; DNS cấp máy không xác định user/tab; không hoàn escrow offline khi chưa có chứng cứ; policy giảm quota không thu hồi tức thì máy offline; xóa offline phải pending; bypass DoH/DoT/VPN/admin/USB; khối lượng toàn bộ scope trong sáu tuần. Xem C01–C20 để biết cách xử lý và tác động nghiệm thu, không bỏ yêu cầu.

## Kết quả kiểm tra kế hoạch cuối P00

Kiểm tra tự động bằng Python bundled trên bốn bản Markdown: không lỗi link nội bộ, không ID yêu cầu trùng, không phase tham chiếu thiếu, code fence cân bằng, JSON minh họa parse được và sample F3 đúng bảy field. Bộ kiểm tra phân biệt locator đoạn DOCX với phase triển khai, đồng thời nhận cả requirement ID ba chữ số như F101; script QA đặt ngoài repository.

- Ma trận có **103 hàng**: 81 BẮT BUỘC (gồm bổ sung M/A và quy trình), 5 NÊN CÓ, 5 CÓ THÌ TỐT, 12 CẤM (gồm các hạn chế quy trình).
- Đủ **15 phase P00–P14**, **26 quyết định D01–D26**, **20 nhóm mâu thuẫn/rủi ro C01–C20**.
- Cả **278/278 text nodes** body DOCX đều hiện diện trong bản trích đọc, không thiếu node; đủ 9 bảng/200 ô.
- Ba SHA-256 nguồn vẫn đúng giá trị ban đầu. Các bản trích và script QA nằm ngoài thư mục Bright; chỉ bốn Markdown được bàn giao vào docs.
- Rà soát nội dung đã kiểm tra: hard deadline/grace, lock_now/fail-open TTL, quota giảm và escrow offline, xóa khi revoked/offline, schema F3/receipt, report semantics, phạm vi proxy lab, API ownership, dependency và các giới hạn Windows. Đây là kết quả review thiết kế, chưa phải kiểm thử implementation.

## Bước tiếp theo

**Dừng sau P00, chờ prompt triển khai tiếp theo.** Khi được yêu cầu, bắt đầu P01: scaffold và dependency lock, DB/migration/seed contract, config/schema tests; chưa tự chuyển sang P02. Trước bất kỳ thay đổi OS đặc quyền, xác nhận môi trường VM được ủy quyền theo AGENTS. Mỗi phase cập nhật file thay đổi, test commands/actual results, matrix evidence và quyết định mới.
