# Tiến độ OpenGuard Kids

Ngày cập nhật: 2026-11-13. Giai đoạn hiện tại: **Backend nền tảng**. Phạm vi lượt này gồm phần backend của P01, P02 và Policy API/versioning/xác minh của P04 theo yêu cầu.

## Đã triển khai trong lượt này

- FastAPI, SQLAlchemy 2, SQLite file-backed và Alembic. Migration `0001` tạo schema nền tảng với khóa ngoại, constraints, indexes và bảng `events` đúng bảy cột. SQLite bật WAL, foreign keys, secure delete và busy timeout.
- Đăng nhập Argon2id, khóa tài khoản 15 phút sau 5 lần sai, rate limit, cookie Secure/HttpOnly/SameSite=Lax, CSRF kèm kiểm Origin, rotation và logout phía server. TOTP có xác minh trước khi bật, chống phát lại, mã khôi phục dùng một lần và xác thực lại để tắt.
- Truy vấn hồ sơ và thiết bị theo quyền sở hữu. Parent quản lý hồ sơ và thu hồi credential. Child-view 30 phút chỉ đọc hồ sơ được gán. Admin không được cấp quyền đọc dữ liệu gia đình mặc định.
- Ghép đôi 8 ký tự trong 10 phút, dùng một lần, giới hạn 5 lần thử theo mã, ghi phiên bản thông báo đồng ý và tạo thiết bị trong một transaction. Access token 15 phút, refresh token 30 ngày xoay vòng, phát lại refresh token thu hồi cả họ credential. Credential chỉ lưu hash.
- Policy immutable revision, ETag/If-Match, lịch sử, idempotency, audit và outbox nguyên tử. HMAC riêng từng thiết bị trên RFC 8785 canonical JSON, khóa mã hóa AES-GCM, verifier chống sửa payload, sai scope và rollback. Thiết bị xác nhận áp dụng bằng version và digest, có giao thức chuẩn bị/kích hoạt khóa mới.
- Seed demo idempotent với `demo.parent`, hai hồ sơ giả và policy ban đầu. Mật khẩu do người chạy nhập. Uvicorn có entry point HTTPS TLS 1.2+.

## File và kiểm chứng backend

| File | Nội dung |
|---|---|
| `pyproject.toml`, `uv.lock`, `.gitignore` | Dependency khóa phiên bản, pytest và bỏ qua file runtime cục bộ |
| `alembic.ini`, `server/migrations/`, `server/app/models.py` | Schema, migration, WAL và trigger bất biến |
| `server/app/`, `server/seed/` | API, security, verifier, HTTPS và seed |
| `tests/` | Unit test và integration test qua FastAPI, SQLite thực và TLS loopback |
| `docs/ARCHITECTURE.md`, `docs/API.md`, `docs/POLICY_PROTOCOL.md` | Kiến trúc, hướng dẫn chạy/demo và contract đang dùng |
| `docs/IMPLEMENTATION_PLAN.md`, `docs/DECISIONS.md`, `docs/REQUIREMENTS_MATRIX.md`, `docs/PROGRESS.md` | Trạng thái, quyết định và bằng chứng |

- Windows, Python 3.14.3. `python -m pytest -q -o faulthandler_timeout=25` kết quả **21 passed in 10.89s** khi chạy lại trực tiếp tại Bright. Suite bao phủ upgrade/downgrade/upgrade, Alembic check, seed chạy lặp và đăng nhập demo, CSRF/Origin/expiry/lockout/MFA, ownership/RBAC, ghép đôi cạnh tranh, refresh/thu hồi, ETag tranh chấp, MAC/rollback/rotation, audit và TLS loopback với CA/hostname đúng và sai.
- Windows sandbox chặn loopback mà asyncio dùng để tạo event loop. Suite chạy với quyền loopback và tạo chứng chỉ thử tạm, không cài CA vào Windows. Lần chạy đầu phát hiện fixture thử refresh hết hạn lại dùng phiên parent đã hết hạn, đã sửa fixture để tạo credential trước khi dịch đồng hồ.
- Bright là thư mục dự án chỉ định và chưa có `.git`. Ba nguồn gốc được xác minh SHA-256.

## Phạm vi xác minh và bước tiếp theo

- P01 đã qua kiểm tra backend. P02 đã có identity backend, revocation phía server, xác thực lại và TLS. SID/tray challenge, pinning và DPAPI cần agent Windows ở P07. UI QR TOTP dùng provisioning URI do API cấp, thuộc P11.
- P04 mới có policy revision/ETag, HMAC, ACK và outbox lưu trong DB. Giao nhận outbox, heartbeat, WS/commands, fallback polling và SLA chưa được nghiệm thu. ACK ghi trạng thái thiết bị báo về.
- Policy có cấu trúc freshness fail-open 72 giờ, offline grant refs và danh sách miễn chặn. Nguồn grant, anchor offline và ngoại lệ enforcement sẽ tích hợp ở các phase tương ứng. API revoke vô hiệu credential phía server. Lệnh dừng/xóa phía agent, retention và cleanup thực hiện ở P12.
- Bước tiếp theo theo dependency là P03 quota ledger, entitlement, lease và escrow đa thiết bị. Các hạng mục còn lại theo kế hoạch và ma trận.

## Mốc P00

Ngày cập nhật P00: 2026-11-12. Giai đoạn **P00 — hoàn tất phân tích và thiết kế**. Phạm vi khi đó là bốn tài liệu kế hoạch.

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

Tại mốc P00, P01–P14 đều **NOT STARTED**. Chưa tạo ARCHITECTURE/API/POLICY_PROTOCOL/TEST_PLAN/PRIVACY/THREATMODEL/AI_USAGE/README vì thuộc các phase triển khai sau. Chưa thử VM, cài service, đổi DNS/proxy/CA/firewall, pairing, TLS, workload hoặc benchmark.

Các rủi ro đáng chú ý: 72h qua reboot/RTC không tin cậy; tray visibility trong Windows shell; DNS cấp máy không xác định user/tab; không hoàn escrow offline khi chưa có chứng cứ; policy giảm quota không thu hồi tức thì máy offline; xóa offline phải pending; bypass DoH/DoT/VPN/admin/USB; khối lượng toàn bộ scope trong sáu tuần. Xem C01–C20 để biết cách xử lý và tác động nghiệm thu, không bỏ yêu cầu.

## Kết quả kiểm tra kế hoạch cuối P00

Kiểm tra tự động bằng Python bundled trên bốn bản Markdown: không lỗi link nội bộ, không ID yêu cầu trùng, không phase tham chiếu thiếu, code fence cân bằng, JSON minh họa parse được và sample F3 đúng bảy field. Bộ kiểm tra phân biệt locator đoạn DOCX với phase triển khai, đồng thời nhận cả requirement ID ba chữ số như F101; script QA đặt ngoài repository.

- Ma trận có **103 hàng**: 81 BẮT BUỘC (gồm bổ sung M/A và quy trình), 5 NÊN CÓ, 5 CÓ THÌ TỐT, 12 CẤM (gồm các hạn chế quy trình).
- Đủ **15 phase P00–P14**, **26 quyết định D01–D26**, **20 nhóm mâu thuẫn/rủi ro C01–C20**.
- Cả **278/278 text nodes** body DOCX đều hiện diện trong bản trích đọc, không thiếu node; đủ 9 bảng/200 ô.
- Ba SHA-256 nguồn vẫn đúng giá trị ban đầu. Các bản trích và script QA nằm ngoài thư mục Bright; chỉ bốn Markdown được bàn giao vào docs.
- Rà soát nội dung đã kiểm tra: hard deadline/grace, lock_now/fail-open TTL, quota giảm và escrow offline, xóa khi revoked/offline, schema F3/receipt, report semantics, phạm vi proxy lab, API ownership, dependency và các giới hạn Windows. Đây là kết quả review thiết kế, chưa phải kiểm thử implementation.

## Bước tiếp theo

Bước tiếp theo được ghi nhận ở cuối P00 là P01: scaffold và dependency lock, DB/migration/seed contract, config/schema tests; chưa tự chuyển sang P02. Trước bất kỳ thay đổi OS đặc quyền, xác nhận môi trường VM được ủy quyền theo AGENTS. Mỗi phase cập nhật file thay đổi, test commands/actual results, matrix evidence và quyết định mới.

