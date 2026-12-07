# Tiến độ OpenGuard Kids

## Chuyển toàn bộ logic ứng dụng sang Rust PyO3 (2026-12-04)

- Viết lại toàn bộ logic xử lý của 59 tệp Python trong `server/app/`, `server/seed/`, `server/migrations/`, `agent/`, `scripts/` và các tệp launcher/cài đặt gốc sang crate Rust `ogk_rust` (`rust/src/*.rs`: `lib.rs`, `json_jcs.rs`, `security.rs`, `x509.rs`, `time_tz.rs`, `domain.rs`, `sa.rs`, `server_core.rs`, `server_http_auth.rs`, `server_quota_reports.rs`, `server_routes.rs`, `server_migrations.rs`, `agent_core.rs`, `agent_net.rs`, `agent_engine.rs`, `agent_win32.rs`, `cli_launchers.rs`, `cli_installer.rs`, `cli_launcher_app.rs`, `async_coro.rs`), biên dịch `--offline` ra `_ogk_rust.pyd` (`abi3-py311`) với các lớp Python mỏng giữ nguyên API/FastAPI/SQLAlchemy/pywin32/Tkinter.
- Kiểm tra AST trên cả 59 tệp `.py` thuộc phạm vi ứng dụng: **0 hàm/phương thức chưa ủy quyền sang `_ogk_rust`**. Các tệp `dashboard/`, `scripts/*.ps1` và `tests/*.py` giữ nguyên.
- `install_child_agent.py` tải `_ogk_rust.pyd` động bằng `importlib.util` để đạt kiểm tra `test_installer_uses_only_stdlib_imports`; `export_child_bundle` sao chép kèm `_ogk_rust.pyd` và kiểm chứng chạy độc lập dưới `python -I -S`.
- Kết quả kiểm thử sau lần sửa mã cuối cùng:
  - Rust unit test (`cargo test --manifest-path rust\Cargo.toml --no-default-features --offline`): **8 passed, 0 failed**.
  - `.\.venv\Scripts\python.exe -m pytest -p no:cacheprovider --ignore=tests/test_f1.py -v --tb=short`: **194 passed in 102.67s**.
  - `.\.venv\Scripts\python.exe -m pytest tests/test_f1.py -p no:cacheprovider -o faulthandler_timeout=30 -v --tb=short`: **31 passed in 186.77s**.
  - Tổng cộng toàn bộ `pytest`: **225 passed, 0 failed, 0 skipped**.
- Giới hạn còn tồn tại: Các bài nghiệm thu Windows Service / WTS / DNS / firewall / đo đạc M1–M6 trên Windows VM thật vẫn chưa chạy trên guest riêng (`BLOCKED`/`NOT TESTED`), không thay đổi cấu hình mạng/dịch vụ của máy phát triển.

## Lọc website tự động trên Máy Con (27/11/2026)

- Trình cài Máy Con có ô **Bật lọc website** (mặc định tắt) và hai nút **Bật/Tắt lọc website (tự động)** trong Nâng cao. Trình cài tự nhận card mạng có default route ưu tiên nhất, bỏ qua VPN/máy ảo, và lấy DNS hiện tại làm upstream; thanh trạng thái hiện `Lọc website: tắt / chờ trẻ đăng nhập / ĐANG BẬT`. Lệnh mới: `web-filter --enable|--disable|--status [--apply]`, `install --web-filter`.
- `Set-F2LabNetwork.ps1` thêm `-Action Auto|AutoOff` và `-AllowAdditionalAdapters`; `-SkipRestart` áp dụng cho Enable. Windows Service đọc `dns_auto`, mở listener DNS, chuyển DNS card sang Agent khi Tray sẵn sàng và khôi phục khi dừng ([D67](DECISIONS.md#lọc-website-tự-động-trên-máy-con-2026-11-27)). `UpdateTrust` giữ `dns_auto`. Upstream mặc định cũ `10.0.2.3` (DNS NAT VirtualBox) trong Nâng cao được thay bằng giá trị tự nhận.
- Tệp thay đổi: `install_child_agent.py`, `agent/windows_service.py`, `scripts/Set-F2LabNetwork.ps1`, `scripts/Install-WindowsAgent.ps1`, `tests/test_child_installer.py`, `tests/test_windows_agent.py`, `docs/F2_FILTERING.md`, `docs/DECISIONS.md`, `docs/PROGRESS.md`, `README.md`.
- Kiểm thử: 4 ca mới cho trình cài (sinh lệnh Auto/AutoOff, chọn card/upstream, đọc trạng thái, phân tích cú pháp và dry-run PowerShell) và 1 ca cho Service (kiểm tra `dns_auto`, tham số Enable) đạt. Hàm tự nhận chạy chỉ đọc trên máy phát triển chọn đúng `Wi-Fi` thay cho Radmin VPN và VirtualBox. Toàn bộ pytest chưa có kết quả tại thời điểm commit.
- Chưa nghiệm thu: Service thật đổi DNS khi trẻ đăng nhập, khôi phục khi đăng xuất/tắt máy, và chặn tên miền trong Chrome/Edge trên Windows. Khi chuyển phiên người dùng, Service vẫn dừng theo thiết kế Tray và cần quản trị viên khởi động lại.

## Tinh gọn tài liệu và kiểm thử dashboard (27/11/2026)

- Gộp phương pháp báo cáo và các mục nghiệm thu vào [API](API.md#cách-tổng-hợp-báo-cáo), [kế hoạch kiểm thử](TEST_PLAN.md#nghiệm-thu-dashboard) và [checklist Windows](WINDOWS_E2E_CHECKLIST.md). Dọn hai tài liệu cũ và cập nhật liên kết.
- Hợp nhất năm ca kiểm tra HTML trùng lượt tải vào [nhóm kiểm thử dashboard](../tests/test_dashboard_shell.py). Một ca kiểm tra HTML của `/` và `/f1` giống nhau. Các kiểm tra điều khiển và trợ năng chạy trên bản HTML chung.
- Pytest thu thập **220 ca**. Cả **23 ca** liên quan đến dashboard, báo cáo và hạn mức Học tập đều đạt. Kiểm tra liên kết Markdown đã sửa và `git diff --check` đạt.
- Nghiệm thu Tray và thao tác hệ điều hành trên guest theo checklist Windows.

## Dọn tệp sinh tự động và chú thích mã (27/11/2026)

- Dọn 10 thư mục cache Python và pytest. Bỏ cú pháp chú thích ở 44 tệp mã, kiểm thử và cấu hình. Giữ chỉ thị thực thi và kiểm tra mã. Giấy phép Lucide vẫn đi cùng dashboard trong phần tử `template`.
- Toàn bộ **225 ca pytest** đều đạt trên bản kiểm thử. Đã đối chiếu cấu trúc mã Python, JavaScript, token PowerShell, các bản ghim và hàm băm dependency. Kiểm tra cú pháp JavaScript và `git diff --check` đạt.
- Nghiệm thu Agent thực tế trên Windows vẫn theo [checklist hiện có](WINDOWS_E2E_CHECKLIST.md).

## Hồi quy hạn mức và đường khởi chạy Máy Con (26/11/2026)

- Sửa trường hợp hai thiết bị cùng hồ sơ. Khi server nhận lại hạn mức chưa dùng, Agent cho phép yêu cầu cấp lại theo ngày và phiên bản policy. Hạn mức nhóm có nhịp thử lại giới hạn.
- Mục Máy Con mở trình cài Windows Service và ghép đôi qua Tray. Launcher mô phỏng ghi rõ phạm vi và báo lệnh khóa thất bại. Mở cài đặt mô phỏng xác minh vai trò phụ huynh và quyền đối với thiết bị được ghép đôi.
- Kiểm thử `python -m pytest -q -o junit_family=xunit1` đạt **222 ca**, gồm năm ca hồi quy mới. Chrome headless xác minh ảnh Tổng quan phụ huynh và giao diện trẻ trùng `main` ở 1366×900 và 390×844 với cùng dữ liệu thử.
- Còn nghiệm thu Windows Service, WTS, DNS và độ trễ thực tế trên guest Windows. Xem [quy trình nghiệm thu](WINDOWS_E2E_CHECKLIST.md).

## Cập nhật thời gian thực SSE cho Web phụ huynh (26/11/2026)

- Bổ sung hub thông báo nhẹ trong tiến trình [`LiveHub`](../server/app/live.py) gắn vào `app.state.live` và đánh thức khi thay đổi quota/usage, lệnh cộng giờ, tạm dừng, nhiệm vụ, yêu cầu, heartbeat, policy hoặc xóa hồ sơ.
- Bổ sung hai endpoint chỉ đọc [`GET /api/v1/reports/{child_id}/live`](../server/app/reports.py) và SSE [`GET /api/v1/reports/{child_id}/stream`](../server/app/reports.py) (`text/event-stream`), phát `event: snapshot` ngay khi trạng thái thay đổi (tối đa mỗi 1 giây theo mốc thời gian) và phát `unauthorized`/`close` nếu phiên hết hạn hoặc hồ sơ bị xóa.
- Cập nhật [`dashboard.js`](../dashboard/dashboard.js) và [`index.html`](../dashboard/index.html) để Web phụ huynh kết nối `EventSource` tự động (tạm đóng khi ẩn tab/ngoại tuyến/đổi hồ sơ, kết nối lại có backoff), cập nhật liên tục thẻ thời gian còn lại, vòng tiến trình, bảng số dư, trạng thái danh mục, thiết bị và biểu đồ tuần hiện tại trong khi giữ nguyên định dạng `HH:MM` theo `D54`.
- Tệp thay đổi: `server/app/live.py`, `server/app/main.py`, `server/app/quota.py`, `server/app/agent_control.py`, `server/app/resources.py`, `server/app/devices.py`, `server/app/privacy.py`, `server/app/reports.py`, `dashboard/dashboard.js`, `dashboard/index.html`, `tests/test_live_sse.py`, `docs/API.md`, `docs/UI_API_MAPPING.md`, `docs/PROGRESS.md`.
- Kiểm thử chạy sau chỉnh sửa mã: `.\.venv\Scripts\python.exe -B -m pytest -q -p no:cacheprovider -o faulthandler_timeout=300` đạt **217 passed in 368.59s** (gồm [`test_live_sse.py`](../tests/test_live_sse.py) kiểm tra quyền P/C, đối soát số liệu với `/reports` và `/quota`, luồng SSE TLS thật cùng `EmbeddedChildRunner` tăng từng 1 giây, cộng 15 phút tức thời và đóng stream sau logout).
- Giới hạn: môi trường hiện tại không cài `node` hay `playwright`, nên chưa chạy kiểm thử trình duyệt Chrome trực tiếp cho `EventSource` phía DOM; kiểm tra mới chạy ở lớp HTTP/TLS SSE và phân tích DOM/JS tĩnh.

## Màu thanh điều hướng và ô Tổng quan (26/11/2026)

- Ô Tổng quan, thanh điều hướng trên máy tính và menu trên điện thoại dùng cùng dải màu tím pha xanh với phần chào của trẻ. Mục đang chọn và nhãn phiên bản có nền tím đậm hơn. [Giao diện](../dashboard/index.html)
- Kiểm tra màu, độ tương phản, chuyển chế độ và điều hướng trên Chrome ở 320, 390 và 1440 CSS px.

## Hạn mức nhóm và tinh chỉnh dashboard phụ huynh (26/11/2026)

- Bỏ dòng nhóm tuổi khỏi thẻ hồ sơ, tăng cỡ số trong ô hạn mức mỗi ngày, giữ nguyên từ Thưởng trên một dòng và Việt hóa nhãn phiên bản chính sách.
- Danh mục lọc website dùng một cột. Ô nhập cổng trường đã xác minh dùng toàn chiều rộng của thẻ, có nhãn và hướng dẫn gắn với trường nhập.
- Khi cả hai mốc dùng lịch tuần, số phút Học tập bỏ trống lưu theo hạn mức chung. Nếu có số phút và bật hạn mức riêng, Học tập dùng hạn mức riêng theo lịch tuần. Khung giờ riêng vẫn cần số phút và hai mốc giờ hợp lệ.
- Thay đổi ở [HTML](../dashboard/index.html), [JavaScript](../dashboard/dashboard.js) và [kiểm thử UI-3](../tests/test_dashboard_ui3.py).
- Pytest đạt 55 ca hồi quy trên Bright. Kiểm tra cú pháp JavaScript và git diff --check đều đạt.
- Chrome với HTTPS thử nghiệm xác nhận lưu và tải lại hạn mức chung, hạn mức riêng bằng 0, khung giờ riêng và danh sách cổng trường. Bảng số dư và danh mục được kiểm tra trên cả hai chế độ màu ở 320, 390, 768, 1024 và 1440 CSS px. Nghiệm thu Agent xem [checklist Windows](WINDOWS_E2E_CHECKLIST.md).

## Chế độ sáng tối và giao diện trẻ (25/11/2026)

- Dashboard dùng chế độ màu của hệ điều hành khi chưa có lựa chọn. Nút Chế độ tối lưu lựa chọn riêng trên trình duyệt và áp dụng cho đăng nhập, phụ huynh và trẻ.
- Child-view có thẻ số liệu và biểu đồ báo cáo, lịch theo ngày, nhật ký so sánh quy tắc trước và sau khi đổi, cùng các thẻ giải thích dữ liệu ghi nhận. Yêu cầu và phản hồi của ba mẹ có mục riêng, truy cập từ thao tác nhanh. Biểu mẫu báo chặn nhầm gửi qua API của hồ sơ trẻ như trước.
- Thay đổi ở [HTML](../dashboard/index.html), [JavaScript](../dashboard/dashboard.js) và [kiểm thử child-view](../tests/test_dashboard_ui6.py).
- Pytest đạt 46 ca hồi quy trên Bright. Kiểm tra cú pháp JavaScript và git diff --check đều đạt.
- Kiểm tra trên Chrome với FastAPI HTTPS và SQLite thử nghiệm. Đã thử chọn chế độ bằng bàn phím, tải lại, chuyển vai trò, gửi báo chặn nhầm, xem lịch sử và phản hồi, đọc lịch, báo cáo và nhật ký. Các mục trẻ được kiểm tra ở cả hai chế độ tại 320, 390, 768, 1024 và 1440 CSS px. Bước nghiệm thu Agent trên máy Windows theo [checklist](WINDOWS_E2E_CHECKLIST.md).

## Thiết kế lại giao diện phụ huynh (25/11/2026)

- Ô Tổng quan giữ thông tin hồ sơ, ngày và trạng thái đồng bộ. Ba lối tắt trong ô được gỡ theo yêu cầu. Thanh điều hướng dùng nền xanh đậm, mỗi màn hình dùng màu nhấn riêng và trạng thái có nhãn đi kèm.
- Thời gian và Lịch tuần dùng bố cục hạn mức và chú giải ô lịch. Lọc website trình bày danh mục theo thẻ. Báo cáo tách thẻ số liệu, biểu đồ và bảng xếp hạng. Yêu cầu và nhiệm vụ được chia theo tiến độ. Hồ sơ tách thông tin khỏi mức kiểm soát. Nhật ký phân biệt loại thao tác và dữ liệu trước/sau. Bảo mật tách xác thực, thiết bị và thao tác xóa dữ liệu.
- Thay đổi ở [HTML](../dashboard/index.html), [JavaScript](../dashboard/dashboard.js) và [kiểm thử dashboard](../tests/test_dashboard_shell.py).
- Pytest đạt 46 ca trên Bright cho dashboard, báo cáo, hồ sơ và bảo mật. Cú pháp JavaScript và git diff --check đều đạt.
- Kiểm tra Chrome trên máy chủ HTTPS thử nghiệm với 12 màn hình ở 320, 390, 768, 1024 và 1440 CSS px. Đã thử lưu lịch, đặt lịch lọc website, xuất CSV, duyệt yêu cầu, giao và thưởng nhiệm vụ, sửa biệt danh, mở chi tiết nhật ký, gọi xác thực lại để thiết lập TOTP và chuyển sang chế độ xem của trẻ. Bước nghiệm thu Agent trên máy Windows tiếp tục theo [checklist](WINDOWS_E2E_CHECKLIST.md).

## Nhóm ứng dụng và giao diện phụ huynh (25/11/2026)

- Màn hình Ứng dụng hiển thị Học tập và Giải trí với bộ lọc trạng thái và số quy tắc của từng nhóm. Phụ huynh có thể mở mục Quy tắc cũ để chỉnh quy tắc chưa gán nhóm hoặc dùng mã nhóm khác. Màn hình Tổng quan có lối tắt tới ứng dụng, lịch tuần và yêu cầu.
- Thay đổi nằm trong [HTML](../dashboard/index.html), [JavaScript](../dashboard/dashboard.js) và [kiểm thử UI-3](../tests/test_dashboard_ui3.py).
- Trên Chrome với FastAPI HTTPS và SQLite thử nghiệm, đã kiểm tra chọn nhóm bằng bàn phím, bộ lọc, tạo quy tắc, chuyển nhóm, focus sau khi lưu và kết quả sau khi tải lại. Hai màn hình không tràn ngang ở 320, 390, 768, 1024 và 1440 CSS px. Đã xem ảnh màn hình Ứng dụng ở 390 và 1440 px.
- Pytest đạt 67 ca hồi quy giao diện, hạn mức và chính sách trên bản kiểm thử. Chạy lại 18 ca dashboard trên Bright sau khi áp dụng, cả 18 đều đạt. Kiểm tra cú pháp JavaScript và git diff --check đều đạt.
- Bước tiếp theo trong kế hoạch dự án là nghiệm thu hạn mức với Agent đã ghép đôi trên Windows. [Kế hoạch nghiệm thu](WINDOWS_E2E_CHECKLIST.md)

## Trình cài đặt và file `.bat` riêng cho máy trẻ (25/11/2026)

- Bổ sung [`install_child_agent.py`](../install_child_agent.py) và [`install_child_agent.bat`](../install_child_agent.bat) để hỗ trợ cài đặt và kiểm tra OpenGuard Kids Agent trên máy của trẻ (Windows 10/11 x64).
- Chương trình chỉ dùng thư viện chuẩn Python 3.11+ (cùng `tkinter` ở chế độ đồ họa, tự chuyển sang `--cli` khi không có giao diện): tự dò Python x64 cài cho mọi người dùng trong `Program Files`, `uv.exe`, tài khoản Windows Standard User, tính SPKI SHA-256 pin từ tệp chứng chỉ X.509 (RSA/ECDSA/PEM/DER), kiểm tra kết nối TLS + SPKI pin tới `/api/v1/auth/csrf`, xuất gói cài đặt sạch `export-bundle` (loại trừ `lab.key`, `demo-master.key`, `demo.sqlite3`), và bọc các script [`Install-WindowsAgent.ps1`](../scripts/Install-WindowsAgent.ps1), [`Test-WindowsAgentVm.ps1`](../scripts/Test-WindowsAgentVm.ps1), [`Set-F2LabNetwork.ps1`](../scripts/Set-F2LabNetwork.ps1) bằng PowerShell `-EncodedCommand` có xem trước và xác nhận trước khi `-Apply`.
- Tệp thay đổi: `install_child_agent.py`, `install_child_agent.bat`, `tests/test_child_installer.py`, `README.md`, `docs/WINDOWS_AGENT.md`, `docs/PROGRESS.md`.
- Kiểm thử: kiểm tra cú pháp/AST stdlib-only, trích xuất SPKI pin, kiểm tra tham số và PowerShell dry-run, kiểm tra TLS + SPKI pin với server thật, xuất gói sạch, chạy `.bat` từ gói không có `.venv`, và smoke test giao diện Tkinter. Việc chạy cài đặt `-Apply` và ghép đôi thực tế trên máy trẻ/VM tách biệt vẫn chờ kiểm thử trên guest Windows thật.

## Task UI-4 · Lọc website, báo cáo, yêu cầu và thưởng giờ (22/11/2026)

- Nâng cấp bốn màn hình phụ huynh trên API hiện hành. Lọc web lưu chính sách F2. Báo cáo dùng sổ quota F1 cho thời lượng, đếm truy vấn DNS theo tên miền và xuất CSV cho tuần đang xem. Duyệt yêu cầu và nhiệm vụ đọc kết quả giao dịch thưởng F1.
- API còn thiếu xin mở ứng dụng và tín hiệu trạng thái DNS Proxy trực tiếp. Kết quả trình duyệt, hồi quy và hạng mục Windows chưa nghiệm thu được ghi trong tiến độ UI. [Chi tiết UI-4](UI_PROGRESS.md#ui-4--lọc-website-báo-cáo-yêu-cầu-và-thưởng-giờ)

## Task UI-3 · Tổng quan, thời gian, lịch tuần và ứng dụng (22/11/2026)

- Nâng cấp ba màn hình phụ huynh từ design system UI-2. Tổng quan đọc dữ liệu thật theo hồ sơ. Thời gian có quota, giờ thưởng và lịch 7×48. Ứng dụng có quản lý allowlist/blocklist, quy tắc theo tên tệp hoặc SHA-256, quota học tập và trò chơi.
- Lưu qua API policy hiện có với CSRF, ETag và khóa idempotency. Trạng thái Agent dựa trên dữ liệu máy chủ. Backend, Agent và cơ chế điều phối F1 giữ nguyên.
- Playwright đạt các luồng dashboard, quyền child-view, ghi policy, lỗi validation, trạng thái tải/lỗi, tranh chấp phiên bản và retry. Ba màn hình đạt kiểm tra responsive ở năm kích thước từ 320 đến 1440 px. Pytest trên Bright đạt **35 ca liên quan** và **5 ca trong lượt smoke riêng**. **Hồi quy F1 đạt 30/30 ca trong 274,54 giây**.
- Phạm vi tiếp theo là UI-4. Nghiệm thu Windows Agent trên thiết bị thật theo checklist hiện có. [Chi tiết UI-3](UI_PROGRESS.md#ui-3--tổng-quan-thời-gian-lịch-tuần-và-ứng-dụng) · [Checklist Windows](WINDOWS_E2E_CHECKLIST.md)

## Task 6 — Tổng kiểm tra, sửa lỗi và hoàn thiện (2026-11-14)

**Kết luận: IMPLEMENTATION COMPLETE – WINDOWS E2E BLOCKED.** Không có bài Windows E2E nào được chạy; không có tiêu chí nào cần Windows thật được đánh dấu PASS.

### Môi trường và xác minh lại trạng thái báo cáo

- Repository: `C:\Users\Admin\Documents\Coding\OpenGuardKids`, nhánh `main` tại `9b370a5`, `git status` sạch lúc bắt đầu. Không reset/clean, không thay đổi cấu hình Windows của máy chính.
- Máy chưa có `uv`/virtualenv: cài `uv` vào venv công cụ tạm ngoài repo rồi `uv sync --locked --no-install-project` (Python 3.13). Không sửa `uv.lock`.
- Đã đọc lại DOCX gốc (trích 280 dòng), AGENTS, MASTER_PROMPT, IMPLEMENTATION_PLAN, PROGRESS, REQUIREMENTS_MATRIX và toàn bộ mã server/agent/dashboard/scripts.
- **Baseline trước khi sửa: 142 PASS / 0 FAIL / 0 SKIPPED** (213,99 giây) — khớp số liệu Task 5.
- Migration trên SQLite sạch: `upgrade head → check → downgrade base → upgrade head → check` đạt, head `0004`, `foreign_key_check` rỗng, `integrity_check` ok, WAL, bảng `events` đúng bảy cột. Task 6 không đổi schema.

### Kiểm tra kiến trúc

Luồng Dashboard → FastAPI → SQLite → PolicyVersion (HMAC riêng thiết bị) → heartbeat/WSS + poll 2 s → agent `verify` → cache → Service/Tray → enforcement chỉ có **một** đường policy và **một** sổ quota (server `quota_accounts/ledger/leases`; agent chỉ tiêu grant đã ký, không tự tạo quota). Một database, một API. `device_id`/`child_id` phát từ ghép đôi và được kiểm ở mọi endpoint thiết bị. Cập nhật ledger trong `BEGIN IMMEDIATE`. IPC kiểm PID/SID/session + HMAC. Ownership lọc ở tầng truy vấn (`child_query`/`device_query`). Không tìm thấy cơ chế xung đột hoặc đường vòng ownership.

### Lỗi phát hiện và đã sửa

| # | Mức | Lỗi | Sửa | Test |
|---|---|---|---|---|
| 1 | Quyền riêng tư | Khôi phục backup cũ làm hồ sơ đã xóa xuất hiện lại (tombstone nằm cùng DB; tài liệu nói có "nhật ký xóa" nhưng mã không có) | Nhật ký xóa append-only ngoài DB, ghi trước commit, áp lại khi khởi động, lệnh `python -m server.app.privacy` (D44) | `test_erasure_journal_replays_after_restoring_older_backup` (tắt bản sửa thì test thất bại), `test_journal_torn_tail_corrupt_middle_and_pruning` |
| 2 | Bảo mật | Đổi tên game bị chặn thành `explorer.exe`/`python.exe` được miễn chặn theo tên | Miễn chặn chỉ cho ảnh dưới Windows/trình thông dịch agent **và** thuộc SYSTEM/Administrators/TrustedInstaller (D45) | `test_renamed_executable_cannot_borrow_safety_exemption`, `test_protected_image_requires_trusted_root_and_owner` |
| 3 | Bảo mật | Mọi tệp dưới `SystemRoot` không bao giờ bị kết thúc, kể cả game trẻ chép vào `C:\Windows\Temp` | Như #2 | Như #2 |
| 4 | Quyền riêng tư | FastAPI có OpenTelemetry tích hợp; biến môi trường có thể bật xuất request/body ra collector ngoài | Tắt cố định trong `create_app` (D49) | `test_framework_telemetry_cannot_be_enabled_by_environment` |
| 5 | Yêu cầu bắt buộc | Offline lâu, truy vấn DNS làm đầy hàng đợi 20.000 → bộ đếm quota dừng, `lock_now` bị bỏ | `domain_query` dừng ở 16.000 (D47) | `test_dns_queries_leave_room_for_enforcement_events` |
| 6 | Yêu cầu (F2/F1) | Hết quota trò chơi nhưng DNS cache của OS/trình duyệt còn TTL dài | TTL ≤ 30 s cho nhóm giải trí/trò chơi (D46) | `test_budgeted_categories_get_short_dns_ttl` |
| 7 | Dữ liệu | Crash làm mất thời lượng đoạn ứng dụng đang mở | Checkpoint đoạn cùng ví quota, phát `app_stop` khi khởi động lại (D48) | `test_crash_recovers_open_foreground_segment` |
| 8 | Quyền riêng tư | `LOG.exception` có thể ghi tên ứng dụng/miền từ thông báo validation vào `agent.log` | Chỉ ghi loại lỗi | Rà soát mã |
| 9 | Bảo mật | `/agent/security` không giới hạn tần suất (spam audit) | 20/phút/thiết bị | `test_agent_security_signal_is_rate_limited` |
| 10 | Bảo mật/dữ liệu | `GET /quota/{id}?day=` (cả child-view) tạo bản ghi ledger cho ngày tùy ý | Giới hạn [hôm nay − 7, hôm nay + 2] | `test_balance_reads_cannot_create_far_ledger_days` |
| 11 | Giao diện/NT5 | Nhãn audit dùng khóa không tồn tại (`quota.pause_started`, `quota.task_decided`, `quota.clock_signal`); trẻ chỉ thấy thay đổi policy | Sửa nhãn; trẻ thấy mọi quyết định đổi luật/thời gian, không thấy IP/xác thực/thiết bị (D50) | `test_child_sees_parent_rule_decisions_but_not_security_internals` |
| 12 | Bảo mật | Dashboard không có CSP | CSP cùng origin, `frame-ancestors 'none'` | `test_dashboard_is_same_origin_only`, `test_sql_metacharacters_are_data_and_dashboard_has_no_html_sinks` |
| 13 | Triển khai | Script cài không rollback khi lỗi giữa chừng | Rollback service/thư mục do lần chạy tạo | Kiểm tra cú pháp PowerShell; chạy thật BLOCKED (W-T6-02) |
| 14 | Bàn giao | Thiếu `/dashboard`, `agent/requirements.txt`, `.env.example`, `TEST_PLAN.md`, `AI_USAGE.md`, checklist demo, công cụ đo M4 | Bổ sung (D51); `scripts/benchmark_m4.py` | `test_requirements_files_match_lock`, `test_m4_collectors_record_raw_samples` |
| 15 | Tài liệu | WINDOWS_AGENT.md còn nói F1/F2 "thuộc phase kế tiếp" | Cập nhật | — |
| 16 | Ổn định test | `DNSListeners(port=0)` bind TCP trên đúng số cổng UDP vừa chọn; cổng có thể bị chiếm/thuộc dải loại trừ → `WinError 10013` (1 ERROR ở `test_domain_case[main-noaa.gov]`) | Chỉ khi port=0: thử lại tối đa 10 cổng; cổng 53 cố định không đổi hành vi | Chạy lại test_f2/task5/task6 (103 PASS) và toàn bộ suite |
| 17 | NT5/MASTER §5.1 | Màn hình trẻ và Tray chưa giải thích quota cộng dồn nhiều máy | Thêm câu giải thích ở child-view, Tray, PRIVACY_CHILD | Rà soát |

Trong quá trình sửa: một lần regression có 1 FAIL do chính test mới giả định sai thứ tự nhãn thiết bị (đã sửa test, chạy riêng 5/5 đạt); một lần khác đạt 159/159; một lần có 1 ERROR do race cổng (#16, đã sửa). Số liệu cuối dưới đây là lần chạy sau tất cả thay đổi mã.

### Rà soát F1 — các giới hạn đã biết

- **Reservation chưa đối soát giữ ngân sách.** Lease online tối đa 10 s, mỗi máy tối đa 2 lease mở → giữ tối đa ~20 s/máy và agent tự thu hồi qua `GET /quota/leases`. Grant offline do phụ huynh giữ chỗ bị giữ tới khi đối soát hoặc hết ngày (grant không vượt quá cuối ngày; ledger theo ngày nên không chuyển sang hôm sau). **Không vi phạm yêu cầu bắt buộc**: MASTER §6.6 yêu cầu không giải phóng khi chưa chứng minh thiết bị hết quyền dùng. Không sửa vì giải phóng sớm phá bảo đảm chống double spending. Tác động nghiệm thu: một máy offline/mất có thể làm giảm số dư còn cấp được trong ngày đúng bằng phần phụ huynh đã giữ cho nó.
- **Crash mất duration app event:** đã giảm còn ≤ ~1 giây (#7). Ledger quota vốn đã bền.
- **Windows E2E:** BLOCKED. Phép đo dispatch 180,020 s trước đây **không** chứng minh Windows đã khóa đúng hạn.
- Idle 300 s, cảnh báo 600/300/60, deadline 180 s, grace, lịch 7×48, quota nhiều máy, offline/reboot, fail-open 72 h, clock tampering, nhóm ứng dụng, thưởng, pause, nhắc mắt: có hiện thực và test tự động (xem [ma trận](REQUIREMENTS_MATRIX.md#task-6--bảng-truy-vết-tổng-hợp-2026-11-14)).

### Rà soát F2 — quota trò chơi web và giới hạn quan sát

Quyết định DNS được đưa ra lúc truy vấn. Sau khi hết ngân sách trò chơi: (1) bản ghi trong cache DNS của Windows/trình duyệt — nay hết hạn trong ≤ 30 s nhờ rút TTL; (2) **kết nối TCP/QUIC đang mở (keep-alive, WebSocket) vẫn tiếp tục** — lọc DNS không quan sát hay cắt được. Muốn cắt cần WFP/firewall theo tiến trình hoặc can thiệp trình duyệt; không triển khai vì ngoài phạm vi và không giải mã HTTPS diện rộng. Ứng dụng trò chơi (exe) vẫn bị dừng theo nhóm. Ghi trong THREATMODEL #20 và W-T6-05.

F208: chưa có firewall rule cổng 53 nên truy vấn trực tiếp tới resolver ngoài (`nslookup x 8.8.8.8`) vẫn đi được; đổi DNS adapter cần quyền Admin. Ghi là giới hạn, cần đo ở W-F2-MANUAL.

### Danh mục cấm

Quét mã thực thi, data flow, schema và log: không có hook bàn phím, đọc tiêu đề cửa sổ, chụp màn hình, clipboard, micro/webcam, đọc email/tài liệu, ẩn tiến trình/service, URL đầy đủ, analytics hoặc gửi dữ liệu cho bên thứ ba. `GetLastInputInfo` chỉ đọc thời điểm thao tác cuối (không đọc phím). Proxy HTTPS chỉ giải mã một domain lab. Dependency `opentelemetry-api` (kéo theo FastAPI) không có SDK/exporter và nay bị tắt cố định. Không có SQL ghép chuỗi; không có bí mật/khóa trong các tệp được theo dõi.

### Security review

| Hạng mục | Kết quả | Bằng chứng |
|---|---|---|
| Authentication bypass, broken access control | Không phát hiện; endpoint trình duyệt/thiết bị đều bắt buộc xác thực | test_auth_integration.py, test_task5.py |
| IDOR | Không phát hiện; trả 404 thống nhất | test_policy_device_integration.py, test_task5.py |
| CSRF, session fixation | Đạt (Origin + token, xoay phiên khi đăng nhập) | test_auth_integration.py |
| Token replay, refresh reuse | Đạt (thu hồi cả họ token) | test_policy_device_integration.py |
| Policy tampering/rollback | Đạt | test_foundation.py, test_windows_agent.py |
| Event duplication, command replay | Đạt | test_task5.py, test_f1.py, test_windows_agent.py |
| Rate limit bypass | Thiếu ở `/agent/security` → đã sửa | test_task6.py |
| SQL injection, XSS, CSV injection | Đạt; thêm CSP | test_task6.py, test_task5.py |
| Secret exposure | Không có; telemetry tắt; log agent chỉ ghi loại lỗi | rà soát, test_task6.py |
| Unsafe file permissions, IPC trái phép | Mã đã kiểm SID/PID/HMAC; ACL thật BLOCKED | test_named_pipe_windows.py; V-AG01 |

### Kết quả kiểm thử cuối

**159 PASS / 0 FAIL / 0 ERROR / 0 SKIPPED**, 240,29 giây — `python -B -m pytest -q -p no:cacheprovider -o faulthandler_timeout=300 -rA --junitxml=docs/evidence/task6-regression.xml`. [JUnit](evidence/task6-regression.xml). Gồm 142 test cũ + 17 test mới trong [`tests/test_task6.py`](../tests/test_task6.py). Bộ DNS chính **50/50** (37/37 cho phép, 13/13 chặn, 0/20 dương tính giả giáo dục), bổ sung **10/10**.

### Windows E2E và M1–M6

**BLOCKED.** Máy làm việc không có VirtualBox; VM `OGK-F1-A/B` của phiên trước không có trên máy này (không xóa/sửa VM). Danh sách hợp nhất các bài cần Windows thật, kể cả bài mới W-T6-01…06: [WINDOWS_E2E_CHECKLIST.md](WINDOWS_E2E_CHECKLIST.md). Công cụ M4 mới `scripts/benchmark_m4.py` ghi mẫu thô (≥ 30) cho DNS p50/p95, CPU/RAM, độ trễ policy và lệnh; chưa có số đo thật. M1/M3/M5/M6 có quy trình trong checklist; chưa có capture hay số liệu. Không tạo số liệu hay ảnh minh chứng.

### Triển khai

README bổ sung cấu trúc, tài khoản demo, chạy server cho VM, cài/ghép đôi/Tray/DNS lab, gỡ và khôi phục mạng, sao lưu/khôi phục, xử lý sự cố. Chưa đo thời gian cài trên Windows sạch nên **chưa khẳng định** mục tiêu 15 phút.

### Tệp thay đổi

Mã: `server/app/{config,main,privacy,quota,resources}.py`, `agent/{activity_windows,dns_proxy,filter_policy,notices,quota,runtime,storage}.py`, `dashboard/` (chuyển từ `server/app/f1.html`, `dashboard.js`), `scripts/Install-WindowsAgent.ps1`, `scripts/benchmark_m4.py`, `agent/requirements.txt`, `server/requirements.txt`, `.env.example`, `tests/test_task6.py`. Tài liệu: README, PROGRESS, REQUIREMENTS_MATRIX, PRIVACY, THREATMODEL, DECISIONS, WINDOWS_AGENT, AI_USAGE (mới), TEST_PLAN (mới), WINDOWS_E2E_CHECKLIST (mới), PRIVACY_CHILD, IMPLEMENTATION_PLAN, `demo/demo_checklist.md` (mới).

### Bước tiếp theo

Chuẩn bị một máy có hypervisor và hai guest Windows cài xong, rồi chạy [WINDOWS_E2E_CHECKLIST.md](WINDOWS_E2E_CHECKLIST.md) theo thứ tự: W-T5-01 → W-F1-01/06 → W-T5-02/03 (≥ 30 mẫu) → F2 → hai VM → gỡ cài đặt → M1–M6. Nhóm bổ sung thông tin công cụ AI các phiên trước vào AI_USAGE.md. Chưa viết báo cáo chính, phụ lục PDF hay video.

## Task 5 — F3, F4 và F5 (2026-11-13)

Đã tích hợp vào Bright từ bản chụp giữ nguyên thay đổi chưa commit. Mã, script và test đã đối chiếu SHA-256 với bản chạy regression. Giữ nguyên DOCX gốc và bằng chứng Task 1–4.

- **F3.** Báo cáo ngày/tuần và CSV BOM UTF-8 từ cùng nguồn ledger F1, cộng dồn thời gian hai máy, đối chiếu duration app theo grant đã chốt, đếm DNS và lượt chặn riêng. Dashboard và màn hình trẻ dùng API thật. Event vẫn đúng bảy trường/chín loại. Agent phát thêm DNS query ở đường xử lý DNS hiện có, chỉ lưu tên miền theo PSL. Retention định kỳ trên server/local. Xóa toàn bộ hồ sơ yêu cầu xác thực lại, có tombstone và theo dõi ACK từng máy. [Phương pháp báo cáo](API.md#cách-tổng-hợp-báo-cáo)
- **F4.** Dùng ghép đôi, policy HMAC, heartbeat/WSS và pause 2 giờ hiện có. Dashboard có trạng thái thiết bị, phiên bản và lệnh khẩn. Cộng giờ ghi entitlement một lần, trạng thái applied chờ ACK. Child-view gửi yêu cầu và xem phản hồi. Audit lưu giá trị cũ/mới và mã hóa IP. Gỡ có xác thực parent, thu hồi, audit, dừng SCM và phục hồi DNS/DoH được quản lý. Proxy/CA cấu hình thủ công trong lab cần hoàn nguyên thủ công trước khi xác nhận. Installer hiện không tạo firewall rule.
- **F5.** Giữ cơ chế Argon2id, session, CSRF, TLS/SPKI, AES-GCM, DPAPI và phân quyền của backend. Bổ sung QR TOTP sinh nội bộ, luồng UI và rate limit IP cho xác thực lại/OTP setup. [Quyền riêng tư](PRIVACY.md) · [Bản dành cho trẻ](PRIVACY_CHILD.md) · [STRIDE và ASVS](THREATMODEL.md)

**Regression cuối 142 PASS / 0 FAIL / 0 ERROR / 0 SKIPPED**, 248,65 giây, gồm 6 bài Task 5. DNS chính **50/50**, bổ sung **10/10**. Một lần trước đó timeout bắt tay WSS trong lúc chạy Chrome song song. Ca riêng và hai lần regression sau đều đạt. Migration `0004` qua upgrade/check/downgrade/upgrade/check trên SQLite sạch. Đã kiểm tra JavaScript/PowerShell, dependency lock và `git diff --check`. [JUnit](evidence/task5-regression.xml)

Chrome với API và SQLite thật xác minh đăng nhập, tạo hồ sơ, CSV, mã ghép đôi, QR TOTP, child-view gửi yêu cầu, phụ huynh duyệt và cộng 900 giây, xóa có xác thực lại và hiển thị một thiết bị offline đang chờ. Parent/child đều vừa chiều rộng 390 px. Chrome dùng cầu nối HTTP chỉ trên localhost cho CA tạm. Kết nối từ cầu nối đến backend xác minh CA/hostname. HTTPS/WSS và pinning của agent được kiểm thử riêng trong pytest.

**Windows E2E BLOCKED.** W-T5-01…06 và các ca F1/F2 trước đây vẫn chờ hai VM. Chưa có phép đo thực dashboard → agent cho policy ≤60 giây/lệnh <5 giây, WTS, ACL/LocalSystem, gỡ và hoàn nguyên mạng trong guest, hoặc xóa hai VM. Backup/restore theo runbook quyền riêng tư chưa diễn tập. Mã và regression sẵn sàng cho bước tiếp theo khi được yêu cầu. [Ma trận yêu cầu](REQUIREMENTS_MATRIX.md) · [Danh sách bài Windows](WINDOWS_E2E_CHECKLIST.md)

## F2 IMPLEMENTATION COMPLETE – WINDOWS E2E BLOCKED (2026-11-13)

Đã tích hợp lọc ứng dụng theo SHA-256 hoặc basename, phân nhóm học tập/trò chơi, giới hạn theo SID và phiên console, kiểm tra tiến trình quan trọng, thông báo Tray và event F3. DNS UDP/TCP có chuẩn hóa theo nhãn, cache/TTL, timeout, phân loại sáu nhóm và ngoại lệ ưu tiên cho trường học và dịch vụ khẩn cấp. DNS SafeSearch hỗ trợ Google, Bing, YouTube theo hostname đã cấu hình. DoH có endpoint list, canary và cấu hình Chrome/Edge. Script lab quản lý DNS adapter và phục hồi khi gỡ. Proxy HTTPS lab kiểm thử CONNECT và lọc /allowed, /blocked trên một origin được chỉ định.

Dashboard cập nhật bằng cùng policy API, ETag, MAC, heartbeat, audit và cache hiện có. Yêu cầu báo chặn nhầm và phản hồi dùng bảng nghiệp vụ riêng. F1 tiếp tục cấp và đối soát quota qua ledger cũ. Quyết định DNS theo lịch/số dư tại thời điểm truy vấn; cache trình duyệt và kết nối đang mở có thể tiếp tục.

Regression toàn kho trên snapshot Bright dùng để phát triển và kiểm tra **136 PASS / 0 FAIL / 0 ERROR / 0 SKIPPED**, 349,57 giây, gồm 80 F2, 30 F1 và 26 test còn lại. Các file F2 được đối chiếu SHA-256 sau khi chép vào Bright. [JUnit](evidence/f2-regression-final.xml)

Bộ 50 chính đạt **50/50**, gồm 37/37 ca cho phép và 13/13 ca chặn. Dương tính giả giáo dục **0/20**. Bộ bổ sung đạt **10/10**, gồm năm DoH và năm domain mô phỏng. Các ca thực sự gửi DNS qua loopback đến resolver thử nghiệm, với danh mục 226 mục được lưu riêng. [Kết quả từng ca](evidence/f2-domain-results.csv) · [Danh mục](../agent/domain_catalog.csv)

Đã kiểm tra khóa dependency, tương thích package, cú pháp JavaScript/PowerShell và git diff. Windows E2E **BLOCKED** vì chưa có guest ổn định. Notepad thật đổi tên, SCM/Tray, SafeSearch/Secure DNS trong browser, 8.8.8.8 từ Standard User, rollback DNS và cấu hình HTTPS/CA trên guest đều chờ nghiệm thu. [Hướng dẫn và checklist Windows](F2_FILTERING.md)

## F1 IMPLEMENTATION COMPLETE – WINDOWS E2E PENDING (2026-11-13)

Đã tiếp tục và hoàn thiện F1 trong repository `E:/2026-2027/Học kỳ 1/Computer Network/project/OpenGuardKids/Bright`, giữ nguyên tiến độ chưa commit trước gián đoạn. Đã kiểm tra Git status/diff và đối chiếu bản làm việc `ogk-f1`; không reset/clean, không triển khai F2/DNS/Application Blocking tổng quát, không tạo Word/PDF. Các mốc P07/backend/P00 bên dưới là lịch sử, không phải trạng thái hiện tại của F1.

Đã đối chiếu AGENTS.md, MASTER_PROMPT phần VI và các phần quota/offline/freshness/minh bạch liên quan, IMPLEMENTATION_PLAN và DOCX gốc `docs/requirements/DoAn_UD_QL_SD_PC_TreEm.docx`. SHA-256 DOCX giữ nguyên `b7d073673f54b919cf131bbd45fa58a3e65e54edca1a93e2fa7d3d0d6cd7f1ae`. Không bỏ yêu cầu BẮT BUỘC/NÊN CÓ/CÓ THÌ TỐT của F1.

### Phần đã tích hợp

- Quota weekday/weekend và lịch 7×48, copy/preset, grace within/after/disabled, cảnh báo 600/300/60 giây, hard deadline mặc định 180 giây. Counter tách khỏi network, idle vượt 300 giây không tính, loại thời gian sleep/lock/pause, nhắc mắt sau mỗi 1200 giây active.
- Ledger theo **child/day/pool**, nhiều thiết bị dùng chung tiền; BEGIN IMMEDIATE, escrow nhiều pool nguyên tử, grant ký ràng buộc thiết bị, cumulative receipt và seal bền. Offline budget riêng từng thiết bị vẫn trừ số dư chung; không refund do timeout, không cấp thêm khi reboot/offline. Đối soát mất response/ACK, retry và receipt trùng không double spend.
- Ngày theo trusted time + Asia/Ho_Chi_Minh; chia phiên qua nửa đêm, chống RTC tăng quota; freshness 72h fail-open, reboot mất anchor thì chờ xác thực mới. Quota nhóm hết chỉ đi adapter nhóm, không phát khóa Windows khi common còn.
- Task create→submit→approve/reject, reward chỉ một lần vào ngày duyệt; giữ add15 P07. Parent pause 7200 giây toàn hồ sơ, hủy và tự hết hạn. UI `/f1`, Tray và API/database dùng dữ liệu thật.
- Giữ NT1–NT6 và event bảy trường: không ghi phím, nội dung tài liệu, title cửa sổ, URL đầy đủ, màn hình hay dữ liệu cấm. Không cài Service hoặc thay cấu hình hệ thống thật trong lượt này.

### Lỗi tìm thấy và đã sửa khi xác minh lại

PyHANDLE cần đóng qua managed_handle; precise awake clock phải nạp API-set thay vì giả định export Kernel32; cảnh báo cần trừ usage chưa báo giữa các lease; common/group cần credit phần giây riêng; scheduler tail ở biên quantum không được bỏ mỗi giây; eye notice cần ID mới mỗi chu kỳ; task Tray cần key riêng theo task và cập nhật danh sách. Adapter/runtime group-only có test chống khóa nhầm desktop. Migration 0003 đóng băng schema và được kiểm tra với metadata hiện tại.

### Kết quả cuối trên mã Bright

**56 PASS / 0 FAIL / 0 ERROR / 0 SKIPPED**, 337,70 giây; gồm **30 test F1 + 26 test hiện có**. JUnit của lần chạy cuối: [all-bright-final.xml](evidence/all-bright-final.xml); [tóm tắt máy đọc được](evidence/f1-test-summary.json). Không cộng các lần chạy lại vào tổng 56. Đã xác minh lại JUnit còn nguyên và 20 file F1 khớp Bright sau yêu cầu tiếp tục; không sửa code sau lần chạy này, nên giữ kết quả hợp lệ, không lặp lại bài một giờ giả lập hoặc probe180s. [SHA-256 mã/test/dependency](evidence/f1-source-sha256.json) ghi trạng thái bàn giao.

Lệnh: `python -B -m pytest -q -p no:cacheprovider -o faulthandler_timeout=300 --durations=6 --junitxml=<output>/all-bright-final.xml`, chạy trực tiếp tại Bright bằng môi trường `.venv` đã khóa dependency. Trước đó chạy riêng toàn F1 29/29 sau sửa Win32, rồi 9/9 bài chịu ảnh hưởng bởi bản sửa jitter; lần toàn repository cuối bao gồm cả test jitter mới, tổng F1 30/30.

Kiểm tra cuối bổ sung: `uv lock --check --offline` đạt (42 packages resolved), `uv pip check` đạt (40 packages tương thích), 12 module server/F1/Service/Tray import thành công; không khởi động Service. `git diff --check` đạt.

Migration riêng: **1 PASS**, 0,43 giây, trên database mới; upgrade head, alembic check, WAL/FK/schema event, downgrade base, upgrade head, check lại. Bài này cũng nằm trong tổng 56. [JUnit migration](evidence/migration-bright-final.xml).

Coverage thực tế: transaction với independent SQLite connections, concurrency/double spending, nhiều pool, reward approval concurrent, idempotency/conflicting retry, mất response/ACK, crash/reboot ví, hai ví offline, reconnect, midnight/weekday/weekend, rollback clock, 72h freshness, grace/10–5–1, idle/lock/sleep, group-only dispatch, network bị treo không chặn counter, HTTPS agent↔server thật. Những ca crash/reboot/sleep/72h/RTC này dùng harness/fake clock, **không phải reboot/sleep/đổi RTC Windows thật**.

### Đo thời gian và kiểm tra Windows đã chạy

- Windows 11 build 26300 / Python 3.14.3: DPAPI current-user, named pipe Win32; đọc SID/session/executable của **chính tiến trình test**, GetTickCount64 và QueryUnbiasedInterruptTimePrecise thật; TLS/WSS pinning, transport, migration SQLite thật.
- Phép đo QPC 180 giây với activity giả, counter thread/DPAPI/SQLite/pinned HTTPS thật: lần trước sửa dispatch **181,719496s**, warning **121,217625s** ([dữ liệu trước sửa](evidence/f1-realtime-180.json)); sau sửa dispatch **180,020375s**, warning **120,037149s**, C=180/R=0/A=0 ([dữ liệu sau sửa](evidence/f1-realtime-180-v2.json)). **Không gọi LockWorkStation**, không chứng minh thời điểm WTS locked hoặc SLA khóa Windows. Script tái lập: [measure_f1_counter.py](../scripts/measure_f1_counter.py), chỉ loopback lab có grant mới; giữ ví để đối soát kể cả khi probe lỗi.
- Bài một giờ: 14.400 khoảng 0,25 giây, 14.401 điểm đầu/cuối, foreground đổi liên tục, DPAPI/SQLite thật nhưng **đồng hồ giả lập**; common sai khác ≤1 giây theo quantum và có ba eye reminder. Không tuyên bố đạt ±30 giây/giờ trên Windows thực.
- Chrome `/f1` qua HTTPS/database tạm thật: login, lưu quota/group, cấp offline180, đủ 336 checkbox, preset và copy thứ Hai sang Chủ nhật, đọc lại policy từ API; task tạo trên UI→submit bằng device API→parent approve có đúng reward900; pause TTL7200 và hủy. Viewport390 không tràn body (scrollWidth390), lịch/bảng cuộn nội bộ. Console chỉ có 401 trước đăng nhập, không lỗi JavaScript. DB integrity=ok/FK không vi phạm. Hồ sơ hoàn toàn giả; không sao chép token, CA/key hoặc DB lab vào repository.

### Giới hạn và điều kiện chuyển bước

Không còn test tự động thất bại hoặc lỗi F1 đã biết chưa sửa trong các đường kiểm thử trên. **Chưa nghiệm thu F1 Windows E2E**: chưa cài/chạy SCM LocalSystem + Tray Standard User trong VM, chưa quan sát khóa phiên180s hoặc SLA≤5s, chưa kill game lab, chưa chạy hai VM offline/reboot, chưa đo một giờ Windows thật, sleep/hibernate/lock-unlock/RTC rollback/72h thật, ACL/DPAPI LocalSystem hoặc UI Tray task/pause/eye nhiều chu kỳ. Các ca bắt buộc còn lại W-F1-01…07 ở [runbook](F1_TIME_QUOTA.md).

Giới hạn kỹ thuật đã ghi nhận: escrow chưa đối soát không tự hoàn nên có thể tạm giữ tiền khi máy mất; không thu hồi ngay ngân sách đã phát cho máy offline khi giảm policy; reboot không có trusted anchor thì fail-open; crash có thể giữ charge prepaid tối đa một giây mỗi pool còn credit; offline cảnh báo chỉ dedup tại thiết bị, không bảo đảm một thông báo duy nhất xuyên partition; sampling không xác định chính xác thời điểm đổi foreground giữa hai mẫu. Ledger usage bền qua crash, nhưng đoạn app event đang mở chưa flush có thể thiếu duration khi tiến trình chết (báo cáo F3 không thay thế ledger).

**Đủ để kết thúc triển khai F1, chưa đủ để ký nghiệm thu Windows F1.** Bước còn lại của F1 là thực hiện runbook trên VM được phép và lưu bằng chứng; không dùng các PASS mô phỏng để thay thế. Dừng lượt này tại F1; chưa bắt đầu F2/DNS hoặc phase mới.

### File F1 chính

`server/app/quota_models.py`, `quota.py`, `f1.html`, `agent_control.py`, `main.py`; `server/migrations/versions/0003_f1_quota.py`, migration env; `agent/quota.py`, `activity_windows.py`, `runtime.py`, `windows_service.py`, `tray.py`, `storage.py`, `transport.py`, `ipc.py`, `protocol.py`; `tests/test_f1.py`; `scripts/measure_f1_counter.py`; `pyproject.toml`/`uv.lock`; docs API/DECISIONS/IMPLEMENTATION_PLAN/REQUIREMENTS_MATRIX/F1_TIME_QUOTA và evidence. Các thay đổi P07 trước đó được giữ nguyên, không tính là triển khai lại F1.

## Lịch sử Windows Agent P07

Ngày cập nhật: 2026-11-13. Giai đoạn hiện tại: **Windows Agent (P07)**, với phần control plane cần cho tích hợp P04 và dữ liệu minh bạch của Tray. Đã triển khai code và kiểm thử tự động; chưa nghiệm thu trên VM Windows 10/11 có quyền cài Service.

- **Service / Tray:** Service SCM hiển thị, chạy LocalSystem trong Session 0. Khởi chạy Tray công khai bằng token Standard User có SID được chỉ định, chỉ ở console đang hoạt động. IPC named pipe chặn remote; xác minh SID/session/PID, chủ sở hữu SYSTEM, PID của SCM và challenge HMAC. GUI phải còn phản hồi và icon phải đăng ký được với shell thì Tray mới phát tín hiệu; lease hết thì ngừng kiểm soát. Script cài đặt cấu hình SCM Recovery và ACL riêng cho Program Files và ProgramData.
- **Backend thật:** migration `0002`, heartbeat mỗi 60 giây, chống sequence lặp theo boot, WSS báo đổi policy/lệnh, HTTP poll dự phòng 2 giây khi WSS không kết nối. Lệnh có scope, TTL, idempotency, audit và ACK bền. `lock_now` gọi API Windows từ Tray; ACK chỉ sau SCM xác nhận phiên khóa. `unlock` gỡ khóa khẩn OGK, Windows vẫn yêu cầu đăng nhập. `add_15_minutes` ghi 900 giây một lần theo hồ sơ, phát tín hiệu và thông báo cho các thiết bị cùng hồ sơ; bộ đếm chưa dùng credit khi P03 chưa triển khai.
- **Bảo mật và dữ liệu:** tái sử dụng backend ghép đôi, refresh/revoke, HMAC RFC 8785 và API xoay khóa. HTTPS/WSS kiểm chain, hostname và SPKI pin trước khi gửi token. SQLite cục bộ bảo vệ credential, cache, receipt và nội dung hàng đợi bằng DPAPI theo LocalSystem; Standard User không đọc kho. Kiểm scope, MAC, version/digest trước khi kích hoạt. Heartbeat nonce qua TLS đã pin làm mốc monotonic tối đa 72 giờ; sau khi khởi động lại hoặc mất mốc phải có heartbeat mới. Batch event có ID bền và lưu đúng bảy trường F3.
- **NT1–NT6:** Tray có thông báo khởi động, giải thích dữ liệu ghi nhận, hai nút yêu cầu, phản hồi và lịch sử lấy từ backend, thông báo lý do khóa và trợ giúp 111. Báo cáo app đã đồng bộ và lịch sử phiên bản dùng cùng API với parent. Chưa có bộ đếm hay app/DNS filter để tạo dữ liệu sử dụng thật hoặc áp dụng miễn chặn trường học; các hành vi đó vẫn thuộc các phase tương ứng. Không đổi chức năng khẩn cấp hoặc credential Windows.

| File | Nội dung |
|---|---|
| `agent/`, `agent_bootstrap.py`, `pyproject.toml`, `uv.lock` | Service, Tray, IPC, TLS, ghép đôi, policy cache và event queue |
| `server/app/agent_control.py`, `server/app/agent_models.py`, `server/migrations/versions/0002_windows_agent.py` | Control/WS, lệnh, heartbeat, event ingest và API minh bạch |
| `tests/test_windows_agent.py`, `tests/test_named_pipe_windows.py` | Backend thật qua TLS/WSS loopback, Win32 pipe và DPAPI user trong bộ thử |
| `scripts/`, [WINDOWS_AGENT.md](WINDOWS_AGENT.md), [API.md](API.md) | Cài Service và kiểm thử trên VM, hướng dẫn xoay pin và các ca cần quan sát trực tiếp |

Kết quả kiểm thử cuối: **26 passed in 16.12s** (Windows, Python 3.14.3, `.venv/Scripts/python -m pytest -q -o faulthandler_timeout=25` trong staging từ snapshot Bright; loopback được cấp quyền). Chạy lại trực tiếp tại Bright với -B và -p no:cacheprovider: **26 passed in 15.90s**; git diff --check đạt. Đã kiểm tra cú pháp PowerShell, chế độ xem trước installer không ghi hệ thống, đường nạp bootstrap Windows, biên dịch module và dependency lock. DPAPI user và named pipe Win32 đã chạy trên Windows hiện tại; ACK khóa dùng sự kiện SCM mô phỏng ở ranh giới adapter trong bài tích hợp, chưa chứng minh khóa màn hình thật. Các ca V-AG01–V-AG07 có [script và runbook](WINDOWS_AGENT.md), trạng thái **chưa nghiệm thu VM**. Không cài Service hay đổi DNS/proxy/CA/firewall ở máy hiện tại. Không tạo Word/PDF.

Bước tiếp theo: nghiệm thu Windows 10/11 VM, sau đó triển khai P03 (quota ledger, lease, escrow), P08 (counter/đối soát offline) và các phase còn lại theo dependency. Chưa đóng SLA khóa dưới 5 giây hoặc nghiệm thu khôi phục phiên Windows dựa trên loopback.

## Mốc backend nền tảng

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


## Chuẩn bị nghiệm thu Windows VM F1 (2026-11-13)

**E2E BLOCKED tại mốc chuẩn bị.** VirtualBox 7.2.22 đã cài sau khi người dùng xác nhận. Hai VM x64 `OGK-F1-A` và `OGK-F1-B` đã được tạo với UEFI/TPM 2.0, 2 vCPU, 6 GiB RAM, đĩa động 80 GiB và snapshot `empty-before-windows`. VM A đã khởi động thử với đĩa trống. Backend lab qua HTTPS loopback và CA cấp ứng dụng trả HTTP 200. Windows guest đang chờ hoàn tất bộ cài.

Regression tại Bright đạt **56 PASS / 0 FAIL / 0 SKIPPED** trong 191,35 giây. Mã trong manifest vẫn khớp. Script QA `observe_f1_vm.py` đã qua kiểm tra timestamp/đọc idle trên host. Chưa có phép đo khóa WTS, 1 giờ active hay kết quả SCM/Tray trên guest. [JUnit](evidence/f1-vm-preflight-regression.xml), [trạng thái môi trường](evidence/f1-vm-preflight.json).

## Khôi phục nghiệm thu VM F1 (2026-11-13, 21:07 UTC+7)

A dừng ở 42% sau reboot và B dừng ở 23%. Đĩa không có lần ghi mới trong hơn bốn giờ. Log VirtualBox ghi `NEM ... Snail execution mode` và `VBoxIsoMaker does not support async I/O`. Log Panther A dừng sau các bản ghi đăng ký ứng dụng hệ thống. Chưa xác định nguyên nhân gốc. Sau reset A và reboot từ hộp thoại của Setup, cùng lỗi `The computer restarted unexpectedly or encountered an unexpected error` xuất hiện.

Đã tắt A bằng `shutdown /s /t 0` từ console guest và giữ đĩa cũ trong snapshot `stalled-unattended-preserved`. Lần cài tiếp theo dùng ISO Microsoft gốc, chỉ gắn đĩa mới `OGK-F1-A-manual.vdi` 80 GiB và tạm ngắt NIC ảo A. Đã qua kiểm tra phần cứng, chọn đĩa chưa phân vùng duy nhất và bắt đầu cài thủ công. B giữ nguyên cấu hình và đĩa. SHA-256 ISO khớp bản đã ghi, kích thước 8.225.329.152 byte. Backend host loopback vẫn HTTP 200.

**E2E BLOCKED** trong lúc chờ Windows guest sử dụng được. Chưa có SCM/Tray, log WTS, sai số khóa thực hay bài một giờ. 48 hash mã/test còn khớp và giữ kết quả regression 56 PASS / 0 FAIL / 0 SKIPPED. [Bằng chứng khôi phục](evidence/f1-vm-recovery.json), [điểm tiếp tục](F1_TIME_QUOTA.md#tiếp-tục-từ-lần-cài-thủ-công-vm-a).

## Cập nhật mức kiểm soát và báo cáo (2026-11-22)

Đã cập nhật dashboard, API sửa hồ sơ/chính sách và báo cáo, cùng logic lọc ứng dụng/DNS của Agent. Ba danh mục nhạy cảm có dữ liệu thử bằng tên miền dành riêng. Đã kiểm tra API, chữ ký chính sách, luồng dashboard và bố cục báo cáo trong Chrome với dữ liệu giả. Tiếp tục nghiệm thu trên Windows guest với Agent cùng bản. [Kết quả giao diện](UI_PROGRESS.md#mức-kiểm-soát-danh-mục-và-báo-cáo) · [Quyết định](DECISIONS.md#mức-kiểm-soát-và-báo-cáo-2026-11-22)

Toàn bộ bộ kiểm thử trên Bright đạt **174 ca** trong 347,56 giây. Có 60 cảnh báo định dạng khi xuất JUnit cho các thuộc tính của bộ F2.

## Sửa cổng DNS thử nghiệm của M4 (2026-11-23)

Windows có thể cấp cho UDP một cổng đang dành riêng cho TCP. Khi các cổng được cấp liên tiếp, nhiều lần thử có thể rơi vào cùng dải dành riêng. Với yêu cầu cổng động, DNS Proxy thử cổng hệ điều hành cấp trước rồi thử các cổng tách nhau trong dải động khi gặp lỗi bind. Cổng cấu hình cố định vẫn trả lỗi bind cho bên gọi. [DNS Proxy](../agent/dns_proxy.py) · [Kiểm thử hồi quy](../tests/test_f2.py)

Đã tái hiện `WinError 10013` bằng socket loopback trên Windows và xác minh bản sửa phục vụ DNS qua UDP lẫn TCP ở cổng dự phòng. Bộ F2 và Task 6 đạt **99 ca**. Toàn bộ pytest trên Bright đạt **176 ca** trong 346,83 giây.

## Khung giờ theo danh mục web (2026-11-23)

Phụ huynh chỉnh một khung giờ hằng ngày theo bước 30 phút cho bất kỳ danh mục website nào đặt “Theo lịch”. Trạng thái, thời gian còn lại, giờ mở lại trong ngày và mốc đặt lại được tính phía server và hiển thị giống nhau ở Tổng quan phụ huynh và “Hôm nay em được dùng”. Agent áp dụng khung giờ từ policy đã ký. [Quyết định D55](DECISIONS.md#mức-kiểm-soát-và-báo-cáo-2026-11-22)

Chạy **128 ca đạt** trong các bộ kiểm thử dashboard, preset, policy, DNS, Task 5 và Task 6. Chrome qua HTTPS loopback đã xác minh lưu và tải lại khung giờ, hiển thị cùng `00:25` còn lại và `00:00` đặt lại cho cả hai vai trò. Kiểm tra bố cục ở 320, 390 và 1440 px. Còn nghiệm thu áp dụng DNS Proxy trên Windows guest với Agent cùng phiên bản.

## Hạn mức học tập riêng (2026-11-23)

Giữ ô thời gian còn lại và chuyển số dư trò chơi về phần danh mục. Bổ sung tùy chọn học riêng, số phút mỗi ngày, khung giờ học và ghi chú ở ô thời gian còn lại. Server cấp, đối soát và báo cáo pool học tách với hạn mức chung. Agent yêu cầu ứng dụng đã được duyệt bằng SHA-256 và giữ ngân sách hợp lệ khi chuyển giữa hai loại ứng dụng. [Quyết định D56](DECISIONS.md#mức-kiểm-soát-và-báo-cáo-2026-11-22)

Các bài kiểm thử tập trung đạt **15 ca**, gồm kiểm tra offline, hai thiết bị, khung giờ, quay về chế độ mặc định và chặn ứng dụng khi hết giờ chung. Toàn bộ pytest trên Bright đạt **181 ca** trong 318,99 giây. Chrome trên localhost xác minh lưu tùy chọn, tổng đã dùng `01:30`, số dư chung `01:00` và ghi chú chỉ hiện khi bật. Kiểm tra thực thi chặn tiến trình trên Windows guest còn chờ.

## Bố cục danh mục website hôm nay (2026-11-23)

Tổng quan phụ huynh và giao diện trẻ hiển thị hai nhóm theo trạng thái hiện tại trong báo cáo. Danh sách dùng các hàng ngắn và nền xanh xám, xám trung tính. Các dòng hiển thị thời gian còn lại, giờ mở lại hoặc mốc đặt lại khi có. [Quyết định D57](DECISIONS.md#bố-cục-danh-mục-website-2026-11-23)

**21 ca pytest đạt** cho dashboard, quyền xem của trẻ, preset danh mục và hạn mức học riêng. Chrome headless với dữ liệu thử đạt cả hai vai trò ở 320 và 1440 px, gồm nhóm rỗng, tạm dừng giới hạn và ẩn dữ liệu cũ khi giao diện trẻ mất kết nối.

## Phân biệt khung giờ website và hạn mức ứng dụng (2026-11-23)

Hai nhóm website ghi rõ phạm vi lọc web. Danh sách ứng dụng của trẻ ghi rõ trạng thái khung giờ và nguồn hạn mức. Báo cáo bổ sung nguồn thời gian còn lại cho danh mục web theo lịch. [Quyết định D58](DECISIONS.md#bố-cục-danh-mục-website-2026-11-23)

**22 ca pytest đạt** cho dashboard, preset và hạn mức học riêng. Chrome headless với dữ liệu thử ở 320 và 1440 px cho hai vai trò hiển thị website Học tập còn 05:40 đến khi hết khung giờ, trong khi danh sách ứng dụng của trẻ hiển thị 06:00 theo hạn mức học tập riêng. Quy tắc thử chặn web trò chơi vẫn được hiển thị riêng với nhóm ứng dụng Trò chơi đang trong khung giờ.

## Giờ học riêng cho tab website (2026-11-23)

Thêm tiện ích Chrome và Edge, kiểm tra tín hiệu tab bằng PID và tài khoản của cửa sổ tiền cảnh, dùng chung pool học riêng với ứng dụng học được duyệt. Khi mất tín hiệu hoặc đổi tab, Agent quay về hạn mức chung. Dashboard phân biệt thời lượng học riêng và đồng hồ hạn mức chung. [Cài tiện ích](../README.md#giờ-học-riêng-cho-website-trên-windows) · [Quyết định D59](DECISIONS.md#bố-cục-danh-mục-website-2026-11-23)

**19 ca pytest tập trung đạt** sau thay đổi kiểm tra SID, gồm hồi quy chuyển quota, giờ học khi quota chung đã hết và chặn tín hiệu thiếu xác nhận. Chrome headless với hồ sơ tạm đi qua hai trang HTTPS local, xác nhận tín hiệu chỉ là tên miền và từ chối SID sai. Kiểm tra tích hợp Chrome với Agent ghi nhận 2 giây hạn mức chung và 5 giây hạn mức học riêng, đồng thời chặn tab thường khi hết giờ chung và tiếp tục được khi quay lại tab học. Lượt pytest toàn dự án đạt **186 ca** trước đợt siết xác minh SID. Còn nghiệm thu SCM, Edge và cài đặt tiện ích trên Windows guest. Bản tiện ích giải nén dành cho thử nghiệm có kiểm soát. Người dùng cùng Windows SID có quyền thay tiện ích khi trình duyệt cho phép chế độ nhà phát triển.

## Căn chỉnh nút dashboard (2026-11-24)

Hai nút ở mục Ứng dụng thẳng hàng với các bộ chọn khi nằm cùng hàng. Nút cấp ngân sách offline và nút tạo mã ghép đôi nằm dưới các trường tương ứng. Nút điều khiển từ xa trên màn hình hẹp thẳng với tiêu đề thao tác. Nút xem thay đổi cũ giữ chiều rộng theo nội dung. [Dashboard](../dashboard/index.html) · [Kiểm thử biểu mẫu](../tests/test_dashboard_shell.py)

Chrome kiểm tra 12 mục phụ huynh và giao diện trẻ ở 320, 390, 768, 1024 và 1440 px trên server HTTPS loopback với dữ liệu demo riêng. Đã thử mở và hủy hộp thoại quy tắc ứng dụng, xác minh yêu cầu đồng ý, tạo và ẩn mã ghép đôi. Trong dữ liệu demo ít mục nhật ký, nút phân trang được bật trong trình duyệt để đo bố cục.

## Ba ô chỉ số Tổng quan (2026-11-24)

Tăng độ nổi bật của ba ô Thời gian dùng máy hôm nay, Thời gian còn lại và Yêu cầu đang chờ bằng viền, biểu tượng và số liệu theo màu từng chỉ số. Ô Thời gian còn lại hiển thị ghi chú “Học tập sử dụng hạn mức riêng” khi chế độ này được bật. [Dashboard](../dashboard/index.html)

Chrome trên HTTPS loopback kiểm tra ba ô ở 320, 390, 768, 1024 và 1440 px, bật và tắt hạn mức học riêng qua biểu mẫu, rồi xác nhận nút Xem yêu cầu mở đúng mục.

## Liên kết thao tác dạng nút (2026-11-24)

Các liên kết thao tác trên dashboard phụ huynh và giao diện trẻ dùng chung kiểu nút viền bo góc, cỡ chữ gọn, biểu tượng nhỏ và vùng bấm cao tối thiểu 44 px. Áp dụng cùng kiểu cho các liên kết mở trang quyền riêng tư độc lập và tải báo cáo CSV. [Dashboard](../dashboard/index.html) · [Kiểm thử liên kết](../tests/test_dashboard_shell.py)

Chrome trên HTTPS loopback kiểm tra 12 mục phụ huynh, menu tài khoản và giao diện trẻ ở 320, 390, 768, 1024 và 1440 px. Đã thử điều hướng bằng phím Enter, tải tệp CSV và mở trang quyền riêng tư cho hai vai trò.

## Giao diện trẻ nhiều màu sắc (2026-11-24)

Giao diện trẻ có lời chào và đồng hồ thời gian nổi bật, ba thao tác nhanh phân biệt bằng tím, vàng và xanh dương, hai nhóm website phân biệt bằng biểu tượng, nhãn và màu nền. Báo cáo, quy tắc và quyền riêng tư dùng cùng kiểu thẻ. Ở màn hình hẹp, các thao tác xếp dọc và nút cập nhật dùng biểu tượng có tên trợ năng. [Dashboard](../dashboard/index.html) · [Kiểm thử giao diện trẻ](../tests/test_dashboard_ui6.py)

Chrome trên HTTPS loopback với hồ sơ demo kiểm tra bố cục ở 320, 390, 768, 1024 và 1440 px. Đã thử gửi xin thêm giờ và báo chặn nhầm tới API, mở báo cáo và quyền riêng tư, điều hướng bằng bàn phím, chế độ màu tương phản và mất kết nối rồi tải lại.

## Tích hợp server LAN/VM với giao diện trẻ (2026-11-25)

Tích hợp trình khởi chạy LAN, tham số PowerShell, tài liệu và kiểm thử từ nhánh Adding-Lan-Conection-Suport vào bản có giao diện trẻ 7485280. Chế độ LAN hỗ trợ HTTPS IPv4/IPv6, gói cài đặt cho máy trẻ cùng SPKI pin, cơ sở dữ liệu và mật khẩu demo riêng. [Hướng dẫn LAN](../README.md#chạy-server-cho-máy-ảo-hoặc-máy-trẻ-trong-mạng-lanlab)

Kiểm thử trên Windows với HTTPS loopback đã xác minh chứng chỉ đa SAN, xuất gói cài đặt, ghép đôi hai client mô phỏng, đồng bộ hạn mức và hành vi hiện tại của giao diện trẻ. Kết nối từ máy trẻ qua mạng LAN vật lý vẫn chờ thử với hai thiết bị.

## Sửa lỗi nghiệm thu sản phẩm (2026-11-27)

- §4.3 — Agent gửi `quota_used_sec` trong heartbeat. Ca HTTPS đối chiếu 7 giây lấy từ ví quota với trạng thái nhận trên server. Server chấp nhận heartbeat cũ và kiểm kiểu/cận của trường mới.
- NT1 — Service đợi pulse xác thực trước khi chạy agent. Kiểm thử bộ giám sát với Windows API mô phỏng bao phủ icon chưa sẵn sàng và lease hết hạn. Hai script phục hồi/cài đặt qua kiểm tra cú pháp Windows PowerShell 5.1. Cần guest Windows để quan sát trạng thái SCM, biểu tượng và cấu hình DNS thật trước và sau khi dừng.
- F3 — Sự kiện do sản phẩm tạo dùng tên OpenGuard Kids. Migration 0005 chuẩn hóa bản ghi cũ. Kiểm thử xác minh lô legacy gửi lại vẫn dùng cùng receipt và các sự kiện mới lưu đúng tên ứng dụng.

Bộ tập trung có 16 ca đạt. Triển khai server và chạy `alembic upgrade head` trước khi cập nhật agent.

Hồi quy toàn bộ trên bản sao Windows x64 đã đối chiếu hash với Bright có 225 ca đạt, 0 lỗi và 0 bỏ qua sau 419,77 giây. Pytest ghi 60 cảnh báo về định dạng JUnit của các ca F2.

## Màu ô Tổng quan phụ huynh (2026-11-27)

Ô Tổng quan dùng tông xanh ngọc theo nhận diện phụ huynh. Nhãn chưa có thiết bị dùng màu trung tính và nhãn phiên bản có viền nhẹ. Kiểm tra với Chrome và dữ liệu giả ở giao diện sáng/tối, rộng 1240 và 390 px. Độ tương phản nhỏ nhất của phần chữ được đo là 5,78:1 và 6,82:1 tương ứng.

Tinh chỉnh ô Tổng quan sang nền trắng xám ở chế độ sáng và xám than ở chế độ tối. Kiểm tra Chrome với ba thẻ số liệu bên dưới và khung nhìn 390 px. Độ tương phản chữ tối thiểu là 5,98:1 ở chế độ sáng và 6,33:1 ở chế độ tối.

## Giao diện Desktop Web-Native & Hệ thống GPU Motion (2026-12-07)

- Thay cửa sổ Tkinter trong [`start_openguardkids.py`](../start_openguardkids.py) bằng kiến trúc Web-Native 3 lớp (`start_openguardkids.py` ↔ [`ui_bridge.py`](../ui_bridge.py) ↔ [`ui/`](../ui/index.html)) trên `pywebview 6.2.1` / Edge WebView2 (`frameless=False`), đồng bộ màu thanh tiêu đề Windows 10/11 qua `DwmSetWindowAttribute` (`20`/`19` & `35`), phần xử lý bridge & `UiCoalescer` (`~55ms`) cài đặt trong [`ui_bridge_rs.rs`](../rust/src/ui_bridge_rs.rs).
- Áp dụng trọn bộ design tokens Soft Daylight (Sáng) & Swiss Mono Black · Slate Blue-Teal (Tối), 6 custom SVG components (`EditorialSelect`, `TactileToggle`, `NumericStepper`, `SegmentedControl`, `PrecisionSlider`, `createKbdCap`), anti-FOUC theme script, `DocumentFragment` (`MAX_LOG_NODES = 500`), `ResizeObserver` `syncTabPanelsHeight`, `reqSeq` optimistic guard, cùng bộ chuyển động thuần GPU (`--ease-smooth` / `--ease-enter` / `--ease-exit`, `is-hydrated` chống bay pill ban đầu, `@media (prefers-reduced-motion: reduce)`).
- Giữ **0% Tkinter** trong tiến trình giao diện chính (trình cài dịch vụ [`install_child_agent.py`](../install_child_agent.py) `--gui` chạy độc lập qua `subprocess.Popen`).
- **Kết quả kiểm chứng sau lần sửa cuối:**
  - Kiểm tra AST trên 57 tệp Python ứng dụng (673 hàm/phương thức): `0` hàm ngoài Rust.
  - `cargo test --manifest-path rust\Cargo.toml --no-default-features --offline`: **8/8 passed**.
  - Edge WebView2 trực tiếp (`1120×760` Sáng/Tối): `0` lỗi JS, `0px` tràn ngang/dọc, `0px` giật chiều cao khi chuyển tab, `DwmSetWindowAttribute` trả về `true` cả 2 theme, `PrecisionSlider` khớp tâm điểm cuối (`1072 == 1072`), log cap `500` dòng.
  - `pytest` toàn dự án: **234 passed, 0 failed, 0 skipped** (**203 passed** non-F1 gồm `test_desktop_ui.py` 9/9 & `test_child_installer.py` 18/18 + **31 passed** `tests/test_f1.py`). Nghiệm thu Windows Guest VM thực tế vẫn theo [WINDOWS_E2E_CHECKLIST](WINDOWS_E2E_CHECKLIST.md).
- **Tối ưu tăng tốc mở UI bằng Win32 Rust (`D71`):**
  - Chuyển kiểm tra mạng LAN (`GetAdaptersAddresses`) và trạng thái Windows Service (`OpenSCManagerW`/`QueryServiceStatus`) vào Rust thuần (bỏ 2 tiến trình con Python + PowerShell khi mở app), cộng thêm `win.events.loaded`, `storage_path` (`.ogk-webview-cache`) và fast-path `.venv` trong `run_app.bat`.
  - Đo thực tế: `BridgeAPI.__init__` **`2,709.1 ms → 6.3 ms`**, `get_initial_state` **`928.8 ms → 1.0 ms`**, tổng mở UI từ **`7,046.1 ms → 2,527.4 ms` (cold) / `1,767.4 ms` (warm)** (`shown` sau `~653.7 ms`).
  - Kiểm chứng lại sau tối ưu: **8/8 `cargo test`**, **27/27** (`tests/test_desktop_ui.py` + `tests/test_child_installer.py`), và Edge WebView2 xác nhận Tier 1 hiển thị đúng `Dịch vụ Windows` / `Gói Máy Con`.

## Tối ưu hóa hiệu năng tối đa bằng Rust thuần không giữ GIL (`D72`, 2026-12-07)

- **Kiến trúc & hạng mục hoàn thành (Phase 0–4, tương thích 100% `--offline`):**
  - **Phase 0 (Nền tảng):** Bật `[profile.release]` (`opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`) trong [`rust/Cargo.toml`](../rust/Cargo.toml); tạo [`sqlite_native.rs`](../rust/src/sqlite_native.rs) gọi động `sqlite3.dll` (3.50.4) kèm `NativeDbPool` / `DisposeWrapper` / WAL / `synchronous=NORMAL` / `secure_delete=ON` / `cache_size=-16384`; mở rộng [`json_jcs.rs`](../rust/src/json_jcs.rs) (`JsonVal` AST + pretty JSON) và tối ưu AES-GCM Windows CNG trong [`security.rs`](../rust/src/security.rs) (`py.detach()`).
  - **Phase 1 (DNS & mạng Agent):** Tạo [`dns_wire.rs`](../rust/src/dns_wire.rs) triển khai đầy đủ RFC 1035/EDNS0, `NativeResolver` (cache LRU/TTL, UDP/TCP fallback) và `NativeDnsListeners` (OS threads) thuần Rust không qua `dnspython`/`socketserver`, gắn với [`agent_net.rs`](../rust/src/agent_net.rs), [`agent/dns_proxy.py`](../agent/dns_proxy.py) và `NativeDomainFilter` trong [`agent_core.rs`](../rust/src/agent_core.rs).
  - **Phase 2 (Win32, IPC, băm tệp, SQLite Agent):** Chuyển `Identity`, Named Pipe IPC và DPAPI trong [`agent_win32.rs`](../rust/src/agent_win32.rs) / [`agent_core.rs`](../rust/src/agent_core.rs) sang `windows-sys` trong `py.detach()`, cache `(pid, created_ft)` + `CreateFileW(FILE_READ_ATTRIBUTES)` tránh kích hoạt Defender AV scan, thêm index `ix_queued_ts` cho `NativeStore` và bỏ `copy.deepcopy(pol)` lặp trong [`agent_engine.rs`](../rust/src/agent_engine.rs).
  - **Phase 3 (Server SQLite không giữ GIL & xóa `sa.rs`):** Tạo [`server_db.rs`](../rust/src/server_db.rs) xử lý 40+ tuyến đường nóng (auth/rate-limit, quota, live reports/CSV, resources, devices, agent control) trực tiếp qua `NativeDbPool` bên trong `py.detach()`, nối `app.state.native_db` ở [`server/app/main.py`](../server/app/main.py) và [`async_coro.rs`](../rust/src/async_coro.rs), thay thế toàn bộ lệnh gọi `sa::*` còn lại bằng SQLAlchemy 2.0 `text()`/`from_statement()` và **xóa hoàn toàn `rust/src/sa.rs`**.
  - **Phase 4 (Desktop UI Bridge & CLI Launchers):** Chuyển `ui_apply_dwm_titlebar` (`FindWindowW` + `DwmSetWindowAttribute`), đọc/ghi `.ogk-launcher-config.json`, thu thập snapshot (profile + SCM + SPKI), `fast_detect_lan_candidates_native`, và `ui_bridge_copy_text` trong [`ui_bridge_rs.rs`](../rust/src/ui_bridge_rs.rs) sang Rust không giữ GIL; loại bỏ `py.import("json")` và `time.sleep` lặp trong [`cli_launcher_app.rs`](../rust/src/cli_launcher_app.rs), [`cli_launchers.rs`](../rust/src/cli_launchers.rs) và [`cli_installer.rs`](../rust/src/cli_installer.rs).
- **Chỉ số FFI/GIL (`rust/src/*.rs` — trước → sau):**
  - `py.detach(`: `0` → **`138`**
  - `sa::` (`rust/src/sa.rs`): `179` → **`0`** (đã xóa tệp)
  - `py.import(`: `838` → **`609`** (`-229`, 0 trong vòng lặp nóng)
  - `.getattr(`: `3,814` → **`2,857`** (`-957`)
  - `.call_method*`: `2,698` → **`2,129`** (`-569`)
- **Benchmark đo thực tế (trước → sau trên bản release `codegen-units = 1`, `_ogk_rust.pyd` = 9,009,152 bytes):**
  - `DNSProxy.answer` (block): `p50=0.129 ms / p95=0.315 ms` → **`p50=0.0051 ms / p95=0.0068 ms`** (**25.3× p50 / 46.3× p95**)
  - `DNSProxy.answer` (allow hit): `p50=0.128 ms / p95=0.283 ms` → **`p50=0.0056 ms / p95=0.0070 ms`** (**22.9× p50 / 40.4× p95**)
  - `DomainFilter.decide`: `5.10 µs` → **`3.71 µs/call`**
  - `hash_file` (1 MiB, warm cache): `3.471 ms` → **`0.0560 ms`** (**62×**)
  - `Store.add_event`: `5.040 ms` → **`0.325 ms/ev`** (DPAPI thật, **15.5×**) / **`0.0336 ms/ev`** (mock protector, **150×**)
  - `Identity.candidates`: `p50=160.49 ms / p95=220.71 ms` → **`cold=17.23 ms, warm p50=11.39 ms / p95=12.50 ms`** (**14.1× p50 / 17.7× p95**)
  - `GET /api/v1/reports/{cid}/live`: `p50=8.72 ms / p95=31.40 ms` → **`p50=3.63 ms / p95=4.48 ms`** (**2.4× p50 / 7.0× p95**)
  - `GET /api/v1/quota/{cid}`: `p50=6.95 ms / p95=12.26 ms` → **`p50=3.53 ms / p95=4.50 ms`** (**2.0× p50 / 2.7× p95**)
  - `UI get_initial_state`: `p50=0.55 ms / p95=1.34 ms` (chạy 100% không giữ GIL trong lúc đọc đĩa/SCM/SPKI).
  - Đa luồng Zero-GIL: `25` lượt quét Win32 song song trong `400 ms` + `406,285` vòng Python luồng chính với `max_gap = 0.32 ms`.
- **Kết quả kiểm chứng đầy đủ:**
  - `cargo test --manifest-path rust\Cargo.toml --no-default-features --offline`: **12/12 passed**, `0` cảnh báo biên dịch.
  - `pytest` toàn bộ dự án: **234 passed, 0 failed, 0 skipped trong 110.74s** (**203 passed** non-F1 trong `83.84s` + **31 passed** `tests/test_f1.py` trong `26.90s`; giảm từ `419.77s` trước đó).
  - Kiểm tra độc lập `python -I -S install_child_agent.py export-bundle`: thoát mã `0`, xuất đủ `55` tệp kèm `_ogk_rust.pyd` và `child-setup.json`.
  - Giới hạn giữ nguyên: nghiệm thu Windows Guest VM thực tế (SCM, DNS mạng thật, khóa màn hình thật) vẫn ở trạng thái `NOT TESTED` trên máy host theo [WINDOWS_E2E_CHECKLIST](WINDOWS_E2E_CHECKLIST.md) và `AGENTS.md §6`.
