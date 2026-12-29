# Tiến độ OpenGuard Kids

## Đo lại trên Windows cục bộ (29/12/2026)

- Bản `bc6cc59` trên nền `4af93f2`. Bộ kiểm thử trên Windows 11, Python 3.14.3, đạt **417/417 ca trong 357,60 giây** theo JUnit, không bỏ qua ca nào.
- `agent/runtime.py` tách thời gian chờ của bảng báo cáo khỏi lệnh khẩn và gửi cảnh báo kèm đúng nội dung. `agent/tray.py` hiện thẻ nhắc khi bảng bị ẩn. `scripts/Install-WindowsAgent.ps1` thử lại khi tệp bận. `server/app/auth.py` ghi lần xác thực bị từ chối. `agent/domain_catalog.csv` bổ sung tài nguyên Khan Academy.
- `tests/measure_windows.py`, `tests/test_windows_recheck.py` và các ca hồi quy kiểm tra 90 mẫu điều khiển, DNS, hiệu năng, hai bộ đếm, thưởng nhiệm vụ, khóa ghim, giới hạn thời gian và gỡ tệp bận. [Kết quả và cách chạy lại](evidence/windows/2026-12-29/README.md). Đã cập nhật báo cáo Word, ma trận yêu cầu, kế hoạch, quyền riêng tư, mô hình đe dọa và khai báo AI.
- Cần máy ảo Windows để cài, gỡ toàn bộ dịch vụ, đo lại với Standard User, kiểm tra VPN và ngủ/thức thật. Không thay bằng kết quả của thư mục tạm.

## Sửa theo góp ý báo cáo (29/12/2026)

- Mã nguồn:
  - D113: agent ghi `unlock_request` khi yêu cầu của trẻ tới máy chủ và `override_granted` khi giới hạn được nới (`agent/runtime.py`).
  - D114: bỏ lời giải thích cũ khi luật đổi hành động mà phụ huynh chưa viết lại lý do (`server/app/policy.py`, `dashboard/dashboard.js`).
- Kiểm thử: thêm `tests/test_request_events.py` (3 ca, hỏng trên mã cũ). Một lượt đầy đủ đạt 409/409 ca trong 340,20 giây; ảnh ở `tests/pytest-results.png`.
- Hồ sơ: thêm `docs/BaoCao.docx`; bỏ `docs/report/MISSING_KyThuatMang.md`; cập nhật `docs/AI_USAGE.md`, `docs/DECISIONS.md`, `docs/PRIVACY.md`, `docs/REQUIREMENTS_MATRIX.md`, `docs/TEST_PLAN.md`.
- Bấm thử dashboard trong Edge với máy chủ chạy thử và dữ liệu giả: nút Chặn (tên miền, ứng dụng) và ô Hành động (tên miền) bỏ lý do cũ; lý do vừa gõ được giữ; không có lỗi JavaScript.
- Còn lại: đo D113 và D114 trên máy ảo rồi mới đổi NT4 và F3 sang PASS; thêm video demo bản mới vào `demo/video.mp4`.

## Nghiệm thu trên máy ảo và hoàn thiện hồ sơ (29/12/2026)

- Mã được đo: commit `9669fd3` (nhánh `fix/dns-offline-boot-db-locked` sau khi gộp `main`). Kiểm thử tự động đạt 406/406 ca.
- Đã đo trên máy ảo Windows 11 bằng tài khoản trẻ: hạn mức 3 phút, cảnh báo 10/5/1 phút, khóa ngoài lịch, ngân sách nhóm, chặn theo mã băm, bộ 60 tên miền, SafeSearch, xin giờ và báo chặn nhầm, tạm nghỉ, xóa hồ sơ, gỡ cài đặt. Số liệu ở [ma trận yêu cầu](REQUIREMENTS_MATRIX.md#nghiệm-thu-trên-máy-ảo-windows-11-từ-20-đến-29122026), dữ liệu thô ở [bản kê 29/12](evidence/vm/2026-12-29/manifest.md).
- Tệp đã đổi: `docs/AI_USAGE.md`, `docs/REQUIREMENTS_MATRIX.md`, `docs/TEST_PLAN.md`, `docs/WINDOWS_AGENT.md`, `docs/THREATMODEL.md`, `docs/IMPLEMENTATION_PLAN.md`, `docs/evidence/vm/2026-12-29/`, `lab/m-scripts/`.
- Vấn đề phép đo phát hiện:
  - Bộ lọc web mặc định chặn cả máy chủ phụ của trang học tập (kastatic.org, cloudfront, gstatic, googlevideo), nên một số trang hiển thị thiếu.
  - Cảnh báo giờ và lời giải thích chặn ứng dụng chỉ hiện qua thông báo Windows và bảng của trẻ. Nếu trẻ tắt thông báo thì phải mở bảng mới thấy.
  - Ở mốc cảnh báo sau, nội dung cũ hiện lại khoảng 5 s (`agent/runtime.py`).
  - Mở giới hạn và cộng 15 phút có 1/30 mẫu vượt 5 s, do máy chủ giới hạn số yêu cầu.
  - Sự kiện `unlock_request` và `override_granted` chưa được ghi.
  - Gỡ cài đặt để sót thư mục chương trình ở lần chạy đầu (`scripts/Install-WindowsAgent.ps1`).
- Còn lại: hết hạn chính sách sau 72 giờ, hai thiết bị cùng ngoại tuyến, lọc đường dẫn HTTPS trên máy ảo, xoay pin, ngủ/thức, VPN, nhiệm vụ thưởng giờ.

## Kiểm tra lại sau khi sửa WebSocket (đợt chạy bắt đầu 28/12/2026)

Đã cập nhật `README.md`, `agent/transport.py` và `tests/test_windows_agent.py` trong Bright và bản nộp. Đã ghi kết quả vào [kế hoạch kiểm thử](TEST_PLAN.md), cập nhật quyết định kỹ thuật, kế hoạch triển khai và ma trận yêu cầu.

Bản nộp đạt 396/396 ca trên Python 3.13.12. Bright đạt 49/49 ca Windows Agent, TLS và trình cài đặt trên Python 3.14.3. Mỗi gói trong hai gói Máy Con xuất riêng đều nhận thông báo sau 10 lần kết nối lại trên loopback. Cần kiểm tra dịch vụ trên hai máy Windows sau khi mất mạng và kết nối lại.

Đã thêm ảnh kết quả chạy lại trên bản nộp (sau đó thay bằng ảnh ngày 29/12) vào Bright và cập nhật kế hoạch kiểm thử. Lượt chạy này đạt 396/396 ca trên Python 3.14.3 trong 354,12 giây.

## Xóa bỏ hoàn toàn vỏ UI Launcher Tkinter cũ trong `start_openguardkids.py` (18/12/2026)

- Xóa sạch ~1.740 dòng giao diện Launcher Tkinter tím cũ (`Đơn máy`, `Máy Mẹ`, `Nâng cao`, `Hyper-V`, `Log`, `Xuất .zip` bằng Tk) trong `start_openguardkids.py::launch_tk_gui()` vì toàn bộ tính năng đã tích hợp hoàn chỉnh trong UI Desktop WebView2 (`ui/index.html`).
- Rút gọn `launch_tk_gui()` chỉ còn cửa sổ mô phỏng Bảng Máy Trẻ (`ChildBoard`) nền sáng gọn nhẹ cho `--demo-child` (và chuyển thẳng sang `install_child_agent.py --gui` nếu chạy trên gói xuất máy con không có `ui/index.html`).
- Kiểm thử `tests/test_child_board.py tests/test_festive_ui_bridge.py tests/test_child_installer.py tests/test_parent_password.py tests/test_bright_appearance.py`: **74 passed in 40.46s**.

## Sửa lỗi `run_app.bat` tự mở UI launcher Tkinter cũ (18/12/2026)

- **Nguyên nhân:** Khi pull `main` trên máy chưa có `.venv` hoặc `.venv` cũ chưa cài `pywebview`, `run_app.bat` chỉ kiểm tra phiên bản Python mà không kiểm tra `import webview` / chạy `uv sync`, và `start_openguardkids.py::launch_gui()` âm thầm fallback sang `launch_tk_gui()` (giao diện launcher Tkinter cũ).
- **Khắc phục (`run_app.bat`, `start_openguardkids.py`, `tests/test_festive_ui_bridge.py`):**
  - Thêm bước `:ENSURE_DESKTOP_VENV` trong `run_app.bat`: kiểm tra `.venv\Scripts\python.exe` có `webview`, nếu thiếu tự chạy `uv sync --locked --no-install-project` rồi khởi chạy trực tiếp Desktop WebView2 (`ui/index.html`).
  - Trong `start_openguardkids.py`: `main()` tự đồng bộ `.venv` qua `uv sync` nếu thiếu `webview`; `launch_gui()` bỏ hoàn toàn fallback âm thầm sang `launch_tk_gui()` khi `ui/index.html` tồn tại (chỉ giữ `--demo-child` / gói xuất máy con không có `ui/index.html`).
  - Bổ sung test `test_launch_gui_never_falls_back_to_old_tk_launcher_when_desktop_ui_exists`.
- **Kiểm thử:** `cmd.exe /c "run_app.bat --status"` thoát mã `0`; `.\.venv\Scripts\python.exe -m pytest -q tests/test_child_board.py tests/test_windows_agent.py tests/test_festive_ui_bridge.py tests/test_child_installer.py`: **73 passed in 37.18s**.

## UI Máy Trẻ khử răng cưa + Nút Giáng sinh độc lập, Blur không khí Web Dashboard & Đồng bộ mùa 2 chiều (18/12/2026)

- **Gói 1 — UI Máy Trẻ (`agent/child_board.py`, `agent/tray.py`, `launch_tk_gui()` trong `start_openguardkids.py`):**
  - Bật High-DPI Awareness (`PER_MONITOR_AWARE_V2` fallback `SetProcessDpiAwareness(2)` / `SetProcessDPIAware()`) trước `tk.Tk()`, đo `dpr = winfo_fpixels('1i') / 96.0`, đồng bộ thanh tiêu đề Windows DWM (`20`/`19`, `35`, `36`) và khử răng cưa 4× supersampling (hỗ trợ cả nhánh `Pillow` `LANCZOS` lẫn bộ dựng PNG RGBA 4×4 thuần `stdlib` do `.venv` không cài `Pillow`) cho vòng thời lượng, góc bo `panel()`, ngôi sao mặc định, icon khiên, bóng đèn và các họa tiết lễ hội.
  - Bảo toàn 100% màu sắc, bố cục, card, nút bấm mặc định; thêm nút bật/tắt Giáng sinh độc lập (`"❄ Giáng sinh: Tắt"` ↔ `"❄ Giáng sinh: Bật"`, luôn `state="normal"`) trên thanh header ngoài `ui.content`, lưu cấu hình riêng tại `%LOCALAPPDATA%\OpenGuardKids\child_ui_prefs.json` (không chạm `.ogk-launcher-config.json`).
  - Bổ sung chế độ Giáng sinh **Light Mode Only** (xóa hoàn toàn nút Sáng/Tối, khóa nền sáng `#F9FBF9`/`#FFFFFF`), bố cục tràn viền (`padx=8`, dải dây lá thông phủ tuyết sát 100% mép trên Header), viền siêu mảnh `1px` (`#DBEBE0`/`#B2E8C4`/`#F5B8B8`/`#F2DADA`) + bóng đổ nhẹ, nút nền đậm không viền, nút `↻ Cập nhật` luôn nằm 1 dòng ngang thẳng hàng với `❄ Giáng sinh: Bật` (`#C81E1E` / `#15803D`), bảng màu Xanh lá thông + Đỏ Giáng sinh đồng bộ, tích hợp 16 icon vector 4× AA (nhiều người tuyết, mũ Noel, tầm gửi, tất đỏ, tuần lộc, cây thông, nhà bánh gừng, bánh gừng, hộp quà, chuông vàng, xe tuần lộc + khiên OpenGuard đội mũ Noel) và lớp tuyết rơi xuyên click (`UpdateLayeredWindow` + `msimg32.AlphaBlend`) đồng bộ y hệt giao diện hệ thống máy phụ huynh (`ui/festive.js`: hoa tuyết tinh thể 6 cánh phân nhánh đôi xoay mượt, sao vàng 4 cánh lấp lánh, cuộn chuột tăng tốc/phóng đợt tuyết, và đống tuyết tích tụ mềm ở đáy cửa sổ; 0% CPU khi tắt/đóng cửa sổ).
- **UI Web (`dashboard/*`) & `README.md`:** Giữ nguyên bản gốc từ `origin/main` (không ghi đè).
- **Đồng bộ mùa trung tâm (`server/app/desktop_shell.py`, `server/app/festive_sync.py`, `ui/app.js`):**
  - Đồng bộ `season` + `season_seq` qua `.ogk-launcher-config.json` và `FestiveAudioCoordinator`, chống lặp ping-pong, đẩy tức thì lên Desktop WebView2 (kèm DWM và nhạc nền) trong khi Máy Trẻ giữ trạng thái độc lập 100%.
- **Kiểm thử & kết quả thực tế:**
  - `node --check dashboard/dashboard.js`, `node --check ui/app.js`, `node --check ui/festive.js`: đạt (0 lỗi cú pháp).
  - `.\.venv\Scripts\python.exe -m pytest -q tests/test_child_board.py tests/test_windows_agent.py tests/test_festive_ui_bridge.py tests/test_bright_appearance.py`: **50 passed in 16.94s** (sau đợt tinh chỉnh Light Mode Only & 3-layer snow); lần chạy toàn bộ 10 tệp trước đó đạt **101 passed in 47.73s** (0 failed).
  - Xem thử trực quan thực tế trên Windows (`dpr=1.25`, `dpi_ok=True`, `CHILD_UI_CHRISTMAS_READY`): xác nhận giao diện Giáng sinh nền sáng tràn viền, nút `↻ Cập nhật` 1 dòng ngang, tuyết rơi 3 tầng xuyên click (`UpdateLayeredWindow` + `AlphaBlend`) mượt trên toàn cửa sổ và tắt sạch khi bấm `❄ Giáng sinh: Tắt`.

## Khôi phục giao diện ứng dụng Máy Con (18/12/2026)

- `agent/child_board.py`, `agent/tray.py` và `start_openguardkids.py` khớp với `934c8ec`. WebView2, dashboard, trình cài đặt và trang báo chặn giữ nguyên.
- Cập nhật `tests/test_child_board.py` và `tests/test_bright_appearance.py`. Cả 36 kiểm thử đã chọn đều đạt, gồm giao diện Tk, trình cài, WebView2, khay Windows và ghép đôi bằng gói xuất trong môi trường mô phỏng.
- Chưa thử bản cài trên máy Windows riêng. Bước tiếp theo là kiểm tra giao diện từ khay hệ thống trên máy ảo.

## Xem thử Giáng sinh trên Bright (18/12/2026)

- Cập nhật `dashboard/index.html`, `dashboard/dashboard.js`, `install_child_agent.py`, `start_openguardkids.py`, `agent/child_board.py`, `agent/tray.py` và `agent/study_extension/blocked.{html,js}`.
- Cả 114 kiểm thử liên quan đều đạt. Sau lần chỉnh CSS cuối, chạy lại 30 kiểm thử web và cầu nối, tất cả đều đạt. Tám kiểm thử mới trong `tests/test_bright_appearance.py` xác minh bảng màu và cấu hình lỗi. Node kiểm tra cú pháp thành công cho cả hai tệp JavaScript.
- Đã xem thử 12 mục phụ huynh, đăng nhập, giao diện của con và hai trạng thái báo chặn bằng dữ liệu mẫu. Các cửa sổ Windows dùng hồ sơ riêng. Chưa nghiệm thu ghép đôi hay cài dịch vụ trên máy thật.
- Đã cập nhật nền Giáng sinh sáng trong `dashboard/index.html`, `dashboard/dashboard.js` và `dashboard/winter-light.webp`. Thêm đường dẫn phục vụ ảnh trong `server/app/main.py` và kiểm thử trong `tests/test_dashboard_shell.py`. Sau lần chỉnh bố cục cuối, 51 kiểm thử liên quan đều đạt. Chrome đã kiểm tra chuyển sáng/tối, bật/tắt Giáng sinh và giảm chuyển động với dữ liệu mẫu.

## Cập nhật giao diện Desktop WebView2 & Web Dashboard lễ hội trên nhánh riêng (18/12/2026)

- Hạng mục hoàn thành:
  - Hợp nhất gói giao diện mới vào nhánh riêng `feat/ui-refresh-festive` mà không chạm vào bất kỳ tệp thực thi hệ thống/Agent/CSDL/API nghiệp vụ nào (`agent/*`, `install_child_agent.py`, `hyperv_lab.py`, `run_app.*`, `run_lan_server.py`, `scripts/*`, `server/migrations/*`, `server/seed/*`, các mô-đun nghiệp vụ trong `server/app/*`).
  - Nâng cấp Web Dashboard ([`dashboard/index.html`](../dashboard/index.html), [`dashboard/dashboard.js`](../dashboard/dashboard.js)) với hệ thống 4 bảng màu (Sáng/Tối × Mặc định/Giáng sinh), hiệu ứng tuyết rơi Canvas hỗ trợ `prefers-reduced-motion` và đồng bộ nhạc Web Audio API dưới nguyên trạng `DASHBOARD_CSP`, giữ nguyên 100% tính năng mới trên `main` (xem trước chỉ đọc `X-Child-Preview`, hủy khóa `cancel_lock`, bật/tắt quy tắc website, phân trang yêu cầu theo con trỏ thời gian + ID, SSE nhiệm vụ).
  - Bổ sung giao diện Trung tâm điều khiển Desktop trên Edge WebView2 ([`ui/*`](../ui/index.html), [`server/app/desktop_shell.py`](../server/app/desktop_shell.py), [`server/app/desktop_bridge.py`](../server/app/desktop_bridge.py), [`start_openguardkids.py`](../start_openguardkids.py)) hỗ trợ đầy đủ 30 phương thức bridge: quản lý mật khẩu `demo.parent` (che nhật ký, Hiện/Sao chép/Đặt lại theo đúng CSDL chế độ đang chọn), chọn IP Tailscale và mở `browser_origin` chứng chỉ công khai, mở cửa sổ mô phỏng `--demo-child` (`ChildBoard`), điều khiển VM Hyper-V và xác thực mở khóa theo SPKI pin hồ sơ đã lưu.
  - Bổ sung bộ điều phối âm thanh lễ hội [`server/app/festive_sync.py`](../server/app/festive_sync.py) và các route `/festive-audio/*` trong [`server/app/main.py`](../server/app/main.py) kèm tài nguyên cục bộ `audio/themes/*` và `svg/*` (100% ngoại tuyến, không gọi Google Fonts/CDN).
- Tệp thay đổi: `.gitignore`, `pyproject.toml`, `uv.lock`, `dashboard/index.html`, `dashboard/dashboard.js`, `start_openguardkids.py`, `server/app/main.py`, `server/app/desktop_shell.py`, `server/app/desktop_bridge.py`, `server/app/festive_sync.py`, `ui/{index.html,tokens.css,styles.css,components.js,festive.js,app.js}`, `svg/{desktop-festive-symbols.svg,web-icons-and-festive-symbols.svg}`, `audio/themes/{christmas/christmas-1..3.mp3,classic/README.txt}`, `tests/test_festive_ui_bridge.py`, `docs/{DECISIONS.md,PROGRESS.md,IMPLEMENTATION_PLAN.md,REQUIREMENTS_MATRIX.md}`.
- Kiểm thử đã chạy và kết quả thực tế:
  - `uv lock --check` và `python -m compileall -q server agent start_openguardkids.py install_child_agent.py tests`: đạt, không lỗi.
  - `node --check` trên `dashboard/dashboard.js`, `ui/app.js`, `ui/components.js`, `ui/festive.js`: đạt, 0 lỗi cú pháp.
  - Toàn bộ bộ kiểm thử tự động `.\.venv\Scripts\python.exe -m pytest -q -rA`: **342 passed in 321.90s** (0 failed, 0 skipped), gồm toàn bộ 331 ca kiểm thử hệ thống/thuật toán sẵn có và 11 ca mới trong [`tests/test_festive_ui_bridge.py`](../tests/test_festive_ui_bridge.py).
- Giới hạn hiện có & công việc còn lại:
  - Kiểm thử tự động xác minh cầu nối `pywebview`, DWM `ctypes`, TLS SPKI pin và DOM/CSS/JS; bước trải nghiệm trực quan cửa sổ WebView2 trên DPI cao cùng các bài nghiệm thu phần cứng hai máy/điện thoại 4G/5G và VM sạch vẫn tiếp tục theo kế hoạch E2E.
- Bước tiếp theo: nghiệm thu E2E trên VM sạch và thiết bị thứ hai theo [kế hoạch triển khai](IMPLEMENTATION_PLAN.md).

## Đổi Wi-Fi làm dừng khay và khóa nhầm hết giờ (13/12/2026)

- Thử hai thiết bị: laptop Windows 10 làm Máy Con, máy chủ trên PC qua Tailscale (`Dùng IP Tailscale`). Cùng Wi-Fi và qua điểm phát di động (Tailscale DERP Singapore, ping 93–213 ms) đều ghép đôi, báo trực tuyến, gửi và duyệt yêu cầu thêm giờ được. Phát hiện hai lỗi.
- Lỗi 1: đổi Wi-Fi làm khay ngừng phản hồi vài giây; Service dừng hẳn sau 3 giây ("Stopping the service because the tray is unavailable"). Sửa theo [D75](DECISIONS.md#khay-treo-hoặc-mạng-chậm-khi-đổi-wi-fi-2026-12-13): `Console.watch` trả kết quả từng khay, `Console.run` mở khay mới (tối đa 5 lần/10 phút) và chờ phiên trẻ khi đổi tài khoản.
- Lỗi 2: sau khi Service chạy lại qua mạng chậm, máy chỉ nhận một lease rồi trả lại chưa dùng và khóa Windows với thông báo hết thời gian dù hồ sơ còn hơn một giờ; đăng nhập lại bị khóa ngay, ghép đôi lại không đỡ, chỉ phụ huynh cộng giờ mới gỡ được. Sửa theo D76 (`FUNDING_WAIT_SECONDS = 12`, `Counter.restart_funding_wait` khi mở khóa, hết tạm dừng, kết nối lại).
- Tái hiện trên VM OGK-Child-A với server thử riêng (`OpenGuardKids-vmtest`, CSDL riêng) sau relay TCP thêm 100 ms mỗi chiều, script `OGK-VM\7-vm-repro.ps1`. Bản cũ: chuyển card mạng sang Default Switch 20 giây không làm dừng khay; tạm dừng tiến trình khay 6 giây làm Service dừng sau 2,5 giây; khởi động lại Service qua relay chậm thì nhận một lease lúc 22:13:16, trả lại chưa dùng lúc 22:13:20 và heartbeat báo `locked`. Bản sửa: khởi động lại máy qua relay chậm thì trạng thái `active`, lease đều đặn khoảng 10 giây; tạm dừng khay 6 giây thì Service ghi "monitoring paused while it restarts", khay mới chạy (pid 3468 → 9208), Service vẫn chạy. Chưa thử lại trên laptop thật.
- Nút "Gỡ cài đặt" của trình cài Máy Con mở cửa sổ cmd báo "is not recognized" trên laptop: lệnh đi qua `cmd.exe /c` và `list2cmdline` đổi dấu ngoặc kép quanh đường dẫn PowerShell thành `\"`. `interactive_window_command` gọi thẳng `powershell.exe -EncodedCommand`, bọc script trong `try/catch/finally` và giữ cửa sổ tới khi nhấn Enter. Ca mới trong `test_child_installer.py` chạy đúng lệnh đó với script thành công và script lỗi. Trên laptop đã gỡ bản cũ bằng tay với `Install-WindowsAgent.ps1 -Action RemoveService -OfflineAdminRecovery -Apply`.
- Tệp thay đổi: `agent/quota.py`, `agent/runtime.py`, `agent/windows_service.py`, `install_child_agent.py`, `tests/test_child_installer.py`, `tests/test_f1.py`, `tests/test_study_time.py`, `tests/test_windows_agent.py`, `docs/DECISIONS.md`, `docs/PROGRESS.md`.
- Kiểm thử mới: 3 ca bộ đếm trong `test_f1.py` (chờ grant chậm, mở khóa sau khi khóa vì hết lease, giữ ngữ cảnh server báo hết), 4 ca bộ giám sát khay trong `test_windows_agent.py` (không hiện lúc đầu, khởi động lại khay treo, dừng sau 5 lần, chờ khi đổi phiên). Sửa 2 ca cũ dùng hạn chờ 3 giây.
- Toàn bộ pytest: **285 passed, 1 failed** trong 286,80 giây; ca lỗi là `test_real_enrollment_pin_policy_wss_command_and_event` (hết thời gian WebSocket đã ghi nhận là không ổn định), chạy riêng đạt 3/3. Lượt chạy trước đó có `test_transport_localhost_happy_eyeballs_and_pin_enforcement` hết thời gian một lần, chạy riêng đạt 3/3.

## Tiện ích trình duyệt đóng ngay tab của trang vừa bị chặn (13/12/2026)

- `Agent.browser_update` trả `blocked` cho tab đang mở khi bộ lọc website chặn tên miền đó, kể cả khi không bật giờ học ([D73](DECISIONS.md#tiện-ích-trình-duyệt-đóng-ngay-tab-của-trang-vừa-bị-chặn-2026-12-13)). Service đặt `web_filter_active` khi listener DNS chạy. Tiện ích 1.1.0 chuyển tab sang `blocked.html?kind=site` với tên trang và lý do; trang chặn giờ học giữ nguyên nội dung cũ. Trình cài gọi tên mới "Tiện ích trình duyệt" và nói rõ cài trong tài khoản của trẻ.
- Tệp thay đổi: `agent/runtime.py`, `agent/windows_service.py`, `agent/study_extension/{study.js,blocked.html,blocked.js,manifest.json}`, `install_child_agent.py`, `tests/test_extension_block.py`, `docs/DECISIONS.md`, `docs/PROGRESS.md`.
- Kiểm thử: 6 ca mới trong [`test_extension_block.py`](../tests/test_extension_block.py) và các ca giờ học cũ đạt. Toàn bộ pytest sau cả hai phần: **280 passed, 1 failed**: `test_real_enrollment_pin_policy_wss_command_and_event` hết thời gian bắt tay WebSocket không ổn định, lỗi cả trên `main` chưa sửa (1/5 lần chạy riêng), chạy riêng trên nhánh này đạt 5/5. Edge 159 headless với hồ sơ tạm, tiện ích giải nén thật và `StudySignalServer` thật (hàm cập nhật giả lập Agent): tab `https://example.com` được báo tên miền khi còn cho phép, chuyển sang trang chặn **0,8 giây** sau khi chặn, hiện đúng tên trang và lý do.
- Nghiệm thu VM Hyper-V OGK-Child-A (13/12/2026): cài bằng launcher của nhánh này (Về checkpoint `clean-ready` → `CaiDat-MayCon.cmd`, bật lọc website), cài tiện ích trong Edge của `ogk.child` theo hướng dẫn ở khay; phụ huynh chặn wikipedia.org trên dashboard thì tab đang mở tự chuyển sang trang chặn mà trẻ không cần tải lại (người dùng xác nhận). Chưa đo số giây cụ thể trên VM.
- Cùng nhánh: khay của trẻ có thẻ "Tiện ích trình duyệt" (`browser_extension` trong trạng thái Agent gửi khay: cần cài khi lọc web chạy, đã thấy tín hiệu hợp lệ hay chưa) và cửa sổ hướng dẫn cài; Edge 159 bỏ qua `edge://extensions` truyền qua dòng lệnh nên hướng dẫn dùng nút chép địa chỉ. Thông báo quyền riêng tư thêm câu về tiện ích. Trung tâm điều khiển hiện mật khẩu `demo.parent` và nút "Đặt lại" (D74, `server/seed/reset.py`); cửa sổ cao 590 px thay vì 560. Ảnh chụp cửa sổ launcher và khay xem trước xác nhận bố cục.
- Kiểm thử thêm: `test_parent_password.py` (đặt lại đổi mật khẩu, đăng xuất phiên đang mở, xóa khóa; báo thiếu tài khoản; đọc mật khẩu từ nhật ký; chọn CSDL như `run_app.ps1`; nút launcher chạy lệnh thật) và ca trạng thái tiện ích trong `test_extension_block.py`.

## Dọn thư mục và gộp launcher (13/12/2026)

- Gộp các lệnh chạy, cài và kiểm thử vào `run_app.bat`. Chuyển phần xử lý ngắt kết nối Windows của `serve_quiet.py` vào `server/app/serve.py`. Bỏ 5 tệp khởi chạy trùng chức năng và 9 kết quả kiểm thử cũ. Các liên kết lịch sử trỏ về commit `8d2e435`. Vẫn giữ kết quả DNS từng miền, phép đo thời gian sau sửa và dữ liệu chuẩn bị VM.
- `run_app.ps1`, `run_lan_server.py` và `start_openguardkids.py` hỗ trợ thư mục `data/` và đường dẫn cũ. Đã kiểm tra SHA-256 khi chuyển 13 tệp cục bộ. Trên bản sao tạm, đăng nhập HTTPS bằng hồ sơ mẫu với cả hai cách bố trí, xác nhận hồ sơ và pin giữ nguyên, thử từ chối hai bộ dữ liệu trùng nhau. Tailscale trên máy chủ trả HTTP 200, tạo mã và xuất bộ cài thành công.
- Pytest đạt **268/268 trong 286,48 giây**. Khi launcher được sửa giữa lượt chạy, cmd báo lỗi sau khi pytest kết thúc. Đã kiểm tra lại bản batch cuối trong thư mục tạm có dấu tiếng Việt, tạo môi trường mới và chạy 28/28 ca installer. Kiểm tra riêng đầu ra lỗi trống và mã thoát đúng cho chạy thử, thu thập đủ 268 ca và bộ lọc không khớp ca nào.
- Nghiệm thu máy Windows thứ hai và điện thoại vẫn theo [kế hoạch](IMPLEMENTATION_PLAN.md). Xem [hướng dẫn mới](../README.md).

## Kiểm tra toàn dự án và hướng dẫn hai máy (13/12/2026)

- Đồng bộ main đến `4fa5f9d`, gộp hai phần nhật ký. Đối chiếu [đề bài Word](requirements/DoAn_UD_QL_SD_PC_TreEm.docx) với [ma trận yêu cầu](REQUIREMENTS_MATRIX.md).
- Windows x64, Python 3.14.3, uv 0.11.2. Lần đầu đạt 259/260 ca. `hyperv_lab.py` đã ghi lỗi vào tệp kết quả nhưng thiếu lỗi trong transcript khi không có Get-VM. Đã sửa và tăng yêu cầu kiểm tra tên VM lẫn nguyên nhân trong `tests/test_hyperv_lab.py`.
- `agent/ipc.py`, `agent/tray.py`, `agent/windows_service.py`, `tests/test_windows_agent.py` xử lý tình huống đăng nhập lần đầu ở mục 12/12. Mô phỏng Explorer chậm và mất tín hiệu đã đạt. Chưa tái kiểm trên VM.
- `run_lan_server.py`, `start_openguardkids.py`, `run_app.ps1`, `tests/test_child_installer.py` bổ sung chọn IP Tailscale, kiểm tra địa chỉ lắng nghe, đọc log ngay khi bật server và giữ nguyên tiến trình khác khi cổng bận. Trong thư mục tạm với môi trường mới từ uv.lock, dùng IP Tailscale thật của chính máy chủ và cổng trống. Trang chủ trả 200, loopback không nhận kết nối trên cổng đó, đăng nhập thành công, có hai hồ sơ mẫu, tạo được mã 8 ký tự, gói Agent xác thực TLS và pin, ZIP không có khóa riêng hay SQLite. Kiểm tra riêng nút Tk trên giao diện ẩn cũng lấy đúng IP.
- Chạy `uv run --locked --no-sync python -m pytest -q` kèm xuất XML, **267 đạt, 0 lỗi, 0 bỏ qua trong 288,40 giây**. Có 60 cảnh báo xuất thuộc tính XML xunit2. Chạy lại nhóm DNS với `-o junit_family=legacy` đạt 60/60, đủ thuộc tính, hết cảnh báo. `node --check` đạt cho dashboard và tiện ích giờ học.
- Cập nhật [README](../README.md), [Tailscale](TAILSCALE.md), lệnh uv, các tài liệu vận hành và theo dõi. Còn thiếu Hyper-V trên máy này, máy Windows thứ hai và điện thoại ngoài mạng. Xem [bước tiếp theo](IMPLEMENTATION_PLAN.md).

## Ngắt kết nối tới trang vừa bị chặn (12/12/2026)

- Mới [`agent/connection_cutter.py`](../agent/connection_cutter.py) ([D68](DECISIONS.md#chặn-website-đang-mở-mà-không-cần-mở-lại-trình-duyệt-2026-12-12)): `ConnectionCutter` nhận địa chỉ từ DNS proxy, đánh giá lại tên miền mỗi giây bằng `Agent.domain_decision` (chỉ đọc hạn mức) và đóng kết nối của phiên trẻ tới trang vừa bị chặn trong 90 giây. `DNSProxy` có tham số `resolved`; khi bật, không trả AAAA cho tên miền đang lọc. Service tạo cutter cùng listener DNS và bật/gỡ quy tắc tường lửa chặn QUIC; `Install-WindowsAgent.ps1 -Action RemoveService` xóa quy tắc còn sót.
- Tệp thay đổi: `agent/connection_cutter.py`, `agent/dns_proxy.py`, `agent/runtime.py`, `agent/windows_service.py`, `scripts/Install-WindowsAgent.ps1`, `tests/test_connection_cutter.py`, `docs/DECISIONS.md`, `docs/PROGRESS.md`.
- Kiểm thử: 10 ca mới trong [`test_connection_cutter.py`](../tests/test_connection_cutter.py) (bảng kết nối, lệnh đóng và tường lửa giả lập; thứ tự byte của `MIB_TCPROW`; proxy trả IPv4 và giữ lại AAAA; Agent đóng kết nối wikipedia khi phụ huynh chặn) đạt. Toàn bộ pytest: **260 passed** (289 giây).
- Nghiệm thu VM Hyper-V OGK-Child-A (Windows 11 Pro, 12/12/2026): Service LocalSystem đổi DNS card sang `127.0.0.1` và tạo quy tắc QUIC khi `ogk.child` đăng nhập; phụ huynh chặn wikipedia.org trên dashboard ("Lưu bộ lọc") thì tab Edge đang mở ngừng tải mà không cần mở lại trình duyệt; "Ngưng chặn" cho vào lại (người dùng xác nhận). Chưa đo số giây cụ thể; chưa thử YouTube/QUIC.
- Phát hiện khi nghiệm thu (có từ trước, chưa sửa): lần đăng nhập ĐẦU TIÊN của tài khoản trẻ, Tray chậm hơn `TRAY_START_TIMEOUT` 10 giây nên Service tự dừng ("tray is unavailable") và cần quản trị viên khởi động lại.

## Kết nối qua Tailscale

- Hoàn tác các tệp thử nghiệm triển khai VPS. Tailscale đã được cài trên máy Windows chạy checkout Bright. Launcher thêm tùy chọn `--bind-ip`, và gói cài Agent tiếp tục có origin, CA lab và SPKI pin tương ứng.
- Kiểm thử installer, HTTPS và ghép đôi qua HTTPS/WSS đạt 20 ca. Máy chủ đã kết nối Tailscale và dashboard trả HTTP 200 qua IP VPN thực tế. Kiểm tra CA, hostname và SPKI pin của Agent đều đạt. Gói ZIP máy trẻ đã được xác minh. Còn cần thử từ điện thoại 4G/5G và ghép đôi máy Windows thử nghiệm ngoài máy chủ.
- README tách cài đặt lần đầu trên hai máy và cách dùng lại sau khi ghép đôi. Dọn thư mục installer sinh tự động sau khi đối chiếu với gói ZIP. Đã kiểm tra 16 liên kết/mục nội bộ, chạy lại 3 ca TLS/ghép đôi và xác nhận dashboard Tailscale vẫn phản hồi sau khi dọn.

## Lọc website tự động trên Máy Con (27/11/2026)

- Trình cài Máy Con có ô **Bật lọc website** (mặc định tắt) và hai nút **Bật/Tắt lọc website (tự động)** trong Nâng cao. Trình cài tự nhận card mạng có default route ưu tiên nhất, bỏ qua VPN/máy ảo, và lấy DNS hiện tại làm upstream; thanh trạng thái hiện `Lọc website: tắt / chờ trẻ đăng nhập / ĐANG BẬT`. Lệnh mới: `web-filter --enable|--disable|--status [--apply]`, `install --web-filter`.
- `Set-F2LabNetwork.ps1` thêm `-Action Auto|AutoOff` và `-AllowAdditionalAdapters`; `-SkipRestart` áp dụng cho Enable. Windows Service đọc `dns_auto`, mở listener DNS, chuyển DNS card sang Agent khi Tray sẵn sàng và khôi phục khi dừng ([D67](DECISIONS.md#lọc-website-tự-động-trên-máy-con-2026-11-27)). `UpdateTrust` giữ `dns_auto`. Upstream mặc định cũ `10.0.2.3` (DNS NAT VirtualBox) trong Nâng cao được thay bằng giá trị tự nhận.
- Tệp thay đổi: `install_child_agent.py`, `agent/windows_service.py`, `scripts/Set-F2LabNetwork.ps1`, `scripts/Install-WindowsAgent.ps1`, `tests/test_child_installer.py`, `tests/test_windows_agent.py`, `docs/F2_FILTERING.md`, `docs/DECISIONS.md`, `docs/PROGRESS.md`, `README.md`.
- Kiểm thử: 4 ca mới cho trình cài (sinh lệnh Auto/AutoOff, chọn card/upstream, đọc trạng thái, phân tích cú pháp và dry-run PowerShell) và 1 ca cho Service (kiểm tra `dns_auto`, tham số Enable) đạt. Hàm tự nhận chạy chỉ đọc trên máy phát triển chọn đúng `Wi-Fi` thay cho Radmin VPN và VirtualBox. Toàn bộ pytest chưa có kết quả tại thời điểm commit.
- Chưa nghiệm thu: Service thật đổi DNS khi trẻ đăng nhập, khôi phục khi đăng xuất/tắt máy, và chặn tên miền trong Chrome/Edge trên Windows. Khi chuyển phiên người dùng, Service vẫn dừng theo thiết kế Tray và cần quản trị viên khởi động lại.

## Tinh gọn tài liệu và kiểm thử dashboard (27/11/2026)

- Gộp phương pháp báo cáo và các mục nghiệm thu vào [API](API.md#cách-tổng-hợp-báo-cáo), [kế hoạch kiểm thử](TEST_PLAN.md#nghiệm-thu-dashboard) và [checklist Windows](TEST_PLAN.md#nghiệm-thu-trên-windows). Dọn hai tài liệu cũ và cập nhật liên kết.
- Hợp nhất năm ca kiểm tra HTML trùng lượt tải vào [nhóm kiểm thử dashboard](../tests/test_dashboard_shell.py). Một ca kiểm tra HTML của `/` và `/f1` giống nhau. Các kiểm tra điều khiển và trợ năng chạy trên bản HTML chung.
- Pytest thu thập **220 ca**. Cả **23 ca** liên quan đến dashboard, báo cáo và hạn mức Học tập đều đạt. Kiểm tra liên kết Markdown đã sửa và `git diff --check` đạt.
- Nghiệm thu Tray và thao tác hệ điều hành trên guest theo checklist Windows.

## Dọn tệp sinh tự động và chú thích mã (27/11/2026)

- Dọn 10 thư mục cache Python và pytest. Bỏ cú pháp chú thích ở 44 tệp mã, kiểm thử và cấu hình. Giữ chỉ thị thực thi và kiểm tra mã. Giấy phép Lucide vẫn đi cùng dashboard trong phần tử `template`.
- Toàn bộ **225 ca pytest** đều đạt trên bản kiểm thử. Đã đối chiếu cấu trúc mã Python, JavaScript, token PowerShell, các bản ghim và hàm băm dependency. Kiểm tra cú pháp JavaScript và `git diff --check` đạt.
- Nghiệm thu Agent thực tế trên Windows vẫn theo [checklist hiện có](TEST_PLAN.md#nghiệm-thu-trên-windows).

## Hồi quy hạn mức và đường khởi chạy Máy Con (26/11/2026)

- Sửa trường hợp hai thiết bị cùng hồ sơ. Khi server nhận lại hạn mức chưa dùng, Agent cho phép yêu cầu cấp lại theo ngày và phiên bản policy. Hạn mức nhóm có nhịp thử lại giới hạn.
- Mục Máy Con mở trình cài Windows Service và ghép đôi qua Tray. Launcher mô phỏng ghi rõ phạm vi và báo lệnh khóa thất bại. Mở cài đặt mô phỏng xác minh vai trò phụ huynh và quyền đối với thiết bị được ghép đôi.
- Kiểm thử `python -m pytest -q -o junit_family=xunit1` đạt **222 ca**, gồm năm ca hồi quy mới. Chrome headless xác minh ảnh Tổng quan phụ huynh và giao diện trẻ trùng `main` ở 1366×900 và 390×844 với cùng dữ liệu thử.
- Còn nghiệm thu Windows Service, WTS, DNS và độ trễ thực tế trên guest Windows. Xem [quy trình nghiệm thu](TEST_PLAN.md#nghiệm-thu-trên-windows).

## Cập nhật thời gian thực SSE cho Web phụ huynh (26/11/2026)

- Bổ sung hub thông báo nhẹ trong tiến trình [`LiveHub`](../server/app/live.py) gắn vào `app.state.live` và đánh thức khi thay đổi quota/usage, lệnh cộng giờ, tạm dừng, nhiệm vụ, yêu cầu, heartbeat, policy hoặc xóa hồ sơ.
- Bổ sung hai endpoint chỉ đọc [`GET /api/v1/reports/{child_id}/live`](../server/app/reports.py) và SSE [`GET /api/v1/reports/{child_id}/stream`](../server/app/reports.py) (`text/event-stream`), phát `event: snapshot` ngay khi trạng thái thay đổi (tối đa mỗi 1 giây theo mốc thời gian) và phát `unauthorized`/`close` nếu phiên hết hạn hoặc hồ sơ bị xóa.
- Cập nhật [`dashboard.js`](../dashboard/dashboard.js) và [`index.html`](../dashboard/index.html) để Web phụ huynh kết nối `EventSource` tự động (tạm đóng khi ẩn tab/ngoại tuyến/đổi hồ sơ, kết nối lại có backoff), cập nhật liên tục thẻ thời gian còn lại, vòng tiến trình, bảng số dư, trạng thái danh mục, thiết bị và biểu đồ tuần hiện tại trong khi giữ nguyên định dạng `HH:MM` theo `D54`.
- Tệp thay đổi: `server/app/live.py`, `server/app/main.py`, `server/app/quota.py`, `server/app/agent_control.py`, `server/app/resources.py`, `server/app/devices.py`, `server/app/privacy.py`, `server/app/reports.py`, `dashboard/dashboard.js`, `dashboard/index.html`, `tests/test_live_sse.py`, `docs/API.md`, `docs/PROGRESS.md`.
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
- Chrome với HTTPS thử nghiệm xác nhận lưu và tải lại hạn mức chung, hạn mức riêng bằng 0, khung giờ riêng và danh sách cổng trường. Bảng số dư và danh mục được kiểm tra trên cả hai chế độ màu ở 320, 390, 768, 1024 và 1440 CSS px. Nghiệm thu Agent xem [checklist Windows](TEST_PLAN.md#nghiệm-thu-trên-windows).

## Chế độ sáng tối và giao diện trẻ (25/11/2026)

- Dashboard dùng chế độ màu của hệ điều hành khi chưa có lựa chọn. Nút Chế độ tối lưu lựa chọn riêng trên trình duyệt và áp dụng cho đăng nhập, phụ huynh và trẻ.
- Child-view có thẻ số liệu và biểu đồ báo cáo, lịch theo ngày, nhật ký so sánh quy tắc trước và sau khi đổi, cùng các thẻ giải thích dữ liệu ghi nhận. Yêu cầu và phản hồi của ba mẹ có mục riêng, truy cập từ thao tác nhanh. Biểu mẫu báo chặn nhầm gửi qua API của hồ sơ trẻ như trước.
- Thay đổi ở [HTML](../dashboard/index.html), [JavaScript](../dashboard/dashboard.js) và [kiểm thử child-view](../tests/test_dashboard_ui6.py).
- Pytest đạt 46 ca hồi quy trên Bright. Kiểm tra cú pháp JavaScript và git diff --check đều đạt.
- Kiểm tra trên Chrome với FastAPI HTTPS và SQLite thử nghiệm. Đã thử chọn chế độ bằng bàn phím, tải lại, chuyển vai trò, gửi báo chặn nhầm, xem lịch sử và phản hồi, đọc lịch, báo cáo và nhật ký. Các mục trẻ được kiểm tra ở cả hai chế độ tại 320, 390, 768, 1024 và 1440 CSS px. Bước nghiệm thu Agent trên máy Windows theo [checklist](TEST_PLAN.md#nghiệm-thu-trên-windows).

## Thiết kế lại giao diện phụ huynh (25/11/2026)

- Ô Tổng quan giữ thông tin hồ sơ, ngày và trạng thái đồng bộ. Ba lối tắt trong ô được gỡ theo yêu cầu. Thanh điều hướng dùng nền xanh đậm, mỗi màn hình dùng màu nhấn riêng và trạng thái có nhãn đi kèm.
- Thời gian và Lịch tuần dùng bố cục hạn mức và chú giải ô lịch. Lọc website trình bày danh mục theo thẻ. Báo cáo tách thẻ số liệu, biểu đồ và bảng xếp hạng. Yêu cầu và nhiệm vụ được chia theo tiến độ. Hồ sơ tách thông tin khỏi mức kiểm soát. Nhật ký phân biệt loại thao tác và dữ liệu trước/sau. Bảo mật tách xác thực, thiết bị và thao tác xóa dữ liệu.
- Thay đổi ở [HTML](../dashboard/index.html), [JavaScript](../dashboard/dashboard.js) và [kiểm thử dashboard](../tests/test_dashboard_shell.py).
- Pytest đạt 46 ca trên Bright cho dashboard, báo cáo, hồ sơ và bảo mật. Cú pháp JavaScript và git diff --check đều đạt.
- Kiểm tra Chrome trên máy chủ HTTPS thử nghiệm với 12 màn hình ở 320, 390, 768, 1024 và 1440 CSS px. Đã thử lưu lịch, đặt lịch lọc website, xuất CSV, duyệt yêu cầu, giao và thưởng nhiệm vụ, sửa biệt danh, mở chi tiết nhật ký, gọi xác thực lại để thiết lập TOTP và chuyển sang chế độ xem của trẻ. Bước nghiệm thu Agent trên máy Windows tiếp tục theo [checklist](TEST_PLAN.md#nghiệm-thu-trên-windows).

## Nhóm ứng dụng và giao diện phụ huynh (25/11/2026)

- Màn hình Ứng dụng hiển thị Học tập và Giải trí với bộ lọc trạng thái và số quy tắc của từng nhóm. Phụ huynh có thể mở mục Quy tắc cũ để chỉnh quy tắc chưa gán nhóm hoặc dùng mã nhóm khác. Màn hình Tổng quan có lối tắt tới ứng dụng, lịch tuần và yêu cầu.
- Thay đổi nằm trong [HTML](../dashboard/index.html), [JavaScript](../dashboard/dashboard.js) và [kiểm thử UI-3](../tests/test_dashboard_ui3.py).
- Trên Chrome với FastAPI HTTPS và SQLite thử nghiệm, đã kiểm tra chọn nhóm bằng bàn phím, bộ lọc, tạo quy tắc, chuyển nhóm, focus sau khi lưu và kết quả sau khi tải lại. Hai màn hình không tràn ngang ở 320, 390, 768, 1024 và 1440 CSS px. Đã xem ảnh màn hình Ứng dụng ở 390 và 1440 px.
- Pytest đạt 67 ca hồi quy giao diện, hạn mức và chính sách trên bản kiểm thử. Chạy lại 18 ca dashboard trên Bright sau khi áp dụng, cả 18 đều đạt. Kiểm tra cú pháp JavaScript và git diff --check đều đạt.
- Bước tiếp theo trong kế hoạch dự án là nghiệm thu hạn mức với Agent đã ghép đôi trên Windows. [Kế hoạch nghiệm thu](TEST_PLAN.md#nghiệm-thu-trên-windows)

## Trình cài đặt và file `.bat` riêng cho máy trẻ (25/11/2026)

- Bổ sung [`install_child_agent.py`](../install_child_agent.py) và [`install_child_agent.bat`](https://github.com/Chymuoidiem/OpenGuardKids/blob/8d2e43514f12bf405b6dee1aee8fd7146e168e57/install_child_agent.bat) để hỗ trợ cài đặt và kiểm tra OpenGuard Kids Agent trên máy của trẻ (Windows 10/11 x64).
- Chương trình chỉ dùng thư viện chuẩn Python 3.11+ (cùng `tkinter` ở chế độ đồ họa, tự chuyển sang `--cli` khi không có giao diện): tự dò Python x64 cài cho mọi người dùng trong `Program Files`, `uv.exe`, tài khoản Windows Standard User, tính SPKI SHA-256 pin từ tệp chứng chỉ X.509 (RSA/ECDSA/PEM/DER), kiểm tra kết nối TLS + SPKI pin tới `/api/v1/auth/csrf`, xuất gói cài đặt sạch `export-bundle` (loại trừ `lab.key`, `demo-master.key`, `demo.sqlite3`), và bọc các script [`Install-WindowsAgent.ps1`](../scripts/Install-WindowsAgent.ps1), [`Test-WindowsAgentVm.ps1`](../scripts/Test-WindowsAgentVm.ps1), [`Set-F2LabNetwork.ps1`](../scripts/Set-F2LabNetwork.ps1) bằng PowerShell `-EncodedCommand` có xem trước và xác nhận trước khi `-Apply`.
- Tệp thay đổi: `install_child_agent.py`, `install_child_agent.bat`, `tests/test_child_installer.py`, `README.md`, `docs/WINDOWS_AGENT.md`, `docs/PROGRESS.md`.
- Kiểm thử: kiểm tra cú pháp/AST stdlib-only, trích xuất SPKI pin, kiểm tra tham số và PowerShell dry-run, kiểm tra TLS + SPKI pin với server thật, xuất gói sạch, chạy `.bat` từ gói không có `.venv`, và smoke test giao diện Tkinter. Việc chạy cài đặt `-Apply` và ghép đôi thực tế trên máy trẻ/VM tách biệt vẫn chờ kiểm thử trên guest Windows thật.

## Task UI-4 · Lọc website, báo cáo, yêu cầu và thưởng giờ (22/11/2026)

- Nâng cấp bốn màn hình phụ huynh trên API hiện hành. Lọc web lưu chính sách F2. Báo cáo dùng sổ quota F1 cho thời lượng, đếm truy vấn DNS theo tên miền và xuất CSV cho tuần đang xem. Duyệt yêu cầu và nhiệm vụ đọc kết quả giao dịch thưởng F1.
- API còn thiếu xin mở ứng dụng và tín hiệu trạng thái DNS Proxy trực tiếp. Xem [kế hoạch kiểm thử dashboard](TEST_PLAN.md#nghiệm-thu-dashboard).

## Task UI-3 · Tổng quan, thời gian, lịch tuần và ứng dụng (22/11/2026)

- Nâng cấp ba màn hình phụ huynh từ design system UI-2. Tổng quan đọc dữ liệu thật theo hồ sơ. Thời gian có quota, giờ thưởng và lịch 7×48. Ứng dụng có quản lý allowlist/blocklist, quy tắc theo tên tệp hoặc SHA-256, quota học tập và trò chơi.
- Lưu qua API policy hiện có với CSRF, ETag và khóa idempotency. Trạng thái Agent dựa trên dữ liệu máy chủ. Backend, Agent và cơ chế điều phối F1 giữ nguyên.
- Playwright đạt các luồng dashboard, quyền child-view, ghi policy, lỗi validation, trạng thái tải/lỗi, tranh chấp phiên bản và retry. Ba màn hình đạt kiểm tra responsive ở năm kích thước từ 320 đến 1440 px. Pytest trên Bright đạt **35 ca liên quan** và **5 ca trong lượt smoke riêng**. **Hồi quy F1 đạt 30/30 ca trong 274,54 giây**.
- Phạm vi tiếp theo là UI-4. Nghiệm thu Windows Agent trên thiết bị thật theo checklist hiện có. [Checklist Windows](TEST_PLAN.md#nghiệm-thu-trên-windows)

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

**159 PASS / 0 FAIL / 0 ERROR / 0 SKIPPED**, 240,29 giây — `python -B -m pytest -q -p no:cacheprovider -o faulthandler_timeout=300 -rA --junitxml=docs/evidence/task6-regression.xml`. [JUnit](https://github.com/Chymuoidiem/OpenGuardKids/blob/8d2e43514f12bf405b6dee1aee8fd7146e168e57/docs/evidence/task6-regression.xml). Gồm 142 test cũ + 17 test mới trong [`tests/test_task6.py`](../tests/test_task6.py). Bộ DNS chính **50/50** (37/37 cho phép, 13/13 chặn, 0/20 dương tính giả giáo dục), bổ sung **10/10**.

### Windows E2E và M1–M6

**BLOCKED.** Máy làm việc không có VirtualBox; VM `OGK-F1-A/B` của phiên trước không có trên máy này (không xóa/sửa VM). Danh sách hợp nhất các bài cần Windows thật, kể cả bài mới W-T6-01…06: [kế hoạch nghiệm thu Windows](TEST_PLAN.md#nghiệm-thu-trên-windows). Công cụ M4 mới `scripts/benchmark_m4.py` ghi mẫu thô (≥ 30) cho DNS p50/p95, CPU/RAM, độ trễ policy và lệnh; chưa có số đo thật. M1/M3/M5/M6 có quy trình trong checklist; chưa có capture hay số liệu. Không tạo số liệu hay ảnh minh chứng.

### Triển khai

README bổ sung cấu trúc, tài khoản demo, chạy server cho VM, cài/ghép đôi/Tray/DNS lab, gỡ và khôi phục mạng, sao lưu/khôi phục, xử lý sự cố. Chưa đo thời gian cài trên Windows sạch nên **chưa khẳng định** mục tiêu 15 phút.

### Tệp thay đổi

Mã: `server/app/{config,main,privacy,quota,resources}.py`, `agent/{activity_windows,dns_proxy,filter_policy,notices,quota,runtime,storage}.py`, `dashboard/` (chuyển từ `server/app/f1.html`, `dashboard.js`), `scripts/Install-WindowsAgent.ps1`, `scripts/benchmark_m4.py`, `agent/requirements.txt`, `server/requirements.txt`, `.env.example`, `tests/test_task6.py`. Tài liệu: README, PROGRESS, REQUIREMENTS_MATRIX, PRIVACY, THREATMODEL, DECISIONS, WINDOWS_AGENT, AI_USAGE (mới), TEST_PLAN (mới), WINDOWS_E2E_CHECKLIST (mới), PRIVACY_CHILD, IMPLEMENTATION_PLAN, `demo/demo_checklist.md` (mới).

### Bước tiếp theo

Chuẩn bị một máy có hypervisor và hai guest Windows cài xong, rồi chạy [kế hoạch nghiệm thu Windows](TEST_PLAN.md#nghiệm-thu-trên-windows) theo thứ tự: W-T5-01 → W-F1-01/06 → W-T5-02/03 (≥ 30 mẫu) → F2 → hai VM → gỡ cài đặt → M1–M6. Nhóm bổ sung thông tin công cụ AI các phiên trước vào AI_USAGE.md. Chưa viết báo cáo chính, phụ lục PDF hay video.

## Task 5 — F3, F4 và F5 (2026-11-13)

Đã tích hợp vào Bright từ bản chụp giữ nguyên thay đổi chưa commit. Mã, script và test đã đối chiếu SHA-256 với bản chạy regression. Giữ nguyên DOCX gốc và bằng chứng Task 1–4.

- **F3.** Báo cáo ngày/tuần và CSV BOM UTF-8 từ cùng nguồn ledger F1, cộng dồn thời gian hai máy, đối chiếu duration app theo grant đã chốt, đếm DNS và lượt chặn riêng. Dashboard và màn hình trẻ dùng API thật. Event vẫn đúng bảy trường/chín loại. Agent phát thêm DNS query ở đường xử lý DNS hiện có, chỉ lưu tên miền theo PSL. Retention định kỳ trên server/local. Xóa toàn bộ hồ sơ yêu cầu xác thực lại, có tombstone và theo dõi ACK từng máy. [Phương pháp báo cáo](API.md#cách-tổng-hợp-báo-cáo)
- **F4.** Dùng ghép đôi, policy HMAC, heartbeat/WSS và pause 2 giờ hiện có. Dashboard có trạng thái thiết bị, phiên bản và lệnh khẩn. Cộng giờ ghi entitlement một lần, trạng thái applied chờ ACK. Child-view gửi yêu cầu và xem phản hồi. Audit lưu giá trị cũ/mới và mã hóa IP. Gỡ có xác thực parent, thu hồi, audit, dừng SCM và phục hồi DNS/DoH được quản lý. Proxy/CA cấu hình thủ công trong lab cần hoàn nguyên thủ công trước khi xác nhận. Installer hiện không tạo firewall rule.
- **F5.** Giữ cơ chế Argon2id, session, CSRF, TLS/SPKI, AES-GCM, DPAPI và phân quyền của backend. Bổ sung QR TOTP sinh nội bộ, luồng UI và rate limit IP cho xác thực lại/OTP setup. [Quyền riêng tư](PRIVACY.md) · [Bản dành cho trẻ](PRIVACY_CHILD.md) · [STRIDE và ASVS](THREATMODEL.md)

**Regression cuối 142 PASS / 0 FAIL / 0 ERROR / 0 SKIPPED**, 248,65 giây, gồm 6 bài Task 5. DNS chính **50/50**, bổ sung **10/10**. Một lần trước đó timeout bắt tay WSS trong lúc chạy Chrome song song. Ca riêng và hai lần regression sau đều đạt. Migration `0004` qua upgrade/check/downgrade/upgrade/check trên SQLite sạch. Đã kiểm tra JavaScript/PowerShell, dependency lock và `git diff --check`. [JUnit](https://github.com/Chymuoidiem/OpenGuardKids/blob/8d2e43514f12bf405b6dee1aee8fd7146e168e57/docs/evidence/task5-regression.xml)

Chrome với API và SQLite thật xác minh đăng nhập, tạo hồ sơ, CSV, mã ghép đôi, QR TOTP, child-view gửi yêu cầu, phụ huynh duyệt và cộng 900 giây, xóa có xác thực lại và hiển thị một thiết bị offline đang chờ. Parent/child đều vừa chiều rộng 390 px. Chrome dùng cầu nối HTTP chỉ trên localhost cho CA tạm. Kết nối từ cầu nối đến backend xác minh CA/hostname. HTTPS/WSS và pinning của agent được kiểm thử riêng trong pytest.

**Windows E2E BLOCKED.** W-T5-01…06 và các ca F1/F2 trước đây vẫn chờ hai VM. Chưa có phép đo thực dashboard → agent cho policy ≤60 giây/lệnh <5 giây, WTS, ACL/LocalSystem, gỡ và hoàn nguyên mạng trong guest, hoặc xóa hai VM. Backup/restore theo runbook quyền riêng tư chưa diễn tập. Mã và regression sẵn sàng cho bước tiếp theo khi được yêu cầu. [Ma trận yêu cầu](REQUIREMENTS_MATRIX.md) · [Danh sách bài Windows](TEST_PLAN.md#nghiệm-thu-trên-windows)

## F2 IMPLEMENTATION COMPLETE – WINDOWS E2E BLOCKED (2026-11-13)

Đã tích hợp lọc ứng dụng theo SHA-256 hoặc basename, phân nhóm học tập/trò chơi, giới hạn theo SID và phiên console, kiểm tra tiến trình quan trọng, thông báo Tray và event F3. DNS UDP/TCP có chuẩn hóa theo nhãn, cache/TTL, timeout, phân loại sáu nhóm và ngoại lệ ưu tiên cho trường học và dịch vụ khẩn cấp. DNS SafeSearch hỗ trợ Google, Bing, YouTube theo hostname đã cấu hình. DoH có endpoint list, canary và cấu hình Chrome/Edge. Script lab quản lý DNS adapter và phục hồi khi gỡ. Proxy HTTPS lab kiểm thử CONNECT và lọc /allowed, /blocked trên một origin được chỉ định.

Dashboard cập nhật bằng cùng policy API, ETag, MAC, heartbeat, audit và cache hiện có. Yêu cầu báo chặn nhầm và phản hồi dùng bảng nghiệp vụ riêng. F1 tiếp tục cấp và đối soát quota qua ledger cũ. Quyết định DNS theo lịch/số dư tại thời điểm truy vấn; cache trình duyệt và kết nối đang mở có thể tiếp tục.

Regression toàn kho trên snapshot Bright dùng để phát triển và kiểm tra **136 PASS / 0 FAIL / 0 ERROR / 0 SKIPPED**, 349,57 giây, gồm 80 F2, 30 F1 và 26 test còn lại. Các file F2 được đối chiếu SHA-256 sau khi chép vào Bright. [JUnit](https://github.com/Chymuoidiem/OpenGuardKids/blob/8d2e43514f12bf405b6dee1aee8fd7146e168e57/docs/evidence/f2-regression-final.xml)

Bộ 50 chính đạt **50/50**, gồm 37/37 ca cho phép và 13/13 ca chặn. Dương tính giả giáo dục **0/20**. Bộ bổ sung đạt **10/10**, gồm năm DoH và năm domain mô phỏng. Các ca thực sự gửi DNS qua loopback đến resolver thử nghiệm, với danh mục 226 mục được lưu riêng. [Kết quả từng ca](evidence/f2-domain-results.csv) · [Danh mục](../agent/domain_catalog.csv)

Đã kiểm tra khóa dependency, tương thích package, cú pháp JavaScript/PowerShell và git diff. Windows E2E **BLOCKED** vì chưa có guest ổn định. Notepad thật đổi tên, SCM/Tray, SafeSearch/Secure DNS trong browser, 8.8.8.8 từ Standard User, rollback DNS và cấu hình HTTPS/CA trên guest đều chờ nghiệm thu. [Hướng dẫn và checklist Windows](TEST_PLAN.md#nghiệm-thu-lọc-web)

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

**56 PASS / 0 FAIL / 0 ERROR / 0 SKIPPED**, 337,70 giây; gồm **30 test F1 + 26 test hiện có**. JUnit của lần chạy cuối: [all-bright-final.xml](https://github.com/Chymuoidiem/OpenGuardKids/blob/8d2e43514f12bf405b6dee1aee8fd7146e168e57/docs/evidence/all-bright-final.xml); [tóm tắt máy đọc được](https://github.com/Chymuoidiem/OpenGuardKids/blob/8d2e43514f12bf405b6dee1aee8fd7146e168e57/docs/evidence/f1-test-summary.json). Không cộng các lần chạy lại vào tổng 56. Đã xác minh lại JUnit còn nguyên và 20 file F1 khớp Bright sau yêu cầu tiếp tục; không sửa code sau lần chạy này, nên giữ kết quả hợp lệ, không lặp lại bài một giờ giả lập hoặc probe180s. [SHA-256 mã/test/dependency](https://github.com/Chymuoidiem/OpenGuardKids/blob/8d2e43514f12bf405b6dee1aee8fd7146e168e57/docs/evidence/f1-source-sha256.json) ghi trạng thái bàn giao.

Lệnh: `python -B -m pytest -q -p no:cacheprovider -o faulthandler_timeout=300 --durations=6 --junitxml=<output>/all-bright-final.xml`, chạy trực tiếp tại Bright bằng môi trường `.venv` đã khóa dependency. Trước đó chạy riêng toàn F1 29/29 sau sửa Win32, rồi 9/9 bài chịu ảnh hưởng bởi bản sửa jitter; lần toàn repository cuối bao gồm cả test jitter mới, tổng F1 30/30.

Kiểm tra cuối bổ sung: `uv lock --check --offline` đạt (42 packages resolved), `uv pip check` đạt (40 packages tương thích), 12 module server/F1/Service/Tray import thành công; không khởi động Service. `git diff --check` đạt.

Migration riêng: **1 PASS**, 0,43 giây, trên database mới; upgrade head, alembic check, WAL/FK/schema event, downgrade base, upgrade head, check lại. Bài này cũng nằm trong tổng 56. [JUnit migration](https://github.com/Chymuoidiem/OpenGuardKids/blob/8d2e43514f12bf405b6dee1aee8fd7146e168e57/docs/evidence/migration-bright-final.xml).

Coverage thực tế: transaction với independent SQLite connections, concurrency/double spending, nhiều pool, reward approval concurrent, idempotency/conflicting retry, mất response/ACK, crash/reboot ví, hai ví offline, reconnect, midnight/weekday/weekend, rollback clock, 72h freshness, grace/10–5–1, idle/lock/sleep, group-only dispatch, network bị treo không chặn counter, HTTPS agent↔server thật. Những ca crash/reboot/sleep/72h/RTC này dùng harness/fake clock, **không phải reboot/sleep/đổi RTC Windows thật**.

### Đo thời gian và kiểm tra Windows đã chạy

- Windows 11 build 26300 / Python 3.14.3: DPAPI current-user, named pipe Win32; đọc SID/session/executable của **chính tiến trình test**, GetTickCount64 và QueryUnbiasedInterruptTimePrecise thật; TLS/WSS pinning, transport, migration SQLite thật.
- Phép đo QPC 180 giây với activity giả, counter thread/DPAPI/SQLite/pinned HTTPS thật: lần trước sửa dispatch **181,719496s**, warning **121,217625s** ([dữ liệu trước sửa](https://github.com/Chymuoidiem/OpenGuardKids/blob/8d2e43514f12bf405b6dee1aee8fd7146e168e57/docs/evidence/f1-realtime-180.json)); sau sửa dispatch **180,020375s**, warning **120,037149s**, C=180/R=0/A=0 ([dữ liệu sau sửa](evidence/f1-realtime-180-v2.json)). **Không gọi LockWorkStation**, không chứng minh thời điểm WTS locked hoặc SLA khóa Windows. Script tái lập: [measure_f1_counter.py](../scripts/measure_f1_counter.py), chỉ loopback lab có grant mới; giữ ví để đối soát kể cả khi probe lỗi.
- Bài một giờ: 14.400 khoảng 0,25 giây, 14.401 điểm đầu/cuối, foreground đổi liên tục, DPAPI/SQLite thật nhưng **đồng hồ giả lập**; common sai khác ≤1 giây theo quantum và có ba eye reminder. Không tuyên bố đạt ±30 giây/giờ trên Windows thực.
- Chrome `/f1` qua HTTPS/database tạm thật: login, lưu quota/group, cấp offline180, đủ 336 checkbox, preset và copy thứ Hai sang Chủ nhật, đọc lại policy từ API; task tạo trên UI→submit bằng device API→parent approve có đúng reward900; pause TTL7200 và hủy. Viewport390 không tràn body (scrollWidth390), lịch/bảng cuộn nội bộ. Console chỉ có 401 trước đăng nhập, không lỗi JavaScript. DB integrity=ok/FK không vi phạm. Hồ sơ hoàn toàn giả; không sao chép token, CA/key hoặc DB lab vào repository.

### Giới hạn và điều kiện chuyển bước

Không còn test tự động thất bại hoặc lỗi F1 đã biết chưa sửa trong các đường kiểm thử trên. **Chưa nghiệm thu F1 Windows E2E**: chưa cài/chạy SCM LocalSystem + Tray Standard User trong VM, chưa quan sát khóa phiên180s hoặc SLA≤5s, chưa kill game lab, chưa chạy hai VM offline/reboot, chưa đo một giờ Windows thật, sleep/hibernate/lock-unlock/RTC rollback/72h thật, ACL/DPAPI LocalSystem hoặc UI Tray task/pause/eye nhiều chu kỳ. Các ca bắt buộc còn lại W-F1-01…07 ở [runbook](TEST_PLAN.md#nghiệm-thu-trên-windows).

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

Regression tại Bright đạt **56 PASS / 0 FAIL / 0 SKIPPED** trong 191,35 giây. Mã trong manifest vẫn khớp. Script QA `observe_f1_vm.py` đã qua kiểm tra timestamp/đọc idle trên host. Chưa có phép đo khóa WTS, 1 giờ active hay kết quả SCM/Tray trên guest. [JUnit](https://github.com/Chymuoidiem/OpenGuardKids/blob/8d2e43514f12bf405b6dee1aee8fd7146e168e57/docs/evidence/f1-vm-preflight-regression.xml), [trạng thái môi trường](evidence/f1-vm-preflight.json).

## Khôi phục nghiệm thu VM F1 (2026-11-13, 21:07 UTC+7)

A dừng ở 42% sau reboot và B dừng ở 23%. Đĩa không có lần ghi mới trong hơn bốn giờ. Log VirtualBox ghi `NEM ... Snail execution mode` và `VBoxIsoMaker does not support async I/O`. Log Panther A dừng sau các bản ghi đăng ký ứng dụng hệ thống. Chưa xác định nguyên nhân gốc. Sau reset A và reboot từ hộp thoại của Setup, cùng lỗi `The computer restarted unexpectedly or encountered an unexpected error` xuất hiện.

Đã tắt A bằng `shutdown /s /t 0` từ console guest và giữ đĩa cũ trong snapshot `stalled-unattended-preserved`. Lần cài tiếp theo dùng ISO Microsoft gốc, chỉ gắn đĩa mới `OGK-F1-A-manual.vdi` 80 GiB và tạm ngắt NIC ảo A. Đã qua kiểm tra phần cứng, chọn đĩa chưa phân vùng duy nhất và bắt đầu cài thủ công. B giữ nguyên cấu hình và đĩa. SHA-256 ISO khớp bản đã ghi, kích thước 8.225.329.152 byte. Backend host loopback vẫn HTTP 200.

**E2E BLOCKED** trong lúc chờ Windows guest sử dụng được. Chưa có SCM/Tray, log WTS, sai số khóa thực hay bài một giờ. 48 hash mã/test còn khớp và giữ kết quả regression 56 PASS / 0 FAIL / 0 SKIPPED. [Bằng chứng khôi phục](evidence/f1-vm-recovery.json), [các bước nghiệm thu](TEST_PLAN.md#nghiệm-thu-trên-windows).

## Cập nhật mức kiểm soát và báo cáo (2026-11-22)

Đã cập nhật dashboard, API sửa hồ sơ/chính sách và báo cáo, cùng logic lọc ứng dụng/DNS của Agent. Ba danh mục nhạy cảm có dữ liệu thử bằng tên miền dành riêng. Đã kiểm tra API, chữ ký chính sách, luồng dashboard và bố cục báo cáo trong Chrome với dữ liệu giả. Tiếp tục nghiệm thu trên Windows guest với Agent cùng bản. [Kiểm thử giao diện](TEST_PLAN.md#nghiệm-thu-dashboard) · [Quyết định](DECISIONS.md#mức-kiểm-soát-và-báo-cáo-2026-11-22)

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

Thêm tiện ích Chrome và Edge, kiểm tra tín hiệu tab bằng PID và tài khoản của cửa sổ tiền cảnh, dùng chung pool học riêng với ứng dụng học được duyệt. Khi mất tín hiệu hoặc đổi tab, Agent quay về hạn mức chung. Dashboard phân biệt thời lượng học riêng và đồng hồ hạn mức chung. [Cài tiện ích](../README.md) · [Quyết định D59](DECISIONS.md#bố-cục-danh-mục-website-2026-11-23)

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

Tích hợp trình khởi chạy LAN, tham số PowerShell, tài liệu và kiểm thử từ nhánh Adding-Lan-Conection-Suport vào bản có giao diện trẻ 7485280. Chế độ LAN hỗ trợ HTTPS IPv4/IPv6, gói cài đặt cho máy trẻ cùng SPKI pin, cơ sở dữ liệu và mật khẩu demo riêng. [Hướng dẫn LAN](../README.md)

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

## Sửa lỗi rà soát PR #12, #13 và bộ lọc YouTube (2026-12-15)

- Bộ lọc web — Câu trả lời SafeSearch (YouTube → restrict.youtube.com) nay báo địa chỉ IPv4 cho bộ cắt kết nối và không trả IPv6 khi bộ lọc chạy. Khi giờ giải trí hết, tab YouTube đang mở bị ngắt như các trang có giờ khác. `agent/dns_proxy.py`.
- Server — Vòng dọn dữ liệu 90 ngày ghi log mọi lỗi và tiếp tục chạy; trước đây lỗi khác `OperationalError` làm dừng vòng dọn tới khi khởi động lại. `server/app/main.py`.
- Trung tâm điều khiển (PR #12) — Nhật ký không còn in mật khẩu LAN. Dòng mật khẩu che mặc định và chỉ hiện mật khẩu của đúng server (LAN/VM hoặc localhost). Đặt lại mật khẩu từ chối khi dữ liệu nằm ở cả thư mục gốc và `data/`, giống `run_app.ps1`. `start_openguardkids.py`.
- Khay hệ thống (PR #12) — Trạng thái "đã kết nối" của tiện ích trình duyệt hết hạn sau 60 giây không có tín hiệu. `agent/runtime.py`.
- Bộ đếm (PR #13) — `sync_quota()` kết nối lại trước heartbeat cũng khởi động lại thời gian chờ cấp quota 12 giây. `agent/runtime.py`.
- Service (PR #13) — Khi Tray gắn vào phiên, service đọc trạng thái khóa thật qua `WTSQuerySessionInformationW(WTSSessionInfoEx)`. Sự kiện khóa/mở khóa đến trước vẫn được ưu tiên. `agent/windows_service.py`, `agent/runtime.py`.
- Không sửa: PR #13 "DNS/QUIC giữ lại khi đổi sang tài khoản phụ huynh". Trong phiên khác tài khoản trẻ, agent không có Tray nên DNS chỉ chuyển tiếp, không lọc. Chỉ quy tắc tường lửa chặn QUIC còn lại, trình duyệt dùng TCP.

Kiểm thử: 8 ca mới, mỗi ca đều lỗi trên mã cũ và đạt sau khi sửa. Ca `test_session_lock_state_from_windows` gọi API Windows thật trong phiên đang mở khóa. Hồi quy toàn bộ trên Windows 11 x64: 295 ca đạt sau 322,79 giây. Còn cần thử trên VM: khởi động lại service khi màn hình máy trẻ đang khóa, và tab YouTube đang mở khi hết giờ giải trí.

### Rà soát bổ sung (2026-12-15)

- Chứng chỉ LAN — Đổi địa chỉ Máy Mẹ (Tailscale, DHCP mới) chỉ thêm SAN vào chứng chỉ, giữ khóa máy chủ và CA nên SPKI pin của Máy Con đã ghép đôi không đổi. Khóa CA được lưu cạnh CA (`lan-ca.key`, bị `.gitignore` loại và không bao giờ vào gói Máy Con). Bộ chứng chỉ cũ chưa có khóa CA sẽ được tạo lại một lần khi đổi địa chỉ. Khi đó Trung tâm điều khiển và `run_lan_server.py` báo cần cài lại Máy Con. `run_lan_server.py`, `start_openguardkids.py`.
- IPC — Yêu cầu từ Tray đúng chữ ký nhưng thiếu trường được trả lỗi, không còn làm dừng service. `agent/ipc.py`.
- Tiện ích trình duyệt 1.1.1 — Tab `http://` của trang vừa bị chặn cũng được đóng. Địa chỉ IP và tên một nhãn (router, localhost) không được gửi cho agent nữa, tránh trạng thái bật/tắt liên tục. `agent/study_extension/`.

Kiểm thử: 3 ca mới và 2 ca mở rộng, đều lỗi trên mã cũ. Ca chứng chỉ bắt tay TLS thật với chứng chỉ cấp lại, gồm cả kiểm tra mặc định (strict) của Python. Ca IPC dùng named pipe thật. Ca tiện ích chạy `study.js` thật bằng Node.js. Hồi quy toàn bộ: 298 ca đạt sau 280,33 giây. Cần cài lại tiện ích 1.1.1 trên máy trẻ.

## Tailscale: CA cho điện thoại và hướng dẫn máy chủ mang ra ngoài (2026-12-15)

- Launcher — Mỗi lần chuẩn bị Server LAN, `run_lan_server.py` ghi `OpenGuardKids-CA.cer` (DER của `lan-ca.pem`, chỉ chứng chỉ CA công khai) cạnh CA. Launcher in đường dẫn, SHA-256 và Thumbprint. Trung tâm điều khiển hiện dòng **CA cho điện thoại**. Tệp chỉ ghi lại khi CA đổi. `run_lan_server.py`, `start_openguardkids.py`.
- Tài liệu — `docs/TAILSCALE.md` dùng tệp `.cer` có sẵn, thêm phần **Tailscale trên Máy Con** (tắt Use Tailscale DNS settings) và **Máy Mẹ là laptop mang ra ngoài** (khóa sau khoảng 20 giây nếu chưa có ngân sách offline, cách giữ máy chủ chạy hoặc cấp ngân sách). README thêm cảnh báo tương ứng và cách xử lý lỗi chứng chỉ khi phần mềm diệt virus quét HTTPS lúc cài `uv`.

Thử trên VM Hyper-V qua Tailscale (máy chủ bản sao `fix/review-findings`, IP Tailscale, `--bind-ip`): điện thoại Android mở dashboard qua Wi-Fi nhà và 4G (relay). 6 lần đổi quy tắc, Máy Con áp dụng mỗi lần trong 1 giây. Mô phỏng máy chủ mang ra ngoài: Máy Mẹ chỉ dùng điểm phát Wi-Fi của điện thoại, không tới được LAN nhà, kết nối VM qua relay 100–300 ms. VM ghép đôi lại và đồng bộ chính sách qua đường này, heartbeat liên tục 15 phút. Chưa ghi nhận lệnh từ điện thoại trong lúc mô phỏng trên máy chủ này. Chưa kiểm chứng bộ lọc khi Máy Con bật DNS của Tailscale.

Kiểm thử: 1 ca mới (`test_lan_prep_exports_the_public_ca_for_phones`) kiểm tra nội dung DER, mã băm khớp `Get-FileHash`/thumbprint, không ghi lại khi dùng lại CA và cập nhật khi CA đổi.

## HTTPS của Tailscale cho dashboard (2026-12-15)

- Launcher — Với IP Tailscale, `run_lan_server.py` đọc `tailscale status`. Nếu tên máy có trong `CertDomains` (mạng đã bật MagicDNS + HTTPS Certificates), launcher chạy `tailscale cert` để lấy chứng chỉ Let's Encrypt vào `data/` và kiểm tra tên/cặp khóa. Dashboard URL đổi thành `https://<máy>.<tailnet>.ts.net:<cổng>`. Gói Máy Con giữ origin IP và SPKI pin. Nếu không đủ điều kiện, launcher báo lý do và giữ IP + CA riêng. Thêm cờ `--no-tailscale-https`. `run_lan_server.py`, `run_app.ps1`, `start_openguardkids.py`.
- Server — Chọn chứng chỉ theo SNI trên cùng cổng: tên Tailscale nhận chứng chỉ công khai, kết nối bằng IP (Agent) nhận chứng chỉ LAN đã pin. Tệp chứng chỉ được nạp lại khi đổi. Cặp tệp lỗi giữ chứng chỉ cũ. `--tailscale-renew` gọi `tailscale cert` 12 giờ một lần. Kiểm tra Origin/CSRF chấp nhận thêm `OGK_EXTRA_ORIGINS`. `server/app/serve.py`, `server/app/config.py`, `server/app/http.py`. Quyết định D77.
- Tài liệu — `docs/TAILSCALE.md` thêm phần **HTTPS của Tailscale (không cần cài CA trên điện thoại)**. README trỏ tới phần này.

Kiểm thử: 12 ca mới trong `tests/test_tailscale_https.py`. Có bắt tay TLS thật qua uvicorn: IP không gửi SNI nhận đúng pin LAN, tên Tailscale qua kiểm tra hostname chuẩn, tên khác bị từ chối, gia hạn trên đĩa được nạp không cần khởi động lại, cặp tệp dở dang giữ chứng chỉ cũ. Các ca còn lại: Origin/CSRF, cấu hình, luồng `tailscale cert` giả lập (thành công, chưa bật HTTPS, Tailscale dừng, IP khác, lỗi cấp, sai tên), vòng gia hạn và tham số launcher. Hồi quy toàn bộ: 311 ca đạt. Trên Máy Mẹ thật, mạng Tailscale chưa bật HTTPS nên launcher báo lý do và giữ CA riêng. Chưa thử `tailscale cert` thật và điện thoại mở URL `.ts.net`: cần bật HTTPS trong Admin console.

## Sửa ba lỗi HTTPS Tailscale của PR #17 (2026-12-16)

- `run_lan_server.py`, `start_openguardkids.py` giữ chứng chỉ LAN khi trùng tên Agent cũ và chỉ yêu cầu chứng chỉ công khai trong luồng khởi động server. Xem D78 và hướng dẫn chuyển đổi trong [TAILSCALE.md](TAILSCALE.md#máy-con-đã-ghép-bằng-tên-tailscale).
- `server/app/certificates.py`, `server/app/serve.py` kiểm tra SAN và thời hạn ở lần nạp đầu tiên và khi đổi tệp. Giữ cặp cũ nếu cặp mới không hợp lệ.
- Thêm 5 ca hồi quy trong `tests/test_tailscale_https.py`. Tổng cộng 316 ca đạt trên Windows với Python 3.14.3 qua ba lượt pytest. Nhóm F1 có 34 ca, nhóm còn lại có 280 ca, hai ca Windows được chạy riêng để truy cập named pipe tạm và đọc trạng thái phiên. Cả 5 ca tái hiện độc lập từ lần review cũng đạt. Dùng chứng chỉ thử nghiệm và mô phỏng CLI Tailscale.
- Còn cần kiểm tra trên máy thử nghiệm việc chuyển Agent sang IP, cấp và gia hạn bằng Tailscale thật, đồng thời mở dashboard trên điện thoại. Xem [kế hoạch](IMPLEMENTATION_PLAN.md) và [ma trận yêu cầu](REQUIREMENTS_MATRIX.md).

## Bảng của trẻ trên Windows (2026-12-16)

- `agent/child_board.py`, `agent/tray.py`, `start_openguardkids.py` dùng chung bảng có lời chào, đồng hồ, các thẻ thời gian, nút thao tác, báo cáo, phản hồi, nhiệm vụ, quy tắc và thông tin riêng tư. Giữ ghép đôi và hướng dẫn tiện ích ở Tray. Giữ mở khóa phụ huynh ở bản mô phỏng.
- `server/app/agent_control.py` bổ sung các trường hiển thị cho hồ sơ được cấp quyền. Cập nhật hướng dẫn trong README và các tài liệu theo dõi P07/P11, D80, NT05.
- Bốn ca mới trong `tests/test_child_board.py` kiểm tra lịch, thời gian, phạm vi hồ sơ, duyệt thêm 15 phút, điều hướng, gửi nhiệm vụ và tự đổi cột. Đã phát hiện và sửa lỗi đồng hồ mô phỏng lấy số liệu cũ.
- Pytest trên Windows đạt 85 ca trong các nhóm child_board, dashboard_ui6, windows_agent, child_installer, sync_fixes, extension_block, task5, study_time. Hai ca khác về phiên Windows và bắt tay WebSocket localhost gặp lỗi trong môi trường hạn chế, đều đạt khi chạy riêng bên ngoài. Tổng 87 ca đạt. Đã khởi tạo thử cửa sổ Tray không chạy IPC và cả hai chế độ launcher.
- Chưa cài vào Windows Service hoặc nghiệm thu hai máy thật. Tiếp theo kiểm tra trên VM với gói xuất mới, hồ sơ thử và xác nhận của phụ huynh.

## Quy tắc web và ứng dụng trên Máy Con (2026-12-16)

- Đối chiếu NT3–NT5 và F2–F3 trong đề Word với chế độ xem của trẻ trên web. Cập nhật `agent/child_board.py`, `agent/user_runner.py`, `server/app/agent_control.py`, `server/app/reports.py`, `agent/ipc.py` và README. Xem D81 về giới hạn danh sách.
- Bổ sung 3 ca trong `tests/test_child_board.py` về thời điểm mở lại, số dư nhóm, ẩn thông tin kỹ thuật, đồng bộ khi đổi phiên bản, trạng thái mất mạng, bố cục và kích thước bản tin. Đã mở bản xem thử dùng dữ liệu mẫu. Đã đo bố cục ở 420, 780, 800 và 1040 px.
- Hồi quy Windows đạt tổng cộng 100 ca. 96 ca đạt trong lượt chạy nhóm child_board, profile_presets, study_time, dashboard_ui6, windows_agent, child_installer, live_sse, task6 và sync_fixes. Ca ghép đôi WSS hết thời gian chờ và đạt khi chạy lại riêng. Ba ca khác về named pipe, phiên Windows và WebSocket localhost đạt khi chạy riêng ngoài vùng hạn chế.
- Chưa thử trên hai máy thật. Bước tiếp theo theo kế hoạch P07 và P11 là kiểm tra chuyển khung giờ và thay đổi chính sách trên VM.

## Xem trước trên dashboard và ghép đôi Máy Con (2026-12-16)

- D82. Cập nhật `dashboard/index.html`, `dashboard/dashboard.js`, `server/app/http.py`, `reports.py`, `resources.py` và `agent_control.py` để giới hạn bản xem trước theo hồ sơ, giữ phiên phụ huynh và chỉ nhận yêu cầu từ thiết bị. Bỏ thao tác mở web của trẻ trong `start_openguardkids.py` và `agent/child_board.py`. Đồng bộ README, tài liệu API, ánh xạ UI, thiết kế và tài liệu theo dõi.
- `node --check dashboard/dashboard.js` đạt. Pytest đạt 98 ca trong 13 nhóm và thêm 2 ca mô phỏng ghép đôi, kết nối lại trong `test_child_board.py`. Các nhóm đã sửa khác gồm `test_dashboard_shell.py`, `test_dashboard_ui4.py`, `test_dashboard_ui6.py`, `test_task5.py`.
- Playwright trên Chrome với HTTPS cục bộ, SQLite tạm và hai hồ sơ giả đã kiểm tra chọn hồ sơ, mở bản xem trước, xem báo cáo, quay lại cùng phiên và đổi hồ sơ ở 390 px. Không tràn ngang ở 390 px.
- Chưa nghiệm thu với hai máy thật. Bước tiếp theo là thử gói mới trên VM Windows với Tray và dịch vụ, kiểm tra sau khi ghép đôi và khởi động lại.

## Kiểm tra tích hợp hai giao diện ngày 17/12/2026

- Đối chiếu SHA-256 của đề Word với ma trận và rà soát NT1–NT6, F1–F5, M1–M6. Bổ sung D83–D85. Các thay đổi chính ở `agent/{child_board,ipc,tray,user_runner}.py`, `start_openguardkids.py`, `dashboard/{index.html,dashboard.js}` và `server/app/{agent_control,http,quota,reports,resources}.py`. Cập nhật hướng dẫn, tài liệu API và kiểm thử trong `test_child_board.py`, `test_dashboard_shell.py`, `test_dashboard_ui4.py`, `test_dashboard_ui6.py` và `test_task5.py`.
- Trên Windows với Python 3.14.3, lượt đầu trong sandbox gặp lỗi khởi tạo Tk, quyền mở named pipe và đọc trạng thái phiên Windows. Chạy lại ngoài sandbox và dùng chung một Tcl interpreter cho các cửa sổ kiểm thử. Kết quả cuối **331/331 đạt**, không bỏ qua. Lệnh `python -B -m pytest -q -p no:cacheprovider -k "not test_fractional_counter_one_hour_and_foreground_switches"` đạt 330 ca trong 232,98 giây. Lệnh `python -B -m pytest -q -p no:cacheprovider tests/test_f1.py::test_fractional_counter_one_hour_and_foreground_switches` đạt ca còn lại trong 281,52 giây.
- Đã biên dịch kiểm tra 90 nguồn Python, chạy Ruff với E9/F63/F7/F82, kiểm tra cú pháp JS cả phần nhúng trong HTML, đọc cú pháp 4 script PowerShell và tạo được đặc tả OpenAPI gồm 56 đường dẫn. Không có ID trùng trong HTML.
- Dùng Playwright trên Chrome, FastAPI HTTPS cục bộ, SQLite và chứng chỉ tạm. Thử tạo, đổi tên, chuyển giữa hai hồ sơ và đăng xuất. Mã ghép đôi từ web dùng được với Agent. Bảng Tk hiện đúng tên hồ sơ. Thử tải CSV, thay đổi hạn mức và thêm quy tắc chặn ứng dụng, website. Tk hiển thị đúng tên và lý do chặn. Kiểm tra không tràn ngang ở 390 và 1440 px cho phụ huynh, thêm 320 px cho bản xem trước.
- Dùng nút trên Tk qua TrayBridge và Agent, phụ huynh nhận thông tin nộp nhiệm vụ qua SSE. Trên Chrome đã duyệt nhiệm vụ và xin giờ, từ chối báo chặn nhầm, xem yêu cầu cũ với 52 mục ban đầu. Tk nhận phản hồi. Hai giao diện cùng hiển thị 65 phút từ 35 phút ban đầu cộng hai khoản 15 phút. Đây là kiểm tra đồng bộ với dữ liệu giả. Không chạy khóa phiên, chặn tiến trình hay thay đổi cấu hình mạng của máy chủ.
- Chưa nghiệm thu bản này trên hai máy thật. Cần đo thời gian khóa, độ trễ mạng, phục hồi khi mất kết nối và các mục còn mở của P13 trên VM được phép. Trong Tray, lịch sử yêu cầu mặc định là 50 mục gần nhất. Nhiệm vụ tối đa 100 mục, ưu tiên mục đang mở và đã nộp còn hạn. Khi bản tin quá lớn, Tray thông báo danh sách đã rút gọn.

## Sửa lỗi theo ghi chú kiểm thử 18/12/2026 (19/12/2026)

Đã xử lý đủ 12 mục trong ghi chú. Quyết định D94–D99.

- Nhật ký cho trẻ thay vì thông báo bật lên, ngừng "văng" về trang chính (D96). Nguyên nhân: Tray gọi `go_home()` và bật cửa sổ mỗi khi có thông báo chặn mới; hồ sơ chỉ cho phép ứng dụng trong danh sách đóng Widgets liên tục nên thông báo lặp mỗi ~10 giây. Ngoài ra một lỗi dữ liệu khi vẽ trang con (ví dụ trạng thái yêu cầu lạ, thiếu `used_sec`) làm dừng vòng cập nhật của Tray, Service coi Tray đã mất và mở lại ứng dụng ở trang chính. Sửa: trang **Nhật ký thông báo**, không điều hướng khi có thông báo, bong bóng chặn tối đa 5 phút/lần cho cùng nội dung, `render_detail()` bắt lỗi và giữ vị trí cuộn, `Tray.update()` luôn tự lên lịch lại, mở trang con tự cập nhật tối đa 15 giây/lần (tránh HTTP 429). `agent/child_board.py`, `agent/tray.py`, `start_openguardkids.py`.
- Trạng thái nhiệm vụ đổi ngay từ "Chưa gửi" sang "Đã gửi · Chờ bố mẹ duyệt" khi trẻ bấm gửi. `agent/child_board.py`, `server/app/desktop_bridge.py`.
- Tự đổi bộ lọc web sau yêu cầu (D95): duyệt "báo chặn nhầm" thêm quy tắc cho phép và phát hành chính sách mới; dashboard tải lại bộ lọc. `server/app/agent_control.py`, `dashboard/dashboard.js`.
- Nút hủy cho "Mở giới hạn tạm thời" (D97): lệnh `cancel_unlock`, migration `0007`, nút **Hủy** trong "Lệnh trong phiên này". `agent/protocol.py`, `agent/runtime.py`, `agent/notices.py`, `server/app/agent_models.py`, `server/app/agent_control.py`, `server/migrations/versions/0007_cancel_unlock_command.py`, `dashboard/dashboard.js`.
- Bỏ chặn Widgets (D99): Widgets, WebView2, Start, Search và các thành phần shell khác được miễn khi nằm trong vị trí cài đặt của Windows. `agent/filter_policy.py`, `agent/activity_windows.py`.
- Mất kết nối với Máy Mẹ không khóa máy (D94, theo lựa chọn của người dùng): đếm giờ trên máy tới hết số dư đã biết, thông báo "mất kết nối"/"đã kết nối lại". `agent/quota.py`, `agent/runtime.py`, `agent/notices.py`, `docs/TAILSCALE.md`.
- Launcher (D98): **Tạo tài khoản phụ huynh**, **Đăng xuất**, đăng nhập `demo.parent` bằng mật khẩu launcher đang biết và tự đăng nhập sau khi bật Server; hộp thoại **Thông tin trẻ em** tạo hồ sơ (biệt danh + mức kiểm soát). Ô thời hạn mã ghép đôi nay ghi đúng 10 phút do server cố định (trước đây cho chọn 5–120 phút nhưng không gửi lên server). `server/seed/register.py`, `start_openguardkids.py`, `server/app/desktop_bridge.py`, `ui/index.html`, `ui/app.js`, `ui/styles.css`.
- Tự tìm Python/uv: `run_app.bat` dò PATH, `py`, Program Files, `%LOCALAPPDATA%\Programs\Python`, `C:\Python3xx` và `uv.exe` của `pip --user`, thêm vào PATH của phiên, tự cài uv bằng pip khi thiếu, lưu tệp ở CRLF. Cập nhật tương tự cho `run_app.ps1`, `.bat` của gói Máy Con và `find_uv_command()`. Trên máy phát triển, `uv` được cài bằng `pip --user` và không có trong PATH — đúng tình huống gây lỗi; với PATH chỉ còn `C:\WINDOWS\system32`, launcher vẫn tìm được Python và uv, `--lan --help`, `--status`, `--child --help` đều trả mã 0.
- README: bảng tài khoản mặc định (`demo.parent` / `DemoPassword123!` cho localhost; LAN xem ở dòng mật khẩu launcher), hướng dẫn tạo tài khoản/hồ sơ trong launcher thay đoạn PowerShell, mục **Dùng hằng ngày**.

Kiểm thử: thêm `tests/test_note_fixes.py` (17 ca: bộ đếm khi mất kết nối, ngân sách offline, quỹ đã hết, lịch; duyệt báo chặn nhầm; `cancel_unlock` trên server và Agent; Widgets; nhật ký, nhiệm vụ, trang lỗi dữ liệu trên Tk; tạo tài khoản; bridge launcher; script dò Python; README). Cập nhật danh sách hàm bridge trong `tests/test_festive_ui_bridge.py`. Migration 0007 upgrade → downgrade 0006 → upgrade trên CSDL sạch. `node --check` cho `ui/app.js`, `dashboard/dashboard.js`; PowerShell parser cho `run_app.ps1` (0 lỗi). Hồi quy toàn bộ trên Windows 11, Python 3.14.0: **372 passed in 440.22s**, gồm ca dài `test_fractional_counter_one_hour_and_foreground_switches`.

Giới hạn còn lại: chưa thử trên VM/hai máy thật (Widgets thật, Tray thật, mất mạng thật, WebView2 launcher bấm tay). Thời gian dùng lúc mất mạng chưa có ngân sách chỉ trừ trên Máy Con, không vào ledger server. Agent cũ chưa hiểu `cancel_unlock` nên cần cài lại gói Máy Con. Nhật ký của trẻ chỉ nằm trong bộ nhớ.

## Điều khiển âm lượng và tắt tiếng nhạc (20/12/2026)

- Launcher: cụm nút loa + thanh âm lượng cạnh nút Giáng sinh (`ui/index.html`, `ui/styles.css`, `ui/app.js`). `createFestiveMusicController` có `setVolume`, `setMuted`, `getLevels` (`ui/festive.js`). Bỏ đoạn cũ tự bật tiếng và tự đưa âm lượng về 56 % khi xuống dưới 25 %, vốn khiến không thể giảm nhỏ hay tắt tiếng. Mức âm lượng và trạng thái tắt tiếng được lưu trong `.ogk-launcher-config.json` (`music_volume` 0–100, `music_muted`; `server/app/desktop_shell.py`).
- Dashboard web: cùng cụm điều khiển trên thanh tiêu đề, chỉnh `GainNode` của Web Audio và lưu trong `localStorage` (`ogk-music-levels`). Trên màn hình hẹp hơn 640 px chỉ hiện nút loa.
- Hai cụm chỉ hiện ở chế độ Giáng sinh, vì chủ đề thường chưa có bài nhạc. Tắt tiếng chỉ đưa âm lượng về 0 và vẫn giữ quyền phát, nên nơi phát khác trên cùng máy không tự phát thay.

Kiểm thử: `tests/test_music_controls.py` gồm 3 ca. Một ca chạy `ui/festive.js` thật bằng Node.js với `Audio` giả: mức đã lưu được áp dụng khi phát; thay đổi âm lượng từ bên ngoài bị đặt lại theo lựa chọn của phụ huynh; âm lượng 10 % được giữ nguyên; kéo thanh âm lượng lên thì tự bật tiếng. Một ca kiểm tra cấu hình launcher (giới hạn 0–100, giá trị sai thì về mặc định). Một ca kiểm tra liên kết giao diện. Chưa kiểm tra bằng mắt trong WebView2 và trình duyệt vì máy không có Playwright.

## Launcher chỉ tạo tài khoản phụ huynh (20/12/2026)

- Theo D100: gỡ ô tài khoản/mật khẩu/OTP, nút Đăng nhập, Đăng xuất, chọn hồ sơ, **＋ Thêm hồ sơ trẻ** và hộp thoại Thông tin trẻ em, tạo mã ghép đôi và danh sách thiết bị khỏi launcher. Tab đổi tên thành **Tài khoản phụ huynh**, gồm **Tạo tài khoản phụ huynh** và **Mở trang web quản lý** (báo lỗi nếu Server chưa chạy). `ui/index.html`, `ui/app.js`, `ui/styles.css`, `server/app/desktop_bridge.py`, `server/app/desktop_shell.py`, `start_openguardkids.py`, README.
- Lý do: ô đăng nhập gây nhầm lẫn; khi launcher đã tự đăng nhập, bấm Đăng nhập không có phản hồi nhìn thấy.
- Kiểm thử: `test_launcher_only_creates_parent_accounts` (thay ca bridge cũ), danh sách hàm bridge còn 28. Mọi `getElementById` trong `ui/app.js` đều có phần tử trong `ui/index.html`. 71 ca trong các nhóm launcher đạt. Chưa xem lại bằng mắt trong WebView2.
- Sửa (20/12/2026): tài khoản tạo trong launcher có thể rơi vào Server không mong muốn. Launcher chọn Server theo trạng thái ngầm (Server đang chạy, nếu không thì chế độ đang chọn), nên một tài khoản định dùng cho LAN bị ghi vào `demo.sqlite3` của localhost. Hộp thoại nay có lựa chọn rõ **Server LAN / VM** hoặc **Server cục bộ (localhost)**. Nhật ký và dòng xác nhận ghi rõ Server. Có thêm kiểm thử. Đã kiểm tra bằng đăng nhập HTTPS thật vào Server LAN đang chạy.

## Danh sách và xóa tài khoản phụ huynh trong launcher (20/12/2026)

- D101. Mục **Tài khoản trên máy này** trong tab **Tài khoản phụ huynh** nhóm theo Server, có nút **Làm mới** và **Xóa**. Nút Xóa bị khóa kèm giải thích cho `demo.parent` và tài khoản còn hồ sơ trẻ. Hộp thoại xác nhận yêu cầu gõ lại tên tài khoản. Danh sách tự tải khi mở tab và sau khi tạo hoặc xóa. `server/seed/accounts.py` (mới), `start_openguardkids.py` (`list_parent_accounts`, `delete_parent_account`), `server/app/desktop_bridge.py`, `ui/index.html`, `ui/app.js`, `ui/styles.css`, README.
- Kiểm thử: `tests/test_parent_accounts.py` gồm 6 ca. Danh sách không lộ bí mật. Xóa làm web đang mở bị đăng xuất (401) và ghi audit, sau đó tạo lại được cùng tên. Từ chối khi còn hồ sơ, với `demo.parent`, với tài khoản không tồn tại và khi việc xóa dữ liệu còn chờ thiết bị xác nhận. Cho phép sau khi xóa hồ sơ trên web. Bridge yêu cầu gõ đúng tên. Một ca chạy công cụ thật qua subprocess trên bản sao cơ sở dữ liệu. Danh sách hàm bridge còn 30.


## Điều khiển từ xa và danh sách lọc (21/12/2026)

- D102. Đã đồng bộ `dashboard/dashboard.js`, `dashboard/index.html`, `server/app/reports.py`, `tests/test_dashboard_ui4.py` và `tests/test_dashboard_ui5.py` giữa Bright và OpenGuardKids-NopBai. Nút mở giới hạn theo máy và nút tạm nghỉ theo hồ sơ đổi sang thao tác hủy. Phần nhập quy tắc tên miền nằm sát cuối bộ lọc và giữ tên miền chưa thêm khi thu gọn.
- Mỗi bản đạt 43/43 ca với pytest cho `test_dashboard*.py`, `test_note_fixes.py` và `test_live_sse.py`. Kiểm tra cú pháp JavaScript đạt. Chrome qua Playwright với máy chủ HTTPS và SQLite tạm trên cả hai bản đã kiểm tra đổi máy, tải lại, gửi và hủy lệnh, thêm tên miền, chỉ gửi một PUT khi lưu và đọc lại sau khi tải trang. Bản nộp bài còn được kiểm tra ở chiều rộng 320, 390, 600, 768 và 1360 px, hủy sửa và từ chối URL.
- Chưa thử trên Máy Con thật. Bước tiếp theo là đối chiếu trạng thái trên VM được phép, kể cả khi thiết bị ngắt kết nối trong lúc hủy.

## Sửa hai lỗi phát hiện khi đo trên VM (21/12/2026)

- D103: lease bị từ chối vì phiên bản chính sách cũ (409 `quota_day_version`) không còn khóa máy trẻ; Agent tải chính sách mới rồi xin lại sau 2 s. `agent/quota.py` (`renew`, `STALE_RETRY_SECONDS`, `policy_stale`), `agent/runtime.py` (`sync_quota`).
- D104: mỗi đợt chỉnh đồng hồ có một dòng audit `agent.clock_tamper`, kể cả đợt thứ hai sau khi đồng hồ đã được sửa. `agent/quota.py` (`alert`, `end_alert`, `step`).
- Bằng chứng gốc: báo cáo đo ngày 21/12/2026 (P8: khóa lúc 03:44:28 khi đổi chính sách 30 lần; T2: không có audit lần hai).

Kiểm thử: `tests/test_lease_version_clock_alert.py` gồm 4 ca (409 giữ thời gian chờ; với server thật: 409 rồi chính sách mới được cấp lease; `sync_quota` tải chính sách sau 409; audit lại sau khi sửa giờ). Cả 4 ca thất bại trên mã cũ và đạt trên mã mới. Toàn bộ: 385 passed.

Giới hạn còn lại: chưa đo lại P8 và T2 trên VM với bản sửa (cần cài lại gói Máy Con). Bộ đếm hụt khoảng 52 s mỗi giờ khi đo trên VM, đang điều tra.

## Khóa máy theo thời gian, bảng trẻ khi phóng to, nút CSV, bộ đếm giờ (26/12/2026)

- D105: sửa bộ đếm hụt giờ. `agent/quota.py`.
- D106: Khóa máy ngay theo thời gian. `agent/protocol.py`, `agent/runtime.py` (`lock_held`, `quota_loop`, `_tick_lock`), `agent/notices.py`, `dashboard/dashboard.js`, `dashboard/index.html`. Không cần migration.
- D107: bảng trẻ khi phóng to và lớp tuyết. `agent/child_board.py`.
- D108: nút tải CSV. `dashboard/dashboard.js`, `dashboard/index.html`.
- Gộp với D102: giữ một nút Khóa/Gỡ khóa theo trạng thái máy chủ; ô thời gian khóa ẩn khi máy đang có lệnh khóa. Lịch sử chỉ hiển thị trạng thái và mốc "Khóa đến", không còn nút **Hủy**.

Kiểm thử: `tests/test_timed_lock.py` (mới), một ca trong `tests/test_child_board.py`, một ca trong `tests/test_lease_version_clock_alert.py`. Đã thử dashboard thật bằng Edge (Playwright, server HTTPS tạm, dữ liệu giả): tải CSV, báo lỗi 503, gửi khóa 2 giờ, hủy từ lịch sử, màn hình 390 px. Đã mở bảng trẻ thật trên màn hình 2560x1440 ở cỡ thường, phóng to và toàn màn hình. Toàn bộ bộ test trên Windows 11, Python 3.14: 391 ca đạt (390 ca chạy theo nhóm song song; ca bộ đếm một giờ chạy riêng). Bộ đếm chạy thật 28 s trên Python 3.12: hụt 0 % (trước khi sửa 0,75–1,1 %).

Sau khi gộp `main` (28/12/2026): 394/394 ca đạt (4 nhóm song song). Edge với máy chủ HTTPS tạm: khóa 2 giờ, nút đổi thành **Gỡ khóa máy** và vẫn đúng sau khi tải lại trang, gỡ khóa, mở giới hạn, tải CSV, màn hình 390 px không cuộn ngang.

Giới hạn còn lại: chưa thử khóa Windows thật và chưa đo lại bộ đếm trên VM; Máy Con cần cài lại gói để nhận thay đổi của Agent.

## Đồng bộ bản nộp (28/12/2026)

- Đồng bộ mã nguồn và kiểm thử từ `09323d9`. Giữ riêng hướng dẫn chạy từ thư mục nộp bài, kịch bản demo và bằng chứng 381 ca của bản cũ.
- D112. Gộp hướng dẫn giao diện vào [API](API.md#thao-tác-trên-dashboard) và [kế hoạch kiểm thử](TEST_PLAN.md#nghiệm-thu-dashboard). Bỏ ba tài liệu UI cũ, sửa README và loại ghi chú cài VM cá nhân khỏi tài liệu F1.
- Đã chạy 394 ca trên bản sao nộp bài. Lượt đầu thiếu thư viện ở thư mục khởi động Agent. Sandbox cũng hạn chế ghi bộ nhớ đệm uv, mở named pipe và đọc trạng thái phiên Windows. Chạy lại các nhóm liên quan trong môi trường riêng đã đạt. Phép thử khóa thật và đo thời gian trên VM vẫn cần máy được phép.

## Dọn tài liệu Bright theo bản nộp (28/12/2026)

Đã gộp phần giao thức chính sách vào API, chuyển các ca nghiệm thu Windows sang kế hoạch kiểm thử và bỏ checklist demo khỏi mã nguồn. Đã kiểm tra liên kết Markdown và đối chiếu nội dung thư mục kiểm thử. Các ca nghiệm thu Windows và video demo được theo dõi riêng.

## Đo lại trên VM (28/12/2026)

Agent `97d8878`, máy chủ `50f96cd`, VM OGK-Child-A. Không đổi mã nguồn. Bằng chứng: worktree báo cáo, `docs/evidence/vm/2026-12-28/`.

- D103: lưu chính sách 30 lần trong 70 s, Windows không bị khóa. Độ trễ ở client p50 653 ms, p95 2251 ms.
- D104: hai lần tiến đồng hồ 1 ngày có hai dòng audit, không có ledger ngày mới.
- D105: W-F1-02 một giờ hụt 9,5 s (0,33 %), đạt ±30 s.
- D106: khóa Windows thật 30/30 chu kỳ. Lệnh tới lúc khóa p50 1266 ms, p95 1518 ms; trẻ đăng nhập lại thì bị khóa lại sau p50 424 ms, p95 566 ms. Đã thử hết giờ khóa, rút mạng, khởi động lại không mạng và gỡ khóa (mỗi ca một lần), đều đúng.
- D107: bảng của trẻ khi phóng to hiển thị đúng.
- `unlock` và `add_15_minutes`: 60/60 được áp dụng, p95 4,4 s, lớn nhất 13,2 s.

Lỗi mới, **chưa sửa**: khởi động máy khi không có mạng thì `enable_auto_dns` (`agent/windows_service.py`) lỗi một lần và không thử lại. Khi có mạng, DNS của card vẫn trỏ về router nên lọc website tắt cho tới khi Service khởi động lại.

Giới hạn còn lại: Safe Mode vượt được kiểm soát từ tài khoản trẻ (chấp nhận, không chống gỡ). Khay khởi động lại 4–5 s sau khi trả đồng hồ về đúng, chưa rõ nguyên nhân. Chưa thử ngủ/đánh thức (VM không hỗ trợ) và VPN. Bước tiếp theo: cho agent thử đặt lại DNS khi mạng trở lại.

Đợt đo thứ hai (20:35–20:49, cùng bản):

- CPU agent p95 6,2 % lúc rảnh, 10,9 % lúc cao điểm; RAM 90–92 MiB. DNS cache ấm qua agent p50 6,6 ms, đi thẳng 1,4 ms (30 tên, 90 mẫu).
- Tắt khay: tên bị chặn phân giải được trong khoảng 1,8 s (3 lần).
- Chrome: DoH bị khóa tắt, trang bị chặn không mở được.
- Vượt được bằng tài khoản trẻ: client DoT thật (cổng 853) và proxy CONNECT.
- Lỗi mới, **chưa sửa**: `sqlite3.OperationalError: database is locked` trong `agent/storage.py` làm Service dừng (16:26:35 và 20:42:36). SCM bật lại; lần sau lọc web hoạt động lại sau khoảng 11 s. Bước tiếp theo: bắt lỗi này và thử lại.

## Lọc web sau khi khởi động không mạng, SQLite bị khóa, DNS trực tiếp (28/12/2026)

- D109: `database is locked` không còn làm Service dừng (`agent/storage.py`, `agent/runtime.py`).
- D110: lọc web tự bật khi card có mạng, kể cả khi máy khởi động lúc rút mạng (`agent/windows_service.py`).
- D111: firewall chặn cổng 53/853 ra ngoài với tài khoản trẻ (`agent/connection_cutter.py`, `agent/windows_service.py`, `scripts/Install-WindowsAgent.ps1`).
- Kiểm thử mới: `tests/test_offline_boot_and_locked_db.py` (9 ca; 8 ca đầu đều thất bại trên mã cũ) và một ca trong `tests/test_connection_cutter.py`. Toàn bộ: 404/404 ca đạt (6 nhóm song song).

Đo trên VM OGK-Child-A (28/12/2026, 22:33–23:07; bằng chứng ở worktree báo cáo, `docs/evidence/vm/2026-12-28/Y1`–`Y5c`):

- D111: tài khoản trẻ hỏi thẳng `example.org` qua cổng 53/853: trước 8/8 đường vượt được, sau 0/8. Admin không bị ảnh hưởng.
- D110: khởi động không mạng 3 lần, agent bắt đầu chặn 3,2 / 3,4 / 4,5 s sau khi có mạng.
- D109: giữ khóa cơ sở dữ liệu 11–18 s, 3 lần: Service không dừng. DNS chậm 3,4–6,8 s trong lúc đó, một số sự kiện không được ghi.
- M5: mất mạng và mất máy chủ không khóa máy; tắt Service thì lọc web hoạt động lại sau 12,8 / 35,9 / 35,8 s.
- Lần đo đầu cho thấy tạo luật firewall trước làm khoảng hở lọc web dài hơn; đã cho chạy song song và đo lại.

Giới hạn còn lại: sau khi khởi động lại, lọc web fail-open cho tới khi liên lạc được với máy chủ (D16). Safe Mode, proxy và VPN vẫn là đường vòng. Bước tiếp theo: commit, mở PR; điền trang bìa báo cáo.

## Gộp main vào nhánh sửa lỗi (29/12/2026)

- Gộp `origin/main` (`d9b4419`) vào `fix/dns-offline-boot-db-locked`. Mã nguồn tự gộp được. Xung đột chỉ nằm ở tài liệu: `docs/DECISIONS.md`, `docs/PROGRESS.md`, `docs/THREATMODEL.md` và `docs/WINDOWS_E2E_CHECKLIST.md`. Tệp cuối đã bỏ theo `main`, tiêu chí W-F2-MANUAL được chuyển sang `docs/TEST_PLAN.md`.
- Hai bên cùng dùng số D109. Quyết định gộp tài liệu của `main` đổi thành D112. D109–D111 giữ nguyên vì mã nguồn, báo cáo kỹ thuật và bằng chứng đo đã nhắc tới.
- Kiểm thử sau khi gộp: 406/406 ca đạt (6 nhóm song song, Windows 11).
