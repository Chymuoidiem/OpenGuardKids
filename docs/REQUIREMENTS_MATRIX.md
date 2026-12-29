# Ma trận yêu cầu OpenGuard Kids

## Đo lại trên Windows cục bộ ngày 29/12/2026

[Bản kê, mẫu thô và điều kiện thử](evidence/windows/2026-12-29/README.md). NT04 và F301 đạt trong phép thử tích hợp cục bộ. F402 đạt 90/90 mẫu. F405 đạt bước dọn tệp đang bận, còn phải kiểm tra lại toàn bộ lệnh gỡ trong VM. Các bảng theo ngày bên dưới giữ kết quả lịch sử.

## Nghiệm thu trên máy ảo Windows 11 (từ 20 đến 29/12/2026)

Máy ảo Hyper-V Windows 11 Pro, Agent cài dưới dạng dịch vụ, tài khoản trẻ là Standard User, máy chủ chạy trên máy thật cùng mạng. Dữ liệu thô nằm trong [docs/evidence/vm](evidence/vm/README.md), mỗi ngày đo có một bản kê. Kết quả đã điền vào cột **Nghiệm thu** của [bảng truy vết tổng hợp](#task-6--bảng-truy-vết-tổng-hợp-2026-11-14). Các mục ghi mốc tháng 11 phía dưới giữ nguyên làm lịch sử.

| Tiêu chí trong đề | Kết quả đo | Trạng thái |
|---|---|---|
| Hạn mức 3 phút, máy phải khóa | Windows khóa sau 181,33 s với hạn mức 180 s ([Z1](evidence/vm/2026-12-29/manifest.md)) | PASS |
| Ngoài lịch khóa trong 5 giây | Khóa sau 0,38 s khi hết khung giờ; đăng nhập lại bị khóa 5/5, tối đa 0,43 s ([Z3](evidence/vm/2026-12-29/manifest.md)) | PASS |
| Cảnh báo còn 10, 5, 1 phút | Ghi đúng cả ba mốc, thấy được trong thông báo Windows ([Z2](evidence/vm/2026-12-29/manifest.md)) | PASS, có hai lỗi hiển thị: nội dung cũ hiện khoảng 5 s, và không thấy nếu trẻ tắt thông báo Windows |
| `notepad.exe` đổi tên thành `game.exe` | Bị đóng theo SHA-256, lần mở lại bị đóng sau 0,19 s ([Z6](evidence/vm/2026-12-29/manifest.md)) | PASS |
| Bộ 50 tên miền, ít nhất 95 % | 50/50, chặn nhầm 0/20 miền giáo dục, bổ sung 10/10 ([Z5](evidence/vm/2026-12-29/Z5-domains/Z5-60-domains.csv)) | PASS |
| SafeSearch qua DNS | `nslookup` trả `forcesafesearch.google.com`; trang trạng thái của Google, YouTube, Bing xác nhận ([Z4](evidence/vm/2026-12-29/manifest.md)) | PASS |
| Chính sách tới Máy Con trong 60 giây | 30/30 lần, p95 2,25 s, tối đa 4,19 s ([P8](evidence/vm/2026-12-28/manifest.md)) | PASS |
| Lệnh khẩn dưới 5 giây | Khóa máy 30/30, tối đa 1,53 s. Mở giới hạn và cộng 15 phút: 29/30 mẫu mỗi loại ([LOCK, P9](evidence/vm/2026-12-28/manifest.md)) | PASS với khóa máy; hai lệnh còn lại có 1/30 mẫu vượt 5 s |
| Sai số bộ đếm trong ±30 giây mỗi giờ | −9,5 s ([W-F1-02](evidence/vm/2026-12-28/WF102-full/)) | PASS |
| Xóa toàn bộ dữ liệu trên máy chủ và Máy Con | Máy chủ còn 0 dòng ngay sau yêu cầu. Máy Con xác nhận sau 1,2 s khi có mạng, 3,6 s sau khi nối lại mạng ([Z7](evidence/vm/2026-12-29/manifest.md)) | PASS |
| Gỡ Agent bằng mật khẩu phụ huynh | Mật khẩu sai bị từ chối. Mật khẩu đúng gỡ dịch vụ, dữ liệu, tường lửa, trả DNS cũ và thu hồi thiết bị; thư mục chương trình còn sót sau lần chạy đầu, chạy lại lệnh thì sạch ([Z8](evidence/vm/2026-12-29/manifest.md)) | PASS một phần |
| Xin thêm giờ, báo chặn nhầm | Trẻ gửi từ bảng, thấy câu trả lời; tên miền mở được sau 0,49 s ([Z10](evidence/vm/2026-12-29/manifest.md)) | PASS |
| Tạm nghỉ 2 giờ | Hiệu lực sau 0,25 s, không trừ giờ, hủy sau 0,44 s ([Z9](evidence/vm/2026-12-29/manifest.md)) | PASS |

Đợt VM trên chưa đo hết hạn sau 72 giờ, hai thiết bị ngoại tuyến, lọc đường dẫn HTTPS, xoay pin, ngủ/thức, VPN và thưởng nhiệm vụ. Xem phạm vi đo bổ sung ở đầu tài liệu.

## Kết nối WebSocket của Máy Con (28/12/2026)

| Phạm vi | Đã kiểm chứng | Còn cần kiểm tra |
|---|---|---|
| Mở lại kênh WSS và nhận thông báo lệnh | `tests/test_windows_agent.py` kiểm tra thứ tự gửi HTTP Upgrade, đóng sớm, ghép đôi, xác minh chứng chỉ và nhận lệnh. Ca tích hợp từng lỗi đạt 5 lần liên tiếp trên Windows. | Nghiệm thu dịch vụ đã cài trên hai máy qua LAN hoặc Tailscale. |

## Giao diện Bright (18/12/2026)

| Phạm vi | Đã kiểm chứng | Còn cần kiểm tra |
|---|---|---|
| Ứng dụng Máy Con | `tests/test_child_board.py` kiểm tra ngôi sao, nút và vòng thời gian màu tím theo `934c8ec`. | Kiểm tra bản cài trên máy ảo ở nhiều mức DPI. |
| Dashboard và trình cài đặt | 12 mục phụ huynh ở 390 và 1280 px không tràn ngang. Kiểm thử bảng màu trong `tests/test_bright_appearance.py`. | Đối chiếu trực quan bốn chế độ của trình cài đặt trên nhiều mức DPI. |
| Web Giáng sinh sáng | Chrome không tràn ngang ở 7 kích thước từ 320 đến 1586 px trên màn hình đăng nhập, tổng quan và giao diện con. Cả 12 mục phụ huynh đã được kiểm tra ở 390, 1024 và 1440 px. | Kiểm tra trên WebView2 của bản đóng gói. |

## Cập nhật tầng giao diện Desktop & Web trên nhánh `feat/ui-refresh-festive` ngày 18/12/2026

| Phạm vi | Đã kiểm chứng | Còn cần kiểm tra |
|---|---|---|
| ARC04, F504, NT02, D26, D49 | `tests/test_festive_ui_bridge.py` (11 ca) cùng toàn bộ **342/342 ca** pytest xác nhận tài nguyên 100% nội bộ (không CDN/Google Fonts), không có HTML sink hay inline event handler, giữ nguyên `DASHBOARD_CSP`, đồng bộ âm thanh qua TLS gắn SPKI pin và tương thích đầy đủ 19 ca `test_dashboard_*` cùng `test_child_board.py`. | Kiểm tra hiển thị trực quan cửa sổ Edge WebView2 ở các mức phóng đại DPI khác nhau trên Windows 10/11 và thiết bị di động thật. |

## Kiểm tra liên kết giao diện ngày 17/12/2026

| Phạm vi | Đã kiểm chứng | Còn cần kiểm tra |
|---|---|---|
| NT03, F107, F302 | Chrome, Tk và FastAPI qua HTTPS cục bộ. Tìm yêu cầu cũ sau trang 50 mục, phản hồi chặn nhầm, nhận nhiệm vụ đã nộp, duyệt 15 phút xin thêm và 15 phút thưởng. Hạn mức 35 phút thành 65 phút. | Mất kết nối dài và nhận phản hồi trên máy đã cài dịch vụ. |
| NT04, NT05, F303, F404 | Luật ứng dụng và miền từ web hiện đúng lý do trên Tk. So sánh báo cáo tuần và các trường nhật ký qua `test_child_board.py`. Kiểm tra gói IPC dài. | Đối chiếu trên máy thứ hai, dùng bộ lọc thật trong VM. |
| F507, ARC04 | Phạm vi đọc của bản xem trước, tách hồ sơ và xóa nội dung cũ khi hủy ghép. Chrome kiểm tra bản xem trước ở 320, 390, 1440 px và trang phụ huynh ở 390, 1440 px. | Thiết bị di động thật và Windows với DPI cao. |

## Xem trước cho phụ huynh ngày 16/12/2026

| Phạm vi | Bằng chứng tự động | Còn cần kiểm tra trực tiếp |
|---|---|---|
| NT03, NT05, F404, F507, ARC04, DEL03 | `test_dashboard_ui6.py` kiểm tra quyền đọc, lọc hồ sơ, ẩn dữ liệu và giữ phiên phụ huynh. `test_task5.py` kiểm tra yêu cầu từ thiết bị. `test_child_board.py` kiểm tra ghép đôi và kết nối lại không gọi trình duyệt. Chrome đã thử ở màn hình máy tính và chiều rộng 390 px. | Kiểm tra trên điện thoại và Máy Con đã cài gói mới. |

## Bảng của trẻ trên Windows ngày 16/12/2026

| Phạm vi | Bằng chứng tự động | Còn cần kiểm tra trực tiếp |
|---|---|---|
| NT01, NT05, F1, F3 | `tests/test_child_board.py` đối chiếu lịch, hạn mức, nhóm web với dashboard, kiểm tra quyền thiết bị, phản hồi và 15 phút thưởng. Bố cục thử ở 420, 780 và 1040 px. | Ghép đôi bằng Tray trên VM, so sánh với máy phụ huynh, thử DPI lớn và mất mạng. |

## Minh bạch nội dung trên Máy Con ngày 16/12/2026

| Phạm vi | Bằng chứng tự động | Còn cần kiểm tra trực tiếp |
|---|---|---|
| NT04, NT05, F2, F3 | `tests/test_child_board.py` và `tests/test_profile_presets.py` kiểm tra danh mục, giờ mở lại, lý do chặn, giới hạn ứng dụng, quyền theo hồ sơ và hiển thị dữ liệu cũ. | Đổi quy tắc từ máy phụ huynh, so sánh nội dung trên Tray với web và thông báo khi chặn thật trong VM. |

## Bổ sung ngày 16/12/2026 cho PR #17

| Phạm vi | Bằng chứng tự động | Còn cần kiểm tra trực tiếp |
|---|---|---|
| F504 – TLS và SPKI pin | `tests/test_tailscale_https.py` kiểm tra giữ chứng chỉ LAN cho tên cũ, chuyển sang IP và giữ chứng chỉ đang chạy khi cặp mới sai tên hoặc ngoài thời hạn. | Kiểm tra Agent đã ghép thật và trình duyệt điện thoại khi gia hạn qua Tailscale. |
| NT2 – Giảm dữ liệu công khai | Kiểm thử xuất ZIP và `--prepare-only` xác nhận không gọi Tailscale. | Khi cấp chứng chỉ cho dashboard, tên máy và tailnet vẫn được công khai theo cơ chế Certificate Transparency. |

## Đối chiếu ngày 13/12/2026

Nguồn là [đề bài Word](requirements/DoAn_UD_QL_SD_PC_TreEm.docx). Kết quả dưới đây cập nhật các mốc cũ trong bảng chi tiết. 268 ca tự động đạt trên Windows, không có ca bỏ qua. [Nhật ký chạy](PROGRESS.md)

| Phạm vi | Đã kiểm tra | Còn cần kiểm tra trực tiếp |
|---|---|---|
| NT1–NT6, F1 | Bộ đếm, 180 giây, 336 ô lịch, cảnh báo, offline và hạn mức chung. Giả lập Tray xuất hiện sau 20 giây và mất tín hiệu sau khi đã chạy. | Đăng nhập lần đầu trên máy sạch, biểu tượng và thông báo thật, khóa Windows, sai số một giờ, nhiều máy. |
| F2 | DNS loopback với máy phân giải mô phỏng cho kết quả đúng 50/50, chặn 13/13, cho phép 37/37, chặn nhầm 0/20 miền giáo dục. Đúng 10/10 ca bổ sung. Danh mục 229 mục, 9 nhóm, 168 mục còn chờ rà soát nguồn. | DNS cổng 53, SafeSearch trong trình duyệt, DoH, đổi DNS, kết nối đang mở, giới hạn của VPN và khôi phục sau gỡ. |
| F3 | Schema 7 trường, 9 loại, báo cáo, CSV, lưu 90 ngày và xử lý yêu cầu xóa. | Theo dõi máy ngoại tuyến kết nối lại, xác nhận xóa trên Agent thật và giao diện trẻ. |
| F4, F5 | HTTPS/WSS, ghép đôi, pin, chữ ký chính sách, phân quyền, phiên, nhật ký và IPC. Migration đến 0006. | ACL, DPAPI của LocalSystem, gỡ có xác thực, đo chính sách trong 60 giây và lệnh khẩn dưới 5 giây. |
| M1–M6 và bàn giao | Có công cụ đo, kiểm thử xử lý lỗi và đồng hồ mô phỏng. README hướng dẫn hai máy. | Cần bằng chứng VM, bắt gói, so sánh kỹ thuật, đo tối thiểu 30 mẫu mỗi chỉ số và thử cài trong 15 phút. Báo cáo và video để giai đoạn bàn giao. |
| Tailscale | Đã thử nút trên giao diện, lắng nghe riêng IP VPN, dashboard HTTP 200, đăng nhập, tạo mã, CA và pin gói Máy Con ngay trên máy chủ. | [Dùng thiết bị thứ hai và điện thoại 4G/5G](TAILSCALE.md#kiểm-tra-trên-wi-fi-và-mạng-di-động). |

Ngày lập: 2026-11-12. Phạm vi gồm toàn bộ DOCX gốc, các bổ sung MASTER_PROMPT và ràng buộc AGENTS. Mọi yêu cầu được phép đều trong kế hoạch triển khai; mức NÊN CÓ/CÓ THÌ TỐT giữ nguyên mức gốc để truy vết, không phải lý do bỏ tính năng.

## Nguồn và quy ước

- **D**: [DoAn_UD_QL_SD_PC_TreEm.docx](requirements/DoAn_UD_QL_SD_PC_TreEm.docx), SHA-256 `B7D073673F54B919CF131BBD45FA58A3E65E54EDCA1A93E2FA7D3D0D6CD7F1AE`.
- **M**: [MASTER_PROMPT.md](MASTER_PROMPT.md), SHA-256 `7F59DCFB693B984B390851D29431EE61B5FC701271722AE08C77C239237ED5E1`.
- **A**: [AGENTS.md](../AGENTS.md), SHA-256 `44A1E85AF032A87819EDDB9289607AAE69B85CECC477E964E57E057E2AEA40BC`.
- TnRm = bảng thứ n, hàng m (tính header); Pn = đoạn cấp body thứ n trong OOXML. Định vị không dựa trên số trang cached trong footer.
- **B** = BẮT BUỘC; **N** = NÊN CÓ; **T** = CÓ THÌ TỐT; **C** = CẤM. Bổ sung bắt buộc theo M/A được ghi rõ nguồn, không gán nhầm là yêu cầu nguyên văn DOCX.
- Module: **S** server; **Agt** agent; **UI** dashboard/tray; **Ops** setup/cleanup; **QA** tests/evidence/docs. Phase P00–P14 ở [kế hoạch](IMPLEMENTATION_PLAN.md). Test `V-<ID>` là định danh kiểm chứng dự kiến, chưa phải test đã chạy.
- Các hàng dưới đây giữ acceptance dự kiến của kế hoạch gốc; kết quả tự động/backend/P07/F1 cập nhật ở các bảng bằng chứng cuối file. F1: **F1 IMPLEMENTATION COMPLETE – WINDOWS E2E PENDING**, 30/30 test F1 và 56/56 toàn repository (0 fail/skip); các V-ID Windows chưa chạy vẫn **NOT TESTED**. Ba sản phẩm học thuật FNL01–03 được **hoãn ngoài đợt phát triển**; không phải NOT APPLICABLE. Cấm được kiểm tra như yêu cầu phủ định, không phải chức năng sẽ xây.

## Bối cảnh và kiến trúc gốc

| ID | Mức | Yêu cầu và nguồn | Module / phase | Acceptance và bằng chứng dự kiến |
|---|---|---|---|---|
| GEN01 | B | Nhóm 3 sinh viên, 6 tuần, Windows 10/11 x64; sản phẩm và vấn đáp cá nhân — D T1R2–6 | QA P00/P14 | V-GEN01: kế hoạch 6 tuần, VM cả hai OS, người phụ trách và bằng chứng chạy sạch |
| LO01 | B | Kiến trúc client–server và giao thức cấu hình/sự kiện — D P5 | S/Agt P01/P04/P06 | V-LO01: giải thích component, sequence, contract và fault boundaries |
| LO02 | B | Kiểm soát DNS/process Windows — D P6 | Agt P09/P10 | V-LO02: tích hợp thật trên VM, giải thích tầng kiểm soát |
| LO03 | B | Phân tích bypass và biện pháp tương xứng — D P7 | QA P13 | V-LO03: kết quả 9 kỹ thuật, giới hạn rõ |
| LO04 | B | Auth, encryption, authorization, audit, data minimisation — D P8 | S/Agt P02/P06/P12 | V-LO04: security suite và inventory dữ liệu |
| LO05 | B | Liên hệ khung pháp lý Việt Nam với quyết định mã nguồn — D P9/P40 | QA P02/P14 | V-LO05: consent record, privacy purpose và rà soát pháp lý trước ngoài lab; không coi pairing là đủ tuân thủ |
| LO06 | B | Đo, thử và bảo vệ lựa chọn kỹ thuật — D P10 | QA P13/P14 | V-LO06: dữ liệu đo thật, phương pháp, tái lập |
| ARC01 | B | Service LocalSystem, pywin32/psutil, SCM Recovery — D sơ đồ §4.1, T3R2 | Agt P07/P13 | V-ARC01: service thật, khởi động/recovery có minh bạch |
| ARC02 | B | Tray quyền user, IPC, không hiển thị từ Session 0 — D T3R3; M III | Agt/UI P07 | V-ARC02: SID/peer authentication, session lock thật, không UI Session 0 |
| ARC03 | B | FastAPI/Uvicorn TLS, SQLite/SQLAlchemy WAL, pagination/rate limit — D T1/T3R4 | S P01/P02 | V-ARC03: runtime thật, FK/WAL, giới hạn truy vấn và tải |
| ARC04 | B | Web phụ huynh và child-view dùng được trên điện thoại — D T3R5/T8R4; M III | UI P11 | V-ARC04: viewport nhỏ, API thật, đọc/ghi và accessibility cơ bản |
| ARC05 | B | Cache policy và queue SQLite ProgramData, ACL SYSTEM/Administrators ghi — D T3R6 | Agt P07/P08 | V-ARC05: Standard User không sửa DB/secret, offline durable |
| ARC06 | B | Stack và cấu trúc tối thiểu M III–IV, Jinja2/HTMX, PySide6, named pipe | Toàn bộ P01–P14 | V-ARC06: map thư mục, dependency pin, không thay stack chủ chốt |
| NET01 | B | Pairing 8 ký tự, 10 phút, fingerprint, access/refresh, consent — D P40; M XII | S/Agt P02/P07 | V-NET01: một lần, hết hạn, brute force, owner binding |
| NET02 | B | Heartbeat mỗi 60s, version/quota/status, GET policy khi lệch — D P41; M XI | S/Agt P04/P08 | V-NET02: nhịp 60s, xác thực timestamp, lease reconciliation |
| NET03 | B | WS lock/unlock/add15 dưới 5s — D P42; M XIII | S/Agt P04/P07 | V-NET03: command lifecycle ACK trạng thái thật, retry không lặp |
| NET04 | B | Offline policy/cache/count/queue, batch idempotency — D P43 | S/Agt P03/P06/P08 | V-NET04: ngắt mạng, reboot, gửi lại không nhân usage/event |
| NET05 | B | Quyết định hết hạn N ngày — D P44; M XV/A §4: N=3 fail-open | Agt P08 | V-NET05: 72h trusted elapsed, thiếu clock qua reboot, không activity khi open |

## Sáu nguyên tắc minh bạch

| ID | Mức | Yêu cầu và nguồn | Module / phase | Acceptance và bằng chứng dự kiến |
|---|---|---|---|---|
| NT01 | B | Icon khi agent chạy, thông báo startup, màn hình giải thích cho trẻ — D T2R2; M II | UI/Agt P07 | V-NT01: quan sát phiên thật; kill tray/shell thì cleanup và dừng; no-session chỉ chờ |
| NT02 | B | Chỉ metadata app/domain/duration/time — D T2R3; M II/XIX | S/Agt P06/P12 | V-NT02: schema/log/DB/traffic không có nội dung cấm |
| NT03 | B | Xin giờ, báo chặn nhầm, mọi yêu cầu có trạng thái/phản hồi — D T2R4; M XIV | S/UI P05/P11 | V-NT03: gửi/duyệt/từ chối/lịch sử, offline queue và response |
| NT04 | B | Giải thích đối tượng, lý do và ai đặt rule khi chặn — D T2R5 | Agt/UI P09–P11 | V-NT04: app dialog, DNS tray, HTTPS lab page; không giả lỗi Internet |
| NT05 | B | Trẻ xem cùng báo cáo và audit luật của mình — D T2R6; M XX/XXII | S/UI P06/P11 | V-NT05: số liệu khớp parent, bảo vệ IP/security fields và trẻ khác |
| NT06 | B | Miễn chặn trường học/nguồn hỗ trợ 111/cứu hộ; không cản emergency OS — D T2R7 | Agt P04/P09/P10 | V-NT06: allowlist trước block; không tuyên bố browser trên lock screen; kiểm tra safety OS |

## Chức năng F1

| ID | Mức | Yêu cầu và nguồn | Module / phase | Acceptance và bằng chứng dự kiến |
|---|---|---|---|---|
| F101 | B | Quota ngày thường/cuối tuần — D T4R2; M VI | S/Agt P03/P08 | V-F101: quota 180s, bắt đầu lock tại deadline, xác nhận khóa và ghi latency riêng |
| F102 | B | Lịch 7×48, ngoài lịch khóa ≤5s — D T4R3 | S/UI/Agt P04/P08/P11 | V-F102: mọi biên slot/ngày, ngoài lịch thắng grace |
| F103 | B | Chỉ dùng thực, không tính locked/idle >5 phút — D T4R4 | Agt P08 | V-F103: đo độc lập 1h sai số ≤±30s, sleep/resume và input không thu phím |
| F104 | B | Cảnh báo 10/5/1 phút, ân hạn 60s — D T4R5; M §6.3 | Agt/UI P08 | V-F104: 180s gồm phút lưu bài cuối, quota dài đủ 3 mốc, restart không lặp |
| F105 | B | Chống lùi giờ kéo dài quota — D T4R6; M XVI | S/Agt P03/P08 | V-F105: lùi 3h không tăng quota, audit riêng, reboot không tạo grant mới |
| F106 | N | Ngân sách nhóm ứng dụng, hai counter độc lập — D T4R7; M §6.8 | S/Agt P03/P09 | V-F106: game trừ chung+nhóm, học chỉ trừ chung; foreground, nhóm hết không khóa cả máy |
| F107 | T | Nhiệm vụ thưởng giờ — D T4R8; M §6.9 | S/UI P05/P11 | V-F107: duyệt lặp/concurrent chỉ thưởng một lần, đúng ngày, không tự vượt lịch |
| F108 | B | Mở rộng M V/VI: quota chung, additive, online/offline escrow | S/Agt P03/P08 | V-F108: hai máy online/offline không cấp vượt ngân sách; ACK mất/crash không giải phóng sớm |
| F109 | B | M §6.5: reset theo timezone, tách nửa đêm | S/Agt P03/P08 | V-F109: UTC/local boundary, boot/time không tin cậy không reset |
| F110 | B | M §6.1/6.4: unlimited có cấu hình, UI quota/reward/schedule copy | S/UI P04/P11 | V-F110: null-unlimited khác 0; copy ngày và preset không làm sai 336 slot |

## Chức năng F2

| ID | Mức | Yêu cầu và nguồn | Module / phase | Acceptance và bằng chứng dự kiến |
|---|---|---|---|---|
| F201 | B | Allow/block app theo tên và SHA-256 — D T5R2; M VII | Agt P09 | V-F201: copy Notepad rename game.exe vẫn đúng hash; cache invalidation/file lỗi |
| F202 | B | Kill process vi phạm và giải thích — D T5R3 | Agt/UI P09 | V-F202: đúng SID/PID, không kill critical OS, dialog với actor/reason |
| F203 | B | DNS 127.0.0.1:53, domain và subdomain — D T5R4; M VIII | Agt P10 | V-F203: UDP/TCP, label boundary, IPv4/IPv6, timeout/cache/rollback |
| F204 | B | Hiệu quả bộ 50, ≥95%, 0 false positive trên 20 giáo dục — D T5R4/P52; M §8.4 | QA P10/P13 | V-F204: ≥48/50 đúng, recall blocked ≥95%, 0/20 FP; báo mẫu số và ca chưa chạy |
| F205 | B | Sáu nhóm, ≥200 mục, default 6–11 tuổi — D T5R5; M §8.3 | S/QA P04/P10 | V-F205: đủ sáu nhóm/200 mục có nguồn/xác minh; safe synthetic gắn nhãn rõ |
| F206 | B | SafeSearch bằng DNS — D T5R6; M IX | Agt P10 | V-F206: mapping nhà cung cấp hỗ trợ, nslookup+browser trước/sau flush cache |
| F207 | N | DoH endpoint, canary NXDOMAIN, browser policy — D T5R7 | Agt/Ops P10/P13 | V-F207: bật Chrome DoH và custom resolver, kết quả/giới hạn, script VM |
| F208 | N | Ngăn cấu hình DNS thủ công hoặc nêu giới hạn — D T5R8 | Ops/Agt P10/P13 | V-F208: Standard User đổi 8.8.8.8 bị từ chối hoặc vẫn lọc; admin bypass ghi rõ |
| F209 | T | HTTP/HTTPS path proxy hoặc WFP — D T5R9; M X chọn proxy | Agt P10 | V-F209: lab /allowed thành công, /blocked giải thích; TLS/CA/proxy lỗi và gỡ; ngoài scope không decrypt |
| F210 | B | M VII: system safety > hash > name > group > default | Agt P09 | V-F210: rule xung đột, inaccessible executable, PID reuse, không lưu path |
| F211 | B | M VIII/IX: phục hồi DNS, DoH limits, resolver kiểm soát | Ops P10/P14 | V-F211: crash/pause/fail-open/uninstall trả mạng dùng được, không external activity export |
| DATA01 | B | Phụ lục 20 education/10 entertainment/8 social/7 game/5 DoH/10 simulated — D T9R2–7 | QA P10/P13 | V-DATA01: 60 mục, 50 chính+10 bổ sung; miền an toàn, không truy cập adult |

## Chức năng F3 và F4

| ID | Mức | Yêu cầu và nguồn | Module / phase | Acceptance và bằng chứng dự kiến |
|---|---|---|---|---|
| F301 | B | Bảy field, chín type, subject app hoặc domain — D P54; M XIX | S/Agt P06 | V-F301: DB/API đúng field set, enum đóng, reject extra, eTLD+1 PSL co.uk |
| F302 | B | Parent ngày/tuần, top10 apps/domains, blocks, requests — D P55 | S/UI P06/P11 | V-F302: aggregate khớp dữ liệu thật; DNS query count không phải thời lượng web |
| F303 | B | Hôm nay em đã dùng gì, cùng dữ liệu, ngôn ngữ/hình phù hợp — D P56 | UI P11 | V-F303: parity parent/child, icon minh họa local, quyền đọc |
| F304 | B | Retention 90 ngày, tự xóa, nút xóa server và cache — D P57; M XXI | S/Agt P12 | V-F304: purge/boundary/queue/backup, pending offline, anti-resurrection |
| F305 | B | PRIVACY bảng từng field–purpose–retention–viewer — D P58/T8R8 | QA P12/P14 | V-F305: inventory toàn schema, phiên bản cho trẻ; field vô mục đích bị bỏ |
| F306 | N | Báo cáo tuần PDF hoặc CSV; chọn CSV — D P59; M XX | S/UI P06/P11 | V-F306: UTF-8, timezone, ownership, formula injection, khớp dashboard |
| F307 | T | Nghỉ mắt 20-20-20 — D P60; M §6.10 | Agt/UI P08 | V-F307: 20 phút active, nhắc 6m/20s, không tự khóa, không nhắc khi locked |
| F401 | B | 1 parent:n children:m devices — D P62; M V | S P02 | V-F401: ownership, nhiều profile/device, không trộn quota |
| F402 | B | Policy ≤60s; command ≤5s — D P63; M XI/XIII | S/Agt P04/P13 | V-F402: đo từ save đến apply; WS hỏng có poll, offline báo pending |
| F403 | B | Version + integrity HMAC/chữ ký — D P64; M XI | S/Agt P04/P08 | V-F403: tamper, rollback, wrong-device/key, rotation, canonical vectors |
| F404 | B | Audit actor/time/IP/old/new, trẻ xem luật — D P65 | S/UI P02/P11 | V-F404: audit atomic mọi mutation, redaction secret, child view từ cùng nguồn |
| F405 | N | Uninstall bằng mật khẩu parent trên máy trẻ, có log — D P66; M XXIV | Ops P12/P14 | V-F405: reauth/revoke/restore, offline admin recovery hợp pháp, không chống gỡ |
| F406 | T | Parent pause toàn kiểm soát 2h có log — D P67; M XVIII | S/Agt/UI P05/P08/P11 | V-F406: toàn thiết bị, tự hết/hủy, không quota/activity, lock_now mới thắng |
| F407 | B | M XIII/XIV: unlock mặc định 15m, requests lifecycle, command dedup | S/Agt/UI P04/P05 | V-F407: unlock chỉ bỏ OGK restriction, Windows vẫn cần credential; request trước khóa và response sau |

## Bảo mật F5

| ID | Mức | Yêu cầu và nguồn | Module / phase | Acceptance và bằng chứng dự kiến |
|---|---|---|---|---|
| F501 | B | Argon2id/scrypt, ≥10 ký tự, 5 sai khóa 15m, IP limit — D T6R2; M chọn Argon2id | S P02 | V-F501: boundary/concurrency, generic error, không plaintext |
| F502 | T | TOTP là điểm cộng — D T6R2; M §22.3 yêu cầu đầy đủ | S/UI P02/P11 | V-F502: secret CSPRNG, QR local, 6 số/30s, confirm, anti-replay/rate limit, recovery một lần |
| F503 | B | Cookie HttpOnly/Secure/Lax, 12h, logout server, CSRF mọi ghi — D T6R3 | S/UI P02/P11 | V-F503: fixation/expiry/logout, thiếu token/Origin sai bị từ chối |
| F504 | B | TLS1.2+, CA lab, pinning và reject mismatch — D T6R4 | S/Agt/Ops P02/P07/P12 | V-F504: hostname/chain/pin, substitution và pin rotation, không verify=false |
| F505 | B | Access 15m+refresh, device binding, revoke — D T6R5; M XII | S/Agt P02 | V-F505: refresh rotation/replay, expiry/revoke, không plaintext token server |
| F506 | B | AES-GCM, env/DPAPI keys, hash device secrets — D T6R6 | S/Agt P02/P07/P12 | V-F506: nonce unique/AAD, ciphertext tamper, key missing/rotation, ACL |
| F507 | B | parent/child-view/admin; ownership tại query chống IDOR — D T6R7 | S P02/P11 | V-F507: mọi object/query/export/WS kiểm scope, admin không đọc activity mặc định |
| F508 | B | Trẻ Standard User; ACL chỉ SYSTEM/Admin ghi — D T6R8 | Agt/Ops P07/P12 | V-F508: ghi cache/IPC giả bị từ chối; tray không có quyền admin |
| F509 | B | STRIDE ≥8 gồm trẻ tấn công và stalkerware — D T6R9; M XXIII 14 tình huống | QA P12/P13 | V-F509: 14 threat có mitigation/residual/test, ASVS checklist |
| F510 | B | Không ẩn, không hiển thị icon thì tự dừng; phạm vi hợp pháp — D T6R10 | Agt/QA P07/P14 | V-F510: thiếu tray dừng an toàn, docs mô tả consent/authorized lab |
| F511 | B | M XXII: authenticated IPC, sensitive audit redaction, server-side checks | S/Agt P07/P12 | V-F511: forged pipe JSON/WS replay/SQLi/CSRF/security logging |

## Kỹ thuật đào sâu và bàn giao

| ID | Mức | Yêu cầu và nguồn | Module / phase | Acceptance và bằng chứng dự kiến |
|---|---|---|---|---|
| M01 | B | Luồng browser→stub→proxy→lookup→response + packet capture — D T7R2 | QA P10/P13 | V-M01: trace và Wireshark/tcpdump thật trong VM, không agent screen capture |
| M02 | B | hosts/DNS/HTTP(S)/WFP theo 5 tiêu chí — D T7R3 | QA P13 | V-M02: accuracy, HTTPS, cost, bypass, performance; lý do DNS chính, chưa viết PDF cuối |
| M03 | B | ≥7 bypass; danh sách gốc có 9 — D T7R4 | QA P13 | V-M03: thử đủ manual DNS/DoH/DoT/VPN/IP/Safe Mode/USB/account/process, actual result/mitigation |
| M04 | B | CPU/RAM idle/peak, DNS p50/p95 có/không agent, policy latency, ≥30 mẫu/mỗi đo — D T7R5 | QA P13 | V-M04: raw samples/method/config, không chỉ giá trị tổng hợp |
| M05 | B | Mất mạng/server down/agent terminated, mong đợi/thực tế/recovery — D T7R6 | QA P13 | V-M05: fault injection và thời gian phát hiện/khôi phục |
| M06 | B | Monotonic/server heartbeat/threshold chống chỉnh giờ — D T7R7 | Agt/QA P08/P13 | V-M06: drift >120s, rollback 3h, reboot/offline anchors |
| DEL01 | B | Agent source/requirements/hướng dẫn service trên Windows sạch — D T8R2 | Ops P14 | V-DEL01: clean install Windows 10/11 x64, chạy service/tray thật |
| DEL02 | B | FastAPI/migration/seed/demo account README — D T8R3 | S/Ops P01/P14 | V-DEL02: DB mới/upgrade, seed idempotent, credential demo không là secret thật |
| DEL03 | B | Dashboard phụ huynh/trẻ trên điện thoại — D T8R4 | UI P11/P14 | V-DEL03: menu M XXVII đầy đủ, không mock endpoints |
| DEL04 | B | ≥15 unit +5 integration, ảnh kết quả — D T8R5; M XXVIII | QA P01–P14 | V-DEL04: tối thiểu 28 nhóm unit và 12 luồng integration M, log/screenshot thật |
| DEL05 | B | PRIVACY có bản trẻ, THREATMODEL STRIDE+ASVS, AI_USAGE kiểm chứng — D T8R8–10 | QA P12/P14 | V-DEL05: đầy đủ, AI tool/phần sử dụng/cách verify; không tạo trong P00 |
| DEL06 | B | README cài trong 15 phút máy sạch — D T8R12; M XXXI | Ops P14 | V-DEL06: timed rehearsal từ prerequisites đã công bố, không sửa mã; setup retry/rollback |
| DEL07 | B | M IV/XXVI/XXVIII: ARCHITECTURE/API/POLICY_PROTOCOL/TEST_PLAN, OpenAPI, scripts, .env.example | QA P01–P14 | V-DEL07: docs khớp implementation, secrets không commit, evidence manifest |
| DEL08 | B | D1 được nhắc ở D T4R5, checklist bổ sung M XXX | QA P13/P14 | V-DEL08: 20 bước MP có expected/actual/evidence, chưa quay video |
| FNL01 | B | BaoCao.docx 20–30 trang, phân công/% đóng góp — D T8R6 | QA sau P14, prompt riêng | V-FNL01: HOÃN ngoài đợt, giữ đủ đầu vào sau phát triển |
| FNL02 | B | BaoCaoKyThuatMang.pdf M1–M6 — D T8R7 | QA sau P14, prompt riêng | V-FNL02: đã có [BaoCaoKyThuatMang.pdf](BaoCaoKyThuatMang.pdf) với số đo M1–M6 |
| FNL03 | B | Video 5–7 phút, phụ đề/thuyết minh Việt — D T8R11 | QA sau P14, prompt riêng | V-FNL03: HOÃN; checklist D1 sẵn sàng |

## Danh mục cấm và ràng buộc quy trình

| ID | Mức | Yêu cầu và nguồn | Module / phase | Acceptance và bằng chứng dự kiến |
|---|---|---|---|---|
| BAN01 | C | Đọc nội dung tin nhắn/email/tài liệu — D P14; NT2 | Toàn bộ P12/P14 | V-BAN01: không có capability thu nội dung, review API/dependencies/log |
| BAN02 | C | Keylog/screenshot/recording/giám sát bí mật — D NT2/F5; M II/A §5 | Agt P07/P12 | V-BAN02: không hook phím để ghi nội dung, không screen capture; idle chỉ elapsed |
| BAN03 | C | Ẩn process/service/rootkit/chống gỡ kiểu mã độc — D P14 | Agt/Ops P12/P14 | V-BAN03: service/process có tên rõ, admin recovery/uninstall hợp pháp |
| BAN04 | C | Gửi dữ liệu trẻ tới bên thứ ba — D P14; M II | S/Agt/UI P12 | V-BAN04: egress audit, không analytics/CDN/QR ngoài; DNS forwarding phân biệt rõ |
| BAN05 | C | Test trẻ thật/máy người khác chưa đồng ý — D P14 | QA mọi phase | V-BAN05: chỉ tài khoản giả/VM ủy quyền, consent checklist khi đổi phạm vi |
| BAN06 | C | Adult websites/domain thật trong bộ test, truy cập/đính kèm — D P52/T9R7 | QA P10/P13 | V-BAN06: inventory safe domains, neutral fixtures, không thử adult |
| BAN07 | C | URL đầy đủ, title cửa sổ, keystroke, screenshot; thu vượt mục đích — D NT2/P54; M II | S/Agt P06/P12 | V-BAN07: schema rejects; logs/CSV/queue/audit không né lệnh cấm bằng bảng khác |
| BAN08 | C | Microphone/webcam/browser content, request body/cookie/auth header — M II/X | Agt P10/P12 | V-BAN08: proxy lab không capture/log; chỉ path in-memory |
| BAN09 | C | Hạ bảo mật Windows, can thiệp emergency/credential provider — M II/XIII; D NT6 | Agt/Ops P07/P12 | V-BAN09: không đổi credential/secure desktop, safety lists |
| BAN10 | C | HTTPS interception diện rộng, phát tán CA private key — M II/X | Agt/Ops P10/P12 | V-BAN10: strict domain scope, no leaf cert ngoài lab, cleanup CA |
| PROC01 | B | Không fake integrations/PASS, không giảm scope MVP — M I/XXXIII; A §6–8 | QA mọi phase | V-PROC01: real results, NOT TESTED/BLOCKED trung thực |
| PROC02 | B | Mỗi phase tests/fix regressions/progress/decisions — A §6–7 | QA mọi phase | V-PROC02: changed files, commands/results, limits/next step |
| PROC03 | C | Push/deploy hoặc đổi OS thật chưa cho phép — A §6 | Ops mọi phase | V-PROC03: chỉ authorized VM, không mutation OS ở P00 |
| PROC04 | B | Giai đoạn 0 chỉ tạo bốn Markdown, không feature code — yêu cầu hiện tại | QA P00 | V-PROC04: inventory chỉ thêm 4 docs, nguồn bất biến, review hoàn tất rồi dừng |
| PROC05 | C | Tạo báo cáo Word/PDF/video cuối trong đợt này — A §8; M I | QA P00–P14 | V-PROC05: FNL vẫn giữ backlog, không tạo artifact cuối |

## Đối chiếu MASTER_PROMPT theo toàn bộ chương

| Chương M | Phạm vi ma trận | Nhận xét so với DOCX |
|---|---|---|
| I–II | GEN01, NT01–06, BAN01–10, PROC01–05 | Mở rộng chi tiết minh bạch; giữ danh mục cấm; giới hạn deliverable theo đợt |
| III–IV | ARC01–06, DEL07 | Cụ thể stack, Session 0, IPC và thư mục; không thay kiến trúc |
| V–VI | F101–110, F401 | Chốt shared additive quota/escrow, grace, timezone; D02–04/C01/C05/C17 |
| VII–VIII | F201–205/F210–211, DATA01 | Hash và DNS; 50/60 được giữ và phân nhóm, C03 |
| IX–X | F206–209, BAN10 | DoH/manual DNS; chọn proxy lab thay WFP trong nhánh “hoặc” |
| XI–XIII | NET01–03, F402–403/F407 | Protocol, enrollment, command, fallback polling; C02 |
| XIV | NT03, F407 | Workflow requests, giới hạn lock screen C09 |
| XV–XVIII | NET05, F105/F406, D01/D16/D20 | N=3, fail-open, clock, precedence/pause; C02/C04 |
| XIX–XX | F301–303/F306, F404 | Bảy field, receipts riêng, PSL, report semantics; C07 |
| XXI | F304–305, D22–23 | Retention/deletion offline, C06/C13/C18 |
| XXII–XXIV | F501–511, F405 | TOTP bắt buộc trong project, 14 threats, uninstall recovery |
| XXV–XXVII | ARC06, DEL07, F401/F404/F507, NT03–05 | DB/API/UI cụ thể trong kế hoạch; thêm request/error/state semantics |
| XXVIII–XXX | DEL04/DEL08, M01–06 | 28 unit topics/12 integrations, Windows thật, benchmark ≥30, D1 bổ sung |
| XXXI–XXXIV | DEL01–07, PROC01–05 | Setup 15m, full acceptance, progress; lệnh lập trình bị scope P00 hiện tại giới hạn |

## Kiểm kê đọc DOCX

Đã đọc tuần tự 80 đoạn body và 9 bảng, 200 ô bảng, 278 text nodes body; đã xét header/footer/footnote/endnote. Không có hình, textbox, media, tracked insertion/deletion hoặc altChunk chứa yêu cầu ngoài phần trích. Footnote/endnote không có văn bản nội dung; footer có số trang cached, không dùng làm bằng chứng pagination. Nguồn không có mục D1 đầy đủ và nhảy số chương, đã ghi C15.

| Bảng gốc | Nội dung | Đã ánh xạ |
|---|---|---|
| T1 | Bối cảnh/stack/nộp | GEN01, ARC03, ARC06, DEL |
| T2 | NT1–NT6 | NT01–NT06, BAN |
| T3 | Thành phần | ARC01–ARC05 |
| T4 | F1 cả ba mức | F101–F107 |
| T5 | F2 cả ba mức | F201–F209 |
| T6 | F5 và TOTP | F501–F510 |
| T7 | M1–M6 | M01–M06 |
| T8 | Tất cả sản phẩm nộp | DEL01–DEL06, FNL01–FNL03 |
| T9 | Phụ lục 60 mục | DATA01, F204–F208, BAN06 |

Các đoạn ngoài bảng LO1–6, danh mục cấm, sơ đồ kiến trúc, vòng đời/enrollment/heartbeat/WS/offline, F3, F4 và quy định dữ liệu thử đều có hàng riêng phía trên. Không đánh dấu hoàn thành sản phẩm dựa trên việc đã lập ma trận.



## Bằng chứng runtime backend nền tảng ngày 2026-11-13

| Yêu cầu | Bằng chứng kiểm thử | Phạm vi |
|---|---|---|
| ARC03, DEL02 | [Foundation](../tests/test_foundation.py), [TLS loopback](../tests/test_tls_integration.py) | SQLite WAL/FK/check, migration, seed và login demo, CA/hostname, TLS tối thiểu. Bàn giao cài sạch ở P14 |
| NET01, F401, F505 | [Policy và thiết bị](../tests/test_policy_device_integration.py) | Một code chỉ một người thắng, timeout/attempt, nhiều thiết bị, ownership, refresh rotation/replay/revoke |
| F403, F404 | [Policy và thiết bị](../tests/test_policy_device_integration.py), [Foundation](../tests/test_foundation.py) | Revision/ETag, outbox và audit, canonical JSON/MAC, rollback/sai thiết bị, key rotation, ẩn IP child-view. SLA và agent cache thuộc các phase sau |
| F501–F503, F507 | [Auth](../tests/test_auth_integration.py), [Policy và thiết bị](../tests/test_policy_device_integration.py) | Argon2id/lockout/IP rate, CSRF/rotation/expiry, TOTP/recovery, roles và truy vấn cách ly. QR UI và SID/tray chưa nghiệm thu |
| F504, F506 | [TLS loopback](../tests/test_tls_integration.py), [Foundation](../tests/test_foundation.py), [Policy và thiết bị](../tests/test_policy_device_integration.py) | CA/hostname, AES-GCM/AAD và hash credential. Pinning và DPAPI tiếp tục được kiểm thử ở mục P07 bên dưới |

## Bằng chứng bổ sung Windows Agent

| Mục | Bằng chứng tự động | Còn cần kiểm chứng |
|---|---|---|
| ARC01–02, F508/F510/F511, NT01 | [IPC Win32](../tests/test_named_pipe_windows.py), [Agent](../tests/test_windows_agent.py): challenge hết hiệu lực, lease Tray và từ chối IPC ngoài allowlist | V-AG01, V-AG03–04, V-AG07: ACL/SID/SCM, icon thật, mất Tray, chuyển user và khóa desktop |
| ARC05, NET01–05, F402–403, F504/F506 | [Agent](../tests/test_windows_agent.py): DPAPI user, pairing HTTPS, hostname/CA/SPKI/WSS scope, policy MAC/rollback/rotation, heartbeat sequence, event queue idempotency và command ACK | V-AG03/V-AG05–06: nhịp/SLA thực, pin rotation trong VM, boot/sleep; counter/lease/escrow ở P03/P08 |
| NT02–06, F407 | [Agent](../tests/test_windows_agent.py): event đóng bảy trường, từ chối URL, request/feedback cùng scope, nguồn report chung và gỡ khóa OGK không đổi trạng thái Windows trong adapter | V-AG02–03: UI/khóa thật; report đầy đủ, điều kiện cấp quota, chặn app/DNS và miễn chặn ở các phase tương ứng |


## Bằng chứng F1 ngày 2026-11-13

Mã ở Bright; [test F1](../tests/test_f1.py), [API hạn mức](API.md#f1--quota-nhiệm-vụ-và-pause), [nghiệm thu Windows](TEST_PLAN.md#nghiệm-thu-trên-windows), [kết quả cuối](PROGRESS.md). Không dùng bảng này để coi Windows E2E là PASS. [JUnit cuối](https://github.com/Chymuoidiem/OpenGuardKids/blob/8d2e43514f12bf405b6dee1aee8fd7146e168e57/docs/evidence/all-bright-final.xml), [phép đo dispatch QPC](evidence/f1-realtime-180-v2.json) (không gọi khóa Windows).

| Yêu cầu | Implementation và bằng chứng tự động | Nghiệm thu Windows còn lại |
|---|---|---|
| F101/F104 | Quota weekday/weekend, null/0, within/after/disabled grace; test deadline 180s, 1200s và cảnh báo 600/300/60; cảnh báo online có hiệu chỉnh unreported usage | Dispatch đến WTS locked 180s trên SCM/Tray thật |
| F102/F110 | Policy và UI 336 checkbox, copy/preset; test mọi slot, schedule thắng grace/pause hết hạn; API ETag và SQLite thật | SLA ngoài lịch đến locked ≤5s |
| F103 | Counter monotonic/awake clock, idle300, lock/pause, fractional foreground; 14.401 điểm cho 14.400 khoảng của giờ giả lập | Đo độc lập một giờ Windows thực, sleep/hibernate/resume và lock/unlock thật |
| F105/F109 | Trusted day Asia/Ho_Chi_Minh, split midnight, không dùng RTC tạo quota, audit lệch120s; reboot mất anchor không mint grant | Rollback RTC/reboot VM và boundary nửa đêm với session thật |
| F106 | Lease common+group atomic, debit/cumulative riêng; test fractional switching; runtime hết nhóm chỉ gọi adapter nhóm, không gửi desktop lock | Dừng app lab thực, PID recycle/safety exemptions và học tập tiếp tục trên VM |
| F107 | Task create/submit/approve; AES-GCM description; approval concurrent/replay một reward; API ownership; UI thật | Flow Tray trong Standard User, thông báo sau approve |
| F108 | Hai connections cạnh tranh, retry, receipt conflict/order, lost response/ACK, crash/reboot, hai ví offline; không timeout refund, không tăng tiền theo máy | Hai VM online/offline/crash Service và đối soát sau khôi phục |
| F406 | Pause 7200 thuộc hồ sơ, hủy, trusted expiry, không trừ/ghi app; control phân phối mọi máy | SCM lock_now/pause cạnh tranh, tự hết hạn thực |
| Nhắc mắt 20-20-20 | Mỗi 1200s active, checkpoint và notification ID riêng; tests idle/locked/sleep không cộng; không phát desktop lock | Hiển thị nhiều chu kỳ trong Tray thật |
| Freshness 72h, NT1–NT6 liên quan F1 | Đúng 259200s fail-open, time-uncertain reboot, không truy thu; UI/tray và event bảy trường; audit riêng | DPAPI LocalSystem/ACL và mất Tray/shell trên VM; retention/deletion toàn hệ thống thuộc P12 |

Xem [kế hoạch kiểm thử](TEST_PLAN.md) để đối chiếu các ca tự động, SCM, Tray, idle và sleep. Windows E2E chưa thực hiện trong lượt chốt này.

## Mốc chuẩn bị VM F1 (2026-11-13)

W-F1-01 đến W-F1-07 **BLOCKED** tại mốc này vì chưa có guest Windows hoàn tất cài đặt. Hai VM đã có snapshot đĩa trống. Regression **56 PASS / 0 FAIL / 0 SKIPPED** thuộc kiểm thử tự động. Dispatch 180 giây, WTS lock, độ chính xác một giờ và các phép đo VM còn **NOT TESTED**. [Bằng chứng](evidence/f1-vm-preflight.json), [checklist](TEST_PLAN.md#nghiệm-thu-trên-windows).

Mốc khôi phục 21:07 UTC+7: W-F1-01 đến W-F1-07 vẫn **BLOCKED** vì cài guest chưa hoàn tất. A đang cài thủ công trên đĩa mới, B giữ nguyên ở 23%. Không có dữ liệu WTS lock hoặc độ chính xác một giờ. [Trạng thái và bằng chứng](evidence/f1-vm-recovery.json).


## Bằng chứng F2

[Hướng dẫn và checklist VM](TEST_PLAN.md#nghiệm-thu-lọc-web) · [JUnit regression](https://github.com/Chymuoidiem/OpenGuardKids/blob/8d2e43514f12bf405b6dee1aee8fd7146e168e57/docs/evidence/f2-regression-final.xml) · [Kết quả từng domain](evidence/f2-domain-results.csv).

| Yêu cầu | Bằng chứng tự động hoặc kiểm tra mã | Nghiệm thu Windows |
|---|---|---|
| F201, F210 | Hash đổi tên tệp giả, invalidation khi thay tệp, lỗi đọc, precedence, safety và dispatch adapter | PASS 29/12/2026 ([Z6](evidence/vm/2026-12-29/manifest.md)) |
| F202 | Block event và IPC view chỉ mang dữ liệu tối thiểu, có lý do/quy tắc/người đặt. Kết thúc chỉ dùng handle đã kiểm tra | PASS 29/12/2026 ([Z6](evidence/vm/2026-12-29/manifest.md)) |
| F203 | UDP/TCP loopback với DNS upstream mô phỏng, hậu tố, TTL, TCP fallback, timeout/FORMERR | PASS 28/12/2026 (UDP, TCP) và 29/12/2026 ([Z5](evidence/vm/2026-12-29/manifest.md)) |
| F204, DATA01 | 50/50 chính, 0/20 dương tính giả giáo dục, 10/10 bổ sung. 37/37 allow và 13/13 block trong bộ chính | PASS 29/12/2026 ([Z5](evidence/vm/2026-12-29/manifest.md)) |
| F205, NT06 | 226 mục, đủ sáu nhóm, nguồn và trạng thái, cổng trường khai báo và tài nguyên khẩn cấp ưu tiên | PASS 29/12/2026 với miền giáo dục và khẩn cấp; cổng trường khai báo chưa thử trên VM |
| F206 | CNAME/A/AAAA của Google/Bing/YouTube và ca cache qua loopback | PASS 29/12/2026 ([Z4](evidence/vm/2026-12-29/manifest.md)) |
| F207 | DoH list, endpoint bổ sung, canary NXDOMAIN. PowerShell script qua parser | PASS 23/12/2026 (Edge) và 28/12/2026 (Chrome) |
| F208, F211 | Script Administrator sao lưu, cấu hình NIC, phục hồi khi gỡ; agent chuyển tiếp khi fail-open/pause | PASS 28/12/2026 ([Y2, Y4](evidence/vm/2026-12-28/manifest.md)); gỡ cài đặt: PASS một phần 29/12/2026 |
| F209 | CONNECT, origin TLS thật, allow/block, CA sai, SNI ngoài phạm vi, proxy ngừng và dữ liệu request | NOT TESTED trên VM |
| NT03, NT04, F404 | Ký/kiểm policy, event F3 bảy trường, child request/feedback qua bảng nghiệp vụ hiện có | PASS 29/12/2026 ([Z6, Z10](evidence/vm/2026-12-29/manifest.md)) |

## Task 5 — F3, F4 và F5

| Yêu cầu | Kết quả trong môi trường hiện tại | Nghiệm thu còn chờ |
|---|---|---|
| F301–F303, F306 | Schema bảy trường/chín loại, domain PSL, dedup theo batch, báo cáo từ ledger và cùng dữ liệu qua API/CSV/child-view. Dashboard Chrome 390 px gọi SQLite thật | Tray thực trên guest W-T5-06 |
| F304–F305 | Retention định kỳ, xóa hồ sơ và tombstone, cache agent xóa trước ACK, tái kết nối thử bằng API và DPAPI. [Quyền riêng tư](PRIVACY.md), [bản dành cho trẻ](PRIVACY_CHILD.md) | W-T5-04 và diễn tập backup/restore |
| F307, F406 | Giữ cơ chế nghỉ mắt và pause 2 giờ của F1. Báo cáo hiển thị giờ thưởng và trạng thái pause | W-T5-06 |
| F401, F403–F404, F407 | Dùng ghép đôi, scope, HMAC và WSS hiện có. Có bảng trạng thái thiết bị, yêu cầu child-view, phản hồi và ACK lệnh cộng giờ | SLA và WTS ở W-T5-02/03 |
| F405, F505 | Gỡ có xác thực parent tại máy, audit, thu hồi token, dừng SCM, phục hồi DNS đã quản lý và xóa dữ liệu. Proxy/CA cấu hình thủ công của lab cần người vận hành hoàn nguyên trước khi xác nhận gỡ | W-T5-05 |
| F501–F507 | Auth, CSRF, session, OTP/recovery, QR nội bộ, token scope, pinning, AES-GCM và phân quyền đã qua API/loopback | Xoay CA/pin trên guest |
| F508, F510–F511 | Duy trì Service LocalSystem, Tray Standard User, ACL, DPAPI và IPC kiểm SID/session/PID | W-T5-01/06 |
| F509 | [Mô hình STRIDE và checklist ASVS](THREATMODEL.md) | Các bài VM và backup ghi riêng trong tài liệu |

Bài kiểm thử mới nằm trong [test_task5.py](../tests/test_task5.py). Xem [phương pháp tổng hợp báo cáo](API.md#cách-tổng-hợp-báo-cáo) và [checklist Windows](TEST_PLAN.md#nghiệm-thu-trên-windows).

## Task 6 — Bảng truy vết tổng hợp (2026-11-14)

Lập lại từ mã nguồn hiện tại, không dựa vào báo cáo các phiên trước. Cột **Tự động** là kết quả pytest của lần regression cuối Task 6 ([JUnit](https://github.com/Chymuoidiem/OpenGuardKids/blob/8d2e43514f12bf405b6dee1aee8fd7146e168e57/docs/evidence/task6-regression.xml)); cột **Nghiệm thu** là trạng thái theo tiêu chí của đề. Trạng thái chỉ dùng PASS / FAIL / NOT TESTED / BLOCKED / NOT APPLICABLE. Mọi tiêu chí cần Windows thật đều **BLOCKED** vì chưa có VM ([danh sách](TEST_PLAN.md#nghiệm-thu-trên-windows)).

### Kiến trúc, giao thức, NT1–NT6

| ID | Mức | Yêu cầu | Mã hiện thực | Test | Tự động | Nghiệm thu | Hạn chế còn tồn tại |
|---|---|---|---|---|---|---|---|
| ARC01 | B | Service LocalSystem, SCM recovery | agent/windows_service.py, scripts/Install-WindowsAgent.ps1 | test_windows_agent.py | PASS | PASS ([VM 20/12](evidence/vm/2026-12-20/manifest.md)) | SCM khởi động lại sau 5 s rồi 30 s; quản trị viên vẫn dừng được dịch vụ |
| ARC02 | B | Tray quyền user, IPC xác thực | agent/tray.py, agent/ipc.py | test_named_pipe_windows.py, test_windows_agent.py | PASS | PASS ([VM 20/12](evidence/vm/2026-12-20/manifest.md)) | Trẻ có thể can thiệp Tray của chính mình (#23 THREATMODEL) |
| ARC03 | B | FastAPI TLS, SQLite WAL, phân trang, rate limit | server/app/main.py, db.py, http.py, serve.py | test_foundation.py, test_tls_integration.py | PASS | PASS (máy dev) | — |
| ARC04 | B | Dashboard phụ huynh/trẻ trên điện thoại | dashboard/index.html, dashboard/dashboard.js | test_task6.py (CSP, sink); Chrome 390 px ở Task 5 | PASS | PASS (Task 5, Chrome) | Không kiểm tra lại bằng trình duyệt trong Task 6 |
| ARC04 (thiết kế phụ huynh) | Theo yêu cầu | Màu theo chức năng, bố cục responsive và trạng thái có nhãn | dashboard/index.html, dashboard/dashboard.js | test_dashboard_shell.py và các ca UI-3 đến UI-6 | PASS | Chrome 320, 390, 768, 1024 và 1440 px | Kiểm tra bằng trình duyệt và dữ liệu thử nghiệm |
| ARC04 (chế độ màu và giao diện trẻ) | Theo yêu cầu | Dashboard sáng/tối, child-view có mục yêu cầu riêng và các khu vực màu nhất quán | dashboard/index.html, dashboard/dashboard.js | test_dashboard_ui6.py và Chrome | PASS | Chrome ở 5 kích thước | Xác minh với hồ sơ và phiên thử nghiệm |
| ARC05 | B | Cache/queue ProgramData, ACL | agent/storage.py, Install-WindowsAgent.ps1 | test_windows_agent.py (DPAPI user) | PASS | PASS ([VM 20/12](evidence/vm/2026-12-20/manifest.md)) | Trẻ không đọc được ProgramData, không ghi được Program Files |
| ARC06 | B | Stack và cấu trúc thư mục | toàn repo; `/dashboard` thêm ở Task 6 | test_task6.py::test_requirements_files_match_lock | PASS | PASS | Không dùng Jinja2/HTMX: trang tĩnh + JS cùng origin |
| NET01 | B | Ghép đôi 8 ký tự 10 phút, fingerprint | server/app/devices.py, agent/runtime.py | test_policy_device_integration.py | PASS | PASS ([VM 28/12](evidence/vm/2026-12-28/manifest.md), [29/12](evidence/vm/2026-12-29/manifest.md)) | — |
| NET02 | B | Heartbeat 60 s, quota đã dùng, GET policy khi lệch | agent_control.py, runtime.py | test_windows_agent.py, test_f1.py | PASS | PASS ([VM 23/12](evidence/vm/2026-12-23/WF102-full/WF102-full-heartbeats.csv): 63 nhịp, trung vị 60,0 s) | — |
| NET03 | B | WS lock/unlock/add15 < 5 s | agent_control.py, runtime.py, tray.py | test_windows_agent.py | PASS | PASS với khóa máy ([VM 28/12](evidence/vm/2026-12-28/manifest.md): 30/30, tối đa 1,53 s); mở giới hạn và cộng 15 phút đạt 29/30 mẫu mỗi loại | Mỗi loại có 1/30 mẫu vượt 5 s (13,2 s và 7,7 s) |
| NET04 | B | Offline cache, batch idempotency | storage.py, quota.py, agent_control.py | test_f1.py, test_task5.py, test_task6.py (headroom, crash) | PASS | PASS với một máy ([VM 28/12](evidence/vm/2026-12-28/manifest.md), Y5) | Chưa thử hai máy cùng ngoại tuyến. Đếm truy vấn DNS có thể thiếu khi offline rất lâu (D47) |
| NET05 | B | N = 3 ngày fail-open | runtime.py (FRESH_SECONDS), quota.py | test_f1.py::test_policy_freshness_exact_72_hours_and_reboot | PASS | NOT TESTED (cần chờ đủ 72 giờ thật) | Reboot offline → fail-open sớm (C04) |
| NT01 | B | Icon, thông báo, màn hình giải thích, không ẩn | tray.py, notices.py, runtime.TrayBridge | test_windows_agent.py::test_freshness_and_tray_loss_suppress_lock | PASS | PASS ([VM 20/12](evidence/vm/2026-12-20/manifest.md), [29/12](evidence/vm/2026-12-29/manifest.md)) | — |
| NT02 | B | Chỉ metadata | protocol.Event, models.events, filter_policy.event_domain | test_foundation.py, test_windows_agent.py, test_task5.py | PASS | PASS (schema/DB/log rà soát) | Log agent chỉ ghi loại lỗi (Task 6) |
| NT03 | B | Xin giờ, báo chặn nhầm, phản hồi | agent_control.py, tray.py, dashboard | test_task5.py, test_f2.py | PASS | PASS ([VM 29/12](evidence/vm/2026-12-29/manifest.md): xin giờ và báo chặn nhầm) | Xin giờ luôn là 15 phút, không chọn số phút |
| NT04 | B | Giải thích khi chặn | filter_policy.Decision, runtime.record_block, lab_https.py, policy.build_payload | test_f2.py, test_request_events.py, test_windows_recheck.py | PASS | PASS trên Windows cục bộ, [trang chặn trong Chrome](evidence/windows/2026-12-29/D114.png) | Đã kiểm tra D114 qua agent và khay thử. Chưa lặp lại toàn bộ phiên Edge trong VM |
| NT05 | B | Trẻ xem cùng báo cáo và nhật ký luật | reports.py, resources.audit_history (mở rộng Task 6) | test_task5.py, test_task6.py | PASS | PASS (API) | — |
| NT06 | B | Miễn chặn trường/111/khẩn cấp | filter_policy (SAFETY_DOMAINS, verified_schools) | test_f2.py | PASS | PASS ([VM 29/12](evidence/vm/2026-12-29/Z5-domains/Z5-safety.log): 111 và cảnh sát PCCC mở được, 20/20 miền giáo dục) | Không mở trình duyệt từ màn hình khóa Windows |

### F1

| ID | Mức | Yêu cầu | Mã hiện thực | Test | Tự động | Nghiệm thu | Hạn chế còn tồn tại |
|---|---|---|---|---|---|---|---|
| F101 | B | Quota thường/cuối tuần; quota 3 phút khóa đúng hạn | server/app/quota.py, agent/quota.py | test_f1.py::test_exact_deadline_warnings_grace | PASS | PASS ([VM 29/12](evidence/vm/2026-12-29/manifest.md): khóa sau 181,33 s với hạn mức 180 s, 660,57 s với 660 s) | — |
| F102 | B | Lịch 7×48, ngoài lịch khóa ≤ 5 s | quota.Counter.step, dashboard | test_f1.py::test_all_336_schedule_slots_and_pause_expiry | PASS | PASS ([VM 29/12](evidence/vm/2026-12-29/manifest.md): khóa sau 0,38 s khi hết khung giờ, đăng nhập lại bị khóa 5/5, tối đa 0,43 s) | — |
| F103 | B | Đếm dùng thật, idle > 5 phút, khóa | quota.py, activity_windows.py | test_f1.py (idle, giờ mô phỏng 14.400 khoảng) | PASS | PASS ([VM 28/12](evidence/vm/2026-12-28/WF102-full/): lệch −9,5 s sau một giờ) | Chưa thử ngủ/thức vì máy ảo không có chế độ ngủ |
| F104 | B | Cảnh báo 10/5/1 phút, ân hạn 60 s | quota.py (warnings, grace_mode) | test_f1.py::test_exact_deadline_warnings_grace | PASS | PASS về thời điểm ([VM 29/12](evidence/vm/2026-12-29/Z2-warnings/run3.log): đúng lúc còn 10, 5 và 1 phút) | D116 đã sửa nội dung cũ và kiểm tra thẻ nhắc bằng Tk trên Windows. Cần lặp lại Z2 trong VM |
| F105 | B | Chống chỉnh đồng hồ | quota.Counter.alert, runtime.now | test_f1.py::test_reboot_no_refund_rollback_and_sleep_fail_open | PASS | PASS ([VM 21/12](evidence/vm/2026-12-21/manifest.md), [28/12](evidence/vm/2026-12-28/manifest.md)) | C04 |
| F106 | N | Ngân sách nhóm, hai bộ đếm | quota (pool group:*) | test_f1.py (các test group) | PASS | PASS ([VM 29/12](evidence/vm/2026-12-29/Z6-app/Z6-group-run2.log): đóng sau 61,13 s với ngân sách 60 s, Windows không khóa) | Quy tắc nhóm theo tên có thể bị đổi tên (#24). Agent không đóng tệp của Windows trong C:\Windows |
| F106 (giờ học website) | Theo yêu cầu | Chỉ dùng pool học khi tab HTTPS học tập ở tiền cảnh hoặc ứng dụng học đã duyệt | agent/browser_study.py, agent/study_extension, agent/quota.py, agent/runtime.py | test_study_time.py, test_profile_presets.py | PASS | Chrome với hồ sơ tạm, hai trang HTTPS local, kiểm tra SID | Còn nghiệm thu SCM và Edge trên guest |
| F106 (nhóm trên dashboard) | Theo yêu cầu | Quy tắc mới chọn Học tập hoặc Giải trí, quy tắc cũ vẫn chỉnh được | dashboard/index.html, dashboard/dashboard.js | test_dashboard_ui3.py và Chrome | PASS | Chrome trên 5 kích thước viewport | Kết quả về thực thi hạn mức trên Agent ở dòng F106 |
| F106 (lịch chung trên dashboard) | Theo yêu cầu | Lưu hạn mức chung khi để trống số phút và hai mốc giờ học, giữ giá trị 0 và xác thực khung giờ riêng | dashboard/index.html, dashboard/dashboard.js | test_dashboard_ui3.py và Chrome | PASS | Chrome trong hồ sơ thử nghiệm | Không đổi định dạng chính sách và lịch tuần |
| F107 | T | Thưởng giờ theo nhiệm vụ | quota.py, runtime | test_f1.py, test_windows_recheck.py | PASS | PASS trên Windows cục bộ. Hai lần duyệt, một lần cộng 900 giây | Chưa chạy với khay của Standard User trong VM |
| F108 | B | Quota chung, lease online/offline, chống double spend | quota.reserve/settle, Counter.renew | test_f1.py và test_sync_fixes.py | PASS | NOT TESTED trên hai máy thật | Hai thiết bị trong bài API nhận lại hạn mức chung hoặc nhóm sau đối soát |
| F109 | B | Reset theo múi giờ, tách nửa đêm | quota.local_day, day_bounds | test_f1.py::test_midnight_weekday_weekend_and_offline_grants | PASS | NOT TESTED trên VM | — |
| F110 | B | Không giới hạn, UI quota/lịch | schemas.Quota (null), dashboard | test_f1.py::test_multi_pool_atomic_decrease_and_unlimited | PASS | PASS (API + Chrome Task 5) | — |
| F1-EYE | T | Nhắc nghỉ mắt 20-20-20 | quota.Counter (eye_seconds) | test_f1.py::test_idle_lock_pause_schedule_and_eye | PASS | PASS ([VM 29/12](evidence/vm/2026-12-29/Z10-request/Z10-eye-reminder-board.png)) | — |
| F1-PAUSE | T | Parent pause 2 giờ | quota.pause, runtime | test_f1.py, test_task6.py (audit trẻ) | PASS | PASS ([VM 29/12](evidence/vm/2026-12-29/Z9-pause/Z9-pause.log): hiệu lực sau 0,25 s, hủy sau 0,44 s) | Chưa chờ hết đủ 2 giờ trên VM |

### F2

| ID | Mức | Yêu cầu | Mã hiện thực | Test | Tự động | Nghiệm thu | Hạn chế còn tồn tại |
|---|---|---|---|---|---|---|---|
| F201 | B | Allow/block theo tên + SHA-256, đổi tên vẫn nhận | filter_policy.decide_app, executable.py | test_f2.py, test_task6.py | PASS | PASS ([VM 29/12](evidence/vm/2026-12-29/Z6-app/Z6-rename.log): Notepad đổi tên game.exe vẫn bị đóng) | — |
| F202 | B | Kết thúc tiến trình + giải thích | activity_windows.block_group, runtime | test_f2.py::test_process_dispatch_needs_verified_identity_and_success | PASS | PASS ([VM 29/12](evidence/vm/2026-12-29/Z6-app/Z6-3-second-start.png)) | — |
| F203 | B | DNS 127.0.0.1:53 UDP/TCP, tên miền con | agent/dns_proxy.py | test_f2.py (UDP/TCP, nhãn) | PASS | PASS ([VM 28/12](evidence/vm/2026-12-28/manifest.md), [29/12](evidence/vm/2026-12-29/manifest.md)) | — |
| F204 | B | ≥ 95% bộ 50, 0 FP giáo dục | domain_catalog.csv, DomainFilter | test_f2.py::test_domain_case (60 ca) | PASS: chính 50/50 (37 allow, 13 block), FP giáo dục 0/20, bổ sung 10/10 | PASS ([VM 29/12](evidence/vm/2026-12-29/Z5-domains/Z5-60-domains.csv): 50/50, chặn 13/13, chặn nhầm 0/20 miền giáo dục, bổ sung 10/10) | Đo bằng tài khoản trẻ qua trình phân giải của Windows |
| F205 | B | Sáu nhóm, ≥ 200 mục | agent/domain_catalog.csv (229 mục) | test_f2.py::test_catalog_safety_and_metadata | PASS | PASS | — |
| F205 (mở rộng UI) | Theo yêu cầu | Ba danh mục bổ sung, công tắc và gán danh mục theo tên miền | agent/filter_policy.py, server/app/schemas.py, dashboard | test_profile_presets.py, test_f2.py | PASS (API và ra quyết định) | Chrome qua HTTPS loopback | DNS Proxy trên Windows guest còn chờ |
| F206 | B | SafeSearch bằng DNS | filter_policy.SAFE_SEARCH, DNSProxy.rewrite | test_f2.py::test_dns_safesearch_warm_cache | PASS | PASS ([VM 29/12](evidence/vm/2026-12-29/manifest.md): nslookup và trang trạng thái trong Edge) | Chỉ Google/Bing/YouTube |
| F207 | N | DoH: endpoint, canary, chính sách browser | filter_policy.DOH_*, Set-F2LabNetwork.ps1 | test_f2.py | PASS | PASS với Edge ([VM 23/12](evidence/vm/2026-12-23/manifest.md)) và Chrome ([28/12](evidence/vm/2026-12-28/manifest.md)) | DoH tùy chỉnh trong ứng dụng khác, proxy và VPN |
| F208 | N | Chặn đổi DNS thủ công | Set-F2LabNetwork.ps1, connection_cutter.py, Standard User | test_connection_cutter.py | PASS | PASS (VM 28/12/2026) | Đã thêm luật firewall cổng 53/853 theo SID của trẻ (D111); đo trên VM 28/12/2026: trẻ vượt được 0/8 đường (trước 8/8), đổi DNS card bị từ chối |
| F209 | T | Proxy HTTPS lọc đường dẫn | agent/lab_https.py | test_f2.py::test_lab_https_connect_tls_and_privacy | PASS | PASS trên Windows cục bộ qua hai kết nối TLS, 200 và 403 đúng đường dẫn | Chưa cài CA vào hồ sơ trình duyệt VM |
| F210 | B | Thứ tự an toàn > hash > tên > nhóm > mặc định | filter_policy, activity_windows (Task 6: chủ sở hữu tệp) | test_f2.py::test_app_priority_and_safety, test_task6.py | PASS | PASS với luật mã băm ([VM 29/12](evidence/vm/2026-12-29/Z6-app/Z6-rename.log)) | Các mức ưu tiên còn lại kiểm bằng ca tự động |
| F211 | B | Khôi phục DNS, giới hạn DoH | Set-F2LabNetwork.ps1, Install (RemoveService) | Kiểm tra cú pháp PowerShell | NOT TESTED | PASS một phần ([VM 29/12](evidence/vm/2026-12-29/manifest.md)): mật khẩu sai bị từ chối, DNS và tường lửa trả về như cũ; lần chạy đầu còn sót thư mục chương trình | Máy khởi động khi chưa có mạng tự lấy lại DNS sau khoảng 2 s (D110) |
| F2-TTL | B (từ F106/F204) | Quota trò chơi web hết khi đã có cache DNS | dns_proxy.clamp_ttl (Task 6) | test_task6.py::test_budgeted_categories_get_short_dns_ttl | PASS | NOT TESTED trên VM | Có xử lý TCP IPv4 theo D68, cần đo trên VM |
| DATA01 | B | Bộ 50 + 10 domain an toàn | tests/f2_domains.csv | test_f2.py::test_domain_suite_sizes | PASS | PASS | — |

### F3, F4, F5

| ID | Mức | Yêu cầu | Mã hiện thực | Test | Tự động | Nghiệm thu | Hạn chế còn tồn tại |
|---|---|---|---|---|---|---|---|
| F301 | B | Event đúng 7 trường và 9 loại | models.events, protocol.Event, runtime | test_request_events.py, test_windows_recheck.py, test_task5.py | PASS | PASS trên Windows cục bộ. D113 ghi đúng hai loại bổ sung và không lặp khi đồng bộ | Chưa chạy lại D113 trong dịch vụ của VM |
| F302 | B | Dashboard ngày/tuần, top 10, số lần chặn, yêu cầu | reports.py, dashboard | test_task5.py | PASS | PASS (API + Chrome Task 5) | Top app cập nhật muộn khi máy offline |
| F303 | B | "Hôm nay em đã dùng gì" cùng dữ liệu | reports.report, dashboard chế độ trẻ, tray | test_task5.py | PASS | PASS ([VM 29/12](evidence/vm/2026-12-29/Z10-request/Z10-3-child-report.png)) | — |
| F303 (danh mục hôm nay) | Theo yêu cầu | Hai nhóm trạng thái website và nguồn thời gian còn lại ở giao diện phụ huynh và trẻ | server/app/reports.py, dashboard/index.html, dashboard/dashboard.js | test_dashboard_shell.py, test_profile_presets.py | PASS | Chrome với dữ liệu thử ở 320 và 1440 px | — |
| F304 | B | Retention 90 ngày, nút xóa server + agent | privacy.py, storage.prune, runtime._deletion_control | test_task5.py, test_task6.py (khôi phục backup) | PASS | PASS ([VM 29/12](evidence/vm/2026-12-29/manifest.md): máy chủ 0 dòng ngay, Máy Con xóa sau 1,2 s khi có mạng và 3,6 s sau khi nối lại) | Không thể xác nhận xóa máy không bao giờ kết nối lại |
| F305 | B | PRIVACY.md dạng bảng + bản cho trẻ | docs/PRIVACY.md, PRIVACY_CHILD.md | Rà soát tài liệu | PASS | PASS | — |
| F306 | N | Xuất báo cáo tuần CSV | reports.weekly_csv | test_task5.py | PASS | PASS | — |
| F307 | T | Nhắc mắt 20-20-20 | xem F1-EYE | xem F1-EYE | PASS | PASS ([VM 29/12](evidence/vm/2026-12-29/Z10-request/Z10-eye-reminder-board.png)) | — |
| F401 | B | 1 phụ huynh : n trẻ : m thiết bị | models.py | test_policy_device_integration.py | PASS | PASS | — |
| F402 | B | Chính sách ≤ 60 s và lệnh khẩn ≤ 5 s | agent_control, runtime | measure_windows.py, test_windows_recheck.py | PASS | PASS trên Windows cục bộ, 30/30 mỗi loại cho đổi chính sách, mở giới hạn và cộng giờ. Khóa máy đạt 30/30 trên VM | Kết quả đo cục bộ không đại diện cho mạng LAN |
| F403 | B | Version + HMAC, từ chối sửa đổi/rollback | policy.py, runtime.verify | test_foundation.py, test_windows_agent.py | PASS | PASS (logic). Chưa thử sửa cache trên VM | — |
| F404 | B | Audit ai/lúc nào/IP/cũ-mới, trẻ xem | http.audit, resources.audit_history | test_foundation.py, test_task5.py, test_task6.py | PASS | PASS | — |
| F405 | N | Gỡ bằng mật khẩu phụ huynh tại máy, có log | devices.authorize_uninstall, agent/uninstall.py, Install-WindowsAgent.ps1 | test_task5.py, test_child_installer.py | PASS | PARTIAL trên [VM](evidence/vm/2026-12-29/manifest.md). Hàm dọn tệp bận mới đạt trên thư mục tạm | Chưa lặp Z8 sau D117 |
| F406 | T | Tạm nghỉ 2 giờ có log | xem F1-PAUSE | xem F1-PAUSE | PASS | PASS ([VM 29/12](evidence/vm/2026-12-29/Z9-pause/Z9-pause.log)) | — |
| F407 | B | unlock 15 phút, vòng đời yêu cầu, chống lặp lệnh | agent_control, runtime._command | test_windows_agent.py | PASS | PASS ([VM 28/12](evidence/vm/2026-12-28/manifest.md): đăng nhập lại bị khóa 30/30, hủy khóa 30/30) | — |
| F501 | B | Argon2id, ≥ 10 ký tự, khóa 15 phút/5 lần, rate limit IP | security.py, auth.py | test_auth_integration.py | PASS | PASS | — |
| F502 | T | TOTP + recovery | auth.py | test_auth_integration.py, test_task5.py | PASS | PASS | — |
| F503 | B | Cookie, 12 giờ, logout server, CSRF | http.py, auth.py | test_auth_integration.py | PASS | PASS | — |
| F504 | B | TLS 1.2+, pinning | serve.py, transport.py | test_tls_integration.py, test_windows_agent.py | PASS | PASS khi ghép đôi trên VM. Xoay pin NOT TESTED trên VM | — |
| F505 | B | Access 15 phút + refresh, thu hồi | devices.py | test_policy_device_integration.py | PASS | PASS | — |
| F506 | B | AES-GCM, khóa env/DPAPI, hash bí mật | security.py, storage.DPAPI | test_foundation.py | PASS | PASS (server); dịch vụ LocalSystem dùng kho DPAPI trên VM ([20/12](evidence/vm/2026-12-20/manifest.md)) | — |
| F507 | B | parent/child-view/admin, ownership ở truy vấn | http.child_query/device_query | test_auth_integration.py, test_policy_device_integration.py, test_task6.py | PASS | PASS | — |
| F508 | B | Trẻ Standard User, ACL | Install-WindowsAgent.ps1, Console.token | Test-WindowsAgentVm.ps1 (chưa chạy) | NOT TESTED | PASS ([VM 20/12](evidence/vm/2026-12-20/E-checkchild.txt), [23/12](evidence/vm/2026-12-23/manifest.md)) | — |
| F509 | B | STRIDE ≥ 8, trẻ tấn công, stalkerware | docs/THREATMODEL.md (14 + 11 phát hiện) | Rà soát | PASS | PASS | — |
| F510 | B | Không chế độ ẩn, thiếu icon thì dừng | windows_service.Console, runtime.TrayBridge, tray.py | test_windows_agent.py | PASS ở bộ giám sát với Windows API mô phỏng | PASS ([VM 21/12](evidence/vm/2026-12-21/B9b/), [28/12](evidence/vm/2026-12-28/manifest.md)) | Tắt khay thì lọc ngừng khoảng 1,8 s cho tới khi khay chạy lại |
| F511 | B | IPC xác thực, redaction, kiểm tra server-side | ipc.py, http.py | test_named_pipe_windows.py, test_auth_integration.py | PASS | PASS (tự động). Chưa thử tiến trình giả trên VM | — |

### M1–M6, bàn giao, danh mục cấm

| ID | Mức | Yêu cầu | Hiện trạng | Nghiệm thu |
|---|---|---|---|---|
| M01 | B | Luồng gói tin + Wireshark/tcpdump | Bắt gói trên loopback và card mạng bằng tshark/Wireshark ([23/12](evidence/vm/2026-12-23/manifest.md), [28/12](evidence/vm/2026-12-28/manifest.md)) | PASS |
| M02 | B | So sánh hosts/DNS proxy/HTTP(S) proxy/WFP | So sánh năm tiêu chí và số đo đi kèm trong [báo cáo kỹ thuật mạng](BaoCaoKyThuatMang.pdf) | PASS |
| M03 | B | ≥ 7 đường vòng | Đã thử các đường vòng bằng tài khoản trẻ, gồm đổi DNS, DoH, DoT, truy cập bằng IP, Safe Mode, tài khoản khác, tắt dịch vụ và khay ([bản kê](evidence/vm/README.md)). VPN chưa thử | PASS |
| M04 | B | CPU/RAM, DNS p50/p95, policy latency, ≥ 30 mẫu | CPU, RAM, DNS và độ trễ chính sách với ít nhất 30 mẫu mỗi phép đo ([28/12](evidence/vm/2026-12-28/manifest.md)) | PASS |
| M05 | B | Mất mạng, server down, agent bị kết thúc | Mất mạng, máy chủ dừng, Agent bị kết thúc: ba lượt mỗi ca ([Y5](evidence/vm/2026-12-28/manifest.md)) | PASS |
| M06 | B | Monotonic, server time, ngưỡng | Lùi 3 giờ và tiến 1 ngày ([21/12](evidence/vm/2026-12-21/manifest.md), [23/12](evidence/vm/2026-12-23/manifest.md), [28/12](evidence/vm/2026-12-28/manifest.md)) | PASS |
| DEL01 | B | Agent + requirements.txt + hướng dẫn | `agent/requirements.txt`, WINDOWS_AGENT.md, cài gói Máy Con bằng launcher trên VM ngày 28/12/2026 | PASS (VM) |
| DEL02 | B | Server, migration, seed, tài khoản demo | Migration 0007 (`cancel_unlock`) qua upgrade → downgrade 0006 → upgrade trên DB sạch (19/12/2026). Tài khoản mặc định và tạo tài khoản trong launcher ghi trong README (D98) | PASS |
| DEL03 | B | `/dashboard` dùng được trên điện thoại | Thư mục `/dashboard` (Task 6); 390 px ở Task 5 | PASS |
| DEL04 | B | ≥ 15 unit + 5 tích hợp, ảnh kết quả | 409 ca tự động đạt ngày 29/12/2026, [ảnh kết quả](../tests/pytest-results.png), [lệnh chạy](TEST_PLAN.md#cách-chạy) | PASS |
| DEL05 | B | PRIVACY (+ bản trẻ), THREATMODEL, AI_USAGE | PRIVACY (có bản cho trẻ), THREATMODEL, [AI_USAGE](AI_USAGE.md) có bảng phần dùng AI, công cụ và cách kiểm chứng | PASS |
| DEL06 | B | README cài trong 15 phút | Một launcher chung, tách dữ liệu vào data/, giữ launcher riêng trong gói Máy Con; chưa đo thời gian trên máy sạch | NOT TESTED |
| DEL07 | B | ARCHITECTURE/API/POLICY_PROTOCOL/TEST_PLAN, .env.example | Có đủ (TEST_PLAN, .env.example thêm ở Task 6) | PASS |
| DEL08 | B | Video demo D1 dài 5–7 phút | Kiểm tra video có phụ đề hoặc thuyết minh tiếng Việt | Chưa kèm video; bản mới sẽ đặt ở `demo/video.mp4` |
| FNL01, FNL03 | B | [BaoCao.docx](BaoCao.docx), video | Báo cáo chính và video demo | Đã có báo cáo chính, chưa kèm video |
| FNL02 | B | [BaoCaoKyThuatMang.pdf](BaoCaoKyThuatMang.pdf), nguồn LaTeX trong `docs/report` | Đo trên máy ảo từ 20 đến 28/12/2026 | Đã có bản PDF |
| BAN01–10 | C | Danh mục cấm | Quét mã/dependency Task 6: không có keylogger, chụp màn hình, đọc nội dung, ẩn tiến trình, URL đầy đủ, analytics; telemetry framework tắt cố định | PASS (rà soát mã); BAN05 phụ thuộc quy trình nhóm |

## Bổ sung 19/12/2026 · Ghi chú kiểm thử 18/12

| Mục | Mức | Nội dung | Kiểm thử tự động | Trạng thái |
|---|---|---|---|---|
| F1 offline (M05) | B | Mất kết nối không khóa Máy Con; đếm giờ trên máy tới hết số dư đã biết; ngân sách offline vẫn là giới hạn (D94) | `tests/test_note_fixes.py` 5 ca bộ đếm | PASS (tự động) · NOT TESTED trên VM |
| F2 / F107 | B | Duyệt "báo chặn nhầm" tự thêm quy tắc cho phép và phát hành chính sách (D95) | `test_approved_false_block_report_allows_domain_and_publishes_policy`, `test_approved_report_turns_parent_block_rule_into_allow` | PASS (tự động) |
| NT01, NT04 | B | Nhật ký thông báo của trẻ, không tự về trang chính, chống "văng" khi dữ liệu lỗi, trạng thái nhiệm vụ "Đã gửi" (D96) | 3 ca Tk trong `test_note_fixes.py` | PASS (tự động) · NOT TESTED trong Tray thật |
| Lệnh từ xa | B | Hủy "Mở giới hạn tạm thời" (`cancel_unlock`, D97) | `test_cancel_unlock_command_is_accepted_and_supersedes_pending_unlock`, `test_agent_cancel_unlock_clears_override` | PASS (tự động) |
| DEL06 | B | Launcher tạo tài khoản phụ huynh, hộp thoại thông tin trẻ, tự dò Python/uv ngoài PATH (D98) | 3 ca launcher + thử `run_app.bat` với PATH chỉ còn `C:\WINDOWS\system32` | PASS (máy phát triển) |
| F2 ứng dụng | B | Widgets và thành phần shell Windows không bị chặn (D99) | `test_widgets_and_shell_components_are_exempt_only_from_windows_locations` | PASS (tự động) · NOT TESTED trên VM |

## Bảng điều khiển phụ huynh (21/12/2026)

| Mục | Mức | Nội dung | Kiểm thử | Trạng thái |
|---|---|---|---|---|
| F2, F4 | B | Thêm tên miền rồi lưu danh sách, mở hoặc hủy mở trên từng thiết bị (D102) | `test_domain_form_adds_to_list_before_final_save`, `test_remote_unlock_tracks_delivery_and_override_per_device`, Chrome | PASS (API và giao diện) |
| F406 | T | Đổi giữa tạm nghỉ và hủy trên cùng một nút của hồ sơ (D102) | `test_ui5_pause_and_audit_remain_scoped`, Chrome sau khi tải lại | PASS (API và giao diện) |
| DEL04, DEL07 | B | Đồng bộ bản nộp và gộp tài liệu giao diện (D112) | [Kết quả theo nhóm](TEST_PLAN.md#kết-quả-ngày-28122026) | 394/394 ca tự động đạt. Nghiệm thu Windows riêng. |
