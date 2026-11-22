# Kế hoạch nâng cấp giao diện OpenGuard Kids

Ngày khảo sát 22/11/2026 trên Bright, nhánh `main`, baseline `6d407fc`. Task UI-1 khảo sát và lập kế hoạch. UI-2 đến UI-7 nâng cấp các màn hình sẵn có theo ngôn ngữ thiết kế của bộ ảnh, giữ cùng FastAPI, API v1, dữ liệu và luồng Windows Agent. Các chi tiết hình ảnh nằm trong [hệ thống thiết kế](UI_DESIGN_SYSTEM.md). Quyền và dữ liệu từng màn hình nằm trong [ánh xạ API](UI_API_MAPPING.md).

## Hiện trạng và cách đếm

| Màn hình hiện có | Điểm vào và chức năng hiện tại | Kế hoạch |
|---|---|---|
| Web 1 · Đăng nhập | `/` hoặc `/f1`, form tài khoản, mật khẩu, TOTP hoặc mã khôi phục | Nâng cấp phân cấp form, lỗi, phiên hết hạn và cách nhập yếu tố thứ hai ở UI-2 |
| Web 2 · Dashboard phụ huynh | Cùng HTML sau xác thực. Menu liên kết neo tới các khu vực trong một trang dài | Nâng cấp theo khu vực ở UI-2 đến UI-5 |
| Web 3 · Chế độ xem của trẻ | Cùng HTML sau khi server đổi phiên. Báo cáo dùng chung DOM, có lịch/quy tắc, yêu cầu, lịch sử và giải thích quyền riêng tư | Nâng cấp ở UI-6 |
| Web 4–5 · Hai trang quyền riêng tư | `/privacy` và `/privacy/child` trả hai tài liệu Markdown dưới dạng văn bản thuần | Giữ đường dẫn và nội dung, đưa liên kết đúng đối tượng vào bố cục mới |
| Tray 1 · Cửa sổ chính | Tkinter/ttk. Trạng thái kết nối, ghép đôi, quota, gửi yêu cầu, trợ giúp 111, minh bạch | Nâng cấp phần trình bày ở UI-6 |
| Tray 2 · Hôm nay em đã dùng gì | Cửa sổ phụ có thông tin thời gian, ứng dụng, nhóm web, phiên bản quy tắc, lịch sử yêu cầu | Nâng cấp phần trình bày ở UI-6 |
| Tray 3 · Nhiệm vụ | Cửa sổ phụ có nhiệm vụ, giờ thưởng, trạng thái và thao tác báo hoàn thành | Nâng cấp phần trình bày ở UI-6 |

**Tổng 8 màn hình hiện có, 6 màn hình đề xuất nâng cấp**. Tính theo điểm đến có nội dung riêng, gồm 5 bề mặt web và 3 cửa sổ Tray. `/` và `/f1` là alias, ba trạng thái web chính cùng dùng một tài liệu HTML. Hộp thoại xác thực lại, ghép đôi, thông báo chặn và trợ giúp thuộc màn hình gọi chúng. Chín ảnh là tám góc nhìn chức năng khác nhau, gồm bảy của phụ huynh và một của trẻ được chụp hai lần.

### Khu vực phụ huynh và phần còn thiếu

| Khu vực | Hiện có | Bố cục dự kiến và khoảng trống |
|---|---|---|
| Tổng quan · ảnh 1 | Chọn hồ sơ, bảng số dư và giữ chỗ, thống kê báo cáo và danh sách thiết bị ở các section khác nhau | Thiếu tổng quan riêng. Gom số liệu hôm nay, khung giờ hôm nay, tình trạng thiết bị, biểu đồ tuần hiện tại và lối vào yêu cầu |
| Ứng dụng và khung giờ · ảnh 2 | Quota, ân hạn, lịch 7×48, sao chép ngày/preset, ngân sách nhóm, CRUD quy tắc trên draft, cấp offline | Chia Thời gian, Lịch tuần và Ứng dụng dưới nhóm điều hướng chung. Thiếu chế độ sửa lịch gọn cho điện thoại, thêm lý do quy tắc ứng dụng nếu schema cho phép |
| Lọc web · ảnh 3 | Tên miền, tên miền con, lý do, hành động mặc định, các checkbox SafeSearch, DoH, cổng trường | Thiếu khu vực lọc web riêng và tóm tắt sáu nhóm. Dùng thao tác thật theo tên miền cùng quy tắc mặc định của backend |
| Báo cáo · ảnh 4 | Số hôm nay, đồ thị meter theo ngày/tuần, top app/domain, nhóm web, lượt chặn, CSV | Tổ chức lại bằng các card, thêm nhãn ngày và đơn vị. Duy trì đủ dữ liệu báo cáo và phân biệt nhóm truy vấn với thời lượng |
| Yêu cầu · ảnh 5 | Điểm vào bằng neo, tạo ở child-view/Tray, danh sách và phản hồi phụ huynh, cộng 15 phút khi duyệt loại thêm giờ | Dùng hàng/card có thời điểm, loại, nút phản hồi, trạng thái chờ/đã xử lý. Hiển thị yêu cầu trong phạm vi hồ sơ đang chọn |
| Điều khiển và thiết bị · ảnh 6 | Trạng thái và lệnh nằm trong từng thiết bị, ghép đôi, thu hồi, cấp offline, pause 2 giờ ở section riêng | Thiếu khu vực điều khiển có ngữ cảnh thiết bị đích. Hiển thị trạng thái nhận và ACK của lệnh, thời điểm cập nhật và trường hợp đợi máy kết nối |
| Hồ sơ và nhóm tuổi · ảnh 7 | Tạo biệt danh, chọn hồ sơ. API đọc/cập nhật hồ sơ hỗ trợ nhóm 6–11 tuổi. Form ghép đôi có checkbox đồng ý | Thiếu hiển thị nhóm tuổi và sửa biệt danh trên UI. Ghép đôi ghi đồng ý của phụ huynh. Ngày đồng thuận riêng của trẻ trong ảnh chưa có dữ liệu để hiển thị |
| Nhiệm vụ, lịch sử, bảo mật, quyền riêng tư | Có giao/duyệt nhiệm vụ, audit, thiết lập/tắt TOTP, xem mã khôi phục, xác thực lại, xóa hồ sơ và kiểm tra ACK | Giữ điểm vào riêng, ưu tiên mục thường dùng trong sidebar và nhóm các mục còn lại. Duy trì khả năng thao tác sau khi đổi bố cục |

### Phần có thể tái sử dụng

- `dashboard/index.html` chứa shell, form, lịch, CSS và phần JavaScript khởi tạo. Giữ cấu trúc form/label, checkbox, bảng lịch, `.scroll`, `.row`, grid báo cáo co giãn, focus outline, vùng `role=status`, `details` và dialog xác thực lại. Tổ chức lại CSS theo token, bố cục và thành phần khi sang UI-2.
- Giữ `api()` cùng origin, bộ sinh/giữ UUID từ `operation()`, `node()` dùng `textContent`, điều phối `init()/load()`, trình diễn policy và lịch, `renderReport()`, `renderDevices()`, theo dõi lệnh `watchCommand()`, `reauth()` và format thời lượng. Tách mã theo màn hình khi cần, giữ sự tương thích với thứ tự khởi tạo và các ID còn được handler tham chiếu.
- Giữ một mô hình dữ liệu báo cáo cho phụ huynh và trẻ. Tách cách trình bày theo vai trò. CSV, thông tin thiết bị và nội dung audit nhạy cảm đi qua phạm vi hiện có của server.
- Giữ Tkinter/ttk, biểu tượng Windows, thông báo khởi động, vòng cập nhật, menu 111, hàng đợi và IPC đã xác thực của Tray. Cập nhật widget trong phần trình bày của `agent/tray.py` và dùng dữ liệu status sẵn có.

### Responsive và trạng thái cần kiểm chứng khi triển khai

- CSS hiện có điều chỉnh ở 600 px, cho nav và báo cáo tự xuống dòng. Trong Chrome lab, trang phụ huynh không tràn ngang toàn trang ở 320, 390 và 1440 px. Riêng bảng lịch rộng 2150 px, trong vùng cuộn 336 px ở viewport 390 px. Checkbox đo được 16×22 px cho cả 336 ô. Chế độ từng ngày dùng hàng 30 phút và giữ chế độ lưới desktop. [Kết quả đo](UI_PROGRESS.md#kiểm-tra-trình-duyệt)
- Menu liên kết neo xuống trang dài có nhiều section. Thanh trạng thái sticky, các nút hành động áp sát khi xuống dòng và mức ưu tiên giữa số liệu, cài đặt, xác nhận chưa rõ. Kiểm tra neo, quay lại từ lịch sử trình duyệt, focus sau chuyển phần, bàn phím mở và nhãn dài ở viewport nhỏ.
- Biểu đồ dùng ba cột trên một hàng. Kiểm tra nội dung thời lượng dài, dữ liệu 0/rỗng và tên app/hash/miền dài. Với Tray, kiểm tra cửa sổ cố định 570×510, cửa sổ dữ liệu 620×480 và wraplength khi tăng DPI hoặc phóng chữ.
- Khi đổi hồ sơ nhanh, `loadReport()` đã chặn phản hồi cũ bằng sequence. Kiểm tra tương tự cho policy, yêu cầu, lệnh đang theo dõi và thông báo. Tránh để người dùng lưu draft của hồ sơ trước. Kiểm tra lại các điểm này trong UI-2 đến UI-7 với tên dài, dữ liệu thật của lab và thiết bị thử.

## Stack chọn cho đợt nâng cấp

Giữ HTML ngữ nghĩa, CSS Grid/Flexbox, JavaScript thuần và Fetch vào FastAPI cùng origin. Giữ Tkinter/ttk cho Tray. DOCX §4.2 và MASTER_PROMPT §3.1 mô tả Jinja2/HTMX trong kiến trúc mục tiêu, còn checkout hiện tại dùng HTML tĩnh và JS, được ghi rõ tại dòng ARC06 của ma trận Task 6. Chọn tiếp tục frontend đã được tích hợp để thay đổi theo từng view, tránh chuyển template/build stack hoặc tải tài nguyên bên ngoài trong đợt UI. Nếu việc nghiệm thu cần tuân thủ nguyên văn đặc tả stack, đưa khác biệt này ra xác nhận ở cấp dự án. [DOCX](requirements/DoAn_UD_QL_SD_PC_TreEm.docx) · [MASTER_PROMPT](MASTER_PROMPT.md) · [Ma trận](REQUIREMENTS_MATRIX.md) · [Mã phục vụ giao diện](../server/app/main.py) · [Dependency](../pyproject.toml)

## Thứ tự UI-2 đến UI-7

| Task | Phạm vi và thứ tự | Kết quả nghiệm thu |
|---|---|---|
| **UI-2 · Nền tảng và tổng quan** | Tạo shell, header, sidebar có trạng thái hiện hành, menu gọn, token CSS, thành phần card/trạng thái/form. Làm đăng nhập và tổng quan dựa trên ảnh 1. Giữ alias, các neo hiện hữu và điểm vào các phần chưa nâng cấp | Parent/child-view đi đúng màn hình theo phiên thật. TOTP và mã khôi phục vẫn hoạt động. Đổi hồ sơ cập nhật đúng các card, báo cáo và thiết bị. Trạng thái rỗng/lỗi đọc được. Điều hướng được bằng bàn phím và ở 320–390 px |
| **UI-3 · Thời gian, lịch và bộ lọc** | Từ shell UI-2, làm quota, lịch và ứng dụng theo ảnh 2, lọc web theo ảnh 3. Giữ scope hồ sơ, draft policy dùng chung và điều khiển cấp offline | Lưu/tải lại ma trận 336 ô, preset, sao chép ngày, giá trị 0/null, ân hạn, nhóm và domain/subdomain. Kiểm tra ETag cũ và retry, rule trường học/111, SafeSearch từng nhà cung cấp. Đổi tab giữ draft của đúng trẻ, đổi hồ sơ có xử lý thay đổi chưa lưu |
| **UI-4 · Lọc website, báo cáo, yêu cầu và thưởng giờ** | Hoàn thiện màn lọc web theo ảnh 3 trên policy editor UI-3, làm báo cáo theo ảnh 4, khu vực phản hồi theo ảnh 5 và luồng nhiệm vụ F1 | Sáu danh mục và bộ gạt khớp F2. Báo cáo và CSV dùng cùng hồ sơ và tuần, top domain ghi lượt truy vấn DNS. Thời lượng nhóm lấy từ quota F1 theo ngày. Duyệt yêu cầu thêm giờ và nhiệm vụ mỗi thao tác chỉ thưởng một lần. [Tiến độ UI-4](UI_PROGRESS.md#ui-4--lọc-website-báo-cáo-yêu-cầu-và-thưởng-giờ) |
| **UI-5 · Thiết bị, hồ sơ, bảo mật và quyền riêng tư** | Thiết bị/lệnh theo ảnh 6, hồ sơ theo ảnh 7. Kết nối sửa biệt danh đã có API. Nâng trải nghiệm ghép đôi, lịch sử, TOTP, thu hồi và xóa | Lệnh hiển thị pending/delivered/applied/failed/expired theo API, pause 2 giờ và hủy giữ scope hồ sơ. TOTP/reauth đúng mục đích. Xóa offline hiển thị server đã xóa và máy nào còn chờ ACK. Các thao tác sử dụng ownership hiện hành |
| **UI-6 · Màn hình trẻ và Tray** | Dựa vào ảnh 8–9, đưa thời gian còn lại, khung giờ, yêu cầu và báo cáo vào một luồng dễ đọc. Áp dụng cùng ngôn ngữ trình bày cho cửa sổ Tray, dữ liệu và nhiệm vụ. Giữ nguyên tác vụ IPC và cảnh báo hệ thống | Phiên chỉ đọc và gửi yêu cầu đúng trẻ. Hiển thị hết giờ, không giới hạn, mất kết nối, số liệu lần trước và phản hồi. Có điểm vào giải thích ứng dụng, lý do chặn và 111 tại Tray. Kiểm tra Windows Standard User, bàn phím và DPI khi có VM được ủy quyền |
| **UI-7 · Kiểm thử và hoàn thiện** | Sau UI-2 đến UI-6, đối chiếu cả 9 ảnh, kiểm thử API thật, responsive, accessibility, kiểm tra phạm vi diff, cập nhật UI_PROGRESS | Kiểm ở 320, 390, 768, 1024, 1440 CSS px, zoom 200%, keyboard và trình đọc màn hình. Chạy regression F1–F5, test giao diện với dữ liệu giả trong lab. Tách kết quả trình duyệt khỏi nghiệm thu Windows và ghi lại ca còn chờ |

## Bảo vệ chức năng hiện có khi triển khai

| Phạm vi | Rủi ro khi đổi UI | Cách kiểm tra |
|---|---|---|
| F1 · Quota và lịch | Đổi giây sang phút làm sai deadline 180 s, nhầm 0 và không giới hạn, lẫn số dư với khoản có thể cấp hoặc đổi slot do timezone | Kiểm tra 180 s, thứ Hai và 24:00, ngày thường/cuối tuần, múi giờ hồ sơ, quota nhiều máy cộng dồn, lease chưa đối soát, ba mốc nhắc 10/5/1. Giữ phép tính và ưu tiên ở server/agent |
| F2 · Lọc | Mượn trạng thái mẫu dẫn tới chế độ lọc không có thật hoặc ghi đè ngoại lệ | Tải lại policy và so sánh bản lưu trước/sau. Giữ rule theo tên/hash/miền, sáu nhóm, SafeSearch, DoH, ưu tiên trường học đã xác minh và 111, giữ lý do chặn qua kênh hiện có |
| F3 · Báo cáo và minh bạch | Diễn giải truy vấn DNS thành lịch sử duyệt web hoặc thời lượng, làm lộ dữ liệu hồ sơ khác, báo xóa xong khi còn thiết bị offline | Đối chiếu báo cáo và CSV theo cùng tuần. Kiểm tra role, top 10, số chặn, dữ liệu chưa đồng bộ và 90 ngày retention. Đọc trạng thái xóa/ACK từ server. Giữ schema sự kiện bảy trường |
| F4 · Thiết bị và đồng bộ | Gọi lệnh cho nhầm thiết bị hoặc hiển thị “đã áp dụng” ngay khi nhận HTTP 201 | Hiển thị target và trạng thái server. Thử policy 412, retry UUID, phiên bản đã áp dụng chậm, thiết bị offline/thu hồi, lệnh hết hạn. Chỉ đo ngưỡng 60 s/5 s và khóa thật trong VM được ủy quyền |
| F5 · Xác thực và quyền riêng tư | Đổi vai trò bằng DOM, mất CSRF/Origin, lộ OTP/secret/capability, đưa nội dung người dùng vào HTML | Giữ cookie, kiểm quyền server, reauth, no-store và CSP same-origin. Test session parent/child, hết hạn, thiếu CSRF, quyền chéo hồ sơ, QR cục bộ và xóa bí mật khỏi giao diện khi rời luồng |

Trình tự bàn giao của mỗi task gồm kiểm giao diện bằng API thật được liệt kê trong [ánh xạ](UI_API_MAPPING.md), kiểm thay đổi ở view dùng chung và ghi kết quả cụ thể vào [tiến độ UI](UI_PROGRESS.md). Các bài Windows còn chờ dùng [checklist của dự án](WINDOWS_E2E_CHECKLIST.md).
