# Hệ thống thiết kế OpenGuard Kids

Giao diện phụ huynh giữ thanh điều hướng bên trái, vùng nội dung sáng và các khối số liệu dễ quét. Giao diện trẻ đặt thời gian còn lại ở vị trí nổi bật, dùng câu ngắn, tên thao tác rõ và luôn để trẻ mở phần giải thích. Dùng nhận diện OpenGuard Kids và cải thiện độ tương phản, khoảng cách và mật độ so với hình chiếu.

## Quan sát trực tiếp chín ảnh gốc

Bộ ảnh gốc được lưu riêng trong thư mục tham chiếu của nhóm.

Các ảnh là ảnh chụp màn chiếu từ nhiều góc. Ánh sáng làm màu nhạt/ngả xanh, phần chân ảnh có chỗ bị khuất. Màu và kích thước ở phần token là thông số thiết kế mới. Tên font, mã màu và breakpoint gốc chưa thể xác định từ ảnh.

| Ảnh gốc | Quan sát | Áp dụng vào OpenGuard Kids |
|---|---|---|
| 1 · Tổng quan | Header lớn bo góc, nền tối, tên và hai điểm vào Phụ huynh/Máy trẻ, chip chạy công khai. Sidebar có avatar chữ PH, icon màu, mục đang chọn nền đậm và badge yêu cầu. Ba chỉ số lớn dùng thanh tiến độ và một lối vào yêu cầu. Phần dưới chia cột biểu đồ tuần và lịch hôm nay, mép dưới bị khuất | Giữ trật tự nhận diện → hồ sơ → chỉ số → chi tiết. Làm header gọn để thấy số liệu ngay, đặt trạng thái agent cạnh hồ sơ/thiết bị. Phụ huynh xem trước theo hồ sơ đã chọn. Bản đồ chức năng A–G phục vụ bản demo nên dùng menu tác vụ trực tiếp |
| 2 · Ứng dụng và khung giờ | Tiêu đề đậm với mô tả ngắn. Mỗi hàng có icon nền màu bo góc, tên app và dòng nhận diện dưới, cột nhóm/khung giờ, switch sát mép phải. Hàng app bị chặn thể hiện lý do. Sidebar giữ nguyên vị trí | Giữ cấu trúc hàng quét nhanh, thu nhóm/khung giờ và hành động xuống hàng khi hẹp. Chỉ hiển thị tên, hash và thông tin có trong policy. Dùng điều khiển hai trạng thái cho hành động đã được hỗ trợ |
| 3 · Lọc web | Khối danh mục với khoảng cách dọc rộng, tên nhóm trái và cụm Chặn/Hạn chế/Cho phép bên phải. Ba lựa chọn dùng hồng đỏ, hổ phách hoặc xanh ở trạng thái chọn. Có switch SafeSearch/YouTube và giải thích về dữ liệu | Giữ hàng danh mục và nhãn bằng chữ. Tóm tắt các nhóm thật, đưa chỉnh rule tên miền vào cùng khu vực. Tách checkbox/switch theo nhà cung cấp hiện có. Chỉ hiện lựa chọn chỉnh sửa có contract |
| 4 · Báo cáo | Hai cột. Danh sách top ứng dụng bên trái có icon và thời lượng căn phải, phân bố nhóm bên phải bằng thanh ngang màu có % và ghi chú về dữ liệu, lưu trữ 90 ngày | Giữ thứ hạng và thanh có nhãn. Dùng thời lượng cho app, truy vấn DNS cho nhóm web. Chỉ hiển thị phần trăm khi có mẫu số từ đúng tập đo. Bổ sung chọn tuần, biểu đồ ngày/tuần, lượt chặn và CSV |
| 5 · Yêu cầu từ con | Card đầu có icon, lý do, tên và thời điểm, nút Duyệt nền đậm và Từ chối nhẹ hơn. Card đã xử lý thay nút bằng trạng thái. Menu có badge | Ưu tiên hàng chờ và phản hồi. Hiện loại yêu cầu, thời điểm, trạng thái, câu trả lời thật. Giữ trường phản hồi bắt buộc. Dùng số yêu cầu chờ trong danh sách trả về |
| 6 · Điều khiển từ xa | Ba hàng cách nhau rộng, icon ở trái, tên/hệ quả cạnh icon, nút Gửi riêng ở phải với độ nhấn khác nhau. Dòng tình trạng Agent ở cuối, có nhắc công khai với trẻ | Đặt thiết bị đích và lần đồng bộ ở đầu, dùng nhãn hành động cụ thể và trạng thái ACK. Hiển thị Khóa ngay, Bỏ khóa của OpenGuard Kids, Cộng 15 phút và Tạm dừng 2 giờ theo đúng phạm vi |
| 7 · Hồ sơ và quy tắc theo độ tuổi | Ba card theo độ tuổi, tiêu đề ngắn, danh sách chính sách. Card giữa có viền rõ. Dưới là khối đồng thuận có dấu kiểm | Dùng card hồ sơ, nhãn nhóm tuổi và giải thích quy tắc. Contract hiện chỉ có 6–11 tuổi. Giữ khối thông tin đồng ý ghép đôi của phụ huynh và liên kết giải thích cho trẻ |
| 8 · Máy trẻ, phần đầu | Header trong khung tối ghi đang chạy, có trạng thái công khai và nút “Phần mềm này làm gì?”. Không có sidebar phụ huynh. Lời chào và ngày ở đầu, vòng thời lượng có số lớn ở giữa. Dưới là danh sách ô ứng dụng/trạng thái | Giữ phần giải thích mở bằng một thao tác. Đặt quota và trạng thái kết nối trước các quy tắc, dùng dòng mô tả đã dùng/còn lại. Trên web, trạng thái dựa trên dữ liệu phiên và số liệu đã đồng bộ |
| 9 · Máy trẻ, phần cuộn dưới | Cùng lời chào/vòng quota với ảnh 8, header đã ra khỏi vùng thấy. Thấy rõ hàng học tập, giải trí, game kèm “Đang mở/Sắp hết/Đang đóng” và hai hành động cuối “Xin thêm giờ”, “Báo cáo của con” | Máy Con có nút xin thêm giờ và báo chặn nhầm. Bản xem trước chỉ hiển thị báo cáo và lịch sử yêu cầu. Danh sách khung giờ hoặc nhóm lấy từ quy tắc, ghi rõ “Được phép theo lịch”. Chỉ Tray hiển thị trạng thái agent tại máy dựa trên dữ liệu IPC |

## Màu và typography

UI-2 dùng nền sáng, header tím đậm và avatar tím pastel. Xanh lục biểu thị trạng thái bình thường, hổ phách biểu thị chờ hoặc ngoại tuyến, đỏ gạch biểu thị lỗi và thao tác xóa. Nhãn chữ đi cùng màu và biểu tượng.

| Token UI-2 | Giá trị | Vai trò |
|---|---|---|
| `--canvas` / `--surface` | `#F8F9FC` / `#FFFFFF` | Nền trang và mặt card |
| `--ink` / `--muted` | `#293042` / `#606A7D` | Chữ chính và phụ |
| `--header` / `--on-header` | `#3C344F` / `#F0EDF8` | Header và chữ phụ trên header |
| `--primary` / `--primary-strong` / `--primary-light` | `#756C9E` / `#625781` / `#ECEAF5` | Điểm nhấn, nút chính, focus, mục đang chọn và nền hover |
| `--secondary` / `--peach` / `--peach-ink` | `#E9A675` / `#FFF0E5` / `#754522` | Cột hôm nay, logo và nhóm thao tác |
| `--border` / `--control-border` | `#E7E9F0` / `#858498` | Viền card và viền control |
| `--success` / `--success-bg` / `--success-ink` | `#5E9F7D` / `#E7F4EC` / `#2D6548` | Kết nối và thiết bị trực tuyến |
| `--warning` / `--warning-bg` / `--warning-ink` | `#D79446` / `#FFF4DC` / `#764514` | Chờ phản hồi và ngoại tuyến |
| `--danger` / `--danger-bg` / `--danger-ink` | `#C96F6F` / `#FCEBEC` / `#913E47` | Lỗi và thao tác xóa |

- Ưu tiên Be Vietnam Pro hoặc Inter cài trên máy, sau đó dùng `system-ui`, Segoe UI và `sans-serif`. Cỡ cơ bản 16 px, dòng 1,5, số liệu dùng tabular khi font hỗ trợ. Giao diện sử dụng biểu tượng Lucide v0.468.0 nhúng trong HTML với giấy phép ISC. Các tài nguyên này phù hợp CSP đang phục vụ dashboard.
- Kiểm tương phản chữ thường ≥ 4,5:1, chữ lớn và viền/thành phần cần nhận biết ≥ 3:1. Xem lại trên từng nền và trạng thái focus, lỗi, đã chọn khi có CSS thật.

## Bố cục và kích thước

| Vùng | Hướng triển khai |
|---|---|
| Lưới và khoảng cách | Thang 4/8/12/16/24/32/48 px. Khoảng cách section 24–32, giữa card 16–24, padding card 20–24 trên desktop và 16 trên điện thoại. Bo 8 px cho control, 12–16 cho card. Chỉ dùng bóng nhẹ khi cần tách lớp |
| Desktop từ 1024 px | Sidebar rộng 218–248 px, chia nhóm theo tác vụ. Tổng quan dùng ba card chỉ số và hai cột cho biểu đồ, lịch hôm nay |
| Tablet 768–1023 px | Nút Menu mở drawer và cho biết mục đang xem. Tổng quan vẫn dùng ba thẻ chỉ số khi màn hình đủ rộng |
| Điện thoại dưới 768 px | Drawer trả focus khi đóng bằng Escape. Thẻ xếp một cột từ 640 px trở xuống. Lưới lịch 336 ô cuộn trong vùng riêng có nhãn. Picker theo ngày thuộc UI-3 |
| Trẻ và Tray | Một luồng đọc. Header nhỏ, vòng quota và đoạn giải thích cạnh nhau khi đủ rộng rồi xếp dọc. Hành động trong tầm nhìn và mục 111 dễ tìm trong Tray. Tkinter co giãn theo nội dung và DPI, nút không bị cắt |

## Thành phần và trạng thái

- **Header và điều hướng.** Hiện vai trò, hồ sơ đang xem và tình trạng lớp dữ liệu đúng ngữ cảnh. Dùng landmark `header/nav/main`, liên kết bỏ qua nav, `aria-current` cho mục đang mở và tên nút rõ. Bản xem trước có nhãn chỉ xem và nút quay lại trang phụ huynh trong cùng phiên.
- **Card chỉ số.** Tiêu đề, số liệu, đơn vị, mô tả thời điểm và một hành động nếu cần. Thanh tiến độ dùng giá trị có giới hạn thực. Hiển thị hết giờ, không giới hạn, chưa có dữ liệu hay số liệu cũ bằng văn bản. Tách `remaining_sec` khỏi `available_sec` còn có thể cấp.
- **Biểu đồ.** Cột dọc cho bảy ngày, thanh ngang cho thứ hạng và phân bố, vòng với số liệu chữ dành cho trẻ. Có nhãn ngày theo múi giờ, đơn vị, chú giải và danh sách hoặc bảng dữ liệu tương đương. Chiều dài thanh phải có thang rõ. Báo thay đổi theo kỳ được chọn và ưu tiên số thực khi không đủ dữ liệu vẽ.
- **Nút và toggle.** Dùng control cao tối thiểu 44 px cho các tương tác nền tảng. Nút chính tím đậm, nút phụ dạng viền, thao tác xóa có nhãn và xác nhận. Switch `Hiện mật khẩu` dùng checkbox và phím Space. Bộ chọn TOTP/mã khôi phục dùng nhóm radio, hỗ trợ phím mũi tên.
- **Danh sách/chip.** Icon và nhãn nhận diện loại yêu cầu, thiết bị, quy tắc hoặc trạng thái. Dùng ngày/giờ phù hợp múi giờ, tên miền quấn dòng, hash có cách xem đủ. Kiểm soát loading, rỗng, stale, offline, thiếu quyền, lỗi mạng, bị thu hồi, đang chờ duyệt hoặc chờ xóa.
- **Thông báo và xác nhận.** Giữ focus sau cập nhật, đưa lỗi đến cạnh trường và thông báo lịch sự qua `aria-live`. Đối thoại xác thực lại có tiêu đề, focus, hủy và phục hồi focus. Thông báo ưu tiên tiếng Việt dễ hiểu, có cách thử lại tương ứng với vòng đời thao tác.
- **Minh bạch cho trẻ.** Dùng “em” nhất quán, câu chủ động, lý do hành động và ai đặt luật khi dữ liệu đã có. Đặt nút Xin thêm giờ và Báo chặn nhầm trong ứng dụng trên Máy Con, cho phép quay lại xem phản hồi dễ dàng. Có điểm vào “Ứng dụng ghi nhận gì về em?” và hướng dẫn trợ giúp.

Chỉ dùng asset do ứng dụng phục vụ cùng origin. Kiểm tra thiết kế ở [kế hoạch nghiệm thu dashboard](TEST_PLAN.md#nghiệm-thu-dashboard) và giữ trạng thái hiển thị khớp [hợp đồng API](UI_API_MAPPING.md).

### Cách tái sử dụng trên web

| Thành phần | Mẫu đã tích hợp |
|---|---|
| AppShell, Header, ParentSidebar, NavigationItem | `.app-shell`, `.app-header`, `#sidebarContent` và `.nav-item`. Mỗi mục dẫn tới một đích hash. Dùng chung một cây nav cho sidebar và drawer |
| MetricCard, StatusBadge, QuotaProgress, ProgressBar | `.metric-card`, `.status-badge` với `data-tone`, và `.progress-bar` trên `progress`. Quota chỉ hiện tỷ lệ khi hạn mức lớn hơn 0, số dư và giờ còn có thể cấp có nhãn riêng |
| Toggle, SegmentedControl | `.toggle` với checkbox và nhãn, `.segmented-control` với `fieldset` và radio |
| ConfirmationDialog, NotificationToast | `.confirmation-dialog` dùng `dialog`; gọi `confirmAction()` khi cần xác nhận. Dùng `showToast()` cho phản hồi thao tác |
| EmptyState, LoadingState, ErrorState, OfflineBanner | `.state` với `data-state` và `.offline-banner`. Trạng thái tải và lỗi giữ nút thử lại cạnh nội dung. Banner phản ánh kết nối của trình duyệt hoặc yêu cầu máy chủ |
