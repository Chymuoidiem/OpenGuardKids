# Tiến độ nâng cấp giao diện OpenGuard Kids

## UI-6 · Giao diện trẻ và Tray

Ngày 22/11/2026. Đã mở và quan sát trực tiếp đủ **9/9 ảnh JPEG**, với SHA-256 trùng từng ảnh tại Bright. Hai ảnh cuối dẫn bố cục lời chào, vòng thời gian còn lại, danh sách có icon và nút xin thêm giờ. [Hệ thống thiết kế](UI_DESIGN_SYSTEM.md#quan-sát-trực-tiếp-chín-ảnh-gốc)

### Child-view và quota

- Giao diện trẻ hiện tên, ngày theo múi giờ hồ sơ, thời gian còn lại, thời gian đã dùng, tổng hạn mức gồm giờ thưởng, giờ trò chơi theo nhóm và lịch hôm nay. Vòng dùng số giây từ `GET /reports/{id}`, giờ nhóm lấy từ `GET /quota/{id}`. Giữ giá trị lần đồng bộ gần nhất khi ngoại tuyến và đánh dấu lịch, trạng thái ứng dụng cần cập nhật.
- Danh sách dùng quy tắc, lịch và hạn mức đã lưu. “Đang mở” là đang trong giờ được phép theo quy tắc đã tải. Quy tắc theo mã nhận diện có nhãn “Tùy phiên bản”. Web phản ánh dữ liệu đã đồng bộ, còn khay Windows nhận thông báo và ước tính của máy qua IPC.

### Yêu cầu, phản hồi và nhật ký

- Xin thêm giờ và báo chặn nhầm gửi vào API `agent-requests` với khóa chống gửi trùng khi thử lại. Lịch sử hiển thị trạng thái và phản hồi từ API. Báo chặn nhầm chỉ gửi tên miền chuẩn hóa. Báo cáo, lịch và nhật ký có lối vào riêng, nhật ký hỗ trợ tải trang cũ hơn. Phiên trẻ chỉ đọc báo cáo, quy tắc và nhật ký hồ sơ được cấp. API từ chối sửa policy, duyệt yêu cầu, xuất CSV và truy cập hồ sơ khác.

### Thông báo và minh bạch

- Web hiển thị nhắc theo dữ liệu đã đồng bộ, phản hồi mới và các lượt chặn trong báo cáo. API báo cáo chỉ trả đối tượng, loại và thời điểm chặn, nên web chỉ dẫn tới Tray để đọc lý do và người đặt quy tắc. Tray sử dụng lý do, quy tắc và người đặt do IPC cung cấp, cùng các tín hiệu F1 hiện có cho mốc 10/5/1 phút, hết giờ, ngoài lịch và nghỉ mắt 20-20-20.
- Header dẫn đến nội dung minh bạch cho trẻ. Trang web, khay và đường dẫn `/privacy/child` giải thích tên phần mềm, tên miền, thời điểm và thời lượng, các dữ liệu ứng dụng không thu thập, cách gửi yêu cầu, đọc phản hồi và xem báo cáo. Luồng lấy dữ liệu, kiểm tra quyền, schema, Windows Service LocalSystem, IPC, phiên Tray của người dùng và deadline F1 giữ nguyên.

### Kiểm thử API và hồi quy

- Pytest kiểm tra hai đường dẫn dashboard, scope dữ liệu, sửa policy và tự duyệt bị từ chối, quota/giờ thưởng, gửi lại cùng mã thao tác, phản hồi, phân trang audit và việc loại IP, khóa thiết bị và thông tin nhạy cảm khỏi dữ liệu trình bày. Kiểm tra chuỗi thông báo Tray và nội dung minh bạch bằng dữ liệu thử nghiệm. [Kiểm thử UI-6](../tests/test_dashboard_ui6.py)
- **49 ca đạt** trên checkout Bright trong nhóm UI-2 đến UI-6, xác thực, policy/thiết bị và Task 5–6. Lượt hồi quy toàn bộ trên bản làm việc trước khi bổ sung ca nội dung thông báo Tray đạt **171 ca trong 244,21 giây**. `node --check`, tải module Tray và `git diff --check` đều đạt.

### Responsive và thông báo trên Chrome

- Dùng Chrome qua Playwright, FastAPI HTTPS loopback và SQLite với hai hồ sơ giả. Xác minh vòng dùng **87,5%** với **15 phút** còn lại do API trả về, số dư trò chơi, ngày theo hồ sơ, lịch, trạng thái mở/chặn/sắp hết/hết/chưa đến giờ và không giới hạn. Thử gửi hai loại yêu cầu, nhận duyệt/từ chối có phản hồi, audit, tên miền thay cho URL, mất mạng và đồng bộ lại. Tổng quan vẫn cập nhật khi tuần báo cáo đã chọn nằm ngoài phạm vi.
- Kiểm tra bàn phím tới màn hình minh bạch và báo cáo. Không tràn ngang ở **320, 390, 768, 1024 và 1440 CSS px**. Đã xem ảnh kiểm tra 390 và 1440 px. Luồng thử ghi nhận **0 lỗi thực thi JavaScript và 0 yêu cầu ngoài origin**.

### Windows Tray thật

- **NOT TESTED** với Windows Service LocalSystem và Tray trong phiên Standard User. Chưa chạy ca thông báo native, chặn ứng dụng/website, LOCK, thao tác DPI hoặc ghép đôi thực tế của Task UI-6. Kết quả Chrome, Pytest và tải module Tray không thay thế nghiệm thu Windows. [Checklist Windows](WINDOWS_E2E_CHECKLIST.md)

## UI-5 · Điều khiển từ xa, thiết bị, hồ sơ, nhật ký và bảo mật

Ngày 22/11/2026, Bright `main` tại baseline `6d407fc` với UI-1 đến UI-4 trong cây làm việc. Đã mở và quan sát 9/9 JPEG gốc, đối chiếu SHA-256 với Bright. Ảnh 6 dẫn bố cục hàng hành động có icon, mô tả và nút gửi. Ảnh 7 dẫn bố cục ba thẻ gợi ý độ tuổi. Giao diện dùng shell, token, hộp thoại xác nhận và thành phần trạng thái từ các task trước. [Tham chiếu](UI_DESIGN_SYSTEM.md#quan-sát-trực-tiếp-chín-ảnh-gốc)

### Commands API và xác nhận của Agent

- Chrome và pytest kiểm tra trạng thái `pending`, `delivered`, `applied`, `failed` và `expired` trên API thật. Chrome kiểm tra hủy hộp thoại khóa, thiết bị đích, báo đang chờ khi ngoại tuyến và chỉ hiện “Agent xác nhận đã áp dụng” sau ACK. Override dùng lệnh `unlock` hiện có, với 15 phút trên máy đích. Lệnh cộng 15 phút thêm 900 giây vào quota chung đúng một lần, còn trạng thái lệnh của máy theo ACK riêng.
- Tạm nghỉ và hủy dùng endpoint của hồ sơ. Đã kiểm tra TTL đúng 7.200 giây và hồ sơ thứ hai giữ nguyên. Giao diện ghi trạng thái do máy chủ xác nhận và giải thích thiết bị nhận cập nhật khi đồng bộ. Danh sách lệnh của giao diện theo dõi các lệnh đã gửi từ trang trong phiên hiện tại vì API chỉ đọc từng lệnh theo ID.

### Enrollment

- Chrome kiểm tra xác nhận của phụ huynh, định dạng 8 ký tự, mốc hết hạn từ API và xóa mã khỏi giao diện khi rời khu vực. Pytest kiểm tra thời hạn 600 giây, ghép thành công và từ chối dùng lại mã.

### Thu hồi thiết bị

- Danh sách thiết bị theo hồ sơ hiển thị trạng thái kết nối, heartbeat, phiên bản policy, trạng thái đồng bộ và ngày ghép từ API. Backend nhận diện thiết bị theo ID, nên giao diện dùng 8 ký tự đầu làm nhãn. Chrome thực hiện đầy đủ xác nhận, xác thực lại và kiểm tra trạng thái đã thu hồi. Thiết bị đã thu hồi rời bộ chọn lệnh.

### Hồ sơ và quy tắc

- Hồ sơ hiển thị biệt danh, nhóm tuổi `6-11`, múi giờ, quota ngày thường và cuối tuần, phiên bản policy, thiết bị liên kết và xác nhận ghép đôi từ nhật ký. Chrome kiểm tra sửa biệt danh qua API. Ba thẻ 6–8, 9–11 và 12–14 là gợi ý để gia đình tham khảo. Backend ghi xác nhận của phụ huynh khi tạo mã và chưa có trường đồng thuận riêng của trẻ.

### Nhật ký thay đổi

- Nhật ký hiển thị người thực hiện, thời điểm, hành động, hồ sơ và giá trị trước/sau mà API cung cấp. Có nút tải thêm bản ghi cũ. Chrome đối chiếu biệt danh trước/sau và sự kiện thu hồi, kiểm tra IP và trường nội bộ không xuất hiện trong nội dung hiển thị.

### Quyền phụ huynh và child-view

- Chrome chuyển qua phiên child-view do máy chủ cấp, thấy nhật ký thuộc đúng hồ sơ, không thấy điều khiển phụ huynh và nhận 404 khi đọc nhật ký hồ sơ khác. Pytest kiểm tra phạm vi audit và quyền đọc tiến độ xóa.

### TOTP, mã khôi phục và phiên

- Chrome kiểm tra QR cùng origin, bật TOTP bằng mã hợp lệ, tám mã khôi phục dùng một lần, xóa QR và mã khỏi giao diện, tắt TOTP bằng xác thực lại có OTP và đăng xuất phiên thực. Giao diện không đưa khóa TOTP dạng chữ vào DOM. API phiên hiện có cung cấp vai trò, hạn phiên đang dùng và đăng xuất phiên này.

### Xác nhận xóa dữ liệu

- Chrome kiểm tra hủy xác nhận giữ hồ sơ, sau đó xác nhận tên hồ sơ, xác thực lại và nhận 202. Giao diện giới thiệu chính sách lưu dữ liệu hoạt động và nhật ký 90 ngày.

### Xóa khi Agent ngoại tuyến

- Chrome hiển thị máy chủ đã xóa và hai thiết bị còn chờ ACK. Sau mỗi ACK qua API thiết bị thử nghiệm, số máy đang chờ giảm đúng. Giao diện hiển thị hoàn tất khi API trả `completed_at`. Backend chưa cung cấp cờ online/offline cho từng đích của tác vụ xóa, nên từng hàng hiển thị trạng thái xác nhận thực tế.

### Responsive

- Chrome qua Playwright, FastAPI HTTPS loopback, SQLite tạm và hồ sơ thử nghiệm. Các màn hình UI-5 có chiều rộng tài liệu bằng viewport tại **320, 390, 768 và 1440 CSS px**. Đã xem ảnh kiểm tra Điều khiển, Thiết bị, Hồ sơ và tiến độ xóa. Luồng chính không ghi nhận lỗi thực thi JavaScript hoặc request ngoài origin.

### Hồi quy

- Pytest toàn bộ bản làm việc đạt **169 ca**, gồm ba ca mới của UI-5, trong 245,49 giây. Lượt kiểm riêng UI-5, Task 5 và xác thực đạt **15 ca** trong 8,44 giây, đã nằm trong tổng số. Các cảnh báo JUnit của F2 liên quan `record_property` và định dạng `xunit2`.
- Chạy lại trực tiếp tại Bright sau khi tích hợp đạt **46 ca** trong 18,14 giây cho dashboard UI-2 đến UI-5, xác thực, chính sách, thiết bị và Task 5–6. `node --check dashboard/dashboard.js` và `git diff --check` đều đạt.
- Phạm vi gồm HTML/CSS, JavaScript, bài kiểm thử và tài liệu tiến độ. Mã server và Agent trùng với Bright. Bài kiểm tra lệnh dùng Agent thử nghiệm qua API và adapter mô phỏng của bộ kiểm thử. Chưa nghiệm thu khóa Windows trên VM. Điểm dừng là UI-5. [Checklist Windows](WINDOWS_E2E_CHECKLIST.md)

[Giao diện](../dashboard/index.html) · [Tích hợp](../dashboard/dashboard.js) · [Kiểm thử UI-5](../tests/test_dashboard_ui5.py)

## UI-4 · Lọc website, báo cáo, yêu cầu và thưởng giờ

Ngày 22/11/2026, Bright nhánh `main`, baseline `6d407fc`. Đã mở và quan sát trực tiếp 9/9 JPEG gốc. Ảnh 3 dẫn bố cục danh mục và bộ gạt, ảnh 4 dẫn cách xếp hạng ứng dụng và thanh phân bố, ảnh 5 dẫn cấu trúc thẻ yêu cầu. Các màn hình dùng lại shell, token màu, icon và trạng thái từ UI-2. [Ảnh và hệ thống thiết kế](UI_DESIGN_SYSTEM.md#quan-sát-trực-tiếp-chín-ảnh-gốc)

### Giao diện và dữ liệu

- **Lọc web theo danh mục.** Hiển thị sáu nhóm và hành vi mặc định của F2, trong đó giải trí và trò chơi kiểm tra lịch và quota khi phân giải DNS. Phụ huynh có thể đổi mặc định cho tên miền chưa phân loại, thêm/sửa/xóa quy tắc allowlist/blocklist, chọn phạm vi tên miền con, bật Google/Bing SafeSearch và YouTube Restricted Mode, cấu hình DoH và khai báo cổng trường đã xác minh. UI hiển thị ngoại lệ an toàn và các yêu cầu báo chặn nhầm của hồ sơ. Việc lưu tiếp tục dùng policy API, ETag và khóa idempotency. [Hợp đồng F2](F2_FILTERING.md)
- **Báo cáo.** Bộ chọn kỳ dùng ngày bất kỳ trong tuần và hiển thị kỳ do API chuẩn hóa. Hai biểu đồ pastel hiển thị bảy ngày và bốn tuần. Top 10 ứng dụng dùng giây foreground, top 10 tên miền dùng số lượt truy vấn DNS. Tổng lượt chặn app và tên miền lấy từ bảy ngày của kỳ đã chọn. CSV tải từ endpoint thống kê của cùng hồ sơ và tuần, với cùng nguồn tổng hợp phía máy chủ. Phân bố thời lượng dùng các nhóm quota F1 đã cấu hình của hôm nay. [Ánh xạ API](UI_API_MAPPING.md#báo-cáo-yêu-cầu-nhiệm-vụ-và-audit)
- **Yêu cầu từ con.** Thẻ hiển thị loại, hồ sơ, thời điểm gửi, nội dung có trong API và phản hồi. Duyệt/từ chối khóa thao tác trong khi ghi và đưa trạng thái máy chủ vào lịch sử. Duyệt thêm giờ ghi 15 phút qua F1 một lần. Duyệt báo chặn nhầm xác nhận xử lý, còn việc đổi quy tắc đi qua màn lọc web.
- **Nhiệm vụ & Thưởng giờ.** Giao nhiệm vụ có mô tả, phút thưởng và hạn, hiển thị nhiệm vụ đang chờ duyệt, nhiệm vụ còn lại và lịch sử thưởng theo ngày ghi quota. Trẻ báo hoàn thành qua Tray. Duyệt/từ chối dùng vòng đời nhiệm vụ F1 và kết quả máy chủ. Thời hạn nhập theo múi giờ trình duyệt và hiển thị trong thẻ theo múi giờ hồ sơ.

### Giới hạn API

- DNS Proxy hiện ở trạng thái chưa xác minh khi hồ sơ có thiết bị, kèm tín hiệu Agent trực tuyến/ngoại tuyến. API chưa có telemetry xác nhận listener DNS đang chạy.
- Backend nhận hai loại yêu cầu của trẻ là xin thêm giờ và báo website chặn nhầm. Xin mở ứng dụng và trạng thái hết hạn của yêu cầu chưa có trong hợp đồng. Nhiệm vụ có trạng thái hết hạn riêng từ F1.
- Báo cáo nhận thời lượng của nhóm quota hôm nay qua API số dư và lượt DNS theo nhóm hôm nay qua API báo cáo. Kỳ tuần và CSV hiện có dữ liệu ngày, ứng dụng và tên miền.

### Kiểm tra giao diện

- Chrome qua Playwright trên mã Bright, FastAPI HTTPS loopback và SQLite tạm với hai hồ sơ giả. Đã kiểm tra thực tế ở **1440, 768 và 390 CSS px**. Cả bốn màn hình nằm trong chiều rộng viewport. Các ảnh kiểm tra desktop/mobile đã được xem trực tiếp.
- Đối chiếu ghi và đọc lại policy cho sáu danh mục, allowlist/blocklist, tên miền con, SafeSearch, YouTube Restricted Mode và ngoại lệ trường học. Kiểm tra tên miền nhập sai và bản lưu giữ các trường policy ngoài vùng lọc web.
- Đối chiếu thời lượng F1, lượt DNS, số lượt chặn, kỳ hiện tại và kỳ trước. Tải CSV bằng nút giao diện và so tên tệp, tuần, giây ứng dụng và lượt DNS với dữ liệu màn hình. Khi báo cáo đang tải hoặc API trả lỗi, liên kết CSV cũ được gỡ. Báo cáo, yêu cầu và nhiệm vụ đều đã qua ca lỗi 503 và thử lại. Hồ sơ thứ hai kiểm tra trạng thái rỗng và phạm vi CSV.
- Duyệt/từ chối yêu cầu và nhiệm vụ bằng API thật. Xác minh nút bị khóa khi đang gửi và giờ thưởng chỉ ghi một lần. Kiểm tra tạo nhiệm vụ, thao tác báo hoàn thành với phiên thiết bị lab và gửi xin thêm giờ trong child-view thật. Phần ghi của phụ huynh và CSV được ẩn trong child-view. Luồng cuối ghi nhận 0 lỗi thực thi JavaScript và 0 request ngoài origin.

### Kiểm tra hồi quy

- Pytest trên Bright đạt **166 PASS / 0 FAIL / 0 ERROR / 0 SKIPPED** cho các ca riêng biệt. Nhóm F1, F2, Task 5 và dashboard đạt 123 ca trong 217,17 giây. Nhóm hồi quy còn lại gồm xác thực, policy, TLS, quyền riêng tư, Windows IPC và Task 6 đạt 43 ca trong 22,29 giây.
- Chạy riêng F2 trên Bright đạt 80/80. Một lượt ở bản staging từng gặp Windows từ chối bind cổng TCP tự chọn, sau đó cả lượt Bright và lượt F2 riêng đều đạt. Sau sửa nhãn ngày dữ liệu nhóm và bổ sung xác nhận `submitted`, chạy lại nhóm dashboard/Task 5 đạt 13/13, gồm 3 ca mới UI-4. Các lượt chạy lại đã nằm trong tổng 166.
- `node --check dashboard/dashboard.js` và `git diff --check` đạt. Phạm vi UI-4 gồm hai tệp dashboard, một tệp kiểm thử và bốn tài liệu. Đối chiếu diff xác nhận phần server, schema và Windows Agent giữ nguyên.
- **Chưa nghiệm thu Windows E2E.** Lab xác nhận hợp đồng API cho việc báo hoàn thành nhiệm vụ và các quy tắc DNS. Việc quan sát Tray, DNS listener và đồng bộ policy trên thiết bị thật còn theo checklist Windows. [Checklist Windows](WINDOWS_E2E_CHECKLIST.md)

[Giao diện](../dashboard/index.html) · [Tích hợp](../dashboard/dashboard.js) · [Kiểm thử UI-4](../tests/test_dashboard_ui4.py)

## UI-3 · Tổng quan, thời gian, lịch tuần và ứng dụng

Ngày 22/11/2026 trên Bright, nhánh `main` tại baseline `6d407fc` với thay đổi UI-1 và UI-2 trong cây làm việc. Đã mở và quan sát trực tiếp 9/9 ảnh JPEG gốc. Bố cục Tổng quan dùng ảnh 1 làm tham chiếu, còn hàng quy tắc có icon, nhóm và hành động dựa trên ảnh 2. Các màn hình dùng shell, token màu và thành phần của UI-2. [Ảnh và hệ thống thiết kế](UI_DESIGN_SYSTEM.md#quan-sát-trực-tiếp-chín-ảnh-gốc)

### Màn hình phụ huynh

- **Tổng quan** hiển thị hồ sơ đang chọn, thiết bị online/offline, lần liên lạc Agent gần nhất và phiên bản đã áp dụng. Bốn thẻ hiển thị thời gian đã dùng, quota chung còn lại, thời gian trò chơi còn có thể cấp sau giữ chỗ và yêu cầu chờ. Biểu đồ lấy bảy ngày gần nhất từ các tuần có liên quan. Bên dưới có khung giờ hôm nay, danh sách thiết bị, trạng thái policy, ba yêu cầu gần nhất và số lượt chặn ứng dụng/website hôm nay.
- **Thời gian & Lịch tuần** chỉnh quota ngày thường/cuối tuần và tùy chọn ân hạn hiện có. Giao diện hiển thị giờ đã dùng, còn lại, giờ thưởng, ngân sách nhóm và các khoản giữ chỗ do máy chủ trả về. Lịch có 7 ngày × 48 ô, sao chép từ ngày này sang ngày khác, cho phép/chặn theo dải giờ, mẫu ngày thường/cuối tuần, hoàn tác và lưu. Trên màn hình hẹp, lịch mở theo ngày hiện tại của hồ sơ. Bộ chọn cho phép xem ngày khác hoặc cả tuần trong vùng cuộn.
- **Ứng dụng** hỗ trợ thêm, sửa và xóa quy tắc, chuyển cho phép/chặn, lọc allowlist/blocklist, đặt chế độ cho ứng dụng chưa có quy tắc và chỉnh quota học tập/trò chơi. Mỗi hàng hiển thị tên tệp, nhóm, trạng thái, SHA-256 rút gọn khi có, lịch chung và giới hạn nhóm. Phiên child-view chỉ đọc dữ liệu được phép.

### API và phạm vi

- Tổng quan lấy hồ sơ từ `GET /api/v1/children`, thống kê và trạng thái thiết bị từ `GET /api/v1/reports/{id}`, số dư nhóm từ `GET /api/v1/quota/{id}`, yêu cầu từ `GET /api/v1/children/{id}/agent-requests` và lịch từ policy đã lưu. Lần liên lạc lấy từ `last_heartbeat`, còn trạng thái áp dụng dựa trên `applied_version`. Số yêu cầu chờ được ghi theo số bản ghi mà API trả về, có nhãn giới hạn khi danh sách chạm ngưỡng.
- Các editor dùng `GET /api/v1/policy/{id}`, `PUT /api/v1/policy/{id}` với `If-Match`, CSRF và khóa idempotency, sau đó đọc lại `GET /api/v1/policy/{id}?version=…` và làm mới dữ liệu từ API. Giao diện khóa thao tác trong khi lưu, báo lỗi 412, giữ bản nháp khi ghi lỗi và xác nhận trước khi đổi hồ sơ nếu có thay đổi chưa lưu. Lượt lưu ghi đúng phần người dùng chọn, kể cả khi có bản nháp ở phần khác.
- API lưu lịch theo hồ sơ và hạn mức bổ sung theo nhóm. Hàng ứng dụng liên kết tới lịch chung và hiển thị quota nhóm tương ứng. Bộ lọc website hiện có dùng chung cơ chế lưu riêng phần bộ lọc. Mã server, Windows Agent, schema và cách F1 xử lý quota, ân hạn, idle, fail-open và giữ chỗ giữ nguyên.

### Kiểm tra giao diện

- Chrome qua Playwright với FastAPI HTTPS loopback, SQLite tạm và hai hồ sơ thử nghiệm. Đối chiếu API cho bốn thẻ, số lượt chặn, bảy ngày, lịch, thiết bị online/offline, yêu cầu và bản ghi hồ sơ sau khi đổi. Kiểm tra ghi quota thường/cuối tuần, 0 phút, quota hai nhóm, lịch đủ 336 ô, sao chép ngày, chọn dải giờ và các thao tác quy tắc ứng dụng.
- Kiểm tra lỗi quota ngoài khoảng, tên tệp và SHA-256 sai, màn hình tải/lỗi/thử lại, độ rộng **1440, 1024, 768, 390 và 320 CSS px**, chọn ngày trên mobile và quyền ghi bị chặn ở child-view. Không có lỗi thực thi JavaScript hoặc request ngoài origin trong luồng chính.
- Hai thay đổi đồng thời tạo lỗi 412 trên bản nháp cũ. Lưu ứng dụng giữ bản nháp quota. Khi API đã ghi thành công nhưng phản hồi bị ngắt, thử lại trả cùng phiên bản policy.

### Kiểm tra hồi quy

- **35 ca đạt trên Bright trong 14,29 giây** cho nhóm dashboard, policy, ownership, xác thực, CSP và độ ưu tiên quy tắc ứng dụng F2. Lượt smoke riêng trên Bright đạt **5 ca**. Kiểm tra cú pháp JavaScript và `git diff --check` đạt.
- **Hồi quy F1 đạt 30/30 ca trong 274,54 giây**. Lần chạy đầu phát hiện bài kiểm thử route `/f1` tìm tên hàm dựng lịch trong HTML. Bài kiểm thử đã kiểm tra bảng lịch và script cùng origin sau khi hàm chuyển sang `dashboard.js`, đồng thời giữ kiểm tra header và IPC.
- Trạng thái Agent được kiểm từ API trong lab. Nghiệm thu policy trên máy Windows ghép đôi thật tiếp tục theo checklist riêng. [Checklist Windows](WINDOWS_E2E_CHECKLIST.md)

[Tổng quan, Thời gian và Ứng dụng](../dashboard/index.html) · [Tích hợp API](../dashboard/dashboard.js) · [Kiểm thử UI-3](../tests/test_dashboard_ui3.py)

## UI-2 · Design system và giao diện nền tảng

Ngày 22/11/2026 trên Bright `main`, baseline `6d407fc`. Hoàn thành UI-2.

### Tham chiếu và phạm vi

- Đã đọc `AGENTS.md`, kế hoạch UI, hệ thống thiết kế, ánh xạ API và tiến độ. Kiểm tra Git xác nhận phần UI-1 gồm bốn tài liệu và thư mục ảnh, sau đó mở và quan sát trực tiếp **9/9 ảnh JPEG gốc**. [Quan sát từng ảnh](UI_DESIGN_SYSTEM.md#quan-sát-trực-tiếp-chín-ảnh-gốc)
- Dùng header đậm, avatar và sidebar ở bên trái, ba chỉ số đầu trang, biểu đồ tuần và lịch hôm nay như bố cục tham chiếu. UI-2 dùng bảng pastel tím và cùng bộ icon Lucide nhúng trong HTML. Font ưu tiên Be Vietnam Pro và Inter cài trên máy, sau đó dùng font hệ thống. [Token và thành phần](UI_DESIGN_SYSTEM.md)
- Tổng quan hiển thị số liệu đã đồng bộ, hạn mức, số dư sau sử dụng, giờ còn có thể cấp sau giữ chỗ, yêu cầu chờ, lịch đã lưu và trạng thái thiết bị từ API hiện hành. Máy chủ cấp phiên child-view cho hồ sơ đã chọn. Thoát chế độ xem của trẻ đưa về trang đăng nhập.
- AppShell, Header, ParentSidebar, NavigationItem, MetricCard, StatusBadge, QuotaProgress, ProgressBar, Toggle, SegmentedControl, ConfirmationDialog, NotificationToast, EmptyState, LoadingState, ErrorState và OfflineBanner đều có mẫu tích hợp. Dùng chung danh sách điều hướng cho sidebar và drawer. Mục Điều khiển từ xa đưa tới vùng tạm dừng giới hạn có liên kết sang lệnh theo thiết bị.
- Phạm vi diff gồm [HTML và CSS](../dashboard/index.html), [JavaScript](../dashboard/dashboard.js), [kiểm thử shell và routes](../tests/test_dashboard_shell.py), [hệ thống thiết kế](UI_DESIGN_SYSTEM.md) và tài liệu này. Các màn hình nghiệp vụ giữ điểm đến và luồng hiện tại, gồm lưới lịch 336 ô trong vùng cuộn. Việc thiết kế lại quota, lịch, ứng dụng và lọc website thuộc UI-3.

### Kiểm tra trình duyệt

Chrome qua Playwright, FastAPI HTTPS loopback và SQLite tạm với tài khoản, hồ sơ và thiết bị giả. Duyệt đủ 12 mục ở mỗi viewport **1440, 1024, 768, 390 và 320 CSS px**. Từng lượt có đúng một mục `aria-current` và chiều rộng tài liệu bằng viewport. Sidebar hiện từ 1024 px. Drawer dùng Enter, Space, Tab, Escape, trả focus về nút Menu và đưa focus tới tiêu đề khi chọn mục. Đã thử Back/Forward, liên kết trực tiếp `/f1#privacy` và neo báo cáo.

- Xác minh form đăng nhập báo lỗi mật khẩu, nhãn và bàn phím của switch, bộ chọn phương thức xác thực, đăng nhập thật bằng TOTP và mã khôi phục, trạng thái sau khi mất phiên, hai hồ sơ có hạn mức hữu hạn/không giới hạn và tài khoản chưa có hồ sơ.
- Xác minh thẻ tổng quan với 1 giờ 45 phút đã dùng, 15 phút còn lại, 10 phút còn có thể cấp, lịch đến 24:00, yêu cầu chờ và thiết bị ngoại tuyến. Đã thử làm chậm và ngắt yêu cầu policy, báo mất mạng, thử lại, toast và thao tác đóng toast.
- Xác minh hộp thoại đổi chế độ ưu tiên Hủy, phiên `child-view` do máy chủ cấp, menu phụ huynh và CSV ẩn, trẻ gửi yêu cầu thêm giờ và thoát về đăng nhập. Luồng chính ghi nhận **0 lỗi JavaScript và 0 yêu cầu ra ngoài origin**. Console có HTTP 401 dự kiến lúc chưa đăng nhập hoặc nhập sai mật khẩu và lỗi mạng chủ động gây ra khi kiểm thử.
- Đối chiếu 10 cặp chữ/nền, nhỏ nhất **4,58:1**. Viền control trên trắng đạt **3,65:1**. Đã xem ảnh chụp trình duyệt desktop và mobile. Trình đọc màn hình và nghiệm thu Agent trên VM vẫn theo kế hoạch UI-7 và checklist Windows.

### Kiểm tra hồi quy

- `python -B -m pytest -q -p no:cacheprovider -o faulthandler_timeout=300` trên bản sao kiểm thử Bright đạt **161 passed trong 356,85 giây**, gồm hai test UI-2 mới. Các bài xác thực, RBAC, HTTPS, CSP, F1–F5, routes cũ và phần kiểm thử Windows hiện hữu chạy trong suite.
- Trên Bright sau tích hợp, nhóm kiểm thử shell, routes, xác thực/RBAC, child-view, TOTP và CSP đạt **14 passed trong 6,12 giây**.
- `node --check dashboard/dashboard.js` đạt. Trình duyệt đã chạy cả script nội tuyến cùng CSP đang phục vụ `/` và `/f1`.

## UI-1 · Khảo sát và lập kế hoạch

Ngày 22/11/2026. Bright `main` tại `6d407fc`, theo dõi `mygithub/main`. Hoàn thành kiểm kê và thiết kế. Tại thời điểm bàn giao UI-1, các task UI-2 đến UI-7 ở trạng thái chưa bắt đầu.

### Kiểm tra nguồn và ảnh

- Đã đọc [AGENTS](../AGENTS.md), [MASTER_PROMPT](MASTER_PROMPT.md), [kế hoạch dự án](IMPLEMENTATION_PLAN.md), [tiến độ dự án](PROGRESS.md), [ma trận yêu cầu](REQUIREMENTS_MATRIX.md) và [DOCX gốc](requirements/DoAn_UD_QL_SD_PC_TreEm.docx) gồm văn bản và ô bảng. SHA-256 của ba nguồn gốc khớp ma trận. Trước UI-1 chưa có bộ tài liệu UI riêng.
- Mở và quan sát trực tiếp **9/9 JPEG gốc**. Cả chín tệp đọc được. Bảy ảnh phụ huynh và hai ảnh của cùng màn hình trẻ. Mép dưới một số ảnh bị khuất và màu chịu ảnh hưởng máy chiếu. [Quan sát từng ảnh](UI_DESIGN_SYSTEM.md#quan-sát-trực-tiếp-chín-ảnh-gốc)
- Kiểm tra điểm vào, template/trang HTML, CSS, JS, các cửa sổ Tray, router/schema và các bài test liên quan. Ghi nhận 5 bề mặt web và 3 cửa sổ Tray. Đề xuất nâng cấp 3 màn hình web tương tác và 3 cửa sổ Tray, giữ hai trang quyền riêng tư dạng văn bản.

### Kiểm tra hồi quy

`.venv/Scripts/python.exe -B -m pytest -q -p no:cacheprovider -o faulthandler_timeout=300` chạy trên Bright, dùng fixture kiểm thử và loopback. **159 passed trong 273,29 giây**, exit 0. Kết quả là baseline code hiện tại, không thay thế nghiệm thu thao tác hệ điều hành, WTS, độ trễ Agent, DNS trên guest hoặc các ca VM Windows còn chờ. [Checklist Windows](WINDOWS_E2E_CHECKLIST.md)

### Kiểm tra trình duyệt

Chrome qua Playwright, HTTPS loopback, SQLite lab tạm và hồ sơ giả. Đã xác minh đăng nhập phụ huynh, hiển thị bộ chọn hồ sơ và lịch, chuyển sang child-view ở 390 px, tải báo cáo, gửi “Xin thêm giờ” và thấy “Đang chờ”, sau đó thoát về trang đăng nhập. Child-view hiện báo cáo và giấu vùng điều khiển parent/CSV. Việc bootstrap khi chưa đăng nhập trả 401 từ `/api/v1/auth/me` như luồng hiện tại dự kiến. Không dùng cơ sở dữ liệu demo trong Bright.

| Viewport CSS px | Chiều rộng tài liệu parent | Menu neo cao | Vùng cuộn lịch | Bảng lịch |
|---|---:|---:|---:|---:|
| 320 | 320 px | 171 px | 266 px | 2150 px |
| 390 | 390 px | 138 px | 336 px | 2150 px |
| 1440 | 1440 px | 69 px | 1054 px | 2150 px |

Parent có 336 checkbox, mỗi ô 16×22 px ở cả ba kích thước. Child-view ở 390 px có chiều rộng tài liệu 390 px. Dữ liệu lab chưa có Agent ghép đôi, nên smoke test kiểm tra trạng thái báo cáo rỗng và yêu cầu chờ. Thử bàn phím, trình đọc màn hình, DPI và Tray trên Windows thuộc kế hoạch các đợt sau.

### Kiểm tra phạm vi thay đổi

- Git ban đầu chỉ có `?? docs/ui-reference/`. Giữ nguyên ảnh, không stage, commit, reset hay clean.
- Đã kiểm tra bảng và 62 liên kết Markdown trỏ đúng tệp/mục, gồm đủ 9 ảnh. Đối chiếu 51 mục method/endpoint với OpenAPI của lab. Kiểm tra 8 cặp màu chính trong đề xuất. Chữ đạt ít nhất 6,87:1 trong tập đã kiểm, viền điều khiển trên trắng đạt 3,83:1. Kết quả màu là của token dự kiến, sẽ kiểm lại với CSS thực.
- Bàn giao bốn tài liệu Markdown trong `docs/`. [Nghiệm thu dashboard](TEST_PLAN.md#nghiệm-thu-dashboard) · [Hệ thống thiết kế](UI_DESIGN_SYSTEM.md) · [Ánh xạ API](UI_API_MAPPING.md) · Tiến độ này.
- Phạm vi task là tài liệu. Mã dashboard, backend, Tray, schema và hợp đồng F1–F5 giữ nguyên. Các mục của [tiến độ dự án](PROGRESS.md) tiếp tục là lịch sử triển khai và nghiệm thu hệ thống.

## Các mốc tiếp theo

| Task | Phạm vi | Trạng thái |
|---|---|---|
| UI-2 | Shell, đăng nhập, sidebar và tổng quan | Hoàn thành |
| UI-3 | Tổng quan, quota, lịch tuần và ứng dụng | Hoàn thành |
| UI-4 | Lọc website, báo cáo, yêu cầu và thưởng giờ | Đã triển khai theo API hiện có |
| UI-5 | Điều khiển từ xa, thiết bị, hồ sơ, nhật ký, bảo mật và quyền riêng tư | Đã triển khai theo API hiện có |
| UI-6 | Web child-view và giao diện Tray | Đã triển khai · Windows Tray thật NOT TESTED |
| UI-7 | Kiểm thử giao diện, regression và hoàn thiện | Chưa bắt đầu |

## Mức kiểm soát, danh mục và báo cáo

Ngày 22/11/2026. Dashboard có ba mức kiểm soát khi tạo hoặc chỉnh hồ sơ, công tắc lọc theo danh mục và cách gán tên miền vào nhóm có sẵn. Tổng quan hiển thị trạng thái mặc định của Học tập, Giải trí, Trò chơi và Mạng xã hội theo lịch và số liệu đã đồng bộ. Báo cáo dùng chung dữ liệu cho hai vai trò, có biểu đồ và danh sách theo kỳ. Phụ huynh tải CSV theo tuần.

- Bộ kiểm thử tập trung có **15 ca đạt**. Bộ kiểm thử đầy đủ trên Bright có **174 ca đạt**.
- Chrome qua Playwright với FastAPI và SQLite thử nghiệm đã chạy luồng tạo Chặt chẽ, tắt lọc và tải lại, đổi sang Cân bằng, đọc trạng thái tổng quan, mở báo cáo ở hai vai trò và kiểm tra CSV chỉ hiện phía phụ huynh. Không có cuộn ngang báo cáo ở 320, 390 hoặc 1440 px đã kiểm tra.
- Đã kiểm tra báo cáo khi chưa có số liệu và khi có dữ liệu giả. Biểu đồ ngày/tuần, danh sách ứng dụng, tỷ lệ truy vấn theo danh mục và lượt chặn gần đây hiển thị ở hai vai trò.
- Áp dụng các trường chính sách mới cần Windows Agent từ cùng bản mã. Kiểm tra thực thi DNS và tiến trình trên Windows guest còn chờ.

## Tích hợp UI Desktop `pywebview` và chế độ Giáng sinh thuần Python

Ngày 15/12/2026, nhánh `feat/pure-python-ui-festive` tách từ `main` (`9d77653`).

- **Desktop Control Center (`ui/`):** tích hợp `index.html`, `tokens.css`, `styles.css`, `components.js`, `festive.js`, `app.js` (gỡ toàn bộ `<link>` Google Fonts để chạy ngoại tuyến, 0 HTML sinks). Chạy qua `pywebview` (`1120×760`, `min_size=(920, 660)`, `gui="edgechromium"`, `private_mode=False`, `storage_path=.ogk-webview-cache`) kèm đồng bộ Windows DWM `ctypes` (`20`/`19`/`35`) cho 4 bảng màu (`light+default` `#F4F3EF`/`0x00EFF3F4`, `dark+default` `#000000`/`0x001C1918`, `light+christmas` `#F6F4EF`/`0x00EFF4F6`, `dark+christmas` `#040605`/`0x00131C16`).
- **Web Dashboard (`dashboard/`):** cập nhật `index.html` và `dashboard.js` hỗ trợ 4 bảng màu, hiệu ứng tuyết rơi Canvas và đồng bộ nhạc nền qua SSE `event: festive`; giữ nguyên `DASHBOARD_CSP` strict và 0 HTML sinks.
- **Audio & SVG sprite:** bổ sung `audio/themes/christmas/christmas-{1,2,3}.mp3`, `audio/themes/classic/README.txt`, `svg/desktop-festive-symbols.svg` và `svg/web-icons-and-festive-symbols.svg`.
- **Cầu nối & đồng bộ (`server/app/{festive_sync,desktop_shell,desktop_bridge}.py`):** `OpenGuardBridgeAPI` đáp ứng đủ 24 phương thức `api.*` gọi từ `ui/app.js` và `ui/festive.js`, gộp push mỗi `55ms`, chuẩn hóa `child_snapshot.tasks`/`history` và `parent_auth.children`/`devices`, clipboard Win32 64-bit an toàn, chặn nút `[X]` khi `child_locked=True` (`window.__ogkOpenUnlockModal("close")`), các lệnh trực tiếp trả snapshot phẳng có `"seq"`, riêng `verify_unlock`/`pick_ca_file` trả `{ok, snapshot?, message?}`. Icon trong `build_capabilities` dùng `"lock"` hợp lệ trong `ui/components.js`.
- **Đóng gói Máy Con:** `install_child_agent.export_child_bundle` chép kèm 6 file `ui/` nếu tồn tại; tiếp tục loại trừ `dashboard/`, `audio/`, `tests/`, `.key`, `.sqlite3`.
- **Kiểm thử & smoke test:**
  - `tests/test_festive_ui_bridge.py`: **9/9 PASS** (đã sửa lỗi hết hạn `handoff_target` trước khi Web tiếp quản loa trong `server/app/festive_sync.py`).
  - `pytest -q -k "not test_fractional_counter_one_hour_and_foreground_switches"`: **233 passed, 1 deselected in 272.94s**. Ca soak 1 giờ `test_fractional_counter_one_hour_and_foreground_switches` (không nằm trong phạm vi sửa đổi) vượt 120s/450s trên máy hiện tại do 14.400 lần `write_quota` SQLite + DPAPI tuần tự; chưa ghi nhận PASS cho ca này.
  - `node --check` đạt trên `dashboard/dashboard.js`, `ui/components.js`, `ui/festive.js`, `ui/app.js`.
  - Smoke test Edge WebView2 ẩn 2 giây: `err=None`, không có traceback `[pywebview]`, `ready_state='complete'`, `has_api=True`, `err_hidden=True`, `title='Chạy đơn máy (Localhost)'`, `origin_text='https://localhost:8443'`.
