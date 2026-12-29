# Nhật ký sử dụng AI trong đồ án OpenGuard Kids

**Môn học** · Mạng máy tính  
**Thời gian** · 12/11/2026 – 29/12/2026  
**Nhóm thực hiện** · Trương Nguyên Thắng (25122056), Nguyễn Khánh Huy (25122070), Đặng Phú Trí (25122091)

## 1. Phân tích đề và xây dựng hệ thống

### 01. Phân loại yêu cầu của đồ án

**12/11/2026** · Codex

> Hãy đọc toàn bộ đề bài, kể cả các bảng và phụ lục. Lập bảng phân loại các yêu cầu thành bốn nhóm “Bắt buộc”, “Nên có”, “Có thì tốt” và “Cấm”. Chỉ ra những chỗ mâu thuẫn, đề xuất kiến trúc hệ thống và giải thích cách quản lý hạn mức khi một trẻ dùng nhiều thiết bị. Ở bước này, hãy dừng sau khi lập kế hoạch.

### 02. Xây dựng máy chủ và ghép đôi thiết bị

**13/11/2026** · Codex

> Hãy xây dựng máy chủ bằng FastAPI và SQLite, dùng SQLAlchemy để làm việc với cơ sở dữ liệu và Alembic để quản lý thay đổi cấu trúc bảng. Triển khai đăng nhập, phân quyền cho phụ huynh, quản lý hồ sơ trẻ và ghép đôi thiết bị bằng mã tám ký tự. Viết và chạy kiểm thử đơn vị cùng kiểm thử tích hợp.

### 03. Tổ chức ứng dụng trên Máy Con

**13/11/2026** · Codex

> Hãy tách dịch vụ Windows chạy dưới tài khoản LocalSystem khỏi ứng dụng ở khay hệ thống trong phiên của người dùng. Thiết lập giao tiếp giữa hai tiến trình, lưu chính sách và xếp hàng các sự kiện cần gửi. Kết nối với máy chủ thật qua WebSocket và gửi tín hiệu báo thiết bị còn hoạt động mỗi 60 giây.

### 04. Tính thời gian sử dụng trên nhiều máy

**13/11/2026** · Codex

> Hãy cho phụ huynh đặt hạn mức riêng cho ngày thường và cuối tuần, với lịch gồm 48 khoảng mỗi ngày. Chỉ tính thời gian trẻ thực sự dùng máy và cảnh báo khi còn 10 phút, 5 phút và 1 phút. Nếu trẻ dùng hai máy, hãy tính vào cùng một hạn mức và xử lý cả trường hợp một máy mất mạng.

### 05. Lọc ứng dụng và trang web theo độ tuổi

**13/11/2026** · Codex

> Hãy triển khai bộ lọc ứng dụng và trang web theo độ tuổi. Dùng DNS proxy để xử lý truy vấn tên miền, tích hợp SafeSearch và xây dựng bộ tên miền kiểm thử. Khi kết nối bộ lọc với máy chủ và Máy Con, hãy chạy lại các kiểm thử quản lý thời gian để kiểm tra ảnh hưởng của thay đổi này.

### 06. Quản lý dữ liệu và xuất báo cáo tuần

**13–23/11/2026** · Codex

> Hãy bổ sung chức năng ghi nhận hoạt động, xuất báo cáo tuần ra CSV, lưu dữ liệu trong 90 ngày và xóa dữ liệu của trẻ khi có yêu cầu. Hoàn thiện phần cấu hình từ xa, tiếp nhận yêu cầu của trẻ và ghi nhật ký thay đổi. Kiểm thử tích hợp các chức năng này với phần quản lý thời gian và lọc nội dung.

### 07. Rà soát yêu cầu và điều kiện kiểm thử

**15/11/2026** · Codex

> Hãy đối chiếu kiến trúc, năm nhóm chức năng F1–F5, quyền riêng tư và các phép đo M1–M6 với đề bài. Nếu chưa có máy ảo để kiểm thử toàn bộ quy trình trên Windows, hãy ghi rõ trạng thái BLOCKED, chuẩn bị kịch bản và danh sách cần kiểm tra rồi tiếp tục những phần có thể thực hiện.

## 2. Giao diện phụ huynh và trải nghiệm của trẻ

### 08. Đối chiếu giao diện với ảnh tham khảo

**22/11/2026** · Codex

> Hãy mở cả chín ảnh trong thư mục `docs/ui-reference/` và đối chiếu với giao diện hiện tại. Liệt kê các màn hình cần xây dựng, xác định mỗi màn hình sẽ lấy dữ liệu từ API nào và lập kế hoạch thực hiện. Tạm dừng ở bước khảo sát để tôi xem lại.

### 09. Chỉnh và lưu lịch tuần

**22/11/2026** · Codex

> Hãy xây dựng các màn hình Tổng quan, Thời gian và lịch tuần, Ứng dụng cho phụ huynh. Hiển thị thiết bị, thời gian còn lại và lịch bảy ngày, mỗi ngày 48 khoảng. Kiểm tra xem thao tác chỉnh sửa và lưu lịch có hoạt động với API thật hay không.

### 10. Xác nhận lệnh điều khiển từ xa

**22/11/2026** · Codex

> Khi phụ huynh gửi lệnh điều khiển từ xa, hãy hiển thị trạng thái dựa trên phản hồi xác nhận của thiết bị. Bổ sung mã ghép đôi, trạng thái đồng bộ và tiến trình xóa dữ liệu để phụ huynh theo dõi được từng thao tác.

### 11. Giải thích cho trẻ lý do bị chặn

**22/11/2026** · Codex

> Hãy thiết kế giao diện Máy Con với chữ lớn, màu dịu và thời gian còn lại dễ nhìn. Cho trẻ biết hôm nay được dùng những gì và vì sao một nội dung bị chặn. Trẻ cần có chỗ để xin thêm giờ, báo chặn nhầm và xem phản hồi của phụ huynh.

### 12. Phân biệt giờ học với thời gian dùng chung

**23/11/2026** · Codex

> Hãy tách rõ “Được phép hôm nay” và “Không được phép hôm nay” trên cả hai giao diện. Khi phụ huynh bật hạn mức học tập riêng, chỉ trừ giờ học nếu ứng dụng hoặc trang web học tập đang ở cửa sổ mà trẻ sử dụng. Khi trẻ chuyển sang nội dung khác, hãy trừ vào hạn mức ngày.

### 13. Ghép đôi hai thiết bị thật

**25/11/2026** · Codex

> Bạn có thể hướng dẫn tôi từng bước ghép đôi hai thiết bị thật được không? Hãy mô phỏng trước quy trình ghép đôi và sửa những lỗi phát hiện được trong lúc thử.

### 14. Đặt hạn mức riêng cho từng nhóm ứng dụng

**25–26/11/2026** · Codex

> Hãy chia ứng dụng thành hai nhóm Học tập và Giải trí, đồng thời tách yêu cầu của trẻ và phản hồi thành hai mục riêng. Kiểm tra việc lưu hạn mức riêng cho từng nhóm. Nếu phụ huynh để trống lịch của một nhóm, hãy dùng lịch chung.

### 15. Đánh giá sản phẩm theo đề bài

**27/11/2026** · Codex

> Hãy đóng vai kỹ sư kiểm thử và đối chiếu sản phẩm với đề bài, từ các nguyên tắc NT1–NT6 đến kiến trúc và năm nhóm chức năng F1–F5. Chạy thử từng quy trình trong môi trường phù hợp, ghi rõ bằng chứng và những điều kiện còn thiếu. Trình bày bằng tiếng Việt.

## 3. Lọc web và kết nối giữa các thiết bị

### 16. Chặn trang web mà không mở lại trình duyệt

**11/12/2026** · Claude Code

> is there any way to block the web without reopening browser

### 17. Thử bộ lọc web trên máy ảo

**12/12/2026** · Claude Code

> help me run ogk with the new website block on a vm

### 18. Tự động làm mới trang trên Máy Con

**12/12/2026** · Claude Code

> is there anyway that force the child's browser to refresh instead of manually refresh

### 19. Điều khiển Máy Con từ mạng khác

**12/12/2026** · Codex

> Nếu Máy Con ở nhà còn phụ huynh dùng Wi-Fi ở công ty hoặc dữ liệu di động thì làm thế nào để điều khiển Máy Con? Hãy giữ máy chủ ở nhà, dùng Tailscale để kết nối hai thiết bị và viết hướng dẫn riêng cho lần thiết lập đầu tiên và những lần sử dụng sau.

### 20. Kiểm tra kết nối không dây giữa hai thiết bị

**13/12/2026** · Claude Code

> now can you help me test the wireless connection between 2 devices

### 21. Ứng dụng tự đóng khi đổi Wi-Fi

**13/12/2026** · Claude Code

> after i connect to a new wifi, the ogk automatically closed?

### 22. Hai thiết bị hiển thị thời gian còn lại khác nhau

**13/12/2026** · Claude Code

> on pc it is still online, but on the laptop, it said that i used all my time today, even though i have more than an hour left

### 23. Tìm hiểu yêu cầu cài chứng chỉ trên điện thoại

**13–15/12/2026** · Codex

> Hãy xem lại hai đề xuất sửa lỗi và giải thích từng vấn đề được nêu trong PR số 13. Tại sao khi mở bảng điều khiển trên điện thoại, người dùng có thể được yêu cầu cài thêm chứng chỉ?

### 24. Dùng HTTPS qua Tailscale

**15/12/2026** · Claude Code

> hey, instead of installing the phone the certificate, can you integrate Tailscale HTTPS with Let's Encrypt

## 4. Cài đặt, sửa lỗi và kiểm thử

### 25. Hiển thị quy tắc trực tiếp trong ứng dụng Máy Con

**16/12/2026** · Codex

> Hãy đưa danh sách nội dung được phép và bị hạn chế vào ứng dụng Máy Con. Giữ giao diện trẻ trên web để phụ huynh xem trước và bỏ thao tác tự mở trình duyệt trên Máy Con sau khi ghép đôi.

### 26. Viết hướng dẫn cài đặt cho phụ huynh

**18/12/2026** · Codex

> Hãy viết hướng dẫn ngắn gọn cho người dùng cuối, phân biệt trường hợp hai máy cùng mạng và khác mạng. Chỉ rõ cách tạo tài khoản bằng lệnh trên Máy Mẹ rồi hướng dẫn ghép đôi từ đầu đến cuối. Chỉ đưa tiện ích chặn web không cần tải lại trang vào hướng dẫn nếu mã nguồn đã hỗ trợ.

### 27. Kiểm tra gói cài đặt sau khi giải nén

**18/12/2026** · Codex

> Hãy giải thích phần mã nguồn của Agent khác với toàn bộ mã nguồn dự án như thế nào. Rà lại cấu trúc thư mục theo yêu cầu nộp bài, tạo tệp ZIP rồi thử cài đặt từ bản giải nén theo README. Ưu tiên kiểm tra bước ghép đôi hai máy.

### 28. Rà soát lỗi theo ghi chú kiểm thử

**19/12/2026** · Claude Code

> chỉnh các lỗi được nêu trong note này cho tôi, sau khi làm xong kiểm tra lại, kiểm tra xem còn vấn đề về logic hay hệ thống gì nữa không, nếu có thì sửa giúp tôi

### 29. Đơn giản hóa màn hình khởi động

**20/12/2026** · Claude Code

> tôi nghĩ nên bỏ phần đăng nhập trên launcher, chỉ giữ phần tạo tài khoản phụ huynh thôi

### 30. Quản lý tài khoản đã tạo trên máy

**20/12/2026** · Claude Code

> nếu tôi tạo tài khoản rồi thì khi tôi tắt launcher, tài khoản còn giữ không, và thêm cho tôi phần danh sách tài khoản có trên máy và chức năng xóa tài khoản

### 31. Lập danh sách kiểm thử thủ công

**20/12/2026** · Claude Code

> cho tôi danh sách để test tay các tính năng

### 32. Chỉnh thao tác lưu danh sách lọc web

**21–29/12/2026** · Codex

> Hãy sửa quy trình lọc web để phụ huynh nhập tên miền, thêm tên miền vào danh sách rồi nhấn “Lưu thay đổi”. Gộp thao tác bật và hủy giới hạn tạm thời vào cùng một nút. Làm tương tự cho chức năng tạm nghỉ.

### 33. Xử lý đăng nhập lại trong thời gian khóa máy

**26/12/2026** · Claude Code

> giúp tôi chỉnh phần nút tải csv, chỉnh UI giáng sinh trẻ không bị lỗi khi fullscreen và nút khóa máy là là cho trẻ hoàn toàn k được vào máy trong 1 khoảng thời gian chứ k phải log out 1 lần rồi trẻ log in lại

### 34. Thử khóa phiên Windows trên máy ảo

**26/12/2026** · Claude Code

> có, bật máy ảo rồi thử khóa máy thật, tự check giúp tôi

## 5. Đo lường, chuẩn bị video và viết báo cáo

### 35. Soạn kịch bản trình diễn trên hai máy

**21/12/2026** · Codex

> Hãy viết kịch bản video demo dài từ 5 đến 7 phút. Với mỗi phần, hãy nêu rõ thao tác cần thực hiện trên Máy Mẹ, thao tác trên Máy Con





