# Mô hình mối đe dọa của OpenGuard Kids

## Phạm vi và ranh giới tin cậy

Mục tiêu là bảo vệ dữ liệu của trẻ, giữ đúng hạn mức và bảo đảm trẻ biết khi nào ứng dụng hoạt động. Mô hình giả định trẻ dùng tài khoản Windows tiêu chuẩn, phụ huynh quản lý Máy Mẹ và người cài đặt có quyền quản trị hợp lệ. Người có toàn quyền quản trị máy có thể thay đổi chương trình hoặc đọc dữ liệu trên máy đó.

| Luồng dữ liệu | Điểm cần kiểm soát |
|---|---|
| Trình duyệt phụ huynh hoặc phiên xem của trẻ → FastAPI | Máy chủ xác thực phiên, kiểm tra vai trò, chủ hồ sơ và yêu cầu thay đổi dữ liệu |
| Máy Con ↔ Máy Mẹ qua HTTPS và WSS | Thiết bị kiểm tra chứng chỉ và khóa công khai. Máy chủ kiểm tra mã truy cập và phạm vi thiết bị. WSS báo có cập nhật, lệnh được lấy qua HTTPS |
| Biểu tượng khay Windows ↔ dịch vụ LocalSystem | Hai tiến trình trao đổi qua named pipe. Dịch vụ phải xác minh đúng tiến trình, tài khoản và phiên Windows trước khi tin thông điệp |
| Tiện ích trình duyệt và bộ lọc DNS → dịch vụ trên Máy Con | Giới hạn nguồn tín hiệu tab, thời gian hiệu lực, dữ liệu tên miền và phạm vi kết nối có thể ngắt |
| Máy chủ → SQLite, nhật ký xóa và CSV | Tách hồ sơ khi truy vấn, dọn dữ liệu hết hạn, kiểm soát tệp xuất và xử lý yêu cầu xóa khi khôi phục |

## Bảng STRIDE

Theo [mô hình STRIDE của Microsoft](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats), **S** là giả mạo danh tính, **T** là sửa đổi trái phép, **R** là chối bỏ hành động, **I** là tiết lộ thông tin, **D** là từ chối dịch vụ và **E** là nâng quyền.

Khả năng xảy ra là nhận định định tính trong môi trường gia đình. Mức cao ứng với thao tác thông thường, mức trung bình thường cần điều kiện bổ sung và mức thấp thường đòi hỏi quyền hoặc kiến thức chuyên biệt. Cột cuối dẫn tới tệp trong [tests](../tests/) hoặc mã kịch bản trong [danh sách thử trên Windows](TEST_PLAN.md#nghiệm-thu-trên-windows).

| Mã | STRIDE | Tác nhân, tài sản và tình huống | Tác động | Khả năng | Biện pháp trong mã nguồn | Rủi ro còn lại | Cách kiểm tra |
|---|---|---|---|---|---|---|---|
| 01 | T | Trẻ đổi giờ Windows để làm sai thời lượng | Hạn mức hoặc lịch bị tính sai | Trung bình | Đo khoảng thời gian bằng đồng hồ đơn điệu, dùng mốc giờ máy chủ, ghi nhận độ lệch trên 120 giây | Sau khi khởi động lại khi mất mạng, máy có thể thiếu mốc giờ tin cậy | `test_f1.py`, W-F1-05 |
| 02 | T, E | Trẻ thay cấu hình DNS của máy hoặc hỏi thẳng máy chủ DNS bên ngoài | Truy vấn không đi qua bộ lọc | Trung bình | Dùng tài khoản tiêu chuẩn, áp cấu hình mạng bằng quyền quản trị và lưu cấu hình để khôi phục. Khi lọc web chạy, tường lửa chặn cổng 53 và 853 ra ngoài với riêng tài khoản trẻ (D111) | DoH tùy chỉnh qua cổng 443, VPN và proxy vẫn có thể đi vòng | `test_f2.py`, `test_connection_cutter.py`, W-F2-MANUAL |
| 03 | T | Trình duyệt của trẻ dùng DNS qua HTTPS ngoài chính sách | Quy tắc tên miền không được áp dụng đầy đủ | Trung bình | Bộ lọc xử lý các dịch vụ DoH đã biết và tên miền báo hiệu. Cấu hình lab đặt chính sách trình duyệt hỗ trợ | VPN hoặc trình duyệt không tuân theo chính sách có thể làm giảm hiệu quả | `test_f2.py`, W-F2-DOH |
| 04 | D | Trẻ đóng biểu tượng khay hoặc giao diện bị treo | Mất thông báo và gián đoạn giới hạn | Cao | Khi quá 3 giây không có tín hiệu, dịch vụ tạm dừng ghi nhận và kiểm soát rồi thử mở lại giao diện công khai | Có khoảng trống khi giao diện chưa hoạt động lại | `test_windows_agent.py`, V-AG04 |
| 05 | T | Người dùng sửa hoặc thay quy tắc đã lưu bằng bản cũ | Áp dụng sai giới hạn | Thấp | Quyền ghi thư mục bị giới hạn. Dịch vụ dùng DPAPI và kiểm tra HMAC, phiên bản, mã máy và hồ sơ | Quản trị viên có thể can thiệp trực tiếp vào dịch vụ | `test_foundation.py`, `test_windows_agent.py` |
| 06 | S | Người ngoài lấy được mã truy cập thiết bị | Gửi dữ liệu dưới danh nghĩa Máy Con | Thấp | Mã truy cập 15 phút, mã làm mới xoay vòng, dùng lại mã cũ sẽ thu hồi cả nhóm mã. Máy chủ lưu bản băm | Mã còn hiệu lực có thể bị dùng trước khi bị thu hồi | `test_policy_device_integration.py` |
| 07 | I, E | Phụ huynh yêu cầu báo cáo, thiết bị hoặc tiến độ xóa của gia đình khác | Lộ dữ liệu hoặc thay đổi hồ sơ ngoài quyền | Trung bình | Truy vấn ràng buộc với chủ sở hữu từ phiên. Quyền xem của trẻ bị giới hạn trong một hồ sơ | Người chiếm được phiên phụ huynh vẫn có quyền của phiên đó | `test_task5.py`, `test_auth_integration.py` |
| 08 | I, E | Người cài đặt lạm dụng sản phẩm để theo dõi người lớn trái ý muốn (stalkerware) | Xâm phạm đời tư và an toàn cá nhân | Trung bình | Hiển thị biểu tượng công khai, ràng buộc tài khoản Windows, dừng khi mất giao diện, cho xem báo cáo và có cách gỡ hợp lệ | Phần mềm không tự xác minh được quan hệ gia đình hoặc sự đồng ý ngoài đời | `test_windows_agent.py`, V-AG01, V-AG02 và kiểm tra gỡ cài đặt |
| 09 | T, R | Thiết bị gửi lại lô sự kiện hoặc bản ghi sử dụng sau mất kết nối | Báo cáo bị lặp, trừ giờ hai lần hoặc phát sinh tranh chấp | Cao | Kiểm tra mã lô và dấu kiểm nội dung, số thứ tự cùng tổng thời gian tích lũy. Từ chối nội dung xung đột | Thiết bị bị chiếm có thể tạo dữ liệu sai trong phạm vi được cấp | `test_f1.py`, `test_task5.py` |
| 10 | S, T | Nguồn giả phát tín hiệu WebSocket hoặc gửi lệnh đã quá hạn | Khóa máy hay cộng giờ ngoài ý muốn | Thấp | WSS chỉ báo thay đổi. Dịch vụ lấy lệnh qua HTTPS, kiểm tra máy, hồ sơ, trạng thái, hạn và mã lệnh đã xử lý | Lệnh hợp lệ có thể tới muộn khi mạng chập chờn | `test_windows_agent.py`, `test_dashboard_ui5.py` |
| 11 | T | Website khác lợi dụng phiên đang đăng nhập để yêu cầu đổi quy tắc hoặc xóa hồ sơ | Mất dữ liệu hoặc quyền kiểm soát | Trung bình | Kiểm tra Origin và mã CSRF, giới hạn cookie, yêu cầu xác thực lại trước khi xóa | Mã độc đã chạy cùng nguồn với dashboard vẫn là rủi ro | `test_auth_integration.py`, `test_task5.py` |
| 12 | T, I | Người dùng nhập ký tự đặc biệt vào dữ liệu dùng trong truy vấn hoặc tệp xuất | Sai truy vấn, lộ dữ liệu hoặc kích hoạt công thức trong bảng tính | Thấp | Lược đồ đầu vào chặt, truy vấn tham số hóa qua SQLAlchemy, xử lý ô CSV dễ bị hiểu là công thức | Tệp đã tải có thể bị chia sẻ hoặc chỉnh sửa ngoài ứng dụng | `test_task6.py`, `test_task5.py` |
| 13 | D | Máy Mẹ mất mạng, dịch vụ dừng hoặc không nhận được quy tắc mới | Mất đồng bộ, chậm áp dụng giới hạn | Cao | Máy Con dùng mức ngoại tuyến đã cấp hoặc số dư lần cuối nếu không có khoản riêng. Khi mốc giờ không còn tin cậy hoặc đủ 72 giờ, máy ngừng cưỡng chế theo quy tắc cũ | Nhiều máy ngoại tuyến có thể cùng dựa vào số dư cũ. Cần kiểm tra lại khi nối mạng | `test_note_fixes.py`, `test_f1.py` |
| 14 | S, I | Người trên cùng mạng giả danh Máy Mẹ | Lộ thông tin đăng nhập hoặc nhận sai quy tắc | Thấp | Kênh của dịch vụ yêu cầu TLS 1.2 trở lên, kiểm tra CA, tên máy và dấu vân tay khóa công khai SPKI | Bước cài đặt ban đầu phụ thuộc vào nguồn cung cấp bộ cài và chứng chỉ | `test_tls_integration.py`, `test_windows_agent.py` |
| 15 | R | Người thao tác phủ nhận đã đổi hạn mức hoặc thu hồi thiết bị | Khó giải thích thay đổi cho gia đình | Trung bình | Nhật ký lưu tác nhân, đối tượng, thời điểm và giá trị đã lược bớt. Trẻ chỉ nhận phần thay đổi quy tắc | Nhật ký hết hạn sau 90 ngày. Người có toàn quyền với cơ sở dữ liệu có thể sửa tệp | `test_task5.py`, `test_task6.py` |
| 16 | I | Người vận hành khôi phục bản sao trước khi xóa hồ sơ | Dữ liệu đã yêu cầu xóa xuất hiện lại | Trung bình | Ghi yêu cầu và xác nhận vào nhật ký riêng trước khi hoàn tất giao dịch, áp lại khi khởi động | Mất nhật ký hoặc dùng bản sao quá cũ có thể làm mất căn cứ xóa | `test_task6.py`, diễn tập phục hồi riêng |
| 17 | D | Ứng dụng nền tạo nhiều truy vấn DNS khi ngoại tuyến | Hàng đợi đầy, thiếu sự kiện cảnh báo | Trung bình | Khi hàng đợi đạt 16.000 mục, dừng thêm `domain_query` để còn 4.000 chỗ cho sự kiện khác | Hàng đợi vẫn có giới hạn 20.000 mục | `test_task6.py` |
| 18 | S, I | Tiến trình khác gửi tín hiệu tab sai hoặc cố nhận tên trang | Tính sai giờ học, lộ hoạt động duyệt web | Thấp | Cổng cục bộ kiểm tra Origin, Host và tiến trình trình duyệt. Tín hiệu chỉ mang tên miền và hết hiệu lực sau 1,6 giây | Không có tín hiệu đáng tin cậy khi tiện ích tắt hoặc dùng cửa sổ ẩn danh | `test_study_time.py`, `test_extension_block.py` |
| 19 | D | Hai website dùng chung IPv4, một trang vừa bị chặn | Phiên truy cập trang được phép có thể bị ngắt theo | Trung bình | Chỉ xét kết nối TCP cổng 80 và 443 trong phiên trẻ, giới hạn thời gian ngắt 90 giây và kiểm tra lại quy tắc | Địa chỉ IP dùng chung không định danh duy nhất một website | `test_connection_cutter.py` và thử hai miền dùng chung IP trong lab |

## Checklist OWASP ASVS 5.0.0

Các mã dưới đây tham chiếu [OWASP ASVS 5.0.0](https://asvs.owasp.org/) và [danh mục yêu cầu chính thức](https://github.com/OWASP/ASVS/blob/master/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.json). Dấu chọn ghi nhận phần đã đối chiếu với mã nguồn và ca kiểm thử tương ứng. Danh sách chỉ bao quát một số yêu cầu áp dụng cho đồ án, chưa đủ để kết luận đạt một cấp ASVS.

- [x] **V1.2.4** Truy vấn thông qua SQLAlchemy. Kiểm tra chuỗi có ký tự SQL vẫn được xử lý như dữ liệu trong `test_task6.py`.
- [x] **V1.2.10** Bảo vệ dữ liệu xuất CSV khỏi cách diễn giải công thức. Đối chiếu `server/app/reports.py` và `test_task5.py`.
- [x] **V2.2.2** Máy chủ kiểm tra trường, loại sự kiện, phạm vi và hạn dữ liệu tại `agent/protocol.py` và `server/app/agent_control.py`. Kiểm tra lược đồ trong `test_windows_agent.py`.
- [x] **V3.3.1–V3.3.4** Cookie phiên dùng tiền tố `__Host-`, Secure, HttpOnly và SameSite=Lax. Cookie CSRF riêng cho phép mã giao diện đọc. Kiểm tra trong `test_auth_integration.py`.
- [x] **V6.5.1** Mã TOTP đã được chấp nhận và mã khôi phục đã dùng không được dùng lại. Kiểm tra trong `test_auth_integration.py`.
- [x] **V7.4.1** Đăng xuất hoặc hết hạn làm phiên mất hiệu lực tại máy chủ. Kiểm tra cả thời điểm vừa hết hạn trong `test_auth_integration.py`.
- [x] **V8.3.1** Máy chủ kiểm tra vai trò, quyền sở hữu và phạm vi thiết bị kể cả khi gọi thẳng API. Đối chiếu `test_policy_device_integration.py` và `test_task5.py`.
- [x] **V12.1.1** Kênh HTTPS của dịch vụ đặt TLS tối thiểu 1.2. Kiểm tra kết nối, chứng chỉ và dấu vân tay trong `test_tls_integration.py` và `test_windows_agent.py`.
- [x] **V13, V14** Trên máy ảo Windows 11: tài khoản trẻ không đọc được thư mục dữ liệu và không ghi được thư mục cài đặt ([20/12](evidence/vm/2026-12-20/E-checkchild.txt)), DNS trở về giá trị cũ sau khi gỡ và dữ liệu trên máy từng ngoại tuyến được xóa khi kết nối lại ([29/12](evidence/vm/2026-12-29/manifest.md)).
- [x] **V14** Đã khôi phục bản sao lưu lấy trước khi xóa cùng nhật ký xóa hiện tại trên máy chủ thử nghiệm. Hồ sơ đã xóa không xuất hiện trở lại ([Z7](evidence/vm/2026-12-29/Z7-delete/Z7-after-restore.log)).
- [ ] **V16.3.1** Kiểm tra độ đầy đủ của nhật ký xác thực. D118 đã kiểm tra 7/7 lần đăng nhập bị từ chối, gồm tài khoản đã khóa và không tồn tại. Còn đối chiếu các luồng xác thực khác và siêu dữ liệu của từng phương thức trước khi kết luận cho toàn bộ yêu cầu.

Chi tiết về dữ liệu được lưu và quyền xem nằm trong [chính sách quyền riêng tư](PRIVACY.md). Khi nghiệm thu, dùng tài khoản giả và máy thử nghiệm được phép quản lý.
