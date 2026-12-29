# OpenGuard Kids và quyền riêng tư của trẻ

OpenGuard Kids giúp gia đình thống nhất giờ dùng máy, giới hạn ứng dụng và lọc website cho trẻ 6–11 tuổi. Phụ huynh cần giải thích cho trẻ trước khi ghép đôi, chỉ cài trên máy được phép quản lý và chọn đúng tài khoản Windows của trẻ. Không dùng ứng dụng để theo dõi người lớn, nhân viên hoặc người khác khi họ không biết.

**Trẻ có thể đọc [bản giải thích ngắn](PRIVACY_CHILD.md)** tại mục **Đọc thêm về quyền riêng tư**. Trên Máy Con, biểu tượng chiếc khiên hiện cạnh đồng hồ Windows. Sau 3 giây mất tín hiệu từ ứng dụng ở khay hệ thống, dịch vụ tạm ngừng cả việc ghi nhận hoạt động lẫn việc áp dụng giới hạn cho phiên trẻ.

## Gia đình nhìn thấy gì?

Phụ huynh xem báo cáo của các hồ sơ mình quản lý. Trẻ xem thời gian, ứng dụng, tên miền và thay đổi quy tắc của chính mình. Ví dụ, khi một phần mềm chạy nền hỏi địa chỉ `school.example`, tên miền này có thể xuất hiện trong báo cáo dù trẻ chưa mở trang. **Số truy vấn DNS không chứng minh trẻ đã xem nội dung trang web.**

Máy Con không ghi phím, chụp màn hình, thu âm, quay phim hay đọc tin nhắn, email và tài liệu. Nhật ký hoạt động không lưu tiêu đề cửa sổ, đường dẫn tệp hoặc URL đầy đủ. Khi thử nghiệm lọc đường dẫn HTTPS, chỉ máy chủ thử nghiệm đã cấu hình nằm trong phạm vi xử lý.

## Bảy trường của một sự kiện hoạt động

Máy Con gửi các sự kiện qua HTTPS về Máy Mẹ. Mã lô `batch_id` dùng để nhận diện lần gửi lại, nằm ngoài bảy trường bên dưới. Cột người xem phân biệt dữ liệu kỹ thuật với phần gia đình thấy trên báo cáo.

| Trường dữ liệu | Mục đích | Thời hạn lưu trên Máy Mẹ | Ai xem hoặc xử lý |
|---|---|---|---|
| `ts` | Xác định thời điểm xảy ra sự kiện, phân ngày và tuần theo múi giờ hồ sơ | 90 ngày từ lúc xảy ra | Máy Con và máy chủ xử lý. Phụ huynh và trẻ xem theo kỳ báo cáo |
| `device_id` | Phân biệt các máy dùng chung một hồ sơ và kiểm tra nguồn gửi | 90 ngày trong sự kiện | Máy Con và máy chủ. Phụ huynh xem thiết bị đã ghép |
| `child_id` | Gắn sự kiện với đúng trẻ, tách dữ liệu giữa các gia đình | 90 ngày trong sự kiện | Máy Con và máy chủ. Gia đình chỉ thấy hồ sơ thuộc quyền mình |
| `type` | Phân loại sử dụng, chặn ứng dụng hoặc website, cảnh báo và yêu cầu | 90 ngày | Máy Con và máy chủ. Phụ huynh và trẻ xem thống kê liên quan |
| `subject` | Xác định tên tệp `.exe`, tên miền đã rút gọn hoặc tên `OpenGuard Kids` cho sự kiện hệ thống | 90 ngày | Phụ huynh và trẻ xem tên ứng dụng, tên miền trong báo cáo của hồ sơ |
| `duration_sec` | Tính số giây ứng dụng ở phía trước màn hình. Chỉ `app_stop` có thể khác 0 | 90 ngày | Máy chủ tổng hợp cho phụ huynh và trẻ |
| `policy_id` | Đối chiếu với phiên bản quy tắc có hiệu lực khi phát sinh sự kiện | 90 ngày trong sự kiện | Máy Con và máy chủ. Gia đình xem lịch sử thay đổi quy tắc |

Chín giá trị hợp lệ của `type` gồm `app_start`, `app_stop`, `domain_query`, `blocked_app`, `blocked_domain`, `quota_warning`, `locked`, `unlock_request` và `override_granted`. `unlock_request` cho biết trẻ vừa gửi một yêu cầu, `override_granted` cho biết phụ huynh vừa nới giới hạn. Hai loại này chỉ mang tên `OpenGuard Kids`, không chứa tên miền hay lời nhắn. Báo cáo lấy thời gian từ sổ hạn mức đã đồng bộ và cộng cả giờ học khi gia đình bật hạn mức học riêng. Nếu trẻ dùng hai máy cùng lúc trong 10 phút, hệ thống tính 20 phút. Xếp hạng ứng dụng có thể cập nhật muộn khi một phiên chưa kết thúc.

## Hồ sơ và dữ liệu vận hành trên Máy Mẹ

Thời hạn hiệu lực của mã hoặc phiên cho biết lúc hệ thống ngừng chấp nhận mã đó. Máy chủ dọn bản ghi hết hạn khi khởi động và lặp lại sau mỗi 15 phút trong lúc chạy. Nếu máy tắt hoặc lần dọn gặp lỗi, dữ liệu chờ lần dọn thành công tiếp theo.

| Dữ liệu | Mục đích | Thời hạn lưu hoặc hiệu lực | Ai xem hoặc xử lý |
|---|---|---|---|
| Tài khoản, tên hiển thị, vai trò, thời điểm tạo, số lần đăng nhập sai và hạn khóa | Xác định người dùng và bảo vệ đăng nhập | Đến khi xóa tài khoản. Bộ đếm cập nhật theo lần đăng nhập | Chủ tài khoản, máy chủ và người quản lý tài khoản trên Máy Mẹ |
| Mật khẩu đã băm, bí mật TOTP đã mã hóa, bước thời gian đã dùng, mã khôi phục đã băm | Xác thực và ngăn dùng lại mã | Theo vòng đời thông tin đăng nhập. Thiết lập TOTP chưa xác nhận hết hạn sau 5 phút | Máy chủ. Người dùng nhận thông tin thiết lập và mã khôi phục khi cấp |
| Bản băm mã phiên và mã chống CSRF, vai trò, hồ sơ được phép xem, mốc hết hạn, quyền xác thực lại | Giữ phiên, kiểm tra thao tác ghi và xác nhận thao tác nhạy cảm | Phiên phụ huynh 12 giờ, phiên xem của trẻ 30 phút, quyền xác thực lại 5 phút và dùng một lần. Có thể thu hồi sớm | Trình duyệt giữ cookie, máy chủ kiểm tra |
| Biệt danh, nhóm tuổi, múi giờ, mã phụ huynh, trạng thái và phiên bản dữ liệu | Chọn đúng hồ sơ và tính ngày sử dụng | Đến khi xóa hồ sơ | Phụ huynh quản lý, trẻ xem thông tin của mình, máy chủ |
| Mã ghép đôi đã băm, số lần thử, phiên bản và thời điểm đồng ý | Gắn máy với đúng hồ sơ và ghi nhận sự đồng ý | Mã dùng một lần trong 10 phút. Bản ghi đã ghép giữ đến khi xóa hồ sơ | Phụ huynh nhận mã để nhập trên Máy Con, máy chủ kiểm tra |
| Mã thiết bị, dấu nhận diện bản cài đã băm, tình trạng, mốc ghép, phiên bản quy tắc, nhịp kết nối và số giây đã dùng | Hiển thị trạng thái kết nối và kiểm tra đồng bộ | Cập nhật trạng thái theo nhịp kết nối. Bản ghi thiết bị được xóa cùng hồ sơ, kể cả máy đã thu hồi | Máy chủ, Máy Con và phụ huynh quản lý. Trẻ xem thông tin sử dụng của mình |
| Bản băm mã truy cập và làm mới, nhóm mã, khóa HMAC đã mã hóa | Xác thực thiết bị, thu hồi quyền và kiểm tra quy tắc | Mã truy cập 15 phút, mã làm mới 30 ngày. Thu hồi có thể sớm hơn. Khóa được quản lý theo lần đổi khóa và hồ sơ | Máy chủ và thiết bị được cấp |
| Lịch, hạn mức, danh sách ứng dụng và miền, ngoại lệ, lý do, phiên bản và dấu kiểm tra | Áp dụng và đối chiếu quy tắc | Các phiên bản có thể được giữ tới khi xóa hồ sơ. Lịch sử hiển thị cho trẻ giới hạn trong 90 ngày | Phụ huynh, máy chủ và Máy Con. Trẻ xem các quy tắc áp dụng cho mình |
| Sổ hạn mức, khoản giữ chỗ, phân bổ, số giây đã dùng, cảnh báo và biên nhận | Trừ thời gian một lần và đối soát nhiều máy | Báo cáo 90 ngày. Dọn sổ theo ngày với phần đệm múi giờ có thể thêm gần 2 ngày | Máy chủ, phụ huynh và trẻ xem số liệu của hồ sơ. Máy Con nhận phần được cấp |
| Yêu cầu thêm giờ, tên miền báo chặn nhầm, trạng thái, phản hồi | Để trẻ trao đổi với phụ huynh về giới hạn | 90 ngày từ khi tạo yêu cầu | Trẻ và phụ huynh cùng hồ sơ, máy chủ |
| Nhiệm vụ, hạn hoàn thành, thưởng và khoảng tạm dừng | Ghi nhận nhiệm vụ, cộng giờ, cho phép nghỉ | Nhiệm vụ được dọn 90 ngày sau hạn, khoảng tạm dừng được dọn 90 ngày sau khi kết thúc | Trẻ và phụ huynh cùng hồ sơ, máy chủ |
| Lệnh, người gửi, thiết bị đích, hạn thực hiện, kết quả và xác nhận | Phân biệt lệnh đang chờ, đã áp dụng hoặc hết hạn | 90 ngày từ khi tạo lệnh | Phụ huynh, máy chủ và thiết bị đích |
| Nhật ký đăng nhập và xác thực gỡ cài đặt thất bại gồm thời điểm, IP mã hóa, mã đích nội bộ hoặc unknown. Không ghi nội dung xác thực | Điều tra sự cố xác thực | 90 ngày | Máy chủ, theo quyền quản trị |
| Nhật ký thay đổi gồm người thao tác, đối tượng, thời điểm, IP mã hóa và giá trị đã lược bớt | Đối chiếu thay đổi và sự cố | 90 ngày từ lúc ghi | Máy chủ và phụ huynh theo quyền. Trẻ chỉ xem phần thay đổi quy tắc, không nhận IP hay thông tin đăng nhập |
| Thông báo chờ gửi, bản băm thao tác, biên nhận và bộ đếm tần suất | Đồng bộ, tránh tính trùng, giới hạn số lần gửi | Thông báo 90 ngày, biên nhận tới mốc hết hạn riêng, bộ đếm tới cuối khoảng giới hạn | Máy chủ |
| Mã việc xóa, mã chủ tài khoản, số thứ tự thiết bị, dấu xác minh và mốc xác nhận | Theo dõi máy còn chờ xóa và nhận diện bản cài cũ | Bảng theo dõi xóa chưa có lịch tự dọn riêng | Phụ huynh xem tiến độ theo số thứ tự. Máy chủ giữ dấu xác minh |
| Nhật ký xóa ngoài cơ sở dữ liệu gồm mã việc, chủ tài khoản, mã hồ sơ, dấu xác minh và thời điểm yêu cầu hoặc xác nhận | Áp lại yêu cầu xóa nếu khôi phục bản sao lưu cũ | 90 ngày tính riêng từ mỗi yêu cầu hoặc xác nhận | Máy chủ và người vận hành được cấp quyền |

## Dữ liệu trên thiết bị và bản xuất

| Dữ liệu | Mục đích | Thời hạn | Ai xem hoặc xử lý |
|---|---|---|---|
| Hàng đợi sự kiện, quy tắc, mã thiết bị, số dư và đoạn dùng ứng dụng chưa kết thúc | Dùng khi mất mạng, phục hồi sau gián đoạn | Xóa lô khi máy chủ xác nhận. Loại sự kiện từ 90 ngày tuổi khi dọn theo giờ tin cậy. Trạng thái được cập nhật hoặc xóa khi hủy liên kết và xử lý yêu cầu xóa | Dịch vụ Windows bảo vệ nội dung bằng DPAPI |
| Tên máy chủ của tab đang mở trong Chrome hoặc Edge | Tính giờ học và áp dụng quy tắc chặn cho tab đang xem | Tín hiệu trong bộ nhớ hết hiệu lực sau 1,6 giây nếu không được cập nhật | Tiện ích và dịch vụ trên cùng Máy Con. Chỉ gửi tên máy chủ qua `127.0.0.1`, không gửi URL của tab về Máy Mẹ |
| Câu trả lời DNS, ánh xạ tên miền với IPv4 công cộng, thông tin kết nối TCP | Trả lời truy vấn và ngắt kết nối của phiên trẻ khi quy tắc đổi | Bộ nhớ đệm DNS tối đa 5 phút. Bảng ánh xạ giữ tối đa 1.024 miền, loại mục quá 15 phút khi quét. Cửa sổ ngắt kết nối 90 giây | Bộ lọc trên Máy Con. Máy phân giải DNS phía trên nhận truy vấn cần chuyển tiếp |
| Nội dung thông báo và thời điểm | Để trẻ đọc lại lý do chặn, nhiệm vụ và phản hồi | Tối đa 200 mục trong bộ nhớ của cửa sổ trẻ | Người dùng phiên Windows của trẻ |
| Cấu hình mạng dự phòng, thông tin chẩn đoán và tùy chọn giao diện, âm lượng | Phục hồi mạng, xử lý lỗi và giữ lựa chọn cá nhân | Theo vòng đời cấu hình, giới hạn nhật ký hoặc đến khi người dùng xóa dữ liệu cục bộ | Dịch vụ, quản trị viên máy hoặc người dùng trình duyệt tương ứng |
| Báo cáo tuần đã tải dạng CSV | Cho gia đình xem lại số liệu ngoài ứng dụng | Đến khi người giữ tệp xóa | Bất kỳ ai có quyền đọc tệp. Phụ huynh cần lưu ở nơi riêng tư |

Khi duyệt một báo cáo chặn nhầm, phụ huynh đồng thời cho phép tên miền và tên miền con. Quy tắc mới có thể còn hiệu lực sau khi yêu cầu cũ đã được dọn. Phụ huynh có thể sửa lại trong **Lọc website**.

## Xóa dữ liệu của một trẻ

1. Trên Máy Mẹ, kiểm tra biệt danh tại **Hồ sơ đang xem**. Chọn **Quyền riêng tư → Xóa dữ liệu hồ sơ này** và xác thực lại.
2. Máy chủ xóa hồ sơ cùng dữ liệu liên quan, thu hồi quyền truy cập và ghi nhận các thiết bị cần xác nhận. Xóa hồ sơ không xóa tài khoản phụ huynh hoặc hồ sơ anh chị em.
3. Máy Con kiểm tra yêu cầu khi kết nối, dọn dữ liệu cục bộ rồi gửi xác nhận. Kiểm tra số máy còn chờ trên bảng điều khiển. Máy không kết nối lại có thể vẫn còn dữ liệu. Phụ huynh cần xử lý trực tiếp trên máy đó trước khi chuyển giao.
4. Xóa riêng các tệp CSV đã tải. Nếu có sao lưu, hãy mã hóa, giới hạn tuổi bản sao trong 90 ngày và giữ nhật ký xóa `*.deletions.jsonl` tách khỏi bản sao. Khi phục hồi, giữ nhật ký hiện tại để máy chủ áp lại các yêu cầu xóa.

Có thể đối chiếu nội dung trên với [lược đồ sự kiện](../agent/protocol.py), [kho cục bộ](../agent/storage.py), [xử lý xóa](../server/app/privacy.py), [tác vụ định kỳ](../server/app/main.py) và [kiểm thử quyền riêng tư](../tests/test_task5.py).
