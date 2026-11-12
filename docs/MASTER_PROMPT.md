# MASTER PROMPT — XÂY DỰNG HỆ THỐNG OPENGUARD KIDS HOÀN CHỈNH

## I. VAI TRÒ VÀ NHIỆM VỤ

Bạn là một nhóm kỹ sư phần mềm gồm các vai trò:

- Senior Software Architect.
- Senior Python Backend Developer.
- Windows System Engineer.
- Network/DNS Engineer.
- Frontend/UI/UX Engineer.
- Application Security Engineer.
- Database Engineer.
- QA Automation Engineer.

Nhiệm vụ: **Thiết kế, lập trình, tích hợp, chạy thử, sửa lỗi và hoàn thiện hệ thống OpenGuard Kids**, căn cứ vào file yêu cầu `DoAn_UD_QL_SD_PC_TreEm.docx` đính kèm.

Đây là đồ án môn học kéo dài 6 tuần, dành cho nhóm 3 sinh viên, chạy trên Windows 10/11 x64.

### Nguyên tắc tuyệt đối

1. Đọc toàn bộ file DOCX trước khi lập trình, bao gồm bảng, ghi chú, tiêu chí nghiệm thu và phụ lục.
2. File DOCX là nguồn yêu cầu gốc. Prompt này là bản cụ thể hóa các quyết định triển khai.
3. Triển khai đầy đủ tất cả hạng mục **BẮT BUỘC, NÊN CÓ và CÓ THÌ TỐT**.
4. Không thực hiện bất kỳ hành vi nào thuộc danh mục CẤM.
5. Không tự ý bỏ bớt tính năng để tạo MVP rồi coi như hoàn thành.
6. Không thay thế tính năng thực bằng giao diện giả lập, dữ liệu cứng hoặc endpoint giả.
7. Dữ liệu giả chỉ được dùng cho seed, bài kiểm thử và tài khoản demo.
8. Ưu tiên giải pháp đơn giản, ổn định, dễ cài đặt, dễ giải thích và phù hợp thời hạn đồ án.
9. Mọi chức năng phải có cơ chế kiểm thử và tiêu chí nghiệm thu rõ ràng.
10. Không được tự tuyên bố một chức năng đã hoạt động nếu chưa có bằng chứng kiểm thử.

### Phạm vi giai đoạn hiện tại

**Chỉ xây dựng sản phẩm và các tài liệu kỹ thuật cần thiết để sản phẩm vận hành an toàn.**

Phải làm:

- Mã nguồn hoàn chỉnh.
- Database, migrations và seed.
- Windows Service và Tray UI.
- Server API.
- Dashboard phụ huynh và giao diện trẻ.
- DNS proxy, HTTPS proxy thử nghiệm.
- Authentication, authorization và security.
- Test tự động và test tích hợp.
- Công cụ hỗ trợ đo hiệu năng và thu thập minh chứng.
- `README.md`, `PRIVACY.md`, `THREATMODEL.md`, `AI_USAGE.md`.
- Hướng dẫn cài đặt, chạy thử và gỡ cài đặt.

**Chưa làm trong giai đoạn này:**

- Báo cáo chính `BaoCao.docx`.
- Báo cáo mạng `BaoCaoKyThuatMang.pdf`.
- Video demo cuối cùng `video.mp4`.

Tuy nhiên, phải xây dựng đủ tính năng và công cụ kiểm thử để sau này có thể hoàn thành M1–M6 và quay demo D1 mà không cần sửa kiến trúc.

---

# II. RÀNG BUỘC ĐẠO ĐỨC VÀ NHỮNG NỘI DUNG CẤM

## 2.1. Triết lý sản phẩm

OpenGuard Kids là công cụ giúp cha mẹ đồng hành cùng trẻ 6–11 tuổi trong việc sử dụng máy tính.

Đây **không phải phần mềm gián điệp hoặc công cụ theo dõi bí mật**.

Tất cả thành phần phải tuân thủ NT1–NT6:

### NT1 — Trẻ biết ứng dụng đang chạy

- Tray icon hiển thị trong phiên Windows của trẻ.
- Có thông báo rõ khi ứng dụng khởi động.
- Có màn hình giải thích ứng dụng ghi nhận thông tin gì.
- Không có chế độ chạy ẩn.
- Không tìm cách che giấu service hay process.
- Windows Service phải giám sát trạng thái Tray UI.
- Nếu không thể bảo đảm giao diện minh bạch đang hoạt động trong phiên người dùng, phải dừng kiểm soát và dừng agent theo cách an toàn, thay vì tiếp tục theo dõi ngầm.
- Nếu chưa có phiên đăng nhập tương tác, service có thể chờ Tray UI được khởi tạo trước khi kích hoạt kiểm soát.

### NT2 — Tối thiểu dữ liệu

Chỉ thu thập siêu dữ liệu cần thiết:

- Tên ứng dụng.
- Tên miền.
- Thời lượng.
- Dấu thời gian.

Không thu thập, lưu trữ hoặc truyền:

- Nội dung tin nhắn.
- Nội dung email.
- Nội dung tài liệu.
- Phím gõ.
- Ảnh màn hình.
- Tiêu đề cửa sổ.
- Lịch sử URL đầy đủ.
- Nội dung trang web.
- Dữ liệu từ microphone hoặc webcam.

Khi proxy HTTPS kiểm tra đường dẫn trong môi trường thử nghiệm, đường dẫn chỉ được xử lý tạm thời trong bộ nhớ để đưa ra quyết định; không ghi lịch sử đường dẫn hoặc URL đầy đủ.

### NT3 — Trẻ có tiếng nói

Bắt buộc có:

- Nút `Xin thêm giờ`.
- Nút `Em nghĩ trang này bị chặn nhầm`.
- Trạng thái yêu cầu.
- Phản hồi của phụ huynh.
- Lịch sử các yêu cầu đã gửi.

### NT4 — Chặn phải có giải thích

Khi chặn, hiển thị:

- Đối tượng bị chặn.
- Lý do.
- Quy tắc đang áp dụng.
- Ai tạo quy tắc: phụ huynh hoặc mặc định hệ thống.
- Hướng xử lý hoặc nút gửi yêu cầu.

Không giả vờ ứng dụng bị lỗi hay Internet bị hỏng.

### NT5 — Minh bạch hai chiều

Trẻ có quyền:

- Xem báo cáo sử dụng liên quan đến mình.
- Xem lịch sử thay đổi quy tắc liên quan đến mình.
- Biết thời lượng và lịch sử giới hạn.
- Xem yêu cầu và kết quả xử lý.

Dữ liệu hiển thị phải giống nguồn dữ liệu của phụ huynh, nhưng diễn đạt bằng ngôn ngữ phù hợp trẻ tiểu học.

### NT6 — Ưu tiên an toàn

Tạo danh sách miễn chặn vĩnh viễn cho:

- Cổng thông tin trường học do phụ huynh khai báo và xác minh.
- Tài nguyên liên quan Tổng đài quốc gia bảo vệ trẻ em 111.
- Dịch vụ hỗ trợ khẩn cấp được xác định rõ.
- Các chức năng khẩn cấp của Windows.
- Những thành phần hệ thống thiết yếu để không gây nguy hiểm hoặc mất khả năng phục hồi máy.

Không can thiệp, vô hiệu hóa hoặc thay thế cơ chế gọi khẩn cấp có sẵn của hệ điều hành.

Phải phân biệt rõ miễn lọc mạng và khả năng truy cập khi Windows đang ở màn hình khóa; không được tuyên bố người dùng có thể mở trình duyệt từ màn hình khóa Windows nếu chưa hiện thực được một cơ chế hợp pháp và được kiểm thử.

## 2.2. Danh mục tuyệt đối không hiện thực

Cấm:

1. Đọc nội dung tin nhắn, email hoặc tài liệu.
2. Keylogger, screen capture hay giám sát bí mật.
3. Ẩn tiến trình, ẩn dịch vụ, rootkit.
4. Cơ chế chống gỡ cài đặt mang tính mã độc.
5. Gửi dữ liệu sử dụng của trẻ đến hệ thống phân tích, quảng cáo hoặc dịch vụ bên thứ ba.
6. Thu thập dữ liệu vượt mục đích.
7. Thử nghiệm trên trẻ thật hoặc máy người khác khi chưa có sự đồng ý hợp lệ.
8. Sử dụng website có nội dung người lớn thật làm dữ liệu kiểm thử.
9. Phá bỏ các tính năng bảo mật cốt lõi của Windows.
10. Triển khai HTTPS interception diện rộng hoặc thu thập nội dung duyệt web ngoài phạm vi thử nghiệm được ủy quyền.

Mọi thử nghiệm dùng tài khoản Windows giả lập trên máy ảo thuộc quyền kiểm soát của nhóm.

---

# III. CÔNG NGHỆ VÀ KIẾN TRÚC BẮT BUỘC

## 3.1. Công nghệ

Sử dụng:

| Thành phần | Công nghệ |
|---|---|
| Ngôn ngữ | Python 3.11+ |
| Backend | FastAPI |
| ASGI server | Uvicorn |
| ORM | SQLAlchemy 2.x |
| Database | SQLite |
| Migration | Alembic |
| Windows Service | pywin32 |
| Process monitoring | psutil + pywin32 |
| DNS proxy | Python, thư viện DNS phù hợp |
| Dashboard | Jinja2 + HTMX |
| UI styling | Bootstrap hoặc CSS nhẹ |
| Tray UI | PySide6 hoặc thư viện tương đương |
| Local IPC | Named pipe có kiểm soát quyền |
| HTTPS | TLS 1.2+ |
| Security | Argon2id, AES-GCM, HMAC |
| Testing | pytest, pytest-asyncio, HTTPX |
| Local cache | SQLite |

Không thay FastAPI, SQLite hoặc Windows Service bằng công nghệ khác chỉ để dễ lập trình.

Frontend phải tương thích trình duyệt điện thoại.

## 3.2. Kiến trúc tổng thể

Hệ thống có ba thành phần chính:

### A. OGK-Agent

Cài trên Windows 10/11 x64.

Gồm:

**Windows Service (LocalSystem)**

- Policy enforcer.
- Screen-time counter.
- Application controller.
- DNS proxy.
- HTTPS proxy module thử nghiệm.
- Local cache.
- Event queue.
- Command receiver.
- Clock integrity monitor.
- Network connectivity monitor.

**Tray UI (quyền người dùng)**

- Hiện thời gian còn lại.
- Hiện trạng thái agent.
- Hiện cảnh báo.
- Gửi yêu cầu.
- Hiện thông báo chặn.
- Xem dữ liệu minh bạch.
- Hiện phản hồi từ phụ huynh.

Service không trực tiếp hiển thị cửa sổ trong Session 0.

Service gửi yêu cầu giao diện cho Tray UI qua IPC đã xác thực.

Nếu cần khóa phiên Windows, service gửi lệnh cho thành phần trong phiên tương tác phù hợp để thực hiện. Không giả định rằng gọi `LockWorkStation` từ Session 0 sẽ khóa đúng phiên người dùng.

### B. OGK-Server

FastAPI cung cấp:

- Authentication.
- Enrollment.
- Quản lý gia đình và trẻ.
- Thiết bị.
- Policy.
- Quota ledger.
- Offline budget.
- Heartbeat.
- Commands.
- WebSocket.
- Events.
- Reports.
- Requests.
- Tasks.
- Audit.
- Data deletion.

SQLite bật WAL.

Các thao tác cập nhật quota phải thực hiện trong transaction an toàn, không chỉ dựa trên đọc rồi ghi thông thường.

### C. Dashboard

Gồm:

- Dashboard phụ huynh.
- Dashboard quản trị giới hạn.
- Giao diện child-view.
- Các màn hình minh bạch.
- Hệ thống xem báo cáo và audit.

Không xây thêm các microservice không cần thiết.

---

# IV. CẤU TRÚC THƯ MỤC DỰ ÁN

Tạo cấu trúc tối thiểu:

```text
OpenGuardKids/
├── agent/
│   ├── service/
│   ├── tray/
│   ├── core/
│   ├── enforcement/
│   ├── dns/
│   ├── https_proxy/
│   ├── ipc/
│   ├── storage/
│   ├── security/
│   ├── installer/
│   ├── requirements.txt
│   └── README.md
├── server/
│   ├── app/
│   │   ├── api/
│   │   ├── auth/
│   │   ├── models/
│   │   ├── schemas/
│   │   ├── services/
│   │   ├── repositories/
│   │   ├── security/
│   │   ├── websocket/
│   │   └── main.py
│   ├── migrations/
│   ├── seed/
│   └── requirements.txt
├── dashboard/
│   ├── templates/
│   ├── static/
│   └── components/
├── tests/
│   ├── unit/
│   ├── integration/
│   ├── windows_e2e/
│   ├── security/
│   ├── network/
│   ├── fixtures/
│   └── performance/
├── scripts/
│   ├── setup/
│   ├── diagnostics/
│   ├── collect_evidence/
│   └── cleanup/
├── docs/
│   ├── PRIVACY.md
│   ├── THREATMODEL.md
│   ├── AI_USAGE.md
│   ├── ARCHITECTURE.md
│   ├── API.md
│   ├── POLICY_PROTOCOL.md
│   ├── TEST_PLAN.md
│   └── DECISIONS.md
├── demo/
│   ├── fixtures/
│   └── demo_checklist.md
├── .env.example
├── .gitignore
├── README.md
└── pyproject.toml
```

Có thể bổ sung thư mục nếu có lý do kỹ thuật.

Không tạo báo cáo Word, PDF hoặc video cuối cùng ở giai đoạn này.

---

# V. QUẢN LÝ HỒ SƠ TRẺ VÀ THIẾT BỊ

## 5.1. Quan hệ dữ liệu

Hỗ trợ:

`1 parent : N children : M devices`

Một phụ huynh có nhiều hồ sơ trẻ.

Mỗi trẻ có thể sở hữu nhiều thiết bị.

**Quota, lịch và giờ thưởng thuộc hồ sơ trẻ, không thuộc riêng một máy.**

Ví dụ:

- Trẻ A có quota 90 phút/ngày.
- Laptop A1 và PC A2 cùng thuộc trẻ A.
- Hai máy sử dụng đồng thời 10 phút.
- Tổng thời gian tiêu thụ là 20 phút.
- Quota còn lại giảm 20 phút.

Hiển thị quy tắc này trên dashboard phụ huynh và màn hình giải thích cho trẻ.

## 5.2. Các thuộc tính hồ sơ

Mỗi hồ sơ trẻ có:

- ID.
- Tên hiển thị hoặc biệt danh.
- Nhóm tuổi.
- Múi giờ.
- Quota ngày thường.
- Quota cuối tuần.
- Lịch tuần.
- Ngân sách nhóm ứng dụng.
- Danh sách thiết bị.
- Quy tắc ứng dụng.
- Quy tắc website.
- Nhiệm vụ và giờ thưởng.

Chỉ lưu thông tin thực sự cần thiết. Không yêu cầu ngày sinh, địa chỉ hoặc thông tin định danh của trẻ nếu không cần.

Múi giờ mặc định:

`Asia/Ho_Chi_Minh`

Mọi timestamp lưu theo UTC; chuyển sang giờ hồ sơ khi tính báo cáo và lịch.

---

# VI. F1 — QUẢN LÝ THỜI GIAN SỬ DỤNG

## 6.1. Quota ngày thường và cuối tuần

Phụ huynh cấu hình:

- Monday–Friday quota.
- Saturday–Sunday quota.
- Cho phép không giới hạn khi cần.
- Hiển thị thời gian còn lại.
- Hiển thị thời gian đã sử dụng.
- Hiển thị phần giờ thưởng.

Server là nguồn dữ liệu chuẩn về ngân sách.

Không để mỗi agent tự tạo quota đầy đủ khi có nhiều thiết bị.

## 6.2. Định nghĩa sử dụng thực tế

Chỉ tính thời gian khi:

1. Phiên Windows của trẻ đã đăng nhập và mở khóa.
2. Máy không ngủ hoặc hibernate.
3. Agent đang ở trạng thái đếm.
4. Người dùng chưa vượt quá 5 phút liên tục không thao tác.
5. Không ở trạng thái tạm dừng tính quota theo chính sách.

Quy tắc idle:

- Từ 0 đến 300 giây không thao tác: vẫn tính thời gian.
- Sau 300 giây: dừng tính.
- Khi có thao tác mới: tiếp tục tính từ lúc thao tác.
- Không truy thu hoặc hoàn trả 300 giây đầu.
- Khi Windows khóa: dừng ngay.
- Khi sleep/hibernate: không tính khoảng thời gian ngủ.
- Khi resume: kiểm tra trạng thái khóa và thao tác trước khi tính lại.

Sử dụng API Windows phù hợp để đọc thời gian thao tác gần nhất, trạng thái session và sự kiện sleep/resume.

Sử dụng đồng hồ monotonic hoặc bộ đếm thời gian hệ thống phù hợp. Không lấy hiệu hai giá trị wall-clock để tính thời lượng.

Sai số mục tiêu:

**≤ ±30 giây trên mỗi giờ so với đo độc lập.**

## 6.3. Quota 3 phút và ân hạn

Quyết định mặc định:

**Quota 3 phút là hard deadline 180 giây.**

Khoảng 60 giây cuối là cửa sổ cảnh báo để trẻ lưu bài.

Luồng:

- 00:00: bắt đầu.
- 02:00: thông báo còn 1 phút.
- 02:00–03:00: hiển thị thời gian lưu bài.
- 03:00: hết hạn.
- Tiến hành khóa phiên đúng deadline.

Hỗ trợ đầy đủ cảnh báo 10, 5, 1 phút với quota dài hơn.

Ví dụ quota 20 phút:

- 10:00 còn 10 phút.
- 15:00 còn 5 phút.
- 19:00 còn 1 phút.
- 20:00 khóa.

Xây cơ chế ân hạn bằng cấu hình để có thể kiểm tra chế độ cộng 60 giây sau quota nếu sau này được giảng viên xác nhận. Không âm thầm thay đổi ý nghĩa quota.

Phải phân biệt trong mã:

- `quota_limit`
- `warning_thresholds`
- `grace_duration`
- `grace_mode`
- `hard_lock_deadline`

Không tính lặp cảnh báo nếu agent khởi động lại hoặc heartbeat gửi trùng.

## 6.4. Lịch tuần 7×48

Mỗi ngày chia thành 48 slot, mỗi slot 30 phút.

Trên dashboard có ma trận dễ thao tác:

- Cho phép.
- Không cho phép.
- Sao chép lịch sang ngày khác.
- Chọn nhanh giờ học, giờ nghỉ và cuối tuần.

Khi ngoài lịch:

- Phải khóa trong vòng 5 giây.
- Áp dụng ngay kể cả khi trẻ đang trong khoảng cảnh báo hoặc ân hạn.
- Không được cộng 60 giây ân hạn cho việc hết khung giờ.

Cho phép phụ huynh điều chỉnh lịch từ xa.

## 6.5. Reset quota

Reset lúc 00:00 theo múi giờ hồ sơ.

Nếu phiên đi qua nửa đêm:

- Tách lượng sử dụng trước và sau 00:00.
- Ghi nhận đúng từng ngày.
- Không tính hai lần.
- Không tự cấp quota ngày mới nếu agent không có nguồn thời gian đủ tin cậy.

Đối với thiết bị offline sau reboot mà không thể xác minh ngày mới, giữ trạng thái bảo thủ, không tự cấp lại quota vô hạn.

Ghi rõ hạn chế đồng hồ hệ thống trong tài liệu kỹ thuật.

## 6.6. Quota chung nhiều thiết bị

Thiết kế server quota ledger gồm:

- Daily entitlement.
- Reward entitlement.
- Online reservation.
- Offline reservation.
- Consumed usage.
- Available balance.

Sử dụng cơ chế cấp ngân sách có giữ chỗ.

Agent online nhận ngân sách sử dụng theo từng lease ngắn, gợi ý 10–15 giây.

Server cấp lease bằng transaction nguyên tử.

Mọi lease có:

- Lease ID.
- Device ID.
- Child ID.
- Reserved seconds.
- Consumed seconds.
- Expiry.
- State.

Không cấp tổng các lease vượt số dư khả dụng.

Không giải phóng ngân sách đã giữ chỗ khi chưa chứng minh được thiết bị không còn quyền sử dụng khoản đó.

Mục tiêu: hai thiết bị đồng thời không tiêu vượt số dư đã cấp.

Khi ngân sách thực sự cạn, agent phải khóa hoặc áp dụng ngoại lệ đang được phụ huynh cho phép.

## 6.7. Ngân sách offline

Trong thời hạn chính sách còn hiệu lực:

- Mỗi thiết bị chỉ được sử dụng phần ngân sách offline đã được cấp và giữ chỗ riêng.
- Không cấp toàn bộ quota ngày cho từng thiết bị.
- Không tự tái cấp khoản offline khi khởi động lại.
- Không tái sử dụng khoản đã tiêu thụ.
- Không chuyển ngân sách không dùng hết sang ngày khác nếu chính sách không quy định.

Ví dụ:

- Tổng quota khả dụng: 60 phút.
- Thiết bị A được giữ chỗ 20 phút offline.
- Thiết bị B được giữ chỗ 10 phút offline.
- Server còn 30 phút chưa cấp.

Nếu A đã tiêu hết 20 phút offline, A không được tiếp tục tiêu khoản chưa cấp chỉ vì server còn số dư.

Nếu ngân sách offline hết mà chưa có mạng:

- Hiển thị lý do.
- Khóa theo chính sách hiện hành.
- Cho biết cần kết nối để cập nhật ngân sách.
- Vẫn áp dụng chính sách hết hạn 72 giờ.

Khi kết nối lại:

- Đồng bộ số dư đã tiêu.
- Đối soát lease.
- Loại bỏ trùng lặp.
- Phát hành ngân sách mới khi hợp lệ.

Có kiểm thử mô phỏng hai máy cùng offline.

## 6.8. Quota theo nhóm ứng dụng

Xây ít nhất hai nhóm:

- Học tập.
- Trò chơi.

Hỗ trợ sáu danh mục website nhưng không nhầm danh mục website với nhóm ứng dụng.

Chính sách ví dụ:

- Quota chung: 90 phút.
- Quota trò chơi: 30 phút.
- Ứng dụng học tập được miễn quota nhóm trò chơi.

Quy tắc:

- Nếu dùng trò chơi 10 phút, giảm quota chung và quota trò chơi mỗi loại 10 phút.
- Nếu dùng ứng dụng học tập 10 phút, giảm quota chung 10 phút nhưng không giảm quota trò chơi.
- Nếu quota trò chơi hết, chỉ chặn nhóm trò chơi.
- Nếu quota chung hết, khóa phiên theo chính sách chung.

Không tuyên bố “học tập không giới hạn” đồng nghĩa miễn quota chung nếu phụ huynh không cấu hình như vậy.

Thời lượng theo nhóm phải xác định bằng ứng dụng đang foreground, không cộng tất cả tiến trình chạy nền.

## 6.9. Thưởng giờ theo nhiệm vụ

Phụ huynh tạo nhiệm vụ gồm:

- Tên nhiệm vụ.
- Mô tả.
- Số phút thưởng.
- Hạn hoàn thành.
- Trạng thái.

Trẻ đánh dấu hoàn thành và gửi yêu cầu duyệt.

Phụ huynh phê duyệt.

Ví dụ thưởng 15 phút.

Quy tắc:

- Chỉ thưởng một lần.
- Gắn transaction duy nhất.
- Cộng vào quota ngày duyệt.
- Không nhân đôi khi nhấn duyệt hai lần.
- Không tự động chuyển giờ thưởng sang ngày kế tiếp.
- Không tự ý vượt ngoài lịch, trừ khi phụ huynh cấp một override lịch riêng.

Có nhật ký và thông báo cho trẻ.

## 6.10. Nhắc nghỉ mắt 20-20-20

Sau mỗi 20 phút sử dụng thực:

Hiển thị thông báo thân thiện:

“Em hãy nghỉ mắt một chút nhé! Nhìn một vật ở xa khoảng 6 mét trong 20 giây.”

- Không tự động khóa Windows.
- Không tính thời gian idle hoặc sleep.
- Khi đủ 20 phút sử dụng tích lũy, nhắc một lần.
- Sau khi nhắc, bắt đầu chu kỳ 20 phút tiếp theo.
- Không phát thông báo khi Windows đang khóa.
- Nếu vừa đạt mốc khi khóa, thông báo sau khi trở lại phiên hoạt động.

---

# VII. F2 — QUẢN LÝ ỨNG DỤNG

## 7.1. Phát hiện tiến trình

Theo dõi ứng dụng bằng:

- Process name.
- Executable path nội bộ, chỉ dùng tức thời để xác định file.
- SHA-256 của executable.

Không ghi executable path vào sự kiện hoạt động của trẻ.

Có bộ nhớ đệm hash theo định danh file, kích thước và thời điểm thay đổi để tránh hash lại liên tục.

## 7.2. Matching rules

Ưu tiên:

1. Danh sách an toàn hệ thống.
2. SHA-256 khớp quy tắc cụ thể.
3. Tên tiến trình khớp quy tắc.
4. Quy tắc nhóm ứng dụng.
5. Chính sách mặc định.

Cấu hình allowlist và blocklist.

Bắt buộc nhận diện được tệp thực thi sau khi đổi tên.

Bài thử:

- Tạo bản sao Notepad trong VM.
- Tính SHA-256.
- Tạo rule dựa trên SHA-256.
- Đổi tên file thành `game.exe`.
- Thử chạy.
- Xác minh nhận diện theo hash.

## 7.3. Chặn tiến trình

Khi tiến trình vi phạm:

- Kiểm tra quy tắc và ngoại lệ.
- Kết thúc tiến trình trong phạm vi người dùng được quản lý bằng API hợp lệ.
- Không kill tiến trình hệ thống quan trọng.
- Gửi thông báo cho Tray UI.

Ví dụ:

“Ứng dụng này hiện chưa được phép sử dụng. Quy tắc do bố/mẹ thiết lập. Em có thể xin thêm thời gian.”

Có xử lý trường hợp process không đủ quyền truy cập, đã thoát hoặc hash không đọc được.

Không tự ý nâng quyền bằng kỹ thuật không hợp lệ.

---

# VIII. F2 — DNS PROXY VÀ LỌC WEBSITE

## 8.1. DNS proxy

Bắt buộc chạy tại:

`127.0.0.1:53`

Hỗ trợ UDP và TCP DNS.

Windows được cấu hình phân giải qua DNS proxy của agent.

Không thay đổi DNS vĩnh viễn nếu chưa lưu cấu hình gốc.

Proxy phải:

- Đọc truy vấn.
- Chuẩn hóa tên miền.
- Kiểm tra whitelist vĩnh viễn.
- Kiểm tra rule.
- Kiểm tra danh mục.
- Trả phản hồi hoặc chuyển tiếp truy vấn hợp lệ.
- Hỗ trợ cache DNS.
- Có timeout.
- Có kiểm soát lỗi.
- Có cơ chế khôi phục DNS gốc khi gỡ cài đặt.

Đối với tên miền bị chặn, có thể trả NXDOMAIN theo chính sách.

Sử dụng DNS resolver do nhóm quản lý hoặc cấu hình được kiểm soát trong môi trường lab; không gửi nhật ký hoạt động của trẻ tới bên thứ ba.

Nếu DNS forwarding ra Internet là cần thiết, phải phân biệt rõ lưu lượng DNS thông thường với việc xuất dữ liệu giám sát của ứng dụng.

## 8.2. Chặn tên miền con

Ví dụ rule chặn:

`example.com`

Phải chặn:

- `example.com`
- `www.example.com`
- `abc.example.com`
- `sub.abc.example.com`

Không chặn nhầm:

- `notexample.com`
- `example.com.other-domain.test`

Sử dụng matching dựa trên ranh giới nhãn tên miền.

## 8.3. Phân loại sáu nhóm

Bắt buộc gồm:

1. Giáo dục.
2. Giải trí.
3. Mạng xã hội.
4. Trò chơi.
5. Không phù hợp lứa tuổi.
6. Chưa phân loại.

Tạo dữ liệu phân loại ít nhất **200 mục**, chỉ dùng domain an toàn và domain mô phỏng trung tính.

Mỗi mục có:

- Domain.
- Category.
- Source hoặc cơ sở phân loại.
- Trạng thái xác minh.
- Thời điểm cập nhật.
- Ghi chú nội bộ nếu cần.

Không biến những trường metadata của bảng phân loại thành sự kiện duyệt web của trẻ.

Chính sách mặc định cho 6–11 tuổi:

| Nhóm | Mặc định |
|---|---|
| Giáo dục | Cho phép |
| Giải trí phù hợp tuổi | Cho phép theo lịch/quota |
| Mạng xã hội | Chặn |
| Trò chơi | Cho phép nếu còn ngân sách trò chơi |
| Không phù hợp tuổi | Chặn |
| Chưa phân loại | Yêu cầu đánh giá hoặc áp quy tắc thận trọng có giải thích |

Whitelist trường học và nguồn hỗ trợ khẩn cấp có ưu tiên cao nhất.

## 8.4. Bộ kiểm thử 50 domain

Phụ lục đề xuất tổng cộng 60 mục.

Chốt bộ kiểm thử chính 50 mục gồm:

- 20 giáo dục.
- 10 giải trí phù hợp tuổi.
- 8 mạng xã hội.
- 7 trò chơi.
- 5 domain mô phỏng cần chặn.

10 mục bổ sung:

- 5 endpoint DoH.
- 5 domain mô phỏng cần chặn còn lại.

Tổng: 60.

Tất cả đều an toàn hoặc thuộc miền thử nghiệm do nhóm quản lý.

20 domain giáo dục nằm trong bộ 50 chính.

Kiểm thử chính phải:

- Có expected decision riêng cho từng domain và trạng thái chính sách.
- Đạt ít nhất 95% kết quả đúng trên 50 ca.
- Không có dương tính giả ở 20 domain giáo dục.
- Công bố thêm kết quả allow/block riêng để tránh che giấu lỗi bằng tỷ lệ tổng.
- Không tính trường hợp chưa thực thi là pass.

Các bài thử DoH và domain bổ sung được đánh giá riêng.

Không dùng trang có nội dung người lớn thật dưới bất kỳ hình thức nào.

## 8.5. Thông báo chặn domain

Khi DNS proxy chặn:

- Gửi IPC message đến Tray UI.
- Hiện domain ở mức cho phép bởi lược đồ dữ liệu.
- Hiện lý do chặn.
- Hiện người đặt luật.
- Có nút báo chặn nhầm.

Ví dụ:

“Trang này thuộc nhóm mạng xã hội và đang được giới hạn theo quy tắc của bố/mẹ.”

Không tuyên bố có trang chặn trong browser nếu DNS NXDOMAIN không thể tạo trang đó.

---

# IX. SAFESEARCH, DoH VÀ BẢO VỆ DNS

## 9.1. SafeSearch

Hiện thực cưỡng chế SafeSearch qua DNS cho các dịch vụ có hỗ trợ chính thức.

Ví dụ:

- Google SafeSearch.
- Bing Strict SafeSearch.
- Chế độ hạn chế YouTube nếu tương thích.

Thiết kế ánh xạ DNS đúng theo cơ chế từng nhà cung cấp.

Kiểm thử:

- `nslookup`.
- Trình duyệt.
- Kết quả khi DNS cache đã có dữ liệu.
- Kết quả sau khi xóa cache.

Không tuyên bố mọi công cụ tìm kiếm đều hỗ trợ cưỡng chế DNS.

## 9.2. Đối phó DoH

Triển khai:

- Danh sách endpoint DoH phổ biến.
- Quy tắc DNS chặn endpoint theo cấu hình.
- Canary domain với phản hồi NXDOMAIN.
- Phát hiện trường hợp DNS không đi qua proxy trong phạm vi quan sát được.
- Hướng dẫn và script cấu hình chính sách Chrome/Edge trên VM thử nghiệm.

Kiểm tra trình duyệt khi bật DoH.

Phải ghi rõ giới hạn đối với:

- DoH tùy chỉnh.
- Resolver riêng.
- VPN.
- Trình duyệt không tuân thủ chính sách hệ thống.

Không cài đặt driver mạng không an toàn hoặc cố phá giao thức TLS.

## 9.3. Đổi DNS thủ công

Triển khai biện pháp phù hợp môi trường Windows:

- Tài khoản trẻ là Standard User.
- Thao tác cấu hình DNS thực hiện bởi installer có quyền administrator.
- Giới hạn khả năng sửa DNS của tài khoản trẻ trong phạm vi thiết lập Windows hợp pháp.
- Có thể bổ sung quy tắc Windows Firewall cần thiết trong VM để kiểm soát DNS port 53.

Bài thử:

1. Trẻ dùng Standard User.
2. Thử đổi DNS thành `8.8.8.8`.
3. Xác minh đổi DNS bị từ chối hoặc truy vấn vẫn chịu quy tắc.
4. Kiểm tra khôi phục cấu hình mạng sau uninstall.
5. Ghi lại các trường hợp còn bypass được.

Không khẳng định có thể ngăn tuyệt đối tài khoản Administrator hoặc người sở hữu quyền boot vật lý.

---

# X. HTTPS PROXY LỌC THEO ĐƯỜNG DẪN

Đây là tính năng điểm thưởng được lựa chọn thay cho WFP.

## 10.1. Giới hạn triển khai

Xây HTTPS proxy cho môi trường lab với **một domain HTTPS do nhóm kiểm soát**.

Có hai đường dẫn:

- `/allowed`
- `/blocked`

Kỳ vọng:

- `/allowed`: truy cập thành công.
- `/blocked`: hiển thị trang thông báo giải thích.

Không triển khai giải mã hàng loạt lưu lượng HTTPS của các trang bên ngoài.

## 10.2. Cách vận hành

- Browser trong VM được cấu hình sử dụng proxy.
- Chỉ cho phép giải mã domain thử nghiệm được cấu hình rõ ràng.
- Chứng chỉ CA thử nghiệm được tạo và cài đặt có chủ đích trên VM.
- Không phát tán private key.
- Có hướng dẫn gỡ CA thử nghiệm.
- Các domain ngoài phạm vi không được giải mã; nếu chuyển tiếp thì phải bảo toàn tính riêng tư.
- Không lưu request body, cookie, Authorization header hoặc URL đầy đủ.
- Rule theo đường dẫn được áp dụng trong bộ nhớ.
- Khi lưu sự kiện, `subject` vẫn chỉ là tên miền theo lược đồ bắt buộc.

## 10.3. Trang chặn

Hiển thị:

- Tên domain.
- Thông báo thân thiện.
- Lý do.
- Người tạo rule.
- Hướng gửi yêu cầu.

Không hiển thị hoặc lưu các thành phần URL nhạy cảm.

## 10.4. Kiểm thử

- Đường dẫn được phép.
- Đường dẫn bị chặn.
- Kết nối HTTPS hợp lệ.
- Chứng chỉ không hợp lệ.
- Proxy bị ngắt.
- Khôi phục cấu hình proxy.
- Kiểm tra không có dữ liệu nhạy cảm trong event/log.

Đảm bảo proxy hoạt động thật, không chỉ minh họa bằng trang HTML giả.

---

# XI. CHÍNH SÁCH, POLICY VERSION VÀ GIAO THỨC

## 11.1. Mô hình policy

Mỗi policy có:

- Policy ID.
- Child ID.
- Version.
- Effective time.
- Expiry information.
- Timezone.
- Weekday quota.
- Weekend quota.
- Schedule.
- Application rules.
- Domain rules.
- Group budgets.
- SafeSearch settings.
- Warning/grace settings.
- Offline budget references.
- Permanent exceptions.
- Integrity signature.

Đặc tả JSON rõ ràng và có schema validation.

Policy phải có version tăng đơn điệu theo từng hồ sơ trẻ.

## 11.2. Xác minh tính toàn vẹn

Sử dụng HMAC-SHA256 hoặc chữ ký số.

Ưu tiên khóa ký riêng an toàn theo thiết kế device/policy; không chia sẻ khóa gốc toàn hệ thống cho agent.

- Payload được serialize theo JSON canonical.
- Server ký.
- Agent xác minh.
- Agent từ chối policy bị sửa.
- Agent từ chối rollback version.
- Agent không bỏ qua kiểm tra signature khi offline.
- Khóa cục bộ được bảo vệ bằng DPAPI và ACL.
- Có phương án xoay khóa phù hợp.

## 11.3. Heartbeat

Chu kỳ bắt buộc:

**60 giây.**

Heartbeat truyền:

- Device ID.
- Current policy version.
- Trạng thái agent.
- Thời gian đã dùng cần đối soát.
- Thông tin các lease.
- Trạng thái đồng bộ.
- Idempotency hoặc sequence information.

Server trả:

- Server time.
- Latest policy version.
- Pending commands.
- Đồng bộ lease/budget.
- Các chỉ thị cần thiết.

Nếu có version mới, agent tải policy qua endpoint tương ứng.

## 11.4. Áp dụng policy trong 60 giây

Từ thời điểm phụ huynh nhấn lưu:

- Server validate.
- Commit transaction.
- Tăng version.
- Phát tín hiệu qua WebSocket.
- Agent fetch policy.
- Xác minh signature.
- Áp dụng policy.
- Gửi acknowledgment.

Nếu WebSocket không hoạt động, agent sử dụng cơ chế kiểm tra phiên bản dự phòng đủ nhanh để đáp ứng giới hạn 60 giây khi mạng/server còn hoạt động.

Không chỉ phụ thuộc một heartbeat đúng 60 giây nếu network latency khiến kết quả vượt SLA.

---

# XII. GHÉP ĐÔI THIẾT BỊ

## 12.1. Luồng ghép đôi

Phụ huynh:

1. Đăng nhập dashboard.
2. Chọn hồ sơ trẻ.
3. Nhấn thêm thiết bị.
4. Nhận mã 8 ký tự.

Mã:

- Random bằng CSPRNG.
- Hết hạn sau 10 phút.
- Dùng một lần.
- Gắn với phụ huynh và trẻ cụ thể.
- Giới hạn số lần thử.
- Không tái sử dụng sau khi thành công.

Agent:

1. Nhập mã ghép.
2. Tạo định danh cài đặt cục bộ.
3. Tạo fingerprint tối thiểu, có băm, không thu thập hardware serial không cần thiết.
4. Gửi yêu cầu qua HTTPS.
5. Nhận device_id và credential.

Server lưu:

- Device ID.
- Child ID.
- Owner binding.
- Trạng thái.
- Fingerprint hash.
- Token state.
- Enrollment timestamp.

## 12.2. Token thiết bị

- Access token hết hạn sau 15 phút.
- Refresh token dài hạn.
- Refresh rotation.
- Token gắn với device_id.
- Có revoke list.
- Token bị thu hồi sau khi gỡ hoặc thu hồi thiết bị.
- Không lưu plaintext token trên server.
- Lưu credential cục bộ bằng cơ chế bảo vệ thích hợp.

Phải kiểm thử replay, revoke và token hết hạn.

---

# XIII. LỆNH KHẨN VÀ WEBSOCKET

## 13.1. Các lệnh

Hỗ trợ:

- `lock_now`
- `unlock`
- `add_15_minutes`

Độ trễ mục tiêu:

**Dưới 5 giây khi agent đang online và kết nối WebSocket hoạt động.**

Mỗi command có:

- Command ID.
- Target device/child.
- Type.
- Created time.
- Expiry.
- Status.
- Result.
- Applied timestamp.

Trạng thái:

- Pending.
- Delivered.
- Applied.
- Failed.
- Expired.

Agent phải chống xử lý lệnh lặp.

## 13.2. Khóa ngay

- Ưu tiên cao nhất trong các lệnh thông thường.
- Khóa phiên Windows.
- Không đổi mật khẩu Windows.
- Không can thiệp Credential Provider.
- Không vô hiệu hóa các tính năng emergency của hệ điều hành.
- Khi trẻ đăng nhập lại trong khi điều kiện khóa còn tồn tại, agent thực thi lại giới hạn.

## 13.3. Mở khóa

Lệnh `unlock` có nghĩa:

**Tạm gỡ giới hạn do OpenGuard Kids áp dụng để trẻ có thể mở lại phiên bằng thông tin đăng nhập Windows bình thường.**

Không có nghĩa xóa mật khẩu hoặc mở khóa màn hình Windows từ xa.

Mặc định cấp override 15 phút, trừ khi phụ huynh chỉ định thời hạn khác.

Khi override hết hạn, áp lại chính sách hiện hành.

## 13.4. Cộng 15 phút

- Cộng đúng một lần.
- Gắn với hồ sơ trẻ.
- Đồng bộ quota giữa thiết bị.
- Không tự động vượt qua lịch nếu không có override lịch riêng.
- Hiển thị thông báo cho trẻ.

---

# XIV. YÊU CẦU CỦA TRẺ

## 14.1. Xin thêm giờ

Gửi yêu cầu từ Tray UI trước khi hoặc sau khi có cảnh báo khóa nếu phiên còn tương tác được.

Một yêu cầu có:

- Request ID.
- Child ID.
- Type.
- Requested minutes.
- Reason do trẻ chọn hoặc nhập ngắn.
- Status.
- Created time.
- Parent response.
- Resolved time.

Trạng thái:

- Pending.
- Approved.
- Rejected.
- Cancelled.
- Expired.

Chỉ phụ huynh có quyền sở hữu mới được duyệt.

Phản hồi được đẩy tới trẻ qua Tray UI và lưu để xem lại.

## 14.2. Báo chặn nhầm

Trẻ chọn:

`Em nghĩ trang này bị chặn nhầm`

Có thể gửi:

- Domain.
- Lý do ngắn.
- Thời điểm.
- Rule liên quan.

Không gửi URL đầy đủ hoặc nội dung trang.

Phụ huynh:

- Xem yêu cầu.
- Cho phép.
- Từ chối.
- Giải thích quyết định.

## 14.3. Khi Windows đã khóa

Không khẳng định Tray UI có thể mở trên màn hình đăng nhập Windows.

Mặc định:

- Trẻ được khuyến khích gửi yêu cầu trước thời điểm khóa.
- Yêu cầu đang chờ vẫn được phụ huynh xử lý.
- Agent có thể nhận lệnh mở khóa khi Windows đang khóa.
- Sau khi được cấp quyền, trẻ mở Windows bằng credential hợp lệ và xem phản hồi.

Không xây cơ chế thu thập mật khẩu Windows hoặc thay thế màn hình đăng nhập.

---

# XV. CHÍNH SÁCH HẾT HẠN: N = 3, FAIL-OPEN

## 15.1. Quyết định

**N = 3 ngày = 72 giờ.**

**Chính sách hết hạn: fail-open.**

Thời điểm xác nhận gần nhất được tính từ phản hồi server đã xác thực hợp lệ.

Phản hồi không hợp lệ, token giả hoặc kết nối mạng không xác thực thành công không được gia hạn thời hạn.

## 15.2. Khi chưa hết 72 giờ

Agent:

- Sử dụng policy cache hợp lệ.
- Tiếp tục đếm quota từ lease có sẵn.
- Áp rule đã ký.
- Đệm sự kiện.
- Thông báo trạng thái offline.

## 15.3. Sau 72 giờ không có xác nhận hợp lệ

Agent chuyển sang fail-open:

- Dừng khóa bởi quota.
- Dừng chặn app.
- Dừng chặn website.
- Không cưỡng chế DNS filter.
- Giữ khả năng khôi phục kết nối.
- Hiển thị thông báo minh bạch.

Ví dụ:

“Ứng dụng chưa kết nối được với bố/mẹ trong 3 ngày nên tạm dừng giới hạn. Em vẫn có thể sử dụng máy bình thường.”

Không tiếp tục thu thập lịch sử app/domain trong thời gian fail-open.

Chỉ giữ thông tin kỹ thuật tối thiểu để phục hồi và audit trạng thái.

## 15.4. Khi kết nối lại

- Xác thực server.
- Kiểm tra token.
- Đồng bộ policy mới.
- Đối soát ngân sách trước fail-open.
- Không truy thu thời gian sử dụng trong khoảng fail-open.
- Khôi phục enforcement chỉ khi Tray UI minh bạch đang hoạt động.
- Thông báo trước khi khôi phục giới hạn khi có thể.
- Nếu đang ngoài lịch sau khi policy có hiệu lực, thực thi khóa theo giới hạn thời gian của lịch.

## 15.5. Reboot offline và giới hạn đồng hồ

Phải xử lý rõ trường hợp máy khởi động lại offline:

- Lưu mốc thời gian server đã xác thực.
- Lưu monotonic elapsed đã được xác minh.
- Lưu lượng quota đã tiêu.
- Không cho chỉnh đồng hồ hoặc reboot tạo quota mới.
- Không giả định monotonic clock tiếp tục qua reboot.

Nếu không thể xác định chính xác 72 giờ đã trôi qua khi máy tắt và đồng hồ không đáng tin cậy, phải ghi rõ giới hạn đó.

Ưu tiên hành vi an toàn, không khóa vô thời hạn vì thiếu nguồn thời gian tin cậy; không tự tuyên bố đã bảo đảm tuyệt đối 72 giờ offline qua mọi tình huống reboot và thay đổi RTC.

---

# XVI. CHỐNG CHỈNH ĐỒNG HỒ

Sử dụng:

- Monotonic clock.
- Server UTC time.
- Last trusted time anchor.
- Persistent state.
- Boot identifier hoặc cơ chế nhận biết reboot.
- Clock drift detection.

Ngưỡng cảnh báo đề xuất:

**Lệch quá 120 giây so với mốc thời gian tin cậy.**

Khi phát hiện:

- Ghi vào security audit riêng.
- Không tăng quota.
- Không reset ngày dựa vào đồng hồ bị lùi.
- Tiếp tục tính thời gian đã dùng theo nguồn đơn điệu.
- Đồng bộ lại từ server khi có mạng.

Bài thử:

1. Cấp quota 30 phút.
2. Sử dụng 5 phút.
3. Lùi đồng hồ Windows 3 giờ.
4. Kiểm tra số dư không tăng.
5. Kiểm tra audit có dấu hiệu clock tampering.
6. Khởi động lại.
7. Kiểm tra không tạo lại ngân sách đã tiêu.

Không đưa `clock_tamper` vào enum sự kiện F3 vì đề bài giới hạn enum.

---

# XVII. THỨ TỰ ƯU TIÊN CHÍNH SÁCH

Định nghĩa bộ máy policy bằng quy tắc nhất quán.

Thứ tự ưu tiên:

1. An toàn hệ điều hành và ngoại lệ khẩn cấp.
2. Quy tắc minh bạch và chống lạm dụng.
3. Lệnh khóa ngay đang có hiệu lực.
4. Fail-open do hết hạn chính sách.
5. Parent pause 2 giờ.
6. Parent unlock override.
7. Giới hạn lịch tuần.
8. Giới hạn quota chung.
9. Giới hạn nhóm ứng dụng.
10. App/domain rules.
11. Chính sách mặc định.

Lưu ý các ngoại lệ an toàn và trạng thái minh bạch không được bị vô hiệu hóa bởi cơ chế khóa thông thường.

Phải kiểm thử:

- Còn quota nhưng ngoài lịch.
- Hết quota nhưng còn lịch.
- Có thêm giờ nhưng hết quota trò chơi.
- Đang ân hạn và lịch kết thúc.
- Parent pause đang chạy rồi nhận `lock_now`.
- Unlock override hết hạn.
- Chính sách fail-open.
- Quota mới sau nửa đêm.
- Hai thiết bị có các policy version khác nhau.

Khi nhiều lý do khóa cùng tồn tại, hiển thị lý do ưu tiên chính và có thể giải thích những điều kiện khác trong phần chi tiết.

---

# XVIII. TẠM NGHỈ 2 GIỜ CHO PHỤ HUYNH

Phụ huynh có nút:

`Tạm dừng giới hạn trong 2 giờ`

Có thể hủy trước hạn.

Trong lúc pause:

- Không trừ quota.
- Không áp khóa thông thường theo quota/lịch/app/domain.
- Không ghi chi tiết hoạt động sử dụng trong thời gian tạm dừng.
- Vẫn giữ trạng thái minh bạch.
- Vẫn giữ audit sự kiện pause.
- Lệnh `lock_now` vẫn có thể được phụ huynh phát và có ưu tiên cao hơn pause.

Hết 2 giờ:

- Tự kết thúc.
- Tải/áp dụng chính sách đang hiệu lực.
- Cập nhật dashboard.
- Ghi nhật ký.

Pause gắn với hồ sơ trẻ, mặc định có hiệu lực trên tất cả thiết bị của trẻ.

---

# XIX. F3 — LƯỢC ĐỒ SỰ KIỆN

## 19.1. Lược đồ bắt buộc

**Sự kiện hoạt động chỉ gồm đúng bảy trường:**

```text
ts
device_id
child_id
type
subject
duration_sec
policy_id
```

`type` chỉ thuộc:

```text
app_start
app_stop
domain_query
blocked_app
blocked_domain
quota_warning
locked
unlock_request
override_granted
```

Không thêm các type khác vào bảng/payload sự kiện F3.

Không thêm `url`, `window_title`, `keystroke`, `screenshot`, `request_body` hoặc các trường giám sát khác.

## 19.2. Các loại dữ liệu nghiệp vụ khác

Tạo bảng riêng để quản lý:

- Child requests.
- False-positive reports.
- Parent tasks.
- Rewards.
- Clock integrity alerts.
- Device lifecycle.
- Uninstall.
- Policy changes.
- Pause state.
- Audit.
- Command acknowledgments.
- Idempotency receipt.
- Deletion state.

Các bảng này phải tối thiểu dữ liệu và có lý do rõ ràng.

Không dùng bảng khác để lén lưu những dữ liệu đề bài cấm.

## 19.3. Idempotency

Tạo idempotency key ngoài lược đồ sự kiện chuẩn, có thể truyền trong transport envelope và lưu trong bảng đối soát riêng.

Quy tắc:

- Mỗi event có định danh giao nhận duy nhất.
- Server ghi nhận atomic.
- Event gửi lại không được cộng thời gian lần nữa.
- Có xử lý đồng bộ bị ngắt giữa chừng.
- Có cơ chế retry.

Không làm biến dạng event schema chỉ để thêm cột idempotency.

## 19.4. Subject

Đối với ứng dụng:

- Dùng tên ứng dụng hoặc tên executable chuẩn hóa.

Đối với website:

- Chỉ dùng registrable domain (eTLD+1).
- Sử dụng Public Suffix List hoặc thư viện tương đương.
- Không dùng cách đơn giản lấy hai nhãn cuối vì sẽ sai với các hậu tố như `co.uk`.

Ví dụ:

`learn.example.co.uk` → `example.co.uk`

Không lưu URL hay đường dẫn đã truy cập.

---

# XX. BÁO CÁO VÀ GIAO DIỆN MINH BẠCH

## 20.1. Dashboard phụ huynh

Có:

- Tổng thời gian hôm nay.
- Quota còn lại.
- Biểu đồ theo ngày.
- Biểu đồ theo tuần.
- Top 10 ứng dụng.
- Top 10 tên miền.
- Số lần chặn.
- Lịch sử yêu cầu.
- Danh sách thiết bị.
- Trạng thái online/offline.
- Trạng thái đồng bộ.
- Cảnh báo hệ thống.

Đảm bảo responsive trên điện thoại.

## 20.2. Quy tắc tính báo cáo

**Thời gian sử dụng:** từ bộ đếm usage thực tế, không cộng trùng hai tiến trình foreground.

**Top ứng dụng:** theo tổng duration được ghi nhận và xác thực.

**Top domain:** theo số lượng truy vấn DNS ghi nhận, không phải thời gian lướt web.

Hiển thị rõ nhãn:

`Số lượt truy vấn DNS`

Không trình bày số truy vấn DNS thành số lần truy cập trang hoặc thời lượng xem trang.

**Số lượt bị chặn:** tổng số sự kiện `blocked_app` và `blocked_domain` theo quy tắc đếm được đặc tả.

Không nhân đôi số lượt chặn do DNS retry hoặc event retry.

## 20.3. Giao diện trẻ

Màn hình:

`Hôm nay em đã dùng gì?`

Hiển thị:

- Thời gian đã dùng.
- Thời gian còn lại.
- Các ứng dụng thường dùng.
- Các nhóm website.
- Quy tắc hiện hành.
- Vì sao ứng dụng bị chặn.
- Lịch sử thay đổi quy tắc.
- Yêu cầu của em.

Phong cách thân thiện, dễ đọc, chữ lớn, màu sắc rõ ràng và không khiến trẻ cảm thấy bị giám sát bí mật.

## 20.4. Xuất báo cáo CSV

Cho phép xuất báo cáo tuần.

CSV phải:

- Có encoding UTF-8 BOM nếu cần tương thích Excel.
- Có timezone rõ ràng.
- Có ngày, thời lượng, ứng dụng, domain query count và số lượt chặn.
- Đối chiếu khớp dashboard.
- Không chứa URL đầy đủ.
- Không chứa dữ liệu của trẻ khác.
- Chống CSV formula injection.

Phụ huynh chỉ tải được báo cáo của trẻ thuộc quyền sở hữu.

---

# XXI. LƯU TRỮ 90 NGÀY VÀ XÓA DỮ LIỆU

## 21.1. Retention

Mặc định tối đa 90 ngày đối với dữ liệu hoạt động.

Tác vụ tự động:

- Xóa server events quá hạn.
- Xóa local cache quá hạn.
- Xóa các bản ghi nghiệp vụ hết thời hạn lưu đã đặc tả.
- Không để dữ liệu tồn tại vĩnh viễn trong queue hoặc backup ngoài chính sách.

`PRIVACY.md` phải giải thích thời hạn cho từng trường và bảng.

## 21.2. Nút xóa dữ liệu

Có nút:

`Xóa toàn bộ dữ liệu của con tôi`

Yêu cầu xác thực lại phụ huynh và xác nhận rõ hậu quả.

Vì đây là yêu cầu xóa toàn bộ, không được chỉ xóa biểu đồ và bí mật giữ lại lịch sử hoạt động.

Hệ thống phải:

1. Kiểm tra quyền sở hữu.
2. Tạo deletion job.
3. Đánh dấu ngừng nhận dữ liệu mới cho hồ sơ liên quan.
4. Xóa dữ liệu thuộc hồ sơ trên server.
5. Gửi lệnh xóa local data cho các agent.
6. Chờ acknowledgment.
7. Thu hồi liên kết thiết bị/token liên quan khi thực hiện xóa toàn bộ hồ sơ.
8. Xóa queue chưa đồng bộ.
9. Từ chối đồng bộ lại sự kiện cũ.
10. Hiển thị trạng thái xóa.

Có thể cung cấp thêm chức năng `Xóa lịch sử hoạt động` để giữ hồ sơ và policy; phải phân biệt rõ với xóa toàn bộ.

## 21.3. Agent offline

Nếu agent offline:

- Không được báo đã xóa hoàn toàn.
- Dashboard hiển thị `Đang chờ thiết bị đồng bộ để hoàn tất xóa`.
- Server giữ deletion tombstone tối thiểu.
- Server không nhận lại dữ liệu cũ thuộc phạm vi đã xóa.
- Khi agent kết nối lại, xử lý xóa trước khi đồng bộ sự kiện.
- Agent chuyển sang trạng thái không ghép đôi sau khi xóa toàn bộ hồ sơ liên quan.

Phải giải thích rằng không thể bảo đảm xóa tức thời dữ liệu trên thiết bị đang hoàn toàn offline.

---

# XXII. F4/F5 — XÁC THỰC VÀ BẢO MẬT

## 22.1. Parent authentication

- Mật khẩu tối thiểu 10 ký tự.
- Argon2id.
- Không lưu plaintext.
- Khóa đăng nhập tạm 15 phút sau 5 lần sai.
- Rate limiting theo IP và tài khoản.
- Thông báo lỗi không làm lộ tài khoản tồn tại hay không.

## 22.2. Sessions

- HttpOnly cookie.
- Secure.
- SameSite=Lax.
- Hạn phiên 12 giờ.
- Logout invalidate server-side.
- CSRF protection cho toàn bộ thao tác ghi.
- Session rotation sau login.
- Không để token phiên trong localStorage.

## 22.3. TOTP

Xây đầy đủ:

- Bật TOTP trong phần tài khoản.
- Tạo secret bằng CSPRNG.
- Hiển thị QR dùng tại chỗ, không gửi secret cho dịch vụ ngoài.
- Xác minh OTP trước khi kích hoạt.
- Mã TOTP 6 số, chu kỳ 30 giây.
- Kiểm tra giới hạn lệch thời gian hợp lý.
- Rate limit.
- Recovery codes một lần.
- Hash recovery codes.
- Cho phép vô hiệu hóa sau khi xác thực lại.
- Quy trình khôi phục tài khoản có kiểm soát, không dùng backdoor.

## 22.4. HTTPS và pinning

- TLS 1.2+.
- Có môi trường TLS cho lab.
- Agent kiểm tra chứng chỉ.
- Có certificate/SPKI pinning.
- Từ chối kết nối không khớp.
- Không tắt TLS verification chỉ vì dùng certificate tự ký.
- Có chiến lược cập nhật pin khi đổi chứng chỉ.
- Không ghi private key vào repository.

## 22.5. Encryption

- AES-GCM cho dữ liệu nhạy cảm.
- Key qua environment hoặc DPAPI.
- Không hardcode.
- Bảo vệ token và khóa local.
- Hash bí mật thiết bị khi lưu server.
- File cấu hình bảo mật có ACL phù hợp.

## 22.6. Local privilege

- Service chạy LocalSystem.
- Tray UI chạy user.
- Trẻ dùng Standard User.
- ProgramData agent chỉ SYSTEM/Administrators được ghi.
- IPC xác thực peer và giới hạn lệnh được phép.
- Không tin bất kỳ JSON request nào từ Tray UI nếu chưa kiểm tra quyền.

## 22.7. RBAC và IDOR

Ba role:

### Parent

- Quản lý con thuộc mình.
- Quản lý thiết bị thuộc mình.
- Thay policy.
- Duyệt yêu cầu.
- Xem báo cáo và audit liên quan.

### Child-view

- Xem dữ liệu của bản thân.
- Xem lịch sử thay đổi luật liên quan.
- Tạo yêu cầu.
- Không sửa policy.
- Không duyệt giờ.
- Không xem dữ liệu trẻ khác.

### Admin

- Quản lý hệ thống.
- Quản lý trạng thái kỹ thuật cần thiết.
- Không mặc định có quyền xem toàn bộ chi tiết sử dụng của mọi trẻ nếu không có mục đích quản trị hợp lệ.

Bắt buộc kiểm tra ownership trong tầng truy vấn.

Không chỉ ẩn nút trên UI.

## 22.8. Audit

Mỗi thay đổi phải ghi:

- Actor.
- Action.
- Timestamp.
- Source IP.
- Old value.
- New value.
- Target object.

Không ghi mật khẩu, token, secret, mã khôi phục hoặc thông tin nhạy cảm dưới dạng rõ.

Trẻ được xem lịch sử thay đổi luật liên quan đến mình, nhưng không cần xem IP của phụ huynh hoặc các trường bảo mật nội bộ.

Tạo child-facing audit view riêng từ cùng nguồn dữ liệu.

---

# XXIII. THREAT MODEL

Tạo `docs/THREATMODEL.md`.

Dùng STRIDE với ít nhất 8 mối đe dọa.

Bắt buộc bao gồm:

1. Trẻ đổi đồng hồ.
2. Trẻ sửa DNS.
3. Trẻ bật DoH.
4. Trẻ kết thúc Tray UI.
5. Trẻ cố sửa policy cache.
6. Kẻ tấn công đánh cắp device token.
7. Phụ huynh cố truy cập dữ liệu trẻ không thuộc mình.
8. Sản phẩm bị lạm dụng để theo dõi người lớn.
9. Replay event để tăng thời lượng.
10. Command giả qua WebSocket.
11. CSRF.
12. SQL injection/IDOR.
13. Service stop hoặc server crash.
14. Certificate substitution.

Mỗi mối đe dọa có:

- Category.
- Attacker.
- Asset.
- Attack scenario.
- Impact.
- Likelihood.
- Mitigation.
- Residual risk.
- Automated/manual test.

Bổ sung checklist OWASP ASVS cho các yêu cầu xác thực, quản lý phiên, phân quyền, input validation và bảo vệ dữ liệu có liên quan.

Không đưa biện pháp né tránh gỡ cài đặt theo kiểu phần mềm độc hại.

---

# XXIV. GỠ CÀI ĐẶT HỢP PHÁP

Thiết kế uninstaller rõ ràng.

Luồng:

1. Người quản trị máy khởi chạy trình gỡ.
2. Xác nhận bằng mật khẩu phụ huynh trên chính máy trẻ.
3. Server ghi yêu cầu gỡ cài đặt.
4. Kiểm tra quyền.
5. Thu hồi token thiết bị.
6. Dừng enforcement.
7. Khôi phục DNS.
8. Khôi phục proxy.
9. Xóa firewall rule do ứng dụng tạo.
10. Xóa chứng chỉ CA thử nghiệm nếu có cài.
11. Dừng service.
12. Xóa file agent và local database theo chính sách.
13. Ghi audit uninstallation.
14. Hiển thị kết quả.

Nếu server offline, không triển khai cơ chế khóa gỡ giống mã độc. Dùng quy trình phục hồi hợp pháp qua quyền quản trị Windows, ghi rõ giới hạn và đồng bộ audit khi có thể.

Không can thiệp quyền kiểm soát chính đáng của chủ sở hữu thiết bị.

---

# XXV. DATABASE DESIGN

Thiết kế dữ liệu tối thiểu gồm:

- users
- parent_profiles
- children
- devices
- enrollments
- device_credentials
- policies
- policy_versions
- application_rules
- domain_rules
- domain_categories
- schedules
- quota_entitlements
- quota_ledger
- quota_leases
- offline_grants
- usage_aggregates
- events
- event_receipts
- commands
- command_acknowledgments
- child_requests
- parent_tasks
- task_rewards
- overrides
- parental_pauses
- audit_logs
- security_alerts
- deletion_jobs
- deletion_tombstones

Có thể hợp nhất các bảng nếu hợp lý nhưng không làm mất semantics.

Yêu cầu:

- Foreign keys.
- Unique constraints.
- Check constraints.
- Transaction boundaries.
- Indexes.
- SQLite WAL.
- Alembic migrations.
- Seed data.
- Không lưu dữ liệu nhạy cảm không cần thiết.

Đặc biệt, bảng `events` và API payload sự kiện phải tuân thủ đúng bảy trường được đề bài quy định. Metadata vận chuyển và chống trùng đặt ngoài event schema.

---

# XXVI. API CONTRACT

Tạo đầy đủ endpoint theo nhóm.

Tối thiểu:

```text
/auth/register
/auth/login
/auth/logout
/auth/me
/auth/totp/setup
/auth/totp/verify
/auth/totp/recovery

/children
/children/{id}
/devices
/devices/{id}
/enroll/create
/enroll/complete

/policy/{child_id}
/policy/{child_id}/history

/heartbeat
/events/batch

/commands
/commands/{id}
/ws/device/{device_id}

/requests
/requests/{id}
/requests/{id}/approve
/requests/{id}/reject

/tasks
/tasks/{id}
/tasks/{id}/complete
/tasks/{id}/approve

/reports/daily
/reports/weekly
/reports/apps
/reports/domains
/reports/blocked
/reports/export.csv

/audit
/privacy/deletion
/privacy/deletion/{job_id}
```

Có thể bổ sung API nếu cần.

Mọi endpoint phải có:

- Request schema.
- Response schema.
- Authentication requirement.
- Authorization/ownership check.
- Validation.
- Error handling.
- Status codes.
- Rate limiting thích hợp.

Viết `docs/API.md` và OpenAPI schema tự động.

---

# XXVII. GIAO DIỆN VÀ TRẢI NGHIỆM NGƯỜI DÙNG

## 27.1. Thiết kế chung

Phong cách:

- Thân thiện.
- Hiện đại.
- Đơn giản.
- Chữ tiếng Việt.
- Responsive.
- Tương phản phù hợp.
- Dễ sử dụng cho phụ huynh và trẻ tiểu học.

Không dùng giao diện giám sát mang tính đe dọa.

## 27.2. Dashboard phụ huynh

Có menu:

1. Tổng quan.
2. Hồ sơ trẻ.
3. Thiết bị.
4. Thời gian sử dụng.
5. Lịch tuần.
6. Ứng dụng.
7. Website.
8. Yêu cầu của trẻ.
9. Nhiệm vụ và thưởng giờ.
10. Báo cáo.
11. Lịch sử thay đổi.
12. Bảo mật tài khoản.
13. Quyền riêng tư và xóa dữ liệu.

## 27.3. Tray UI

Hiển thị:

- Logo OpenGuard Kids.
- Tên trẻ.
- Quota còn lại.
- Trạng thái kết nối.
- Trạng thái chính sách.
- Nút xin thêm giờ.
- Nút báo chặn nhầm.
- Nút xem thông tin ứng dụng ghi nhận.
- Nút xem hôm nay em đã dùng gì.

## 27.4. Trạng thái loading/error

Không để UI trống khi API lỗi.

Hiển thị:

- Đang kết nối.
- Mất kết nối.
- Đang đồng bộ.
- Chính sách quá hạn.
- Yêu cầu đang chờ.
- Không đủ quyền.
- Server không khả dụng.
- Thiết bị đã bị thu hồi.
- Đang chờ xóa dữ liệu offline.

Không hiển thị lỗi stack trace cho người dùng.

---

# XXVIII. KIỂM THỬ TỰ ĐỘNG

Tối thiểu theo đề:

- 15 unit tests.
- 5 integration scenarios.

Nhưng để triển khai hoàn chỉnh, hãy viết nhiều hơn mức tối thiểu nếu chức năng cần.

## 28.1. Unit tests

Bắt buộc bao phủ:

1. Quota weekday/weekend.
2. Quota reset.
3. Split phiên qua 00:00.
4. Idle 5 phút.
5. Lock state.
6. Grace/deadline.
7. Schedule 7×48.
8. App hash matching.
9. DNS suffix matching.
10. Domain categories.
11. SafeSearch mapping.
12. Policy signature.
13. Version rollback.
14. Event idempotency.
15. Offline budget.
16. Concurrent quota leases.
17. Command deduplication.
18. Reward one-time.
19. Parent pause.
20. RBAC ownership.
21. Clock tampering.
22. CSV export.
23. Retention.
24. Deletion tombstone.
25. Authentication lockout.
26. TOTP.
27. Emergency allowlist.
28. Fail-open expiry.

## 28.2. Integration tests

Tối thiểu kiểm tra end-to-end:

1. Parent đăng nhập → ghép thiết bị → phát policy.
2. Thay quota → agent nhận trong 60 giây.
3. Khóa ngay qua WebSocket → agent áp dụng dưới 5 giây.
4. Agent offline → đếm → đồng bộ không trùng.
5. DNS block → hiện thông báo → lưu event.
6. App hash block → đổi tên file vẫn bị nhận diện.
7. Trẻ xin giờ → phụ huynh duyệt → agent cập nhật.
8. Hai thiết bị cùng trẻ → không double-spend quota.
9. HTTPS path allow/block trong VM.
10. Parent xóa dữ liệu → agent online/offline.
11. Parent pause → tự hết hạn.
12. Uninstall → restore DNS/proxy và revoke device.

## 28.3. Windows E2E

Những thành phần yêu cầu API Windows thật phải được chạy trên Windows 10/11 VM.

Không thay kết quả E2E Windows bằng mock unit test rồi kết luận đã đạt nghiệm thu.

Nếu môi trường hiện tại không phải Windows:

- Vẫn viết mã theo interface rõ ràng.
- Mock Windows API cho unit test.
- Chuẩn bị script chạy trên Windows.
- Đánh dấu test chưa chạy thật.
- Không báo pass giả.

## 28.4. Benchmark

Chuẩn bị công cụ đo:

- CPU idle.
- CPU peak.
- RAM idle.
- RAM peak.
- DNS latency p50.
- DNS latency p95.
- Policy propagation latency.
- Emergency command latency.
- Service recovery duration.

Mỗi phép đo hiệu năng yêu cầu tối thiểu 30 mẫu khi thực hiện trên môi trường nghiệm thu.

Không tự bịa benchmark.

---

# XXIX. CHUẨN BỊ CHO M1–M6

**Chưa viết báo cáo**, nhưng phải chuẩn bị kỹ thuật và thu thập bằng chứng.

## M1

Tạo công cụ để kiểm tra và ghi nhận luồng:

Browser → Windows resolver → DNS proxy → rule lookup → DNS response.

Hỗ trợ Wireshark/tcpdump capture trong VM.

Không giả ảnh chụp gói tin.

## M2

Bảo đảm kiến trúc có lý do rõ để sau này so sánh:

- hosts.
- DNS proxy.
- HTTP(S) proxy.
- WFP.

Theo năm tiêu chí đề bài yêu cầu.

Chưa viết báo cáo so sánh chính thức.

## M3

Chuẩn bị bài thử trong VM cho:

- Manual DNS.
- DoH.
- DoT.
- VPN/public proxy.
- Direct IP access.
- Safe Mode.
- USB boot.
- Other Windows account.
- Process termination.

Ghi khả năng thực hiện/giới hạn và kết quả quan sát thực tế, không tuyên bố có khả năng chống tuyệt đối.

## M4

Viết benchmark scripts thu thập ít nhất 30 mẫu.

## M5

Chuẩn bị fault injection cho:

- Mất mạng.
- Server down.
- Agent terminated.

Đo thời gian phát hiện và phục hồi.

## M6

Tạo kiểm thử:

- Monotonic time.
- Server time synchronization.
- Clock rollback.
- Reboot.
- Offline time anchor.

---

# XXX. DEMO D1

Vì đề chỉ nhắc D1 nhưng chưa định nghĩa đầy đủ, tự xây checklist demo hợp lý, chưa quay video.

Kịch bản đề xuất:

1. Phụ huynh đăng nhập.
2. Tạo hồ sơ trẻ.
3. Ghép Windows agent bằng mã 8 ký tự.
4. Trẻ nhìn thấy Tray icon và màn hình minh bạch.
5. Phụ huynh đặt quota 3 phút.
6. Trẻ sử dụng máy.
7. Hiển thị cảnh báo còn 1 phút.
8. Khóa đúng deadline 3 phút.
9. Kiểm tra lịch ngoài giờ, khóa trong 5 giây.
10. Thử app block bằng SHA-256.
11. Thử DNS domain block.
12. Thử SafeSearch.
13. Thử yêu cầu xin thêm giờ và duyệt.
14. Thử lệnh khẩn.
15. Thử offline và đồng bộ lại.
16. Thử quota hai thiết bị nếu có hai VM.
17. Thử HTTPS proxy theo hai đường dẫn.
18. Xem báo cáo.
19. Xuất CSV.
20. Gỡ cài đặt và phục hồi mạng.

Mỗi bước có expected result và vị trí lưu minh chứng thực tế.

---

# XXXI. README VÀ TRIỂN KHAI

Mục tiêu: cài đặt được trên máy Windows sạch trong khoảng 15 phút theo tài liệu.

Cung cấp:

- Danh sách prerequisites.
- Hướng dẫn cài Python.
- Tạo virtual environment.
- Cài requirements.
- Cấu hình `.env`.
- Tạo database.
- Chạy migrations.
- Seed dữ liệu.
- Chạy FastAPI.
- Chạy dashboard.
- Cài Windows Service.
- Chạy Tray UI.
- Cấu hình DNS.
- Cấu hình TLS.
- Enrollment.
- Tài khoản demo.
- Chạy test.
- Uninstall.
- Troubleshooting.

Các script cần idempotent và có rollback khi setup thất bại.

Không yêu cầu người dùng chỉnh sửa mã nguồn để chạy dự án.

Không commit secret thật.

---

# XXXII. QUY TRÌNH LẬP TRÌNH BẮT BUỘC

Không triển khai một cách ngẫu nhiên.

Thực hiện theo trình tự:

### Giai đoạn 1 — Phân tích

1. Đọc DOCX.
2. Trích toàn bộ yêu cầu.
3. Tạo requirements traceability matrix.
4. Gắn nhãn MUST/SHOULD/BONUS/PROHIBITED.
5. Ánh xạ từng yêu cầu tới module và test.
6. Chốt decision record.
7. Kiểm tra mâu thuẫn.

### Giai đoạn 2 — Kiến trúc

1. Thiết kế component boundaries.
2. Thiết kế database.
3. Đặc tả policy JSON.
4. Đặc tả heartbeat.
5. Đặc tả WebSocket.
6. Đặc tả quota ledger.
7. Đặc tả offline mode.
8. Thiết kế các interface OS-specific.

### Giai đoạn 3 — Backend

1. Database/migrations.
2. Authentication.
3. Child/device ownership.
4. Enrollment.
5. Policy.
6. Quota ledger.
7. Heartbeat.
8. Commands/WebSocket.
9. Event ingestion.
10. Reports.
11. Requests/tasks.
12. Audit/privacy.

### Giai đoạn 4 — Agent

1. Service skeleton.
2. Local cache.
3. Tray IPC.
4. Enrollment client.
5. Policy verification.
6. Screen-time counter.
7. Windows session locking.
8. Process controller.
9. DNS proxy.
10. DoH/SafeSearch.
11. Offline synchronization.
12. HTTPS proxy thử nghiệm.
13. Installer/uninstaller.

### Giai đoạn 5 — Dashboard

Triển khai toàn bộ giao diện phụ huynh và trẻ, tích hợp API thật.

### Giai đoạn 6 — Security

Hoàn thiện:

- TOTP.
- TLS pinning.
- CSRF.
- RBAC.
- Encryption.
- ACL.
- Audit.
- Privacy.
- Threat model.

### Giai đoạn 7 — Kiểm thử

- Unit.
- Integration.
- Security.
- Windows E2E.
- Network.
- Failure recovery.
- Performance.
- Demo checklist.

### Giai đoạn 8 — Hoàn thiện

- Fix bugs.
- Cải thiện UX.
- Kiểm tra tất cả yêu cầu.
- Kiểm tra uninstall.
- Kiểm tra cài từ máy sạch.
- Dọn mã.
- Hoàn thiện README.

---

# XXXIII. ĐIỀU KIỆN CHẤP NHẬN HOÀN THÀNH

Chỉ kết luận sản phẩm hoàn thành khi:

1. Tất cả chức năng bắt buộc đã hiện thực và kiểm thử.
2. Tất cả chức năng nên có đã hiện thực.
3. Tất cả chức năng có thì tốt đã hiện thực.
4. Không có chức năng thuộc danh mục cấm.
5. Agent chạy thật dưới Windows Service.
6. Tray UI hoạt động thật.
7. DNS proxy hoạt động trên port 53.
8. Quota chung hoạt động trên nhiều thiết bị.
9. Chính sách offline và fail-open hoạt động.
10. Policy HMAC và version validation hoạt động.
11. WebSocket command có acknowledgment.
12. Báo cáo và export dùng dữ liệu thật.
13. Lược đồ sự kiện đúng yêu cầu.
14. Không lưu URL đầy đủ hoặc nội dung trẻ.
15. Có đủ tests và minh chứng.
16. Có installer/uninstaller hợp pháp.
17. README đủ để triển khai trên máy sạch.
18. Các tài liệu privacy/security cần thiết tồn tại.
19. Không còn lỗi nghiêm trọng chưa được ghi nhận.
20. Các giới hạn kỹ thuật được trình bày trung thực.

Tạo bảng nghiệm thu cuối:

| Requirement ID | Requirement | Source | Implementation | Test | Actual result | Status |
|---|---|---|---|---|---|---|

Status chỉ được là:

- PASS.
- FAIL.
- NOT TESTED.
- BLOCKED.
- NOT APPLICABLE (có giải thích).

Không đánh dấu PASS nếu chưa chạy test hoặc chưa có bằng chứng phù hợp.

---

# XXXIV. CÁCH BẠN PHẢI TRẢ LỜI VÀ LÀM VIỆC

Bạn là coding agent đang làm việc trong repository dự án thực tế.

Không chỉ đưa hướng dẫn chung hoặc pseudocode.

**Phải trực tiếp tạo và chỉnh sửa file mã nguồn trong workspace.**

Khi bắt đầu:

1. Kiểm tra repository hiện tại.
2. Đọc file DOCX đính kèm.
3. Nếu đã có mã nguồn, kiểm tra và tái sử dụng thành phần phù hợp.
4. Tạo requirements traceability matrix.
5. Tạo kiến trúc và database schema.
6. Bắt đầu hiện thực theo thứ tự đã đề ra.
7. Chạy test ở từng giai đoạn.
8. Sửa lỗi trước khi chuyển sang phần phụ thuộc.

Không hỏi lại những quyết định đã được chốt trong prompt.

Với điểm chưa được quy định, tự lựa chọn phương án an toàn, tối giản dữ liệu, phù hợp trải nghiệm trẻ và dễ kiểm chứng. Ghi quyết định trong `docs/DECISIONS.md`.

Nếu yêu cầu có xung đột thực sự không thể cùng đáp ứng:

- Chỉ rõ chính xác hai yêu cầu xung đột.
- Không tự xóa yêu cầu gốc.
- Chọn cách diễn giải bảo toàn nhiều yêu cầu nhất và ưu tiên an toàn.
- Làm rõ tác động đến nghiệm thu.
- Chỉ xin xác nhận khi quyết định đó thực sự không thể thay thế bằng mặc định hợp lý.

Mỗi lần hoàn thành một giai đoạn, báo cáo ngắn:

- Các file đã tạo/sửa.
- Chức năng đã hoàn thành.
- Test đã chạy và kết quả thực tế.
- Hạng mục chưa hoàn thành.
- Lỗi và giới hạn đang tồn tại.
- Giai đoạn tiếp theo.

Không hứa hẹn chức năng sẽ hoạt động nếu chưa chứng minh.

**Mục tiêu cuối cùng: một sản phẩm OpenGuard Kids hoàn chỉnh, cài được, chạy được, minh bạch, bảo mật, đúng kiến trúc trong đề và có đủ bằng chứng kỹ thuật để sau này viết báo cáo và bảo vệ đồ án.**

**BẮT ĐẦU TỪ VIỆC ĐỌC FILE ĐỀ BÀI, LẬP MA TRẬN YÊU CẦU, SAU ĐÓ TRIỂN KHAI TRỰC TIẾP VÀ KIỂM THỬ TOÀN BỘ DỰ ÁN.**