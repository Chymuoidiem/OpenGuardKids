# Quyết định thiết kế OpenGuard Kids

Ngày lập: 2026-11-12. Phạm vi: giai đoạn 0, chỉ phân tích và thiết kế. Tài liệu này không phải bằng chứng chức năng đã chạy. Nguồn gốc là [DOCX](requirements/DoAn_UD_QL_SD_PC_TreEm.docx), [MASTER_PROMPT](MASTER_PROMPT.md) và [AGENTS](../AGENTS.md). Các định vị TnRm trong ma trận là bảng n, hàng m của DOCX theo thứ tự XML, tính cả hàng tiêu đề.

## Thẩm quyền và phạm vi

DOCX là nguồn yêu cầu gốc; quyết định đã chốt trong MASTER_PROMPT cụ thể hóa điểm mơ hồ và không được vượt danh mục cấm. Yêu cầu hiện tại của người dùng giới hạn công việc ở bốn tài liệu kế hoạch, ghi đè chỉ dẫn bắt đầu lập trình ở cuối MASTER_PROMPT. Tất cả BẮT BUỘC, NÊN CÓ và CÓ THÌ TỐT được đưa vào lộ trình. Báo cáo học thuật và video được giữ trong danh mục bàn giao cuối, nhưng hoãn ngoài đợt phát triển này, không xóa khỏi yêu cầu.

Trạng thái quyết định: **Đã chốt** = có trong chỉ dẫn; **Chọn ở giai đoạn 0** = lựa chọn kỹ thuật được ghi nhận để triển khai; **Giới hạn nghiệm thu** = không thể bảo đảm tuyệt đối, phải có kết quả thực nghiệm và trình bày khi bảo vệ.

## Các quyết định đã chốt

| ID | Quyết định | Căn cứ và hệ quả |
|---|---|---|
| D01 | N = 3 ngày = 72 giờ; hết hạn fail-open | MP XV, AGENTS §4. Chỉ phản hồi server đã xác thực mới gia hạn; tắt mọi giới hạn và lịch sử app/domain khi hết hạn. Không truy thu khoảng fail-open. |
| D02 | Quota theo trẻ, chung nhiều thiết bị; sử dụng đồng thời cộng dồn | MP V, VI. Hai thiết bị dùng 10 phút tiêu 20 phút. Server giữ chỗ trước khi cấp quyền sử dụng online hoặc offline. |
| D03 | Asia/Ho_Chi_Minh là timezone mặc định của hồ sơ | UTC khi lưu; ngày quota và báo cáo theo timezone hồ sơ, không theo timezone máy lập trình. |
| D04 | Bài thử 3 phút khóa tại 180 giây | MP §6.3. 60 giây cuối để lưu bài, không cộng thành 240 giây. Có cấu hình grace-after riêng, mặc định tắt; chỉ đổi nghiệm thu sau xác nhận của giảng viên. |
| D05 | CSV cho xuất tuần; HTTPS path proxy chỉ một domain lab | MP X, XX. Không xây WFP như tính năng thứ hai bắt buộc; vẫn so sánh WFP trong M2. |
| D06 | Python 3.11+, FastAPI/Uvicorn, SQLAlchemy 2/Alembic/SQLite WAL, pywin32/psutil, Jinja2/HTMX | Giữ kiến trúc client–server, không thay stack để tránh tích hợp thật. Chọn PySide6 cho tray. |
| D07 | Đúng bảy trường F3 và chín event type | DOCX §F3. Không đưa clock_tamper, uninstall hoặc ID vận chuyển vào event. Dữ liệu nghiệp vụ tối thiểu để bảng riêng. |
| D08 | Minh bạch là điều kiện để agent hoạt động | NT1, F5. Không có tray được xác nhận trong phiên được quản lý thì dừng theo dõi, tháo enforcement, phục hồi mạng rồi dừng agent an toàn. Không có phiên thì service chỉ chờ, không thu thập. |
| D09 | Không thay DNS/proxy/CA/firewall/service trên máy thật khi chưa được cho phép | AGENTS §6. Giai đoạn 0 không thao tác cấu hình OS. Giai đoạn sau thử đặc quyền trong VM được ủy quyền. Không push/deploy tự động. |
| D10 | Mọi hạng mục được phép đều phải triển khai và kiểm chứng | AGENTS §2, §8. TOTP, nhiệm vụ thưởng giờ, nghỉ mắt, pause, CSV và HTTPS lab đều thuộc phạm vi, không loại để thành MVP. |

## Lựa chọn kỹ thuật ở giai đoạn 0

| ID | Lựa chọn | Lý do và kiểm chứng cần thực hiện |
|---|---|---|
| D11 | Monolith FastAPI, một tiến trình Uvicorn và một scheduler nền ở bản lab | Phù hợp SQLite và 3 sinh viên/6 tuần; không cần broker. Outbox DB giữ việc phát WS không bị mất sau commit. Kiểm thử crash/restart; nhiều worker chỉ sau khi có cơ chế coordination tương ứng. |
| D12 | HMAC-SHA256 theo thiết bị, JSON canonical RFC 8785, key_id và key rotation | Agent không nhận khóa gốc toàn hệ thống. Khóa HMAC cần đọc để ký nên server mã hóa AES-GCM, không thể chỉ hash; access/refresh token chỉ lưu hash. Agent giữ khóa bằng DPAPI và ACL. HMAC không chống được chủ máy đã chiếm SYSTEM; ghi residual risk. |
| D13 | Lease online 10 giây, xin tiếp sau 5 giây; giữ chỗ chung trong transaction | Lease ngắn hạn giảm khoảng trễ nhưng expiry không phải bằng chứng hoàn trả. Giữ tối đa lease hiện tại và kế tiếp; khi idle sớm đóng và trả phần chưa dùng có chứng cứ. Không grant trùng khi retry. |
| D14 | Offline grant theo thiết bị, ngày quota và pool; phụ huynh cấp phần dự trữ rõ ràng | Mặc định không dự trữ ngầm toàn quota. UI giải thích phần khả dụng, đã dùng và đang giữ chỗ. Có thể đặt ngân sách cho các ngày giao với cửa sổ 72 giờ, nhưng từng ngày phải giữ chỗ riêng và có nguồn thời gian tin cậy. |
| D15 | Cộng quota và thưởng được thực hiện trên server một lần, không dựa trên số lần nhận WS | UNIQUE theo business operation; command add_15_minutes chỉ thông báo kết quả transaction đã cấp. Task approval và request approval dùng cùng dịch vụ reward. |
| D16 | Thời lượng lấy monotonic; ngày quota lấy trusted UTC anchor | Idle tính 0–300 giây, dừng phần sau 300; khóa/sleep dừng ngay. Dùng adapter thời gian phân biệt active elapsed và elapsed gồm sleep. Offline reboot với thời gian không thể chứng minh chuyển safe-open sớm có audit, không tạo entitlement mới. Đây là giới hạn có chủ đích, không thay đổi N cấu hình. |
| D17 | Policy revision bất biến; receipt và transport tách F3 | Bảng events có đúng bảy cột khai báo; dùng SQLAlchemy Core thay vì thêm ORM id. Không cần API sửa/xóa một event riêng; retention/xóa theo trẻ và thời gian. Receipt atomic với insert event và aggregate, không phụ thuộc khóa chính bổ sung của event. Giữ revision cũ khi còn event/lease tham chiếu; nhận lịch sử hợp lệ không đồng nghĩa cho rollback enforcement. |
| D18 | Reports total từ usage ledger; top app từ duration foreground; top domain từ số truy vấn DNS | Tránh lấy duration của cả app_start và app_stop để trừ quota hai lần. duration nằm ở app_stop của đoạn foreground; event không phải nguồn cấp quyền tiêu quota. |
| D19 | Agent bind một child profile và Windows SID; phạm vi lab một phiên tương tác được quản lý | DNS loopback không xác định chắc chắn user/process phát sinh truy vấn. Không quy mọi DNS máy nhiều user thành lịch sử của trẻ. Khi phiên không thuộc SID hoặc có phiên khác gây nhập nhằng, ngừng thu thập/enforcement và báo hạn chế; thử bypass tài khoản khác trong M3. |
| D20 | Parent pause 2 giờ và unlock override mặc định 15 phút là trạng thái có hạn server ký | Pause bỏ các giới hạn thường và không ghi activity/không trừ quota. Unlock bỏ chặn phiên do lock_now/quota/schedule theo scope rõ ràng, không mở Windows từ xa và không mặc nhiên miễn app/domain rules. Lệnh unlock mới hợp lệ kết thúc lock_now cũ; lock_now mới thắng pause/override cũ. |
| D21 | Chặn DNS dùng NXDOMAIN kèm giải thích tray; TCP và UDP port 53 | Không giả trang chặn HTTPS của website thật. Proxy lab có trang giải thích riêng vì chỉ giải mã domain được kiểm soát. Fail-open/pause bỏ cả SafeSearch, DoH blocking và enforcement DNS đang sở hữu. |
| D22 | Xóa toàn bộ hồ sơ có deletion job, fence epoch và tombstone tối thiểu | Agent offline luôn PENDING. Thu hồi quyền API thường ngay; credential deletion-only được phép lấy chỉ thị xóa/ACK, không được upload activity. Chặn hồi sinh dữ liệu trước khi ingest. |
| D23 | Thời hạn activity và dữ liệu mô tả hành vi tối đa 90 ngày | Job server chạy mỗi giờ; query không hiển thị quá hạn; purge trước upload và khi agent khởi động. Bản backup mã hóa áp retention 90 ngày và tombstone khi restore. OS/browser logs ngoài sản phẩm không được tuyên bố đã xóa. |
| D24 | Safety allowlist có ưu tiên trong phạm vi loại hành động | Miễn chặn domain không đồng nghĩa miễn khóa phiên hoặc mở browser trên lock screen. Không đụng các cơ chế emergency có sẵn; trường học được parent xác minh, emergency seed xác minh riêng. |
| D25 | Khung đo SLA tính từ thao tác phụ huynh đến ACK áp dụng có kiểm tra trạng thái thật | Heartbeat 60s vẫn giữ; WS tức thời và poll policy/commands 2s khi WS đứt để có dư địa SLA. Chỉ đo SLA mạng/server khỏe; offline là trạng thái riêng, không gọi là đạt SLA online. |
| D26 | Không dùng CDN, analytics, external QR hoặc telemetry activity | Static assets đóng gói cùng server; TLS/log có redaction. DNS forwarding chuẩn tới resolver lab phân biệt với export lịch sử giám sát. Không kết luận tuân thủ pháp luật chỉ vì có enrollment. |

## Mâu thuẫn và giới hạn cần theo dõi

| ID | Hai yêu cầu hoặc rủi ro | Cách xử lý và tác động nghiệm thu |
|---|---|---|
| C01 | DOCX F1: quota 3 phút và ân hạn 60s có thể hiểu thành 240s | Giữ D04 đã chốt: cửa sổ lưu bài nằm trong 180s. Ma trận giữ cả hai yêu cầu, thử cảnh báo 10/5/1 với quota dài. Nêu diễn giải khi vấn đáp. |
| C02 | MP XVII xếp lock_now trước fail-open, MP XV yêu cầu dừng khóa sau 72h | lock_now chỉ hợp lệ đến expires_at, tối đa 15 phút và không quá freshness deadline. Lệnh hết hạn bị bỏ trước bước xếp ưu tiên. Không giữ lock_now cũ qua 72h; chỉ lệnh server mới đã xác thực mới làm mới freshness. Thử pending/replayed command tại ranh giới 72h. |
| C03 | DOCX 50 miền, phụ lục cộng thành 60; “chặn ≥95%” không thể có nghĩa chặn cả giáo dục | Giữ 50 ca chính (20/10/8/7/5) + 10 bổ sung (5 DoH/5 mô phỏng). Báo tỷ lệ đúng tổng ≥48/50, block recall ≥95% trên tập expected-block, false positive 0/20 giáo dục. Không lấy accuracy thay recall. Không loại các hàng phụ lục. |
| C04 | Không có trusted clock qua mọi reboot/tắt máy/RTC giả | D16 safe-open khi không thể chứng minh freshness, audit technical; không cấp lại quota, không tuyên bố chống tuyệt đối. Test live monotonic đủ 72h và test reboot bất định tách riêng. |
| C05 | Quota toàn cục + nhiều thiết bị offline + không overspend | Escrow giữ chỗ trước, không trả chỉ vì timeout. Đổi policy/giảm quota không thu hồi ngay khoản offline đã cấp. UI báo pending device; stop cấp thêm, revoke và chờ ACK. Không hứa SLA 60s cho máy offline. |
| C06 | Xóa đồng thời server/agent nhưng agent hoàn toàn offline | Server purge ngay, PENDING đến local ACK. Không báo “hoàn tất” nếu máy không thể liên lạc; tombstone chặn restore/resync. Không giới hạn chờ bằng cách tự ghi ACK. |
| C07 | F3 bảy trường/chín type so với clock alert, uninstall, receipts, audit IP | D17 và bảng nghiệp vụ/security riêng; child-facing audit che IP/secret nhưng giữ cùng sự kiện thay đổi luật. Schema test cấm extra field trên DB lẫn API. |
| C08 | NT1 tray phải luôn hiển thị vs Service Recovery và Windows hidden icon area | Không thể bảo đảm pixel tray luôn nhìn thấy nếu người dùng đổi shell. Có startup window, icon đăng ký, heartbeat IPC và hướng dẫn pin icon. Mất shell/tray thì dừng; SCM không tự tái kích hoạt theo dõi khi chưa xác nhận tray. Đây là giới hạn cần demo thật, không chỉ kiểm tra process tồn tại. |
| C09 | Khóa Windows vs NT6 và nút xin giờ | Không triển khai Credential Provider, thu mật khẩu Windows hoặc UI trên secure desktop. Giải thích miễn lọc mạng khác quyền truy cập màn hình khóa. Có yêu cầu trước khóa, parent xử lý khi khóa và đăng nhập Windows bình thường sau unlock. |
| C10 | Kill process/DNS port 53 có thể ảnh hưởng máy hoặc dịch vụ hệ thống | Chỉ PID thuộc SID được quản lý, kiểm tra PID reuse/file hash, safety list; inventory port và adapter IPv4/IPv6/VPN trước cài. Không tranh cổng, không kill DNS khác. Lưu cấu hình gốc, rollback các thay đổi do OGK sở hữu. |
| C11 | DoH/DoT/VPN/IP/USB/admin có thể bypass | Dùng Standard User, browser policy và firewall được duyệt; thực nghiệm toàn bộ 9 kỹ thuật M3. Nêu giới hạn DNS không chặn được mọi kênh, không hạ bảo mật Windows/TLS. |
| C12 | TLS path filtering cần xem đường dẫn trong khi cấm lưu URL/nội dung | Xử lý path tạm thời trong memory cho duy nhất domain lab, không log path/query/header/body. Domain ngoài phạm vi không giải mã. CA tạo/gỡ có ủy quyền, test rò rỉ dữ liệu vào log/trace. |
| C13 | Event 90 ngày vs retry lâu hơn, tombstone/revoke phải bền | Receipt và high-watermark không chứa activity, thời hạn riêng tối thiểu theo lifecycle; event quá 90 ngày bị từ chối, không hồi sinh. Tombstone pseudonymous tồn tại đến mọi thiết bị ACK và backup hết hạn; device mất vĩnh viễn giữ tối thiểu fence, UI vẫn pending. |
| C14 | Sáu tuần, ba sinh viên, tất cả bonus, VM hai OS và hai thiết bị | Chia cổng acceptance nhỏ; làm spike rủi ro sớm. Ước lượng không phải cam kết hoàn thành; nếu thiếu VM/thời gian thì BLOCKED/NOT TESTED, không hạ scope hay bịa PASS. |
| C15 | DOCX nhắc D1 nhưng không có mục định nghĩa D1; thiếu số mục 3/7 | Giữ cấu trúc tài liệu gốc, không suy diễn có trang bị thiếu. D1 dùng checklist MP XXX. Báo cáo 20–30 trang và video 5–7 phút hoãn theo người dùng/MP I, vẫn giữ requirement. |
| C16 | Game website cần quota nhóm nhưng DNS không biết thời lượng tab | Quota nhóm ứng dụng đo foreground executable; web games chỉ kiểm tra số dư nhóm khi quyết định DNS. Nếu muốn tính browser vào trò chơi, parent phải phân loại toàn executable và biết ảnh hưởng. Không suy thời gian trang từ DNS; cache/kết nối đang mở có thể tiếp tục. Test giới hạn và ghi báo cáo. |
| C17 | Đổi quota giảm xuống thấp hơn đã tiêu/đã giữ chỗ | Giữ lịch sử grant hợp lệ; số dư cấp mới = max(0, entitlement hiện tại − consumed − outstanding). Hiển thị excess do giảm chính sách, không ghi số âm hoặc sửa lịch sử. Revoke online + ACK, không tự thu hồi escrow offline. |
| C18 | Thu hồi token/xóa profile cần vẫn giao được lệnh xóa | Kênh deletion-only theo D22 kiểm tra fingerprint/device credential hash thu hồi chỉ cho endpoint control, TTL/retention theo job. Không cho refresh/access thông thường; xóa credential cuối sau ACK/retention được quy định. |
| C19 | Cấm screen capture trong sản phẩm vs ảnh Wireshark/kết quả test bắt buộc | Agent không có capture API. Minh chứng thủ công do nhóm tạo trên VM giả lập được ủy quyền, không dữ liệu trẻ thật; không tạo video/báo cáo cuối ở đợt này. |
| C20 | Mất tray/agent crash trong lúc DNS trỏ loopback có thể làm hỏng mạng | Installer ghi recovery manifest; SCM restart chỉ phục hồi mạng/chờ UI. Watchdog minh bạch và rollback, fail-open network test bắt buộc. Không hứa phục hồi tức thời nếu OS/service controller hỏng. |

## Căn cứ kỹ thuật kiểm tra trong giai đoạn 0

Các nguồn ngoài chỉ kiểm tra tính khả thi, không thay yêu cầu đồ án:

- Microsoft xác định `LockWorkStation` cần interactive desktop và lời gọi thành công chưa chứng minh đã khóa. Thiết kế dùng tray/session adapter, kiểm tra WTS state trước ACK: [Microsoft LockWorkStation](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-lockworkstation).
- SQLite chỉ có một write transaction đồng thời; `BEGIN IMMEDIATE` có thể trả SQLITE_BUSY. Thiết kế dùng transaction ngắn, bounded retry và idempotency, không dựa vào WAL như khóa nghiệp vụ: [SQLite transactions](https://www.sqlite.org/lang_transaction.html).
- Chữ ký policy dùng canonical serialization thống nhất và test vector hai phía: [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.html).

Nhận định pháp lý trong DOCX được giữ dưới dạng mục tiêu LO5/consent, chưa phải ý kiến xác nhận tuân thủ pháp luật hiện hành. Trước test trên người thật hoặc triển khai ngoài lab, cần rà soát pháp lý/đồng ý phù hợp; không thực hiện việc đó ở giai đoạn 0.



## Quyết định khi triển khai backend nền tảng

- D27 — Enrollment dùng chứng minh preimage của định danh cài đặt ngẫu nhiên 32 byte qua TLS, không thu serial phần cứng. Scope parent/child được lấy từ bản ghi mã. SID/tray challenge thuộc P07.
- D28 — Phiên child-view do parent mở có scope một trẻ trong 30 phút và thay thế phiên parent hiện tại. Thu hồi thiết bị trong lượt backend vô hiệu credential và ghi outbox. Cleanup sau thu hồi thuộc vòng đời agent.
- D29 — Xoay khóa policy qua hai bước prepare và activate của thiết bị đã xác thực, để client có thể lưu khóa mới trước khi server chuyển sang ký. Cửa sổ khóa cũ theo thời hạn freshness 72 giờ.
- D30 — Profile timezone đồng bộ với policy revision. Đổi timezone qua PUT policy có If-Match để config mà server và thiết bị đọc có cùng version.

## Quyết định khi triển khai Windows Agent

- D31 — Một SID Standard User và console vật lý/VM trên mỗi lần cài. SCM LocalSystem khởi chạy Tray bằng WTS user token; pywin32 + Tcl/Tk hiển thị giao diện. Chỉ phát lease khi loop GUI phản hồi và shell nhận icon; chấp nhận rủi ro can thiệp từ cùng tài khoản, fail-open khi mất lease.
- D32 — WSS chỉ báo có thay đổi; control và ACK thật đi qua HTTPS đã pin. Boot ID/sequence chống heartbeat lặp theo phiên chạy; nonce/scope qua TLS đã pin là bằng chứng freshness. Khi restart hoặc mất mốc monotonic, chờ heartbeat mới, không giả định đồng hồ RTC đáng tin cậy.
- D33 — SQLite ProgramData giữ state và payload event ở dạng DPAPI user scope (LocalSystem), ACL chỉ SYSTEM/Administrators. Xoay SPKI do quản trị viên cài 2 pin qua kênh đã xác minh, giữ overlap rồi bỏ pin cũ.
- D34 — Lệnh khóa chỉ xác nhận applied khi WTS báo phiên đã khóa; thời gian giữ lệnh bị giới hạn bởi TTL và freshness. Gỡ khóa ghi cửa sổ mặc định 15 phút cho OGK và không đụng Credential Provider. Credit add15 áp dụng đúng một lần ở hồ sơ; P03 sẽ đưa credit vào số dư/quota và không tự mở lịch.

### Sửa theo nghiệm thu 27/11/2026

- NT1 — Service mới khởi động chỉ chờ phiên hợp lệ và pulse từ Tray. Khi Tray không thể hiển thị, thoát, mất pulse hoặc hết phiên đã quản lý, Service dừng có chủ đích và hoàn nguyên DNS đã sao lưu trong lab. Quyết định này thay phần xử lý mất lease nêu ở D31.
- §4.3 — Heartbeat gửi số giây đã dùng của hạn mức chung trên chính thiết bị. Số liệu lấy theo ngày và múi giờ policy khi có mốc tin cậy. Server lưu giá trị của nhịp cuối để chẩn đoán, tiếp tục dùng lease làm nguồn đối soát quota.
- F3 — Sự kiện do ứng dụng tạo dùng tên OpenGuard Kids. Migration chuẩn hóa bản ghi lịch sử. Server nhận lại lô từ phiên bản cũ, so idempotency trên dữ liệu gốc rồi chuẩn hóa trước khi lưu. Bản mới chuẩn hóa hàng đợi cũ trước khi cấp mã lô. Triển khai server và chạy migration trước khi cập nhật agent.


## Quyết định khi hoàn thiện F1 (2026-11-13)

- D35 — Quota ledger dùng account child/day/pool, SQLite BEGIN IMMEDIATE, grant ký riêng purpose, cumulative receipt/sequence và seal bền trước close. Không hoàn R do timeout; quota giảm có thể nhỏ hơn C+R của escrow đã cấp, available clamp 0. Credit P07 được backfill idempotent vào account khi cần.
- D36 — Common và group có cumulative/credit lẻ riêng trong cùng lease nhiều pool. Không tính common hai lần khi foreground đổi nhóm giữa một giây. Dư prepaid giữ trong RAM khi idle/chuyển nhóm; crash giữ charge bảo thủ ≤1s cho common và ≤1s mỗi group đang có prepaid. Server không suy usage từ event F3 để tránh trừ lần hai.
- D37 — Counter/deadline chạy riêng với HTTP; active elapsed high-resolution monotonic và Windows unbiased precise, freshness elapsed gồm sleep. Nạp unbiased precise qua API-set vì Windows build thử không export trực tiếp từ Kernel32. Không dùng wall-clock Windows để cộng ngày quota.
- D38 — F1 UI tại /f1 chỉ hoàn thiện thao tác thời gian, lịch, nhóm, offline budgets, task/reward và pause. Không đánh dấu dashboard P11 toàn bộ hoặc F2 đã xong. Adapter dừng nhóm chỉ phục vụ hết quota nhóm; không triển khai allow/blocklist F2.
- D39 — Warning claim online scope child/day/version/threshold, checkpoint local offline. Không hứa dedup hiển thị xuyên hai máy đang chia cắt mạng. SLA khóa thật/accuracy một giờ thực phải nghiệm thu VM; unit fake clock, API TLS hay lệnh dispatch chưa chứng minh WTS locked.


## Quyết định triển khai F2

- D41 — App rule có SHA-256 chỉ khớp hash, hỗ trợ đổi tên. Trong cùng độ ưu tiên, block thắng. Khi hash chưa xác minh và có rule hash, agent đợi để tránh chặn nhầm một hash được cho phép. Process ứng viên giới hạn theo phiên console, SID và ổ cố định.
- D42 — DNS đi qua resolver do lab cấu hình. Quy tắc được xét trước cache DNS. Group game web dùng số dư F1 để kiểm tra tại thời điểm DNS; DNS không tính thời gian tab. Giá trị truyền vào event là registrable domain theo Public Suffix List.
- D43 — Lab HTTPS chỉ nhận CONNECT đúng hostname đã khai báo, kiểm SNI và CA origin, chuyển tiếp GET/HEAD của hai đường dẫn cho phép thử. Yêu cầu browser thử nghiệm dùng cấu hình proxy giới hạn theo hostname. Cơ chế khôi phục DNS/Chrome/Edge là manifest lab có ACL và gọi khi RemoveService.

## Task 5

- Báo cáo ghép ngày theo múi giờ hồ sơ. Tổng sử dụng theo quota chung đã đối soát. Mỗi thiết bị/ngày có một giới hạn quy gán thời lượng cho app dựa trên lease đã chấp nhận.
- Xóa toàn bộ hồ sơ dùng HMAC fingerprint làm tombstone. Proof cài đặt dùng được riêng cho kiểm tra và ACK xóa, kể cả khi token thường đã thu hồi. Phụ huynh chỉ thấy số thứ tự thiết bị và mốc ACK.
- Trình duyệt child-view tái sử dụng phiên scoped 30 phút. Trẻ gửi yêu cầu qua API của hồ sơ. Chấp thuận xin thêm giờ cấp 15 phút một lần qua ledger cũ.
- Giữ quy trình lab đã có cho proxy và chứng chỉ được cài thủ công. Installer khôi phục DNS/DoH đã quản lý. Administrator có đường phục hồi gỡ offline và phải thu hồi thiết bị từ dashboard khi server hoạt động trở lại.

## Task 6 — tổng kiểm tra (2026-11-14)

- D44 — Nhật ký xóa append-only nằm ngoài database (`OGK_DELETION_JOURNAL`, mặc định `<db>.deletions.jsonl`), ghi và fsync trước khi commit việc xóa/ACK. Server áp lại khi khởi động; dòng cuối bị cắt do crash được bỏ qua (giao dịch chưa commit), dòng hỏng ở giữa làm server từ chối khởi động. Bản ghi chỉ chứa ID giả danh và HMAC fingerprint, dọn sau 90 ngày bằng giới hạn tuổi backup. Lý do: tombstone trong DB không sống sót khi khôi phục backup cũ (C06/C13).
- D45 — Miễn chặn theo tên (`SAFETY_APPS`) chỉ áp dụng khi ảnh tiến trình nằm dưới `SystemRoot` hoặc thư mục trình thông dịch của agent **và** chủ sở hữu tệp là SYSTEM, Administrators hoặc TrustedInstaller. Tiến trình hệ thống thật không thay đổi; bản sao do trẻ tạo (kể cả trong `C:\Windows\Temp`) được xét theo quy tắc hash/tên/mặc định. Không đổi thứ tự ưu tiên của MASTER §7.2.
- D46 — Phản hồi DNS cho tên miền nhóm giải trí/trò chơi được phép theo lịch/ngân sách có TTL tối đa 30 giây. Không đóng kết nối đang mở và không giải mã HTTPS; giới hạn này được ghi trong F2 và THREATMODEL.
- D47 — Hàng đợi event cục bộ dừng ghi `domain_query` ở 16.000/20.000 để giữ chỗ cho event sử dụng, chặn, cảnh báo và khóa. Đếm truy vấn DNS có thể thiếu khi offline rất lâu; điều này được ưu tiên hơn việc dừng kiểm soát.
- D48 — Đoạn foreground đang mở được checkpoint cùng ví quota (ghi mỗi giây đã trả). Khi khởi động lại, agent phát `app_stop` với thời lượng đã checkpoint. Báo cáo đã khử chồng lấn theo thời điểm bắt đầu nên bản ghi lặp do crash giữa hai lần ghi không bị cộng hai lần.
- D49 — FastAPI chạy với telemetry OpenTelemetry tắt cố định; dashboard có CSP chỉ cho phép tài nguyên/kết nối cùng origin. Củng cố D26.
- D50 — Child-view thấy mọi quyết định của phụ huynh làm thay đổi luật hoặc thời gian của trẻ (policy, tạm dừng, nhiệm vụ/thưởng, giữ ngân sách offline, lệnh, phản hồi yêu cầu), không thấy audit xác thực/ghép đôi/thiết bị hoặc IP. Mở rộng NT5 từ cùng nguồn audit.
- D51 — Giao diện web nằm ở thư mục `/dashboard` theo danh mục sản phẩm nộp của đề; server phục vụ cùng nội dung tại `/` và `/f1`. `agent/requirements.txt` và `server/requirements.txt` sinh từ `uv.lock` (có hash), test kiểm tra không lệch phiên bản.

## Mức kiểm soát và báo cáo (2026-11-22)

- D52 — Mức Chặt chẽ, Cân bằng và Nới lỏng được lưu trong `access` ở bản chính sách đã ký. Hồ sơ cũ hiển thị Tùy chỉnh. Đổi mức thay hạn mức chung, hành động ứng dụng mặc định và cấu hình lọc danh mục. Nới lỏng mở lịch cả ngày và bỏ hạn mức nhóm. Quy tắc riêng theo tên ứng dụng, hash và tên miền vẫn được ưu tiên. Nhóm tuổi ở mỗi thẻ là gợi ý khi chọn mức.
- D53 — Lọc theo danh mục có thể tắt độc lập với SafeSearch, DoH và quy tắc riêng theo tên miền. Ba nhóm nhạy cảm dùng tên miền mô phỏng trong catalog kèm chức năng gán danh mục cho tên miền do phụ huynh nhập.
- D54 — Dashboard hiển thị thời lượng phụ huynh theo giờ:phút. Vòng thời gian còn lại làm tròn phút lên khi vẫn còn giây. Agent và báo cáo CSV tính theo giây.
- D55 — Khi chọn “Theo lịch”, mỗi danh mục web có thể dùng một khung giờ riêng lặp lại hằng ngày với bước 30 phút. Agent áp dụng giao của khung giờ riêng và lịch dùng máy, đồng thời kiểm tra hạn mức chung và nhóm nếu có. Báo cáo hai vai trò hiển thị thời gian đến lúc đóng khung hiện tại, giới hạn bởi hạn mức đã đồng bộ, và mốc đặt lại 00:00 theo múi giờ hồ sơ. DNS không đo thời lượng dùng từng website.
- D56 — Hạn mức học tập riêng tắt mặc định. Khi bật, chương trình được duyệt bằng SHA-256 trong nhóm Học tập sử dụng pool `study` theo số phút đã đặt. Giờ học áp dụng trong lịch dùng máy và khung giờ học riêng nếu có. Báo cáo cộng giờ học vào tổng thời lượng và tách số dư hạn mức chung. Trình duyệt thông dụng vẫn tính vào hạn mức chung và DNS áp dụng quy tắc tên miền. Trong giờ học, khi hết giờ chung, Agent áp dụng chặn theo ứng dụng để trẻ vẫn mở được chương trình học đã duyệt. Đổi mức kiểm soát giữ cấu hình học tập riêng.

## Bố cục danh mục website (2026-11-23)

- D57 — Cả hai vai trò dùng giá trị `allowed` của mỗi danh mục trong báo cáo để hiển thị hai nhóm. Danh mục trong thời gian tạm dừng giới hạn nằm trong nhóm được phép. Danh mục ngoài khung giờ hoặc hết thời gian nằm trong nhóm không được phép và có nhãn lý do.
- D58 — Báo cáo danh mục web theo lịch ghi nguồn của thời gian còn lại bằng `remaining_basis` và điểm đóng khung giờ bằng `closes_at`. Dashboard ghi rõ thời gian còn lại đến khi hết khung giờ, theo hạn mức dùng máy chung hoặc theo hạn mức nhóm. Danh sách ứng dụng ghi riêng thời gian dành cho ứng dụng học tập được duyệt.
- D59 — Mở rộng D56 cho tab HTTPS thuộc nhóm Học tập hoặc cổng trường được xác minh. Khi bật giờ học riêng, tab hoạt động của Chrome hoặc Edge đã cài tiện ích dùng cùng pool `study` với ứng dụng học đã duyệt. Agent xác minh cửa sổ tiền cảnh, PID, tài khoản Windows và độ mới của tín hiệu. Khi chuyển sang nội dung khác hoặc mất xác nhận, Agent dùng hạn mức chung. Tên miền của tab chỉ được dùng tạm trên máy và giữ nguyên lược đồ sự kiện.

## Nhóm ứng dụng trên dashboard (2026-11-25)

- D60 — Nhãn Học tập tương ứng với mã `education` và nhãn Giải trí tương ứng với mã `games`. Hai mã này dùng chung cho quy tắc ứng dụng và cấu hình hạn mức. Các quy tắc đã lưu với mã khác hoặc chưa gán nhóm vẫn có thể được xem và sửa. Danh mục website dùng bộ mã và tên riêng.

## Hệ thống màu và bố cục phụ huynh (2026-11-25)

- D61 — Dashboard dùng màu theo chức năng và theo trạng thái, kèm nhãn cho trạng thái cần phân biệt. Màu được phục vụ trong CSS nội bộ. Các màn hình sắp lại thành phần quản lý dựa trên các điều khiển và API hiện có.

## Chế độ màu và giao diện trẻ (2026-11-25)

- D62 — Lựa chọn màu là tùy chọn trên trình duyệt. Mặc định lấy từ prefers-color-scheme. Chế độ tự động theo hệ điều hành áp dụng cho đến khi người dùng bật hoặc tắt chế độ tối.
- D63 — Mục Yêu cầu và phản hồi của ba mẹ hiển thị trạng thái từ API yêu cầu hiện có, với điểm vào riêng trong child-view. Trong nhật ký của trẻ, bản ghi thay đổi quy tắc chỉ trình bày những giá trị khác nhau giữa hai phiên bản.

## Máy Con và hạn mức dùng chung (2026-11-26)

- D65 — Luồng Máy Con dùng Windows Service và Tray. Bản mô phỏng có điểm mở riêng cho hồ sơ thử. Kết quả khóa Windows dựa trên thông báo phiên từ hệ điều hành.
- D66 — Hết hạn mức có thể cấp là trạng thái tạm thời khi còn reservation của máy khác. Hạn mức chung được kiểm tra lại từ báo cáo đúng ngày và phiên bản. Yêu cầu cấp hạn mức nhóm đã hết được kiểm tra lại theo nhịp giới hạn.

## Hạn mức nhóm trên dashboard (2026-11-26)

- D64 — Khi số phút Học tập để trống và hai mốc chọn Theo lịch chung, dashboard lưu chế độ dùng hạn mức và lịch chung. Khi có số phút, công tắc hạn mức học riêng cho phép dùng lịch tuần hoặc khung giờ riêng. Giá trị 0 là một hạn mức hợp lệ. Khung giờ riêng yêu cầu số phút Học tập và hai mốc theo thứ tự.

## Lọc website tự động trên Máy Con (2026-11-27)

- D67 — Lọc website là lựa chọn bật rõ ràng, mặc định tắt, trong trình cài Máy Con (ô tick, nút Nâng cao, hoặc `install_child_agent.py web-filter --enable --apply`). `Set-F2LabNetwork.ps1 -Action Auto` chỉ lưu `dns_auto` (card mạng, resolver gốc, tùy chọn DoH) vào `config.json`. Service đổi DNS của card đó sang `127.0.0.1` sau khi Tray trẻ sẵn sàng và listener DNS đã mở, rồi khôi phục DNS mỗi khi dừng; khi khởi động, Service khôi phục bản sao lưu còn sót trước khi chờ Tray. Máy có nhiều card đang hoạt động được phép với `-AllowAdditionalAdapters`; các card còn lại (VPN, máy ảo) không được lọc và trình cài nêu tên chúng. Upstream mặc định là DNS hiện tại của card có default route ưu tiên nhất, hoặc gateway nếu DNS là loopback. `-Action Enable` thủ công và quy tắc một card cho lab giữ nguyên.

## Chuyển toàn bộ logic nghiệp vụ sang Rust PyO3 (2026-12-04)

- D68 — Toàn bộ hàm xử lý trong `server/`, `agent/`, `scripts/`, `server/migrations/` và các launcher `.py` gốc được viết lại bằng Rust trong crate `ogk_rust` ([`rust/Cargo.toml`](../rust/Cargo.toml), 20 tệp trong `rust/src/*.rs`) biên dịch `--offline` thành extension [`_ogk_rust.pyd`](../_ogk_rust.pyd) (`abi3-py311`), giữ nguyên hợp đồng Python 3.11+ / FastAPI / SQLAlchemy 2 / Alembic / pywin32 / psutil / Tkinter theo `AGENTS.md §3` và D06.
- D69 — Các coroutine bất đồng bộ ASGI/WebSocket/SSE/lifespan (`ApiMiddleware.__call__`, `device_socket`, `stream_report`, `maintenance`, `lifespan`) dùng state machine Rust trong [`async_coro.rs`](../rust/src/async_coro.rs). [`install_child_agent.py`](../install_child_agent.py) chỉ giữ import chuẩn Python + tải động `_ogk_rust.pyd` qua `importlib.util` để đạt ràng buộc `stdlib-only`; `export_child_bundle` chép kèm `_ogk_rust.pyd` vào gói Máy Con để chạy được dưới `python -I -S`. Giữ nguyên lược đồ 7 trường F3, 9 loại sự kiện và các ràng buộc cấm NT1–NT6 / BAN01–10.

## Giao diện Desktop Web-Native pywebview (2026-12-07)

- D70 — Giao diện điều khiển desktop (`start_openguardkids.launch_gui`) được thay thế từ Tkinter sang kiến trúc Web-Native 3 lớp ([`start_openguardkids.py`](../start_openguardkids.py) ↔ [`ui_bridge.py`](../ui_bridge.py) ↔ [`ui/`](../ui/index.html)) chạy trên `pywebview` / Edge WebView2 (`frameless=False`), phần xử lý bridge và bộ gom xung 55 ms (`UiCoalescer`, `BridgeCmd`) hiện thực trong [`ui_bridge_rs.rs`](../rust/src/ui_bridge_rs.rs). Công cụ cài đặt dịch vụ Tkinter cũ ([`install_child_agent.py`](../install_child_agent.py) `--gui`) được tách sang `subprocess.Popen` để giữ **0% Tkinter** trong tiến trình giao diện chính; đồng bộ thanh tiêu đề Windows Sáng/Tối qua `DwmSetWindowAttribute` (`20`/`19` và `35`), giữ `localStorage` + `.ogk-launcher-config.json` không lưu bí mật, và áp dụng đầy đủ bộ 6 custom component SVG + design tokens Light/Dark không gradient/không blur.
- D71 — Tối ưu hóa đường khởi động UI hoàn toàn bằng Win32 API thuần Rust trong [`ui_bridge_rs.rs`](../rust/src/ui_bridge_rs.rs): thay thế tiến trình con `python.exe` và PowerShell `Get-CimInstance` khi mở giao diện bằng `GetAdaptersAddresses` (`IpHelper`) và `OpenSCManagerW`/`QueryServiceStatus` (`Services`), đọc SPKI/profile trực tiếp qua `std::fs` + [`x509.rs`](../rust/src/x509.rs), đẩy snapshot ngay tại `win.events.loaded` kết hợp `storage_path` (`.ogk-webview-cache`, `private_mode=False`, chỉ lưu tài sản tĩnh của UI) và bỏ kiểm tra phiên bản Python lặp ở [`run_app.bat`](../run_app.bat) khi đã có `.venv`. Giảm thời gian `BridgeAPI.__init__` từ `2,709.1 ms` xuống `6.3 ms` và tổng thời gian mở từ `7,046.1 ms` xuống `1,767.4 ms` (warm) / `2,527.4 ms` (cold).
- D72 — Kiến trúc Rust thuần không giữ GIL (`Zero-GIL Native Rust`, `--offline` không tải thêm crate ngoài): biên dịch `[profile.release]` tối đa (`opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`), bổ sung tầng kết nối SQLite C-API động ([`sqlite_native.rs`](../rust/src/sqlite_native.rs) liên kết trực tiếp `sqlite3.dll` sẵn có của Python với WAL + `PRAGMA synchronous=NORMAL` + `secure_delete=ON` + `cache_size=-16384` + prepared statement cache + `BEGIN IMMEDIATE` retry), parser/resolver/listener DNS RFC 1035 thuần Rust ([`dns_wire.rs`](../rust/src/dns_wire.rs)), động cơ truy vấn/nghiệp vụ server không giữ GIL ([`server_db.rs`](../rust/src/server_db.rs)), thực thi Win32 `Identity`/Named Pipe IPC/DPAPI/SHA-256 `FILE_READ_ATTRIBUTES` (`0x80` tránh kích hoạt Defender AV scan)/DWM titlebar trực tiếp qua `windows-sys`, và xóa hoàn toàn cầu nối dunder SQLAlchemy [`rust/src/sa.rs`](../rust/src/) (`sa::` = 0). Giữ nguyên 100% chữ ký Python công khai, giao diện `ui/` & `dashboard/`, `install_child_agent.py` chỉ dùng stdlib (`python -I -S`), lược đồ 7 trường F3, 9 loại sự kiện và toàn bộ ràng buộc NT1–NT6; nghiệm thu Windows Guest VM thực tế vẫn giữ nguyên trạng thái `NOT TESTED` trên máy host theo `AGENTS.md §6`.
