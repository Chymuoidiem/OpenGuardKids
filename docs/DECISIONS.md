# Quyết định thiết kế OpenGuard Kids

Ngày lập: 2026-11-12. Phạm vi: giai đoạn 0, chỉ phân tích và thiết kế. Tài liệu này không phải bằng chứng chức năng đã chạy. Nguồn gốc là [DOCX](requirements/DoAn_UD_QL_SD_PC_TreEm.docx), [MASTER_PROMPT](MASTER_PROMPT.md) và [AGENTS](../AGENTS.md). Các định vị TnRm trong ma trận là bảng n, hàng m của DOCX theo thứ tự XML, tính cả hàng tiêu đề.

## Kết nối WebSocket của Máy Con (28/12/2026)

Agent đợi gửi xong yêu cầu HTTP Upgrade trước khi đọc phản hồi TLS. Nếu kết nối đóng trước khi gửi, luồng đọc cũng được giải phóng. Cách này giữ nguyên xác minh chứng chỉ, SPKI pin, giới hạn kết nối và thời gian chờ. Khi nâng phiên bản `websockets`, chạy lại hai ca `test_wss_*` để kiểm tra thứ tự đọc, ghi và kết thúc luồng.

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

## Chặn website đang mở mà không cần mở lại trình duyệt (2026-12-12)

- D68 — Khi lọc website đang chạy, DNS proxy báo cho Agent các địa chỉ IPv4 đã trả về cho mỗi tên miền được phép (chỉ giữ trong bộ nhớ, tối đa 1024 tên, 15 phút; không lưu xuống đĩa, không gửi server). Mỗi giây Agent đánh giá lại các tên miền này; tên miền nào vừa chuyển sang **chặn** (quy tắc phụ huynh, danh mục, lịch hoặc hết hạn mức) thì các kết nối TCP cổng 80/443 tới các địa chỉ đó **của tiến trình trong phiên của trẻ** bị đóng bằng `SetTcpEntry(DELETE_TCB)`, lặp lại trong 90 giây — dài hơn TTL DNS tối đa 60 giây — để lần phân giải kế tiếp của trình duyệt nhận NXDOMAIN. Vì chỉ đóng được kết nối IPv4, proxy không trả bản ghi AAAA cho tên miền đang được lọc; và vì QUIC (UDP 443) không đóng được, Service thêm quy tắc tường lửa `OpenGuard Kids - QUIC (UDP 443)` chặn UDP 443 đi ra khi lọc chạy, gỡ khi dừng và khi gỡ cài đặt; trình duyệt tự chuyển sang TCP. Trang khác dùng chung địa chỉ CDN với trang bị chặn có thể bị ngắt kết nối và tự kết nối lại. Phương án ghi `URLBlocklist` của Edge/Chrome đã bị loại sau khi thử trên Edge 159: trình duyệt đang mở chỉ đôi khi nhận thay đổi (3–22 giây hoặc không trong 75–120 giây, kể cả khi gọi `RefreshPolicyEx`).

## Tailscale và đăng nhập Windows lần đầu (2026-12-13)

- D69 — Máy Mẹ đọc trạng thái Tailscale cục bộ, bỏ danh sách thiết bị khác và chỉ lấy IPv4 khi VPN đang chạy. Với địa chỉ trong dải 100.64.0.0/10, cả giao diện và dòng lệnh đều giới hạn máy chủ vào IP đã chọn. Dùng `--bind-ip` để giới hạn theo IP khác. Launcher giữ nguyên cấu hình mạng và báo lỗi khi cổng đã có tiến trình lắng nghe. [Cách chạy](TAILSCALE.md)
- D70 — Cho Windows tối đa 60 giây sau khi khởi chạy Tray để tạo vùng thông báo. Tray thử đăng ký lại biểu tượng mỗi 500 ms trong thời gian chờ. Service chỉ khởi tạo Agent sau tín hiệu xác thực đầu tiên. Sau khi đã kết nối, vẫn dừng khi mất tín hiệu đủ 3 giây hoặc phiên thay đổi.

## Tổ chức thư mục gốc (13/12/2026)

- D71 — `run_app.bat` là điểm khởi chạy chung cho giao diện, máy chủ LAN, trình cài và kiểm thử. Gói cài Máy Con vẫn tự tạo tệp batch riêng. `server.app.serve` xử lý lỗi ngắt kết nối Windows trước đây do script trung gian đảm nhiệm.
- D72 — Cài mới lưu dữ liệu, khóa và chứng chỉ trong `data/`. Bản cũ vẫn dùng đường dẫn cũ khi đã có dữ liệu. Nếu có hai bộ dữ liệu cùng chế độ, dừng để tránh nhầm khóa hoặc bỏ sót nhật ký xóa. Liên kết đến kết quả kiểm thử cũ trỏ về phiên bản tương ứng trong Git.

## Tiện ích trình duyệt đóng ngay tab của trang vừa bị chặn (2026-12-13)

- D73 — Khi lọc website đang chạy, tiện ích trình duyệt của OpenGuard Kids (`agent/study_extension`, trước chỉ dùng cho giờ học) cũng gửi tên miền HTTPS của tab đang ở tiền cảnh cho Agent qua `127.0.0.1:47871`, kể cả khi hồ sơ không bật giờ học. Agent vẫn chỉ nhận tín hiệu từ trình duyệt tiền cảnh trong phiên của trẻ (`browser_peer`), giữ tên miền trong bộ nhớ, không lưu URL. Nếu `DomainFilter` đang chặn tên miền đó (quy tắc phụ huynh, danh mục, lịch hoặc hạn mức), Agent trả `blocked` kèm tên trang và lý do; tiện ích thay tab bằng trang thông báo của tiện ích (`blocked.html?kind=site`) trong khoảng 1 giây, không cần trẻ tải lại. Thông báo khay và sự kiện `blocked_domain` dùng chung đường ghi của chặn DNS. Ngắt kết nối (D68, `connection_cutter`) vẫn là lớp dự phòng cho trình duyệt không cài tiện ích. Tiện ích phải được cài trong hồ sơ trình duyệt của trẻ (Chế độ nhà phát triển → Tải tiện ích đã giải nén) vì Chrome/Edge chỉ cho cài tự động tiện ích từ cửa hàng và không mở địa chỉ `edge://` được truyền từ bên ngoài; không sửa tệp cấu hình được bảo vệ của trình duyệt. Khay của trẻ hiện thẻ "Tiện ích trình duyệt" khi lọc website chạy (đã kết nối hay chưa, theo tín hiệu hợp lệ gần nhất từ tiện ích) và cửa sổ hướng dẫn từng bước có nút mở trình duyệt, chép `edge://extensions` và chép đường dẫn thư mục. Phụ huynh chọn cài có hướng dẫn, không đăng tiện ích lên cửa hàng. Thông báo quyền riêng tư cho trẻ nói rõ tiện ích chỉ gửi tên miền của tab đang mở cho ứng dụng trên máy. Mở khóa tạm thời (`override_until`) không gỡ chặn website, giống bộ lọc DNS.

## Mật khẩu demo.parent trong Trung tâm điều khiển (2026-12-13)

- D74 — Trung tâm điều khiển hiện mật khẩu `demo.parent` (ẩn mặc định, nút Hiện/Sao chép) khi `run_app.ps1` tạo tài khoản (đọc dòng "Mật khẩu LAN mới" hoặc mật khẩu mẫu localhost trong nhật ký) và có nút "Đặt lại". Server chỉ lưu hash Argon2 nên không đọc lại được mật khẩu cũ và không lưu mật khẩu dạng rõ ra đĩa. "Đặt lại" chạy `python -m server.seed.reset --database-url ...` trên đúng CSDL của chế độ đang chọn (tệp cũ ở thư mục gốc, nếu không thì `data/<lan|demo>.sqlite3`, giống `run_app.ps1`): chỉ áp dụng cho `demo.parent`, tạo mật khẩu ngẫu nhiên 16 ký tự, xóa khóa đăng nhập sai và đăng xuất mọi phiên Web đang mở của tài khoản đó.

## Khay treo hoặc mạng chậm khi đổi Wi-Fi (2026-12-13)

- D75 — Thay phần "dừng khi mất tín hiệu đủ 3 giây hoặc phiên thay đổi" của D70. Khay mất pulse 3 giây thì Agent vẫn ngừng theo dõi và thực thi ngay như trước (lease của `TrayBridge`). Service không dừng nữa mà đóng tiến trình khay cũ và mở khay mới trong cùng phiên; theo dõi chỉ chạy lại sau pulse xác thực đầu tiên của khay mới (NT1). Tối đa 5 lần khởi động lại trong 10 phút, quá mức này hoặc khay mới không hiện trong 60 giây thì Service dừng như cũ. Khi phiên console đổi sang tài khoản khác (ví dụ phụ huynh), Service chờ phiên của trẻ quay lại như lúc mới khởi động, không thu thập gì trong lúc chờ. Lý do: trên laptop thật, khay ngừng phản hồi vài giây lúc đổi Wi-Fi làm Service dừng hẳn và trẻ không còn khay cho tới khi quản trị viên chạy lại dịch vụ; trên VM, tạm dừng tiến trình khay 6 giây tái hiện đúng lỗi.
- D76 — Bộ đếm chờ grant online đầu tiên tối đa 12 giây (`FUNDING_WAIT_SECONDS`, trước là 3 giây) trước khi coi máy hết ngân sách. Trong lúc chờ không trừ giờ và không khóa; server trả `quota_exhausted` hoặc máy mất mạng thì vẫn khóa ngay. Mở khóa Windows, hết tạm dừng và kết nối lại đều bắt đầu một lượt chờ mới (`Counter.restart_funding_wait`). Trước đây hạn chờ cũ còn lưu sau khi khóa, nên trẻ đăng nhập lại là bị khóa ngay dù hồ sơ còn giờ, cho tới khi phụ huynh cộng giờ. Mỗi yêu cầu HTTPS của Agent mở kết nối TLS mới, khoảng 0,5 giây qua điểm phát di động và Tailscale DERP, nên 3 giây không đủ cho các lệnh điều khiển và yêu cầu lease đầu tiên.

## HTTPS của Tailscale cho trình duyệt (2026-12-15)

- D77 — Khi Máy Mẹ dùng IP Tailscale và mạng Tailscale đã bật MagicDNS + HTTPS Certificates, launcher chạy `tailscale cert` để lấy chứng chỉ Let's Encrypt cho tên `<máy>.<tailnet>.ts.net`. Trình duyệt mở `https://<tên>:<cổng>` nên điện thoại không cần cài CA riêng. Server chọn chứng chỉ theo SNI trên cùng cổng. Tên Tailscale nhận chứng chỉ công khai. Agent kết nối bằng IP nên không gửi SNI và vẫn nhận chứng chỉ LAN có SPKI pin (D33 không đổi). Gói Máy Con giữ origin IP. Server chấp nhận cả hai origin cho kiểm tra Origin/CSRF (`OGK_EXTRA_ORIGINS`). Chứng chỉ được nạp lại khi tệp đổi, cặp tệp lỗi giữ chứng chỉ cũ. Trong lúc chạy, server gọi `tailscale cert` 12 giờ một lần để gia hạn. Launcher không đổi cấu hình Tailscale. Khi HTTPS chưa bật hoặc lấy chứng chỉ lỗi, hệ thống giữ cách cũ (IP + CA riêng) và báo lý do. Lý do không pin chứng chỉ Let's Encrypt cho Agent: khóa và chuỗi CA có thể đổi mỗi lần gia hạn 90 ngày. Đánh đổi: tên máy và tên tailnet xuất hiện công khai trong nhật ký Certificate Transparency. Điện thoại cần bật DNS của Tailscale để phân giải tên.

## Bảo toàn kết nối của Agent cũ (2026-12-16)

- D78 — Bổ sung D77. Trình duyệt và Agent cũ có thể gửi cùng tên SNI. Khi tên đó có trong chứng chỉ LAN, launcher tiếp tục dùng CA riêng và giữ nguyên SPKI pin. Chỉ dùng `--agents-use-ip` sau khi xác nhận mọi Agent từng dùng tên này đã chuyển sang IP. Xác nhận có hiệu lực trong một lần khởi động. Tách `--prepare-only` cho gói Máy Con khỏi `--prepare-for-server` của launcher để tránh xin chứng chỉ công khai khi chỉ xuất gói.
- D79 — Kiểm tra tên trong SAN, thời điểm bắt đầu và kết thúc hiệu lực cùng cặp khóa trước khi thay chứng chỉ SNI đang dùng. Không thay nếu tệp thay đổi trong lúc đọc. Thử lại khi có kết nối mới.

## Bảng của trẻ trên Windows (2026-12-16)

- D80 — Khay Windows và chế độ mô phỏng dùng chung giao diện Tkinter trong `agent/child_board.py`. Bảng lấy biệt danh, lịch, hạn mức và nhóm web từ báo cáo minh bạch giới hạn theo hồ sơ. Không cần đăng nhập trình duyệt của phụ huynh. Đồng hồ ưu tiên bộ đếm trên máy khi có số liệu hợp lệ. Vòng tím biểu diễn phần hạn mức chung đã dùng theo lần đồng bộ, cùng cách tính với web. Giờ học riêng xuất hiện trong tổng thời gian sử dụng và được ghi riêng.

## Nội dung trẻ có thể sử dụng (2026-12-16)

- D81 — NT4 yêu cầu nêu lý do và người đặt luật khi chặn. NT5 cho phép trẻ xem báo cáo và lịch sử thay đổi. Bảng Máy Con chủ động hiển thị thêm danh mục web như chế độ xem của trẻ. Quy tắc riêng của ứng dụng và tên miền nằm ở màn hình chi tiết. Không gửi mã băm ứng dụng hay định danh phụ huynh qua bảng này. Khi danh sách vượt giới hạn 128 KiB của kênh liên lạc với Tray, rút gọn phần hiển thị còn tối đa 5 ứng dụng và 5 tên miền, kèm thông báo. Các luật thực thi vẫn giữ nguyên.

## Xem trước trên web (2026-12-16)

- D82 — Phụ huynh xem trước hồ sơ trong cùng phiên. Mỗi yêu cầu xem trước chỉ được đọc dữ liệu dành cho trẻ thuộc đúng hồ sơ. Người cầm thiết bị có thể quay lại trang quản lý nên phụ huynh giữ thiết bị khi xem. Máy Con dùng ứng dụng Windows để xem và gửi yêu cầu. Ghép đôi và kết nối lại không tự mở trình duyệt. Giữ API cấp phiên child-view cũ để tương thích với các luồng đọc.

## Đồng bộ giao diện ngày 17/12/2026

- D83 — Trình duyệt phân trang yêu cầu theo cặp thời điểm và ID để xử lý được nhiều yêu cầu trong cùng giây. Giữ cấu trúc phản hồi của thiết bị. Luồng SSE của phụ huynh chỉ gửi số lượng nhiệm vụ theo trạng thái. Khi số lượng thay đổi, dashboard đọc danh sách theo hồ sơ đang chọn.
- D84 — Dùng chung số liệu báo cáo cho trẻ và phụ huynh. Chỉ gửi loại thay đổi, thời điểm, phiên bản và nhóm quy tắc qua nhật ký của Tray. Khi bản tin vượt 128 KiB, rút gọn danh sách hiển thị và thông báo cho trẻ. Giữ nguyên lệnh, đồng hồ, dữ liệu nguồn và chính sách thực thi.
- D85 — Bản xem trước và phiên child-view đọc hạn mức từ cùng phép tính với báo cáo trực tiếp. Không tạo dòng trong sổ hạn mức hoặc trả mã giữ chỗ cho hai chế độ này.

## Giao diện Desktop WebView2 và chủ đề lễ hội trên nhánh UI (18/12/2026)

- D86 — Tầng hiển thị Desktop (`ui/*`, `server/app/desktop_shell.py`, `server/app/desktop_bridge.py`, `start_openguardkids.py`) chạy trên Edge WebView2 qua `pywebview` thuần Python kết hợp `ctypes` đồng bộ màu thanh tiêu đề Windows DWM (4 bảng màu Sáng/Tối × Mặc định/Giáng sinh) và gom thông điệp đẩy UI chu kỳ 55 ms. Chế độ `--demo-child` và môi trường thiếu `ui/index.html` (như gói cài Máy Con đã xuất) tự động chuyển về giao diện Tkinter sẵn có (`ChildBoard`) mà không sửa đổi `agent/*` hay `install_child_agent.py`.
- D87 — Đồng bộ nhạc và mùa lễ hội (`/festive-audio/*`, `server/app/festive_sync.py`) tách biệt khỏi `/api/v1/*` (`include_in_schema=False`), phát MP3 trên Web bằng `fetch` + Web Audio API dưới nguyên trạng `DASHBOARD_CSP` (`connect-src 'self'`), ưu tiên một nguồn phát trên cùng máy (Web ưu tiên, Desktop nhường quyền qua HTTPS gắn SPKI pin `agent.transport.spki_pin`), không dùng CDN hay tài nguyên mạng ngoài.

## Giao diện Giáng sinh trên Bright (18/12/2026)

- D88 — Chỉ lưu mùa web khi người dùng chọn. Trình cài đặt độc lập đọc cấu hình giao diện cục bộ khi khởi động. Bảng của trẻ dùng giao diện cố định theo D90. Màu nền tối Giáng sinh lấy theo `ui/tokens.css` (#040B07), thanh tiêu đề theo `desktop_shell.py` (0x00050604). Trang báo chặn nhận `season=christmas` khi được yêu cầu rõ ràng.
- D89 — Trong chế độ Giáng sinh sáng, dùng chung một ảnh WebP trong suốt lưu trên máy chủ Bright. Tách ba vùng ảnh bằng CSS để bố trí xe tuần lộc, cụm nhà và cây thông theo chiều rộng màn hình. Giữ nguyên tùy chọn mùa và giao diện tối.
- D90 — Bảng Máy Con, khay Windows và cửa sổ Tk dùng giao diện của `934c8ec`, độc lập với chủ đề WebView2. Cửa sổ Tk phục vụ cả bản mô phỏng và chế độ dự phòng.

## Khử răng cưa UI Máy Trẻ, Layer Blur Web Dashboard & Đồng bộ mùa 2 chiều (18/12/2026)

- D91 — Bảng Máy Con (`agent/child_board.py`, `agent/tray.py`, `launch_tk_gui()`) bật Windows High-DPI Awareness (`SetProcessDpiAwarenessContext(-4)` -> `SetProcessDpiAwareness(2)` -> `SetProcessDPIAware()`) trước `tk.Tk()`, khử răng cưa 4× supersampling theo `dpr` cho góc bo `panel()`, vòng thời lượng `160×160`, biểu tượng sao cổ điển và các họa tiết Giáng sinh (tự động dùng `Pillow` `LANCZOS` khi có, hoặc bộ rasterizer PNG RGBA 4×4 thuần `stdlib` `zlib`/`struct` khi môi trường `.venv` không cài `Pillow`). Giao diện mặc định giữ nguyên 100% bố cục và màu sắc cũ, chỉ bổ sung nút độc lập `"❄ Giáng sinh: Tắt/Bật"` trên thanh header ngoài `ui.content`, lưu cấu hình riêng tại `%LOCALAPPDATA%\OpenGuardKids\child_ui_prefs.json` (tách biệt hoàn toàn khỏi `.ogk-launcher-config.json`).
- D92 — Web Dashboard (`dashboard/index.html`, `dashboard/dashboard.js`) giữ nguyên 100% nền mới và bổ sung lớp `.festive-edge-blur` (`backdrop-filter: blur(2.5px)` + `mask-image: radial-gradient(...)` trong suốt vùng trung tâm) cùng tuyết bokeh tiền cảnh mềm trong cùng vòng `requestAnimationFrame` hiện có, chỉ kích hoạt khi `[data-season="christmas"]`, `z-index` (19–20) nằm dưới mọi modal/dialog/popover/toast (`z-index: 45`), fade mượt `350ms` rồi dừng hẳn vòng vẽ (`0% CPU`) khi tắt hoặc khi bật `prefers-reduced-motion` / `forced-colors` / ẩn tab.
- D93 — Đồng bộ mùa 2 chiều lấy `.ogk-launcher-config.json` (`season` + `season_seq` tăng dần) và `server/app/festive_sync.py` làm nguồn trung tâm duy nhất cho Desktop WebView2, mọi tab Web Dashboard và Trình cài đặt: Web `seasonPreference.setExternal` luôn ghi đè `localStorage` cũ theo `season_seq`, chống vòng lặp ping-pong bằng kiểm tra trạng thái/revision ở cả Web, Server và Desktop Bridge; giao diện Máy Trẻ hoàn toàn tách biệt khỏi luồng ép tắt này.

## Sửa lỗi theo ghi chú kiểm thử 18/12/2026 (19/12/2026)

- D94 — Mất liên lạc với Máy Mẹ không khóa Máy Con (người dùng chọn ngày 19/12/2026, thay hành vi "khóa sau khoảng 20 giây" trong TAILSCALE.md). Khi Agent đang ở trạng thái mất kết nối (`offline_since`) và không có ngân sách offline của ngày đó, `Counter.step(disconnected=True)` tính giờ trên máy (`daily_consumed`, sự kiện app_start/app_stop, cảnh báo 10/5/1 phút) và trừ dần thời gian còn lại đã biết từ server. Chỉ khóa khi phần đó về 0, khi server đã báo hết quỹ chung, ngoài khung giờ hoặc khi ngân sách offline phụ huynh cấp đã dùng hết. Không biết số dư (chưa đồng bộ lần nào trong ngày) thì fail-open. Không tạo thêm thời gian; phần dùng lúc mất mạng chưa có ngân sách không được trừ vào ledger server. Lỗi HTTP (kể cả 429) vẫn được tính là mất kết nối như trước.
- D95 — Phụ huynh duyệt yêu cầu "Báo trang bị chặn nhầm" thì server thêm (hoặc đổi thành) quy tắc **Cho phép** cho tên miền đó kèm tên miền con, lý do "Bố mẹ đã duyệt báo chặn nhầm của em.", phát hành phiên bản chính sách mới trong cùng giao dịch với quyết định, ghi audit `policy.updated` và đẩy tới thiết bị như một lần sửa Lọc website. Từ chối không đổi quy tắc. Lặp lại quyết định không tạo phiên bản mới. Đủ 200 quy tắc tên miền thì trả 409 và yêu cầu vẫn chờ.
- D96 — Bảng của trẻ ghi thông báo vào trang **Nhật ký thông báo** (trong bộ nhớ, tối đa 200 dòng, gộp dòng trùng trong 60 giây, mất khi ứng dụng khởi động lại; không gửi server — NT3). Thông báo chặn không còn đưa trẻ về trang chính hay bật cửa sổ; bong bóng Windows cho cùng ứng dụng/tên miền tối đa 5 phút một lần. Cảnh báo giờ, nhắc mắt, lệnh khóa và trả lời của phụ huynh vẫn hiện bong bóng (F104, NT01). Lỗi dữ liệu khi vẽ một trang chỉ hiện thông báo thay cho trang; vòng cập nhật của Tray luôn tự lên lịch lại để Service không coi Tray đã mất. Mở trang con tự cập nhật tối đa 15 giây một lần. Nhiệm vụ đổi ngay sang "Đã gửi · Chờ bố mẹ duyệt" khi trẻ bấm gửi (tối đa 30 giây trước khi server xác nhận).
- D97 — Thêm lệnh `cancel_unlock` (Hủy mở giới hạn tạm thời, migration `0007`): Agent xóa `override_until`, lịch và hạn mức áp dụng lại ngay, không tự khóa. Lệnh này thay thế `unlock` còn chờ như `cancel_lock` thay `lock_now`. Dashboard có dòng lệnh riêng và nút **Hủy** cạnh lệnh `unlock` còn hiệu lực trong 15 phút. Agent cũ chưa biết loại lệnh mới nên cần cài lại gói Máy Con.
- D98 — Launcher (WebView2) tạo tài khoản phụ huynh trực tiếp trên cơ sở dữ liệu cục bộ qua `server/seed/register.py` (cùng ràng buộc với `/auth/register`, mật khẩu qua stdin, audit `parent.registered`), thay đoạn PowerShell trong README. Hộp thoại **Thông tin trẻ em** tạo hồ sơ qua `POST /children` bằng phiên phụ huynh đã đăng nhập (TLS ghim SPKI, CSRF) với biệt danh và mức kiểm soát; không hỏi tên thật, ngày sinh hay ảnh. Đăng nhập `demo.parent` với mật khẩu trống dùng mật khẩu launcher đang biết; launcher chỉ tự đăng nhập khi đã biết mật khẩu, không đoán. LAN vẫn dùng mật khẩu ngẫu nhiên; README ghi `DemoPassword123!` cho localhost.
- D99 — Các thành phần giao diện Windows chạy dưới tài khoản trẻ (Widgets, WidgetService, WebView2, Start, Search, TextInputHost, RuntimeBroker…) được miễn chặn như ứng dụng thiết yếu, chỉ khi tệp nằm trong `%SystemRoot%`, gói `Microsoft*` của `WindowsApps` hoặc `EdgeWebView` và thuộc SYSTEM/Administrators/TrustedInstaller. Trước đây hồ sơ "chỉ cho phép ứng dụng trong danh sách" đóng Widgets liên tục, Windows mở lại và Tray nhận thông báo chặn mới mỗi lần. Bản sao cùng tên ở nơi khác vẫn bị xét như ứng dụng thường (giữ D45).
- D100 — (20/12/2026, theo lựa chọn của người dùng, thay một phần D98) Launcher không còn đăng nhập phụ huynh. Tab **Tài khoản phụ huynh** chỉ có **Tạo tài khoản phụ huynh** và nút **Mở trang web quản lý**. Thêm hồ sơ trẻ, tạo mã ghép đôi và xem thiết bị chỉ làm trên trang web quản lý, nơi đã có xác minh 2 bước và nhật ký. Gỡ các hàm bridge `parent_login`, `parent_logout`, `create_child_profile`, `generate_pairing_code`, `list_parent_devices` và việc tự đăng nhập `demo.parent` khi bật Server. Giữ xác thực phụ huynh khi mở khóa chế độ Máy Con mô phỏng và menu dòng lệnh `run_cli_menu`.
- D101 — (20/12/2026) Launcher liệt kê tài khoản phụ huynh của Server LAN / VM và localhost (`server/seed/accounts.py list`: tên, ngày tạo, số hồ sơ trẻ, số thiết bị đang hoạt động, xác minh 2 bước, lần đăng nhập gần nhất; không có hash hay bí mật). Xóa tài khoản (`delete`) yêu cầu gõ lại tên tài khoản và chỉ cho phép khi tài khoản không còn hồ sơ trẻ, không còn yêu cầu xóa dữ liệu đang chờ Máy Con xác nhận và không phải `demo.parent` (được seed lại khi bật Server). Dữ liệu của trẻ chỉ xóa qua quy trình web "Xóa dữ liệu hồ sơ này" (nhật ký xóa và xác nhận của thiết bị), không xóa dây chuyền từ launcher. Khi xóa: phiên đăng nhập (web đang mở bị đăng xuất), TOTP, mã khôi phục và hồ sơ xóa đã hoàn tất bị xóa cùng giao dịch; ghi audit `parent.deleted` (actor là tài khoản bị xóa, nguồn `local-launcher`). Phát lại nhật ký xóa sau khi khôi phục bản sao lưu đã bỏ qua chủ sở hữu không còn tồn tại.

- D102 — (21/12/2026) Một nút mở hoặc hủy mở giới hạn theo từng thiết bị, một nút tạm nghỉ hoặc hủy tạm nghỉ theo hồ sơ. Báo cáo thường và trực tiếp trả về `remote_unlock`. Lệnh đang chờ theo hạn giao lệnh, còn lệnh đã áp dụng theo mốc xác nhận cộng 900 giây. Lịch sử chỉ hiển thị trạng thái. Khi thêm hoặc sửa tên miền, người dùng xem lại danh sách lọc trước khi lưu thay đổi.
- D103 — (21/12/2026, phát hiện khi đo M4 trên VM) Khi xin lease mà server trả 409 `quota_day_version` (yêu cầu ghi phiên bản chính sách cũ hơn hoặc ngày khác), Agent **không** kết thúc thời gian chờ cấp quỹ 12 s. Agent đánh dấu chính sách đã cũ, chờ 2 s (`STALE_RETRY_SECONDS`) rồi mới xin lại, và `sync_quota` tải ngay chính sách mới thay vì đợi lượt hỏi điều khiển kế tiếp. Trước đây 409 này được coi như "không còn quỹ", nên khi phụ huynh lưu chính sách liên tục (30 lần trong khoảng 66 s), Windows của trẻ bị khóa dù quỹ chung còn 7165 s. Nếu sau 12 s vẫn không nhận được lease (ví dụ ngày lệch), hành vi khóa vẫn như cũ.
- D104 — (21/12/2026) Tín hiệu `agent.clock_tamper` được ghi một lần cho mỗi **đợt** chỉnh đồng hồ: lặp lại trong lúc đồng hồ vẫn sai thì gộp, nhưng khi đồng hồ đã về trong ngưỡng 120 s thì đợt kết thúc (`end_alert`), và lần chỉnh sau được ghi audit lại. Trước đây chỉ so với tín hiệu cuối cùng, nên lần chỉnh thứ hai sau khi đã sửa giờ không có audit. `elapsed_gap` giữ cách gộp cũ. Giới hạn 20 tín hiệu/phút/thiết bị ở server không đổi.
- D105 — (24/12/2026) Bộ đếm giờ dùng một đồng hồ duy nhất cho mỗi bước: `awake_mono` (QueryUnbiasedInterruptTimePrecise, không tính lúc máy ngủ). Trước đây mỗi bước lấy số nhỏ hơn giữa đồng hồ này và `time.monotonic()`; trên Python 3.12 đồng hồ thứ hai nhảy từng 15,6 ms nên mất phần làm tròn ở mọi bước (đo trên máy phát triển: hụt 0,75–1,1 %; trên VM: 1,4–2,1 %). Đo lại W-F1-02 trên VM ngày 28/12/2026: 2887 s trên 2896,5 s, hụt 9,5 s (0,33 %), đạt ±30 s/giờ.
- D106 — (26/12/2026, theo yêu cầu người dùng) **Khóa máy ngay** giữ máy khóa trong một khoảng thời gian phụ huynh chọn (15 phút đến 12 giờ, mặc định 1 giờ). `ttl_seconds` của `lock_now` là thời gian khóa (tối đa 43200 s, các lệnh khác vẫn tối đa 3600 s), tính từ lúc gửi; máy ngoại tuyến kết nối lại thì khóa phần còn lại. Sau khi Windows xác nhận lần khóa đầu, vòng đếm giờ (10 lần/giây, không phụ thuộc mạng) khóa lại ngay mỗi khi trẻ đăng nhập, cho tới khi hết giờ, có `cancel_lock` hoặc `unlock`. Máy khởi động lại khi không có mạng thì dùng đồng hồ Windows (tài khoản trẻ không đổi được). Đây vẫn là khóa phiên Windows công khai: không vô hiệu hóa tài khoản và không chặn gỡ cài đặt; trẻ có thể thấy màn hình nền trong chốc lát trước khi máy khóa lại; tài khoản Windows khác không bị ảnh hưởng (D19). Khi mất mạng, lệnh hủy chỉ tới được sau khi kết nối lại.
- D107 — (26/12/2026) Bảng của trẻ giới hạn bề rộng nội dung 1120 px (theo tỷ lệ màn hình) và căn giữa khi phóng to. Lớp tuyết bám theo cửa sổ mà Tk tạo lại khi phóng to và là cửa sổ con của bảng, nên luôn trong suốt với chuột và nằm trước bảng.
- D108 — (26/12/2026) Nút **Tải báo cáo tuần (CSV)** tải bằng `fetch`, có trạng thái đang tải và báo lỗi trên trang thay vì lưu tệp lỗi. Nội dung CSV không đổi.
- D109 — (28/12/2026) SQLite bị khóa quá `busy_timeout` (3 s) là lỗi tạm thời: `Store.transaction` đổi `SQLITE_BUSY`/`SQLITE_LOCKED` thành `StoreBusy` (lớp con của `OSError`), các lỗi SQLite khác vẫn báo như cũ. Vòng chính ghi một dòng cảnh báo rồi thử lại sau 0,5 s, không coi là mất mạng; vòng đếm giờ tạm dừng rồi chạy tiếp. Cặp token vừa đổi được giữ trong bộ nhớ và ghi lại sau, vì máy chủ đã hủy token cũ. Khi xóa dữ liệu, agent chỉ báo đã xóa sau khi xóa xong trên máy. Trước đây `sqlite3.OperationalError` làm Service dừng. Giới hạn: một sự kiện chặn hoặc truy vấn DNS phát sinh đúng lúc bị khóa quá 3 s có thể không được ghi (có cảnh báo trong nhật ký, như với lỗi đĩa trước đây).
- D110 — (28/12/2026) Agent bật lọc web khi card có mạng, thay vì chỉ thử một lần lúc Service khởi động. `keep_auto_dns` xem trạng thái card mỗi giây (psutil, không chạy PowerShell khi chưa có mạng), rồi gọi `Set-F2LabNetwork.ps1 -Action Enable`; nếu lỗi thì thử lại sau 5, 15 rồi mỗi 60 s. Việc này chạy ở luồng riêng nên bộ đếm và khóa máy không phải chờ. Service chờ luồng này kết thúc trước khi trả lại DNS.
- D111 — (28/12/2026) Trong lúc lọc web chạy, một luật firewall outbound chặn cổng 53 và 853 (TCP, UDP) chỉ với SID của tài khoản trẻ, nên trẻ không hỏi thẳng resolver ngoài hay router được. Agent, dịch vụ Windows và tài khoản khác không bị ảnh hưởng; truy vấn qua `127.0.0.1` không bị chặn. Tên luật công khai `OpenGuard Kids - direct DNS (53, 853)`; Service xóa luật khi dừng và trình gỡ xóa lần nữa. Không xử lý được DoH tùy chỉnh qua cổng 443, VPN và proxy.
- D112 — (28/12/2026, ghi là D109 trước khi gộp nhánh) Gộp tài liệu giao diện cũ vào API, kế hoạch kiểm thử và nhật ký tiến độ. Bản nộp giữ hướng dẫn chạy từ thư mục đã giải nén, kịch bản demo và bằng chứng kiểm thử. Không đóng gói môi trường Python, cấu hình riêng, dữ liệu máy chủ hay chứng chỉ cục bộ.
- D113 — (29/12/2026) Agent ghi đủ hai loại sự kiện còn thiếu của F3. `unlock_request` được ghi khi máy chủ đã nhận yêu cầu của trẻ (xin thêm giờ hoặc báo chặn nhầm). `override_granted` được ghi khi phụ huynh nới giới hạn: tổng giờ thưởng trong ngày tăng (cộng 15 phút, duyệt xin giờ, thưởng nhiệm vụ), mở giới hạn tạm thời, hoặc tạm nghỉ. Duyệt báo chặn nhầm chỉ tạo phiên bản chính sách mới nên không tính là nới giới hạn. Sự kiện vẫn đúng bảy trường, `subject` là `OpenGuard Kids`, không chứa tên miền hay lời nhắn; nội dung yêu cầu chỉ nằm ở bảng yêu cầu. Mức thưởng đã ghi được lưu kèm ngày, nên Service khởi động lại không ghi lặp. Giờ thưởng thuộc hồ sơ, nên mỗi máy của trẻ ghi một sự kiện riêng. Không có khay thì không ghi (NT1). Hàng đợi đầy hoặc bị khóa chỉ tạo cảnh báo trong nhật ký, vì yêu cầu hay quyết định đã có hiệu lực.
- D114 — (29/12/2026) Lời giải thích của một quy tắc chỉ thuộc về hành động lúc viết nó. Khi quy tắc ứng dụng hoặc tên miền đổi hành động mà lời giải thích giữ nguyên, máy chủ bỏ lời giải thích cũ và trẻ thấy câu mặc định "Phụ huynh đã giới hạn mục này."; dashboard xóa ô này ngay khi đổi. Trước đây, chặn lại một trang từng được duyệt vẫn hiện "Bố mẹ đã duyệt báo chặn nhầm của em." (ảnh `evidence/vm/2026-12-23/B10-run2/B10-edge-plus3s.png`).

- D115 — (29/12/2026) Hai API đọc báo cáo của trẻ có hạn mức 20 lần/phút. Agent gộp các lần tự làm mới cách nhau dưới 3,2 giây. Khi báo cáo trả 429, chỉ phần này chờ 12 giây. Điều khiển và xác nhận không dùng thời gian chờ đó. Không tăng giới hạn API.
- D116 — (29/12/2026) Ghép mã thông báo và nội dung trong cùng một giá trị. Chờ xác nhận cảnh báo trực tuyến trước khi phát mã mới. Khi bảng bị ẩn, thẻ nhắc hạn mức hiện 10 giây và có thể đóng bằng chuột.
- D117 — (29/12/2026) Hàm gỡ kiểm tra lại đường dẫn và loại thư mục mỗi lần thử. Nếu tệp còn bận, thử lại sau 500 ms trong tối đa 30 giây. Nếu vẫn còn thư mục, báo lỗi. Không kết thúc cưỡng bức tiến trình.
- D118 — (29/12/2026) Ghi `auth.login_failed` và `auth.uninstall_failed` cho các lần xác thực bị từ chối ở bước kiểm tra tài khoản. Người gọi chưa xác thực. Đích là mã nội bộ hoặc `unknown`. Không ghi chuỗi đăng nhập, mật khẩu, OTP hoặc mã khôi phục.
- D119 — (29/12/2026) Phân loại `kastatic.org` vào nhóm giáo dục theo [danh sách do Khan Academy công bố](https://support.khanacademy.org/hc/en-us/articles/203580580-Which-sites-domains-do-I-need-to-allow-so-my-students-can-access-all-of-Khan-Academy). Luật chặn của phụ huynh vẫn có ưu tiên. Không mở toàn bộ CDN dùng chung.
