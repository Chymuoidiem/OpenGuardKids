# Ánh xạ màn hình và API OpenGuard Kids

Đối chiếu trên Bright `6d407fc`. Đường dẫn JSON trong bảng dùng tiền tố `/api/v1`. “Đang dùng” nghĩa là có call site trong frontend hoặc Tray hiện tại. “Tích hợp UI” nghĩa là backend đã có hợp đồng và UI sẽ thêm kết nối hoặc cách trình bày. Các trường bên dưới là phần hợp đồng có liên quan đến màn hình. [Call site web](../dashboard/index.html) · [Dashboard JS](../dashboard/dashboard.js) · [Tray](../agent/tray.py) · [API hiện hành](API.md)

## Quyền và giao thức

- **P** là phiên parent và quyền sở hữu đối tượng. **C** là phiên child-view, chỉ trong scope của đúng hồ sơ. **D** là thiết bị đang hoạt động, xác thực Bearer và ràng buộc thiết bị/hồ sơ. Browser dùng cookie, gửi `Origin` trùng `OGK_ORIGIN` và `X-CSRF-Token` khi ghi. `admin` không có màn hình ở dashboard hiện tại và không mặc định có quyền đối với các hàng P/C.
- Phiên parent 12 giờ. Dashboard gửi GET kèm `X-Child-Preview` chứa ID hồ sơ đang chọn để xem trước với phạm vi đọc C. Quay lại trang quản lý giữ nguyên phiên P và CSRF. API cũ `POST /auth/child-session` vẫn cấp phiên C riêng trong 30 phút. Phiên tài khoản ở cookie Secure, HttpOnly, SameSite=Lax. Giữ CSRF ở luồng hiện có và bí mật xác thực ngoài URL/log/storage của UI. [Auth](../server/app/auth.py) · [HTTP và quyền](../server/app/http.py)
- Lỗi JSON có `code`, `message_vi`, `request_id`, `field_errors`. UI phân biệt 401 (xác thực lại), 403 (quyền/CSRF/Origin), 404 (đối tượng không khả dụng), 409 (xung đột), 412/428 (phiên bản), 422 (trường/ngày không hợp lệ), 429/503 (chờ theo `Retry-After` nếu có). Điều hướng đổi hồ sơ hủy hoặc bỏ qua kết quả cũ. [Xử lý lỗi](../server/app/http.py) · [Định tuyến](../server/app/main.py)

## Đăng nhập, tổng quan và hồ sơ

| Màn hình | Endpoint | HTTP | Quyền | Dữ liệu phản hồi | Sử dụng |
|---|---|---|---|---|---|
| Shell web | `/`, `/f1`, `/dashboard.js` | GET | Công khai ở lớp tài nguyên tĩnh | HTML và JavaScript cùng origin. Dữ liệu hồ sơ do API có kiểm quyền cấp | Đang dùng, đường dẫn ngoài prefix |
| Đăng nhập/khởi tạo | `/auth/csrf` | GET | Khách hoặc phiên hợp lệ | `csrf_token`, cấp cookie CSRF bootstrap nếu chưa có phiên | Đang dùng |
| Đăng nhập | `/auth/login` | POST | Bootstrap/phiên + CSRF, thông tin đăng nhập | Session cookie mới, `user_id`, `role`, `child_scope_id`, `expires_at`, `csrf_token`. Đầu vào hỗ trợ OTP hoặc mã khôi phục khi bật TOTP | Đang dùng |
| Khởi tạo role | `/auth/me` | GET | Phiên hợp lệ | `user_id`, `role`, `child_scope_id`, `expires_at` | Đang dùng |
| Đăng xuất | `/auth/logout` | POST | Phiên hợp lệ + CSRF | 204, xóa cookie, thu hồi phiên | Đang dùng cho P/C |
| Xem trước giao diện của con | Các API đọc của hồ sơ bên dưới | GET | P kèm `X-Child-Preview` | Dữ liệu được phép hiển thị cho trẻ | Chỉ đọc, giữ phiên phụ huynh |
| Tổng quan và bộ chọn hồ sơ | `/children?limit=&cursor=` | GET | P/C | `items` gồm `id,nickname,age_band,timezone,lifecycle`, `next_cursor`; C chỉ thấy scope | Đang dùng cho P, đã đọc hết các trang |
| Tạo hồ sơ | `/children` | POST | P | 201, hồ sơ. API hỗ trợ `Idempotency-Key` và tạo policy mặc định | Đang dùng với biệt danh, bổ sung trình bày nhóm tuổi |
| Chi tiết hồ sơ và lời chào trẻ | `/children/{child_id}` | GET | P/C | Hồ sơ cùng các trường ở dòng danh sách | Đang dùng cho C, tích hợp UI cho P khi cần |
| Sửa hồ sơ | `/children/{child_id}` | PATCH | P | Hồ sơ đã cập nhật. Đầu vào nhận `nickname` và `age_band` (chỉ `6-11`) | Tích hợp UI sửa biệt danh. Múi giờ policy vẫn theo luồng PUT policy |
| Tổng quan | `/reports/{child_id}` | GET | P/C | `today`, `days`, `weeks`, số chặn, phiên bản policy và tình trạng thiết bị với P | Đang dùng cho báo cáo/thiết bị. Tích hợp UI cho card và biểu đồ tổng quan |
| Tổng quan, lịch, badge yêu cầu | `/policy/{child_id}`, `/quota/{child_id}`, `/children/{child_id}/agent-requests` | GET | P browser | Payload lịch, số dư và danh sách yêu cầu. Chi tiết từng response ở các bảng dưới | Đang dùng tại từng section, gom dữ liệu cho tổng quan |

Nguồn [Xác thực](../server/app/auth.py) · [Hồ sơ và policy](../server/app/resources.py) · [Schemas](../server/app/schemas.py)

## Thời gian, ứng dụng và lọc web

| Màn hình | Endpoint | HTTP | Quyền | Dữ liệu phản hồi | Sử dụng |
|---|---|---|---|---|---|
| Quota, lịch 7×48, app, web, quy tắc trẻ | `/policy/{child_id}` | GET | P/C. D có contract riêng | Browser nhận `{digest,payload}` và `ETag`. Payload gồm `version,timezone,quota,schedule,group_budgets,application_rules,domain_rules,safesearch,warnings,f2,default_unknown_domain_action,permanent_exceptions,freshness`. D tải bản hiện hành có MAC theo thiết bị. Hỗ trợ 304 khi gửi ETag trùng | Đang dùng, C đọc để hiện quy tắc và các khung giờ |
| Lưu quota, lịch, app và web | `/policy/{child_id}` | PUT | P | `policy_id,version,digest,created_at,effective_at` và ETag mới. Thân là `PolicyDraft`, bắt buộc `If-Match`, giữ `Idempotency-Key` khi retry cùng payload | Đang dùng. Giữ một đường lưu draft hợp lệ cho các khu vực |
| Số dư chung, ngân sách nhóm và cấp offline | `/quota/{child_id}?day=YYYY-MM-DD` | GET | P/C/D | `day,pause_until,pools`. P và D nhận thêm `reservations`. Mỗi pool có `base,reward,consumed,reserved,available`; reservation có `id,device_id,mode,expired_unsettled`. Ngày chọn trong hôm nay −7 đến +2 | P đang dùng. Web trẻ tiếp tục dùng `reports.today` để hiển thị quota, tránh chi tiết reservation |
| Cấp ngân sách offline | `/quota/offline-grants` | POST | P sở hữu thiết bị active | Envelope ký `{payload,mac}`. Hiển thị số giây cấp thực tế từ `payload.seconds`, có thể thấp hơn mức yêu cầu | Đang dùng. Giữ `operation_id`, ngày, thiết bị, nhóm và đơn vị giây |
| Lịch sử phiên bản | `/policy/{child_id}/history?cursor=&limit=` | GET | P/C | `items,next_cursor`, mỗi item có `policy_id,version,digest,created_at,effective_at` | API sẵn có cho drill-down. UI lịch sử hiện lấy `/audit` |

`remaining_sec` từ báo cáo là số giây còn lại sau khi trừ dùng đã đối soát. `available` và `available_sec` còn trừ khoản giữ chỗ. `null` biểu thị không giới hạn, 0 biểu thị hết hoặc hạn mức 0 tùy trường. Lịch dùng thứ Hai trước và 48 ô mỗi ngày. Chuyển đổi giờ theo timezone của hồ sơ. Khi PUT, bảo toàn các trường draft ngoài khu vực đang sửa và bỏ metadata chỉ đọc, gồm `actor` trong rule. Khi gặp 412, giữ nội dung đã nhập và cho tải lại/đối chiếu phiên bản mới trước khi lưu tiếp. [Policy](../server/app/resources.py) · [Schema](../server/app/schemas.py) · [Quota](../server/app/quota.py)

UI-4 dùng `domain_rules` cho allowlist/blocklist và `default_unknown_domain_action` cho danh mục chưa phân loại. Google, Bing và YouTube dùng các mục tương ứng trong `safesearch.providers`. Ngoại lệ trường học dùng `f2.verified_schools`. Tín hiệu từ `reports.devices[].online` mô tả kết nối Agent. API chưa trả trạng thái listener DNS, nên màn lọc web hiển thị trạng thái DNS Proxy chưa xác minh khi đã ghép đôi. [Logic bộ lọc](../agent/filter_policy.py)

## Báo cáo, yêu cầu, nhiệm vụ và audit

| Màn hình | Endpoint | HTTP | Quyền | Dữ liệu phản hồi | Sử dụng |
|---|---|---|---|---|---|
| Báo cáo phụ huynh và trẻ | `/reports/{child_id}?week=YYYY-MM-DD` | GET | P/C | `timezone,week,today,days[7],weeks[4],top_apps,top_domains,today_apps,today_categories,recent_blocks,pause_until,policy_version`. Bản P thêm `devices`. Ngày trong tuần được chuẩn hóa về thứ Hai | Đang dùng qua `loadReport()/renderReport()` |
| Cập nhật trực tiếp (live/SSE) | `/reports/{child_id}/live`, `/reports/{child_id}/stream` | GET | P/C (SSE đang dùng cho P) | `today,allowed_categories_today,pause_until,policy_version,day_reset_at,separate_study`. Bản P thêm `pools,reservations,devices,pending_requests,task_counts` | P mở `EventSource` cập nhật 1 giây theo thay đổi thực tế từ server, giữ định dạng `HH:MM` |
| Tải CSV | `/reports/{child_id}/weekly.csv?week=YYYY-MM-DD` | GET | P | `text/csv` UTF-8 BOM, attachment, dữ liệu ngày/app/domain từ cùng mô hình báo cáo, xử lý ô công thức | Dùng `week` chuẩn hóa từ phản hồi báo cáo đã hiển thị |
| Inbox và lịch sử yêu cầu | `/children/{child_id}/agent-requests?limit=&cursor=` | GET | P/C/D | Mỗi trang có `items`, mặc định 50 và tối đa 100. P/C nhận thêm `pending_count` và `next_cursor` | P hiển thị tổng số đang chờ và nút xem trang cũ hơn. C và Tray hiển thị trang gần nhất |
| Trả lời yêu cầu | `/agent/requests/{request_id}` | PATCH | P | Yêu cầu mới nhất. `approved,reviewed,rejected`, `feedback` 1–240 ký tự. Duyệt `more_time` cộng 900 s một lần. Kiểu báo chặn nhầm vẫn cần sửa rule ở khu vực lọc nếu muốn thay policy | UI cập nhật từ phản hồi thành công. Lặp cùng trạng thái và phản hồi trả bản ghi đã có, quyết định khác trả 409 |
| Nhiệm vụ | `/children/{child_id}/tasks` | GET | P/C/D | `items` tối đa 100; `id,title,description,reward_sec,deadline,state,approved_day` | Dashboard tự tải lại khi số nhiệm vụ theo trạng thái thay đổi. Tray cập nhật qua Agent |
| Giao nhiệm vụ | `/children/{child_id}/tasks` | POST | P | Task vừa tạo theo các trường trên; hạn UTC epoch, UUID thao tác | Đang dùng |
| Duyệt/từ chối nhiệm vụ | `/tasks/{task_id}/decision` | POST | P | Task với trạng thái mới, `approved_day` nếu thưởng. Duyệt submitted hợp lệ ghi thưởng đúng một lần | Đang dùng |
| Lịch sử thay đổi | `/audit?child_id=&cursor=&limit=` | GET | P/C | `items,next_cursor`. Hàng gồm `id,actor,action,target,timestamp,old,new`. P có thể nhận `source_ip`. C có danh sách action giới hạn và dữ liệu audit được redacted | Đang dùng trang đầu. Tích hợp phân trang UI khi cần và giữ diễn giải luật phù hợp cho trẻ |

Mỗi hàng `today/days` gồm `day,used_sec,quota_sec,reward_sec,reserved_sec,remaining_sec,available_sec,blocked_apps,blocked_domains`. Mỗi hàng tuần có `week,used_sec`. Top app có `name,seconds`; top domain và nhóm web có `name,queries`. `recent_blocks` có `type,subject,ts`; lý do/actor của một lần chặn trực tiếp có sẵn ở Tray, không nằm trong report web. Dữ liệu cập nhật theo đồng bộ đã đối soát. [Report](../server/app/reports.py) · [Yêu cầu](../server/app/agent_control.py) · [Task](../server/app/quota.py) · [Audit](../server/app/resources.py)

Phân bố thời lượng UI-4 đọc `pools["group:…"].consumed` và ngày đo từ `GET /quota/{child_id}`. Nhóm web đọc `today_categories[].queries`. API yêu cầu hiện có hai loại `more_time` và `blocked_by_mistake`, cùng bốn trạng thái `pending`, `approved`, `reviewed`, `rejected`. Trạng thái `expired` thuộc nhiệm vụ F1. [Schema Agent](../agent/protocol.py) · [Quota](../server/app/quota.py)

## Thiết bị, điều khiển và ghép đôi

| Màn hình | Endpoint | HTTP | Quyền | Dữ liệu phản hồi | Sử dụng |
|---|---|---|---|---|---|
| Thiết bị và chọn máy cấp offline | `/devices?child_id=&cursor=&limit=` | GET | P/C | `items,next_cursor`; item `id,child_id,status,enrolled_at,last_seen,current_policy_version` | P đang dùng ở form offline. Trang hiện chỉ lấy trang đầu, có thể nối cursor nếu cần |
| Thiết bị trong tổng quan/điều khiển | `/reports/{child_id}` | GET | P cho trường `devices` | `devices[]` có `id,status,online,last_heartbeat,agent_state,queued_events,applied_version`; so với `policy_version` để hiện trạng thái đồng bộ | Đang dùng để vẽ hàng thiết bị |
| Chi tiết trạng thái thiết bị | `/devices/{device_id}/agent-status` | GET | P/C trong phạm vi | `last_heartbeat,previous_heartbeat,boot_id,sequence,policy_version,agent_state,tray_present,queued_events`, 404 nếu chưa có heartbeat hoặc đã thu hồi | API sẵn có cho chi tiết P nếu cần; row từ reports đủ cho tổng quan, không cần gọi thêm cho từng máy |
| Mã ghép đôi và đồng ý | `/enroll/create` | POST | P | 201, `code,expires_at`. Mã dùng một lần trong 10 phút. Yêu cầu gửi `child_id,consent_version` | Đang dùng, trình bày hết hạn theo response và giữ checkbox đồng ý |
| Ghép đôi trên Tray | `/enroll/complete` | POST | D chưa ghép, mã hợp lệ và chứng minh cài đặt | 201, mã định danh thiết bị/hồ sơ, credential và thông tin khóa policy cho service | Agent đang dùng qua IPC. UI chỉ gửi mã ghép đôi cho service |
| Gỡ ghép đôi | `/devices/{device_id}` | DELETE | P + capability `device-revoke` | Hồ sơ thiết bị với `status:revoked` | Đang dùng |
| Gửi lệnh | `/commands` | POST | P, thiết bị active thuộc quyền | 201, `id,device_id,child_id,kind,created_at,expires_at,status,result,applied_at`. Loại `lock_now,cancel_lock,unlock,cancel_unlock,add_15_minutes` (`cancel_lock` = Hủy khóa máy ngay: chỉ gỡ lệnh khóa, không mở giới hạn; `cancel_unlock` = Hủy mở giới hạn tạm thời: xóa override 15 phút của `unlock`, không tự khóa máy — D97) | Đang dùng với UUID và TTL 60 s. Cộng 900 s cho hồ sơ được server ghi khi tạo lệnh. Trạng thái lệnh của thiết bị vẫn theo ACK |
| Theo dõi lệnh | `/commands/{command_id}` | GET | P | Cùng schema, trạng thái `pending,delivered,applied,failed,expired` | Đang dùng polling có giới hạn. Dừng khi rời màn hình/đổi hồ sơ/kết thúc trạng thái |
| Tạm dừng cho hồ sơ | `/children/{child_id}/pause` | POST | P | `id,ends_at,cancelled`. Hai giờ, áp dụng toàn hồ sơ | Đang dùng |
| Hủy tạm dừng | `/children/{child_id}/pause` | DELETE | P | `ends_at:0` | Đang dùng |

ACK thiết bị, heartbeat, phiên bản có MAC và WSS vẫn ở đường Agent hiện hành. “Đã gửi” mô tả `delivered`. Đồng bộ online lấy từ heartbeat và phiên bản thực; trình duyệt không dùng WSS thiết bị để suy ra thời điểm áp dụng. [Thiết bị](../server/app/devices.py) · [Điều khiển](../server/app/agent_control.py) · [Giao thức](../agent/protocol.py)

## Bảo mật và quyền riêng tư

| Màn hình | Endpoint | HTTP | Quyền | Dữ liệu phản hồi | Sử dụng |
|---|---|---|---|---|---|
| Trạng thái TOTP | `/auth/totp/status` | GET | P | `enabled` | Đang dùng |
| Xác thực lại | `/auth/reauth` | POST | P, mật khẩu và OTP nếu bật | `reauth_token,expires_at` trong 5 phút, dùng một lần theo mục đích và phiên | Đang dùng cho TOTP, thu hồi và xóa |
| Bắt đầu bật TOTP | `/auth/totp/setup` | POST | P + capability `totp-setup` | `secret,otpauth_uri` tạm thời | Đang dùng |
| QR cục bộ | `/auth/totp/qr` | GET | P, chỉ khi setup đang chờ và chưa hết hạn | `image/svg+xml`, tạo tại server cùng origin | Đang dùng |
| Xác minh và lưu mã khôi phục | `/auth/totp/verify` | POST | P, OTP hợp lệ trong setup | `enabled,recovery_codes`, tám mã dùng một lần | Đang dùng. Xóa mã khỏi DOM sau xác nhận |
| Tắt TOTP | `/auth/totp` | DELETE | P + capability `totp-disable` | 204 | Đang dùng |
| Trang minh bạch | `/privacy`, `/privacy/child` | GET | Công khai, tĩnh | Văn bản thuần theo đối tượng | Đang dùng, đường dẫn ngoài prefix |
| Xóa dữ liệu | `/privacy/deletion` | POST | P + capability `data-delete`, `confirm:true` | 202, `id,requested_at,completed_at,server_deleted,devices[{number,acked_at}]` | Đang dùng. Refresh danh sách hồ sơ và giữ điểm vào xem tiến độ |
| Theo dõi xóa | `/privacy/deletion`, `/privacy/deletion/{job_id}` | GET | P sở hữu job | Danh sách `items` hoặc một job. `completed_at` rỗng nếu chưa đủ ACK | List đang dùng. Detail là tích hợp UI sẵn có nếu có màn hình chi tiết |

Nguồn [Auth](../server/app/auth.py) · [Privacy](../server/app/privacy.py) · [Trang minh bạch](../server/app/main.py)

## Tray của trẻ

Tray gọi IPC xác thực tới Windows Service. Bản xem trước trên web chỉ hiển thị lịch sử và phản hồi cho các yêu cầu gửi từ Máy Con. Cửa sổ Tray chính lấy state, policy version, hạn mức, quota còn lại ước tính, notice, block và phản hồi từ payload trạng thái IPC. Giữ thời điểm cập nhật, trường hợp mất kết nối và không có số liệu. [Tray](../agent/tray.py) · [Runtime/Service](../agent/runtime.py) · [IPC](../agent/ipc.py)

| Màn hình | Endpoint mà Agent sử dụng | HTTP | Quyền | Dữ liệu phản hồi | Sử dụng |
|---|---|---|---|---|---|
| Thông báo và báo cáo của em | `/children/{child_id}/transparency` | GET | D trong luồng Tray, API cũng hỗ trợ P/C | `revisions,app_usage,bonus_seconds_today,report` (ngày, tuần, ứng dụng, truy vấn DNS, nhóm web, lượt chặn, quy tắc, lịch sử thay đổi rút gọn) | Service đang dùng, Tray đọc dữ liệu qua IPC |
| Gửi yêu cầu từ Tray | `/agent/requests` | POST | D | 201, cùng schema yêu cầu (thêm giờ/báo chặn nhầm) | Qua IPC `submit` |
| Lịch sử yêu cầu | `/children/{child_id}/agent-requests` | GET | D trong luồng Tray, API cũng hỗ trợ P/C | `items` với trạng thái/phản hồi | Service đang dùng |
| Nhiệm vụ và báo hoàn thành | `/children/{child_id}/tasks`, `/tasks/{task_id}/submit` | GET, POST theo thứ tự | D đúng hồ sơ (GET cũng hỗ trợ P/C) | Danh sách task, hoặc task đã cập nhật `submitted` | Service đang dùng qua IPC. Giữ thao tác ghi tại Tray |

## Khoảng trống từ ảnh và cách triển khai trong UI

| Chi tiết tham chiếu | Hiện trạng | Quyết định UI-2 đến UI-7 |
|---|---|---|
| Ba mức chặn/hạn chế/cho phép cho từng danh mục | Sáu nhóm đến từ catalog và logic F2. `domain_rules` cho `allow/block` theo tên miền; `default_unknown_domain_action` hỗ trợ `block_with_review/allow`; Google/Bing/YouTube cấu hình riêng | Tóm tắt hành vi nhóm, chỉnh rule tên miền; dùng lookup mô tả theo logic F2. Tránh thêm chế độ danh mục mới |
| Toggle app theo lịch, xác minh chữ ký/đường dẫn | Policy có tên `.exe`, SHA-256 tùy chọn, nhóm, allow/block, lý do và lịch chung. Response không có đường dẫn máy, chữ ký nhà phát hành hoặc lịch riêng từng app | Hiện rule/hash thật, nhãn lịch chung/nhóm đúng phạm vi. Tách trạng thái app đang chạy khỏi trạng thái được phép trên UI |
| Top ứng dụng theo nhóm, % thời lượng và “giải trí còn lại” | Báo cáo trả giây theo app, lượt DNS theo nhóm hôm nay. API quota có pool nhóm được cấu hình thực tế | Ưu tiên common và nhóm nào có pool. Dùng thanh ngang lượt DNS có mẫu số đúng nếu hiển thị tỷ lệ. Tránh suy đoán thời lượng theo nhóm web |
| Xin thêm 20 phút, xin mở game hoặc ghi lý do tự do | Request chỉ có `more_time`, `blocked_by_mistake`, miền tùy loại, không có trường số phút/lý do tự do. Duyệt thêm giờ cố định +15 phút | UI mô tả đúng loại và tác động, giữ phản hồi của phụ huynh. Để báo chặn nhầm theo DNS và sửa quy tắc qua luồng có sẵn |
| Nghỉ 15 phút, bỏ giới hạn cả ngày | API có unlock tạm do OGK, cộng 15 phút, khóa ngay và parent pause 2 giờ | Đặt tên đúng nghĩa hành động, ghi scope thiết bị/hồ sơ, trạng thái ACK và lần đồng bộ. Mở khóa Windows vẫn do Windows xác thực |
| Tên máy, tuổi cụ thể, ba nhóm tuổi và ngày đồng thuận trẻ | Device API có ID và trạng thái; profile chỉ có nhóm 6–11. Consent phiên bản/thời điểm được ghi khi parent tạo mã; public response không có ngày đồng thuận riêng của trẻ | Dùng nhãn thiết bị theo thứ tự và mã rút gọn, hiển thị nhóm 6–11 và checkbox khi ghép đôi. Tích hợp PATCH biệt danh. Dùng dữ liệu audit phù hợp nếu cần trích lịch sử thao tác |
| Vòng quota trực tiếp và badge “đang chạy công khai” ở web trẻ | Web có số liệu report đã đồng bộ. Tray có trạng thái live của Agent cục bộ qua IPC | Trên web ghi rõ số liệu kỳ cập nhật hiện tại, có nút làm mới. Tray hiển thị trạng thái Agent theo IPC, không tạo bộ đếm quota bên browser |

Các phần tích hợp nhỏ gồm đọc lại các API hiện có cho card và từng khu vực, thêm `PATCH /children/{child_id}`, đi tiếp cursor của audit/thiết bị khi cần, dùng `expires_at`/job status và xử lý lỗi rõ hơn trong presenter. Những chỗ ảnh minh họa khác hợp đồng được chuyển thành cách trình bày phù hợp với dữ liệu thật. Kế hoạch UI dùng chung backend, phiên xác thực và quyền sở hữu hiện có.
