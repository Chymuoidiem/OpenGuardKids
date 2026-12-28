# Chạy backend và dùng API

Chạy tại thư mục gốc với Python 3.11+ và uv. Dùng thư mục mã nguồn thử nghiệm riêng, chưa chứa dữ liệu hoặc chứng chỉ của launcher. Các lệnh dưới tạo khóa mới. Các lệnh sau dùng PowerShell.

```powershell
uv sync --locked --no-install-project
$env:OGK_DATABASE_URL = 'sqlite:///api-demo.sqlite3'
$env:OGK_MASTER_KEY = uv run --locked --no-sync python -c "import base64,secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"
$env:OGK_ORIGIN = 'https://localhost:8443'
$env:OGK_DEMO = '1'
uv run --locked --no-sync alembic upgrade head
uv run --locked --no-sync python -m server.seed
```

Seed yêu cầu nhập mật khẩu demo tối thiểu 10 ký tự. Đăng nhập bằng `demo.parent` và mật khẩu đã nhập. Chạy lại seed giữ mật khẩu và hồ sơ hiện có. Giữ nguyên `OGK_MASTER_KEY` khi mở lại cùng database vì khóa dùng để giải mã dữ liệu đã lưu. Đăng ký parent qua API mặc định tắt, bật bằng `OGK_ALLOW_REGISTRATION=1` khi cần môi trường lab.

Để thử HTTPS loopback, tạo CA/chứng chỉ lab riêng hoặc dùng PEM của lab có SAN `localhost`. Lệnh mẫu dưới đây tạo khóa và CA ngay trong thư mục hiện tại. Cấu hình client tin CA ở cấp ứng dụng, ví dụ `curl.exe --cacert .\lab-ca.pem https://localhost:8443/openapi.json` với client có hỗ trợ tùy chọn đó.

```powershell
uv run --locked --no-sync python -c "import trustme; ca=trustme.CA(); leaf=ca.issue_cert('localhost'); ca.cert_pem.write_to_path('lab-ca.pem'); leaf.cert_chain_pems[0].write_to_path('lab-cert.pem'); leaf.private_key_pem.write_to_path('lab.key')"
uv run --locked --no-sync python -m server.app.serve --cert lab-cert.pem --key lab.key

# Dừng server bằng Ctrl+C trước khi chạy kiểm thử.
uv run --locked --no-sync python -m pytest -q
```

OpenAPI có ở `/openapi.json`. Mọi đường dẫn trong bảng dùng tiền tố `/api/v1`. Browser lấy cookie và token CSRF từ `GET /auth/csrf`, gửi lại cookie cùng header `Origin` trùng `OGK_ORIGIN` và `X-CSRF-Token` cho các thao tác ghi. Đăng nhập hoặc chuyển child-view cấp token CSRF mới.

| API | Quyền và kết quả |
|---|---|
| `GET /auth/csrf`, `POST /auth/register`, `POST /auth/login`, `GET /auth/me`, `POST /auth/logout` | Phiên browser 12 giờ, rotation khi đăng nhập, logout thu hồi phía server |
| `POST /auth/reauth`, `POST /auth/totp/setup`, `POST /auth/totp/verify`, `DELETE /auth/totp` | Parent. Capability theo mục đích dùng một lần trong 5 phút. Setup cấp URI để render QR cục bộ. Đăng nhập bằng `otp` hoặc `recovery_code` sau khi bật TOTP |
| `POST /auth/child-session` | API cũ chuyển phiên phụ huynh thành phiên child-view 30 phút cho hồ sơ sở hữu. Dashboard hiện dùng bản xem trước và giữ phiên phụ huynh. |
| `GET/POST /children`, `GET/PATCH /children/{id}` | Parent quản lý hồ sơ của mình, child-view chỉ đọc hồ sơ được gán |
| `GET /devices`, `GET/DELETE /devices/{id}` | Đọc trạng thái theo hồ sơ được phép. Parent thu hồi credential với capability `device-revoke` |
| `POST /enroll/create`, `POST /enroll/complete` | Parent tạo mã và ghi phiên bản thông báo đồng ý. Client ghép đôi bằng mã và chứng minh định danh cài đặt ngẫu nhiên |
| `POST /auth/device/refresh` | Thay cặp access/refresh token. Phát hiện token cũ phát lại sẽ thu hồi cả họ token |
| `GET/PUT /policy/{child_id}`, `GET /policy/{child_id}/history` | Parent hoặc child-view đọc theo scope. Thiết bị dùng Bearer để tải policy hiện hành có MAC. Parent sửa với `If-Match` |
| `POST /policy/{child_id}/ack` | Thiết bị xác nhận version và digest. Chỉ kết quả `applied` tăng phiên bản đã áp dụng |
| `POST /devices/{id}/policy-key/prepare`, `POST /devices/{id}/policy-key/{key_id}/activate` | Thiết bị xác thực bằng access token, nhận khóa kế tiếp rồi xác nhận đã lưu |
| `POST /heartbeat`, `POST /agent/control` | Bearer thiết bị. Trả nonce, epoch, thời gian server, version hiện hành, credit trong ngày và lệnh đang chờ. Heartbeat gửi thêm boot ID, sequence, policy version, trạng thái Tray, độ dài queue và `quota_used_sec`. |
| `GET /devices/{id}/agent-status` | Parent hoặc child-view được cấp scope xem hai mốc heartbeat gần nhất cùng lần khởi động, trạng thái Tray và `quota_used_sec` của lần nhận gần nhất. |
| `WSS /ws/device/{id}` | Bearer header phải khớp ID trong path. Frame `{"type":"control_changed"}` đánh thức client gọi HTTPS control; không chứa token hay dữ liệu trẻ. |
| `POST /commands`, `GET /commands/{id}`, `POST /commands/{id}/ack` | Parent tạo/đọc lệnh cho thiết bị sở hữu, device đích ACK. `operation_id` là UUID idempotency, `ttl_seconds` từ 30 đến 3.600 giây. Riêng `lock_now` cho phép tối đa 43.200 giây (12 giờ). Credit 900 giây thuộc hồ sơ và được ghi một lần vào quota ledger F1. |
| `POST /events/batch` | Bearer thiết bị; tối đa 100 event đúng bảy trường. Trả `batch_id` và số hàng đã nhận; retry cùng UUID và nội dung không ghi lần hai. |
| `GET /children/{id}/transparency`, `GET /children/{id}/agent-requests` | Device, parent hoặc child-view cùng scope; tổng app đã đồng bộ, lịch sử phiên bản, credit trong ngày và lịch sử yêu cầu. |
| `POST /agent/requests`, `PATCH /agent/requests/{id}` | Thiết bị gửi yêu cầu có UUID thao tác. Phụ huynh quyết định và phản hồi. Duyệt xin thêm giờ cấp 900 giây một lần. Vẫn hỗ trợ trạng thái `reviewed` của phiên bản cũ. |
| `GET /audit?child_id=...` | Parent xem audit hồ sơ thuộc quyền sở hữu. Child-view xem thay đổi policy của mình với IP đã ẩn |

`quota_used_sec` là số giây hạn mức chung thiết bị này đã ghi nhận trong ngày theo múi giờ policy. Agent gửi `null` khi chưa có thời gian tin cậy hoặc policy. Server chấp nhận thiết bị cũ chưa gửi trường này. Heartbeat chỉ cập nhật trạng thái thiết bị. Số dư chung tiếp tục được đối soát qua lease.

Bản xem trước gửi `X-Child-Preview` với ID hồ sơ trên các yêu cầu GET bằng phiên phụ huynh. Máy chủ kiểm tra quyền sở hữu, giới hạn dữ liệu theo hồ sơ và áp dụng quyền đọc của trẻ cho từng yêu cầu. Cookie phiên giữ nguyên. Đường dẫn `/children/{id}/agent-requests` chỉ cho phép đọc lịch sử. Gửi POST tới đường dẫn này trả về 405.

Lịch sử xếp giảm dần theo thời điểm và ID. Dùng `limit` từ 1 đến 100, mặc định 50. Trình duyệt nhận `items`, tổng số yêu cầu đang chờ `pending_count` và `next_cursor` để gửi vào `cursor` cho trang sau. Cursor phải thuộc cùng hồ sơ. Thiết bị nhận riêng `items` để tương thích với Agent đã cài.

Bảng Windows lấy thống kê tuần hiện tại, bốn tuần gần nhất, top ứng dụng và tên miền từ `report` trong `transparency`. Trường `report.changes` chứa tối đa 50 thay đổi gần nhất trong 90 ngày thuộc phạm vi trẻ được xem. Mỗi mục chỉ gồm `ts`, `action`, `version` và `changed`. Các phiên bản lưu trước khi bổ sung `changed` có thể thiếu tên nhóm quy tắc đã đổi.

Để ghép đôi, tạo 32 byte ngẫu nhiên cho từng cài đặt. Gửi biểu diễn hex dưới `device_proof` và SHA-256 của 32 byte đó dưới `installation_id_hash`. Cất credential và khóa trả về qua kênh lưu bí mật của client. Mã có 8 ký tự, hết hạn đúng 10 phút, giới hạn 5 lần thử đối với mã còn hiệu lực. Access token có hạn 15 phút, refresh token mới có hạn 30 ngày.

`POST /children` và `PUT /policy/{child_id}` hỗ trợ `Idempotency-Key` trong 24 giờ. Phản hồi token và mã ghép đôi chỉ cấp trong lần thành công để tránh lưu plaintext có thể phát lại. Khi PUT policy, gửi ETag hiện tại (ví dụ `If-Match: "1"`) và `PolicyDraft` theo OpenAPI. Lược bỏ metadata revision và trường `actor` trong từng rule khi chuyển từ payload đọc sang draft chỉnh sửa.


## Phiên bản và xác nhận chính sách

Lưu chính sách qua `PUT /policy/{child_id}` với ETag hiện hành. Máy chủ tạo phiên bản mới và trả 412 nếu ETag đã cũ. Máy Con tải bản chính sách đã ký, kiểm tra thiết bị, phiên bản và thời hạn, rồi gửi `ACK` kèm phiên bản, digest và kết quả áp dụng. Mỗi hồ sơ có thể xem phiên bản cũ bằng tham số `?version=N`.

## Thao tác trên dashboard

| Thao tác | Yêu cầu của trình duyệt | Khi nào thay đổi có hiệu lực |
|---|---|---|
| Thêm tên miền | **Thêm vào danh sách lọc** cập nhật danh sách trên trang. **Lưu thay đổi** gửi `PUT /policy/{child_id}` với `If-Match`. | Máy Con áp dụng sau khi nhận phiên bản chính sách mới. |
| Khóa hoặc gỡ khóa một máy | `POST /commands` với `lock_now` hoặc `cancel_lock` | Thời hạn khóa tính từ khi tạo lệnh. Máy nhận trễ chỉ khóa trong thời gian còn lại đến `expires_at`. Gỡ khóa dừng việc khóa lại sau khi đăng nhập. |
| Mở hoặc hủy mở giới hạn một máy | `POST /commands` với `unlock` hoặc `cancel_unlock` | Lệnh mở có 60 giây để giao khi gửi từ dashboard. Thời gian mở 15 phút bắt đầu khi thiết bị áp dụng lệnh. |
| Tạm nghỉ hoặc hủy tạm nghỉ | `POST` hoặc `DELETE /children/{id}/pause` | Tất cả máy của hồ sơ nhận thay đổi khi đồng bộ. Máy chủ trả về `pause_until` trong báo cáo. |

Dashboard đọc `remote_lock` và `remote_unlock` theo thiết bị từ báo cáo và luồng cập nhật trực tiếp. Trạng thái `pending` và `delivered` cho phép phụ huynh hủy yêu cầu trong lúc chờ. Chỉ `applied` cho biết thiết bị đã xác nhận áp dụng.

## F1 — quota, nhiệm vụ và pause

Giao diện phụ huynh cùng origin tại `/f1`; các API bên dưới vẫn có prefix `/api/v1`. Đăng nhập, CSRF/Origin và ownership dùng nền tảng hiện có. Không dùng dữ liệu UI làm nguồn số dư.

| API | Quyền và contract |
|---|---|
| POST `/quota/leases` | Device bearer: `operation_id`, `day` ISO, `version`, `group_id` nullable, `requested_sec` 1–10. Trả `{payload,mac}`. Common+group reservation atomic, tối đa hai online lease mở. |
| POST `/quota/offline-grants` | Parent: operation UUID, device_id sở hữu, ngày hôm nay hoặc hai ngày tới, group_id nullable, requested_sec 1–86400. Có thể cấp ít hơn yêu cầu nếu số dư nhỏ hơn. |
| GET `/quota/leases` | Device: grant đang mở của chính máy, cumulative lớn nhất đã chấp nhận và sequence. Dùng khôi phục response cấp grant bị mất. |
| POST `/quota/leases/{id}/usage` | Device sở hữu lease: sequence tăng, cumulative common, group_cumulative tùy chọn, sealed=false. Replay sequence giống body là no-op; body khác/số giảm/vượt grant trả 409. |
| POST `/quota/leases/{id}/close` | Cùng receipt nhưng bắt buộc sealed=true đã lưu trước tại agent. Hoàn đúng phần chưa dùng mỗi pool; timeout không hoàn. |
| GET `/quota/{child_id}?day=YYYY-MM-DD` | Parent/child-view/device cùng hồ sơ; base/reward/consumed/reserved/available và pause_until. Chỉ parent ngoài bản xem trước và thiết bị nhận danh sách giữ chỗ. Child-view đọc số dư mà không tạo tài khoản hay ghi sổ hạn mức. |
| POST `/quota/warnings/claim` | Device: day/version/threshold 600,300,60; claim theo hồ sơ, trả claimed. |
| POST/GET `/children/{id}/tasks` | Parent tạo: operation_id/title/description/reward_sec/deadline UTC epoch; người xem cùng hồ sơ lấy danh sách. Mô tả mã hóa AES-GCM trong DB. |
| POST `/tasks/{id}/submit` | Device đúng hồ sơ đánh dấu hoàn thành trước deadline. |
| POST `/tasks/{id}/decision` | Parent own: approve boolean. Chỉ submitted chưa hết hạn; transaction duyệt và reward một lần trên ngày duyệt. |
| POST/DELETE `/children/{id}/pause` | Parent own; POST operation_id tạo TTL7200, DELETE hủy. Control/heartbeat trả pause_until cho mọi máy cùng trẻ. |
| POST `/agent/security` | Device: operation_id, code clock_tamper/elapsed_gap, ts. Idempotent audit riêng, không thay schema F3. |

`add_15_minutes` đã tích hợp ledger, không còn credit chỉ hiển thị như mốc P07. Thưởng task cũng có trong `bonus_seconds_today`. Grant ký riêng purpose quota; không dùng MAC policy cho grant. Late usage phải đúng device/epoch/lease, được đối soát vào ngày cũ dù current policy đã tăng version. Xem [các ca kiểm thử hạn mức trên Windows](TEST_PLAN.md#nghiệm-thu-trên-windows) để kiểm tra sai số bộ đếm, khởi động lại và sử dụng ngoại tuyến.

## Task 5 — Báo cáo và vòng đời dữ liệu

| API | Contract |
|---|---|
| `GET /children/{id}/transparency` | Báo cáo ngày có `report.policy_version` và `report.today.available_sec`. Agent dùng chúng để xác định khi nào server có thể cấp lại hạn mức chung cho policy hiện tại. |
| `GET /reports/{id}?week=YYYY-MM-DD` | Parent sở hữu hoặc child-view đúng scope. Thứ Hai được suy từ ngày đã chọn. Thời lượng dùng từ quota đã đối soát, app được đối chiếu lease, domain đếm DNS. |
| `GET /reports/{id}/live` | Parent sở hữu hoặc child-view đúng scope. Snapshot nhẹ cho ngày hiện tại (`today`, `allowed_categories_today`, `pause_until`, `policy_version`, `day_reset_at`, `separate_study`; bản parent thêm `pools`, `reservations`, `devices`, `pending_requests` và `task_counts` đếm nhiệm vụ chưa tới hạn theo trạng thái). |
| `GET /reports/{id}/stream` | SSE (`text/event-stream`) cùng quyền và cấu trúc payload với `/reports/{id}/live`; đẩy `event: snapshot` ngay khi trạng thái thay đổi (hoặc tối đa 1 giây khi đồng hồ/lịch chuyển mốc), kèm `event: unauthorized`/`close` khi hết phiên hoặc hồ sơ không còn khả dụng. |
| `GET /reports/{id}/weekly.csv?week=YYYY-MM-DD` | Parent sở hữu. Cùng nguồn tổng hợp, BOM UTF-8, escape ô công thức. |
| `POST /privacy/deletion` | Parent gửi `child_id`, `confirm:true`, `reauth_token` mục đích `data-delete`. Server trả 202 với tiến độ từng agent. |
| `GET /privacy/deletion`, `GET /privacy/deletion/{id}` | Parent sở hữu job. Mốc `completed_at` rỗng khi còn agent chờ xác nhận. |
| `POST /device-control/check`, `POST /device-control/deletion-ack` | Agent dùng proof cài đặt qua HTTPS đã pin. Check nhận `proof`. ACK nhận `proof` và `job_id`, retry an toàn. Proof này không được dùng cho API upload. |
| `GET /auth/totp/status`, `GET /auth/totp/qr` | Parent đang đăng nhập. QR SVG chỉ trả trong lúc thiết lập còn hiệu lực và được sinh tại server. |
| `POST /devices/authorize-uninstall` | Xác thực tại máy với thông tin parent và `installation_proof`, qua HTTPS đã pin. Dùng kiểm tra mật khẩu, TOTP hoặc recovery, ownership, audit và thu hồi. Endpoint không tạo phiên trình duyệt. |

Lệnh cộng giờ ghi entitlement vào quota chung đúng một lần. Trạng thái lệnh chỉ chuyển sang `applied` khi thiết bị đích ACK. Nếu thiết bị không ACK trước hạn, lệnh hết hạn với trạng thái tương ứng. Giờ thưởng đã ghi vẫn thuộc hồ sơ.

### Cách tổng hợp báo cáo

- Tham số `week` được chuẩn hóa về thứ Hai theo múi giờ hồ sơ. Kết quả có bảy ngày và bốn tuần kết thúc ở tuần được chọn.
- `used_sec` cộng thời lượng đã đối soát ở hạn mức chung và hạn mức Học tập riêng. Thời lượng theo nhóm ứng dụng không được cộng thêm. Hai thiết bị dùng đồng thời 10 phút đóng góp tổng cộng 20 phút. Hạn mức chung còn lại trừ thời gian dùng chung. Số dư có thể cấp tiếp trừ thêm phần đã giữ chỗ.
- Top ứng dụng dùng các đoạn `app_stop` đã kết thúc. Báo cáo cắt đoạn ở ranh giới ngày, gộp phần chồng lấn trên cùng thiết bị và giới hạn theo lượng đã đối soát của thiết bị trong ngày. Tên ứng dụng do Agent báo. Số liệu có thể đến muộn khi thiết bị ngoại tuyến hoặc chưa kết thúc đoạn sử dụng.
- Top tên miền đếm câu hỏi DNS đã nhận, gồm A và AAAA và có thể bắt nguồn từ tiến trình nền. Dữ liệu lưu tên miền theo PSL. Lượt chặn được đếm riêng từ sự kiện sau cửa sổ gộp. Gửi lại cùng ID lô không tăng bộ đếm.
- CSV dùng cùng phép tổng hợp và top 10 như API. Hai yêu cầu ở các thời điểm khác nhau có thể trả số liệu khác khi Agent vừa đồng bộ thêm. CSV xuất số giây/ngày, lượt chặn và xử lý ô văn bản có thể bị bảng tính diễn giải thành công thức.
