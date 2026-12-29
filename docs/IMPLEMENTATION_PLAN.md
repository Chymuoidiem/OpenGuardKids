# Kế hoạch triển khai OpenGuard Kids

## Đo bổ sung và kiểm tra lại dịch vụ (29/12/2026)

Đã hoàn thành [đợt đo trên Windows cục bộ](evidence/windows/2026-12-29/README.md). Tiếp theo, cài bản `bc6cc59` trên máy ảo sạch, bấm giờ từ các điều kiện tiên quyết trong README và chạy lại Z2, Z8, NT4, F3, P8, P9. Ghi nhận riêng thời gian gỡ, thư mục còn sót, trạng thái DNS, tường lửa và thu hồi thiết bị. Đo thêm với hai máy riêng, VPN được phép dùng, phiên ngủ/thức và đồng hồ thực.

## Kết nối WebSocket của Máy Con (28/12/2026)

Đã cập nhật hướng dẫn chạy trên một máy và ghép đôi qua LAN. Đã sửa thứ tự đọc và ghi khi mở WSS, kiểm tra kết nối lại trên loopback và thử hai gói Máy Con riêng biệt. Bước tiếp theo là xuất lại gói cài, cập nhật Agent trên máy ảo và kiểm tra kết nối lại sau khi ngắt rồi khôi phục mạng.

## Xem thử Bright (18/12/2026)

Đã khôi phục giao diện Máy Con theo `934c8ec`. Khi thử gói cài mới trên máy ảo Windows, kiểm tra ngôi sao và vòng thời gian màu tím ở các mức DPI khác nhau.

Đã hoàn thành giao diện Giáng sinh sáng trên web. Khi đóng gói, kiểm tra lại việc phân phối `dashboard/winter-light.webp` trong bản cài đặt.

Đã kiểm tra bố cục web trên Chrome và mở các cửa sổ Windows với dữ liệu mẫu. Bước tiếp theo là đối chiếu màu thanh tiêu đề và tỷ lệ hiển thị trên nhiều màn hình Windows.

## Cập nhật nhánh giao diện `feat/ui-refresh-festive` (18/12/2026)

- Hoàn tất tích hợp tầng UI Desktop WebView2 (`ui/*`, `desktop_shell.py`, `desktop_bridge.py`), đồng bộ âm thanh lễ hội (`festive_sync.py`, `/festive-audio/*`) và làm mới giao diện Web Dashboard (`dashboard/*`) theo [D86–D87](DECISIONS.md#giao-diện-desktop-webview2-và-chủ-đề-lễ-hội-trên-nhánh-ui-18122026) mà không sửa đổi bất kỳ mô-đun hệ thống hay Agent nào. Toàn bộ pytest đạt **342/342** (321,90 giây).
- Các hạng mục nghiệm thu thực địa còn lại giữ nguyên theo lộ trình bên dưới.

## Kiểm tra còn lại sau ngày 13/12/2026

1. Trên VM sạch, đo thời gian cài theo README. Kiểm tra bản cài mới dùng `data/` và Máy Con chỉ cần gói đã xuất. Thử phiên đăng nhập Standard User đầu tiên khi Explorer tải chậm, kiểm tra biểu tượng, khởi động lại, gỡ và hoàn nguyên mạng.
2. Chạy [checklist E2E](TEST_PLAN.md#nghiệm-thu-trên-windows) trên các máy được phép. Đo khóa thực, độ trễ, phục hồi, kiểm tra DNS trong trình duyệt và thu dữ liệu M1–M6 theo [kế hoạch kiểm thử](TEST_PLAN.md).

### Nghiệm thu Tailscale ngoài mạng nhà

Dùng cùng địa chỉ HTTPS của máy chủ cho dashboard và Agent. Đăng nhập Tailscale trên máy chủ, điện thoại và máy Windows thử nghiệm. Bấm **Dùng IP Tailscale** hoặc chạy launcher với `--bind-ip`, xác nhận Agent online, rồi duyệt yêu cầu xin giờ khi điện thoại dùng Wi-Fi ngoài nhà hoặc 4G/5G. [Các bước nghiệm thu](TAILSCALE.md#kiểm-tra-trên-wi-fi-và-mạng-di-động)

Ngày lập: 2026-11-12. Đây là thiết kế giai đoạn 0 cho toàn bộ sản phẩm được phép trong DOCX và MASTER_PROMPT. Tại mốc P00 chưa có feature code, migration, service hoặc test runtime; trạng thái hiện tại nằm ở mục cập nhật bên dưới. [Ma trận](REQUIREMENTS_MATRIX.md) giữ mọi yêu cầu và mức gốc; [quyết định](DECISIONS.md) ghi diễn giải/mâu thuẫn; [tiến độ](PROGRESS.md) ghi bằng chứng thực tế.

## Trạng thái triển khai ngày 2026-11-13

Lượt backend nền tảng đã thực hiện P01 backend, phần server của P02 và phần Policy API/versioning/xác minh của P04 theo yêu cầu. P03 vẫn là dependency tiếp theo cho quota và grants. Tại mốc đó, giao nhận outbox, heartbeat/WS/commands, fallback polling, SID/Tray, pinning và DPAPI vẫn chưa triển khai. Xem [kết quả thực tế](PROGRESS.md), [API](API.md) và [giao thức policy](API.md#phiên-bản-và-xác-nhận-chính-sách).

Lượt Windows Agent đã triển khai code P07 và các điểm nối P04 cần để điều khiển thiết bị thật: HTTPS/WSS pinning, heartbeat/HTTP fallback, policy cache/ACK, event queue, SCM/Tray/IPC và khóa khẩn. Tại mốc P07, SCM/desktop vẫn chờ nghiệm thu VM và quota/counter chưa triển khai; mốc F1 dưới đây thay thế trạng thái quota/counter. Xem [Windows Agent](WINDOWS_AGENT.md) và [PROGRESS](PROGRESS.md).

Lượt F2 đã triển khai luồng lọc ứng dụng, DNS, SafeSearch, DoH và HTTPS lab ở P09/P10. Bằng chứng kiểm thử và các bài Windows còn lại xem [PROGRESS](PROGRESS.md) và [F2](TEST_PLAN.md#nghiệm-thu-lọc-web).

Lượt F1: **F1 IMPLEMENTATION COMPLETE – WINDOWS E2E PENDING**, 56 PASS / 0 FAIL / 0 SKIPPED (30 F1), hoàn thiện P03, phần task/reward/pause P05, counter/offline P08 và UI F1. Các phần P07/SCM đã có được tái sử dụng. F2/P09/DNS/P10 và dashboard toàn bộ không thuộc lượt này. Trạng thái kiểm thử cuối, giới hạn Windows E2E và điều kiện chuyển bước xem [PROGRESS](PROGRESS.md) và [ca kiểm thử hạn mức trên Windows](TEST_PLAN.md#nghiệm-thu-trên-windows).

## 1. Phạm vi và điều kiện hoàn thành

Giữ Python 3.11+, FastAPI/Uvicorn, SQLite WAL, SQLAlchemy 2/Alembic, Windows Service pywin32, psutil, DNS proxy local, HTTPS, dashboard responsive Jinja2/HTMX và Tray Windows (P07 dùng Tcl/Tk và pywin32, phương án tương đương được MASTER_PROMPT cho phép). Sản phẩm phục vụ Windows 10/11 x64, Standard User cho trẻ, server LAN hoặc VPS lab do nhóm quản lý.

Tất cả BẮT BUỘC/NÊN CÓ/CÓ THÌ TỐT gồm TOTP, CSV, app group budget, nhiệm vụ thưởng, nghỉ mắt, pause 2h, uninstall hợp pháp và HTTPS path proxy lab. WFP là phương án so sánh, không phải tính năng thứ hai vì DOCX cho lựa chọn proxy **hoặc** WFP. Không làm báo cáo Word/PDF và video cuối trong đợt phát triển này; vẫn chuẩn bị M1–M6 và D1.

Không thay cấu hình DNS/proxy/CA/firewall/service máy hiện tại ở giai đoạn 0. Mọi test đặc quyền sau này chỉ trong VM được ủy quyền. Không push/deploy khi chưa được yêu cầu. Tại mốc P00 thư mục chỉ có ba file nguồn và chưa có `.git`; hiện Bright đã có Git và thay đổi chưa commit, phải giữ nguyên tiến độ.

## 2. Kiến trúc và ranh giới tin cậy

```mermaid
flowchart LR
    P[Trình duyệt phụ huynh] -->|HTTPS và session CSRF| S[FastAPI và dashboard]
    C[Child view] -->|Phiên chỉ cho một trẻ| S
    S --> DB[(SQLite WAL)]
    S --> O[Outbox và scheduler]
    O -->|WSS command và policy notification| A[Service LocalSystem]
    A -->|HTTPS heartbeat lease events sync| S
    A --> L[(Cache queue ledger cục bộ)]
    A <-->|Named pipe có ACL và xác thực peer| T[Tray trong phiên trẻ]
    T --> W[Windows session adapter]
    A --> E[Policy và process enforcement]
    A --> D[DNS proxy loopback 53]
    D --> R[Resolver lab kiểm soát]
    A --> X[HTTPS proxy domain lab]
```

**Server** sở hữu identity, quyền truy cập, policy revision, ngân sách và deletion state. API gọi service nghiệp vụ; service mở transaction qua repository. Templates/HTMX gọi cùng service/contract, không có business rule chỉ ở UI. Một Uvicorn process + scheduler đủ cho lab; outbox DB lưu notify sau commit. WebSocket là kênh chuyển tin, không phải nguồn chuẩn quota. Không thêm broker/microservice ở bản đầu.

**Agent service** là nguồn đo trạng thái phiên và sử dụng thực trên máy; chỉ được tiêu ngân sách server cấp. Modules gồm `core` (clock/policy/counter), `enforcement` (app/session), `dns`, `https_proxy`, `storage`, `security`, `ipc`, `service`. Local DB và secrets ở ProgramData, tray không được sửa. Interface OS: SessionState, InputIdle, SleepResume, ForegroundProcess, ExecutableIdentity, LockSession, NetworkConfiguration, TrayPresence, SecureStorage, TrustedClock. Unit test dùng fake adapter; acceptance OS dùng adapter Windows thật.

**Tray** quyền user chỉ hiển thị và gửi thao tác giới hạn: xem status/report/rules, tạo request, task completion, xác nhận đã nhận notification. Không có API pipe tùy ý sửa policy/lease hoặc chạy lệnh hệ thống. Service kiểm tra SID/session/PID của peer và challenge session; pipe chỉ chấp nhận phiên đã bind. Parent password ở uninstaller chỉ ở memory trong prompt minh bạch và gửi TLS để reauth; không thu Windows password.

**Giới hạn phiên**: một child/SID được bind trên mỗi device; nhiều device của cùng child được hỗ trợ. DNS loopback là cấp máy, không cho phép suy luận chắc chắn process/user từ query. Lab dùng một phiên tương tác được quản lý; khi đổi account hoặc có nhiều phiên gây nhập nhằng, dừng thu activity và enforcement, trả trạng thái cần thiết lập phiên đúng. Ghi bypass này trong M3, không thu dữ liệu người lớn để lấp chỗ trống.

**Mạng và khôi phục**: installer kiểm tra UDP/TCP 53, adapter IPv4/IPv6/VPN, DNS gốc, proxy, firewall và CA; lưu manifest trước mỗi thay đổi. Chỉ sửa cấu hình do OGK sở hữu. Failure cleanup khôi phục DNS/proxy/CA/rules theo manifest, không ghi đè sửa đổi hợp lệ của admin bằng snapshot mù quáng. Nếu conflict, hiển thị diagnostics và hướng dẫn phục hồi. DNS listener không mở trên LAN; authenticated server control vẫn phải truy cập được khi bật lọc. Bootstrap resolver/server pin không phụ thuộc một domain đã bị chính policy chặn.

## 3. Luật thời gian và bộ máy policy

### 3.1. Đếm sử dụng thực

Tính khi đúng SID đang interactive, unlocked, awake, có tray minh bạch, không pause/override miễn quota và idle chưa quá 300s. Đo hiệu thời gian đơn điệu; nếu sample cắt qua ngưỡng idle, chỉ tính phần đến 300s. Không đọc nội dung phím, title cửa sổ, ảnh hoặc tài liệu. Foreground app quyết định nhóm; background process không nhân tổng counter. App foreground đổi, lock, idle hoặc midnight kết thúc đoạn sử dụng; `app_stop.duration_sec` chứa duration đoạn, `app_start.duration_sec=0`.

Giữ fractional elapsed nội bộ, chốt report bằng quy tắc làm tròn thống nhất; quota cấp/tiêu đơn vị giây nguyên với accounting không vượt grant. Persist write-ahead allocation một quantum tối đa 1 giây trước khi cho phép quantum tiếp theo. Nếu crash không xác định quantum cuối đã dùng bao nhiêu, giữ charge bảo thủ ≤1s/crash và cờ technical uncertainty, không tự hoàn trả rồi double-spend. Đo hiệu năng fsync, sai số bình thường ≤±30s/giờ; test crash riêng công bố sai số tích lũy. Sleep/hibernate không tính active time; nguồn elapsed phục vụ expiry phải bao gồm sleep hoặc xác nhận lại server sau resume.

Ngày mới theo UTC trusted anchor chuyển sang timezone hồ sơ; tách đoạn đúng local midnight. Không dùng đồng hồ Windows bị chỉnh để tạo ngày quota. Lùi 3h không tăng quota, clock drift >120s ghi security alert riêng. Boot ID đổi thì monotonic cũ hết giá trị. Có trusted server mới mới chắc chắn tái neo ngày; RTC đơn độc không chứng minh thời gian offline.

Quota 180 giây: cảnh báo tại 120s, phút cuối dành lưu bài, yêu cầu khóa đúng 180s; ACK chỉ sau WTS locked. Đo thêm OS latency, không giấu thành công của API như đã khóa. Quota dài cảnh báo 10/5/1m; mốc cảnh báo dedup theo child/day/policy/threshold. `grace_mode=within_quota`, `grace_duration_sec=60`; chế độ `after_quota` hỗ trợ có cấu hình nhưng không bật ở bài mặc định. Ngoài lịch khóa ≤5s, không thêm grace.

### 3.2. State machine

| State | Điều kiện / hoạt động | Chuyển tiếp |
|---|---|---|
| UNENROLLED | Không policy hoặc credential; không theo dõi | Pairing hợp lệ → WAITING_FOR_TRAY |
| WAITING_FOR_TRAY | Chờ phiên/tray, không thu activity hoặc khóa | IPC presence + authenticated policy → ACTIVE; lỗi → SAFE_STOP |
| ACTIVE_ONLINE | Policy hợp lệ, online lease, heartbeat 60s/WS | Mất mạng → OFFLINE_VALID; pause → PAUSED |
| OFFLINE_VALID | Cached policy xác minh, elapsed <72h, chỉ ngân sách đã cấp | Hết ngân sách → khóa theo policy; hết freshness → EXPIRED_OPEN |
| PAUSED | 2h, không quota/activity/filter; audit tối thiểu | Hết/hủy → evaluate; lock_now mới hợp lệ → khóa |
| OVERRIDE | Scope bỏ khóa phiên/quota/lịch có hạn | Hết/hủy/new lock → evaluate; app/domain theo scope explicit |
| EXPIRED_OPEN | 72h không xác nhận; bỏ mọi enforcement/thu app-domain | Reconnect đầy đủ → reconcile rồi ACTIVE, không truy thu |
| TIME_UNCERTAIN_OPEN | Reboot/resume mất nguồn chứng minh expiry | Không mint quota; audit lý do; server authenticated → reconcile |
| DELETING | Fence tất cả upload, purge local rồi ACK | Xóa xong → UNENROLLED |
| SAFE_STOP | Tray/shell lỗi hoặc cleanup an toàn | Gỡ enforcement, restore mạng, dừng; SCM chỉ recovery/wait UI |

`LOCKED` là trạng thái Windows, không thay thế freshness/enrollment; agent có thể nhận parent command khi phiên khóa. Không hiển thị tray trên secure desktop. Khi thiếu tray thật sự, không tiếp tục monitoring trong service. Heartbeat tray đề xuất 1s, mất 3 nhịp bắt đầu cleanup, phải đo và ghi actual recovery; không coi timer này là SLA được đề gốc xác nhận.

### 3.3. Thứ tự đánh giá

Đầu tiên loại policy/command/grant hết hạn, sai signature/device/epoch/version. Safety exemptions và transparency luôn kiểm tra trước hành động. Lệnh lock_now còn hiệu lực thắng pause/override cũ; giới hạn lock command tối đa 15 phút, không dài hơn freshness deadline nên không thể giữ khóa qua 72h offline. Sau đó: fail-open → pause → unlock override có scope → lịch → quota chung → quota nhóm → app/domain rule → default. Unlock mới kết thúc lock_now cũ trong transaction server; sequence/revision ngăn command out-of-order áp lại lock cũ.

App rule: safety → hash → name → group → default. Domain rule: safety → explicit rule → category → default, match label suffix sau chuẩn hóa IDNA/lowercase/trailing dot. Website giáo dục cho phép, giải trí theo lịch/quota, xã hội block, games theo số dư nhóm, không phù hợp block, chưa phân loại block kèm nút review (mặc định thận trọng). Miễn lọc domain không tự mở Windows đang khóa. Report DNS không phải bằng chứng một người đã xem trang.

## 4. Thiết kế database

### 4.1. Quy tắc chung

Server SQLite đặt trên disk local, không chia sẻ file DB qua network filesystem. Bật `foreign_keys=ON` từng connection, WAL, busy_timeout, transaction write ngắn với retry hữu hạn; không giữ transaction trong khi gọi network/WS/hash file. SQLAlchemy 2 và Alembic có migration/seed idempotent. UUID định danh public, UTC timestamp chuẩn, CHECK enum/nonnegative, ownership tại query. INTEGER giây cho tiền thời gian; `NULL` quota = unlimited, `0` = không cho dùng. Không dùng float để tính ngân sách.

Các bảng dưới là thiết kế logic, chưa phải migration. PK là `id` trừ khi ghi khác; mọi `child_id/device_id/user_id/...` là FK thật nếu không phải tombstone pseudonymous. Unique compound được ghi rõ; xóa child đi qua deletion workflow, không dựa mù quáng vào cascade trước khi tạo fence/ACK capability.

| Bảng | Thuộc tính và khóa chính yếu | Ràng buộc / index |
|---|---|---|
| users | id, role, login_normalized, password_hash, failed_count, locked_until, created_at | UNIQUE login; role parent/child-view/admin; không public registration admin |
| parent_profiles | user_id PK/FK, display_name | Một parent profile/user; không yêu cầu dữ liệu định danh trẻ không cần thiết |
| auth_sessions | token_hash PK, user_id, child_scope_id nullable, created/expires/revoked_at, csrf_secret_cipher | expiry 12h; index user/expiry, rotation login, secret không log |
| totp_credentials / recovery_codes | user_id, encrypted_secret/key_id, enabled, last_step; code_hash, used_at | UNIQUE user; recovery hash UNIQUE; OTP step không replay; secret AES-GCM |
| children | id, parent_id, nickname, age_band, timezone, lifecycle, data_epoch | INDEX parent/id; không DOB/address; age band 6–11, epoch tăng khi xóa lịch sử |
| devices | id, child_id, installation_fingerprint_hash, bound_sid_cipher, status, last_seen, current_policy_version, credential_epoch | INDEX child/status; một active child/device; SID local identity không activity |
| enrollments | id, code_hash, parent_id, child_id, consent_version, consent_at, expires_at, used_at, attempts | UNIQUE code_hash; 8 ký tự random, 10m; redeem atomic |
| device_credentials | id, device_id, access_hash/expires, refresh_hash/expires, token_family, rotated/revoked_at | UNIQUE hashes; access 15m, refresh mặc định 30 ngày rolling, rotation/reuse revoke family |
| device_policy_keys | device_id+key_id PK, encrypted_hmac_key, activate/retire_at | Key tách purpose; AES-GCM server, DPAPI agent; giữ overlap rotation hữu hạn |
| policies / policy_versions | policy id/child/current_version; revision id/child/version/payload/digest/created/effective_at | UNIQUE(child,version); revision immutable; `events.policy_id` trỏ revision id |
| schedules | revision_id PK/FK, weekly_slots JSON | Validate đúng 7×48 booleans; ngày Monday-first; không arbitrary timezone code |
| application_rules | id, revision_id, name, sha256 nullable, group_id, action, reason, actor | SHA256 normalized 64 hex; INDEX revision/hash và revision/name |
| domain_rules | id, revision_id, domain, include_subdomains, action, reason, actor | UNIQUE revision/domain; IDNA/suffix validation; không URL |
| domain_categories | domain PK, category, source, verification_status, updated_at | Sáu category; ≥200 safe entries; source là metadata phân loại, không browsing |
| app_groups / group_budgets | group id/name; revision_id+group_id PK, daily_limit_sec | Game/education riêng website category; group unlimited nullable |
| safety_exceptions | id, kind, normalized_subject, verified_by, verified_at, source | Immutable system minimum; parent chỉ thêm cổng trường được xác minh, không xóa emergency core |
| quota_entitlements | id, child_id, local_date, pool, kind, amount_sec, source_operation | UNIQUE child/date/pool/source_operation; base/reward/adjustment; điều chỉnh có audit |
| quota_accounts | child_id+date+pool PK, entitlement_sec nullable, consumed_sec, reserved_sec, revision | CHECK counters ≥0; derived available=max(0,E−C−R); materialized projection từ ledger |
| quota_ledger | id, account key, operation_key, kind, delta_entitled, delta_reserved, delta_consumed, lease_id, created_at | UNIQUE operation_key/pool; append-only nghiệp vụ, purge theo privacy không giữ activity vĩnh viễn |
| quota_leases / lease_allocations | lease id/device/child/date/mode/epoch/state/expires_at; lease_id+pool PK reserved/consumed | CHECK 0≤consumed≤reserved initial; online/offline cùng account; allocations common+game atomic |
| offline_grants | grant_id PK/FK lease, valid_from/to, device_epoch, policy_revision, signed_digest | Tham chiếu escrow, không thêm ngân sách lần hai; chỉ đúng ngày/pool/device |
| lease_receipts | device_id+lease_id+sequence PK, cumulative_consumed, digest, accepted_at, closed | Cumulative monotone, replay identical no-op, changed body conflict |
| usage_aggregates | child_id+date+device_id+bucket PK, active_sec, covered_until | Từ ledger usage, watermark đảm bảo replay không cộng; app/domain aggregate riêng từ F3 |
| events | **ts, device_id, child_id, type, subject, duration_sec, policy_id** | **Chỉ 7 cột khai báo**; CHECK type/duration; INDEX(child_id,ts),(child_id,type,ts). SQLAlchemy Core, không thêm ORM id/created_at/URL |
| event_receipts | device_id+data_epoch+sequence PK, event_id UNIQUE theo device/epoch, payload_hash, received_at | Tách schema F3; atomic insert với events; không cần FK tới event rowid |
| sync_watermarks | device_id+data_epoch PK, contiguous_ack, min_accepted_ts, retired_epoch | Reject epoch cũ/seq đã chốt; gaps theo receipts, không nhảy watermark qua gap |
| commands / command_acknowledgments | id, child/device, sequence, type, payload, expiry, status; command+device PK result/applied_at | pending/delivered/applied/failed/expired; một ACK terminal/device; no secret payload |
| child_requests | id, child/device, type, minutes/domain, reason_cipher, rule_id, status, response_cipher, timestamps | pending/approved/rejected/cancelled/expired; message ngắn có giới hạn, không URL/content |
| parent_tasks / task_rewards | task id/child/title/description_cipher/minutes/deadline/status; task_id UNIQUE, reward_operation | Task open/submitted/approved/rejected/expired; thưởng một lần trên ngày duyệt |
| overrides / parental_pauses | id, child, scope, start/end, actor, cancelled_at, revision | TTL bắt buộc; pause mặc định 7200s, unlock 900s; index child/active window |
| audit_logs | id, actor, action, timestamp, source_ip_cipher, target, old/new_redacted | INDEX child/time và actor/time; không password/token/TOTP; child view che IP |
| security_alerts / device_lifecycle | id, device, code, timestamp, minimized_details | Clock/tray/uninstall/recovery riêng F3, không path/activity nội dung |
| deletion_jobs / deletion_targets | job id, owner, scope, state, started/completed; job+device PK status/acked_at | Scope full-child/history; pending khi offline; authorized reauth required |
| deletion_tombstones | pseudonymous_device_key, retired_epoch, job_id, revoked_at, backup_cutoff | Không nickname/history; giữ minimum chống resync, ACK và backup cleanup |
| outbox / operation_receipts | id/topic/target/minimal payload/retry state; actor+route+idempotency_key PK request_hash/result_ref | Commit với mutation; no-op retry cùng hash, 409 nếu cùng key khác body |

Local SQLite gồm policy cache/envelope, trusted anchors/boot/checkpoints, lease allocations/consumption, outgoing event envelopes và đúng payload bảy field, request queue, command receipts, warning/eye-break checkpoints, network recovery manifest và deletion fence. Payload nhạy cảm mã hóa, khóa không cùng plaintext DB; ProgramData ACL. Tray chỉ nhận view dữ liệu tối thiểu qua pipe, không mở file DB.

Policy revision cũ được giữ khi còn event/lease hợp lệ tham chiếu; dữ liệu lịch sử upload đúng epoch không bị từ chối chỉ vì active policy đã tăng version. Agent không được áp lại revision cũ cho enforcement. Retention xóa event trước rồi dọn revision không còn tham chiếu, giữ current revision và trạng thái grant chưa đối soát.

### 4.2. Transaction boundaries và retention

| Transaction | Bắt buộc atomic |
|---|---|
| Redeem enrollment | Validate parent/child/code/time → mark used → create device/credential/consent/audit |
| Save policy | Ownership + expected version → validate → immutable revision + active pointer + audit + outbox |
| Lease/reward | BEGIN IMMEDIATE → idempotency receipt → all pools balance check → ledger/projection/grant/reward/audit/outbox |
| Events batch | Validate fence/epoch/schema → receipt + event + aggregates trong cùng transaction; ACK sau commit |
| Delete start | Reauth/owner → fence epoch + tombstone + deletion job/targets + revoke normal capabilities + purge server data |
| Command ACK | Match device/command/expiry/revision → terminal result + receipt; không cấp reward lại |

Activity/events/aggregates, request text, task history, audit thay đổi và security history giữ tối đa 90 ngày; cấu hình/consent/current policy/active credentials giữ khi quan hệ còn tồn tại, xóa theo full-child job. Ledger chi tiết giữ 90 ngày; số dư đang mở/escrow unresolved được giảm còn định danh tối thiểu tới khi đóng, không lưu app/domain kèm theo. Receipt recent 90 ngày; contiguous watermark và retired epoch giữ theo device lifecycle để không tái nhận dữ liệu cũ. Auth sessions hết hạn purge trong 24h; access/refresh revoked hash giữ đến expiry/replay window. Backup mã hóa tối đa 90 ngày; không copy sang bên thứ ba.

Tombstone/deletion-only credential hash cần giữ tối thiểu tới mọi device ACK và backup cutoff; nếu device mất vĩnh viễn, state vẫn pending và minimum tombstone còn để chống hồi sinh, phải công bố trong PRIVACY. Không gọi đây là xóa tức thời tuyệt đối. Database WAL/backups/diagnostic exports cũng thuộc retention; cleanup dùng checkpoint/secure_delete phù hợp và key retirement, không hứa forensic erasure trên SSD.

## 5. Quota ledger và chống cấp trùng

### 5.1. Invariants

Account key = `(child_id, local_date, pool)`; pool common hoặc app-group. E là tổng entitlement ngày + reward + adjustment; C là consumed đã chốt; R là outstanding reserved chưa tiêu/hoàn. Available = `max(0,E−C−R)` (unlimited vẫn đếm usage nhưng không tạo cap hữu hạn).

Với entitlement không bị giảm hồi tố: `C + R ≤ E`. Khi parent giảm dưới đã cấp/đã tiêu, ghi policy adjustment và excess rõ ràng; stop grant mới, revoke online/chờ ACK offline. Không sửa lịch sử để làm invariant có vẻ đúng. Tổng exposure không tăng do retry hoặc concurrency. Usage đồng thời hai devices cộng vào C, không lấy max hay union.

Grant q: `R += q`. Consume delta trong grant: `R -= delta; C += delta`. Close hợp lệ với phần chưa dùng r: `R -= r`. Reward: `E += reward` duy nhất theo task/request/command operation. Không release reservation chỉ vì deadline/heartbeat timeout; thiết bị có thể đã dùng mà chưa báo. Expired-unsettled giữ R, không tái cấp; dữ liệu ngày cũ không tự chuyển vào ngày mới.

### 5.2. Luồng online và offline

1. Agent gọi lease request có device, child implicit từ credential, ngày trusted, pool nhu cầu, requested_sec≤10, operation key. Server không tin child_id client đưa nếu không khớp binding.
2. `BEGIN IMMEDIATE` đọc account sau khi có write lock. Kiểm tra lifecycle/policy/epoch/trusted day, available tất cả pool. Game yêu cầu reservation common và game cùng transaction; thất bại một pool thì không cấp một nửa. Nếu còn ít hơn 10s, cấp phần còn lại, không làm tròn lên.
3. Server ghi ledger/projection/lease/signed grant/receipt và commit rồi trả. Mất response thì retry cùng key trả grant cũ. SQLITE_BUSY retry bounded, hết hạn trả 503/Retry-After, không tạo grant local giả.
4. Agent xác minh grant, persist trước use, tiêu theo monotonic/quantum. Renewal sau khoảng 5s để có buffer; tối đa current+next lease. Mỗi giây active trừ common, game nếu foreground game. Đổi group thì đóng/chuyển allocations có kiểm tra, không lấy common làm game entitlement.
5. Consumption report chứa cumulative theo lease/pool, sequence và digest. Server áp phần tăng hợp lệ ≤reserved, không cộng toàn cumulative mỗi retry. Đóng lease: agent persist sealed state và relinquish unused trước ACK; sealed lease không dùng lại sau reboot. Server chỉ hoàn phần chưa dùng khi nhận close proof hợp lệ trong trust model Standard User.
6. Offline: consume phần online còn hợp lệ trước, rồi offline grant riêng đã reserve. Không tiêu hai grant cho cùng thời gian. Không có hoặc hết grant thì giải thích/khóa khi policy còn hiệu lực; server còn available không có nghĩa agent được tự lấy.
7. Reconnect: deletion/revoke fence trước, trusted time/policy trước grant mới, reconcile usage/closed grants rồi nhận reservation mới. Queue event không được trừ quota lần nữa. Policy expired chuyển open và không phát usage sau mốc open để truy thu.

Offline grants mang date, valid interval, pool, max seconds, device/credential/data epoch và revision; hiệu lực không vượt freshness horizon. Dự trữ cho ngày kế tiếp chỉ từ entitlement ngày đó, không transfer dư ngày trước; nếu không chứng minh ngày thì không dùng grant ngày mới. Wall-clock nhảy tới tương lai không làm expiry tự hoàn ngân sách. Reinstall device không reuse credential/grant cũ; snapshot rollback bởi admin/SYSTEM không thể chống tuyệt đối bằng phần mềm không có trusted hardware, ghi residual risk.

Ví dụ E=3600s: A giữ 1200 offline, B giữ 600 offline, còn 1800. A dùng 300: C=300, R=1500, available=1800. A offline dùng hết phần còn lại không được mượn 1800 chưa cấp. Hai request online đồng thời mỗi 1000 chỉ có tổng tối đa 1800 được cấp. Test invariant cùng crash, retry, out-of-order reports, quota decrease và midnight.

## 6. Policy và giao thức đồng bộ

### 6.1. Contract policy v1

Policy JSON là artifact ký, không phải payload event. UUID/version/epoch integer được validate; time RFC3339 UTC; seconds nguyên; schedule đúng 336 bool. JSON schema `additionalProperties=false`; kiểm duplicate keys, integer range, kích thước trước canonicalization. Mọi array có thứ tự xác định khi build revision.

```json
{
  "schema_version": 1,
  "device_id": "uuid-device",
  "credential_epoch": 1,
  "key_id": "device-key-v1",
  "payload": {
    "policy_id": "uuid-immutable-revision",
    "child_id": "uuid-child",
    "version": 1,
    "issued_at": "2026-11-12T00:00:00Z",
    "effective_at": "2026-11-12T00:00:00Z",
    "timezone": "Asia/Ho_Chi_Minh",
    "freshness": {"max_offline_sec": 259200, "behavior": "fail_open"},
    "quota": {"weekday_sec": 5400, "weekend_sec": 5400},
    "schedule": {"encoding": "weekly_boolean_matrix", "days": "7 arrays of 48 booleans"},
    "application_rules": [],
    "domain_rules": [],
    "group_budgets": [],
    "safesearch": {"enabled": true, "providers": ["google", "bing"]},
    "warnings": {"thresholds_sec": [600, 300, 60], "grace_mode": "within_quota", "grace_duration_sec": 60},
    "offline_grant_refs": [],
    "permanent_exceptions": [],
    "default_unknown_domain_action": "block_with_review"
  },
  "mac": "base64url-HMAC-SHA256"
}
```

Đây là minh họa cấu trúc: giá trị `schedule.days` phải thay bằng ma trận thực khi tạo schema/fixture ở P04, không được dùng chuỗi placeholder trong implementation. Rule gồm id, subject/hash/domain, action, category/group, reason, actor; permanent exceptions gồm loại, subject, verification metadata tối thiểu. Không đẩy secret hoặc audit IP xuống policy.

MAC bao phủ RFC8785 bytes của toàn envelope trừ `mac`, kèm domain separation `OGK:policy:v1`. Cùng payload revision có MAC khác theo device/key. Agent kiểm TLS/pin, MAC constant-time, child/device/epoch, effective time, monotonic version. Version bằng nhau và digest giống là no-op; cùng version khác digest reject; thấp hơn reject. Xác minh rồi persist staging, atomic swap last-known-good; crash không dùng policy nửa vời. Revision chưa effective được giữ pending. Cache corruption không fallback sang policy unsigned.

Heartbeat/time anchor ký purpose riêng mang request nonce, server UTC, expiry/freshness, current version, device/epoch và sequence. Tránh replay response cũ làm mới 72h; chỉ response fresh của request hiện tại qua TLS pinned hoặc signed server message nonce/sequence hợp lệ mới renew anchor. GET policy cache/304 chưa đủ nếu không có xác nhận thời gian fresh. Key/pin rotation phân phối bằng kênh đã tin cậy, overlap current/next và ACK; không download key mới qua endpoint không xác thực để “sửa” lỗi pin.

### 6.2. Transport và lỗi

Heartbeat 60s body: device_id, policy_version, agent_state, tray_state, boot_id, usage summaries/lease cumulative, last_sync_ack và request nonce. Response: server_time/nonce/signature, latest_version, pending_commands, sync/deletion flags, lease reconciliation result. Lease renewal là request riêng, không chờ heartbeat 60s. WS notification ngay sau outbox commit; fallback poll policy/commands mỗi 2s khi WS đứt. Retry exponential backoff có jitter khi server down, không phá SLA lúc mạng còn khỏe.

WS handshake dùng credential device đã xác thực qua header, không URL query token; server match path device_id. Ping/pong/liveness, message schema, sequence/expiry/epoch/MAC purpose command. Command states pending→delivered→applied/failed, hoặc expired; delivered không là applied. Parent command target child tạo delivery theo từng device, một business effect add15 ở child. Device persist command receipt trước ACK; restart chỉ kiểm trạng thái idempotent chứ không cộng reward. lock ACK kiểm WTS state; unlock ACK chỉ nhận OGK restriction đã được gỡ, không khẳng định OS đã mở.

### 6.3. Event envelope và sync

```json
{
  "batch_id": "uuid-batch",
  "data_epoch": 1,
  "items": [{
    "event_id": "uuid-event",
    "sequence": 42,
    "event": {
      "ts": "2026-11-12T00:01:00Z",
      "device_id": "uuid-device",
      "child_id": "uuid-child",
      "type": "app_stop",
      "subject": "notepad.exe",
      "duration_sec": 60,
      "policy_id": "uuid-immutable-revision"
    }
  }]
}
```

Enum F3 chỉ `app_start, app_stop, domain_query, blocked_app, blocked_domain, quota_warning, locked, unlock_request, override_granted`. Subject domain là PSL eTLD+1, không lấy hai nhãn cuối; app là executable/name chuẩn hóa. Event không gắn app/domain cụ thể (quota_warning/locked/override) dùng tên ứng dụng `OpenGuardKids`, không chèn JSON hay thông tin security vào subject. duration=0 cho event không biểu diễn đoạn usage. PSL đóng gói với version/license, cập nhật qua release kiểm chứng, không query bên thứ ba với lịch sử trẻ.

Mặc định batch≤100 items/256 KiB, ingest all-or-nothing sau validation; trả accepted/duplicate IDs và contiguous_ack, không bỏ silently item lỗi. Key cũ/cùng hash trả duplicate, cùng key khác body 409. Ack chỉ sau commit; agent xóa queue đã ACK trong local transaction. Response mất thì replay; network ngắt giữa chừng không tạo half receipt. 422 chỉ rõ item invalid để cách ly technical error, không log full payload; 410 cho epoch/profile deleted, agent purge trước retry. Event quá 90 ngày hoặc timestamp tương lai không hợp lệ bị từ chối; không sửa ts để làm mới dữ liệu.

DNS duplicate UDP transaction/retry trong cửa sổ 2s có key volatile `(client endpoint, query id, qname, qtype, decision)`; không ghi key này thành browsing data lâu dài. Một quyết định block phát một event và một notification có debounce, delivery retry luôn dedup bằng receipt. Các truy vấn DNS mới thật vẫn được đếm; nhãn dashboard luôn “Số lượt truy vấn DNS”, không số trang đã xem. Fail-open/pause không tạo event app/domain và không đo duration để truy thu.

Sync order: authenticated control/fence → local delete nếu cần → trusted time/current policy → revoke/command revision → lease reconciliation → event/request batches → aggregates/report refresh → grant mới. Delete có ưu tiên tuyệt đối; revoked normal credential không được upload, chỉ deletion control endpoint tối thiểu được phép. Retry queue bền, bounded disk, purge 90 ngày; khi hết dung lượng không silently drop, báo technical error và dừng monitoring an toàn nếu không thể duy trì tính minh bạch/ledger.

## 7. API v1

### 7.1. Quy ước contract

Các path theo M XXVI, mount dưới `/api/v1`; endpoint HTML riêng gọi cùng service. JSON UTF-8, schema đóng, UUID, UTC RFC3339, duration integer≥0. `Page<T>` = items,next_cursor; limit mặc định 50/max100. `Error` = code,message_vi,request_id,field_errors (không stack/secret). Status chung 400 malformed, 401 credential, 403 role, 404 object không thuộc scope, 409 conflict/version/idempotency, 410 revoked/deleted epoch, 422 schema, 429 rate limit+Retry-After, 503 unavailable. Không lộ existence qua 403/404 khác nhau theo dữ liệu của người khác.

Browser session cookie 12h, Secure/HttpOnly/Lax, rotate sau login, CSRF cho mọi mutation kể cả login/setup/logout, Origin check. Device bearer access 15m, refresh rotate, authenticated WS header. Child-view session short-lived 30 phút scope một child, mint qua paired tray challenge hoặc parent mở view; không mang quyền parent. Admin chỉ technical status, không tự có quyền đọc activity.

Mutation dùng `Idempotency-Key` tối đa 128 ký tự; key scoped actor+route, request_hash mismatch trả 409. Policy edit `If-Match` version, 409/412 khi stale; response version/ETag. Owner derived từ auth, mọi query joins parent→child→device; không tin child_id trong body. Parent rate mặc định read 120/min, write 30/min; login 10/min/IP và 5 sai/account khóa 15m; enrollment 5 thử/mã/10m; device lease 30/min, heartbeat 6/min, sync 60/min; request child 10/min, deletion 3/hour. Đây là cấu hình ban đầu, tuning phải giữ đủ capacity cho polling và leases, test 429 riêng.

### 7.2. Auth và danh tính

| Method/path | Request → response | Auth/validation/side effect |
|---|---|---|
| POST /auth/register | login,password≥10 → user id (201) | Chỉ parent registration lab được bật, không tự chọn admin; Argon2id; rate 5/hour/IP |
| POST /auth/login | login,password,otp/recovery nếu bật → user+session (200) | Lockout/CSRF, generic failure; không cấp full session trước MFA |
| POST /auth/logout | CSRF → 204 | Invalidate server session, clear cookie |
| GET /auth/me | — → user,role,scopes | Session, không secret |
| POST /auth/reauth | password,OTP nếu bật → short reauth capability 5m | Dùng cho deletion/uninstall/TOTP disable, purpose-bound |
| POST /auth/totp/setup | reauth → secret/otpauth local QR data | Parent; pending secret chưa enabled; no third-party QR |
| POST /auth/totp/verify | otp → enabled,recovery codes (một lần) | 6 số/30s, window ±1 step, chống replay; audit redacted |
| POST /auth/totp/recovery | recovery_code + login challenge → session hoặc reset authorization | Hash one-use, không backdoor, rate limit |
| DELETE /auth/totp | reauth → 204 | Disable và revoke recovery codes, audit |
| GET/POST /children | Page<Child> / nickname,age_band,timezone → Child (201) | Parent sở hữu; validate timezone IANA, không DOB/address |
| GET/PATCH /children/{id} | — / permitted profile fields → Child | Parent own; child GET self. Quota edit qua policy; deletion chỉ privacy API |
| GET /devices; GET /devices/{id} | filters/page → Device summaries | Parent own; child chỉ technical state thiết bị mình |
| DELETE /devices/{id} | reauth → revocation job (202) | Revoke normal credentials, stop/purge local protocol, không silently orphan leases |
| POST /enroll/create | child_id,consent_version → code,expires_at (201) | Parent own; CSPRNG 8 ký tự 10m, hash server |
| POST /enroll/complete | code,installation_id_hash,device proof → device_id,access,refresh,key bootstrap (201) | TLS pinned bootstrap; atomic one-use; minimal fingerprint |
| POST /auth/device/refresh | refresh token → rotated access/refresh | Bound device/family; old refresh replay revoke; không log token |
| POST /auth/child-session | device credential + local child challenge → child-scoped cookie/capability | Chỉ paired device/SID; token không đi query string, không sửa policy |

### 7.3. Policy, quota và control

| Method/path | Request → response | Auth/validation/side effect |
|---|---|---|
| GET /policy/{child_id} | version/ETag → policy view hoặc device signed envelope | Parent own/child self/device bind; redaction và signature đúng audience |
| PUT /policy/{child_id} | full PolicyDraft + If-Match → revision/version (200) | Parent own; 336 slots/rules/budgets validate; atomic audit/outbox |
| GET /policy/{child_id}/history | cursor → Page<RevisionSummary> | Owner/child self; immutable history |
| POST /policy/{child_id}/ack | version,digest,result → 204 | Device bound; true applied state, errors không báo PASS |
| POST /heartbeat | contract §6.2 → trusted control envelope | Device, nonce/sequence, exactly configured 60s interval |
| POST /quota/leases | date,pools,requested_sec,operation key → signed Lease (201/200 replay) | Device bound, epoch/policy checks; transaction all-pools |
| POST /quota/leases/{id}/usage | sequence,cumulative per pool → accepted totals | Device owns lease; monotone≤reserved, delta apply |
| POST /quota/leases/{id}/close | sealed sequence/cumulative/digest → closed/released totals | Persist seal before call; no timeout refund |
| POST /quota/offline-grants | child/device,date,pool,seconds → reserved Grant | Parent own; entitlement/available check; device fetch via sync |
| GET /quota/{child_id} | date → E,C,R,available,per-device reservations | Parent/child own; show offline unresolved explicitly |
| POST/GET /commands | target,type,TTL,params → Command (202) / Page<Command> | Parent own; lock/unlock/add15 only; idempotent child effect, command sequence |
| GET /commands/{id} | — → per-device status/result | Parent own or target device; expired not delivered anew |
| GET /devices/{id}/pending | last sequence/version → commands/latest_policy | Device fallback poll 2s when WS down, limit≥60/min |
| POST /commands/{id}/ack | status,result,applied_at,sequence → 204 | Device target; check replay/expiry, no extra quota effect |
| WSS /ws/device/{device_id} | authenticated handshake → command/policy/control notifications | Header credential, binding, size limit, ping/pong, sequence/MAC |
| POST/DELETE /children/{id}/pause | duration=7200 / active id → state | Parent own, signed TTL, audit/outbox; delete resumes |
| POST/DELETE /children/{id}/overrides | explicit scope,duration / id → state | Parent own; default unlock900s, no automatic Windows unlock |

### 7.4. Nghiệp vụ, báo cáo và privacy

| Method/path | Request → response | Auth/validation/side effect |
|---|---|---|
| POST /events/batch | envelope §6.3 → accepted/duplicates/contiguous_ack | Device bound, exact seven fields, epoch/fence/retention, atomic |
| POST/GET /requests | type,minutes/domain,reason≤280 chars,rule / filters → Request (201) / Page | Child self or device bound create; parent own read; no URL in reason/domain |
| GET/PATCH /requests/{id} | — / cancel → Request | Scope; only pending cancel by child, no approval client-side |
| POST /requests/{id}/approve | response,minutes hoặc domain allow action → resolved Request | Parent own; reward/policy update/audit/outbox atomic, pending-only |
| POST /requests/{id}/reject | response → Request | Parent own, terminal transition one-time |
| POST/GET /tasks | title,description≤500,minutes,deadline / filter → Task (201)/Page | Parent creates; child self reads, no uploaded proof/images |
| GET/PATCH /tasks/{id} | — / allowed edits → Task | Parent owner; approved task immutable reward, audit |
| POST /tasks/{id}/complete | task revision → submitted Task | Child self; parent vẫn phải approve |
| POST /tasks/{id}/approve | rechecked pending → Task,reward_receipt | Parent own; UNIQUE task reward; current local day |
| GET /reports/daily; /reports/weekly | child,date/range → totals/series/timezone/completeness | Parent own/child self; usage ledger, no cross-family |
| GET /reports/apps; /reports/domains; /reports/blocked | child,range → top10 hoặc counts | Apps duration; domains query count; dedup blocked occurrence |
| GET /reports/export.csv | child,week → CSV attachment | Parent own; UTF-8 BOM/timezone, escape formula-leading cells, no extra identifiers |
| GET /audit | child,cursor → Page<AuditView> | Parent owns; child redacted same policy history; admin technical only |
| POST /privacy/deletion | child_id,scope,reauth,confirm → Job (202) | Parent owner; fence before purge; job remains addressable by owner after child deletion |
| GET /privacy/deletion/{job_id} | — → server/device states | Parent own; no false complete for offline target |
| POST /device-control/check | device credential or deletion-only proof,nonce → signed deletion/revoke directive | Revoked identity chỉ được endpoint này, không normal refresh/upload |
| POST /device-control/deletion-ack | job/device/epoch,purge result,proof → 204 | Replay idempotent; tối thiểu credential cleanup sau commit |
| POST /devices/{id}/uninstall | parent reauth,purpose-bound local device proof → uninstall authorization | Ghi audit/revoke, online restore flow; offline dùng admin recovery rõ ràng |

Toàn bộ endpoint phải có OpenAPI/schema tests, ownership negative tests, malformed-body/rate-limit/timeout cases. Bounds phút thưởng/ngân sách 0..1440 phút/ngày mỗi pool (unlimited là chế độ riêng); yêu cầu trẻ tối đa 120 phút/lần theo mặc định cấu hình. Văn bản freeform không cho URL/content nhạy cảm; ưu tiên preset lý do và validation, không dùng bộ lọc như lời hứa loại được mọi PII.

## 8. Security, privacy và UX tích hợp

Argon2id cấu hình benchmark trên máy đích; cookie/CSRF/IDOR có ngay từ đầu. AES-GCM dùng nonce ngẫu nhiên không reuse, key_id và AAD gồm table/record/purpose. Key server từ env/protected secret file, local DPAPI; không hardcode, không log token/parent password/TOTP. Hash opaque token và recovery codes; HMAC/TOTP secret phải mã hóa vì cần đọc để sử dụng. Pin certificate/SPKI không thay hostname/chain verification, test wrong pin/expired cert và rollout pin.

STRIDE ít nhất 14 tình huống MP XXIII: clock, DNS, DoH, tray termination, cache tamper, token theft, cross-family IDOR, stalkerware, event replay, forged WS, CSRF, SQLi, service/server crash, certificate substitution. Gắn actor/asset/impact/likelihood/mitigation/residual/test; checklist ASVS nhóm auth/session/access control/input/data protection, chọn version khi triển khai và ghi rõ.

Parent UI đủ 13 menu MP XXVII, schedule 7×48, quota common/group/reservations/reward, offline pending rõ ràng. Child UI chữ lớn, Việt, icon local, giải thích luật/actor, số liệu cùng nguồn, request history và policy changes. Tray luôn status online/offline/sync/expired/revoked/deletion pending; API lỗi có trạng thái và retry, không stack trace. Không biểu diễn DNS query thành browsing time. Safety exemption không bị user block rule vô hiệu hóa.

20-20-20 sau 20 phút active, nhắc nhìn xa khoảng 6m trong 20s; không khóa; defer thông báo khi locked. Pause không ghi app/domain hoặc trừ quota. Khi nối lại sau fail-open, thông báo khôi phục nếu interactive, policy ngoài lịch vẫn áp SLA ≤5s. Không thu retrospective history để bù dữ liệu thiếu.

IPC peer authentication không biến tiến trình user thành nguồn tin tuyệt đối. Service tự kiểm tra WTS session, PID/SID và executable identity khi có thể; helper trong phiên chỉ cung cấp dữ liệu API cần session context, không có quyền cấp quota. Binary helper đặt trong thư mục chỉ admin sửa. Tấn công bằng quyền cùng user có thể giả mạo/tiêm vào tiến trình UI trong một số cấu hình; phải thử và ghi residual risk, không tuyên bố ACL named pipe chống tuyệt đối mọi tampering. Không thu thêm dữ liệu cấm để khắc phục hạn chế này.

## 9. Các phase triển khai nhỏ

P00 tương ứng phần phân tích và kiến trúc của M XXXII. P01–P14 chia nhỏ backend/agent/dashboard/security/test thành bước có dependency; security được làm xuyên suốt thay vì đợi cuối. Người phụ trách dự kiến: SV1 server/data, SV2 Windows/network, SV3 UI/QA/docs; chưa gán danh tính thật. Trong mỗi prompt triển khai chỉ làm phase được yêu cầu và cập nhật PROGRESS.

| Phase | Dependency | Phạm vi và file/module dự kiến | Acceptance để qua cổng |
|---|---|---|---|
| P00 Phân tích và thiết kế | Ba nguồn đọc được | Bốn tài liệu hiện tại | Đủ ma trận 4 mức, conflict/decision, DB/API/protocol/ledger/sync, phase gates; nguồn bất biến; chưa code |
| P01 Nền dự án và schema | P00 | pyproject/requirements, skeleton server/agent/dashboard/tests/scripts, SQLAlchemy/Alembic, config, architecture/API drafts | Cài dependency khóa phiên bản, import app, DB mới + migration, FK/CHECK/index/WAL; seed idempotent; không secrets |
| P02 Identity và auth | P01 | users/children/devices/enroll, session/CSRF/RBAC, Argon2id/TOTP, TLS config/pinning contract | V-NET01/F401/F501–507: expiry/lockout/rotation/replay/IDOR/CSRF, enrollment race một người thắng |
| P03 Quota ledger | P02 | quota entitlements/accounts/ledger/lease/grants/rewards primitives | Concurrent devices/multi-pool, retry/crash/expiry close, date split, reward one-time, quota decrease; invariant tests đạt |
| P04 Policy và commands | P02/P03 | immutable policy, validation/canonical HMAC, heartbeat/WS/outbox/poll, audit | Signature vectors/tamper/rollback/cross-device; commit+outbox crash; command lifecycle/dedup; policy notifications thật |
| P05 Requests tasks pause | P03/P04 | APIs business, state machines, override/pause, child session scopes | Request response lịch sử; approve concurrent một reward; pause7200/unlock900 scopes/expiry/priority; no bypass schedule via reward |
| P06 Events và reports | P03/P04 | exact events schema, receipts/watermarks, aggregates/reports/CSV | Seven columns+enum; batch rollback/retry/out-of-order; reports đúng nghĩa; CSV injection/ownership; epoch fences |
| P07 Service tray IPC và pairing | P02/P04 | Windows service/tray, ACL/DPAPI, session adapters, IPC/auth, bootstrap diagnostics | VM Win10/11 service thật, tray startup/consent, kill tray safe cleanup/stop; Session0 không lock giả; pairing/pinning thật |
| P08 Counter offline sync | P03–P07 | monotonic/session/idle/sleep, quotas/schedule/grace/eye-break, cache queue/sync/expiry | 180s và warning; ≤5s schedule; ±30s/hour; rollback3h/reboot; two-device offline; 72h fail-open/time-uncertain path; no replay |
| P09 App enforcement | P04/P07/P08 | psutil/hash cache/foreground/group/process safety + tray explanation | Rename Notepad; deny đúng SID/hash, critical OS không kill, hai counters; inaccessible file/PID reuse; reasons |
| P10 Network và HTTPS lab | P04/P07/P08 | UDP/TCP DNS/cache/categories/SafeSearch/DoH/manual DNS, lab proxy, installer network manifest | 200 catalog, 50+10 tests ≥95% và 0/20 FP; real SafeSearch/browser; /allowed,/blocked; no outside decrypt; restore/crash/fail-open |
| P11 Dashboard hoàn chỉnh | P02/P04/P05/P06/P08/P09/P10 | 13 menus, child view, schedule editor, reports/CSV, TOTP/privacy UI | Mobile/desktop E2E API thật, no mock data ngoài seed; parent/child parity; loading/error states, requests/tasks/pause |
| P12 Privacy security uninstall | P02/P06/P07/P10/P11 | deletion+retention+backup, authorization audit, uninstaller/recovery, PRIVACY/THREATMODEL | Offline delete pending/no resurrection; 90d purge; stolen/revoked token; ACL/IPC/security suite; uninstall restore/revoke, offline admin recovery |
| P13 Nghiệm thu tích hợp và đo | P08–P12 | tests windows_e2e/network/security/performance, evidence scripts, M1–M6/D1 checklist | ≥15 unit/5 integration tối thiểu và mọi 28/12 topics M; cả hai OS; ≥30 mẫu mỗi đo; 9 bypass; fault recovery; actual logs |
| P14 Cài sạch và bàn giao kỹ thuật | P13 | README/setup/cleanup/AI_USAGE/docs freeze, final acceptance matrix | Rehearsal install≤15m theo prerequisites, rollback/uninstall; all allowed requirements verified; no critical unresolved hidden; ghi giới hạn; chưa FNL files |

Task 5 tích hợp P05/P06/P11 và các phần retention, xóa, bảo mật, gỡ của P12 trên Bright. Các bài Windows của P07/P13 và diễn tập backup/restore vẫn chờ. Xem [tiến độ](PROGRESS.md) và [checklist Windows](TEST_PLAN.md#nghiệm-thu-trên-windows).

Lịch tham khảo sáu tuần: W1 P00–P02 và spike VM feasibility; W2 P03–P06; W3 P07–P09; W4 P10 và chuẩn bị UI; W5 P11–P12; W6 P13–P14/fix. Đây là ước lượng cho ba sinh viên, chưa đo velocity. Spike P07 về Session0/tray và P10 về port53/CA được phép thử sớm sau P01 để phát hiện blocker, nhưng không đánh dấu phase hoàn thành trước dependency. Thiếu VM/giấy phép/ủy quyền thì ghi BLOCKED và tiếp tục phần không phụ thuộc; không bỏ requirement.

## 10. Kế hoạch kiểm chứng

### 10.1. Unit và integration

Unit bao phủ đủ 28 nhóm M XXVIII: weekday/weekend, reset, midnight split, idle300, lock, grace/deadline, schedule336, hash, DNS suffix, six categories, SafeSearch, signature, rollback, event dedup, offline budget, concurrent leases, command dedup, one-time reward, pause, ownership, clock, CSV, retention, tombstone, lockout, TOTP, safety allowlist, expiry. Thêm quorum không cần thiết; concurrency dùng SQLite thật và independent connections, không mock repository để chứng minh atomicity.

12 integration flows bắt buộc: login→enroll→policy; update policy; emergency lock; offline→reconnect dedup; DNS block→UI→event; renamed app hash; request→approve; two devices shared quota; HTTPS lab path; delete online/offline; pause expiry; uninstall restore/revoke. V-ID trong matrix là tên traceability; khi code tạo test path và điền actual evidence vào hàng tương ứng. Không dùng nhiều assertion đếm giả thành 15 tests.

### 10.2. Windows, mạng và hiệu năng

Lab tối thiểu server + hai VM Windows x64, chạy bộ tương thích trên cả Windows10/11, Standard User và admin setup riêng, snapshot khôi phục có ủy quyền, fake child account. Dữ liệu test public safe, neutral simulated lab; không actual adult sites. Domain classification ≥200 không đồng nghĩa 200 samples acceptance; 60 mục phụ lục kiểm riêng, 20 education nằm bộ50 chính.

SLA online đo từ thao tác parent qua response/commit đến ACK có state thực, monotonic instrumentation và correlation id không chứa activity content. Policy ≤60s, urgent <5s với WS và kiểm fallback; schedule ≤5s tại boundary; quota yêu cầu khóa 180s (ghi cả dispatch/error/actual Windows latency). Đồng bộ clocks máy đo hoặc dùng round-trip parent/agent trace có uncertainty để không giả subsecond precision.

M4 ít nhất 30 raw samples cho CPU/RAM idle và peak, DNS p50/p95 baseline vs agent với warm/cold cache nêu rõ, policy latency; bổ sung urgent latency và service recovery 30 mẫu theo M XXVIII. Lưu OS/version/build/config/workload/sample timestamps, thống kê và phương pháp percentile, không chỉ screenshot tổng hợp. CPU/RAM đề không có trần cố định: báo actual và đánh giá, không tự đặt con số PASS từ cảm tính.

M3 thử đủ chín: manual DNS, DoH, DoT, VPN/public proxy, direct IP, Safe Mode, USB boot, alternate account, process termination. Không thể chặn USB/admin tuyệt đối; kết quả bypass được ghi đúng cùng mitigation/residual, không bị che bằng unit PASS. M5 mất mạng/server down/agent killed, mong đợi/thực tế/recovery, mạng có phục hồi. M6 rollback 3h/boot/server nonce/time anchors/72h. D1 theo đủ 20 bước MP XXX, có vị trí evidence và expected/actual; chưa quay video.

### 10.3. Điều kiện phát hành

Mỗi requirement có implementation path, test path/command, môi trường, actual result và evidence. Chỉ dùng PASS/FAIL/NOT TESTED/BLOCKED/NOT APPLICABLE (có lý do); không dùng NOT APPLICABLE cho bonus để bỏ scope. Thiếu Windows E2E thì không PASS bằng mock. Khi lỗi sửa đúng phạm vi rồi chạy lại tests ảnh hưởng trước khi chuyển dependency.

Hoàn tất sản phẩm đợt phát triển chỉ khi tất cả hạng mục được phép triển khai/verify, schema/privacy/safety đáp ứng, installer/uninstaller thật và README tái lập. FNL01–03 giữ trạng thái hoãn cho prompt học thuật riêng. Giai đoạn 0 kết thúc ngay khi bốn tài liệu được kiểm tra, không tự bắt đầu P01.

## 11. Tài liệu cần duy trì ở các phase sau

P01–P04 tách thiết kế trong tài liệu này thành ARCHITECTURE.md và API.md có schema thực, OpenAPI và giao thức chính sách; P06/P12 PRIVACY.md và child version; P12 THREATMODEL.md/ASVS; P13 TEST_PLAN.md và hồ sơ bằng chứng; P14 README.md, agent README, AI_USAGE.md và setup/uninstall troubleshooting. Không tạo chúng ở P00 vì người dùng chỉ yêu cầu bốn file kế hoạch.

Mỗi phase ghi trong PROGRESS: đầu vào/dependency, files changed, tests command/môi trường/actual, bugs/limits, matrix rows cập nhật và next step. Mọi thay đổi quyết định thêm ADR trong DECISIONS, không âm thầm đổi N=3/fail-open/shared quota/180s/lab-only. Các căn cứ kỹ thuật và điểm giới hạn đã đối chiếu nằm ở cuối DECISIONS; đây là thiết kế cần thử nghiệm, không chứng nhận sản phẩm đã hoạt động.

## Trạng thái sau Task 6 (2026-11-14)

P01–P12 đã hiện thực và có kiểm thử tự động; P13 (đo lường, đường vòng) đã đo trên máy ảo Windows 11 từ 20 đến 29/12/2026 ([bằng chứng](evidence/vm/README.md)). P14 đã cài gói Máy Con và nghiệm thu các ca chính trên máy ảo ([kết quả](REQUIREMENTS_MATRIX.md#nghiệm-thu-trên-máy-ảo-windows-11-từ-20-đến-29122026)); chưa bấm giờ cài đặt 15 phút trên máy sạch và chưa thử hai máy ảo cùng lúc. Task 6 không đổi kiến trúc hay schema; các bản sửa và quyết định D44–D51 ở [DECISIONS](DECISIONS.md), danh sách việc còn lại ở [các ca nghiệm thu Windows](TEST_PLAN.md#nghiệm-thu-trên-windows).

## Cập nhật giao diện và chính sách (2026-11-22)

Mức kiểm soát, danh mục web và báo cáo dùng luồng chính sách và dữ liệu của P04, P06, P09–P11. Kiểm tra hồ sơ cũ, tạo và đổi mức, chữ ký bản chính sách, quyền truy cập báo cáo và giao diện ở hai vai trò. Khi nghiệm thu trên guest, cập nhật Windows Agent rồi kiểm tra chặn theo danh mục, theo lịch và các quy tắc riêng qua DNS Proxy. [Tiến độ giao diện](PROGRESS.md#cập-nhật-mức-kiểm-soát-và-báo-cáo-2026-11-22)

Hai giao diện dùng cùng dữ liệu báo cáo để hiển thị danh mục website theo trạng thái được phép và không được phép. Các ca kiểm tra gồm nhóm rỗng, khung giờ, tạm dừng giới hạn và bố cục trên điện thoại. [Kết quả kiểm tra](PROGRESS.md#bố-cục-danh-mục-website-hôm-nay-2026-11-23)

Kiểm tra riêng khung giờ website và số dư hạn mức ứng dụng, gồm trường hợp hạn mức chung không giới hạn và trường hợp hạn mức chung hết trước khi khung giờ đóng. [Kết quả kiểm tra](PROGRESS.md#phân-biệt-khung-giờ-website-và-hạn-mức-ứng-dụng-2026-11-23)

Trong P07, P09–P11, mở rộng pool học riêng cho tab HTTPS do tiện ích Chrome/Edge xác nhận. Kiểm tra chuyển tab, chuyển cửa sổ, tín hiệu hết hạn, hạn mức chung đã hết và quy tắc tên miền. Nghiệm thu Windows guest với Agent đã ghép đôi và hai trình duyệt đã cài tiện ích. [Tiến độ kiểm thử](PROGRESS.md#giờ-học-riêng-cho-tab-website-2026-11-23)

## Nhóm ứng dụng và giao diện phụ huynh (2026-11-25)

Trong UI-3, thao tác thêm ứng dụng dùng hai nhóm Học tập và Giải trí. Bộ lọc trạng thái áp dụng theo nhóm đang xem. Khi sửa quy tắc cũ, phụ huynh có thể giữ mã nhóm hiện tại hoặc gán một trong hai nhóm. Quy tắc cũ chỉ thay đổi khi được lưu. Trong UI-7, kiểm tra lưu và tải lại nhóm, điều hướng bàn phím và bố cục responsive. [Kết quả kiểm tra](PROGRESS.md#nhóm-ứng-dụng-và-giao-diện-phụ-huynh-25112026)

## Thiết kế lại giao diện phụ huynh (2026-11-25)

Trong UI-7, kiểm tra ô Tổng quan sau khi gỡ lối tắt, điều hướng từ 320 đến 1440 CSS px và chức năng chính của từng màn hình phụ huynh. Các tác vụ dùng API trong UI-3 đến UI-5. [Tiến độ kiểm thử](PROGRESS.md#thiết-kế-lại-giao-diện-phụ-huynh-25112026)

## Chế độ màu và giao diện trẻ (2026-11-25)

Trong UI-6 và UI-7, kiểm tra chế độ sáng tối của dashboard và lưu lựa chọn khi tải lại hoặc chuyển vai trò. Kiểm tra điều hướng trẻ giữa biểu mẫu báo chặn nhầm, lịch sử yêu cầu, báo cáo, quy tắc, nhật ký và quyền riêng tư. [Tiến độ kiểm thử](PROGRESS.md#chế-độ-sáng-tối-và-giao-diện-trẻ-25112026)

## Nghiệm thu luồng Máy Con (2026-11-26)

Trong P13–P14, cài bằng luồng Windows Service, ghép đôi qua Tray và đo khóa phiên WTS, lọc DNS, độ trễ chính sách. Chạy trên hai máy ảo để kiểm tra cấp lại hạn mức sau đối soát. [Tiến độ kiểm thử](PROGRESS.md#hồi-quy-hạn-mức-và-đường-khởi-chạy-máy-con-26112026)

## Hạn mức nhóm và tinh chỉnh dashboard (2026-11-26)

Trong UI-3 và UI-7, kiểm tra chuyển từ hạn mức học riêng sang hạn mức chung mà vẫn dùng lịch tuần. Kiểm tra riêng giá trị 0 và khung giờ học có hai mốc. Hồi quy các nhãn, bảng số dư và bố cục lọc web trên điện thoại. [Tiến độ](PROGRESS.md#hạn-mức-nhóm-và-tinh-chỉnh-dashboard-phụ-huynh-26112026)

## Sửa lỗi nghiệm thu sản phẩm (2026-11-27)

Chạy hồi quy heartbeat có quota, nâng cấp dữ liệu sự kiện và tự dừng khi Tray không hoạt động. Các bước P13 còn lại cần guest Windows x64 gồm quan sát SCM sau mất Tray, khôi phục DNS lab và đối chiếu nhịp tim cùng quota với thời gian sử dụng.

## PR #17 và HTTPS Tailscale (2026-12-16)

Kiểm thử tự động việc giữ pin khi tên Agent trùng tên dashboard, từ chối chứng chỉ thay thế không hợp lệ và xuất gói Máy Con ngoại tuyến. Bước tiếp theo trên máy thử nghiệm là kiểm tra nhịp tim trước và sau khi chuyển Agent sang IP, rồi mở dashboard bằng chứng chỉ Tailscale thật trên điện thoại.

## P07 và P11 · Bảng của trẻ trên Windows (2026-12-16)

Đã dùng chung giao diện cho Tray và chế độ mô phỏng. Đã kiểm tra điều hướng, hạn mức và phản hồi qua API bằng hồ sơ thử. Bước tiếp theo trong P13 là cài gói mới trong máy ảo Windows được phép, mở bằng tài khoản Standard User, kiểm tra tỉ lệ hiển thị và đối chiếu giờ cùng phản hồi với dashboard trên máy thứ hai.

## P07 và P11 · Nội dung được phép và hạn chế (2026-12-16)

Đã thêm hai thẻ danh mục và trang chi tiết có thời lượng, giờ mở lại, quy tắc ứng dụng và tên miền. Bước tiếp theo trên VM là thay đổi quy tắc từ dashboard bằng hồ sơ thử, đối chiếu khi đến giờ mở lại, khi ngắt mạng và khi kết nối lại.

## P07 và P11 · Xem trước cho phụ huynh (2026-12-16)

Đã tách thao tác xem trước trên web khỏi luồng gửi yêu cầu trên Máy Con theo D82. Đã kiểm tra đổi hồ sơ và quay lại trên Chrome. Bước tiếp theo ở P13 là ghép đôi và khởi động lại gói mới trên VM Windows, kiểm tra trình duyệt vẫn đóng và đối chiếu phản hồi giữa hai máy.

## P07, P11 và P13 · Kiểm tra tích hợp ngày 17/12/2026

Đã thử từ dashboard đến bảng Tk và chiều ngược lại trên HTTPS cục bộ. Các luồng gồm cập nhật hạn mức, quy tắc ứng dụng và website, phân trang yêu cầu, trả lời báo chặn nhầm, duyệt giờ và nhiệm vụ. Xem nhật ký trong [PROGRESS.md](PROGRESS.md).

Bước tiếp theo của P13 là nghiệm thu gói mới trên hai máy Windows được phép, gồm khởi động lại dịch vụ, mất mạng, thực thi DNS và khóa phiên thật. Các phép đo M1–M6 tiếp tục theo [kế hoạch kiểm thử](TEST_PLAN.md).

## Sửa lỗi theo ghi chú kiểm thử 18/12/2026 (19/12/2026)

Đã xử lý 12 mục trong ghi chú (D94–D99). Bước tiếp theo trên VM được phép: cài lại gói Máy Con, kiểm tra Widgets không bị đóng ở hồ sơ Chặt chẽ, ngắt Máy Mẹ trong lúc trẻ dùng máy (không khóa, khóa khi hết số dư), duyệt báo chặn nhầm rồi mở lại trang, gửi và hủy "Mở giới hạn tạm thời".


## Điều khiển từ xa và lọc web (21/12/2026)

Đã kiểm tra UI-4 và UI-5 theo D102 trên trình duyệt và API. Bước tiếp theo trên VM được phép là đối chiếu thời điểm Máy Con áp dụng, hủy và hết hạn mở giới hạn với trạng thái nút trên dashboard.

## Đồng bộ tài liệu và bản nộp (28/12/2026)

Đối chiếu [thao tác trên dashboard](API.md#thao-tác-trên-dashboard) với [các bước nghiệm thu](TEST_PLAN.md#nghiệm-thu-dashboard). Khi đóng gói, kiểm tra liên kết, đối chiếu mã nguồn với Bright và loại dữ liệu do máy chủ tạo. Xem [kết quả](PROGRESS.md#đồng-bộ-bản-nộp-28122026).
