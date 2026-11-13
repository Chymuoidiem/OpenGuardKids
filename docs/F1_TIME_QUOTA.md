# F1 — quota chung và bộ đếm thời gian

Phạm vi: P03, phần nhiệm vụ/pause của P05, P08 và giao diện F1 tại `/f1`. Không triển khai bộ lọc F2, DNS hoặc báo cáo Word/PDF. Kết quả kiểm thử cuối và trạng thái nghiệm thu nằm trong [PROGRESS](PROGRESS.md).

## Vận hành

Chạy `uv sync --locked`, cấu hình server theo [API](API.md), rồi `python -m alembic upgrade head` trước khi chạy bản mới. Migration `0003` tạo các bảng F1; không sửa schema bảy cột của `events`. Không áp migration lên dữ liệu sử dụng thật trong các bài test của lượt này. Giữ bản sao DB và master key trước nâng cấp; không chạy downgrade trên DB đang có lease chưa đối soát.

Mở `https://<server>/f1`, đăng nhập parent/TOTP, chọn hồ sơ. Có quota ngày thường/cuối tuần, lịch 336 ô với copy/preset, nhóm học tập/trò chơi, nhiệm vụ và duyệt thưởng, pause/hủy pause, ngân sách offline theo thiết bị/ngày/nhóm. Mọi thao tác gọi API cùng origin có kiểm ownership, CSRF và transaction trên server. Không có CDN hoặc analytics.

Agent dùng installer/SCM/Tray sẵn có. Chỉ installer trong VM được phép mới thay đổi Service/ACL. `psutil` đã có trong lockfile. Tray luôn hiện trạng thái, thông báo, dữ liệu đã đồng bộ và nút hoàn thành nhiệm vụ. Cửa sổ nhiệm vụ tải từ backend; parent duyệt mới phát sinh reward.

## Sổ quota và đối soát

Khóa tài khoản là `(child_id, local_day, pool)`; **không phải device_id**. `E = base_sec + reward_sec`, `C = consumed_sec`, `R = reserved_sec`; số có thể cấp `max(0,E-C-R)`. `base_sec=NULL` là không giới hạn, `0` là không được dùng. Quota grace sau hạn, nếu chọn, là một phần entitlement chung; mặc định 60 giây cuối nằm trong quota nên quota 180 giây không thành 240 giây.

- `BEGIN IMMEDIATE` trên SQLite WAL bảo vệ toàn bộ đọc số dư/cấp lease/ghi ledger/commit. Giữ chỗ common và group nguyên tử; cấp phần còn lại nếu ít hơn yêu cầu. Retry cùng operation UUID trả grant cũ; nội dung khác bị 409. Online tối đa hai lease chưa đóng, mỗi lần tối đa 10 giây; expiry 30 giây hoặc nửa đêm, lấy mốc sớm hơn.
- Grant có chữ ký HMAC purpose `OGK:quota:v1`, gắn child, device, epoch, version, ngày, các pool và thời hạn. Offline grant dùng cùng escrow, chỉ do parent cấp, tối đa hôm nay và hai ngày tiếp theo. Không tự tạo ngân sách offline khi reboot.
- Receipt là cumulative, sequence tăng và digest bất biến. `cumulative` là common; `group_cumulative` là nhóm, mặc định bằng common với client gửi dạng cũ. Agent giữ fractional credit riêng cho common và nhóm nên đổi ứng dụng không trừ common hai lần. Reservation ở các pool vẫn được tạo cùng transaction.
- Agent ghi tiền thời gian trước khi sử dụng quantum tối đa một giây, lưu bằng DPAPI/SQLite synchronous FULL. Cumulative và pending request/receipt tồn tại qua crash. Seal được commit trước khi gửi close. Server chỉ hoàn phần chưa dùng sau close hợp lệ; **timeout không hoàn reservation**. Tiêu thụ cũ được ghi về đúng ngày lease, không cộng vào ngày hiện tại.
- Mất response cấp lease: tìm lại lease đang mở hoặc retry operation đã lưu. Mất ACK: phát lại đúng receipt đã lưu, không dựng body mới dưới sequence cũ. Grant đã đóng có tombstone cục bộ; không mở lại vì nhận response lặp. Nếu mất trạng thái ví nhưng server đã có receipt, agent chốt bảo thủ toàn bộ grant thay vì phục hồi số dư có thể đã tiêu offline.
- Account giảm quota vẫn giữ C/R của tiền đã cấp; available bằng 0 nếu E mới thấp hơn C+R. Không thể thu hồi tức thời escrow trên máy đã offline. Các credit `add_15_minutes` có từ P07 được đưa vào ledger đúng một lần khi khởi tạo account.

## Thời gian, cảnh báo và quyền riêng tư

Freshness dùng heartbeat nonce qua TLS đã pin, monotonic anchor và elapsed gồm sleep. Sau reboot chưa có heartbeat mới, trạng thái time-uncertain fail-open; không cấp lại quota hay truy thu thời gian đã mở. Đúng 259200 giây từ anchor thì bỏ enforcement. Ngày và slot lấy từ UTC trusted anchor chuyển qua timezone hồ sơ, mặc định Asia/Ho_Chi_Minh; wall-clock Windows không reset ngày. Lệch trên 120 giây được gửi audit kỹ thuật riêng, không thêm event type vào F3.

Vòng counter độc lập với network. Thời lượng active dùng monotonic độ phân giải cao và `QueryUnbiasedInterruptTimePrecise` để loại sleep; idle do `GetLastInputInfo` trong Tray của đúng session. Service xác minh PID/session/SID và tên executable; không đọc phím, title cửa sổ, nội dung tài liệu hoặc màn hình. Hash executable chạy ở worker riêng để không giữ vòng deadline. Khi pause/fail-open/locked/không có Tray, không lấy identity ứng dụng để giám sát.

Phần vượt biên quantum do scheduler được trừ vào quantum đã trả tiếp theo, không bỏ vài millisecond mỗi giây. Đếm 300 giây đầu idle, dừng phần vượt 300; credit lẻ giữ lại khi idle hoặc đổi foreground. Không có grant ngày mới thì không tự cấp sau nửa đêm. Quota và event duration là giây nguyên; ledger làm tròn quantum bảo thủ tối đa một giây chưa dùng cho mỗi pool đang có credit khi crash. Common chỉ có một credit nên không nhân sai số theo số lần chuyển nhóm. Đây không thay thế phép đo accuracy Windows một giờ trên VM.

Cảnh báo common 600/300/60 giây dùng số dư server đã hiệu chỉnh phần tiêu cục bộ chưa báo, tránh trễ khi đổi lease. Server có claim theo child/day/version/threshold; offline dedup theo ví thiết bị. Hai máy bị chia cắt mạng có thể cùng thông báo tại chỗ; không thể đảm bảo notification toàn hồ sơ duy nhất khi cả hai đều offline. Eye reminder lặp sau 1200 giây active, có ID thông báo mới cho từng chu kỳ; không khóa Windows. Cảnh báo/eye checkpoint tồn tại qua restart.

Pause có TTL 7200 giây theo trusted time, parent hủy được, scope toàn hồ sơ. Không trừ quota/ghi app trong pause. `lock_now` còn hiệu lực vẫn có ưu tiên. Hết quota nhóm chỉ đi qua adapter nhóm; không phát lệnh khóa phiên khi common còn. Hết common hoặc ngoài lịch dùng đường khóa Tray sẵn có. Chỉ WTS locked mới là xác nhận Windows đã khóa; thấy lock action hoặc API trả về không được coi là nghiệm thu desktop.

## Bằng chứng và các ca VM còn phải thực hiện

`tests/test_f1.py` dùng SQLite file thật, independent connections, FastAPI API và TLS loopback, DPAPI trên Windows. Bao phủ concurrency/double spending, nhiều pool, retry/receipt đổi nội dung/sai thứ tự, missing response/ACK, crash/reboot, hai ví offline, quota decrease, midnight/weekday/weekend, clock rollback/freshness, lịch đủ 336 slot, idle/sleep/pause, grace/warnings, reward concurrent, eye reminder, UI contract và adapter Windows đọc chính tiến trình test.

Bài một giờ trong suite là **14.400 khoảng lấy mẫu bằng đồng hồ giả lập**, có 14.401 điểm gồm điểm đầu/cuối, lưu DPAPI và SQLite thật. Nó kiểm tra thuật toán/sai số lượng tử, không phải một giờ hoạt động Windows đo độc lập. Bài thread deadline dùng thời gian thực và network bị treo nhưng mock activity/lock adapter. Bài HTTPS dùng transport và TLS thật, không tự biến thành E2E Service.

Các ca sau chưa được đánh dấu PASS nếu chưa có VM được phép:

| Ca | Điều phải quan sát trên Windows 10/11 Standard User |
|---|---|
| W-F1-01 | Quota 180s: cảnh báo tại 120s, dispatch 180s, thời điểm WTS khóa thật và latency riêng |
| W-F1-02 | Dùng một giờ đo độc lập; các đoạn idle, lock/unlock, foreground và sleep/resume; sai số thực ≤±30s/h |
| W-F1-03 | Hết quota game chỉ dừng app lab thuộc nhóm, học tập tiếp tục; không khóa Windows; PID recycle và process bảo vệ |
| W-F1-04 | Hai VM dùng đồng thời, offline, reboot/crash Service giữa commit/ACK, reconnect và ledger không vượt entitlement |
| W-F1-05 | Phiên qua nửa đêm địa phương; lùi RTC 3h; offline 72h thật hoặc harness VM có nguồn thời gian được kiểm chứng |
| W-F1-06 | Mất Tray/shell/SCM, policy/pause/lock_now cạnh tranh; deadline lịch ≤5s đến trạng thái khóa thật |
| W-F1-07 | Task tạo→Tray submit→parent approve lặp; pause hết/hủy; nhắc mắt nhiều chu kỳ, quyền DPAPI LocalSystem/ACL |

Không cài Service, đổi RTC, DNS, proxy, firewall, chứng chỉ hệ thống, khóa desktop hoặc kill ứng dụng đang dùng trên máy hiện tại để thay cho các ca VM.

Nguồn API Windows: [GetLastInputInfo](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getlastinputinfo), [GetTickCount64](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-gettickcount64), [QueryUnbiasedInterruptTimePrecise](https://learn.microsoft.com/en-us/windows/win32/api/realtimeapiset/nf-realtimeapiset-queryunbiasedinterrupttimeprecise).

Kết quả cuối 2026-11-13: 56 PASS / 0 FAIL / 0 SKIPPED, gồm 30 F1. [Probe QPC](evidence/f1-realtime-180-v2.json): dispatch180,020375s, warning120,037149s, ledger180s; activity giả, không khóa Windows. [Script](../scripts/measure_f1_counter.py) chỉ chạy với loopback lab và grant đúng thời lượng, dùng output mới cho ví mới; ví được giữ để đối soát khi probe lỗi. Một phép đo dispatch không chứng nhận latency WTS hoặc accuracy một giờ Windows.

## Chốt từng hạng mục F1

Trạng thái: **F1 IMPLEMENTATION COMPLETE – WINDOWS E2E PENDING**. PASS tự động dưới đây thuộc lần regression 56/56 (30 F1), không phải PASS Windows E2E. Toàn bộ hạng mục có mã tích hợp; không còn test thất bại trong phạm vi đã chạy.

| Hạng mục | Triển khai | Unit/integration | Windows thật đã kiểm tra / còn thiếu |
|---|---|---|---|
| Quota ngày thường/cuối tuần | Có | PASS: entitlement, null/0, đổi ngày | Chưa chạy Service qua weekday/weekend trên VM |
| Lịch 7×48 | Có | PASS:336 slot, UI Chrome/API/DB preset/copy | Chrome thật đạt; chưa đo Service khóa ngoài lịch |
| Đếm thời gian sử dụng | Có | PASS:14.400 khoảng giả lập, fractional common/group | DPAPI và awake clock thật đạt; chưa đo một giờ active trên VM |
| Idle trên 5 phút | Có | PASS:boundary300, không tính phần vượt | Chưa idle bàn phím/chuột thực300s trong Tray |
| Cảnh báo10/5/1 | Có | PASS:600/300/60 và idempotency | Probe thực báo60 tại120,037s qua state; chưa thấy balloon Tray3 mốc |
| Grace/hard deadline | Có | PASS:within/after/disabled; scheduler jitter | QPC dispatch180,020s; chưa nghiệm thu WTS lock |
| Khóa quota3 phút | Có, tái sử dụng khóa Tray | PASS:counter180, bridge dispatch, không chờ network | **Chưa khóa desktop Windows thật** |
| Quota chung nhiều máy | Có, child/day/pool | PASS:consumption cộng dồn, hai thiết bị | Chưa hai VM có Service đồng thời |
| Atomic ledger/reservation leases | Có | PASS:SQLite connections cạnh tranh, retry/ACK/response/conflict | SQLite/HTTPS thật; chưa crash/reboot SCM giữa commit/ACK |
| Offline budget từng thiết bị | Có, escrow từ tiền chung | PASS:hai ví offline, không tự mint/refund | Chưa ngắt mạng hai VM rồi reconnect thật |
| Hết policy72h fail-open | Có | PASS:259200s boundary/reboot thiếu anchor | Chưa offline72h thực hoặc harnessVM được kiểm chứng |
| Chống chỉnh đồng hồ | Có, trusted elapsed/day | PASS:rollback, midnight Asia/Ho_Chi_Minh | API clock thật; chưa đổi RTC/reboot VM |
| Quota nhóm ứng dụng | Có, enforcer chỉ cho F1 | PASS:fractional/group-only runtime, common còn không khóa | Chưa terminate game lab/ngoại lệ an toàn trên VM |
| Thưởng theo nhiệm vụ | Có | PASS:concurrent/replay một lần; Chrome→API submit→approve→DB900 | Chrome thật đạt; chưa Tray Standard User submit |
| Parent pause2 giờ | Có, hủy được | PASS:TTL7200/hủy/expiry, no usage | Chrome/API/DB thật đạt; chưa chờ2h và SCM command race |
| Nghỉ mắt20-20-20 | Có | PASS:1200 active, ba chu kỳ giả lập, ID mới | Chưa quan sát nhắc mắt nhiều chu kỳ trên Tray thật |

## Checklist nghiệm thu VM còn lại

Tất cả mục dưới đây **chưa chạy**, để trống cho lượt nghiệm thu sau. Chỉ dùng VM được phép và dữ liệu giả, lưu phiên bản Windows/Python, hash mã, policy, trace thời gian và kết quả từng bước.

- [ ] W-F1-01: cài SCM LocalSystem bằng installer, Tray chạy Standard User đúng SID/session, nhìn thấy icon/startup/disclosure; kiểm tra ACL/DPAPI và trạng thái no-session.
- [ ] W-F1-01/06: đặt quota180s, ghi QPC ngoài tiến trình + WTS lock event, quan sát cảnh báo60s, phân biệt dispatch và khóa thật; thử ngoài lịch và emergency lock priority.
- [ ] W-F1-02: đo một giờ độc lập; idle trước/đúng/sau300s, input hoạt động lại; lock/unlock; sleep, hibernate, resume; không cộng thời gian nghỉ.
- [ ] W-F1-03: game lab có ngân sách nhỏ, học tập còn được dùng, không khóa toàn Windows; kiểm PID tái sử dụng, shell/system/ứng dụng miễn chặn và trợ giúp an toàn; không thử kill ứng dụng thật đang làm việc.
- [ ] W-F1-04: hai VM cùng hồ sơ online/offline; mất response/ACK, crash Service, reboot và reconnect; xác minh ledger chung, không timeout refund hay mint ngân sách.
- [ ] W-F1-05: phiên qua nửa đêm Asia/Ho_Chi_Minh; rollback RTC; hết freshness72h và reboot chưa có trusted anchor phải fail-open minh bạch.
- [ ] W-F1-06: mất Tray/shell, đổi session, Service recovery, network treo; không tiếp tục kiểm soát thiếu minh bạch, không kết luận SLA chỉ từ HTTP ACK.
- [ ] W-F1-07: task Tray→parent approval/retry một lần, pause/hủy/tự hết7200s; eye1200s active nhiều lần, quan sát hướng dẫn nhìn6m trong20s.

Không cần chạy các mục VM trên máy hiện tại để chốt implementation. Không tự chuyển sang Task4/F2/DNS. Ledger là nguồn quota bền; F3 app segment đang mở chưa flush có thể thiếu duration khi crash, cần phân biệt với tổng ledger trong nghiệm thu báo cáo sau này.

## Thu mốc độc lập trong console VM

Cài Service và kiểm tra SCM/ACL/SID theo [Windows Agent](WINDOWS_AGENT.md). Từ console Standard User của VM lab, chạy Python có pywin32 và Tkinter. Chọn đường dẫn JSONL mới trong thư mục bằng chứng của guest.

```powershell
python scripts/observe_f1_vm.py --authorized-vm --output C:\OGK-Lab\quota180.jsonl
```

Công cụ ghi timestamp QPC, WTS lock/unlock, sự kiện power và biên idle 300 giây. Mốc nút bấm là quan sát thủ công. Ghi riêng thời điểm counter bắt đầu, cảnh báo, dispatch và WTS lock cùng sai số đồng bộ. Thu dispatch ở điểm Service phát action nếu có trace và đánh dấu NOT TESTED nếu chưa thu được. Với bài một giờ, ghi active bằng QPC độc lập, phân loại các đoạn idle/lock/sleep và lấy chênh lệch consumed trên ledger sau đối soát. Chỉ chấm ngưỡng ±30 giây khi trace đủ một giờ hoạt động thực.

Mốc chuẩn bị 2026-11-13 có VirtualBox và hai VM trống với snapshot. W-F1-01 đến W-F1-07 **BLOCKED** tới khi cài Windows và ghép đôi guest. [Trạng thái môi trường](evidence/f1-vm-preflight.json).

## Tiếp tục từ lần cài thủ công VM A

A đang cài từ ISO gốc vào `OGK-F1-A-manual.vdi`. Snapshot `stalled-unattended-preserved` giữ đĩa cũ, còn `empty-before-windows` giữ mốc ban đầu. B vẫn ở 23%. Ảnh setup, lỗi sau reset, và ảnh log Panther nằm trong `D:\OpenGuardKids-E2E\evidence`. Kiểm tra console trước khi ra lệnh.

```powershell
$vbox = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
& $vbox list runningvms
& $vbox showvminfo OGK-F1-A --machinereadable
& $vbox showvminfo OGK-F1-A --log 0 | Select-Object -Last 20
& $vbox controlvm OGK-F1-A screenshotpng 'D:\OpenGuardKids-E2E\evidence\OGK-F1-A-current.png'
```

Khi A vào desktop, hoàn tất tài khoản lab trong console, nối lại NIC A với `VBoxManage controlvm OGK-F1-A setlinkstate1 on`, kiểm tra Guest Additions và TLS, rồi tạo snapshot guest sạch. Script cũ `Stage-LabGuest.ps1` dùng tài khoản của lần unattended. Chỉ dùng sau khi cập nhật thông tin đăng nhập phù hợp với Windows cài thủ công. Gói công khai `guest-source.zip`, Python và uv đã sẵn sàng. Tiếp tục CheckService, CheckChild, ghép đôi và checklist W-F1 theo thứ tự. Nếu Setup tiếp tục kẹt, ghi lại Panther trước khi thử lại. Không lặp cài đặt hay tải ISO khi trạng thái cũ vẫn dùng được.
