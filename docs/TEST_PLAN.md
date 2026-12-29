# Kế hoạch kiểm thử

## Chạy lại sau D115–D119 (29/12/2026)

Bộ kiểm thử trên Windows 11, Python 3.14.3, đạt **417/417 ca trong 357,60 giây** theo JUnit, không bỏ qua ca nào. [Kết quả từng ca](evidence/windows/2026-12-29/pytest.csv). [Các phép đo riêng](evidence/windows/2026-12-29/README.md) dùng cùng ngưỡng trước và sau sửa. Tệp `tests/measure_windows.py` chạy theo yêu cầu, không cộng các phép đo vào số ca mặc định.

## Kết quả ngày 29/12/2026

Sau hai thay đổi D113 và D114, một lượt chạy đầy đủ `python -m pytest` trên mã nộp đạt **409/409 ca trong 340,20 giây** (Windows 11, Python 3.14.0, một cảnh báo khi dọn biến Tkinter). [Ảnh kết quả](../tests/pytest-results.png). Ba ca mới nằm trong `tests/test_request_events.py`; chúng hỏng trên mã trước khi sửa và đạt trên mã mới. D113 và D114 chưa được đo trên máy ảo.

Lượt trước đó trong ngày, trên commit `9669fd3`:

Sau khi gộp `main` với nhánh sửa lỗi lọc web, bộ kiểm thử đạt **406/406 ca** trên Windows với Python 3.14.0, chạy thành sáu nhóm song song. Cùng ngày, các ca nghiệm thu Windows còn thiếu được đo trên máy ảo với đúng mã đó. Kết quả từng ca nằm trong [bản kê 29/12](evidence/vm/2026-12-29/manifest.md), bảng đối chiếu với đề nằm trong [ma trận yêu cầu](REQUIREMENTS_MATRIX.md#nghiệm-thu-trên-máy-ảo-windows-11-từ-20-đến-29122026).

## Kiểm tra lại sau khi sửa WebSocket (đợt chạy bắt đầu 28/12/2026)

Bộ kiểm thử của bản nộp đạt **396/396 ca** trong một lần chạy trên Windows với Python 3.13.12. Hai ca mới trong `tests/test_windows_agent.py` kiểm tra Agent gửi xong yêu cầu HTTP Upgrade trước khi đọc TLS và kết thúc được luồng đọc khi đóng kết nối sớm. Nhóm Windows Agent, TLS và trình cài đặt trên Bright đạt **49/49 ca** với Python 3.14.3.

Trước khi sửa, 2 trong 40 lần mở WSS trên loopback hết thời gian chờ. Sau khi sửa, cả 6 lượt thử độc lập, mỗi lượt 50 kết nối, đều nhận đủ thông báo `control_changed`. Máy chủ vẫn giới hạn 60 lần mở WSS mỗi phút cho mỗi IP. Các phép thử dùng dữ liệu giả. [Nghiệm thu trên Windows](#nghiệm-thu-trên-windows) vẫn cần hai máy thử.

Bản nộp cũng đạt **396/396 ca trong 354,12 giây** khi chạy lại trên Windows với Python 3.14.3. Ảnh của lượt này đã được thay bằng ảnh ngày 29/12.

## Kết quả ngày 28/12/2026

Bản nộp đồng bộ từ `09323d9` đã đạt **394/394 ca** sau khi chạy lại các nhóm cần môi trường Windows đầy đủ. Bốn nhóm dùng Python 3.13 đạt lần lượt 152, 65, 62 và 81 ca. Nhóm `test_f1.py` dùng Python 3.14 đạt 34 ca, gồm phép thử một giờ bằng đồng hồ mô phỏng. Việc khóa phiên Windows thật và thay đổi DNS vẫn cần [nghiệm thu trên máy thử](#nghiệm-thu-trên-windows).

## Cách chạy

```powershell
uv sync --locked --no-install-project
uv run --locked --no-sync python -m pytest -q                         # toàn bộ
uv run --locked --no-sync python -m pytest -q tests/test_task6.py      # một nhóm
uv run --locked --no-sync python -m pytest -q -o junit_family=legacy --junitxml="$env:TEMP\ogk-results.xml"
```

Suite chạy trên Windows (dùng DPAPI, named pipe, API đồng hồ Windows của chính tiến trình test) và cần quyền mở socket loopback. Bài `test_fractional_counter_one_hour...` mô phỏng một giờ, mất khoảng 3 phút.

## Các cấp kiểm thử

| Cấp | Phạm vi | Tệp | Chạy ở đâu |
|---|---|---|---|
| Unit | Quota, lịch, idle, cảnh báo, hash, DNS matching, phân loại, SafeSearch, HMAC/rollback, canonical JSON, AES-GCM, CSV, retention, nhật ký xóa | `test_f1.py`, `test_f2.py`, `test_foundation.py`, `test_task6.py` | Máy dev Windows |
| Integration/API | FastAPI + SQLite thật, ghép đôi, policy, lệnh, báo cáo, xóa, khôi phục backup | `test_policy_device_integration.py`, `test_task5.py`, `test_task6.py` | Máy dev |
| Security | Lockout, CSRF/Origin, xoay phiên, TOTP, IDOR, refresh replay, chữ ký/rollback, SQLi literal, sink XSS, telemetry, rate limit | `test_auth_integration.py`, `test_policy_device_integration.py`, `test_task6.py` | Máy dev |
| Network (an toàn) | DNS UDP/TCP qua loopback với upstream mô phỏng, bộ 50 + 10 domain, TTL, proxy HTTPS lab với CA tạm, TLS/SPKI/WSS | `test_f2.py`, `test_tls_integration.py`, `test_windows_agent.py` | Máy dev, chỉ loopback |
| Migration | upgrade → check → downgrade → upgrade, WAL/FK, bảng events đúng bảy cột | `test_foundation.py::test_migration...` + chạy tay bằng `alembic` trên DB sạch | Máy dev |
| Dashboard | Trang phục vụ cùng origin, CSP, không sink HTML; luồng Chrome với API thật đã kiểm tra ở Task 5 | `test_task6.py`, `test_f1.py::test_f1_page...` | Máy dev |
| Windows E2E | SCM/Tray, khóa phiên thật, DNS hệ thống, browser, hai VM, gỡ cài đặt, M1–M6 | [Nghiệm thu trên Windows](#nghiệm-thu-trên-windows) | Nghiệm thu riêng trên VM được phép |

## Bao phủ 28 chủ đề unit (MASTER §28.1)

| # | Chủ đề | Test |
|---|---|---|
| 1–3 | Quota thường/cuối tuần, reset, tách nửa đêm | `test_f1.py::test_midnight_weekday_weekend_and_offline_grants` |
| 4–5 | Idle 5 phút, trạng thái khóa | `test_f1.py::test_idle_lock_pause_schedule_and_eye`, `test_short_suspend_uses_awake_clock` |
| 6 | Grace/deadline | `test_f1.py::test_exact_deadline_warnings_grace` |
| 7 | Lịch 7×48 | `test_f1.py::test_all_336_schedule_slots_and_pause_expiry` |
| 8 | Hash ứng dụng | `test_f2.py::test_executable_rename_and_replacement`, `test_task6.py::test_renamed_executable...` |
| 9–10 | Hậu tố DNS, danh mục | `test_f2.py::test_label_boundaries_and_school_priority`, `test_catalog_safety_and_metadata` |
| 11 | SafeSearch | `test_f2.py::test_dns_safesearch_warm_cache` |
| 12–13 | Chữ ký policy, rollback | `test_foundation.py::test_verify_tamper_wrong_identity_duplicate_json_and_expiry` |
| 14 | Idempotency event | `test_task5.py::test_report_csv...`, `test_f1.py::test_online_agent_sync_duplicate_reports_and_lost_response` |
| 15–16 | Ngân sách offline, lease đồng thời | `test_f1.py::test_two_offline_wallets...`, `test_concurrent_offline_reservations_never_double_spend` |
| 17 | Chống lặp lệnh | `test_windows_agent.py::test_scoped_credit_feedback_commands_and_event_schema` |
| 18–19 | Thưởng một lần, pause | `test_f1.py::test_quota_decrease_keeps_escrow_and_reward_idempotent`, `test_tasks_pause_scope_and_reward_concurrent` |
| 20 | RBAC ownership | `test_policy_device_integration.py::test_ownership_from_queries_and_many_devices` |
| 21 | Chỉnh đồng hồ | `test_f1.py::test_reboot_no_refund_rollback_and_sleep_fail_open` |
| 22–24 | CSV, retention, tombstone | `test_task5.py`, `test_task6.py::test_erasure_journal...` |
| 25–26 | Lockout, TOTP | `test_auth_integration.py` |
| 27 | Ngoại lệ khẩn cấp/trường học | `test_f2.py::test_label_boundaries_and_school_priority`, `test_catalog_safety_and_metadata` |
| 28 | Fail-open 72 giờ | `test_f1.py::test_policy_freshness_exact_72_hours_and_reboot` |

## 12 kịch bản tích hợp (MASTER §28.2)

| # | Kịch bản | Tự động (loopback/API thật) | Windows thật |
|---|---|---|---|
| 1 | Đăng nhập → ghép đôi → policy | `test_windows_agent.py::test_real_enrollment_pin_policy_wss_command_and_event` | PASS 28/12, 29/12 ([Z0](evidence/vm/2026-12-29/manifest.md)) |
| 2 | Đổi quota → agent nhận ≤ 60 s | `test_policy_device_integration.py::test_policy_fetch_update_history_ack_and_outbox` (không đo thời gian Windows) | PASS 28/12: 30/30, p95 2,25 s ([P8](evidence/vm/2026-12-28/manifest.md)) |
| 3 | Khóa ngay qua WSS < 5 s | `test_windows_agent.py` (ACK sau sự kiện SCM mô phỏng) | PASS 28/12: 30/30, tối đa 1,53 s ([LOCK](evidence/vm/2026-12-28/manifest.md)) |
| 4 | Offline → đếm → đồng bộ không trùng | `test_f1.py::test_online_agent_sync_duplicate_reports_and_lost_response` | PASS với một máy 28/12: đồng bộ lại sau 1,2–4,7 s ([Y5](evidence/vm/2026-12-28/manifest.md)) |
| 5 | Chặn DNS → thông báo → event | `test_f2.py::test_live_dns_to_tray_and_queue_with_offline_policy` | PASS 29/12 ([Z2, Z5](evidence/vm/2026-12-29/manifest.md)) |
| 6 | Chặn app hash, đổi tên | `test_f2.py::test_executable_rename_and_replacement` | PASS 29/12 ([Z6](evidence/vm/2026-12-29/manifest.md)) |
| 7 | Xin giờ → duyệt → agent cập nhật | `test_task5.py::test_child_approval_and_audit_are_scoped`, `test_f2.py::test_signed_policy_and_request_flow` | PASS 29/12 ([Z10](evidence/vm/2026-12-29/manifest.md)) |
| 8 | Hai thiết bị không tiêu vượt | `test_f1.py::test_concurrent_offline_reservations_never_double_spend` | NOT TESTED: cần hai máy ảo |
| 9 | HTTPS path allow/block | `test_f2.py::test_lab_https_connect_tls_and_privacy` | NOT TESTED trên VM |
| 10 | Xóa dữ liệu online/offline (+ khôi phục backup) | `test_task5.py::test_full_deletion...`, `test_task6.py::test_erasure_journal...` | PASS 29/12 ([Z7](evidence/vm/2026-12-29/manifest.md)) |
| 11 | Pause tự hết hạn | `test_f1.py::test_all_336_schedule_slots_and_pause_expiry` | PASS 29/12 với tạm nghỉ và hủy ([Z9](evidence/vm/2026-12-29/manifest.md)); chưa chờ hết 2 giờ |
| 12 | Gỡ cài đặt → phục hồi DNS/proxy, thu hồi | `test_task5.py::test_totp_qr_local_and_uninstall_revokes_with_audit` (thu hồi) | PASS một phần 29/12 ([Z8](evidence/vm/2026-12-29/manifest.md)) |

## Nghiệm thu dashboard

- Dùng HTTPS và dữ liệu giả để kiểm tra đăng nhập, đổi hồ sơ, chế độ xem của trẻ, lưu quy tắc, báo cáo, yêu cầu và thao tác thiết bị theo [tài liệu API](API.md). Bài kiểm tra chung đối chiếu HTML của `/` và `/f1`. Các bài về giao diện kiểm tra điều khiển cha mẹ và trẻ trên cùng bản HTML.
- Thử ở 320, 390, 768, 1024 và 1440 CSS px. Kiểm tra thêm zoom 200%, điều hướng bàn phím, tên trợ năng và luồng thao tác bằng trình đọc màn hình. Ghi lại kích thước màn hình, trình duyệt và kết quả thực tế.
- Chọn thời gian khóa rồi chuyển giữa hai thiết bị. Kiểm tra nút gỡ khóa và nút hủy mở giới hạn vẫn đúng sau khi tải lại trang. Kiểm tra tạm nghỉ trên cả hai thiết bị của cùng hồ sơ.
- Thêm tên miền `learn.example`. Kiểm tra danh sách thay đổi trước khi lưu, chỉ gửi một yêu cầu cập nhật chính sách khi bấm **Lưu thay đổi** và vẫn còn quy tắc sau khi tải lại trang.
- Xác minh DPI và Tray bằng tài khoản Windows Standard User trên VM được ủy quyền. Dùng [các ca nghiệm thu Windows](#nghiệm-thu-trên-windows) cho khóa phiên thật và đo độ trễ Agent.

## Nghiệm thu trên Windows

Dùng VM được phép, tài khoản Standard User và hồ sơ thử. Các mục dưới đây mô tả phép thử và kết quả mong đợi. Kết quả thực tế cùng mốc thời gian và nhật ký nằm trong [docs/evidence/vm](evidence/vm/README.md).

| Mã ca | Kiểm tra |
|---|---|
| V-AG01–V-AG07, W-T5-01, W-T6-01–02 | Làm theo [hướng dẫn Windows Agent](WINDOWS_AGENT.md) để kiểm tra Service, Tray, ACL, ghép đôi và thông báo. Kiểm tra IPC từ tiến trình sai bị từ chối và cài đặt thất bại được hoàn tác. |
| W-F1-01–07, W-T6-03 | Đặt hạn mức 180 giây, ghi thời điểm cảnh báo và thời điểm Windows khóa. Đo sai số sau một giờ sử dụng, thử nghỉ, ngủ và khởi động lại. Kiểm tra hai máy không tiêu vượt hạn mức chung khi mất mạng, hạn mức không tăng khi lệch giờ và tác vụ chỉ được thưởng một lần. |
| W-T5-02–03 | Đo thời gian nhận chính sách và lệnh điều khiển với ít nhất 30 mẫu mỗi phép đo. Đối chiếu p95 cập nhật chính sách với ngưỡng 60 giây và độ trễ lệnh với ngưỡng 5 giây. Xác nhận khóa bằng sự kiện phiên Windows. |
| W-T5-04–06, W-T6-06 | Kiểm tra báo cáo trong Tray, xóa hồ sơ với một máy ngoại tuyến, đối soát ACK khi máy kết nối lại và xác minh hồ sơ không xuất hiện lại sau khôi phục. Kiểm tra việc gỡ Agent theo [hướng dẫn](WINDOWS_AGENT.md#gỡ-cài-đặt-có-xác-thực). |
| M1–M6 | Lưu bằng chứng lưu lượng lọc trong lab, kết quả so sánh phương án lọc, giới hạn đã quan sát, các phép đo độ trễ và tài nguyên, hành vi phục hồi khi mất kết nối và nhật ký khi lệch đồng hồ. |

### Nghiệm thu lọc web

Trong VM, bật **Lọc website** từ trình cài Máy Con. Với tên miền thử, kiểm tra truy vấn DNS trên UDP và TCP, quy tắc gồm tên miền con, SafeSearch, Secure DNS và việc phục hồi cấu hình khi gỡ Agent. Khi lọc web đang chạy, truy vấn DNS gửi thẳng ra ngoài qua cổng 53 và 853 từ tài khoản trẻ phải bị tường lửa chặn, còn tài khoản khác không bị ảnh hưởng (D111). Kiểm tra luật theo mã băm khi đổi tên ứng dụng, hành vi khi hết hạn mức trò chơi và độ trễ áp dụng quy tắc (W-F2-APP, W-F2-DNS, W-F2-SAFE, W-F2-DOH, W-F2-MANUAL, W-T6-04–05). Kiểm tra hai đường dẫn cho phép và bị chặn trong môi trường HTTPS lab đã cấu hình (W-F2-HTTPS).

## Bộ domain F2

`tests/f2_domains.csv`: 50 ca chính (20 giáo dục, 10 giải trí, 8 mạng xã hội, 7 trò chơi, 5 mô phỏng cần chặn) và 10 ca bổ sung (5 DoH, 5 mô phỏng). Mỗi ca có quyết định mong đợi riêng; kết quả từng ca ghi vào JUnit (`record_property`). Không dùng domain có nội dung người lớn.

## Công cụ thu bằng chứng

| Công cụ | Dùng cho | Đã kiểm thử |
|---|---|---|
| `scripts/benchmark_m4.py` | M4: DNS p50/p95 (có/không agent), CPU/RAM service, độ trễ policy và lệnh; CSV thô ≥ 30 mẫu | Logic thu mẫu: `test_task6.py::test_m4_collectors_record_raw_samples`. Đã chạy trong VM từ 21 đến 28/12/2026 |
| `scripts/measure_f1_counter.py` | Dispatch quota 180 s bằng QPC | Đã chạy trên host (không gọi khóa Windows) |
| `scripts/observe_f1_vm.py` | Quan sát idle/WTS trong guest | Chỉ kiểm tra trên host |
| `scripts/Test-WindowsAgentVm.ps1` | SCM/Tray/ACL trong guest | Đã chạy trong VM ngày 20/12/2026: 9/9 mục đạt ([E-checkchild](evidence/vm/2026-12-20/E-checkchild.txt)) |
| `scripts/test_agent_vm_backend.py` | Thao tác backend lab khi chạy VM | Chưa chạy trong VM |
