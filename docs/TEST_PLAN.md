# Kế hoạch kiểm thử

Cập nhật 2026-11-14 (Task 6). Quy tắc: chỉ ghi PASS cho bài đã chạy và có bằng chứng; bài cần Windows thật ghi BLOCKED cho tới khi chạy trong VM được ủy quyền; không dùng mock để kết luận nghiệm thu Windows.

## Cách chạy

```powershell
uv sync --locked --no-install-project
uv run --locked --no-install-project python -m pytest -q                         # toàn bộ
uv run --locked --no-install-project python -m pytest -q tests/test_task6.py      # một nhóm
uv run --locked --no-install-project python -m pytest -q --junitxml=docs/evidence/<tên>.xml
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
| Windows E2E | SCM/Tray, khóa phiên thật, DNS hệ thống, browser, hai VM, gỡ cài đặt, M1–M6 | [WINDOWS_E2E_CHECKLIST.md](WINDOWS_E2E_CHECKLIST.md) | **BLOCKED** — chưa có VM |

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
| 1 | Đăng nhập → ghép đôi → policy | `test_windows_agent.py::test_real_enrollment_pin_policy_wss_command_and_event` | BLOCKED (W-T5-01) |
| 2 | Đổi quota → agent nhận ≤ 60 s | `test_policy_device_integration.py::test_policy_fetch_update_history_ack_and_outbox` (không đo thời gian Windows) | BLOCKED (W-T5-02) |
| 3 | Khóa ngay qua WSS < 5 s | `test_windows_agent.py` (ACK sau sự kiện SCM mô phỏng) | BLOCKED (W-T5-03) |
| 4 | Offline → đếm → đồng bộ không trùng | `test_f1.py::test_online_agent_sync_duplicate_reports_and_lost_response` | BLOCKED (W-F1-04) |
| 5 | Chặn DNS → thông báo → event | `test_f2.py::test_live_dns_to_tray_and_queue_with_offline_policy` | BLOCKED (W-F2-DNS) |
| 6 | Chặn app hash, đổi tên | `test_f2.py::test_executable_rename_and_replacement` | BLOCKED (W-F2-APP) |
| 7 | Xin giờ → duyệt → agent cập nhật | `test_task5.py::test_child_approval_and_audit_are_scoped`, `test_f2.py::test_signed_policy_and_request_flow` | BLOCKED (V-AG02) |
| 8 | Hai thiết bị không tiêu vượt | `test_f1.py::test_concurrent_offline_reservations_never_double_spend` | BLOCKED (W-F1-04) |
| 9 | HTTPS path allow/block | `test_f2.py::test_lab_https_connect_tls_and_privacy` | BLOCKED (W-F2-HTTPS) |
| 10 | Xóa dữ liệu online/offline (+ khôi phục backup) | `test_task5.py::test_full_deletion...`, `test_task6.py::test_erasure_journal...` | BLOCKED (W-T5-04, W-T6-06) |
| 11 | Pause tự hết hạn | `test_f1.py::test_all_336_schedule_slots_and_pause_expiry` | BLOCKED (W-F1-07) |
| 12 | Gỡ cài đặt → phục hồi DNS/proxy, thu hồi | `test_task5.py::test_totp_qr_local_and_uninstall_revokes_with_audit` (thu hồi) | BLOCKED (W-T5-05) |

## Nghiệm thu dashboard

- Dùng HTTPS và dữ liệu giả để kiểm tra đăng nhập, đổi hồ sơ, chế độ xem của trẻ, lưu quy tắc, báo cáo, yêu cầu và thao tác thiết bị theo [ánh xạ API](UI_API_MAPPING.md). Bài kiểm tra chung đối chiếu HTML của `/` và `/f1`. Các bài về giao diện kiểm tra điều khiển cha mẹ và trẻ trên cùng bản HTML.
- Thử ở 320, 390, 768, 1024 và 1440 CSS px. Kiểm tra thêm zoom 200%, điều hướng bàn phím, tên trợ năng và luồng thao tác bằng trình đọc màn hình. Đối chiếu với [hệ thống thiết kế](UI_DESIGN_SYSTEM.md) và ghi kết quả vào [tiến độ UI](UI_PROGRESS.md).
- Xác minh DPI và Tray bằng tài khoản Windows Standard User trên VM được ủy quyền. Dùng [checklist Windows](WINDOWS_E2E_CHECKLIST.md) cho khóa phiên thật và đo độ trễ Agent.

## Bộ domain F2

`tests/f2_domains.csv`: 50 ca chính (20 giáo dục, 10 giải trí, 8 mạng xã hội, 7 trò chơi, 5 mô phỏng cần chặn) và 10 ca bổ sung (5 DoH, 5 mô phỏng). Mỗi ca có quyết định mong đợi riêng; kết quả từng ca ghi vào JUnit (`record_property`). Không dùng domain có nội dung người lớn.

## Công cụ thu bằng chứng

| Công cụ | Dùng cho | Đã kiểm thử |
|---|---|---|
| `scripts/benchmark_m4.py` | M4: DNS p50/p95 (có/không agent), CPU/RAM service, độ trễ policy và lệnh; CSV thô ≥ 30 mẫu | Logic thu mẫu: `test_task6.py::test_m4_collectors_record_raw_samples` (DNS loopback, API thật). Chưa chạy trong VM |
| `scripts/measure_f1_counter.py` | Dispatch quota 180 s bằng QPC | Đã chạy trên host (không gọi khóa Windows) |
| `scripts/observe_f1_vm.py` | Quan sát idle/WTS trong guest | Chỉ kiểm tra trên host |
| `scripts/Test-WindowsAgentVm.ps1` | SCM/Tray/ACL trong guest | Kiểm tra cú pháp |
| `scripts/test_agent_vm_backend.py` | Thao tác backend lab khi chạy VM | Chưa chạy trong VM |
