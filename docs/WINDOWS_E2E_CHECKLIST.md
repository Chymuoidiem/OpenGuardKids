# Danh sách Windows E2E còn chờ

Cập nhật 2026-11-14 (Task 6). **Tất cả các bài dưới đây đang BLOCKED.** Không có bài nào được chạy trên Windows guest; kết quả pytest không thay thế các bài này.

## Blocker hiện tại

| Hạng mục | Trạng thái quan sát được |
|---|---|
| Máy làm việc Task 6 | Windows 11 Pro 26200. Không cài VirtualBox; trạng thái Hyper-V không đọc được vì cần quyền nâng cao (không tự nâng quyền); không có ổ `E:` chứa VM của phiên trước |
| VM `OGK-F1-A`, `OGK-F1-B` | Theo [bằng chứng 2026-11-13](evidence/f1-vm-recovery.json): A cài thủ công trên đĩa mới, B dừng ở 23%. Không truy cập được từ máy hiện tại; không xóa VM/snapshot |
| Việc cần để gỡ blocker | Một máy có VirtualBox/Hyper-V, hai guest Windows 10/11 x64 cài xong, tài khoản Administrator + một Standard User giả cho trẻ, mạng lab tới server HTTPS, snapshot "sạch trước cài" |

## Chuẩn bị trước khi chạy

1. Snapshot mỗi VM trước khi cài agent. Không thử trên máy chính.
2. Server lab: làm theo README (HTTPS, chứng chỉ lab, `OGK_ORIGIN` khớp hostname guest dùng). Mở cổng 8443 trong mạng lab.
3. Trên guest (Administrator): cài Python x64 cho mọi người dùng vào `Program Files`, `uv`, rồi `scripts\Install-WindowsAgent.ps1 -Action Install -Apply ...` ([hướng dẫn](WINDOWS_AGENT.md)).
4. Lấy SPKI pin bằng lệnh trong [WINDOWS_AGENT.md](WINDOWS_AGENT.md). Không tắt kiểm tra TLS.
5. Ghi mọi kết quả vào `docs/evidence/vm/<ngày>-<ID>.*` (log, CSV thô, ảnh chụp từ công cụ của Windows/Wireshark). Không ghi đè bằng chứng cũ.

## Dịch vụ, Tray, bảo mật cục bộ

| ID | Bài kiểm thử | Tiêu chí đạt | Công cụ |
|---|---|---|---|
| V-AG01 / W-T5-01 | SCM LocalSystem Session 0; Tray chạy SID trẻ; ACL ProgramData/Program Files; DPAPI LocalSystem | `Test-WindowsAgentVm.ps1 -Stage CheckService` và `-Stage CheckChild` toàn PASS | scripts/Test-WindowsAgentVm.ps1 |
| V-AG02 | NT1–NT6 trong Tray, gửi xin giờ và báo chặn nhầm, xem phản hồi | Phụ huynh thấy yêu cầu; Tray hiện phản hồi | Dashboard + Tray |
| V-AG04 | Đổi user/console, dừng Tray | Không kiểm soát phiên không có Tray; dừng an toàn | Task Manager, log agent |
| V-AG06 | Xoay CA/pin | Kết nối tiếp tục khi giữ pin chung; pin sai bị từ chối | Install-WindowsAgent.ps1 -Action UpdateTrust |
| W-T6-01 | IPC giả mạo từ tiến trình khác của trẻ | Service bỏ qua yêu cầu (sai PID/HMAC) | scripts/test_agent_vm_backend.py, PowerShell |
| W-T6-02 | Cài thất bại giữa chừng (ví dụ ngắt mạng khi `uv sync`) | Script rollback: không còn service/thư mục do lần chạy tạo; chạy lại được | Install-WindowsAgent.ps1 |

## F1 — Thời gian

| ID | Bài kiểm thử | Tiêu chí đạt |
|---|---|---|
| W-F1-01 | Quota 180 s: cảnh báo ~120 s, khóa tại 180 s, ghi thời điểm WTS lock thật | Khóa đúng phiên; độ trễ dispatch→WTS được ghi riêng |
| W-F1-02 | Một giờ dùng thật, đo độc lập; idle, lock/unlock, sleep/hibernate/resume | Sai số ≤ ±30 s/giờ |
| W-F1-03 | Hết quota trò chơi: chỉ dừng app nhóm trò chơi, học tập vẫn chạy | Không khóa Windows; không kill app hệ thống |
| W-F1-04 | Hai VM cùng hồ sơ, online/offline, crash Service giữa commit/ACK, reboot | Ledger chung không vượt; không hoàn tiền do timeout |
| W-F1-05 | Qua nửa đêm; lùi RTC 3 giờ; reboot không có mốc tin cậy | Quota không tăng; audit `agent.clock_tamper`; fail-open minh bạch |
| W-F1-06 | Ngoài lịch; mất Tray/shell; pause và lock_now cạnh tranh | Khóa ≤ 5 s; lock_now thắng pause |
| W-F1-07 | Nhiệm vụ → duyệt; pause 2 giờ tự hết; nhắc mắt nhiều chu kỳ | Thưởng một lần; nhắc mỗi 20 phút dùng thật |
| W-T6-03 | Kill tiến trình service khi đang dùng một app (crash) | Sau khi SCM khởi động lại, báo cáo có `app_stop` với thời lượng tới lần ghi cuối (mất ≤ ~1 s) |

## F2 — Lọc

| ID | Bài kiểm thử | Tiêu chí đạt |
|---|---|---|
| W-F2-APP | Notepad sao chép, đổi tên `game.exe`, rule SHA-256 | Bị nhận diện và kết thúc; Tray giải thích |
| W-T6-04 | Sao chép game bị chặn thành `C:\Windows\Temp\explorer.exe` và `%USERPROFILE%\python.exe` | Vẫn bị chặn theo hash/allowlist; `explorer.exe` thật không bị ảnh hưởng |
| W-F2-DNS | `nslookup`/`Resolve-DnsName` UDP và TCP qua 127.0.0.1; tên miền con; `notexample.com` | Đúng quyết định; event chỉ có eTLD+1 |
| W-F2-SAFE | SafeSearch Google/Bing/YouTube; trước/sau `ipconfig /flushdns` | CNAME đúng; trình duyệt ở chế độ an toàn |
| W-T6-05 | Trang trò chơi đang mở khi hết quota trò chơi | Truy vấn mới bị NXDOMAIN trong ≤ 30 s (TTL đã rút ngắn); ghi rõ kết nối đang mở có tiếp tục hay không |
| W-F2-DOH | Chrome/Edge bật Secure DNS trước và sau chính sách | Ghi kết quả thực tế; canary NXDOMAIN |
| W-F2-MANUAL | Standard User đổi DNS sang 8.8.8.8; `nslookup x 8.8.8.8` | Đổi adapter bị từ chối; truy vấn trực tiếp tới cổng 53 và 853 bị firewall chặn khi lọc web chạy (D111); tài khoản khác không bị ảnh hưởng |
| W-F2-HTTPS | Proxy lab `/allowed`, `/blocked`, CA sai, proxy dừng, gỡ CA | 200 / 403 có giải thích; không lưu URL |

## F3–F5, gỡ cài đặt

| ID | Bài kiểm thử | Tiêu chí đạt |
|---|---|---|
| W-T5-02 | Policy dashboard → agent, ≥ 30 mẫu | p95 ≤ 60 s (`benchmark_m4.py policy`) |
| W-T5-03 | lock_now / unlock / add_15_minutes, ≥ 30 mẫu cho từng loại khi phù hợp | < 5 s; lock xác nhận bằng WTS (`benchmark_m4.py command`) |
| W-T5-04 | Xóa hồ sơ khi một máy offline | Dùng hai Agent cùng hồ sơ. Dashboard báo chờ ACK của máy offline. Khi kết nối lại, máy đó xóa queue và cache trước khi đồng bộ. Kiểm tra trạng thái từng ACK. |
| W-T6-06 | Diễn tập backup/restore server sau khi xóa hồ sơ | Hồ sơ đã xóa không xuất hiện lại; trạng thái ACK giữ đúng (đã có test tự động trên SQLite) |
| W-T5-05 / V-AG07 | Gỡ bằng mật khẩu phụ huynh; gỡ offline bằng quyền Admin | Thiết bị bị thu hồi và có audit khi gỡ qua server. DNS/DoH về trạng thái trước khi cài, proxy/CA lab gỡ thủ công. |
| W-T5-06 | Tray: báo cáo, phiên bản, giải thích chặn, phản hồi, pause, nhắc mắt | Hiển thị đúng dữ liệu của trẻ |

## Đo lường M1–M6 (chỉ ghi số đo thật)

| Mục | Cách thu | Tối thiểu |
|---|---|---|
| M1 | Wireshark/`pktmon` trên guest khi mở domain bị chặn: truy vấn tới 127.0.0.1:53, truy vấn upstream (nếu được phép), phản hồi NXDOMAIN | Ảnh/pcap thật cho cả cho phép và chặn |
| M2 | Bảng hosts / DNS proxy / HTTP(S) proxy / WFP theo 5 tiêu chí, dùng số đo M4 và kết quả M3 | Lập luận, không đo bịa |
| M3 | Thử 9 đường vòng: DNS thủ công, DoH, DoT (853), VPN/proxy công cộng (lab), IP trực tiếp, Safe Mode, USB boot, tài khoản Windows khác, kết thúc tiến trình | Kết quả thực tế + biện pháp/giới hạn từng mục |
| M4 | `scripts/benchmark_m4.py`: `dns` (có agent / trực tiếp upstream), `process` (CPU/RAM idle và khi duyệt web), `policy`, `command` | ≥ 30 mẫu mỗi phép đo, giữ CSV thô |
| M5 | Ngắt mạng guest; dừng server; `Stop-Process -Force` service | Ghi hành vi mong đợi/thực tế, thời điểm phát hiện và khôi phục (log agent, SCM event 7031/7036, heartbeat) |
| M6 | Lùi đồng hồ 3 giờ, reboot offline, so sánh `server_time` mỗi heartbeat | Audit lệch > 120 s; quota không tăng |
