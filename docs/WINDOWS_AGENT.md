# Windows Agent: cài đặt và kiểm thử VM

Agent hỗ trợ Windows 10/11 x64, Python 3.11+ cài cho mọi người dùng trong Program Files (có Tcl/Tk), và một tài khoản Windows Standard User được chỉ định. Dùng máy ảo được phép với hồ sơ trẻ giả. Backend thật phải chạy migration đến `head` (xem [API](API.md)). Không cần đổi DNS, proxy, firewall hoặc kho chứng chỉ hệ điều hành.

Trong `run_app.bat`, chọn **Máy Con (Windows Service)** để mở trình cài đặt. Sau khi dịch vụ khởi động, ghép đôi bằng mã 8 ký tự ngay trong Tray của tài khoản Windows của trẻ. Nếu cần nghiệm thu lọc web, làm theo [các ca kiểm thử lọc web trong lab](TEST_PLAN.md#nghiệm-thu-lọc-web).

Nút **Mở bản mô phỏng** và tùy chọn `start_openguardkids.py --demo-child` dùng hồ sơ thử riêng. Bộ đếm và thông báo chạy trong giao diện mô phỏng. Khi nhận lệnh khóa Windows, chế độ này báo lệnh thất bại. Mở cài đặt mô phỏng yêu cầu xác thực trực tuyến bằng tài khoản phụ huynh quản lý thiết bị đã ghép đôi.

1. Chuẩn bị CA/chứng chỉ lab có SAN đúng hostname của backend. Đặt `OGK_ORIGIN` đúng origin đó và dùng `alembic upgrade head` trước khi khởi động HTTPS. Tính pin từ **chứng chỉ đã nhận qua kênh tin cậy**:
   ```powershell
   uv run --locked --no-sync python -c "import ssl; from pathlib import Path; from agent.transport import spki_pin; print(spki_pin(ssl.PEM_cert_to_DER_cert(Path('lab-cert.pem').read_text())))"
   ```
2. Trong thư mục Máy Con đã xuất, nhấp đúp **`install_child_agent.bat`**. Nếu dùng mã nguồn, chạy **`.\run_app.bat --child`** (chạy [`install_child_agent.py`](../install_child_agent.py) bằng giao diện đồ họa, hoặc thêm `--cli` cho menu dòng lệnh) để tự dò Python x64 trong `Program Files`, `uv.exe`, tài khoản Standard User của trẻ, tính SPKI pin từ `lab-cert.pem`, kiểm tra kết nối TLS tới server và chạy cài đặt/kiểm tra/gỡ dịch vụ. Hoặc trong **Windows PowerShell 5.1 nâng quyền** ở VM, xem trước bằng `powershell.exe -NoProfile -File .\scripts\Install-WindowsAgent.ps1`. Sau đó chạy lệnh cài đặt với các đường dẫn thật:
   ```powershell
   .\scripts\Install-WindowsAgent.ps1 -Apply -Origin $origin -Pins @($pin) -ChildAccount $childAccount -CaPem $caFile -PythonExe $pythonAllUsers -UvExe $uvExe
   .\scripts\Test-WindowsAgentVm.ps1 -Stage CheckService
   ```
3. Đăng nhập **console** của VM bằng tài khoản Standard User đó, đợi Tray mở cửa sổ chào và xuất hiện biểu tượng khiên. Kiểm tra với `.\scripts\Test-WindowsAgentVm.ps1 -Stage CheckChild -ChildAccount $childAccount` từ chính phiên đó. Windows có thể xếp icon vào vùng tràn; dùng cài đặt Taskbar của tài khoản để ghim icon ra ngoài nếu cần. Không chạy qua RDP.
4. Từ máy quản trị có thể đến backend, dùng API hoặc script lab. Mật khẩu chỉ nhập ở prompt. Trước hết dùng `--child-id` của hồ sơ giả trong backend, hoặc `GET /children` để tìm hồ sơ trong một phiên parent đã đăng nhập. Ví dụ PowerShell:
   ```powershell
   $vmArgs = @('--authorized-vm','--origin',$origin,'--ca',$caFile,'--pin',$pin,'--login','demo.parent')
   uv run --locked --no-sync python scripts/test_agent_vm_backend.py @vmArgs --mode pair-code --child-id $childId
   uv run --locked --no-sync python scripts/test_agent_vm_backend.py @vmArgs --mode devices
   ```
   Nhập mã vào Tray và lấy Device ID của lần ghép đôi. Dùng `--otp` nếu parent đã bật TOTP. Các lệnh sau dùng ID của thiết bị VM:
   ```powershell
   uv run --locked --no-sync python scripts/test_agent_vm_backend.py @vmArgs --mode heartbeat --device-id $deviceId
   uv run --locked --no-sync python scripts/test_agent_vm_backend.py @vmArgs --mode lock --device-id $deviceId
   uv run --locked --no-sync python scripts/test_agent_vm_backend.py @vmArgs --mode unlock --device-id $deviceId
   ```

Kết quả trên VM Windows 11, chi tiết trong [docs/evidence/vm](evidence/vm/README.md):

| Ca | Kết quả |
|---|---|
| V-AG01 | PASS 20/12/2026: 9/9 mục của `Test-WindowsAgentVm.ps1`; ngày 23/12 tài khoản thứ hai không có Tray giám sát |
| V-AG02 | PASS 29/12/2026: xin giờ, báo chặn nhầm, phản hồi hiện trên bảng của trẻ |
| V-AG03 | PASS: nhịp tim 60 s (23/12), khóa ngay và khóa lại sau đăng nhập 30/30 (28/12) |
| V-AG04 | PASS 21/12 và 28/12/2026: tắt Tray thì lọc ngừng khoảng 1,8 s rồi Tray chạy lại. Chưa thử trường hợp icon không đăng ký được lúc khởi động |
| V-AG05 | PASS một phần 28/12/2026: máy chủ dừng 60 s và mất mạng 90 s, ba lượt mỗi ca. Ranh giới 72 giờ chỉ kiểm bằng đồng hồ giả lập |
| V-AG06 | Chưa thử xoay pin trên VM |
| V-AG07 | PASS một phần 29/12/2026: mật khẩu sai bị từ chối, mật khẩu đúng gỡ dịch vụ, dữ liệu, tường lửa và trả DNS cũ. Thư mục `C:\Program Files\OpenGuardKids` còn sót vì một tệp đang bị khóa, chạy lại cùng lệnh thì sạch |

Nội dung từng ca:

| Ca | Kiểm tra |
|---|---|
| V-AG01 | Service chạy LocalSystem/Session 0; Tray chạy bằng SID trẻ. ProgramData từ chối đọc từ Standard User; Program Files từ chối ghi. Kiểm tra console thứ hai và đổi sang SID khác: không có Tray giám sát của trẻ trong phiên đó. |
| V-AG02 | Mở bảng giải thích NT1–NT6, gửi một yêu cầu thêm giờ và một báo chặn nhầm bằng tên miền giả. Parent đọc và phản hồi qua API; xem phản hồi ở Tray. Chỉnh policy và xác minh số phiên bản/giới hạn, lịch sử từ backend. |
| V-AG03 | Đo nhịp tim 60 s và đối chiếu `quota_used_sec` với số giây hạn mức chung đã ghi nhận trên thiết bị. Gửi Khóa ngay từ phiên tương tác và xác nhận thông báo rồi tới màn hình khóa. Đăng nhập lại trong TTL trước khi gỡ lệnh phải khóa lại. Gửi Gỡ khóa và xác nhận Windows vẫn yêu cầu đăng nhập. Script đo từ lúc gửi đến ACK. Agent chỉ ghi ACK khóa sau thông báo khóa của SCM. |
| V-AG04 | Sau khi Tray hoạt động, đóng hoặc treo Tray trong VM rồi kiểm tra SCM đã dừng, DNS lab đã khôi phục và `--mode expect-no-tray` không thấy heartbeat mới. Thử riêng không đăng ký được icon lúc khởi động và chuyển sang SID không được ghép đôi. Sau khi sửa lý do không hiển thị được icon, khởi động lại Service từ tài khoản quản trị. |

Sau khi gọi tiến trình Tray, Service chờ tối đa 60 giây để Windows tạo vùng thông báo. Service đợi phiên console của SID đã cài và pulse xác thực từ Tray trước khi mở Agent, bộ đếm, kết nối server hoặc listener DNS. Khi Tray không thể mở, mất lease, thoát hoặc phiên đã quản lý kết thúc, Service dừng có chủ đích. Nếu đã bật DNS qua script lab, Service khôi phục cấu hình đã sao lưu. Qua lần đăng nhập tiếp theo, quản trị viên có thể khởi động lại Service và bật lại DNS lab nếu cần. SCM Recovery vẫn dành cho sự cố Service bị kết thúc bất ngờ.
| V-AG05 | Với kiểm soát có sẵn, tắt backend lab và giữ Tray; kiểm tra fail-open khi mất mốc sau restart và giới hạn thời gian từ lần heartbeat tin cậy. Khởi động lại backend kiểm tra tải lại policy và đồng bộ sự kiện. Dùng fixture đồng hồ để kiểm ranh giới 72 giờ; không chỉnh giờ hệ điều hành thật. |
| V-AG06 | Test pin sai qua pytest; trên VM cập nhật pin theo quy trình bên dưới. Giữ CA và hostname đúng, xoay chứng chỉ với pin mới, rồi bỏ pin cũ. Kiểm tra trường hợp IPC đối tác sai bằng bài named pipe cục bộ và kiểm tra ACL thực ở VM. |
| V-AG07 | Dùng `Install-WindowsAgent.ps1 -Action RemoveService -Apply` từ thư mục nguồn trong VM. Xác thực parent tại máy. Kiểm tra audit, credential thu hồi, Tray/SCM dừng, DNS trở về giá trị ban đầu và dữ liệu cục bộ đã xóa. |

Để xoay pin: chạy `Install-WindowsAgent.ps1 -Action UpdateTrust -Apply -Origin $origin -Pins @($oldPin,$newPin)`; nếu đổi CA thì truyền PEM chứa chuỗi CA cần trong giai đoạn chuyển tiếp. Đổi chứng chỉ backend, kiểm tra kết nối, rồi chạy lại với `@($newPin)`. Nguồn cấp pin do quản trị viên xác minh và cài đặt. Pin chỉ là bước kiểm tra thêm sau chain/hostname; cả HTTPS và WSS đều từ chối pin sai trước khi gửi token.

Agent chỉ xử lý khóa ở console đã ràng buộc, không thao tác mật khẩu, Credential Provider hoặc chức năng khẩn cấp. Agent chờ sự kiện phiên Windows trước khi báo đã áp dụng thao tác khóa bất đồng bộ. Thư mục Service được ACL bảo vệ và DPAPI chạy theo tài khoản LocalSystem. IPC kiểm chủ sở hữu SYSTEM và PID của SCM ở phía Tray. Phía Service kiểm PID đã khởi chạy, SID, session và HMAC challenge mới. [Microsoft: LockWorkStation](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-lockworkstation) · [Microsoft: CryptProtectData](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata)

Policy ACK xác nhận cache đã được kiểm tra và hoạt động trong Agent. Bộ đếm thời gian/lease/escrow (F1), lọc ứng dụng và DNS (F2), báo cáo/xóa dữ liệu (F3) đã được tích hợp và có kiểm thử tự động; nghiệm thu trên Windows thật vẫn theo [danh sách E2E](TEST_PLAN.md#nghiệm-thu-trên-windows). `add_15_minutes` ghi 900 giây một lần vào ledger chung của hồ sơ trẻ và báo cho mọi thiết bị cùng hồ sơ. `unlock` hủy khóa khẩn của OGK và cấp override 15 phút; không mở khóa Windows từ xa. Miễn chặn theo tên tiến trình hệ thống chỉ áp dụng cho tệp nằm dưới Windows hoặc trình thông dịch của agent và thuộc SYSTEM/Administrators/TrustedInstaller; bản sao do trẻ tạo được xét như ứng dụng thường (D45).

## Gỡ cài đặt có xác thực

Chạy từ thư mục nguồn trên VM bằng Windows PowerShell 5.1 nâng quyền. Xem kế hoạch với `-Action RemoveService`. Thêm `-Apply` khi sẵn sàng. Người quản lý nhập tài khoản, mật khẩu và TOTP hoặc mã khôi phục ngay trên máy trẻ. Sau khi server ghi audit và thu hồi, script dừng enforcement/SCM, phục hồi DNS và cấu hình DoH đã sao lưu, rồi xóa dữ liệu và bộ cài. Các phiên bản cấu hình lab dùng proxy hoặc CA thủ công phải được trả về truy cập trực tiếp và gỡ đúng CA theo thumbprint trước khi xác nhận. Khi lọc web hoạt động, Service chặn QUIC qua UDP 443. Khi dừng hoặc gỡ, quy tắc này được dọn.

Nếu server không truy cập được, Administrator được phép dùng `-Action RemoveService -OfflineAdminRecovery -Apply` và nhập xác nhận tại máy. Sau khi server hoạt động trở lại, phụ huynh cần thu hồi thiết bị trong dashboard. Nếu hồ sơ đã xóa và agent chưa ACK, hãy cho agent kết nối để gửi ACK trước khi gỡ. [Danh sách ca trên VM](TEST_PLAN.md#nghiệm-thu-trên-windows)
