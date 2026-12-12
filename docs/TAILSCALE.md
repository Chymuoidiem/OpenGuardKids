# Kết nối OpenGuard Kids qua Tailscale

Làm theo [các bước cài đặt trên hai máy](../README.md#2-kết-nối-tailscale) trước. Tailscale kết nối các thiết bị. OpenGuard Kids vẫn cần máy chủ, tài khoản phụ huynh và mã ghép đôi riêng. Chỉ thêm thiết bị được phép vào mạng thử nghiệm.

## Xác nhận đúng địa chỉ

- Trên Máy Mẹ, mở Tailscale ở khay hệ thống → **Log in**. Kiểm tra máy đã kết nối trong [Machines](https://login.tailscale.com/admin/machines). Dùng **IPv4 của Máy Mẹ**, không dùng địa chỉ của điện thoại hay Máy Con. [Địa chỉ IP trong Tailscale](https://tailscale.com/docs/concepts/ip-and-dns-addresses)
- Trong `run_app.bat` chọn **Máy Mẹ (LAN / VM) → Dùng IP Tailscale → Bật Server LAN & Mở Web**. Nút đọc trạng thái từ bộ cài mặc định trong `Program Files\Tailscale`. Nó không tự đăng nhập VPN. Nếu cần nhập tay, chỉ điền địa chỉ, ví dụ `100.101.102.103`.
- Chọn **Sao chép** để lưu URL, ví dụ `https://100.101.102.103:8443`. Mọi thiết bị mở cùng URL này. Khi dùng dải mặc định `100.64.0.0/10`, máy chủ chỉ nghe trên IP đã chọn. Nếu mạng dùng địa chỉ tùy chỉnh, dùng lệnh `--bind-ip` bên dưới với địa chỉ thực.
- Không dùng máy chủ làm [Exit Node](https://tailscale.com/docs/features/exit-nodes/use) cho bài thử. Trên Máy Con, kiểm tra Tailscale vẫn kết nối sau khi chuyển từ tài khoản quản trị sang tài khoản trẻ. [Run unattended](https://tailscale.com/docs/how-to/run-unattended) giữ VPN hoạt động khi đăng xuất, nhưng bạn vẫn phải mở lại máy chủ OpenGuard Kids nếu đã đóng launcher.

## Tin cậy chứng chỉ trên Windows

Chỉ thực hiện trên thiết bị thử nghiệm bạn được quyền quản lý. CA là chứng chỉ dùng để xác thực máy chủ. Chỉ cài CA công khai do chính Máy Mẹ tạo. Bộ cài Agent đã mang theo CA và mã kiểm tra khóa công khai (SPKI pin) nên Máy Con chỉ cần bước này nếu dùng trình duyệt để mở dashboard.

1. Mở `data/` cạnh `run_app.bat`. Bản cài cũ có thể còn giữ tệp ngay cạnh `run_app.bat`. Dùng `lan-ca.pem` cho LAN/Tailscale hoặc `lab-ca.pem` cho chế độ đơn máy. **Không dùng** `lan-cert.pem`, `lan.key` hay `lan-master.key` thay cho CA.
2. Tạo bản sao đuôi `.cer` để mở bằng Windows. Mở PowerShell ngay trong thư mục chứa tệp CA rồi chạy các lệnh sau. Nếu chạy đơn máy, thay `lan-ca.pem` bằng `lab-ca.pem`.

   ```powershell
   $ca = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new((Resolve-Path .\lan-ca.pem).Path)
   [IO.File]::WriteAllBytes((Join-Path $PWD 'OpenGuardKids-CA.cer'), $ca.RawData)
   $ca.Thumbprint
   Get-FileHash .\OpenGuardKids-CA.cer -Algorithm SHA256
   ```

3. Ghi lại dấu vân tay để nhận diện khi gỡ. Nếu chuyển sang máy khác, gửi riêng `OpenGuardKids-CA.cer` qua kênh tin cậy và đối chiếu mã SHA-256 với bản gốc trên Máy Mẹ trước khi cài. Nếu không xác minh được nguồn, dừng ở đây.
4. Nhấp đúp tệp `.cer` → **Install Certificate → Current User → Place all certificates in the following store → Browse → Trusted Root Certification Authorities → Next → Finish**. Kiểm tra đúng chứng chỉ trước khi xác nhận. [Kho chứng chỉ của Windows](https://learn.microsoft.com/en-us/powershell/module/pki/import-certificate)
5. Mở lại trình duyệt, truy cập đúng URL từ launcher. Chỉ đăng nhập sau khi hết cảnh báo. Kết thúc thử nghiệm, mở `certmgr.msc` → **Trusted Root Certification Authorities → Certificates**, đối chiếu dấu vân tay và gỡ đúng CA đã thêm.

## Mở dashboard và ghép máy trẻ

- **Android**. [Cài Tailscale](https://tailscale.com/docs/install/android), chọn **Get Started**, cho phép VPN rồi đăng nhập. Chuyển tệp `.cer` đã kiểm tra sang điện thoại. Tìm **Cài đặt chứng chỉ** trong Cài đặt → **Chứng chỉ CA**, mở tệp và xác nhận. Tên menu tùy phiên bản. [Quản lý chứng chỉ trên Android](https://support.google.com/pixelphone/answer/2844832?hl=vi)
- **iPhone**. [Cài Tailscale](https://tailscale.com/docs/install/ios), đăng nhập và cho phép VPN. Mở tệp `.cer` đã kiểm tra rồi vào **Cài đặt → Đã tải về hồ sơ** để cài. Vào **Cài đặt → Cài đặt chung → Giới thiệu → Cài đặt tin cậy chứng nhận**, bật tin cậy cho đúng CA vừa cài. [Hướng dẫn của Apple](https://support.apple.com/en-us/102390)
- Mở URL đã lưu trên điện thoại. Nếu thiết bị bị quản lý và không cho thêm CA, hãy dùng trình duyệt trên Máy Mẹ đã xác thực. Không tắt kiểm tra bảo mật. Gỡ đúng CA thử nghiệm sau khi dùng.
- [Cài và ghép Máy Con](../README.md#4-cài-máy-con-và-ghép-đôi) bằng gói do Máy Mẹ xuất ra. URL, cổng, CA và pin phải khớp với máy chủ đang chạy.

## Chạy bằng PowerShell

Dùng cách này khi không dùng giao diện. Mở PowerShell trong thư mục dự án trên Máy Mẹ sau khi Tailscale báo đã kết nối. Không chạy đồng thời hai launcher.

```powershell
$ts = Join-Path $env:ProgramFiles 'Tailscale\tailscale.exe'
$ip = & $ts ip -4
if ($LASTEXITCODE -ne 0 -or -not $ip) { throw 'Kiểm tra kết nối Tailscale.' }
.\run_app.bat --lan --host $ip --bind-ip --port 8443 --no-browser
```

Chờ dòng **Khởi động OpenGuard Kids Server**, giữ cửa sổ mở và dùng địa chỉ **Dashboard URL**. Lưu mật khẩu khi tài khoản được tạo lần đầu. Nhấn `Ctrl+C` để dừng. Nếu chỉ cần xuất lại gói, giữ nguyên IP và cổng, thay `--no-browser` bằng `--prepare-only`. Đổi IP có thể tạo bộ chứng chỉ mới, cần [cập nhật CA và pin của Agent](WINDOWS_AGENT.md) trước khi dùng lại.

## Kiểm tra kết nối

Trên Máy Con chạy hai lệnh sau trong PowerShell sau khi thay IP minh họa bằng IP Máy Mẹ.

```powershell
& "$env:ProgramFiles\Tailscale\tailscale.exe" ping 100.101.102.103
Test-NetConnection 100.101.102.103 -Port 8443
```

| Kết quả | Việc cần kiểm tra |
|---|---|
| Tailscale không thấy máy | Đúng mạng Tailscale, cả hai máy đang trực tuyến, lời mời và phê duyệt thiết bị đã hoàn tất. |
| Ping được nhưng `TcpTestSucceeded` là `False` | Kiểm tra server, IP, cổng và quyền truy cập trên mạng Tailscale. Nếu tường lửa chặn, yêu cầu quản trị viên giới hạn quyền vào đúng IP, cổng và thiết bị cần dùng. Không tắt tường lửa hoặc mở cổng ra Internet. |
| TCP thành công nhưng TLS lỗi | Đối chiếu lại URL, giờ hệ thống, CA và gói cài mới nhất. |
| Đăng nhập được nhưng máy ngoại tuyến | Kiểm tra đúng hồ sơ, dịch vụ Windows, biểu tượng khiên và kết nối VPN trong phiên trẻ. |

## Kiểm tra trên Wi-Fi và mạng di động

Giữ Máy Con ở Wi-Fi nhà, mở dashboard trên điện thoại rồi tắt Wi-Fi điện thoại. Xác nhận Tailscale vẫn kết nối qua 4G/5G. Tải lại trang, kiểm tra thiết bị trực tuyến và thử duyệt một yêu cầu xin thêm giờ. Xác nhận phản hồi và hạn mức thay đổi trên Máy Con. Ghi lại riêng kết quả qua từng mạng.
