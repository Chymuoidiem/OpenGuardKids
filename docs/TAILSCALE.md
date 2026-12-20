# Kết nối OpenGuard Kids qua Tailscale

Làm theo [các bước cài đặt trên hai máy](../README.md#2-kết-nối-tailscale) trước. Tailscale kết nối các thiết bị. OpenGuard Kids vẫn cần máy chủ, tài khoản phụ huynh và mã ghép đôi riêng. Chỉ thêm thiết bị được phép vào mạng thử nghiệm.

## Xác nhận đúng địa chỉ

- Trên Máy Mẹ, mở Tailscale ở khay hệ thống → **Log in**. Kiểm tra máy đã kết nối trong [Machines](https://login.tailscale.com/admin/machines). Dùng **IPv4 của Máy Mẹ**, không dùng địa chỉ của điện thoại hay Máy Con. [Địa chỉ IP trong Tailscale](https://tailscale.com/docs/concepts/ip-and-dns-addresses)
- Trong `run_app.bat` chọn **Máy Mẹ (LAN / VM) → Dùng IP Tailscale → Bật Server LAN & Mở Web**. Nút đọc trạng thái từ bộ cài mặc định trong `Program Files\Tailscale`. Nó không tự đăng nhập VPN. Nếu cần nhập tay, chỉ điền địa chỉ, ví dụ `100.101.102.103`.
- Chọn **Sao chép** để lưu URL, ví dụ `https://100.101.102.103:8443`. Nếu đã bật [HTTPS của Tailscale](#https-của-tailscale-không-cần-cài-ca-trên-điện-thoại), URL có dạng `https://may-me.tailnet-1234.ts.net:8443`. Mọi trình duyệt mở cùng URL này. Khi dùng dải mặc định `100.64.0.0/10`, máy chủ chỉ nghe trên IP đã chọn. Nếu mạng dùng địa chỉ tùy chỉnh, dùng lệnh `--bind-ip` bên dưới với địa chỉ thực.
- Không dùng máy chủ làm [Exit Node](https://tailscale.com/docs/features/exit-nodes/use) cho bài thử. Trên Máy Con, kiểm tra Tailscale vẫn kết nối sau khi chuyển từ tài khoản quản trị sang tài khoản trẻ. [Run unattended](https://tailscale.com/docs/how-to/run-unattended) giữ VPN hoạt động khi đăng xuất, nhưng bạn vẫn phải mở lại máy chủ OpenGuard Kids nếu đã đóng launcher.

## HTTPS của Tailscale (không cần cài CA trên điện thoại)

Tailscale có thể cấp chứng chỉ Let's Encrypt cho tên `<máy>.<tailnet>.ts.net` của Máy Mẹ. Mọi điện thoại và trình duyệt tin cậy sẵn chứng chỉ này, nên không cần cài CA riêng. [Tài liệu Tailscale](https://tailscale.com/kb/1153/enabling-https)

1. Người quản trị mạng Tailscale vào [Admin console → DNS](https://login.tailscale.com/admin/dns). Bật **MagicDNS**, rồi bấm **Enable HTTPS** ở mục **HTTPS Certificates**. Việc này áp dụng cho cả mạng Tailscale. **Lưu ý quyền riêng tư:** tên máy và tên tailnet sẽ xuất hiện công khai trong nhật ký Certificate Transparency.
2. Trên Máy Mẹ, bật lại server bằng **Dùng IP Tailscale → Bật Server LAN & Mở Web**. Launcher chạy `tailscale cert` để lấy chứng chỉ, lưu trong `data/` và hiện dòng **HTTPS Tailscale** kèm URL mới. Ô **Địa chỉ Web LAN** và nút **Sao chép** dùng URL này. Lần đầu có thể mất khoảng một phút.
3. Trên điện thoại, giữ Tailscale bật và để **Use Tailscale DNS** ở trạng thái bật (mặc định) để phân giải tên `.ts.net`. Mở URL mới. Trình duyệt không cảnh báo chứng chỉ.

Máy Con đã ghép bằng IP vẫn dùng CA riêng và SPKI pin. Máy Con này không cần cài lại và có thể [tắt DNS của Tailscale](#tailscale-trên-máy-con). Địa chỉ IP cũ vẫn mở được trên thiết bị đã cài CA riêng.

Server kiểm tra gia hạn mỗi 12 giờ. Khi tệp thay đổi, server giữ chứng chỉ đang dùng nếu cặp mới sai tên, chưa có hiệu lực, đã hết hạn hoặc không khớp khóa. Nếu HTTPS chưa bật hoặc không lấy được chứng chỉ, launcher báo lý do và dùng IP cùng CA riêng. Có thể tắt tính năng này bằng `--no-tailscale-https`. Xuất ZIP hoặc chạy `--prepare-only` chỉ chuẩn bị gói Máy Con với CA riêng, không yêu cầu cấp chứng chỉ công khai.

### Máy Con đã ghép bằng tên Tailscale

Khi tên Tailscale cũng có trong chứng chỉ LAN, launcher giữ chứng chỉ LAN để các Agent cũ tiếp tục xác thực đúng khóa. Nhật ký hiển thị **Giữ chứng chỉ LAN**. Trình duyệt dùng địa chỉ IP và CA riêng trong thời gian chuyển đổi.

1. Kiểm tra địa chỉ máy chủ của từng Máy Con, kể cả máy đang ngoại tuyến. Nếu Agent vẫn dùng tên `.ts.net`, giữ khả năng phân giải tên đó trong khi chuyển đổi.
2. Với từng máy đang dùng tên cũ, đợi đồng bộ xong rồi [gỡ Agent có xác thực](../README.md#sao-lưu-và-gỡ-cài-đặt) trong khi máy chủ còn kết nối. [Cài và ghép lại](../README.md#4-cài-máy-con-và-ghép-đôi) bằng gói Máy Con xuất từ IPv4 Tailscale của Máy Mẹ. Đổi địa chỉ máy chủ cần cài mới vì `UpdateTrust` chỉ hỗ trợ giữ nguyên địa chỉ. Xác nhận kết nối qua IP, đúng CA và SPKI pin, rồi kiểm tra nhịp tim trên dashboard.
3. Khi mọi Agent dùng tên cũ đã chuyển sang IP, có thể thêm `--agents-use-ip` vào lệnh [chạy bằng PowerShell](#chạy-bằng-powershell) mỗi lần bật server. Cờ này cho phép dùng chứng chỉ công khai trên tên cũ trong lần chạy đó. Nếu còn Agent dùng tên này, Agent sẽ từ chối chứng chỉ mới và mất kết nối.

## Tin cậy chứng chỉ trên Windows

Chỉ cần phần này khi không dùng [HTTPS của Tailscale](#https-của-tailscale-không-cần-cài-ca-trên-điện-thoại). Chỉ thực hiện trên thiết bị thử nghiệm bạn được quyền quản lý. CA là chứng chỉ dùng để xác thực máy chủ. Chỉ cài CA công khai do chính Máy Mẹ tạo. Bộ cài Agent đã mang theo CA và mã kiểm tra khóa công khai (SPKI pin) nên Máy Con chỉ cần bước này nếu dùng trình duyệt để mở dashboard.

1. **LAN/Tailscale.** Mỗi lần bật Server LAN, launcher tạo sẵn `data/OpenGuardKids-CA.cer`. Đây là bản `.cer` của `lan-ca.pem`, chỉ chứa chứng chỉ CA công khai. Mở **Xem nhật ký** (hoặc cửa sổ dòng lệnh) và ghi lại dòng **CA cho điện thoại**. Dòng này cho đường dẫn tệp, mã **SHA-256** và **Thumbprint**. Bản cài cũ có thể giữ tệp ngay cạnh `run_app.bat` thay vì trong `data/`. **Không dùng** `lan-cert.pem`, `lan.key` hay `lan-master.key` thay cho CA.
2. **Đơn máy** (`lab-ca.pem`). Launcher không tự xuất tệp này. Mở PowerShell trong thư mục chứa `lab-ca.pem` rồi chạy:

   ```powershell
   $ca = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new((Resolve-Path .\lab-ca.pem).Path)
   [IO.File]::WriteAllBytes((Join-Path $PWD 'OpenGuardKids-CA.cer'), $ca.RawData)
   $ca.Thumbprint
   Get-FileHash .\OpenGuardKids-CA.cer -Algorithm SHA256
   ```

3. Ghi lại dấu vân tay để nhận diện khi gỡ. Nếu chuyển sang máy khác, gửi riêng `OpenGuardKids-CA.cer` qua kênh tin cậy. Trước khi cài, đối chiếu SHA-256 với dòng trên Máy Mẹ. Trên Windows dùng `Get-FileHash .\OpenGuardKids-CA.cer -Algorithm SHA256`. Trên điện thoại, so khớp với màn hình chi tiết chứng chỉ nếu máy có hiện. Nếu không xác minh được nguồn, dừng ở đây. Khi Máy Mẹ phải tạo CA mới (launcher báo **Bộ chứng chỉ cũ không có khóa CA nên đã được tạo lại**), tệp `.cer` cũng đổi: gỡ CA cũ và cài lại tệp mới.
4. Nhấp đúp tệp `.cer` → **Install Certificate → Current User → Place all certificates in the following store → Browse → Trusted Root Certification Authorities → Next → Finish**. Kiểm tra đúng chứng chỉ trước khi xác nhận. [Kho chứng chỉ của Windows](https://learn.microsoft.com/en-us/powershell/module/pki/import-certificate)
5. Mở lại trình duyệt, truy cập đúng URL từ launcher. Chỉ đăng nhập sau khi hết cảnh báo. Kết thúc thử nghiệm, mở `certmgr.msc` → **Trusted Root Certification Authorities → Certificates**, đối chiếu dấu vân tay và gỡ đúng CA đã thêm.

## Mở dashboard và ghép máy trẻ

- Nếu đã bật [HTTPS của Tailscale](#https-của-tailscale-không-cần-cài-ca-trên-điện-thoại), chỉ cần cài Tailscale và mở URL `.ts.net`. Bỏ qua bước cài tệp `.cer` dưới đây.
- **Android**. [Cài Tailscale](https://tailscale.com/docs/install/android), chọn **Get Started**, cho phép VPN rồi đăng nhập. Chuyển tệp `.cer` đã kiểm tra sang điện thoại. Tìm **Cài đặt chứng chỉ** trong Cài đặt → **Chứng chỉ CA**, mở tệp và xác nhận. Tên menu tùy phiên bản. [Quản lý chứng chỉ trên Android](https://support.google.com/pixelphone/answer/2844832?hl=vi)
- **iPhone**. [Cài Tailscale](https://tailscale.com/docs/install/ios), đăng nhập và cho phép VPN. Mở tệp `.cer` đã kiểm tra rồi vào **Cài đặt → Đã tải về hồ sơ** để cài. Vào **Cài đặt → Cài đặt chung → Giới thiệu → Cài đặt tin cậy chứng nhận**, bật tin cậy cho đúng CA vừa cài. [Hướng dẫn của Apple](https://support.apple.com/en-us/102390)
- Mở URL đã lưu trên điện thoại. Nếu thiết bị bị quản lý và không cho thêm CA, hãy dùng trình duyệt trên Máy Mẹ đã xác thực. Không tắt kiểm tra bảo mật. Gỡ đúng CA thử nghiệm sau khi dùng.
- [Cài và ghép Máy Con](../README.md#4-cài-máy-con-và-ghép-đôi) bằng gói do Máy Mẹ xuất ra. URL, cổng, CA và pin phải khớp với máy chủ đang chạy.

## Tailscale trên Máy Con

Agent và bộ lọc website chạy được khi Máy Con có thêm card Tailscale. Trình cài cho phép card này và vẫn lọc trên card mạng chính.

- **Tắt DNS của Tailscale trên Máy Con.** Nhấp phải biểu tượng Tailscale → **Settings/Preferences** → bỏ chọn **Use Tailscale DNS settings**. Có thể dùng lệnh trong PowerShell Administrator: `& "$env:ProgramFiles\Tailscale\tailscale.exe" set --accept-dns=false`. Bộ lọc website chỉ điều khiển DNS của card mạng chính. Nếu Tailscale cấp DNS riêng (MagicDNS, `100.100.100.100`), một số truy vấn có thể không đi qua bộ lọc. Cấu hình này chưa được kiểm chứng. Máy Con kết nối máy chủ bằng IP nên không cần MagicDNS.
- Sau khi đổi, đăng nhập tài khoản trẻ và mở thử một trang đang bị chặn. Trang phải bị chặn.
- Giữ **Run unattended** nếu Tailscale mất kết nối khi đổi tài khoản Windows (xem phần đầu trang).

## Máy Mẹ là laptop mang ra ngoài

Máy Con ở nhà vẫn đồng bộ với Máy Mẹ qua Tailscale khi laptop dùng mạng di động hoặc điểm phát Wi-Fi từ điện thoại. Hai máy kết nối qua máy chủ trung chuyển (relay) của Tailscale, độ trễ khoảng 100–300 ms. Mức này đủ cho Agent.

**Mất liên lạc với Máy Mẹ không khóa Máy Con (D94).** Ví dụ: laptop ngủ, gập máy, hết pin, mất mạng hoặc đóng launcher. Khi đó Agent tiếp tục tính giờ trên Máy Con theo thời gian còn lại ở lần đồng bộ gần nhất, hiện thông báo "mất kết nối" cho trẻ, và chỉ khóa khi hết số giờ đó hoặc ngoài khung giờ. Nếu phụ huynh đã cấp ngân sách offline cho ngày đó, ngân sách này là giới hạn khi mất mạng. Khi máy chủ có mạng lại, Agent kết nối lại sau vài giây và đồng bộ. Phần thời gian dùng lúc mất mạng chưa có ngân sách chỉ được trừ trên Máy Con; báo cáo của phụ huynh vẫn có thời lượng ứng dụng.

Để giới hạn chính xác cả khi mang laptop đi, chọn một trong hai cách:

1. **Giữ máy chủ luôn chạy.** Cắm sạc. Vào **Settings → System → Power & battery → Screen, sleep & hibernate timeouts** và đặt chế độ ngủ khi cắm sạc thành **Never**. Nếu cần gập máy, vào **Control Panel → Power Options → Choose what closing the lid does** và chọn **Do nothing** khi cắm sạc. Giữ Tailscale đang kết nối và cửa sổ OpenGuard Kids mở.
2. **Cấp ngân sách offline.** Trên dashboard, mở **Thời gian & Lịch tuần → Ngân sách offline riêng cho thiết bị**, chọn đúng thiết bị, ngày và số phút, rồi bấm **Cấp ngân sách offline**. Có thể cấp cho hôm nay và hai ngày tiếp theo. Agent dùng khoản này khi không liên lạc được máy chủ.

Sau khi ra ngoài, mở dashboard trên điện thoại (Tailscale bật, dùng 4G/5G). Kiểm tra Máy Con hiện **Trực tuyến** và **Heartbeat gần nhất** vẫn cập nhật. Thay đổi một quy tắc và xác nhận Máy Con áp dụng.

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
