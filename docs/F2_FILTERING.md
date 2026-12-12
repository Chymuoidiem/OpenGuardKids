# F2 Lọc ứng dụng và website

Phụ huynh mở `/f1`, chọn hồ sơ rồi lưu quy tắc ứng dụng và website. Dashboard gửi cùng bản nháp policy qua API hiện có với ETag và CSRF. Service dùng bản policy đã xác thực, bộ nhớ đệm, heartbeat và cơ chế hết hạn 72 giờ của agent. Phụ huynh xem và trả lời yêu cầu của trẻ ngay trên dashboard. Tray hiển thị tên đối tượng, lý do, người đặt và phiên bản quy tắc, cùng nút báo chặn nhầm hoặc xin thêm giờ.

## Ứng dụng

- Quy tắc ưu tiên an toàn Windows, SHA-256, tên tệp, rồi mặc định. Cùng cấp ưu tiên thì chặn thắng. Một quy tắc có hash chỉ khớp khi hash trùng. Chế độ danh sách cho phép chặn các ứng dụng chưa có quy tắc. Phụ huynh có thể gán nhóm học tập hoặc trò chơi để dùng ngân sách nhóm F1.
- Service chỉ xét tiến trình trong phiên console và SID đã ghép. Trước khi kết thúc, Service kiểm lại PID, thời điểm tạo, SID, phiên, định danh tệp, cờ critical và thư mục Windows. Ứng dụng thiết yếu có ưu tiên an toàn. Phạm vi hiện tại là tệp thực thi trên ổ đĩa cố định cục bộ.
- Khi có quy tắc hash, ứng dụng chưa tính được hash được bỏ qua cho tới khi có định danh xác minh được. Tệp bị sửa hoặc thay thế làm mất hiệu lực fingerprint đã quan sát. Sự kiện chặn chỉ ghi basename sau khi lệnh kết thúc thành công.

## DNS và dữ liệu

- DNS lắng nghe UDP/TCP tại `127.0.0.1:53` khi cấu hình trong lab. Phản hồi chặn dùng NXDOMAIN, truy vấn hỏng dùng FORMERR, lỗi upstream dùng SERVFAIL. Cache giữ tối đa 512 phản hồi dương và giảm TTL theo thời gian. Quy tắc chạy trước cache trên mọi truy vấn. UDP upstream bị truncate được thử lại bằng TCP trong giới hạn timeout. Khi không có Tray, policy hết hạn hoặc parent pause, listener chuyển tiếp DNS thường.
- Tên miền chuẩn hóa IDNA và so khớp theo nhãn. Cổng trường do phụ huynh đối chiếu với thông báo chính thức rồi khai báo, Tổng đài 111 và Cục Cảnh sát PCCC/CNCH được ưu tiên. Ngoại lệ DNS giúp phân giải trong lúc lọc và phụ thuộc vào kết nối thực tế. Các tính năng khẩn cấp của Windows do Windows quản lý. [Tổng đài 111](https://tongdai111.vn/sites/gioi-thieu) · [Cục Cảnh sát PCCC/CNCH](https://nhaplieu.canhsatpccc.gov.vn/)
- Danh mục mặc định có sáu nhóm. Giáo dục được cho phép, giải trí và trò chơi theo lịch và số dư, mạng xã hội và không phù hợp bị chặn, mục chưa phân loại mặc định cần xem xét. Mục công khai gắn `review_pending` là phân loại ban đầu, có nguồn để đối chiếu. Mục mô phỏng dùng hậu tố dành riêng. [Bảng phân loại](../agent/domain_catalog.csv)
- Trò chơi web kiểm tra khoản giữ chỗ cục bộ hoặc số dư server còn mới khi đang kết nối. F1 đo foreground executable. DNS chỉ kiểm tra quyền phân giải ở thời điểm truy vấn. Cache hệ điều hành, cache browser và kết nối đang mở có thể tiếp tục sau khi hết giờ. Khi cần tính thời lượng browser vào nhóm trò chơi, phụ huynh có thể gán toàn bộ executable browser vào nhóm trò chơi.
- F2 gửi `blocked_app` hoặc `blocked_domain` vào queue hiện có. Subject website được rút gọn bằng Public Suffix List. Yêu cầu báo chặn nhầm vào bảng `agent_child_requests`. Resolver do lab cấu hình nhận lưu lượng phân giải DNS thông thường. Queue hoạt động chỉ đồng bộ về backend OpenGuard Kids.
- SafeSearch hiện ánh xạ các hostname Google đã cấu hình trong mã (Google.com và Google.com.vn), Bing, và các hostname YouTube hỗ trợ Strict. Kiểm thử tự động dùng resolver mô phỏng để xác minh CNAME/A/AAAA và cache. Hiệu lực trong browser phụ thuộc vào trình duyệt dùng DNS của agent. [Google Search](https://support.google.com/websearch/answer/186669) · [Bing](https://support.microsoft.com/en-us/bing/blocking-explicit-content-with-safesearch) · [YouTube](https://knowledge.workspace.google.com/admin/youtube/control-youtube-content-available-to-users)
- Rule DoH gồm danh sách mặc định, danh sách bổ sung trong policy và canary Firefox. Canary áp dụng cho chế độ mặc định của Firefox. Với Chrome/Edge quản trị trong lab, đặt `DnsOverHttpsMode=off` qua script để áp dụng chính sách browser. DoH tùy chỉnh, endpoint đã cache hoặc dùng IP, DoT, VPN, proxy công cộng, DNS gửi trực tiếp tới resolver riêng và quyền Administrator/boot vật lý là các giới hạn. Một truy vấn nhận ở listener chỉ chứng minh truy vấn đó đi qua proxy. [Mozilla](https://support.mozilla.org/en-US/kb/canary-domain-use-application-dnsnet) · [Chrome](https://chromeenterprise.google/policies/#DnsOverHttpsMode) · [Edge](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies/dnsoverhttpsmode)

## Checklist nghiệm thu Windows VM

Các mục dưới đây **BLOCKED** vì chưa có guest Windows ổn định. Dùng snapshot riêng cho nghiệm thu và tài khoản Standard User giả lập, một NIC đang hoạt động, một phiên console, backend và resolver do nhóm quản lý.

| Mục | Cách kiểm chứng và bằng chứng cần lưu |
|---|---|
| App và an toàn | Cài bản cập nhật, ghép đôi, chụp policy version trong Tray. Copy Notepad có thể chạy vào thư mục lab, ghi SHA-256 trước/sau khi đổi thành `game.exe`, cấu hình rule hash và chạy. Xác nhận tiến trình của đúng SID bị kết thúc và Tray giải thích. Thử tiến trình đã thoát, tệp bị thay, thiếu quyền và app Windows được bảo vệ. |
| DNS | Từ guest dùng `nslookup example.com 127.0.0.1` và `Resolve-DnsName -Name example.com -Server 127.0.0.1 -DnsOnly -TcpOnly`. Cài rule test cho example.com và kiểm tra ba subdomain, `notexample.com` và hostname khác có cùng chuỗi. Đối chiếu NXDOMAIN, thông báo Tray và subject trong backend. |
| SafeSearch | Dùng `nslookup -type=CNAME www.google.com 127.0.0.1`, lặp với Bing, YouTube. Xác nhận cài đặt Strict trong browser với dữ liệu trung tính. Lặp khi cache nóng và sau khi xóa cache hệ điều hành/browser. |
| DoH | Trước khi áp chính sách browser, ghi kết quả thực tế ở Chrome/Edge với Secure DNS bật. Bật chính sách và xác nhận trạng thái trong `chrome://policy` và `edge://policy`, sau đó kiểm lại truy vấn DNS và canary. |
| DNS thủ công và phục hồi | Ghi cấu hình IPv4/IPv6 và browser gốc. Thử đổi adapter sang `8.8.8.8` bằng Standard User và ghi lỗi quyền hoặc kết quả. Đối chiếu truy vấn thường với truy vấn chỉ định resolver để ghi giới hạn. Dừng/chạy lại Service để đo thời gian khôi phục SCM. Gỡ bằng installer và so sánh DNS/browser trước–sau. |
| HTTPS lab | Dùng một origin do nhóm quản lý, CA test và browser profile riêng. Kiểm tra `/allowed` 200, `/blocked` 403 có hướng gửi yêu cầu, chứng chỉ upstream sai, CA proxy chưa tin cậy, proxy dừng và sau khi gỡ proxy/CA. Đối chiếu event với domain rút gọn. |
| Tích hợp | Sửa rule từ dashboard, xác nhận version và áp dụng khi online. Ngắt backend sau heartbeat, xác nhận rule từ cache và event được đồng bộ đúng một lần khi kết nối lại. Dừng Tray hoặc pause và kiểm tra DNS chuyển tiếp. Xác nhận thử lại nhóm F1 với cùng policy. |

### Bật và khôi phục DNS trong lab

Chạy PowerShell 5.1 với quyền Administrator **trong VM được ủy quyền**. Dùng installer hiện có để cài source mới. Lưu lại output `Get-DnsClientServerAddress` và trạng thái policy browser trước khi cấu hình.

```powershell
.\scripts\Set-F2LabNetwork.ps1 -InterfaceAlias 'Ethernet' -Upstream '<IP-resolver-lab>' -ManageBrowserDns -Apply
.\scripts\Set-F2LabNetwork.ps1 -Action Restore -Apply
```

### Lọc website tự động trên Máy Con

Trình cài Máy Con có ô **Bật lọc website** (mặc định tắt). Có thể bật sau khi cài bằng **Nâng cao → Bật lọc website (tự động)** hoặc chạy các lệnh dưới trong thư mục Máy Con đã xuất. Nếu thao tác từ mã nguồn, thay `.\install_child_agent.bat` bằng `.\run_app.bat --child`.

```powershell
.\install_child_agent.bat web-filter --enable            # xem trước card mạng và upstream tự nhận
.\install_child_agent.bat web-filter --enable --apply    # lưu dns_auto (cần Administrator)
.\install_child_agent.bat web-filter --status
.\install_child_agent.bat web-filter --disable --apply   # xóa dns_auto và khôi phục DNS gốc
```

Chế độ này gọi `Set-F2LabNetwork.ps1 -Action Auto`, chỉ lưu `dns_auto` vào `config.json` và không đổi DNS ngay. Mỗi lần Tray của trẻ sẵn sàng, Service mở listener `127.0.0.1:53` rồi gọi `-Action Enable -SkipRestart` cho card đã lưu. Khi Service dừng vì bất kỳ lý do nào, nó khôi phục DNS từ bản sao lưu. Khi khởi động, nó khôi phục bản sao lưu còn sót sau mất điện trước khi chờ Tray. Với máy có nhiều card (VPN, máy ảo), `-AllowAdditionalAdapters` chỉ lọc card đã chọn và trình cài liệt kê các card không được lọc. Các mục nhạy cảm trong danh mục mặc định dùng tên miền mô phỏng. Đóng hẳn Chrome/Edge để chính sách tắt DoH có hiệu lực.

Restore được gọi khi `Install-WindowsAgent.ps1 -Action RemoveService -Apply`. Manifest trong thư mục ProgramData có ACL của Service. Ghi lại hiện trạng DHCP/static và DNS registration của NIC trước bài thử để đối chiếu. Khi SCM hết số lần restart sau sự cố, quản trị viên chạy Restore từ console để phục hồi DNS. Script mặc định in kế hoạch khi thiếu `-Apply`.

### Cấu hình HTTPS lab

Trên guest, quản trị viên tạo CA thử nghiệm dành riêng cho profile/guest và leaf có SAN là đúng hostname do nhóm kiểm soát. Giữ private key CA ngoài guest. Chép leaf vào `%ProgramData%\OpenGuardKids\lab-leaf.pem`, private key của leaf vào `lab-key.pem` và CA công khai dùng để kiểm chứng origin vào `lab-origin-ca.pem` trong cùng thư mục. Thêm vào `config.json` mục `https_lab` với `domain`, `address` (IP origin), `origin_port` và `port` (mặc định 8443). Origin HTTPS cần thực sự trả nội dung cho `/allowed`. Khởi động lại Service.

Trong Windows guest, nhập **chứng chỉ công khai** của CA test vào Trusted Root của tài khoản lab bằng Certificate Manager (`certmgr.msc`). Trong cấu hình proxy của browser thử nghiệm, chỉ định `127.0.0.1:8443` cho origin lab, ví dụ PAC chỉ trả `PROXY 127.0.0.1:8443` khi hostname khớp chính xác và `DIRECT` cho các hostname khác. Proxy từ chối CONNECT ngoài origin và xác thực TLS upstream theo hostname gốc. Gỡ cấu hình proxy của profile, gỡ đúng CA theo thumbprint, xóa mục `https_lab` và restart Service để hoàn tác. Khi proxy ngừng hoạt động, profile test cần được trả về chế độ trực tiếp.

## Bằng chứng kiểm thử

- [Đầu vào 50 + 10 ca](../tests/f2_domains.csv) và [kết quả theo từng ca](evidence/f2-domain-results.csv).
- [Pytest F2](../tests/test_f2.py) và [JUnit toàn kho](https://github.com/Chymuoidiem/OpenGuardKids/blob/8d2e43514f12bf405b6dee1aee8fd7146e168e57/docs/evidence/f2-regression-final.xml). Các bài loopback dùng upstream mô phỏng và CA tạm. Nghiệm thu SCM, Tray thật, thay đổi DNS và browser thuộc checklist VM.

