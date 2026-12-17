# OpenGuard Kids

Phụ huynh đặt giờ dùng máy, quản lý ứng dụng, lọc website và duyệt yêu cầu của con trên trình duyệt. Trẻ xem thời gian còn lại, lý do bị chặn và báo cáo của mình qua biểu tượng khiên cạnh đồng hồ Windows.

**Muốn xem nhanh trên một máy?** Làm bước 1, mở `run_app.bat`, chọn **Đơn máy (Localhost) → Bắt đầu & Mở Web**. Dùng [hướng dẫn HTTPS](docs/TAILSCALE.md#tin-cậy-chứng-chỉ-trên-windows) với `data/lab-ca.pem`, rồi mở [dashboard cục bộ](https://localhost:8443). Trên cơ sở dữ liệu demo mới, đăng nhập bằng `demo.parent` và `DemoPassword123!`. Chế độ này dùng `demo.sqlite3` và chỉ phục vụ máy đang chạy.

**Muốn dùng hai máy hoặc mở từ điện thoại?** Làm lần lượt các bước dưới đây. Hãy thử trước bằng hồ sơ giả trên máy được phép. Đọc [thông báo dành cho trẻ](docs/PRIVACY_CHILD.md) cùng con và thống nhất quy tắc trước khi ghép đôi. Đây là bản đồ án dùng chứng chỉ thử nghiệm.

| Thiết bị | Cần làm |
|---|---|
| **Máy Mẹ** (máy chủ) | Máy Windows của phụ huynh chạy OpenGuard Kids. Giữ máy bật, có mạng và không để máy ngủ khi trẻ đang dùng máy. Nếu máy chủ ngủ hoặc mất mạng, Máy Con bị khóa sau khoảng 20 giây, trừ khi đã cấp [ngân sách offline](docs/TAILSCALE.md#máy-mẹ-là-laptop-mang-ra-ngoài). |
| **Máy Con** | Máy Windows khác hoặc máy ảo được phép. Quản trị viên cài dịch vụ một lần. Trẻ dùng tài khoản Windows **Standard User** riêng. |
| **Điện thoại** (tùy chọn) | Cài Tailscale và dùng trình duyệt. Điện thoại không chạy máy chủ. |

**Mở ứng dụng từ thư mục mã nguồn** bằng một tệp duy nhất là [`run_app.bat`](run_app.bat). Trong thư mục Máy Con đã xuất, dùng tệp cài đi kèm theo bước 4.

## 1. Chuẩn bị hai máy Windows

1. Dùng Windows 10/11 x64 có Internet. Trên cả hai máy, tải [Python cho Windows](https://www.python.org/downloads/windows/), chọn bộ cài **Windows installer (64-bit)**, ví dụ Python 3.14. Chọn **Add python.exe to PATH → Customize installation**, giữ **pip** và **Tcl/Tk**. Trên Máy Con, bắt buộc chọn **Install for all users** và cài trong `C:\Program Files\`.
2. Mở PowerShell trên từng máy và chạy ba dòng sau. [uv](https://docs.astral.sh/uv/getting-started/installation/) là công cụ tải thư viện cho dự án.

   ```powershell
   python --version
   python -m pip install uv
   uv --version
   ```

   Nếu lệnh cuối chưa chạy được, mở lại PowerShell. Kiểm tra Python từ 3.11 trở lên. Trên Máy Con, vào **Settings → Accounts → Other users**, tạo hoặc chọn tài khoản tiêu chuẩn cho trẻ. Giữ một tài khoản quản trị riêng để cài và gỡ dịch vụ.
3. **Chỉ trên Máy Mẹ**, [tải mã nguồn ZIP từ nhánh main](https://github.com/Chymuoidiem/OpenGuardKids/archive/refs/heads/main.zip), chọn **Extract All** và mở thư mục chứa `run_app.bat` cùng `pyproject.toml`. Dùng thư mục riêng có quyền ghi. Nếu đã có Git, có thể dùng `git clone https://github.com/Chymuoidiem/OpenGuardKids.git`.

## 2. Kết nối Tailscale

Tailscale tạo mạng riêng để Máy Con và điện thoại tìm được Máy Mẹ ngay cả khi khác Wi-Fi. **Nếu hai máy luôn cùng LAN**, có thể bỏ qua bước này và chọn IPv4 LAN của Máy Mẹ ở bước 3.

1. Trên cả hai máy, [tải Tailscale cho Windows](https://tailscale.com/download/windows), chạy tệp `.exe`, bấm mũi tên **^** cạnh đồng hồ, nhấp phải biểu tượng Tailscale → **Log in** rồi đăng nhập trong trình duyệt. [Hướng dẫn Windows](https://tailscale.com/docs/install/windows)
2. Đưa các thiết bị vào **cùng mạng Tailscale** (tailnet). Nếu dùng hai tài khoản, quản trị viên mạng vào **Users → Invite external users**, nhập email của thành viên và gửi lời mời. Người nhận chấp nhận rồi chọn đúng mạng. Không chia sẻ mật khẩu phụ huynh. [Cách mời thành viên](https://tailscale.com/docs/features/sharing/how-to/invite-any-user)
3. Kiểm tra cả hai máy trong [Machines](https://login.tailscale.com/admin/machines). Ghi lại IPv4 **của Máy Mẹ**, ví dụ `100.101.102.103`. Giữ **Exit Node** ở **None**. Nếu đổi tài khoản Windows làm Máy Con mất kết nối, quản trị viên có thể bật **Preferences → Run unattended** trên máy đó sau khi xem [phạm vi của tùy chọn này](https://tailscale.com/docs/how-to/run-unattended). Trên Máy Con, bỏ chọn **Use Tailscale DNS settings** để bộ lọc website giữ quyền DNS. [Tailscale trên Máy Con](docs/TAILSCALE.md#tailscale-trên-máy-con)
4. Trên điện thoại, tải [Tailscale cho Android](https://tailscale.com/download/android) hoặc [Tailscale cho iPhone](https://tailscale.com/download/ios). Mở ứng dụng, cho phép cấu hình VPN, đăng nhập cùng mạng và kiểm tra trạng thái **Connected**.

## 3. Bật máy chủ trong OpenGuard Kids

1. Trên Máy Mẹ, nhấp đúp **`run_app.bat` → Máy Mẹ (LAN / VM) → Dùng IP Tailscale**. Kiểm tra ô địa chỉ trùng IPv4 ở bước 2. Nếu cài Tailscale ở thư mục khác, nhập trực tiếp IPv4 đó, không kèm `https://` hay cổng.
2. Bấm **Bật Server LAN & Mở Web**. Lần đầu, ứng dụng tải thư viện, tạo cơ sở dữ liệu và chứng chỉ trong `data/`, rồi xuất thư mục `OpenGuardKids-ChildInstaller` cạnh `run_app.bat`. Khi chọn IPv4 Tailscale mặc định, máy chủ chỉ lắng nghe tại IP này. Giữ cửa sổ điều khiển mở.
3. Bấm **Xem nhật ký** và lưu dòng **Mật khẩu LAN mới** vào nơi an toàn. Mật khẩu ngẫu nhiên này chỉ hiện khi tạo tài khoản lần đầu. Tài khoản đăng nhập OpenGuard Kids là **`demo.parent`**, độc lập với tài khoản Tailscale.
4. Bấm **Sao chép** bên cạnh địa chỉ Web. Với [HTTPS của Tailscale](docs/TAILSCALE.md#https-của-tailscale-không-cần-cài-ca-trên-điện-thoại), địa chỉ có thể là `https://may-me.tailnet-1234.ts.net:8443`. Nếu Máy Con từng ghép qua tên này, hãy đọc [hướng dẫn chuyển sang IP](docs/TAILSCALE.md#máy-con-đã-ghép-bằng-tên-tailscale). Nếu trình duyệt cảnh báo chứng chỉ, **dừng trước khi đăng nhập**. Với địa chỉ IP như `https://100.101.102.103:8443`, làm theo [cách xác minh và cài CA trên Windows hoặc điện thoại](docs/TAILSCALE.md#tin-cậy-chứng-chỉ-trên-windows) bằng `data/OpenGuardKids-CA.cer` do chính Máy Mẹ vừa tạo. Mã SHA-256 để đối chiếu nằm ở dòng **CA cho điện thoại** trong **Xem nhật ký**. Mở lại đúng địa chỉ đã sao chép.
5. Đăng nhập và chọn hồ sơ mẫu **Sao Mai** hoặc **Mây**. Điện thoại mở cùng địa chỉ này khi Tailscale đang kết nối. Bạn không cần mở cổng trên router.

> **Chỉ chuyển gói Máy Con.** Giữ cơ sở dữ liệu, các tệp `.key` và mật khẩu ở Máy Mẹ. Đừng chép cả thư mục dự án hoặc gửi ảnh nhật ký có mật khẩu.

## 4. Cài Máy Con và ghép đôi

1. Chép **cả thư mục** `OpenGuardKids-ChildInstaller` từ Máy Mẹ sang Máy Con bằng USB hoặc kênh riêng tin cậy. Nếu muốn một tệp ZIP, trên Máy Mẹ chọn **Nâng cao → Đóng gói, VM & Kiểm thử → Xuất gói .zip cho máy khác**. Giải nén trước khi dùng.
2. Trên Máy Con, mở **`install_child_agent.bat`** trong thư mục đã chép. Nếu dùng bản ZIP, chạy **`Chay_May_Con.bat` → Mở trình cài đặt Máy Con**. Chọn **Tài khoản Windows (Standard User)** của trẻ. Gói đã điền sẵn địa chỉ máy chủ và thông tin xác thực chứng chỉ. Bấm **Kiểm tra kết nối** và chờ thông báo **HTTP 200, TLS + SPKI pin khớp**.
3. Giữ **Bật lọc website** ở trạng thái tắt cho lần thử đầu. Bấm **Cài đặt lên máy trẻ**, xác nhận quyền Administrator và kiểm tra lại tài khoản nếu cửa sổ mở lại. Chờ cài xong.
4. Đăng nhập trực tiếp vào Windows bằng tài khoản của trẻ. Đợi biểu tượng khiên **OpenGuard Kids** xuất hiện cạnh đồng hồ hoặc trong menu **^**. Lần đầu có thể mất tới một phút. Không dùng Remote Desktop cho bước này.
5. Trên dashboard Máy Mẹ, chọn đúng hồ sơ → **Thiết bị → Ghép đôi thiết bị**. Đọc và đánh dấu đồng ý, bấm **Tạo mã ghép đôi**. Trên Máy Con, mở biểu tượng khiên → **Ghép đôi với phụ huynh**, nhập mã **8 ký tự trong 10 phút**.
6. Trên Máy Mẹ, chọn **Cập nhật thiết bị**. Khi máy hiện trực tuyến, thử **Xin thêm giờ** trên Máy Con. Vào **Yêu cầu của trẻ → Duyệt** trên Máy Mẹ, xác nhận rồi mở **Yêu cầu và phản hồi** trên Máy Con để đọc lời nhắn. Duyệt yêu cầu này cộng **15 phút** vào hạn mức chung hôm nay.

Sau khi ghép đôi hoặc kết nối lại, Máy Con không tự mở trình duyệt. Bấm biểu tượng khiên trên khay Windows để xem bảng của trẻ. Đồng hồ hiển thị thời gian còn lại. Vòng tím cho biết phần hạn mức chung đã dùng khi đồng bộ. Hai thẻ xanh và vàng cho biết nhóm website nào được phép và nhóm nào đang bị hạn chế. Chọn **Xem giờ, lý do và ứng dụng** để xem giờ mở lại, hạn mức nhóm và quy tắc riêng cho từng ứng dụng hoặc tên miền. Chọn **Quy tắc dùng máy** để xem lịch tuần, **Báo cáo của em** để xem thời gian sử dụng hoặc **Nhiệm vụ của em** để báo hoàn thành.

## 5. Đặt quy tắc và sử dụng hằng ngày

**Xem trước trên web.** Chọn hồ sơ con, mở menu **Phụ huynh → Xem trước giao diện của con** để xem quy tắc, báo cáo, nhật ký thay đổi và phản hồi. Bấm **Quay lại trang phụ huynh** để tiếp tục quản lý đúng hồ sơ. Phiên phụ huynh vẫn đăng nhập, vì vậy hãy giữ thiết bị bên mình. Con gửi yêu cầu từ ứng dụng trên Máy Con.

| Bạn muốn | Thao tác trên dashboard của đúng hồ sơ |
|---|---|
| Đặt thời gian | Mở **Thời gian & Lịch tuần**, nhập số phút ngày thường và cuối tuần → **Lưu hạn mức**. Để trống nếu không giới hạn. Mức 0 là hết giờ. Chỉnh các ô 30 phút và bấm **Lưu lịch tuần** riêng. |
| Quản lý ứng dụng và web | Mở **Ứng dụng** hoặc **Lọc website**, đặt quy tắc rồi lưu. Với website, bấm **Lưu bộ lọc** và kiểm tra Máy Con đã bật lọc. |
| Duyệt phản hồi, thưởng giờ | Dùng **Yêu cầu của trẻ** cho xin giờ hoặc báo chặn nhầm. Dùng **Nhiệm vụ & Thưởng giờ** để giao và duyệt bài. |
| Kiểm tra kết quả | Mở **Báo cáo** để xem theo ngày, tuần hoặc xuất CSV. **Nhật ký thay đổi** cho biết ai đã sửa quy tắc. |
| Gửi lệnh | Vào **Điều khiển từ xa**, chọn đúng máy. Lệnh mở khóa của ứng dụng vẫn yêu cầu người dùng đăng nhập Windows. |

**Lọc web là tùy chọn.** Trên Máy Con được phép thử, mở trình cài → **Nâng cao → Bật lọc website (tự động)**. Xem lại card mạng trước khi xác nhận. Khi Tray sẵn sàng, dịch vụ đổi DNS của card đã chọn và chặn QUIC (UDP 443) trong lúc lọc. VPN, card khác hoặc DNS riêng của trình duyệt có thể ảnh hưởng kết quả. Chọn **Tắt lọc website (tự động)** để hoàn nguyên. Xem [cách kiểm tra và khôi phục mạng](docs/F2_FILTERING.md#lọc-website-tự-động-trên-máy-con).

**Lần dùng sau**, mở Tailscale trên hai máy, chạy lại bước 3 trong cùng thư mục, dùng địa chỉ và mật khẩu đã lưu. Trẻ đăng nhập đúng tài khoản Windows. Không cần ghép lại nếu thiết bị vẫn còn liên kết. Bấm **Dừng Server** khi kết thúc. Khi mất mạng, Agent dùng quy tắc đã lưu và ngân sách đã được cấp. Nếu chưa cấp ngân sách offline, Windows của trẻ bị khóa sau khoảng 20 giây không liên lạc được Máy Mẹ. Nếu mang laptop máy chủ ra ngoài, xem [Máy Mẹ là laptop mang ra ngoài](docs/TAILSCALE.md#máy-mẹ-là-laptop-mang-ra-ngoài). Sau 72 giờ không có xác nhận hợp lệ, Agent tạm ngừng kiểm soát cho đến khi đồng bộ lại. Xem [cách tính hạn mức chung và giờ học](docs/F1_TIME_QUOTA.md).

### Giờ học riêng cho website trên Windows

1. Trên Máy Con, dùng Chrome hoặc Edge cài cho mọi người dùng trong `Program Files`. Đăng nhập tài khoản trẻ và mở `chrome://extensions` hoặc `edge://extensions`.
2. Bật **Chế độ nhà phát triển → Tải tiện ích đã giải nén** và chọn `C:\Program Files\OpenGuardKids\agent\study_extension` từ bản cài đã xác minh.
3. Trên dashboard, vào **Ứng dụng → Hạn mức học tập và giải trí → Học tập dùng hạn mức riêng**. Đặt số phút và bấm **Lưu hạn mức nhóm**. Trong **Lọc website**, xếp trang HTTPS cần học vào nhóm Học tập. Chỉ tab học đang xem được tính riêng. Khi chuyển tab, thu nhỏ hoặc dùng chế độ ẩn danh, máy tính theo hạn mức chung.

## Khi gặp sự cố

| Hiện tượng | Cách xử lý |
|---|---|
| Thiếu Python hoặc `uv` | Mở lại PowerShell và chạy các lệnh bước 1. Trên Máy Con kiểm tra Python x64 trong `Program Files`, có Tcl/Tk. |
| Cài `uv` hoặc **Cài đặt lên máy trẻ** báo `unable to get local issuer certificate`, `CERTIFICATE_VERIFY_FAILED` hoặc `UnknownIssuer` | Phần mềm diệt virus có thể đang quét kết nối HTTPS và thay chứng chỉ của pypi.org. Kiểm tra trong PowerShell: `$t=New-Object Net.Sockets.TcpClient('pypi.org',443);$s=New-Object Net.Security.SslStream($t.GetStream(),$false,{$true});$s.AuthenticateAsClient('pypi.org');$s.RemoteCertificate.Issuer;$t.Close()`. Nếu bên phát hành là tên phần mềm diệt virus, tạm tắt **quét kết nối mã hóa** trong lúc cài rồi bật lại. Cách khác: trong PowerShell Administrator chạy `[Environment]::SetEnvironmentVariable('UV_NATIVE_TLS','1','Machine')` để `uv` dùng kho chứng chỉ Windows, rồi mở lại trình cài. Không tắt kiểm tra TLS (`--trusted-host`, `--allow-insecure-host`). |
| Máy Con bị khóa khi Máy Mẹ ngủ, mất mạng hoặc mang ra ngoài | Đây là thiết kế khi chưa có ngân sách offline. Giữ máy chủ chạy hoặc cấp ngân sách offline trước. Xem [Máy Mẹ là laptop mang ra ngoài](docs/TAILSCALE.md#máy-mẹ-là-laptop-mang-ra-ngoài). |
| Không thấy IP Tailscale hoặc điện thoại không mở được Web | Kiểm tra cùng mạng, đúng IP Máy Mẹ và cổng, máy chủ còn bật. Xem [kiểm tra kết nối](docs/TAILSCALE.md#kiểm-tra-kết-nối). |
| Cổng 8443 đang bận | Dừng đúng phiên OpenGuard Kids đang chạy hoặc đổi cổng trong **Nâng cao**. Nếu đổi cổng, dùng URL và gói Máy Con mới. |
| Lỗi chứng chỉ, sai pin hoặc HTTP 403 | So khớp IP, cổng và CA với địa chỉ Máy Mẹ. Không bỏ qua kiểm tra TLS. Nếu đổi IP hoặc cấp lại chứng chỉ, [cập nhật thông tin tin cậy](docs/WINDOWS_AGENT.md) cho Agent đã cài. |
| Không thấy mật khẩu mới | Chỉ lần tạo `demo.parent` mới in mật khẩu. Kiểm tra đúng chế độ đơn máy hay LAN. Khởi động lại không đặt lại mật khẩu. |
| Không thấy biểu tượng khiên | Kiểm tra menu **^**, đúng tài khoản và đăng nhập trực tiếp. Sau khi Tray thoát hoặc trẻ đăng xuất, dịch vụ có thể tự dừng. Quản trị viên chạy `Get-Service OpenGuardKids` trong PowerShell nâng quyền, rồi `Start-Service OpenGuardKids` nếu đang dừng. Xem `C:\ProgramData\OpenGuardKids\agent.log`. |
| Mã hết hạn hoặc sai hồ sơ | Chọn lại đúng hồ sơ và tạo mã mới. Nếu máy đã ghép nhầm, thu hồi liên kết cũ trước khi ghép lại. |

## Sao lưu và gỡ cài đặt

**Giữ nguyên thư mục `data/` khi cập nhật.** Thư mục này chứa dữ liệu riêng trên máy, bao gồm khóa mã hóa và nhật ký xóa. Không gửi cho Máy Con hoặc đưa lên Git. Nếu nâng cấp từ phiên bản cũ, launcher tiếp tục dùng các tệp có sẵn bên cạnh `run_app.bat`. Nếu thấy thông báo có hai bộ dữ liệu, dừng máy chủ và kiểm tra bản sao lưu trước khi chọn bộ cần giữ.

- **Sao lưu** sau khi dừng máy chủ. Bảo vệ `lan.sqlite3`, `lan-master.key`, `lan.key`, `lan-ca.pem` và `lan-cert.pem`. Khi phục hồi, giữ nhật ký xóa hiện hành để tránh khôi phục dữ liệu đã xóa. [Chính sách lưu và xóa dữ liệu](docs/PRIVACY.md#báo-cáo-và-yêu-cầu-xóa)
- **Gỡ Máy Con** khi máy chủ còn kết nối. Mở trình cài → **Gỡ cài đặt → Yes**, xác thực phụ huynh rồi kiểm tra thiết bị đã thu hồi và DNS đã khôi phục. [Gỡ ngoại tuyến và các bước kiểm tra](docs/WINDOWS_AGENT.md#gỡ-cài-đặt-có-xác-thực)
- **Kết thúc thử nghiệm** bằng cách dừng máy chủ và gỡ đúng chứng chỉ thử nghiệm đã cài trên từng thiết bị. Gỡ Agent không tự xóa hồ sơ trên máy chủ. Chỉ dùng **Bảo mật & Quyền riêng tư → Xóa dữ liệu hồ sơ này** khi muốn xóa vĩnh viễn.

## Dành cho người kiểm thử

Từ PowerShell, dùng `.\run_app.bat --test` để kiểm thử, `.\run_app.bat --lan` cho máy chủ LAN hoặc `.\run_app.bat --child` để mở trình cài từ mã nguồn.

Launcher tự tạo môi trường `.venv` theo `uv.lock`, chạy Alembic, tạo dữ liệu mẫu và khởi động FastAPI cùng dashboard HTTPS. Quy trình thông thường không cần tạo `.env`. [Biến môi trường](.env.example) dành cho [chạy thủ công](docs/API.md). [Lệnh Tailscale bằng PowerShell](docs/TAILSCALE.md#chạy-bằng-powershell) dùng cùng dữ liệu với chế độ Máy Mẹ.

```powershell
uv sync --locked --no-install-project
uv run --locked --no-sync python -m pytest -q
```

Mã nguồn nằm trong `server/`, `dashboard/`, `agent/`. Thư mục `scripts/` chứa công cụ Windows và đo hiệu năng, `tests/` chứa các ca tự động. Xem [kiến trúc](docs/ARCHITECTURE.md), [ma trận yêu cầu](docs/REQUIREMENTS_MATRIX.md), [kế hoạch kiểm thử](docs/TEST_PLAN.md), [nghiệm thu Windows](docs/WINDOWS_E2E_CHECKLIST.md) và [tiến độ](docs/PROGRESS.md). Kiểm thử tự động chưa xác nhận được toàn bộ thao tác trên máy Windows sạch, thời gian cài trong 15 phút hay kết nối từ điện thoại qua 4G/5G.
