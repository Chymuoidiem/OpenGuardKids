# OpenGuard Kids

Bạn cần **một tài khoản phụ huynh** trên Máy Mẹ và **một hồ sơ cho mỗi trẻ**. Trẻ dùng tài khoản Windows của mình trên Máy Con, không cần tài khoản OpenGuard Kids riêng.

## 1. Chuẩn bị

Tải và giải nén [OpenGuard Kids](https://github.com/Chymuoidiem/OpenGuardKids/archive/refs/heads/main.zip) trên Máy Mẹ. Đặt thư mục đã giải nén ở nơi bạn có quyền ghi.

Nếu chỉ muốn xem thử trang quản lý trên một máy, hãy làm hai bước cài Python và uv bên dưới trên máy đó rồi xem phần **Thử nhanh trên một máy**. Để ghép đôi thiết bị, chuẩn bị cả hai máy.

- **Cả hai máy** dùng Windows 10/11 64-bit, có Internet khi cài đặt. Cài [Python 3.11 trở lên bản 64-bit](https://www.python.org/downloads/windows/), chọn **Add python.exe to PATH** và giữ **pip**, **Tcl/Tk**. Riêng Máy Con, chọn **Install for all users** để cài vào `C:\Program Files\`.
- Mở PowerShell trên từng máy và chạy `python -m pip install uv`.
- **Máy Mẹ** cần Microsoft Edge WebView2 Runtime để hiển thị cửa sổ điều khiển.
- `run_app.bat` tự tìm Python 3.11+ và `uv` kể cả khi chúng chưa có trong PATH (ví dụ Python ở `%LOCALAPPDATA%\Programs\Python`, `C:\Python3xx`, hoặc `uv.exe` cài bằng `pip install --user` vào `%APPDATA%\Python\Python3xx\Scripts`), rồi thêm vào PATH của cửa sổ đang chạy. Nếu chưa có `uv`, launcher tự cài bằng `pip`. Dòng `[Python]` và `[uv]` ở đầu cửa sổ cho biết bản nào đang được dùng.
- **Máy Con** cần một tài khoản quản trị để cài đặt và một tài khoản **Standard User** cho trẻ. Nếu chưa có, vào **Settings → Accounts → Other users → Add account** để tạo.

### Thử nhanh trên một máy

1. Mở thư mục chứa `run_app.bat` rồi chạy tệp này. Lần đầu, đợi launcher tạo môi trường `.venv` và cài thư viện.
2. Chọn **Chạy đơn máy (Localhost)** → **Khởi chạy & Mở Web**. Giữ cửa sổ điều khiển mở. Nếu trình duyệt cảnh báo chứng chỉ, làm theo [hướng dẫn xác minh cho chế độ đơn máy](docs/TAILSCALE.md#tin-cậy-chứng-chỉ-trên-windows). Với bản cài mới, tệp cần kiểm tra là `data/lab-ca.pem`.
3. Trên bản cài mới, đăng nhập bằng `demo.parent` và `DemoPassword123!`. Khi thấy hai hồ sơ **Sao Mai** và **Mây**, bạn đã mở được trang quản lý.
4. Để ghép Máy Con qua mạng, dừng máy chủ localhost rồi làm tiếp mục 2. Hai chế độ lưu tài khoản và hồ sơ riêng.

<a id="2-kết-nối-tailscale"></a>
<a id="3-bật-máy-chủ-trong-openguard-kids"></a>

## 2. Bật Máy Mẹ

Trên Máy Mẹ, mở `run_app.bat` → **Máy Mẹ — LAN / VM** → **Kết nối & Mạng**.

| Hai máy đang ở đâu? | Cách kết nối |
|---|---|
| Cùng Wi-Fi hoặc mạng LAN | Chọn địa chỉ IP của Wi-Fi hoặc Ethernet đang dùng trên Máy Mẹ. Không cần cài Tailscale. |
| Khác mạng | Cài [Tailscale](https://tailscale.com/download/windows) trên cả hai máy, đăng nhập vào cùng mạng Tailscale và giữ kết nối. Trên Máy Mẹ, bấm **Dùng IP Tailscale**. |

Giữ tùy chọn **Tự xuất thư mục Máy Con khi chạy LAN** ở trạng thái bật. Bấm **Bật Máy Mẹ LAN** và giữ cửa sổ này mở. Nếu trang quản lý chưa tự mở, bấm **Mở bảng điều khiển web**. Nếu trình duyệt cảnh báo bảo mật, [xác minh và cài chứng chỉ của Máy Mẹ](docs/TAILSCALE.md#tin-cậy-chứng-chỉ-trên-windows) trước khi đăng nhập.

> Nếu Máy Con mất kết nối với Máy Mẹ, Windows của trẻ **không bị khóa vì mất kết nối**. Máy Con tiếp tục tính giờ trên máy theo thời gian còn lại ở lần đồng bộ trước, và chỉ khóa khi hết số giờ đó hoặc ngoài khung giờ. Nếu phụ huynh đã cấp thời gian dùng ngoại tuyến cho ngày đó, khoản đó là giới hạn khi mất mạng. Khi kết nối lại, Máy Con đồng bộ như bình thường.

## 3. Tạo tài khoản phụ huynh và hồ sơ trẻ

### Tài khoản mặc định

Lần đầu bật Server, launcher tạo sẵn tài khoản **`demo.parent`** cùng hai hồ sơ mẫu (Sao Mai, Mây).

| Chế độ | Tên đăng nhập | Mật khẩu mặc định |
|---|---|---|
| Chạy đơn máy (Localhost) | `demo.parent` | `DemoPassword123!` |
| Máy Mẹ — LAN / VM | `demo.parent` | Ngẫu nhiên, tạo khi bật Máy Mẹ LAN lần đầu. Xem ở dòng **demo.parent · Mật khẩu** trong launcher: bấm **Hiện** hoặc **Sao chép**. Quên mật khẩu thì bấm **Đặt lại**. |

Chế độ LAN không dùng mật khẩu cố định vì máy chủ mở ra mạng. Hãy đổi sang tài khoản riêng của bạn (bên dưới) trước khi dùng thật.

### Tạo tài khoản phụ huynh và hồ sơ trẻ

1. Nếu máy chủ đang chạy từ bước trước, giữ nguyên cửa sổ đó. Nếu chưa chạy, hãy bật chế độ muốn dùng để launcher tạo cơ sở dữ liệu.
2. Trong launcher, vào tab **Tài khoản phụ huynh**, bấm **Tạo tài khoản phụ huynh**. Chọn đúng **Server LAN / VM** hoặc **Server cục bộ (localhost)**. Tên đăng nhập dài 3–120 ký tự, chỉ gồm chữ cái không dấu A–Z, a–z, chữ số và các dấu `_ . @ + -` (ví dụ `me.an`). Nhập mật khẩu 10–128 ký tự hai lần rồi bấm **Xác nhận**.
3. Bấm **Mở trang web quản lý**, đăng nhập bằng tài khoản vừa tạo (hoặc `demo.parent`).
4. Trên web, vào **Hồ sơ & Quy tắc → Thêm hồ sơ trẻ**. Nhập biệt danh (không cần tên thật), chọn mức kiểm soát **Chặt chẽ**, **Cân bằng** hoặc **Nới lỏng** rồi bấm **Tạo hồ sơ**.

Tài khoản lưu trong cơ sở dữ liệu của từng Server (`data/lan.sqlite3` cho LAN / VM, `data/demo.sqlite3` cho localhost) nên vẫn còn sau khi tắt launcher hoặc khởi động lại máy. Mục **Tài khoản trên máy này** trong tab **Tài khoản phụ huynh** liệt kê tài khoản của cả hai Server: số hồ sơ trẻ, số thiết bị, lần đăng nhập gần nhất. Bấm **Xóa** rồi gõ lại tên tài khoản để xóa. Chỉ xóa được tài khoản không còn hồ sơ trẻ; muốn xóa tài khoản đang có hồ sơ, hãy đăng nhập web bằng tài khoản đó và xóa từng hồ sơ ở **Bảo mật & Quyền riêng tư → Xóa dữ liệu hồ sơ này** trước. `demo.parent` không xóa được vì được tạo lại mỗi lần bật Server.

## 4. Cài Máy Con và ghép đôi

1. **Máy Mẹ** — Chỉ chép thư mục `OpenGuardKids-ChildInstaller` nằm cạnh `run_app.bat` sang Máy Con. Nếu chưa thấy thư mục, kiểm tra **Kết nối & Mạng → Tự xuất thư mục Máy Con khi chạy LAN** rồi khởi động lại Máy Mẹ LAN. Sau khi đổi địa chỉ IP hoặc cổng, chép lại gói vừa xuất.
2. **Máy Con** — Mở `install_child_agent.bat`, chọn tài khoản Windows của trẻ và bấm **Kiểm tra kết nối**. Khi kết nối thành công, bấm **Cài đặt lên máy trẻ** và xác nhận quyền quản trị. Sau đó đăng nhập Windows bằng tài khoản của trẻ.
3. **Máy Mẹ** — Kiểm tra biệt danh tại **Hồ sơ đang xem**. Vào **Thiết bị → Ghép đôi thiết bị**, đọc chính sách quyền riêng tư, đánh dấu đồng ý rồi bấm **Tạo mã ghép đôi**.
4. **Máy Con** — Bấm biểu tượng khiên OpenGuard Kids cạnh đồng hồ Windows hoặc trong menu **^**. Chọn **Ghép đôi với phụ huynh**, nhập **mã 8 ký tự** trong **10 phút** rồi bấm **OK**. Nếu mã hết hạn, tạo mã mới trên Máy Mẹ.
5. **Máy Mẹ** — Vào **Thiết bị → Cập nhật thiết bị**. Khi Máy Con hiện **Trực tuyến** dưới đúng hồ sơ, bạn đã ghép đôi thành công.

**Nếu kiểm tra kết nối thất bại**, đối chiếu IP và cổng với **Kết nối & Mạng** trên Máy Mẹ. Trong PowerShell trên Máy Con, chạy `Test-NetConnection 192.168.1.15 -Port 8443`. Thay địa chỉ ví dụ và cổng bằng giá trị trên Máy Mẹ. Nếu `TcpTestSucceeded` là `False`, kiểm tra máy chủ và kết nối LAN hoặc Tailscale. Nếu là `True` nhưng chứng chỉ không khớp, kiểm tra lại địa chỉ và gói cài vừa xuất trước khi tiếp tục.

## 5. Tùy chọn cho Máy Con — Chặn web mà không cần tải lại trang

Khi Máy Con nhận quy tắc chặn, tiện ích **OpenGuard Kids · Giờ học** tự chuyển tab trẻ đang xem sang trang thông báo. Tính năng này hoạt động trong cửa sổ thường của Chrome và Edge.

1. **Bật lọc website** trên Máy Con. Nếu chưa bật khi cài đặt, mở lại `install_child_agent.bat` → **Nâng cao → Bật lọc website (tự động)**. Kiểm tra kết nối Wi-Fi hoặc Ethernet được chọn rồi xác nhận.
2. **Cài tiện ích** trong tài khoản Windows và hồ sơ trình duyệt của trẻ. Mở `chrome://extensions` trên Chrome hoặc `edge://extensions` trên Edge. Bật **Chế độ dành cho nhà phát triển** → **Tải tiện ích đã giải nén (Load unpacked)** → chọn thư mục `C:\Program Files\OpenGuardKids\agent\study_extension`. Nếu trẻ dùng cả hai trình duyệt, cài trên từng trình duyệt.
3. **Kiểm tra kết nối** bằng cách mở một trang web trên Máy Con, sau đó bấm biểu tượng khiên OpenGuard Kids. Mục **Tiện ích trình duyệt** sẽ hiện **Đã kết nối**.
4. **Trên Máy Mẹ**, chọn hồ sơ của trẻ → **Lọc website → Quy tắc theo tên miền → Thêm quy tắc**. Nhập tên miền cần chặn, chọn **Chặn** → **Thêm vào danh sách lọc → Lưu thay đổi**. Sau bước đầu, quy tắc vẫn là bản nháp. Khi lưu xong, xem **Thiết bị → Cập nhật thiết bị** để kiểm tra phiên bản chính sách Máy Con đã nhận.

## 6. Dùng hằng ngày

- **Báo trang bị chặn nhầm** — Khi phụ huynh bấm **Duyệt** yêu cầu này trên web, tên miền (kèm tên miền con) được tự động thêm vào danh sách **Cho phép** của Lọc website và gửi tới Máy Con ngay, không cần sửa bộ lọc bằng tay. **Từ chối** thì quy tắc giữ nguyên.
- **Khóa máy** — Trong **Điều khiển từ xa**, chọn thiết bị và **Thời gian khóa** từ 15 phút đến 12 giờ. Mặc định là 1 giờ. Nếu trẻ đăng nhập lại khi lệnh còn hiệu lực, Máy Con sẽ khóa lại. Bấm **Gỡ khóa máy** để kết thúc sớm. Trẻ vẫn cần tự đăng nhập Windows.
- **Mở giới hạn tạm thời** — Máy đã chọn được bỏ qua giới hạn thời gian trong 15 phút. Bấm lại cùng nút khi nó chuyển thành **Hủy mở giới hạn tạm thời** để áp dụng lại lịch và hạn mức.
- **Tạm nghỉ** — Tạm dừng giới hạn trong 2 giờ trên mọi thiết bị của hồ sơ. Bấm **Hủy tạm nghỉ** để kết thúc sớm. Lệnh khóa máy vẫn có ưu tiên.
- **Nhật ký thông báo trên Máy Con** — Thông báo chặn, nhắc giờ, trả lời của bố mẹ và nhiệm vụ được ghi vào trang **☰ Nhật ký thông báo** của ứng dụng trẻ. Ứng dụng không còn tự bật cửa sổ hay đưa trẻ về trang chính mỗi khi có thông báo chặn; cùng một nội dung chặn chỉ hiện bong bóng Windows tối đa 5 phút một lần.
- **Nhiệm vụ** — Khi trẻ bấm **Em đã hoàn thành**, trạng thái đổi ngay từ **Chưa gửi** sang **Đã gửi · Chờ bố mẹ duyệt**.
- **Nhạc Giáng sinh** — Khi bật chế độ Giáng sinh, cạnh nút bông tuyết có nút loa để **tắt/bật tiếng** và thanh kéo **âm lượng**, cả trong launcher lẫn trang web quản lý. Launcher lưu lựa chọn vào cấu hình của launcher, trang web lưu trong trình duyệt. Tắt tiếng không chuyển nhạc sang nơi khác: trên cùng một máy vẫn chỉ một nơi phát nhạc.
- **Widgets và thành phần Windows** — Bảng Widgets, Start, Search, bàn phím cảm ứng và WebView2 của Windows không bị chặn, kể cả khi hồ sơ chỉ cho phép ứng dụng trong danh sách.

> Nếu đang dùng phiên bản cũ, hãy xuất lại gói cài từ Máy Mẹ và cập nhật Máy Con để sử dụng tính năng khóa theo thời gian và bộ đếm mới.
