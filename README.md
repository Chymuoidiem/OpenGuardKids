# OpenGuard Kids

Dùng **Máy Mẹ** (máy của phụ huynh) để đặt giờ sử dụng, quản lý ứng dụng và lọc website trên **Máy Con** (máy của trẻ).

- **Xem thử trên một máy** — Chỉ làm mục 1.
- **Dùng hai máy** — Làm các mục 1–4, bỏ qua phần chạy thử.

## 1. Cài đặt và chạy thử

Cần **Windows 10/11 64-bit**, Internet khi cài đặt và **Python 3.11 trở lên**.

1. Cài [Python](https://www.python.org/downloads/windows/) trên mỗi máy. Nên chọn **Python 3.13 → Windows installer (64-bit)**. Tích **Add python.exe to PATH**, giữ **pip** và **Tcl/Tk**.
   - Riêng **Máy Con**, chọn **Customize installation → Next → Install Python for all users** để cài vào `C:\Program Files\`.
2. Trên **Máy Mẹ**, [tải OpenGuardKids.zip](https://github.com/Chymuoidiem/OpenGuardKids/releases/latest/download/OpenGuardKids.zip) rồi chọn **Extract All** (Giải nén tất cả).
3. Trong thư mục đã giải nén, nhấp đúp `run_app.bat`. Đợi cài xong thư viện và giữ cửa sổ **Trung tâm điều khiển** mở.

### Chạy thử trên một máy

1. Chọn **Chạy đơn máy (Localhost) → Khởi chạy & Mở Web**. Địa chỉ mặc định là `https://localhost:8443`.
2. Nếu trình duyệt cảnh báo, [xác minh chứng chỉ đơn máy](docs/TAILSCALE.md#tin-cậy-chứng-chỉ-trên-windows) từ `data/lab-ca.pem` trước khi đăng nhập.
3. Lần đầu, đăng nhập bằng `demo.parent` và mật khẩu `DemoPassword123!`. Mở danh sách **Hồ sơ đang xem** để kiểm tra. Bạn sẽ thấy hai hồ sơ mẫu **Sao Mai** và **Mây**.

Nếu chuyển sang hai máy, bấm **Dừng Server** trước. Hai chế độ lưu tài khoản riêng.

<a id="2-kết-nối-tailscale"></a>
<a id="3-bật-máy-chủ-trong-openguard-kids"></a>

## 2. Bật Máy Mẹ

Trong **Trung tâm điều khiển**, chọn **Máy Mẹ — LAN / VM → Kết nối & Mạng**.

| Kết nối | Cách chọn địa chỉ Máy Mẹ |
| --- | --- |
| Cùng Wi-Fi hoặc mạng LAN | Chọn IP của Wi-Fi hoặc Ethernet đang dùng trên Máy Mẹ. |
| Khác mạng | Cài [Tailscale](https://tailscale.com/download/windows) trên cả hai máy, kết nối vào cùng mạng Tailscale rồi bấm **Dùng IP Tailscale**. |

Kiểm tra tùy chọn **Tự xuất thư mục Máy Con khi chạy LAN** đã bật, rồi bấm **Bật Máy Mẹ LAN**. Nếu trang quản lý chưa mở, bấm **Mở bảng điều khiển web**.

> Nếu trình duyệt cảnh báo, hãy [xác minh chứng chỉ LAN](docs/TAILSCALE.md#tin-cậy-chứng-chỉ-trên-windows) từ `data/OpenGuardKids-CA.cer` trên Máy Mẹ. Chỉ đăng nhập khi hết cảnh báo.

## 3. Tạo tài khoản và hồ sơ trên Máy Mẹ

1. Trong **Trung tâm điều khiển**, chọn **Tài khoản phụ huynh → Tạo tài khoản phụ huynh → Server LAN / VM**. Nhập tên đăng nhập (ví dụ `me.an`), nhập mật khẩu 10–128 ký tự hai lần rồi bấm **Xác nhận**.
2. Trên **trang web quản lý**, đăng nhập bằng tài khoản vừa tạo. Vào **Hồ sơ & Quy tắc**.
3. Trong mục **Thêm hồ sơ trẻ**, nhập biệt danh, chọn mức kiểm soát rồi bấm **Tạo hồ sơ**.

## 4. Cài Máy Con và ghép đôi

Trên Máy Con, bạn cần quyền quản trị để cài đặt và một tài khoản Windows **Standard User** cho trẻ.

1. **Máy Mẹ** — Chỉ chép thư mục `OpenGuardKids-ChildInstaller` trong thư mục `OpenGuardkids` đã tải về ở đầu sang Máy Con hoặc có thể bấm **Xuất gói Máy Con (.zip)** để lấy gói zip trong thư mục `OpenGuardkids` gửi cho máy con.
2. **Máy Con** — Mở `install_child_agent.bat`. Bấm **Mở quyền Admin** rồi **Cài uv** nếu các nút này xuất hiện.
3. **Máy Con** — Chọn tài khoản Windows (Standard User) của trẻ → **Kiểm tra kết nối**. Khi thấy **Kết nối thành công**, bấm **Cài đặt lên máy trẻ** và xác nhận. Cài xong, đăng nhập trực tiếp vào Windows bằng tài khoản của trẻ.
4. **Máy Mẹ** — Trên web, kiểm tra tên trẻ ở **Hồ sơ đang xem**. Vào **Thiết bị → Ghép đôi thiết bị**, đọc [chính sách quyền riêng tư](docs/PRIVACY.md), đánh dấu đồng ý rồi bấm **Tạo mã ghép đôi**.
5. **Máy Con** — Bấm biểu tượng khiên cạnh đồng hồ Windows (có thể nằm trong menu `^`) → **Ghép đôi với phụ huynh**. Nhập mã **8 ký tự** trong **10 phút** rồi bấm **OK**.
6. **Máy Mẹ** — Bấm **Thiết bị → Cập nhật thiết bị**. Nếu Máy Con hiện **Trực tuyến** dưới đúng hồ sơ, bạn đã ghép đôi thành công.

**Lần sau**, mở lại `run_app.bat` trên Máy Mẹ và làm mục 2 để tiếp tục quản lý.

<details>
<summary>Nếu gặp lỗi</summary>

- **Cửa sổ không mở** — Kiểm tra Python 64-bit và [Microsoft Edge WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/#download-section). Nếu báo thiếu `uv`, mở PowerShell, chạy `python -m pip install uv` rồi mở lại `run_app.bat`.
- **Chưa có tài khoản Windows cho trẻ** — Trên Máy Con, vào **Settings → Accounts → Other users → Add account**. Tạo tài khoản loại **Standard User** rồi mở lại bộ cài.
- **Thiếu thư mục cài Máy Con** — Bật tùy chọn tự xuất ở mục 2 rồi khởi động lại Máy Mẹ LAN.
- **Máy Con không kết nối** — [Kiểm tra mạng](docs/TAILSCALE.md#kiểm-tra-kết-nối) và đối chiếu IP, cổng với Máy Mẹ. Nếu vừa đổi IP hoặc cổng trước khi cài, hãy chép lại gói mới xuất.
- **Mã hết hạn** — Tạo mã mới trên Máy Mẹ.

</details>
