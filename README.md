# OpenGuard Kids

Bạn cần **một tài khoản phụ huynh** trên Máy Mẹ và **một hồ sơ cho mỗi trẻ**. Trẻ dùng tài khoản Windows của mình trên Máy Con, không cần tài khoản OpenGuard Kids riêng.

## 1. Chuẩn bị hai máy

- **Cả hai máy** dùng Windows 10/11 64-bit, có Internet khi cài đặt. Cài [Python 3.11 trở lên bản 64-bit](https://www.python.org/downloads/windows/), chọn **Add python.exe to PATH** và giữ **pip**, **Tcl/Tk**. Riêng Máy Con, chọn **Install for all users** để cài vào `C:\Program Files\`.
- Mở PowerShell trên từng máy và chạy `python -m pip install uv`.
- **Máy Con** cần một tài khoản quản trị để cài đặt và một tài khoản **Standard User** cho trẻ. Nếu chưa có, vào **Settings → Accounts → Other users → Add account** để tạo.

<a id="2-kết-nối-tailscale"></a>
<a id="3-bật-máy-chủ-trong-openguard-kids"></a>

## 2. Bật Máy Mẹ

Tải và giải nén [OpenGuard Kids](https://github.com/Chymuoidiem/OpenGuardKids/archive/refs/heads/main.zip) trên Máy Mẹ. Mở `run_app.bat` → **Máy Mẹ — LAN / VM** → **Kết nối & Mạng**.

| Hai máy đang ở đâu? | Cách kết nối |
|---|---|
| Cùng Wi-Fi hoặc mạng LAN | Chọn địa chỉ IP của Wi-Fi hoặc Ethernet đang dùng trên Máy Mẹ. Không cần cài Tailscale. |
| Khác mạng | Cài [Tailscale](https://tailscale.com/download/windows) trên cả hai máy, đăng nhập vào cùng mạng Tailscale và giữ kết nối. Trên Máy Mẹ, bấm **Dùng IP Tailscale**. |

Bấm **Bật Máy Mẹ LAN** và giữ cửa sổ này mở. Nếu trang quản lý chưa tự mở, bấm **Mở bảng điều khiển web**. Nếu trình duyệt cảnh báo bảo mật, [xác minh và cài chứng chỉ của Máy Mẹ](docs/TAILSCALE.md#tin-cậy-chứng-chỉ-trên-windows) trước khi đăng nhập.

> Giữ Máy Mẹ hoạt động khi trẻ dùng máy. Nếu chưa cấp thời gian dùng ngoại tuyến, phiên Windows của trẻ có thể bị khóa sau khoảng 20 giây mất kết nối.

## 3. Tạo tài khoản phụ huynh và hồ sơ trẻ

1. Trên **Máy Mẹ**, mở thư mục chứa `run_app.bat`. Bấm vào thanh địa chỉ của thư mục, gõ `powershell` rồi nhấn **Enter**.
2. Mở mục bên dưới, sao chép toàn bộ lệnh vào PowerShell và nhấn **Enter**. Chỉ cần làm một lần cho mỗi tài khoản.

<details>
<summary><strong>Lệnh tạo tài khoản phụ huynh trên Máy Mẹ</strong></summary>

```powershell
.\.venv\Scripts\python.exe -c @'
import base64
from getpass import getpass
from fastapi.testclient import TestClient
from server.app.config import Settings
from server.app.main import create_app
from start_openguardkids import parent_database_path

db = parent_database_path(lan=True)
if not db:
    raise SystemExit('Hãy bật Máy Mẹ LAN trước.')
key = base64.urlsafe_b64decode(db.with_name('lan-master.key').read_bytes().strip())
cfg = Settings('sqlite:///' + db.as_posix(), key, allow_registration=True)
login = input('Tên đăng nhập: ').strip()
password = getpass('Mật khẩu: ')
if password != getpass('Nhập lại mật khẩu: '):
    raise SystemExit('Hai mật khẩu chưa khớp. Hãy thử lại.')
client = TestClient(create_app(cfg), base_url=cfg.origin)
csrf = client.get('/api/v1/auth/csrf').json()['csrf_token']
result = client.post('/api/v1/auth/register', json=dict(login=login, password=password),
                     headers={'Origin': cfg.origin, 'X-CSRF-Token': csrf})
print('Đã tạo tài khoản. Hãy đăng nhập trên web.' if result.status_code == 201 else result.json()['message_vi'])
'@
```

</details>

3. Nhập tên đăng nhập từ 3 đến 120 ký tự, ví dụ `me.an`. Nhập mật khẩu từ 10 đến 128 ký tự rồi nhập lại. Khi gõ mật khẩu, màn hình sẽ không hiện ký tự.
4. Khi thấy **Đã tạo tài khoản**, quay lại trang quản lý, nhập tên đăng nhập và mật khẩu vừa tạo rồi bấm **Đăng nhập**.
5. Vào **Hồ sơ & Quy tắc → Thêm hồ sơ trẻ**. Nhập biệt danh của con, chọn mức kiểm soát rồi bấm **Tạo hồ sơ**.

## 4. Cài Máy Con và ghép đôi

1. **Máy Mẹ** — Chỉ chép thư mục `OpenGuardKids-ChildInstaller` nằm cạnh `run_app.bat` sang Máy Con.
2. **Máy Con** — Mở `install_child_agent.bat`, chọn tài khoản Windows của trẻ và bấm **Kiểm tra kết nối**. Khi kết nối thành công, bấm **Cài đặt lên máy trẻ** và xác nhận quyền quản trị. Sau đó đăng nhập Windows bằng tài khoản của trẻ.
3. **Máy Mẹ** — Kiểm tra biệt danh tại **Hồ sơ đang xem**. Vào **Thiết bị → Ghép đôi thiết bị**, đọc chính sách quyền riêng tư, đánh dấu đồng ý rồi bấm **Tạo mã ghép đôi**.
4. **Máy Con** — Bấm biểu tượng khiên OpenGuard Kids cạnh đồng hồ Windows hoặc trong menu **^**. Chọn **Ghép đôi với phụ huynh**, nhập **mã 8 ký tự** trong **10 phút** rồi bấm **OK**. Nếu mã hết hạn, tạo mã mới trên Máy Mẹ.
5. **Máy Mẹ** — Vào **Thiết bị → Cập nhật thiết bị**. Khi Máy Con hiện **Trực tuyến** dưới đúng hồ sơ, bạn đã ghép đôi thành công.

## 5. Tùy chọn cho Máy Con — Chặn web mà không cần tải lại trang

Khi Máy Con nhận quy tắc chặn, tiện ích **OpenGuard Kids · Giờ học** tự chuyển tab trẻ đang xem sang trang thông báo. Tính năng này hoạt động trong cửa sổ thường của Chrome và Edge.

1. **Bật lọc website** trên Máy Con. Nếu chưa bật khi cài đặt, mở lại `install_child_agent.bat` → **Nâng cao → Bật lọc website (tự động)**. Kiểm tra kết nối Wi-Fi hoặc Ethernet được chọn rồi xác nhận.
2. **Cài tiện ích** trong tài khoản Windows và hồ sơ trình duyệt của trẻ. Mở `chrome://extensions` trên Chrome hoặc `edge://extensions` trên Edge. Bật **Chế độ dành cho nhà phát triển** → **Tải tiện ích đã giải nén (Load unpacked)** → chọn thư mục `C:\Program Files\OpenGuardKids\agent\study_extension`. Nếu trẻ dùng cả hai trình duyệt, cài trên từng trình duyệt.
3. **Kiểm tra kết nối** bằng cách mở một trang web trên Máy Con, sau đó bấm biểu tượng khiên OpenGuard Kids. Mục **Tiện ích trình duyệt** sẽ hiện **Đã kết nối**.
4. **Trên Máy Mẹ**, chọn hồ sơ của trẻ → **Lọc website → Quy tắc theo tên miền → Thêm quy tắc**. Nhập tên miền cần chặn, chọn **Chặn** → **Thêm vào bản nháp → Lưu bộ lọc**.
