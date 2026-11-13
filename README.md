# OpenGuard Kids

OpenGuard Kids giúp phụ huynh quản lý thời gian sử dụng máy tính, thiết lập quy tắc ứng dụng và website, và cùng trẻ xem báo cáo hoạt động. Bạn có thể chạy dashboard trên một máy Windows. Để thử việc áp dụng quy tắc và nhận lệnh từ xa, cần ghép đôi Windows Agent trong máy ảo.

## Yêu cầu

- Python 3.11 trở lên và `uv`.
- PowerShell và trình duyệt web.

## Tải mã nguồn

Nếu dùng Git, mở PowerShell tại thư mục bạn muốn lưu dự án rồi chạy:

```powershell
git clone https://github.com/Chymuoidiem/OpenGuardKids.git
Set-Location -LiteralPath '.\OpenGuardKids'
```

Nếu đã tải ZIP, giải nén rồi mở PowerShell ngay trong thư mục chứa `pyproject.toml` và `alembic.ini`. Chạy các lệnh dưới đây từ thư mục đó. Nếu repo để riêng tư, tài khoản GitHub của bạn cần quyền truy cập để tải mã.

## Cài dependency

```powershell
python --version
uv --version
uv sync --locked --no-install-project
```

## Chuẩn bị dữ liệu demo

Tạo khóa mã hóa một lần và nạp cấu hình vào PowerShell. Tệp `demo-master.key` được Git bỏ qua. Giữ khóa riêng tư và dùng lại với cùng `demo.sqlite3`.

```powershell
if (-not (Test-Path -LiteralPath '.\demo-master.key')) {
    if (Test-Path -LiteralPath '.\demo.sqlite3') {
        throw 'Database demo đã tồn tại. Hãy khôi phục khóa gốc hoặc dùng thư mục demo mới.'
    }
    uv run --locked --no-install-project python -c "import base64, pathlib, secrets; pathlib.Path('demo-master.key').write_bytes(base64.urlsafe_b64encode(secrets.token_bytes(32)))"
    if ($LASTEXITCODE -ne 0) { throw 'Không tạo được khóa demo.' }
}

$env:OGK_MASTER_KEY = (Get-Content -Raw -LiteralPath '.\demo-master.key').Trim()
$env:OGK_DATABASE_URL = 'sqlite:///demo.sqlite3'
$env:OGK_ORIGIN = 'https://localhost:8443'
$env:OGK_DEMO = '1'

uv run --locked --no-install-project alembic upgrade head
uv run --locked --no-install-project python -m server.seed
```

Khi seed hỏi mật khẩu, nhập ít nhất 10 ký tự. Tài khoản là **`demo.parent`**. Nếu đã tạo tài khoản demo trước đó, đăng nhập bằng mật khẩu cũ.

## Khởi động dashboard

Nếu chưa có chứng chỉ lab cho `localhost`, tạo một bộ mới:

```powershell
uv run --locked --no-install-project python -c "import trustme; ca=trustme.CA(); leaf=ca.issue_cert('localhost'); ca.cert_pem.write_to_path('lab-ca.pem'); leaf.cert_chain_pems[0].write_to_path('lab-cert.pem'); leaf.private_key_pem.write_to_path('lab.key')"
```

Giữ cửa sổ PowerShell đang mở và chạy:

```powershell
uv run --locked --no-install-project python -m server.app.serve --cert lab-cert.pem --key lab.key
```

Mở **[https://localhost:8443](https://localhost:8443/)** và đăng nhập bằng `demo.parent`. Bạn có thể chỉnh quota và lịch, xem chế độ trẻ, thử TOTP và tải báo cáo tuần. Báo cáo sử dụng sẽ ít dữ liệu cho đến khi agent ghép đôi và đồng bộ.

Nếu trình duyệt báo chứng chỉ chưa được tin cậy, hãy cấu hình trình duyệt trong môi trường lab tin CA công khai `lab-ca.pem`, hoặc dùng chứng chỉ có SAN `localhost` do CA đã được trình duyệt tin cậy cấp. Để kiểm tra backend với CA lab, mở PowerShell thứ hai trong thư mục dự án và chạy:

```powershell
curl.exe --cacert .\lab-ca.pem https://localhost:8443/openapi.json
```

Nhấn `Ctrl+C` để dừng server. Lần sau, nạp lại bốn biến môi trường ở trên và chạy lệnh khởi động với bộ chứng chỉ hiện có. Sau khi cập nhật mã, chạy lại migration trước khi khởi động.

## Kiểm thử và Windows Agent

```powershell
uv run --locked --no-install-project python -m pytest -q
```

- [API và cấu hình backend](docs/API.md)
- [Cài đặt, ghép đôi và gỡ Windows Agent trong VM](docs/WINDOWS_AGENT.md)
- [Tiến độ và các bài Windows E2E còn chờ](docs/PROGRESS.md)
- [Quyền riêng tư](docs/PRIVACY.md)
