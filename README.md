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

## Thành phần

| Thư mục | Nội dung |
|---|---|
| `server/` | FastAPI, SQLAlchemy, migration Alembic (`server/migrations`), seed demo (`server/seed`) |
| `dashboard/` | Giao diện phụ huynh và màn hình "Hôm nay em đã dùng gì" cho trẻ, server phục vụ tại `/` |
| `agent/` | Windows Service, Tray, DNS proxy, proxy HTTPS lab; `agent/requirements.txt` sinh từ `uv.lock` |
| `scripts/` | Cài/gỡ agent, cấu hình DNS lab, kiểm tra VM, đo M4 (`benchmark_m4.py`) |
| `tests/` | Pytest unit, tích hợp, bảo mật, mạng loopback |
| `docs/` | [Quyền riêng tư](docs/PRIVACY.md), [STRIDE/ASVS](docs/THREATMODEL.md), [kế hoạch kiểm thử](docs/TEST_PLAN.md), [khai báo AI](docs/AI_USAGE.md) |

Các biến môi trường được giải thích trong [`.env.example`](.env.example).

## Tài khoản demo

Seed tạo phụ huynh **`demo.parent`** với mật khẩu do bạn nhập lúc seed và hai hồ sơ trẻ giả. Repository không chứa mật khẩu demo cố định.

## Kiểm thử

```powershell
uv run --locked --no-install-project python -m pytest -q
```

Toàn bộ suite chạy trên Windows, mất khoảng 4–5 phút. Xem [kế hoạch kiểm thử](docs/TEST_PLAN.md).

## Chạy server cho máy ảo trong mạng lab

Mặc định server chỉ nghe `127.0.0.1`. Để agent trong VM kết nối, tạo chứng chỉ có SAN đúng tên máy/IP mà VM dùng, đặt `OGK_ORIGIN` khớp tên đó và chạy:

```powershell
uv run --locked --no-install-project python -c "import trustme; ca=trustme.CA(); leaf=ca.issue_cert('ogk-lab.local'); ca.cert_pem.write_to_path('lab-ca.pem'); leaf.cert_chain_pems[0].write_to_path('lab-cert.pem'); leaf.private_key_pem.write_to_path('lab.key')"
$env:OGK_ORIGIN = 'https://ogk-lab.local:8443'
uv run --locked --no-install-project python -m server.app.serve --host 0.0.0.0 --cert lab-cert.pem --key lab.key
```

Chỉ mở cổng 8443 trong mạng lab. Không đưa `lab.key` hoặc `demo-master.key` ra khỏi máy chủ.

## Windows Agent (trong VM được ủy quyền)

Tóm tắt; chi tiết và cách lấy SPKI pin ở [WINDOWS_AGENT.md](docs/WINDOWS_AGENT.md).

1. Trong guest, cài Python x64 **cho mọi người dùng** vào `Program Files` (có Tcl/Tk) và `uv`. Tạo một tài khoản **Standard User** cho trẻ.
2. Mở Windows PowerShell 5.1 **nâng quyền** trong thư mục mã nguồn, xem trước rồi cài:
   ```powershell
   .\scripts\Install-WindowsAgent.ps1
   .\scripts\Install-WindowsAgent.ps1 -Apply -Origin $origin -Pins @($pin) -ChildAccount $childAccount -CaPem $caFile -PythonExe $pythonAllUsers -UvExe $uvExe
   .\scripts\Test-WindowsAgentVm.ps1 -Stage CheckService
   ```
   Nếu cài thất bại giữa chừng, script tự gỡ service và thư mục do lần chạy đó tạo; sửa nguyên nhân rồi chạy lại.
3. **Tray:** đăng nhập console bằng tài khoản trẻ. Service tự mở Tray (biểu tượng chiếc khiên) và thông báo khởi động. Không chạy qua RDP.
4. **Ghép đôi:** trên dashboard chọn hồ sơ → tạo mã 8 ký tự (hết hạn sau 10 phút) → nhập mã trong Tray.
5. **Lọc DNS (tùy chọn, lab):** `.\scripts\Set-F2LabNetwork.ps1 -Apply -InterfaceAlias <tên card> -Upstream <IP resolver lab> [-ManageBrowserDns]`. Script sao lưu DNS gốc trước khi đổi.

## Gỡ cài đặt và khôi phục mạng

```powershell
.\scripts\Install-WindowsAgent.ps1 -Action RemoveService -Apply            # xác thực phụ huynh tại máy trẻ
.\scripts\Install-WindowsAgent.ps1 -Action RemoveService -OfflineAdminRecovery -Apply   # khi server không truy cập được
```

Gỡ cài đặt thu hồi thiết bị, dừng service, khôi phục DNS/DoH từ bản sao lưu và xóa dữ liệu cục bộ. Chỉ khôi phục DNS mà không gỡ: `.\scripts\Set-F2LabNetwork.ps1 -Action Restore -Apply`. Proxy và CA của lab HTTPS được cấu hình thủ công nên phải gỡ thủ công (đặt lại proxy trình duyệt, xóa CA theo thumbprint trong `certmgr.msc`) trước khi xác nhận ở script. Sau gỡ offline, phụ huynh thu hồi thiết bị trên dashboard khi server hoạt động lại.

## Sao lưu và khôi phục server

Sao lưu database bằng SQLite backup khi server dừng. **Không** sao lưu/khôi phục tệp nhật ký xóa (`<database>.deletions.jsonl`). Khi khôi phục: dừng server → chép database → giữ nguyên nhật ký → khởi động server. Server tự áp lại các yêu cầu xóa phát sinh sau thời điểm sao lưu ([chi tiết](docs/PRIVACY.md)).

## Xử lý sự cố

| Triệu chứng | Cách xử lý |
|---|---|
| `uv: command not found` | Cài `uv` (ví dụ `python -m pip install uv`) rồi mở lại PowerShell |
| Server báo thiếu `OGK_MASTER_KEY` | Nạp lại bốn biến môi trường ở phần "Chuẩn bị dữ liệu demo" trong cửa sổ hiện tại |
| Trình duyệt báo chứng chỉ không tin cậy | Tin CA lab `lab-ca.pem` trong profile trình duyệt lab, hoặc dùng chứng chỉ do CA đã tin cấp |
| API trả `origin` / `csrf` 403 | Mở dashboard đúng địa chỉ trong `OGK_ORIGIN` (cả tên máy và cổng) |
| Server từ chối khởi động vì nhật ký xóa hỏng | Không xóa tệp; khôi phục bản đúng của nhật ký rồi khởi động lại |
| Tray không hiện | Đăng nhập console bằng đúng tài khoản trẻ đã cài; kiểm tra `Get-Service OpenGuardKids`; xem `C:\ProgramData\OpenGuardKids\agent.log` bằng Administrator |
| Agent không kết nối | Kiểm tra pin SPKI, `ca.pem`, hostname trong `OGK_ORIGIN`, tường lửa cổng 8443 |
| Mất mạng sau thử DNS | `Set-F2LabNetwork.ps1 -Action Restore -Apply` hoặc gỡ cài đặt; dừng service khiến DNS loopback ngừng trả lời |

## Trạng thái

Windows E2E **chưa thực hiện** (thiếu VM). Chưa đo thời gian cài trên máy sạch, nên chưa khẳng định đạt mục tiêu 15 phút. [Tiến độ](docs/PROGRESS.md) · [danh sách bài Windows còn chờ](docs/WINDOWS_E2E_CHECKLIST.md) · [API](docs/API.md)
