# OpenGuard Kids

OpenGuard Kids giúp phụ huynh đặt hạn mức và lịch dùng máy, quản lý ứng dụng và website, rồi cùng trẻ xem báo cáo hoạt động. Bạn có thể mở dashboard demo trên Windows. Để thử áp dụng quy tắc và gửi lệnh từ xa, hãy ghép đôi Windows Agent trong máy ảo lab.

Phụ huynh có thể chọn **Chặt chẽ**, **Cân bằng** hoặc **Nới lỏng** khi tạo hồ sơ và đổi mức sau đó. Dashboard hiển thị thời gian còn lại theo giờ:phút, trạng thái các danh mục web và báo cáo theo tuần có thể tải dưới dạng CSV. Bộ lọc áp dụng theo tên miền đã phân loại hoặc do phụ huynh gán nhóm. Danh mục tích hợp dùng tên miền mô phỏng cho các nhóm nội dung người lớn, cờ bạc và bạo lực.

## Yêu cầu

- Windows 10 hoặc 11, Python 3.11 trở lên, PowerShell và trình duyệt web.
- `uv` để đồng bộ thư viện. Trình khởi chạy có thể cài `uv` qua pip nếu máy chưa có.

## Tải mã nguồn

Nếu dùng Git, mở PowerShell tại thư mục bạn muốn lưu dự án rồi chạy:

```powershell
git clone https://github.com/Chymuoidiem/OpenGuardKids.git
Set-Location -LiteralPath '.\OpenGuardKids'
```

Nếu đã tải ZIP, giải nén và mở thư mục chứa `pyproject.toml` và `alembic.ini`. Chạy các lệnh bên dưới từ thư mục này.

## Chạy nhanh trên Windows

| Tệp | Chức năng |
|---|---|
| [`run_app.bat`](run_app.bat) | Nhấp đúp để chạy `run_app.ps1` và mở dashboard. |
| [`run_app.ps1`](run_app.ps1) | Đồng bộ thư viện, chuẩn bị khóa và chứng chỉ HTTPS lab, cập nhật SQLite, tạo dữ liệu demo và chạy server (hỗ trợ tham số LAN). |
| [`run_lan_server.bat`](run_lan_server.bat) | Nhấp đúp trên máy chủ để chọn IP LAN/VM, tạo chứng chỉ đa SAN (`lan-*.pem`), xuất sẵn gói cài máy trẻ và chạy server HTTPS cho máy khác trong LAN/VM. |
| [`install_child_agent.bat`](install_child_agent.bat) | Nhấp đúp trên máy trẻ để mở [`install_child_agent.py`](install_child_agent.py) cài đặt Agent, kiểm tra kết nối hoặc xuất gói cài sạch. |
| [`run_python_test.bat`](run_python_test.bat) | Nhấp đúp để mở menu Python. Ưu tiên trình thông dịch trong `.venv`. |
| [`run_openguardkids.py`](run_openguardkids.py) | Menu để mở dashboard, chạy pytest hoặc chạy test rồi mở dashboard. |

1. Nhấp đúp **`run_app.bat`**. Nếu trình duyệt mở trước khi server sẵn sàng, đợi dòng báo server khởi động rồi tải lại [https://localhost:8443](https://localhost:8443/).
2. Đăng nhập bằng **`demo.parent`**. Với cơ sở dữ liệu mới, dùng mật khẩu mẫu in trong cửa sổ khởi chạy. Nếu hồ sơ demo đã có, dùng mật khẩu đã đặt cho cơ sở dữ liệu đó. Mật khẩu mẫu chỉ dùng cho demo cục bộ.
3. Nhấn **Ctrl+C** trong cửa sổ chạy server để dừng.

`run_app.ps1` sẽ dừng tiến trình Python đang nghe trên cổng `8443`. Nếu bạn đang dùng cổng này cho ứng dụng Python khác, hãy kiểm tra tiến trình trước khi chạy launcher.

## Chạy thủ công trong PowerShell

### Cài thư viện

```powershell
python --version
uv --version
uv sync --locked --no-install-project
```

### Chuẩn bị dữ liệu demo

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

Nếu chưa đặt biến `OGK_DEMO_PASSWORD`, seed sẽ hỏi mật khẩu. Nhập từ 10 đến 128 ký tự. Với SQLite mới, seed tạo tài khoản **`demo.parent`** và hai hồ sơ trẻ giả. Nếu tài khoản đã tồn tại, dùng mật khẩu hiện tại.

### Khởi động dashboard

Nếu chưa có chứng chỉ lab cho `localhost`, tạo một bộ mới:

```powershell
uv run --locked --no-install-project python -c "import trustme; ca=trustme.CA(); leaf=ca.issue_cert('localhost'); ca.cert_pem.write_to_path('lab-ca.pem'); leaf.cert_chain_pems[0].write_to_path('lab-cert.pem'); leaf.private_key_pem.write_to_path('lab.key')"
```

Giữ cửa sổ PowerShell đang mở và chạy:

```powershell
uv run --locked --no-install-project python -m server.app.serve --cert lab-cert.pem --key lab.key
```

Mở **[https://localhost:8443](https://localhost:8443/)** và đăng nhập bằng `demo.parent`. Bạn có thể chỉnh hạn mức và lịch, chuyển sang chế độ xem của trẻ, thử TOTP và tải báo cáo tuần. Báo cáo bắt đầu có dữ liệu sử dụng sau khi Agent ghép đôi và đồng bộ hoạt động.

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

## Kiểm thử

Mở **`run_python_test.bat`** rồi chọn **2** để chạy toàn bộ `pytest -v`. Lựa chọn **3** chạy test rồi mở dashboard kể cả khi test thất bại. Xem dòng tổng kết của pytest để biết kết quả.

Có thể chạy toàn bộ bộ kiểm thử từ PowerShell.

```powershell
uv run --locked --no-install-project python -m pytest -q
```

Lệnh sau chạy riêng ca thu mẫu M4 sau khi sửa lỗi chọn cổng UDP/TCP.

```powershell
uv run --locked --no-install-project python -m pytest -q tests/test_task6.py::test_m4_collectors_record_raw_samples
```

Lần kiểm tra đầy đủ gần nhất trên Windows đạt **176 ca** trong khoảng 5 phút 47 giây. [Tiến độ](docs/PROGRESS.md#sửa-cổng-dns-thử-nghiệm-của-m4-2026-11-23) · [Kế hoạch kiểm thử](docs/TEST_PLAN.md)

## Chạy server cho máy ảo hoặc máy trẻ trong mạng LAN/lab

Mặc định `run_app.bat` chỉ nghe `127.0.0.1` (`https://localhost:8443`). Để máy trẻ hoặc VM kết nối từ máy khác:

- **Cách nhanh:** nhấp đúp **[`run_lan_server.bat`](run_lan_server.bat)** (hoặc chạy `run_lan_server.py`) trên máy chủ, chọn IP LAN/VM hiển thị sẵn (ví dụ `192.168.x.x` hoặc tên `ogk-lab.local`). Chương trình tự tạo/kiểm tra chứng chỉ đa SAN (`lan-ca.pem`, `lan-cert.pem`, `lan.key`), tự cập nhật thư mục gói cài sạch `OpenGuardKids-ChildInstaller` với sẵn `origin`, `SPKI pin` và `lab-ca.pem`, rồi khởi động server trên IPv4 hoặc IPv6 theo địa chỉ đã chọn và mở dashboard đúng địa chỉ đó.
- **Tài khoản LAN.** Chế độ LAN dùng `lan.sqlite3` và `lan-master.key` riêng. Lần đầu chạy, cửa sổ in mật khẩu mới cho `demo.parent`. Lưu mật khẩu đó để đăng nhập các lần sau. Có thể đặt `OGK_DEMO_PASSWORD` với mật khẩu riêng trước lần chạy đầu tiên.
- **Cách thủ công:** tạo chứng chỉ có SAN đúng tên máy/IP mà VM/máy trẻ dùng, chạy migration/seed với `OGK_ORIGIN='https://localhost:8443'`, sau đó đổi `OGK_ORIGIN` khớp tên LAN và chạy:

```powershell
uv run --locked --no-install-project python -c "import trustme; ca=trustme.CA(); leaf=ca.issue_cert('localhost', '127.0.0.1', 'ogk-lab.local'); ca.cert_pem.write_to_path('lab-ca.pem'); leaf.cert_chain_pems[0].write_to_path('lab-cert.pem'); leaf.private_key_pem.write_to_path('lab.key')"
$env:OGK_ORIGIN = 'https://ogk-lab.local:8443'
uv run --locked --no-install-project python -m server.app.serve --host 0.0.0.0 --cert lab-cert.pem --key lab.key
```

Chỉ mở cổng 8443 trong mạng LAN/lab (trình khởi chạy **không** tự sửa Windows Firewall). Không đưa `lab.key`, `lan.key`, `demo-master.key` hoặc `lan-master.key` ra khỏi máy chủ.

## Windows Agent (trong VM được ủy quyền)

Tóm tắt; chi tiết và cách lấy SPKI pin ở [WINDOWS_AGENT.md](docs/WINDOWS_AGENT.md).

1. Trong guest, cài Python x64 **cho mọi người dùng** vào `Program Files` (có Tcl/Tk) và `uv`. Tạo một tài khoản **Standard User** cho trẻ.
2. **Cách nhanh (khuyên dùng):** trên máy chủ có thể chạy `install_child_agent.bat export-bundle --dest <thư_mục_đích> --origin https://ogk-lab.local:8443 --cert lab-cert.pem --ca lab-ca.pem` (hoặc mở `install_child_agent.bat` rồi bấm **Tạo gói cài đặt sạch cho máy trẻ**) để đóng gói chỉ các tệp Agent và chứng chỉ công khai (không có khóa bí mật). Chép thư mục đó sang máy trẻ, nhấp đúp **`install_child_agent.bat`** (hoặc chạy với quyền Administrator) để tự nhận diện Python, `uv`, SPKI pin, kiểm tra kết nối tới server và bấm **Cài đặt Agent lên máy trẻ**.
   Hoặc mở Windows PowerShell 5.1 **nâng quyền** trong thư mục mã nguồn, xem trước rồi cài thủ công:
   ```powershell
   .\scripts\Install-WindowsAgent.ps1
   .\scripts\Install-WindowsAgent.ps1 -Apply -Origin $origin -Pins @($pin) -ChildAccount $childAccount -CaPem $caFile -PythonExe $pythonAllUsers -UvExe $uvExe
   .\scripts\Test-WindowsAgentVm.ps1 -Stage CheckService
   ```
   Nếu cài thất bại giữa chừng, script tự gỡ service và thư mục do lần chạy đó tạo; sửa nguyên nhân rồi chạy lại.
3. **Tray:** đăng nhập console bằng tài khoản trẻ. Service tự mở Tray (biểu tượng chiếc khiên) và thông báo khởi động rồi mới chạy agent. Khi Tray không thể hiển thị hoặc mất tín hiệu, Service dừng. Khởi động lại bằng quyền quản trị sau khi đã khắc phục vấn đề hiển thị. Dùng console thay cho RDP.
4. **Ghép đôi:** trên dashboard chọn hồ sơ → tạo mã 8 ký tự (hết hạn sau 10 phút) → nhập mã trong Tray.
5. **Lọc website:** tick **Bật lọc website** khi cài (hoặc `install_child_agent.bat web-filter --enable --apply` sau khi cài). Service tự đổi DNS của card mạng chính sang Agent khi trẻ đăng nhập và khôi phục khi dừng ([chi tiết](docs/F2_FILTERING.md#lọc-website-tự-động-trên-máy-con)). Cách thủ công cho lab: giữ Tray hoạt động trong console của trẻ, chạy `.\scripts\Set-F2LabNetwork.ps1 -Apply -InterfaceAlias <tên card> -Upstream <IP resolver lab> [-ManageBrowserDns]` bằng quyền quản trị. Script sao lưu DNS gốc trước khi đổi. Service dùng bản sao lưu này để khôi phục DNS nếu Tray không còn hoạt động.

### Giờ học riêng cho website trên Windows

1. Dùng bản Windows Agent có tiện ích **OpenGuard Kids · Giờ học** và cài Chrome hoặc Edge cho mọi người dùng trong `Program Files`.
2. Trong hồ sơ trình duyệt của trẻ, mở `chrome://extensions` hoặc `edge://extensions`. Bật **Chế độ nhà phát triển**, chọn **Tải tiện ích đã giải nén** và chọn thư mục `C:\Program Files\OpenGuardKids\agent\study_extension`. Với bản mã nguồn, thư mục là `agent/study_extension`.
3. Trong dashboard phụ huynh, vào **Ứng dụng → Hạn mức học tập và trò chơi**, bật **Học tập dùng hạn mức riêng**, nhập số phút và lưu. Để thêm một trang HTTPS vào nhóm Học tập, dùng quy tắc **Lọc theo danh mục** trong **Lọc web**.

Máy tính giờ học riêng khi ứng dụng học đã duyệt là cửa sổ đang sử dụng hoặc tab học trong Chrome/Edge là tab đang xem ở tiền cảnh. Khi chuyển sang nội dung khác, máy dùng hạn mức chung. Khi tab học nằm nền, cửa sổ học thu nhỏ hoặc tiện ích không xác nhận được tab, hoạt động đang ở tiền cảnh dùng hạn mức chung. Trình duyệt ẩn danh cũng dùng hạn mức chung. Tiện ích chỉ truyền tên miền tạm thời đến Agent trên cùng máy. Quy tắc theo tên miền, khung giờ và số dư học riêng vẫn áp dụng.

## Gỡ cài đặt và khôi phục mạng

```powershell
.\scripts\Install-WindowsAgent.ps1 -Action RemoveService -Apply            # xác thực phụ huynh tại máy trẻ
.\scripts\Install-WindowsAgent.ps1 -Action RemoveService -OfflineAdminRecovery -Apply   # khi server không truy cập được
```

Gỡ cài đặt thu hồi thiết bị, dừng service, khôi phục DNS/DoH từ bản sao lưu và xóa dữ liệu cục bộ. Nếu đã thêm tiện ích học tập, gỡ tiện ích trong trang quản lý tiện ích của Chrome hoặc Edge. Chỉ khôi phục DNS mà không gỡ: `.\scripts\Set-F2LabNetwork.ps1 -Action Restore -Apply`. Proxy và CA của lab HTTPS được cấu hình thủ công nên phải gỡ thủ công (đặt lại proxy trình duyệt, xóa CA theo thumbprint trong `certmgr.msc`) trước khi xác nhận ở script. Sau gỡ offline, phụ huynh thu hồi thiết bị trên dashboard khi server hoạt động lại.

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
