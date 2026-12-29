# Đo bổ sung trên Windows 11 ngày 29/12/2026

Bản đối chứng `4af93f2` và bản sửa `bc6cc59` chạy trên Windows 11 Home, build 26300, Python 3.14.3. Máy chủ FastAPI dùng SQLite tạm và dữ liệu giả. Agent xác minh TLS bằng CA của từng lượt và ghim SPKI. Các phép đo dùng địa chỉ loopback, không đổi DNS, chứng chỉ hệ thống, tường lửa hay dịch vụ của máy thật. Xem riêng [bằng chứng Hyper-V](../../vm/README.md) về bản đã cài đặt.

## Kiểm thử tự động

Bộ kiểm thử trên Windows 11, Python 3.14.3, đạt **417/417 ca trong 357,60 giây** theo JUnit, không bỏ qua ca nào. [Kết quả từng ca](pytest.csv) chỉ giữ tên, thời lượng và trạng thái. Khi xuất JUnit mặc định, pytest cảnh báo về thuộc tính tùy chỉnh của 60 ca tên miền. Lượt chạy riêng với tham số `-o junit_family=legacy` đạt 86/86 ca và lưu được [60 kết quả tên miền](domains.csv).

Các lượt ban đầu không dùng để kết luận. Khi thiếu môi trường .venv tại thư mục gốc, hai ca khởi động lỗi. Một lượt dừng trong Tk. Sau khi cài theo uv.lock, sandbox vẫn từ chối mở named pipe và không trả trạng thái khóa phiên (415/417). Lượt trên chạy với quyền của tài khoản Windows hiện tại, không thay điều kiện kiểm tra.

## Chính sách và lệnh khẩn

Đo từ khi gửi PUT hoặc POST đến khi API phụ huynh trả về phiên bản đã áp dụng hoặc trạng thái `applied`. Tín hiệu thay đổi đi qua WSS. Đọc trạng thái cách nhau 300 ms, bắt đầu hai mẫu liên tiếp cách nhau ít nhất 2,1 giây. Mỗi loại dùng một máy chủ mới. Lượt mở giới hạn trước sửa chờ 1 giây sau khi sẵn sàng, các lượt khác chờ 4 giây để tránh tính hai lần ghi lúc chuẩn bị vào 30 mẫu. Không thay đổi hạn mức API, không bỏ mẫu. Dùng phân vị theo hạng làm tròn lên trong `scripts/benchmark_m4.py`.

| Phép đo | Trước sửa, đạt ngưỡng | Max trước (ms) | Sau sửa, đạt ngưỡng | p50 sau (ms) | p95 sau (ms) | Max sau (ms) |
|---|---:|---:|---:|---:|---:|---:|
| Mở giới hạn, 5 s | [28/30](before/unlock.csv) | 16.105,2 | [30/30](after/unlock.csv) | 656,1 | 709,2 | 716,2 |
| Cộng 15 phút, 5 s | [28/30](before/add_15_minutes.csv) | 16.192,1 | [30/30](after/add_15_minutes.csv) | 637,2 | 713,4 | 953,2 |
| Lưu chính sách, 60 s | [30/30](before/policy.csv) | 16.082,2 | [30/30](after/policy.csv) | 635,8 | 687,8 | 716,0 |

Các mẫu 19–23 trước sửa cho thấy truy vấn báo cáo `transparency` gặp HTTP 429 và thời gian chờ tăng dần. Cột lỗi ghi các phản hồi nhận được khi đang chờ từng mẫu. `check=404` là phản hồi bình thường khi thiết bị không có yêu cầu xóa. Sau sửa, 90 mẫu đều nhận xác nhận và không thấy 429 trong các khoảng đo. Khóa phiên Windows vẫn dùng [30 lần đo trên VM](../../vm/2026-12-28/LOCK/). Phép đo cục bộ không gọi khóa máy.

## CPU, RAM và DNS

Tiến trình riêng chạy vòng lặp agent, DPAPI, kho sự kiện, DNS proxy và nhịp khay thử. Máy chủ, bộ phát truy vấn và DNS trả lời bằng địa chỉ tài liệu nằm ngoài tiến trình đo. Mỗi giây lấy một mẫu trong 30 giây ở mỗi trạng thái. Mức 100% là một CPU logic. RSS bao gồm các thư viện Python của bộ đo. Không so trực tiếp với dung lượng riêng của dịch vụ trong VM.

| Trạng thái | CPU p50 | CPU p95 | RSS (MiB) |
|---|---:|---:|---:|
| [Rảnh](perf/process-idle.csv) | 3,1% | 7,8% | 122,21–122,27 |
| [30 truy vấn mỗi giây](perf/process-load.csv) | 21,9% | 28,1% | 122,60–123,05 |

| DNS qua UDP | Mẫu NOERROR | p50 (ms) | p95 (ms) |
|---|---:|---:|---:|
| [Hỏi thẳng bộ phân giải lab](perf/dns-direct.csv) | 30/30 | 1,046 | 1,484 |
| [Qua agent, cache lạnh](perf/dns-cold.csv) | 30/30 | 9,304 | 10,806 |
| [Qua agent, cache ấm](perf/dns-warm.csv) | 30/30 | 8,103 | 14,858 |
| [Khi có tải](perf/dns-load.csv) | 900/900 | 7,795 | 11,404 |

## Các ca chức năng

- **NT4, D114.** Agent gửi báo chặn nhầm. Sau khi duyệt rồi chặn lại, DNS trả NXDOMAIN. Khay trả đúng phiên bản và lý do mới. [Chrome hiển thị trang chặn](D114.png) từ HTML và JavaScript của tiện ích, truyền tên miền và lý do lấy từ phản hồi khay. Không cài tiện ích vào hồ sơ người dùng và không thay tab thật.
- **F1, F3.** Trẻ nộp nhiệm vụ qua hàng đợi của agent. Duyệt hai lần, tổng thưởng trên máy chủ và agent là 900 giây. Trong ca này máy chủ nhận một sự kiện mỗi loại `unlock_request`, `override_granted` và `blocked_domain`, bảy trường mỗi bản ghi. Kiểm tra thêm thao tác đồng bộ lặp, khởi tạo lại agent và mất khay trong `test_request_events.py`.
- **Ngoại tuyến.** [Hai bộ đếm](perf/offline.csv) dùng hai mã thiết bị đã ghép, hai kho DPAPI, 32 giây hoạt động giả lập theo thời gian thực, 10 bước/giây. Máy chủ cấp mỗi bên 30 giây. Hai bên báo hết ở 30,0008 và 30,0005 giây. Khi quyết toán, quỹ chung 180 giây còn 120 giây, không còn phần giữ chỗ. Đây là hai thiết bị logic trên một máy.
- **F2.** `test_lab_https_connect_tls_and_privacy` dùng CONNECT và TLS thật ở hai phía với tên miền lab. Đường dẫn cho phép trả 200, đường dẫn chặn trả 403. Máy chủ đích chỉ nhận đường dẫn được phép, không có chuỗi truy vấn, cookie hay thông tin xác thực.
- **F4.** Hàm PowerShell dọn đúng thư mục tạm ngay lần gọi đầu dù tệp `_rust.pyd` bị giữ thêm 1,2 giây. Không chạy gỡ dịch vụ trên máy sử dụng hàng ngày. [Phép thử Z8](../../vm/2026-12-29/manifest.md) vẫn là kết quả gần nhất của quy trình gỡ toàn bộ.
- **F5.** Cùng một địa chỉ HTTPS lần lượt dùng hai chứng chỉ do cùng CA cấp. Cặp ghim chấp nhận cả hai. Từng ghim đơn chỉ chấp nhận khóa tương ứng. Chưa chạy thao tác UpdateTrust của dịch vụ cài đặt.
- **Đồng hồ.** Đã thử trước và đúng 259.200 giây, lịch áp dụng lại ở giây 7.200, không trừ giờ trong khoảng ngủ mô phỏng. Không đổi đồng hồ hệ thống hoặc đưa máy người dùng vào chế độ ngủ.
- **Chuẩn bị cài đặt.** [Đồng hồ thực](setup.json) tính từ khi chạy `uv sync --locked --python 3.14` trong bản sao mới đến khi chạy xong warmup và `run_app.bat --lan --help`. Có sẵn Python, uv và bộ nhớ đệm. Chưa xác minh 15 phút trên Windows sạch.
- **Môi trường còn thiếu.** Máy này không có dịch vụ Hyper-V VMMS. Tailscale báo NoState và không có địa chỉ VPN. Cần máy lab được phép cài dịch vụ để kiểm tra lại Z2, Z8, D113, D114 với tài khoản Standard User, hai máy riêng, VPN và ngủ/thức thật.

## Chạy lại

Từ thư mục gốc trên Windows, chạy các lệnh sau. Các phép đo riêng không tính vào số ca của bộ kiểm thử mặc định. Ghi kết quả mới ngoài thư mục bằng chứng gốc.

```powershell
uv sync --locked --python 3.14
.\.venv\Scripts\python.exe -m pytest -q
$env:OGK_RESULTS = Join-Path $env:TEMP ("ogk-" + [guid]::NewGuid().ToString())
.\.venv\Scripts\python.exe -m pytest -qs tests/measure_windows.py
```

Để đo bản cũ, dùng cùng tệp `tests/measure_windows.py` trong bản sao riêng của `4af93f2` và chạy với `-k latency`. Hai ca lệnh khẩn trả mã lỗi nếu bất kỳ mẫu nào chậm quá ngưỡng.
