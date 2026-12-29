# Bằng chứng đo trên máy ảo

Mỗi thư mục theo ngày có `manifest.md` ghi lệnh, thời điểm và kết quả.

Kho này công khai, nên tám tệp gốc chỉ giữ trên máy đo:

- `2026-12-20/M1-d-capture.etl` và `M1-d-capture.pcapng`, `2026-12-23/M1a/M1a-ethernet.pcapng`, `2026-12-28/Y1/Y1-ethernet.pcapng`: chứa địa chỉ MAC của router. Ba tệp pcapng có bản `*.macs-redacted.pcapng`, chỉ thay hai địa chỉ MAC bằng `02:00:00:00:00:01` (router) và `02:00:00:00:00:02` (máy ảo). Hai tệp chữ `2026-12-20/M1-d-capture.txt` và `2026-12-20/E3-vm.txt` cũng đã thay cùng hai địa chỉ này.
- `2026-12-23/setup/wireshark-install.log`: nhật ký cài đặt, dài khoảng 3 MB.
- `2026-12-28/LOCK/LOCK-B-offline.png`, `2026-12-28/LOCK/LOCK-C-after.png`, `2026-12-28/WF102-full/WF102-locked.png`: ảnh màn hình khóa có widget thời tiết hiện vị trí của nơi đo.

Tài khoản, hồ sơ trẻ và thiết bị trong dữ liệu đều là dữ liệu thử nghiệm.
