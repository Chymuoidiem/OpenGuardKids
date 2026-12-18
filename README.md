# OpenGuard Kids

**Máy Mẹ** chạy máy chủ và trang quản lý. **Máy Con** cài Agent để quản lý tài khoản Windows của trẻ.

## 1. Cần cài gì?

| Kết nối | Máy Mẹ | Máy Con |
|---|---|---|
| Cùng mạng LAN hoặc Wi-Fi | Python + uv + mã nguồn Bright | Python + uv + gói Agent do Máy Mẹ tạo |
| Khác mạng | Như trên, cài thêm **Tailscale** | Như trên, cài thêm **Tailscale** |

Cả hai máy dùng **Windows 10/11 64-bit** và cần Internet để tải thư viện lần đầu.

1. Cài [Python 3.11 trở lên bản 64-bit](https://www.python.org/downloads/windows/) trên cả hai máy. Chọn **Add python.exe to PATH**, giữ **pip** và **Tcl/Tk**. Riêng Máy Con, chọn **Install for all users** để cài vào `C:\Program Files\`.
2. Mở PowerShell trên **từng máy** và chạy `python -m pip install uv`. Kiểm tra bằng `python --version` và `uv --version`.
3. Trên **Máy Mẹ**, giải nén toàn bộ mã nguồn nếu dùng ZIP. Trên **Máy Con**, chuẩn bị tài khoản quản trị để cài Agent và tài khoản **Standard User** riêng cho trẻ.

<a id="2-kết-nối-tailscale"></a>

## 2. Chọn mạng và địa chỉ Máy Mẹ

- **Cùng mạng** — Không cần Tailscale. Trên Máy Mẹ, chạy `ipconfig` và lấy **IPv4 Address** của Wi-Fi hoặc Ethernet đang dùng, ví dụ `192.168.1.20`.
- **Khác mạng** — Cài [Tailscale cho Windows](https://tailscale.com/download/windows) trên **cả hai máy**, đăng nhập vào cùng mạng Tailscale và kiểm tra cả hai đang kết nối trong [Machines](https://login.tailscale.com/admin/machines). Giữ Tailscale chạy cả khi chuyển sang tài khoản trẻ. [Hướng dẫn chi tiết](docs/TAILSCALE.md)

## 3. Bật máy chủ trong OpenGuard Kids

1. Trên **Máy Mẹ**, mở [run_app.bat](run_app.bat) → **Máy Mẹ (LAN / VM)**. Nếu cùng mạng, nhập IPv4 vừa tìm vào **IP LAN / Tên máy chủ**. Nếu khác mạng, bấm **Dùng IP Tailscale**.
2. Bấm **Bật Server LAN & Mở Web**. Lần đầu, chương trình tự cài thư viện, tạo dữ liệu mẫu và xuất thư mục `OpenGuardKids-ChildInstaller` cạnh `run_app.bat`. Không cần tạo `.env`.
3. Mở **Địa chỉ Web LAN** hiển thị trên màn hình. Nếu trình duyệt cảnh báo, [xác minh và cài chứng chỉ của Máy Mẹ](docs/TAILSCALE.md#tin-cậy-chứng-chỉ-trên-windows) trước khi đăng nhập. Dùng tài khoản `demo.parent`, bấm **Hiện** để xem mật khẩu lần đầu và lưu lại.

> **Giữ Máy Mẹ và máy chủ hoạt động.** Nếu chưa [cấp ngân sách offline](docs/TAILSCALE.md#máy-mẹ-là-laptop-mang-ra-ngoài), phiên Windows của trẻ có thể bị khóa sau khoảng 20 giây mất kết nối.

## 4. Cài Máy Con và ghép đôi

1. Chỉ chép thư mục `OpenGuardKids-ChildInstaller` sang Máy Con. Giữ `data/` và mật khẩu phụ huynh trên Máy Mẹ.
2. **Máy Con** — Mở `install_child_agent.bat`, chọn tài khoản trẻ → **Kiểm tra kết nối**. Khi thấy `HTTP 200, TLS + SPKI pin khớp`, bấm **Cài đặt lên máy trẻ** và xác nhận quyền quản trị. Đăng nhập Windows bằng tài khoản trẻ.
3. **Máy Mẹ** — Chọn đúng hồ sơ trẻ → **Thiết bị → Ghép đôi thiết bị**. Đọc [thông báo quyền riêng tư](docs/PRIVACY_CHILD.md), xác nhận đồng ý và bấm **Tạo mã ghép đôi**.
4. **Máy Con** — Mở biểu tượng khiên cạnh đồng hồ → **Ghép đôi với phụ huynh**. Nhập mã **8 ký tự** trong **10 phút**.
5. **Máy Mẹ** — Chọn **Thiết bị → Cập nhật thiết bị**. Nếu Máy Con hiện **Trực tuyến** thì ghép đôi thành công.

**Nếu không kết nối được**, trên Máy Con chạy `Test-NetConnection 192.168.1.20 -Port 8443` trong PowerShell. Thay IP ví dụ bằng IP LAN hoặc Tailscale của Máy Mẹ. Nếu `TcpTestSucceeded` là `False`, kiểm tra máy chủ, kết nối mạng và tường lửa.

<a id="giờ-học-riêng-cho-website-trên-windows"></a>

**Giờ học riêng cho website** là tùy chọn. Trong Chrome hoặc Edge của trẻ, bật **Chế độ nhà phát triển → Tải tiện ích đã giải nén** và chọn `C:\Program Files\OpenGuardKids\agent\study_extension`.

## Sao lưu và gỡ cài đặt

Dừng máy chủ trước khi sao lưu `data/`. Để [gỡ Agent](docs/WINDOWS_AGENT.md#gỡ-cài-đặt-có-xác-thực), giữ máy chủ chạy, mở `install_child_agent.bat` trên Máy Con → **Gỡ cài đặt** rồi xác thực bằng tài khoản phụ huynh.

[Lọc website và DNS](docs/F2_FILTERING.md) · [Chạy thủ công](docs/API.md) · Kiểm thử bằng `.\run_app.bat --test`.
