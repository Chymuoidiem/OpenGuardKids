import os
import shutil
import subprocess
import sys
from pathlib import Path

from install_child_agent import configure_utf8_console, utf8_subprocess_env

BASE_DIR = Path(__file__).resolve().parent
PS1_FILE = BASE_DIR / "run_app.ps1"


def get_venv_python():
    """Trả về đường dẫn Python trong môi trường ảo .venv."""
    if os.name == "nt":
        return BASE_DIR / ".venv" / "Scripts" / "python.exe"
    return BASE_DIR / ".venv" / "bin" / "python"


def find_launcher_bat():
    """Tìm file .bat trong thư mục dự án có gọi run_app.ps1."""
    for bat_file in BASE_DIR.glob("*.bat"):
        try:
            content = bat_file.read_text(encoding="utf-8", errors="ignore")
            if "run_app.ps1" in content.lower():
                return bat_file
        except OSError:
            continue
    return None


def check_required_files():
    """Kiểm tra thư mục dự án và sự tồn tại của run_app.ps1."""
    if not (BASE_DIR / "pyproject.toml").exists() or not (BASE_DIR / "alembic.ini").exists():
        print("[LỖI] Hãy đặt file này ngay trong thư mục gốc dự án (cùng cấp pyproject.toml).")
        sys.exit(1)

    if not PS1_FILE.exists():
        print(f"[LỖI] Không tìm thấy file '{PS1_FILE.name}' trong thư mục dự án.")
        sys.exit(1)


def ensure_uv_command():
    """Trả về lệnh gọi uv; tự động cài uv bằng pip nếu máy chưa có."""
    if shutil.which("uv") is not None:
        return ["uv"]

    # Kiểm tra xem module uv đã có trong trình thông dịch hiện tại chưa
    check_mod = subprocess.run(
        [sys.executable, "-m", "uv", "--version"],
        cwd=BASE_DIR,
        env=utf8_subprocess_env(),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if check_mod.returncode == 0:
        return [sys.executable, "-m", "uv"]

    # Kiểm tra yêu cầu Python 3.11 trở lên trước khi cài
    if sys.version_info < (3, 11):
        ver = f"{sys.version_info.major}.{sys.version_info.minor}"
        print(f"[LỖI] Đang dùng Python {ver}, nhưng dự án yêu cầu Python 3.11 trở lên.")
        return None

    print("\n>>> Chưa tìm thấy 'uv'. Đang tự động cài đặt 'uv' bằng pip...")
    install_res = subprocess.run(
        [sys.executable, "-m", "pip", "install", "uv"],
        cwd=BASE_DIR,
        env=utf8_subprocess_env(),
    )
    if install_res.returncode != 0:
        print("[LỖI] Không thể cài 'uv' bằng pip. Hãy kiểm tra kết nối Internet rồi thử lại.")
        return None

    print("[OK] Đã cài xong 'uv'.")
    return [sys.executable, "-m", "uv"]


def launch_via_scripts():
    """Tận dụng file .bat (hoặc chạy trực tiếp run_app.ps1) để khởi động Server và mở web."""
    bat_file = find_launcher_bat()

    if bat_file is not None:
        print(f"\n>>> Đang chạy qua launcher: {bat_file.name} -> {PS1_FILE.name}")
        cmd = ["cmd.exe", "/c", str(bat_file)]
    else:
        print(f"\n>>> Không thấy file .bat, chạy trực tiếp: {PS1_FILE.name}")
        cmd = [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(PS1_FILE),
        ]

    try:
        result = subprocess.run(cmd, cwd=BASE_DIR, env=utf8_subprocess_env())
        if result.returncode != 0:
            print(f"\n[THÔNG BÁO] Tiến trình kết thúc với mã: {result.returncode}")
    except KeyboardInterrupt:
        print("\n[OK] Đã dừng chương trình.")


def run_pytest_suite():
    """Đồng bộ thư viện (tự cài uv nếu thiếu) và chạy toàn bộ bộ test pytest -v."""
    venv_python = get_venv_python()

    if not venv_python.exists():
        uv_cmd = ensure_uv_command()
        if uv_cmd is None:
            return

        print("\n>>> Chưa có .venv, đang đồng bộ thư viện bằng uv sync...")
        sync_res = subprocess.run(
            uv_cmd + ["sync", "--locked", "--no-install-project"],
            cwd=BASE_DIR,
            env=utf8_subprocess_env(),
        )
        if sync_res.returncode != 0:
            print("[LỖI] Không thể đồng bộ thư viện vào .venv.")
            return

        if not venv_python.exists():
            print(f"[LỖI] Không tìm thấy Python tại {venv_python} sau khi đồng bộ.")
            return

    print("\n>>> Đang chạy toàn bộ bộ kiểm thử pytest (-v để hiện từng bài test)...")
    try:
        result = subprocess.run([str(venv_python), "-m", "pytest", "-v"], cwd=BASE_DIR, env=utf8_subprocess_env())
        if result.returncode == 0:
            print("\n[OK] Toàn bộ bộ kiểm thử pytest đã đạt.")
        else:
            print(f"\n[CẢNH BÁO] pytest kết thúc với mã {result.returncode}. Xem chi tiết lỗi phía trên.")
    except KeyboardInterrupt:
        print("\n[OK] Đã dừng chạy kiểm thử.")


def main():
    configure_utf8_console()
    check_required_files()

    while True:
        print("\n====================================================")
        print("      OPENGUARD KIDS - TRÌNH ĐIỀU KHIỂN PYTHON      ")
        print("====================================================")
        print("1. Khởi chạy Server & tự động mở Web Dashboard (dùng .bat + run_app.ps1)")
        print("2. Chạy toàn bộ bộ kiểm thử tự động (pytest -v)")
        print("3. Chạy kiểm thử trước, sau đó tự mở Web Dashboard")
        print("0. Thoát")
        choice = input("\nChọn chức năng (0-3): ").strip()

        if choice == "1":
            launch_via_scripts()
        elif choice == "2":
            run_pytest_suite()
        elif choice == "3":
            run_pytest_suite()
            launch_via_scripts()
        elif choice == "0":
            print("Đã thoát.")
            break
        else:
            print("Lựa chọn không hợp lệ, hãy nhập 0, 1, 2 hoặc 3.")


if __name__ == "__main__":
    main()