import subprocess
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
PS1_FILE = BASE_DIR / "run_app.ps1"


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


def launch_via_scripts():
    """Tận dụng file .bat (hoặc fallback trực tiếp sang run_app.ps1) để chạy hệ thống và mở web."""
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
        result = subprocess.run(cmd, cwd=BASE_DIR)
        if result.returncode != 0:
            print(f"\n[THÔNG BÁO] Tiến trình kết thúc với mã: {result.returncode}")
    except KeyboardInterrupt:
        print("\n[OK] Đã dừng chương trình.")


def run_pytest_suite():
    """Chạy toàn bộ bộ test tự động ở chế độ hiển thị tiến độ chi tiết (-v)."""
    venv_python = BASE_DIR / ".venv" / "Scripts" / "python.exe"
    if not venv_python.exists():
        print("\n>>> Chưa có .venv, đang đồng bộ thư viện bằng uv sync...")
        sync_res = subprocess.run(["uv", "sync", "--locked", "--no-install-project"], cwd=BASE_DIR)
        if sync_res.returncode != 0:
            print("[LỖI] Không thể đồng bộ thư viện.")
            return

    print("\n>>> Đang chạy toàn bộ bộ kiểm thử pytest (-v để hiện từng bài test)...")
    try:
        subprocess.run([str(venv_python), "-m", "pytest", "-v"], cwd=BASE_DIR)
    except KeyboardInterrupt:
        print("\n[OK] Đã dừng chạy kiểm thử.")


def main():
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