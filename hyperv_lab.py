"""Điều khiển máy ảo Hyper-V dùng để thử Máy Con từ Trung tâm điều khiển (chỉ máy phụ huynh).

Mỗi thao tác tạo một script PowerShell tạm, chạy nó với quyền Administrator qua một lần UAC
(cmdlet Hyper-V cần quyền này), ghi tiến trình vào tệp log để Launcher hiển thị trực tiếp và
trả kết quả dạng JSON (trạng thái VM, danh sách checkpoint).
"""
from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from typing import Callable

DEFAULT_VM_NAME = os.environ.get("OGK_VM_NAME", "OGK-Child-A")
DEFAULT_CHECKPOINT = "clean-ready"
GUEST_DIR = r"C:\OGK"
GUEST_ZIP = GUEST_DIR + r"\OpenGuardKids-ChildPC.zip"
GUEST_HELPER = GUEST_DIR + r"\CaiDat-MayCon.cmd"
GUEST_DESKTOP_HELPER = r"C:\Users\Public\Desktop\CaiDat-MayCon.cmd"
ACTIONS = ("start", "restore", "checkpoint", "stop", "console")
ERROR_CANCELLED = 1223
_NAME_RE = re.compile(r"^[^\x00-\x1f\"*/:<>?\\|]{1,100}$")

# Chạy TRONG VM (double-click): tự xin quyền Administrator, giải nén gói Máy Con mới nhất rồi mở bộ cài.
# Chỉ dùng ASCII để cmd.exe đọc đúng với mọi code page.
GUEST_HELPER_CMD = "\r\n".join([
    "@echo off",
    "title OpenGuard Kids - Cai dat May Con (VM)",
    "net session >nul 2>&1",
    "if errorlevel 1 (",
    "  powershell -NoProfile -Command \"Start-Process -FilePath '%~f0' -Verb RunAs\"",
    "  exit /b",
    ")",
    "set \"OGK_ZIP=" + GUEST_ZIP + "\"",
    "set \"OGK_DEST=" + GUEST_DIR + "\\ChildPC\"",
    "if not exist \"%OGK_ZIP%\" (",
    "  echo [LOI] Khong thay %OGK_ZIP%. Tren may phu huynh hay bam \"Bat VM + chep goi May Con\".",
    "  pause",
    "  exit /b 1",
    ")",
    "set \"PF_PY=\"",
    "for /f \"delims=\" %%D in ('dir /b /ad /o-n \"%ProgramFiles%\\Python3*\" 2^>nul') do "
    "call :TRY_PY \"%ProgramFiles%\\%%D\\python.exe\"",
    "if not defined PF_PY (",
    "  echo [LOI] Chua co Python 3.11+ x64 cai cho moi user trong Program Files, kem Tcl/Tk.",
    "  pause",
    "  exit /b 1",
    ")",
    "if exist \"%OGK_DEST%\" rmdir /s /q \"%OGK_DEST%\"",
    "echo Dang giai nen goi May Con...",
    "powershell -NoProfile -ExecutionPolicy Bypass -Command "
    "\"Expand-Archive -LiteralPath $env:OGK_ZIP -DestinationPath $env:OGK_DEST -Force\"",
    "if errorlevel 1 (",
    "  echo [LOI] Giai nen that bai.",
    "  pause",
    "  exit /b 1",
    ")",
    "cd /d \"%OGK_DEST%\"",
    "set \"PYTHONUTF8=1\"",
    "set \"PYTHONIOENCODING=utf-8\"",
    "echo Mo trinh cai dat May Con bang %PF_PY% ...",
    "\"%PF_PY%\" install_child_agent.py",
    "if errorlevel 1 pause",
    "exit /b",
    "",
    ":TRY_PY",
    "if defined PF_PY exit /b 0",
    "if not exist \"%~1\" exit /b 0",
    "\"%~1\" -I -c \"import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)\" >nul 2>nul",
    "if not errorlevel 1 set \"PF_PY=%~1\"",
    "exit /b 0",
    "",
])


KEEP_RUNS = 20


def default_work_dir() -> Path:
    local = os.environ.get("LOCALAPPDATA") or tempfile.gettempdir()
    return Path(local) / "OpenGuardKids" / "vm-actions"


def prune_runs(base: Path, keep: int = KEEP_RUNS) -> None:
    runs = sorted((item for item in base.iterdir() if item.is_dir()), key=lambda item: item.name)
    for old in runs[:-keep] if len(runs) > keep else []:
        for child in old.iterdir():
            try:
                child.unlink()
            except OSError:
                pass
        try:
            old.rmdir()
        except OSError:
            pass


class VmActionCancelled(Exception):
    """Người dùng bấm No ở hộp thoại UAC."""


@dataclass
class VmResult:
    ok: bool
    message: str = ""
    state: str = ""
    checkpoints: list[str] = field(default_factory=list)
    exit_code: int | None = None


def hyperv_available() -> bool:
    """Máy này có dịch vụ Hyper-V (vmms) hay không. Không cần quyền Administrator."""
    if sys.platform != "win32":
        return False
    try:
        completed = subprocess.run(
            ["sc.exe", "query", "vmms"], capture_output=True, text=True, timeout=5,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return completed.returncode == 0


def validate_name(value: str, label: str) -> str:
    cleaned = (value or "").strip()
    if not _NAME_RE.fullmatch(cleaned):
        raise ValueError(f"{label} không hợp lệ (1–100 ký tự, không chứa \" * / : < > ? \\ |).")
    return cleaned


def _ps(value: str | Path) -> str:
    return "'" + str(value).replace("'", "''") + "'"


_PRELUDE = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$utf8 = New-Object System.Text.UTF8Encoding($false)
function Say([string]$Message) { [IO.File]::AppendAllText($LogPath, $Message + "`r`n", $utf8) }
function Write-Result([bool]$Ok, [string]$Message) {
    $info = [ordered]@{ ok = $Ok; message = $Message; state = ''; checkpoints = @() }
    try {
        $machine = Get-VM -Name $VmName -ErrorAction Stop
        $info.state = [string]$machine.State
        $info.checkpoints = @(Get-VMCheckpoint -VMName $VmName -ErrorAction SilentlyContinue |
            Sort-Object CreationTime | ForEach-Object { [string]$_.Name })
    } catch {}
    [IO.File]::WriteAllText($ResultPath, ($info | ConvertTo-Json -Compress), $utf8)
}
function Open-Console {
    Say 'Mở cửa sổ VM...'
    Start-Process -FilePath 'vmconnect.exe' -ArgumentList ('localhost "' + $VmName + '"')
}
function Start-Guest {
    $machine = Get-VM -Name $VmName
    switch ([string]$machine.State) {
        'Running' { Say 'VM đang chạy.' }
        'Paused' { Say 'VM đang tạm dừng, tiếp tục chạy...'; Resume-VM -Name $VmName }
        default { Say ('Bật VM (trạng thái hiện tại: ' + $machine.State + ')...'); Start-VM -Name $VmName }
    }
}
function Wait-Guest {
    Say 'Chờ Windows trong VM khởi động xong...'
    $deadline = (Get-Date).AddMinutes(4)
    while ([string](Get-VM -Name $VmName).Heartbeat -notlike 'Ok*') {
        if ((Get-Date) -gt $deadline) {
            throw 'Sau 4 phút VM vẫn chưa khởi động xong. Mở cửa sổ VM xem Windows có đang chờ gì không rồi thử lại.'
        }
        Start-Sleep -Seconds 2
    }
    Say 'Windows trong VM đã sẵn sàng.'
}
function Push-Package {
    $gsi = Get-VMIntegrationService -VMName $VmName | Where-Object { $_.Name -eq 'Guest Service Interface' }
    if ($gsi -and -not $gsi.Enabled) {
        Say 'Bật Guest Service Interface để chép tệp vào VM...'
        $gsi | Enable-VMIntegrationService
    }
    $items = @(
        @{ From = $ZipPath; To = $GuestZip },
        @{ From = $HelperPath; To = $GuestHelper },
        @{ From = $HelperPath; To = $GuestDesktopHelper }
    )
    foreach ($item in $items) {
        $deadline = (Get-Date).AddSeconds(90)
        while ($true) {
            try {
                Copy-VMFile -Name $VmName -SourcePath $item.From -DestinationPath $item.To -FileSource Host `
                    -CreateFullPath -Force -ErrorAction Stop
                break
            } catch {
                if ((Get-Date) -gt $deadline) { throw ('Không chép được vào VM: ' + $_.Exception.Message) }
                Start-Sleep -Seconds 3
            }
        }
        Say ('Đã chép vào VM: ' + $item.To)
    }
}
"""

_BODIES = {
    "start": r"""
Start-Guest
Open-Console
Wait-Guest
Push-Package
Say 'XONG. Trong VM: đăng nhập admin, double-click CaiDat-MayCon.cmd trên Desktop.'
""",
    "restore": r"""
$machine = Get-VM -Name $VmName
if ($null -eq (Get-VMCheckpoint -VMName $VmName -Name $Checkpoint -ErrorAction SilentlyContinue)) {
    throw ('Không có checkpoint "' + $Checkpoint + '" trong VM ' + $VmName + '.')
}
if ([string]$machine.State -notin @('Off', 'Saved')) {
    Say 'Tắt VM trước khi khôi phục...'
    Stop-VM -Name $VmName -TurnOff -Force
}
Say ('Khôi phục checkpoint "' + $Checkpoint + '"...')
Restore-VMCheckpoint -VMName $VmName -Name $Checkpoint -Confirm:$false
Start-Guest
Open-Console
Wait-Guest
Push-Package
Say 'XONG. VM đã về checkpoint và có gói Máy Con mới. Trong VM: double-click CaiDat-MayCon.cmd trên Desktop.'
""",
    "checkpoint": r"""
if (Get-VMCheckpoint -VMName $VmName -Name $Checkpoint -ErrorAction SilentlyContinue) {
    throw ('Checkpoint "' + $Checkpoint + '" đã tồn tại. Hãy đặt tên khác.')
}
Say ('Tạo checkpoint "' + $Checkpoint + '"...')
Checkpoint-VM -Name $VmName -SnapshotName $Checkpoint
Say 'XONG. Đã tạo checkpoint.'
""",
    "stop": r"""
$machine = Get-VM -Name $VmName
if ([string]$machine.State -eq 'Off') { Say 'VM đã tắt sẵn.' }
else { Say 'Tắt Windows trong VM...'; Stop-VM -Name $VmName -Force; Say 'XONG. VM đã tắt.' }
""",
    "console": r"""
Start-Guest
Open-Console
""",
}


def build_action_script(
    action: str,
    *,
    vm_name: str,
    log_path: Path,
    result_path: Path,
    zip_path: Path | None = None,
    helper_path: Path | None = None,
    checkpoint: str = "",
) -> str:
    """Script PowerShell (chạy bằng quyền Administrator) cho một thao tác trên VM."""
    if action not in ACTIONS:
        raise ValueError(f"Thao tác VM không hỗ trợ: {action}")
    vm_name = validate_name(vm_name, "Tên VM")
    if action in ("restore", "checkpoint"):
        checkpoint = validate_name(checkpoint, "Tên checkpoint")
    if action in ("start", "restore") and (zip_path is None or helper_path is None):
        raise ValueError("Thiếu gói Máy Con để chép vào VM.")
    values = {
        "VmName": vm_name, "LogPath": log_path, "ResultPath": result_path,
        "TranscriptPath": Path(log_path).with_name("transcript.txt"),
        "ZipPath": zip_path or "", "HelperPath": helper_path or "", "Checkpoint": checkpoint,
        "GuestZip": GUEST_ZIP, "GuestHelper": GUEST_HELPER, "GuestDesktopHelper": GUEST_DESKTOP_HELPER,
    }
    header = "\n".join(f"${key} = {_ps(value)}" for key, value in values.items())
    body = _BODIES[action].strip("\n")
    return (header + "\n"
            + "try { Start-Transcript -LiteralPath $TranscriptPath -Force | Out-Null } catch {}\n"
            + _PRELUDE.strip("\n") + "\n$exitCode = 0\ntry {\n"
            + "    $null = Get-VM -Name $VmName\n"
            + "\n".join("    " + line if line else "" for line in body.splitlines())
            + "\n    Write-Result $true 'OK'\n"
            + "} catch {\n"
            + "    $exitCode = 1\n"
            + "    $failure = $_.Exception.Message\n"
            + "    Write-Host ('[LỖI] VM ' + $VmName + ' - ' + $failure)\n"
            + "    try { Say ('[LỖI] ' + $failure) } catch {}\n"
            + "    try { Write-Result $false $failure } catch {\n"
            + "        $fallback = [ordered]@{ ok = $false; message = ($failure + ' | ' + $_.Exception.Message) }\n"
            + "        [IO.File]::WriteAllText($ResultPath, ($fallback | ConvertTo-Json -Compress), $utf8)\n"
            + "    }\n"
            + "} finally {\n"
            + "    if (-not (Test-Path -LiteralPath $ResultPath)) {\n"
            + "        $fallback = [ordered]@{ ok = $false; message = 'PowerShell dừng trước khi ghi kết quả.' }\n"
            + "        [IO.File]::WriteAllText($ResultPath, ($fallback | ConvertTo-Json -Compress), $utf8)\n"
            + "    }\n"
            + "    try { Stop-Transcript | Out-Null } catch {}\n"
            + "}\n"
            + "exit $exitCode\n")


def read_result(result_path: Path, exit_code: int | None) -> VmResult:
    try:
        data = json.loads(Path(result_path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        return VmResult(False, f"Không nhận được kết quả từ PowerShell (Administrator), mã thoát {exit_code} "
                               f"({type(exc).__name__}). Nhật ký: {Path(result_path).parent}", exit_code=exit_code)
    checkpoints = data.get("checkpoints") or []
    if isinstance(checkpoints, str):
        checkpoints = [checkpoints]
    return VmResult(bool(data.get("ok")), str(data.get("message") or ""), str(data.get("state") or ""),
                    [str(item) for item in checkpoints], exit_code)


def run_elevated_powershell(script_path: Path, *, on_tick: Callable[[], None] | None = None) -> int:
    """Chạy `powershell -File script_path` với quyền Administrator (một hộp thoại UAC), chờ xong."""
    import ctypes
    from ctypes import wintypes

    class SHELLEXECUTEINFOW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD), ("fMask", ctypes.c_ulong), ("hwnd", wintypes.HWND),
            ("lpVerb", wintypes.LPCWSTR), ("lpFile", wintypes.LPCWSTR), ("lpParameters", wintypes.LPCWSTR),
            ("lpDirectory", wintypes.LPCWSTR), ("nShow", ctypes.c_int), ("hInstApp", wintypes.HINSTANCE),
            ("lpIDList", ctypes.c_void_p), ("lpClass", wintypes.LPCWSTR), ("hkeyClass", wintypes.HKEY),
            ("dwHotKey", wintypes.DWORD), ("hIconOrMonitor", wintypes.HANDLE), ("hProcess", wintypes.HANDLE),
        ]

    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    shell32.ShellExecuteExW.argtypes = [ctypes.POINTER(SHELLEXECUTEINFOW)]
    shell32.ShellExecuteExW.restype = wintypes.BOOL
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    powershell = Path(system_root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    info = SHELLEXECUTEINFOW()
    info.cbSize = ctypes.sizeof(info)
    info.fMask = 0x00000040 | 0x00000100  # SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC
    info.lpVerb = "runas"
    info.lpFile = str(powershell)
    info.lpParameters = f'-NoProfile -ExecutionPolicy Bypass -File "{script_path}"'
    info.nShow = 0  # SW_HIDE: tiến trình hiện trong nhật ký Launcher
    if not shell32.ShellExecuteExW(ctypes.byref(info)):
        error = ctypes.get_last_error()
        if error == ERROR_CANCELLED:
            raise VmActionCancelled("Đã hủy ở hộp thoại UAC.")
        raise OSError(error, ctypes.FormatError(error))
    try:
        while kernel32.WaitForSingleObject(info.hProcess, 400) == 0x00000102:  # WAIT_TIMEOUT
            if on_tick:
                on_tick()
        code = wintypes.DWORD()
        kernel32.GetExitCodeProcess(info.hProcess, ctypes.byref(code))
        return int(code.value)
    finally:
        kernel32.CloseHandle(info.hProcess)


def run_action(
    action: str,
    *,
    vm_name: str,
    zip_path: Path | None = None,
    checkpoint: str = "",
    log_fn: Callable[[str], None] = print,
    elevate: Callable[..., int] | None = None,
    work_dir: Path | None = None,
) -> VmResult:
    """Chạy một thao tác VM, chuyển từng dòng tiến trình sang log_fn, trả về VmResult.

    Script, tiến trình, transcript PowerShell và kết quả được giữ lại (KEEP_RUNS lần gần nhất)
    trong work_dir để tra cứu khi một thao tác thất bại.
    """
    elevate = elevate or run_elevated_powershell
    base = Path(work_dir) if work_dir else default_work_dir()
    folder = base / (time.strftime("%Y%m%d-%H%M%S") + f"-{action}")
    suffix = 1
    while folder.exists():
        suffix += 1
        folder = base / (time.strftime("%Y%m%d-%H%M%S") + f"-{action}-{suffix}")
    folder.mkdir(parents=True)
    prune_runs(base)
    log_path, result_path = folder / "progress.log", folder / "result.json"
    helper_path = None
    if action in ("start", "restore"):
        helper_path = folder / "CaiDat-MayCon.cmd"
        helper_path.write_bytes(GUEST_HELPER_CMD.encode("ascii"))
    script = build_action_script(action, vm_name=vm_name, log_path=log_path, result_path=result_path,
                                 zip_path=zip_path, helper_path=helper_path, checkpoint=checkpoint)
    script_path = folder / "vm-action.ps1"
    script_path.write_text(script, encoding="utf-8-sig")  # PowerShell 5.1 cần BOM cho tiếng Việt
    log_path.write_text("", encoding="utf-8")
    offset = 0

    def pump():
        nonlocal offset
        try:
            with open(log_path, "rb") as handle:
                handle.seek(offset)
                chunk = handle.read()
        except OSError:
            return
        end = chunk.rfind(b"\n")
        if end < 0:
            return
        offset += end + 1
        for line in chunk[:end + 1].decode("utf-8", "replace").splitlines():
            if line.strip():
                log_fn(line)

    exit_code = elevate(script_path, on_tick=pump)
    time.sleep(0.05)
    pump()
    return read_result(result_path, exit_code)
