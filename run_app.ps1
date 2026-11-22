# ========================================================
# OpenGuard Kids - 1-Click Startup Script (PowerShell)
# ========================================================
$ErrorActionPreference = "Stop"

$ProjectRoot = $PSScriptRoot
Set-Location -LiteralPath $ProjectRoot

Write-Host "====================================================" -ForegroundColor Cyan
Write-Host "       KHỞI CHẠY HỆ THỐNG OPENGUARD KIDS            " -ForegroundColor Cyan
Write-Host "====================================================" -ForegroundColor Cyan

# 1. Kiểm tra uv (tự cài bằng pip nếu thiếu) và đồng bộ môi trường .venv
Write-Host "[1/6] Kiểm tra môi trường & đồng bộ thư viện..." -ForegroundColor Yellow

$UvExe = $null
$UvPrefixArgs = @()

if (Get-Command uv -ErrorAction SilentlyContinue) {
    $UvExe = "uv"
} else {
    Write-Host " -> Chưa tìm thấy 'uv'. Đang tìm Python 3.11+ để tự động cài đặt..." -ForegroundColor DarkYellow

    $PyExe = $null
    $PyPrefixArgs = @()
    $FoundOldVersion = $null

    foreach ($Candidate in @(
        @{ Exe = "python"; Args = @() },
        @{ Exe = "py"; Args = @("-3") }
    )) {
        if (Get-Command $Candidate.Exe -ErrorAction SilentlyContinue) {
            try {
                $CheckArgs = $Candidate.Args + @("-c", "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}'); sys.exit(0 if sys.version_info >= (3, 11) else 2)")
                $VerOut = & $Candidate.Exe @CheckArgs 2>$null
                if ($LASTEXITCODE -eq 0) {
                    $PyExe = $Candidate.Exe
                    $PyPrefixArgs = $Candidate.Args
                    break
                } elseif ($LASTEXITCODE -eq 2) {
                    $FoundOldVersion = ($VerOut | Out-String).Trim()
                }
            } catch {
                # Bỏ qua alias Windows Store nếu Python chưa cài thật
            }
        }
    }

    if (-not $PyExe) {
        if ($FoundOldVersion) {
            Write-Host "LỖI: Phát hiện Python $FoundOldVersion, nhưng dự án yêu cầu Python 3.11 trở lên." -ForegroundColor Red
        } else {
            Write-Host "LỖI: Không tìm thấy Python 3.11+ trên máy. Hãy cài Python (tích chọn 'Add python.exe to PATH') rồi chạy lại." -ForegroundColor Red
        }
        exit 1
    }

    Write-Host " -> Đang cài đặt 'uv' qua pip..." -ForegroundColor Gray
    $PipArgs = $PyPrefixArgs + @("-m", "pip", "install", "uv")
    & $PyExe @PipArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Host "LỖI: Không cài được 'uv' bằng pip. Hãy kiểm tra kết nối Internet rồi thử lại." -ForegroundColor Red
        exit $LASTEXITCODE
    }

    # Gọi trực tiếp qua 'python -m uv' để chạy tiếp ngay không cần mở lại PowerShell
    $UvExe = $PyExe
    $UvPrefixArgs = $PyPrefixArgs + @("-m", "uv")
    Write-Host " -> Đã cài xong 'uv'." -ForegroundColor Green
}

$SyncArgs = $UvPrefixArgs + @("sync", "--locked", "--no-install-project")
& $UvExe @SyncArgs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$VenvPython = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
if (-not (Test-Path -LiteralPath $VenvPython)) {
    Write-Host "LỖI: Không tìm thấy Python tại $VenvPython" -ForegroundColor Red
    exit 1
}

# 2. Tạo hoặc đọc Master Key
Write-Host "[2/6] Thiết lập khóa mã hóa (Master Key)..." -ForegroundColor Yellow
$KeyFile = Join-Path $ProjectRoot "demo-master.key"
$DbFile = Join-Path $ProjectRoot "demo.sqlite3"

if (-not (Test-Path -LiteralPath $KeyFile)) {
    if (Test-Path -LiteralPath $DbFile) {
        Write-Host "LỖI: demo.sqlite3 đã tồn tại nhưng thiếu demo-master.key. Hãy khôi phục khóa gốc hoặc xóa demo.sqlite3." -ForegroundColor Red
        exit 1
    }
    Write-Host " -> Tạo khóa bí mật demo-master.key..." -ForegroundColor Gray
    & $VenvPython -c "import base64, pathlib, secrets; pathlib.Path('demo-master.key').write_bytes(base64.urlsafe_b64encode(secrets.token_bytes(32)))"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

$env:OGK_MASTER_KEY = (Get-Content -Raw -LiteralPath $KeyFile).Trim()
$env:OGK_DATABASE_URL = "sqlite:///demo.sqlite3"
$env:OGK_ORIGIN = "https://localhost:8443"
$env:OGK_DEMO = "1"
$env:OGK_DEMO_PASSWORD = "DemoPassword123!"

# 3. Tạo chứng chỉ TLS Lab nếu chưa có
Write-Host "[3/6] Kiểm tra chứng chỉ HTTPS (TLS)..." -ForegroundColor Yellow
$CertFile = Join-Path $ProjectRoot "lab-cert.pem"
$KeyFilePem = Join-Path $ProjectRoot "lab.key"

if (-not (Test-Path -LiteralPath $CertFile) -or -not (Test-Path -LiteralPath $KeyFilePem)) {
    Write-Host " -> Đang tạo chứng chỉ SSL/TLS tự ký cho localhost..." -ForegroundColor Gray
    & $VenvPython -c "import trustme; ca=trustme.CA(); leaf=ca.issue_cert('localhost'); ca.cert_pem.write_to_path('lab-ca.pem'); leaf.cert_chain_pems[0].write_to_path('lab-cert.pem'); leaf.private_key_pem.write_to_path('lab.key')"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

# 4. Migrate database & Seed demo account
Write-Host "[4/6] Cập nhật Database & Tài khoản Demo..." -ForegroundColor Yellow
& $VenvPython -m alembic upgrade head
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host " -> (Lưu ý: Nếu màn hình hỏi 'Demo password:', hãy nhập tối thiểu 10 ký tự rồi nhấn Enter; chữ gõ sẽ bị ẩn)" -ForegroundColor DarkYellow
& $VenvPython -m server.seed
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# 5. Tự động mở trình duyệt sau 3 giây
Write-Host "[5/6] Lên lịch tự động mở Web Dashboard..." -ForegroundColor Yellow
Start-Job -ScriptBlock {
    Start-Sleep -Seconds 3
    Start-Process "https://localhost:8443"
} | Out-Null

# Kiểm tra và giải phóng cổng 8443 nếu còn tiến trình python cũ
$PortOwners = Get-NetTCPConnection -LocalPort 8443 -State Listen -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess -Unique
foreach ($OwnerPid in $PortOwners) {
    $Proc = Get-Process -Id $OwnerPid -ErrorAction SilentlyContinue
    if ($Proc -and $Proc.ProcessName -like "python*") {
        Write-Host " -> Phát hiện server cũ (PID $OwnerPid), đang đóng để giải phóng cổng 8443..." -ForegroundColor DarkYellow
        Stop-Process -Id $OwnerPid -Force
        Start-Sleep -Seconds 1
    } elseif ($Proc) {
        Write-Host "LỖI: Cổng 8443 đang bị chiếm bởi '$($Proc.ProcessName)' (PID $OwnerPid). Hãy tắt ứng dụng này trước." -ForegroundColor Red
        exit 1
    }
}

# 6. Khởi động Web Server
Write-Host "[6/6] Khởi động OpenGuard Kids Server tại https://localhost:8443..." -ForegroundColor Green
Write-Host "----------------------------------------------------" -ForegroundColor Gray
Write-Host "Tài khoản demo : demo.parent" -ForegroundColor White
Write-Host "Mật khẩu mẫu   : DemoPassword123! (hoặc mật khẩu bạn vừa nhập)" -ForegroundColor White
Write-Host "(Nhấn Ctrl+C để dừng server)" -ForegroundColor Gray
Write-Host "----------------------------------------------------" -ForegroundColor Gray

$QuietServe = Join-Path $ProjectRoot "serve_quiet.py"
if (Test-Path -LiteralPath $QuietServe) {
    & $VenvPython $QuietServe --cert lab-cert.pem --key lab.key
} else {
    & $VenvPython -m server.app.serve --cert lab-cert.pem --key lab.key
}
exit $LASTEXITCODE