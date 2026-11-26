# ========================================================
# OpenGuard Kids - 1-Click Startup Script (PowerShell)
# ========================================================
param(
    [string]$ListenHost = "127.0.0.1",
    [ValidateRange(1, 65535)][int]$Port = 8443,
    [string]$PublicHost = "localhost",
    [string]$CertFile = "lab-cert.pem",
    [string]$KeyFilePem = "lab.key",
    [string]$CaFile = "lab-ca.pem",
    [switch]$SkipCertGen,
    [switch]$NoBrowser
)

$ErrorActionPreference = "Stop"

$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
try {
    [Console]::InputEncoding = $Utf8NoBom
    [Console]::OutputEncoding = $Utf8NoBom
} catch {
    # Bỏ qua nếu tiến trình không gắn console chuẩn
}
$OutputEncoding = $Utf8NoBom
$env:PYTHONUTF8 = "1"
$env:PYTHONIOENCODING = "utf-8"

$ProjectRoot = $PSScriptRoot
Set-Location -LiteralPath $ProjectRoot

function Resolve-ProjectFile([string]$PathValue) {
    if ([IO.Path]::IsPathRooted($PathValue)) { return $PathValue }
    return (Join-Path $ProjectRoot $PathValue)
}

$LanMode = $ListenHost -notin @("127.0.0.1", "localhost", "::1")
$OriginHost = if ($PublicHost.Contains(":") -and -not $PublicHost.StartsWith("[")) { "[$PublicHost]" } else { $PublicHost }
$OriginUrl = if ($Port -eq 443) { "https://$OriginHost" } else { "https://{0}:{1}" -f $OriginHost, $Port }
$LoopbackOrigin = if ($Port -eq 443) { "https://localhost" } else { "https://localhost:${Port}" }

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
$DataName = if ($LanMode) { "lan" } else { "demo" }
$KeyName = "$DataName-master.key"
$DbName = "$DataName.sqlite3"
$KeyFile = Join-Path $ProjectRoot $KeyName
$DbFile = Join-Path $ProjectRoot $DbName

if (-not (Test-Path -LiteralPath $KeyFile)) {
    if (Test-Path -LiteralPath $DbFile) {
        Write-Host "LỖI: $DbName đã tồn tại nhưng thiếu $KeyName. Hãy khôi phục đúng khóa gốc." -ForegroundColor Red
        exit 1
    }
    Write-Host " -> Tạo khóa bí mật $KeyName..." -ForegroundColor Gray
    & $VenvPython -c "import base64, pathlib, secrets, sys; pathlib.Path(sys.argv[1]).write_bytes(base64.urlsafe_b64encode(secrets.token_bytes(32)))" $KeyFile
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

$env:OGK_MASTER_KEY = (Get-Content -Raw -LiteralPath $KeyFile).Trim()
$env:OGK_DATABASE_URL = "sqlite:///$DbName"
$env:OGK_ORIGIN = $LoopbackOrigin
$env:OGK_DEMO = "1"
$LoopbackDemoPassword = "DemoPassword123!"
if ($LanMode) {
    if (-not $env:OGK_DEMO_PASSWORD) {
        $env:OGK_DEMO_PASSWORD = & $VenvPython -c "import secrets; print(secrets.token_urlsafe(24))"
        if ($LASTEXITCODE -ne 0 -or -not $env:OGK_DEMO_PASSWORD) { exit 1 }
    }
    if ($env:OGK_DEMO_PASSWORD -ceq $LoopbackDemoPassword) {
        Write-Host "LỖI: Chế độ LAN yêu cầu mật khẩu riêng cho tài khoản demo." -ForegroundColor Red
        exit 1
    }
} else {
    $env:OGK_DEMO_PASSWORD = $LoopbackDemoPassword
}

# 3. Tạo chứng chỉ TLS Lab nếu chưa có
Write-Host "[3/6] Kiểm tra chứng chỉ HTTPS (TLS)..." -ForegroundColor Yellow
$CertPath = Resolve-ProjectFile $CertFile
$KeyPath = Resolve-ProjectFile $KeyFilePem
$CaPath = Resolve-ProjectFile $CaFile

if (-not $SkipCertGen -and (-not (Test-Path -LiteralPath $CertPath) -or -not (Test-Path -LiteralPath $KeyPath))) {
    Write-Host " -> Đang tạo chứng chỉ SSL/TLS tự ký cho $PublicHost..." -ForegroundColor Gray
    & $VenvPython -c "import sys, trustme; sans=list(dict.fromkeys(['localhost', '127.0.0.1', sys.argv[1]])); ca=trustme.CA(); leaf=ca.issue_cert(*sans); ca.cert_pem.write_to_path(sys.argv[2]); leaf.cert_chain_pems[0].write_to_path(sys.argv[3]); leaf.private_key_pem.write_to_path(sys.argv[4])" $PublicHost $CaPath $CertPath $KeyPath
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

if (-not (Test-Path -LiteralPath $CertPath -PathType Leaf) -or -not (Test-Path -LiteralPath $KeyPath -PathType Leaf)) {
    Write-Host "LỖI: Thiếu chứng chỉ hoặc khóa HTTPS tại $CertPath / $KeyPath." -ForegroundColor Red
    exit 1
}

# 4. Migrate database & Seed demo account (dùng loopback origin theo yêu cầu của seed_demo)
Write-Host "[4/6] Cập nhật Database & Tài khoản Demo..." -ForegroundColor Yellow
& $VenvPython -m alembic upgrade head
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$SeedResult = & $VenvPython -m server.seed
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$SeedResult | Write-Host
if ($LanMode -and $SeedResult -contains "Created: demo.parent") {
    Write-Host "Mật khẩu LAN mới (hãy lưu lại): $env:OGK_DEMO_PASSWORD" -ForegroundColor Yellow
}
Remove-Item Env:OGK_DEMO_PASSWORD -ErrorAction SilentlyContinue
$env:OGK_ORIGIN = $OriginUrl

# Kiểm tra và giải phóng cổng nếu còn tiến trình python cũ
$PortOwners = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess -Unique
foreach ($OwnerPid in $PortOwners) {
    $Proc = Get-Process -Id $OwnerPid -ErrorAction SilentlyContinue
    if ($Proc -and -not $LanMode -and $Port -eq 8443 -and $Proc.ProcessName -like "python*") {
        Write-Host " -> Phát hiện server cũ (PID $OwnerPid), đang đóng để giải phóng cổng $Port..." -ForegroundColor DarkYellow
        Stop-Process -Id $OwnerPid -Force
        Start-Sleep -Seconds 1
    } elseif ($Proc) {
        Write-Host "LỖI: Cổng $Port đang bị chiếm bởi '$($Proc.ProcessName)' (PID $OwnerPid). Hãy tắt ứng dụng này trước." -ForegroundColor Red
        exit 1
    }
}

# 5. Tự động mở trình duyệt sau 3 giây
Write-Host "[5/6] Lên lịch tự động mở Web Dashboard..." -ForegroundColor Yellow
if (-not $NoBrowser) {
    Start-Job -ScriptBlock {
        param($TargetUrl)
        Start-Sleep -Seconds 3
        Start-Process $TargetUrl
    } -ArgumentList $OriginUrl | Out-Null
}

# 6. Khởi động Web Server
Write-Host "[6/6] Khởi động OpenGuard Kids Server tại $OriginUrl (listen ${ListenHost}:${Port})..." -ForegroundColor Green
Write-Host "----------------------------------------------------" -ForegroundColor Gray
Write-Host "Dashboard URL  : $OriginUrl" -ForegroundColor White
Write-Host "Tài khoản demo : demo.parent" -ForegroundColor White
if (-not $LanMode) {
    Write-Host "Mật khẩu mẫu   : $LoopbackDemoPassword (nếu mới khởi tạo)" -ForegroundColor White
}
Write-Host "(Nhấn Ctrl+C để dừng server)" -ForegroundColor Gray
Write-Host "----------------------------------------------------" -ForegroundColor Gray

$QuietServe = Join-Path $ProjectRoot "serve_quiet.py"
if (Test-Path -LiteralPath $QuietServe) {
    & $VenvPython $QuietServe --host $ListenHost --port $Port --cert $CertPath --key $KeyPath
} else {
    & $VenvPython -m server.app.serve --host $ListenHost --port $Port --cert $CertPath --key $KeyPath
}
exit $LASTEXITCODE
