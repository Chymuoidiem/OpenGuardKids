#Requires -Version 5.1
<#
Prepares a child PC for the OpenGuard Kids agent: an all-users x64 Python (with Tcl/Tk)
in Program Files and uv. Only what is missing is installed. The Python installer is
downloaded from python.org and must carry a valid Python Software Foundation signature.
#>
[CmdletBinding()]
param(
    [ValidatePattern('^3\.1[1-9]\.\d+$')][string]$Version = '3.12.10',
    [switch]$Apply
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Test-AgentPython([string]$Path) {
    if (!(Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $Path -I -c 'import struct,sys,tkinter; raise SystemExit(0 if sys.version_info >= (3,11) and struct.calcsize(''P'') == 8 else 1)' 2>$null | Out-Null
        return $LASTEXITCODE -eq 0
    } finally { $ErrorActionPreference = $previous }
}

function Find-AgentPython {
    $base = [Environment]::GetEnvironmentVariable('ProgramW6432')
    if (!$base) { return $null }
    $candidates = @(Get-ChildItem -Path (Join-Path $base 'Python3*\python.exe') -ErrorAction SilentlyContinue |
        Sort-Object { [int]($_.Directory.Name -replace '\D', '') } -Descending)
    foreach ($candidate in $candidates) {
        if (Test-AgentPython $candidate.FullName) { return $candidate.FullName }
    }
    return $null
}

$python = Find-AgentPython
$uv = if ($python) { Join-Path (Split-Path -Parent $python) 'Scripts\uv.exe' } else { $null }
$needPython = !$python
$needUv = !$uv -or !(Test-Path -LiteralPath $uv -PathType Leaf)
if (!$Apply) {
    Write-Output ("Plan: Python {0}; uv {1}. No changes without -Apply." -f
        $(if ($needPython) { "$Version will be installed" } else { "found at $python" }),
        $(if ($needUv) { 'will be installed' } else { "found at $uv" }))
    return
}
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run the child installer as Administrator.'
}
if (![Environment]::Is64BitOperatingSystem) { throw 'Windows 10/11 64-bit is required.' }

if ($needPython) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $work = Join-Path ([IO.Path]::GetTempPath()) ('ogk-python-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $work | Out-Null
    try {
        $setup = Join-Path $work "python-$Version-amd64.exe"
        $url = "https://www.python.org/ftp/python/$Version/python-$Version-amd64.exe"
        Write-Output "Downloading Python $Version from python.org ..."
        Invoke-WebRequest -Uri $url -OutFile $setup -UseBasicParsing
        $signature = Get-AuthenticodeSignature -LiteralPath $setup
        if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'Python Software Foundation') {
            throw 'The downloaded Python installer is not signed by the Python Software Foundation.'
        }
        Write-Output "Installing Python $Version for all users (this can take a few minutes) ..."
        $arguments = @('/quiet', 'InstallAllUsers=1', 'Include_tcltk=1', 'Include_pip=1', 'PrependPath=0',
                       'Include_launcher=0', 'Include_test=0', 'Shortcuts=0')
        $process = Start-Process -FilePath $setup -ArgumentList $arguments -Wait -PassThru
        if ($process.ExitCode -notin 0, 3010) { throw "Python setup failed ($($process.ExitCode))." }
    } finally {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
    $python = Find-AgentPython
    if (!$python) { throw 'Python was installed but no all-users x64 Python with Tcl/Tk was found.' }
    $uv = Join-Path (Split-Path -Parent $python) 'Scripts\uv.exe'
}

if (!(Test-Path -LiteralPath $uv -PathType Leaf)) {
    Write-Output 'Installing uv ...'
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $python -m pip install --disable-pip-version-check --no-warn-script-location uv 2>&1 | ForEach-Object { "$_" }
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $previous }
    if ($code -ne 0 -or !(Test-Path -LiteralPath $uv -PathType Leaf)) { throw "uv install failed ($code)." }
}
Write-Output "PYTHON=$python"
Write-Output "UV=$uv"
