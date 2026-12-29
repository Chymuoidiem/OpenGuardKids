#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Install','UpdateTrust','RemoveService')][string]$Action = 'Install',
    [string]$Origin,
    [string[]]$Pins,
    [string]$ChildAccount,
    [string]$CaPem,
    [string]$PythonExe,
    [string]$UvExe,
    [switch]$OfflineAdminRecovery,
    [switch]$Apply
)
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or ![Environment]::Is64BitProcess) {
    throw 'A 64-bit PowerShell process on Windows 10 or 11 is required.'
}
if ($PSVersionTable.PSEdition -ne 'Desktop') { throw 'Run with Windows PowerShell 5.1 (powershell.exe).' }
$source = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$programFiles = [Environment]::GetFolderPath('ProgramFiles')
$install = Join-Path $programFiles 'OpenGuardKids'
$data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'OpenGuardKids'
$name = 'OpenGuardKids'
if (!$Apply) {
    Write-Output "Plan: $Action for $name; code=$install; data=$data. No changes without -Apply."
    return
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Open an elevated Windows PowerShell window in an authorized VM.'
}

function Assert-NativeSuccess([string]$Step) {
    if ($LASTEXITCODE -ne 0) { throw "$Step failed ($LASTEXITCODE)." }
}

function Assert-PlainDirectory([string]$Path) {
    $item = Get-Item -LiteralPath $Path
    if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Expected a plain directory: $Path"
    }
}

function New-ProtectedDirectory([string]$Path, [bool]$UsersRead) {
    if (Test-Path -LiteralPath $Path) { throw "Directory already exists: $Path" }
    $security = New-Object Security.AccessControl.DirectorySecurity
    $owner = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
    $security.SetOwner($owner)
    $security.SetAccessRuleProtection($true, $false)
    foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
        $identity = New-Object Security.Principal.SecurityIdentifier($sid)
        $rule = New-Object Security.AccessControl.FileSystemAccessRule(
            $identity, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $security.AddAccessRule($rule)
    }
    if ($UsersRead) {
        $identity = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-545')
        $rule = New-Object Security.AccessControl.FileSystemAccessRule(
            $identity, 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $security.AddAccessRule($rule)
    }
    [IO.Directory]::CreateDirectory($Path, $security) | Out-Null
    Assert-PlainDirectory $Path
    $actual = Get-Acl -LiteralPath $Path
    if (!$actual.AreAccessRulesProtected -or $actual.GetOwner([Security.Principal.SecurityIdentifier]) -ne $owner) {
        throw "Unexpected ACL on $Path"
    }
}

function Assert-TrustArguments {
    $parsed = [Uri]$Origin
    if ($parsed.Scheme -ne 'https' -or !$parsed.Host -or $parsed.UserInfo -or
        $Origin -notmatch '^https://[^/?#]+$' -or $parsed.Port -eq 0) { throw 'Supply a bare HTTPS -Origin.' }
    if ($Pins.Count -lt 1 -or $Pins.Count -gt 2) { throw 'Supply one or two trusted SPKI pins.' }
    foreach ($pin in $Pins) {
        if ($pin -cnotmatch '^[A-Za-z0-9+/]{43}=$' -or [Convert]::FromBase64String($pin).Length -ne 32) {
            throw 'Each pin must be a base64 SHA-256 digest.'
        }
    }
    if ($CaPem -and !(Test-Path -LiteralPath $CaPem -PathType Leaf)) { throw 'CA file does not exist.' }
}

function Write-Trust([string]$Sid, $Existing = $null) {
    $utf8 = New-Object Text.UTF8Encoding($false)
    if ($CaPem) {
        Copy-Item -LiteralPath (Resolve-Path -LiteralPath $CaPem).Path -Destination (Join-Path $data 'ca.pem') -Force
    }
    $settings = @{ origin=$Origin; pins=@($Pins); sid=$Sid }
    if ($Existing.dns) { $settings.dns = $Existing.dns }
    if ($Existing.dns_auto) { $settings.dns_auto = $Existing.dns_auto }
    if ($Existing.https_lab) { $settings.https_lab = $Existing.https_lab }
    $configuration = $settings | ConvertTo-Json -Depth 8 -Compress
    [IO.File]::WriteAllText((Join-Path $data 'config.json'), $configuration, $utf8)
}

function Remove-AgentDirectory([string]$Path) {
    if ($Path -notin @($data, $install)) { throw "Unexpected installation path: $Path" }
    # SCM can report Stopped before Windows releases the last loaded .pyd.
    # Only retry our two fixed directories, rechecking them on every attempt.
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while (Test-Path -LiteralPath $Path -ErrorAction Stop) {
        $resolved = (Resolve-Path -LiteralPath $Path -ErrorAction Stop).Path
        if ($resolved -ine $Path) { throw "Unexpected installation path: $resolved" }
        Assert-PlainDirectory $resolved
        try {
            Remove-Item -LiteralPath $resolved -Recurse -Force -ErrorAction Stop
        } catch {
            if ($timer.Elapsed.TotalSeconds -ge 30 -or
                !($_.Exception -is [IO.IOException] -or $_.Exception -is [UnauthorizedAccessException])) {
                throw
            }
            Start-Sleep -Milliseconds 500
        }
        if ($timer.Elapsed.TotalSeconds -ge 30 -and (Test-Path -LiteralPath $Path -ErrorAction Stop)) {
            throw "Removal incomplete: $Path"
        }
    }
}

if ($Action -eq 'RemoveService') {
    foreach ($path in @($install, $data)) {
        if (Test-Path -LiteralPath $path) { Assert-PlainDirectory $path }
    }
    $service = Get-Service -Name $name -ErrorAction SilentlyContinue
    if ($OfflineAdminRecovery) {
        $confirmation = Read-Host 'Offline recovery does not revoke server credentials. Type REMOVE to continue'
        if ($confirmation -cne 'REMOVE') { throw 'Offline removal cancelled.' }
        Write-Warning 'Revoke the device in the parent dashboard after connectivity is restored.'
    } elseif (Test-Path -LiteralPath (Join-Path $data 'agent.sqlite3')) {
        $installedPython = Join-Path $install '.venv\Scripts\python.exe'
        & $installedPython -I -S (Join-Path $install 'agent_bootstrap.py') authorize-uninstall
        Assert-NativeSuccess 'Parent authorization'
    }
    if ($service -and $service.Status -ne 'Stopped') {
        Stop-Service -Name $name -ErrorAction Stop
        $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
    }
    if (Test-Path -LiteralPath (Join-Path $data 'f2-network-backup.json')) {
        & (Join-Path $PSScriptRoot 'Set-F2LabNetwork.ps1') -Action Restore -Apply
    }
    # The service removes its firewall rules when it stops; this covers a service that crashed.
    & netsh.exe advfirewall firewall delete rule 'name=OpenGuard Kids - QUIC (UDP 443)' | Out-Null
    & netsh.exe advfirewall firewall delete rule 'name=OpenGuard Kids - direct DNS (53, 853)' | Out-Null
    if (Test-Path -LiteralPath (Join-Path $data 'config.json')) {
        $currentSettings = Get-Content -Raw -LiteralPath (Join-Path $data 'config.json') | ConvertFrom-Json
        if ($currentSettings.https_lab) {
            Write-Warning 'Restore the manually configured lab browser profile to direct access and remove its lab CA by thumbprint before removing the files.'
            if ((Read-Host 'Type LAB-RESTORED after restoring the lab browser profile and lab CA') -cne 'LAB-RESTORED') {
                throw 'Complete the lab browser and CA restoration before continuing.'
            }
        }
    }
    if ($service) {
        & sc.exe delete $name
        Assert-NativeSuccess 'Service removal'
    }
    Remove-AgentDirectory $data
    Remove-AgentDirectory $install
    Write-Output "OpenGuard Kids was removed."
    return
}

Assert-TrustArguments
if ($Action -eq 'UpdateTrust') {
    Assert-PlainDirectory $data
    $previous = Get-Content -Raw -LiteralPath (Join-Path $data 'config.json') | ConvertFrom-Json
    if ($Origin -cne $previous.origin) { throw 'Trust rotation must preserve the origin; use a fresh deployment for a different origin.' }
    $trusted = @($previous.pins | Where-Object { $Pins -ccontains $_ })
    if (!$trusted.Count) { throw 'Keep a shared old/new pin during each rotation step.' }
    Stop-Service -Name $name
    Write-Trust $previous.sid $previous
    Start-Service -Name $name
    return
}

if (!$ChildAccount -or !$PythonExe -or !$UvExe) { throw 'Supply -ChildAccount, -PythonExe and -UvExe.' }
if (Get-Service -Name $name -ErrorAction SilentlyContinue) { throw 'Service is already registered.' }
if ((Test-Path -LiteralPath $install) -or (Test-Path -LiteralPath $data)) {
    throw 'Installation directories already exist. Inspect them before attempting a fresh install.'
}
$python = (Resolve-Path -LiteralPath $PythonExe).Path
$uv = (Resolve-Path -LiteralPath $UvExe).Path
$pf64 = [Environment]::GetEnvironmentVariable('ProgramW6432')
if (!$pf64 -or !$python.StartsWith($pf64 + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Use an all-users x64 Python installation in Program Files.'
}
& $python -I -c 'import struct,sys,tkinter; assert sys.version_info >= (3,11) and struct.calcsize(''P'') == 8'
Assert-NativeSuccess 'Python and Tk check'
$sid = (New-Object Security.Principal.NTAccount($ChildAccount)).Translate(
    [Security.Principal.SecurityIdentifier]).Value
if ($sid -notmatch '^S-1-5-21-' -or $sid.EndsWith('-500')) { throw 'Use a standard local or domain Windows account.' }

$created = @()
$serviceCreated = $false
try {
    $created += $install
    New-ProtectedDirectory $install $true
    $created += $data
    New-ProtectedDirectory $data $false
    Write-Trust $sid
    foreach ($file in @('pyproject.toml','uv.lock','agent_bootstrap.py')) {
        Copy-Item -LiteralPath (Join-Path $source $file) -Destination $install
    }
    $installedScripts = Join-Path $install 'scripts'
    New-Item -ItemType Directory -Path $installedScripts | Out-Null
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Set-F2LabNetwork.ps1') -Destination $installedScripts
    foreach ($relative in @('agent','server','server\app')) {
        $to = Join-Path $install $relative
        New-Item -ItemType Directory -Path $to | Out-Null
        Get-ChildItem -LiteralPath (Join-Path $source $relative) -File | Where-Object { $_.Extension -eq '.py' -or $_.Name -eq 'domain_catalog.csv' } | Copy-Item -Destination $to
    }
    Copy-Item -LiteralPath (Join-Path $source 'agent\study_extension') -Destination (Join-Path $install 'agent\study_extension') -Recurse
    $previousVenv = $env:UV_PROJECT_ENVIRONMENT
    try {
        $env:UV_PROJECT_ENVIRONMENT = Join-Path $install '.venv'
        Push-Location $install
        try {
            & $uv sync --locked --no-install-project --no-dev --no-managed-python --python $python --link-mode copy --compile-bytecode
            Assert-NativeSuccess 'Dependency install'
        } finally { Pop-Location }
    } finally { $env:UV_PROJECT_ENVIRONMENT = $previousVenv }
    $hostExe = Join-Path $install '.venv\Scripts\python.exe'
    $bootstrap = Join-Path $install 'agent_bootstrap.py'
    & $hostExe -I -c 'import servicemanager,win32ts,tkinter'
    Assert-NativeSuccess 'Installed runtime check'
    # The SCM allows a new service 30 s to connect. Compile the agent and import it once with
    # the service's own interpreter now, so the first start does not compile or scan ~500 files.
    & $python -I -m compileall -q (Join-Path $install 'agent') (Join-Path $install 'server')
    Assert-NativeSuccess 'Bytecode compile'
    & $python -I -S $bootstrap warmup
    Assert-NativeSuccess 'Service warm-up'

    $binPath = '"' + $python + '" -I -S "' + $bootstrap + '" service'
    $parameters = @{
        Name=$name; BinaryPathName=$binPath; DisplayName='OpenGuard Kids'; StartupType='Automatic'
        Description='OpenGuard Kids: Vietnamese tray and parent policy service.'
    }
    New-Service @parameters | Out-Null
    $serviceCreated = $true
    & sc.exe failure $name 'reset=' 86400 'actions=' 'restart/5000/restart/30000'
    Assert-NativeSuccess 'SCM recovery setup'
    & sc.exe failureflag $name 1
    Assert-NativeSuccess 'SCM recovery failure flag'
    try {
        Start-Service -Name $name
    } catch {
        # A slow first start (antivirus, cold disk) can exceed the SCM's 30 s; the second is warm.
        Write-Warning ('Service did not start in time; retrying once. ' + $_.Exception.Message)
        Start-Sleep -Seconds 3
        Start-Service -Name $name
    }
} catch {
    Write-Warning 'Installation failed; removing the service and directories created by this run.'
    if ($serviceCreated) {
        Stop-Service -Name $name -ErrorAction SilentlyContinue
        & sc.exe delete $name | Out-Null
    }
    foreach ($path in @($data, $install)) {
        if ($created -contains $path -and (Test-Path -LiteralPath $path)) {
            Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    throw
}
Get-CimInstance -ClassName Win32_Service -Filter "Name='$name'" | Select-Object Name,State,StartName,ProcessId
