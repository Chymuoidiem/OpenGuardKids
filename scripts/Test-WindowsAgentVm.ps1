#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('CheckService','CheckChild','CheckCleanup')][string]$Stage = 'CheckService',
    [string]$ChildAccount
)
$ErrorActionPreference = 'Stop'
$name = 'OpenGuardKids'
$root = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) $name
$data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) $name
$service = Get-CimInstance Win32_Service -Filter "Name='$name'"
function Assert-Test([bool]$Condition,[string]$Message) {
    if (!$Condition) { throw "FAIL: $Message" }
    Write-Output "PASS: $Message"
}
if ($Stage -eq 'CheckCleanup') {
    $tray = Get-CimInstance Win32_Process -Filter "Name='pythonw.exe'" |
        Where-Object { $_.CommandLine -like '*OpenGuardKids*agent_bootstrap.py*tray*' }
    Assert-Test (($null -eq $service -or $service.State -eq 'Stopped') -and !$tray) 'Stopped service and no tray process'
    return
}
Assert-Test ($service.State -eq 'Running' -and $service.StartName -eq 'LocalSystem' -and $service.ProcessId -gt 0) 'SCM shows running service under LocalSystem'
if ($Stage -eq 'CheckChild') {
    if (!$ChildAccount) { throw 'Supply the VM child account as -ChildAccount.' }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $expected = (New-Object Security.Principal.NTAccount($ChildAccount)).Translate([Security.Principal.SecurityIdentifier]).Value
    Assert-Test ($identity.User.Value -eq $expected) 'Shell is running as the designated child'
    $session = (Get-Process -Id $PID).SessionId
    $tray = @(Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' AND SessionId=$session" |
        Where-Object { $_.CommandLine -like '*OpenGuardKids*agent_bootstrap.py*tray*' })
    Assert-Test ($session -gt 0 -and $tray.Count -eq 1) 'Exactly one tray runs in the interactive child session'
    $owner = Invoke-CimMethod -InputObject $tray[0] -MethodName GetOwnerSid
    Assert-Test ($owner.ReturnValue -eq 0 -and $owner.Sid -eq $expected) 'Tray uses the child SID'
    $couldRead = $false
    try { [IO.File]::ReadAllBytes((Join-Path $data 'config.json')) | Out-Null; $couldRead = $true }
    catch [UnauthorizedAccessException] {}
    Assert-Test (!$couldRead) 'Child cannot read protected ProgramData'
    $acl = Get-Acl -LiteralPath $root
    $canWrite = @($acl.Access | Where-Object {
        $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -eq 'S-1-5-32-545' -and
        ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::Write)
    }).Count
    Assert-Test (!$canWrite) 'Built-in Users cannot write the installed code directory'
    Write-Output 'MANUAL: verify the startup panel, shield icon, NT1–NT6 text and Windows lock screen using the runbook.'
} else {
    $process = Get-CimInstance Win32_Process -Filter "ProcessId=$($service.ProcessId)"
    Assert-Test ($process.SessionId -eq 0 -and $process.CommandLine -like '*agent_bootstrap.py*service*') 'Service is hosted in Session 0'
    $acl = Get-Acl -LiteralPath $data
    $sids = @($acl.Access | ForEach-Object {
        $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
    } | Sort-Object -Unique)
    Assert-Test ($acl.AreAccessRulesProtected -and $sids.Count -eq 2 -and $sids -contains 'S-1-5-18' -and
        $sids -contains 'S-1-5-32-544') 'ProgramData ACL is restricted to SYSTEM and administrators'
}
