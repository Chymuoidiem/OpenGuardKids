# OpenGuard Kids lab: run queued scripts inside OGK-Child-A through PowerShell Direct.
# The guest admin credential is typed once by the user in the Windows dialog and kept ONLY in this
# process's memory: never written to disk, never logged. Create lab\queue\STOP to end the runner.
param(
    [string]$VmName = 'OGK-Child-A',
    [string]$Queue = (Join-Path $PSScriptRoot '..\queue')
)
$ErrorActionPreference = 'Stop'
$Queue = (Resolve-Path $Queue).Path
$log = Join-Path $Queue 'runner.log'
function Log($text) { ("[{0}] {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $text) | Out-File $log -Append -Encoding utf8 }

if ($env:OGK_GUEST_PASSWORD) {
    # Unattended run (user approved 2026-12-23): password handed over in this process's environment only, then wiped.
    $cred = New-Object System.Management.Automation.PSCredential('ogkadmin', (ConvertTo-SecureString $env:OGK_GUEST_PASSWORD -AsPlainText -Force))
    Remove-Item Env:\OGK_GUEST_PASSWORD
} else {
    $cred = Get-Credential -UserName 'ogkadmin' -Message "OpenGuard Kids lab runner: admin account INSIDE the VM $VmName. Kept in memory only."
}
if (-not $cred) { Log 'No credential entered; exiting.'; exit 1 }
try {
    $name = Invoke-Command -VMName $VmName -Credential $cred -ScriptBlock {
        New-Item -ItemType Directory -Force -Path C:\lab\jobs, C:\lab\out | Out-Null; $env:COMPUTERNAME }
    Log "READY: PowerShell Direct to $VmName works (guest $name)."
    'ready' | Out-File (Join-Path $Queue 'runner.ready') -Encoding ascii
} catch { Log "Credential check failed: $($_.Exception.Message)"; exit 2 }

while (-not (Test-Path (Join-Path $Queue 'STOP'))) {
    $jobs = @(Get-ChildItem $Queue -Filter '*.job.ps1' | Sort-Object Name)
    foreach ($job in $jobs) {
        $id = $job.Name -replace '\.job\.ps1$', ''
        $result = Join-Path $Queue "$id.result.txt"
        Log "START $id"
        try {
            $s = New-PSSession -VMName $VmName -Credential $cred
            try {
                Copy-Item -ToSession $s -Path $job.FullName -Destination "C:\lab\jobs\$($job.Name)" -Force
                $output = Invoke-Command -Session $s -ArgumentList "C:\lab\jobs\$($job.Name)" -ScriptBlock {
                    param($path) powershell -NoProfile -ExecutionPolicy Bypass -File $path 2>&1 | Out-String -Width 400 }
                $output | Out-File $result -Encoding utf8
                $back = Join-Path $Queue "returned\$id"
                New-Item -ItemType Directory -Force -Path $back | Out-Null
                $hasOut = Invoke-Command -Session $s -ArgumentList $id -ScriptBlock { param($i) Test-Path "C:\lab\out\$i" }
                if ($hasOut) { Copy-Item -FromSession $s -Path "C:\lab\out\$id\*" -Destination $back -Recurse -Force }
            } finally { Remove-PSSession $s }
            Log "END $id"
        } catch {
            "RUNNER ERROR: $($_.Exception.Message)" | Out-File $result -Append -Encoding utf8
            Log "FAIL $id : $($_.Exception.Message)"
        }
        Move-Item $job.FullName (Join-Path $Queue "done\$($job.Name)") -Force
    }
    Start-Sleep -Milliseconds 500
}
Log 'STOP file found; runner exits and forgets the credential.'
