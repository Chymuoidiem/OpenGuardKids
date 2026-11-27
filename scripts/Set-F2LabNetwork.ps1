#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Enable','Restore','Auto','AutoOff')][string]$Action = 'Enable',
    [string]$InterfaceAlias,
    [string]$Upstream,
    [ValidateRange(1,65535)][int]$UpstreamPort = 53,
    [switch]$ManageBrowserDns,
    [switch]$AllowAdditionalAdapters,
    [switch]$Apply,
    [switch]$SkipRestart
)
$ErrorActionPreference = 'Stop'
$data = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'OpenGuardKids'
$config = Join-Path $data 'config.json'
$backup = Join-Path $data 'f2-network-backup.json'
$name = 'OpenGuardKids'
$mode = 'DnsOverHttpsMode'
$browserKeys = @('HKLM:\SOFTWARE\Policies\Google\Chrome','HKLM:\SOFTWARE\Policies\Microsoft\Edge')
if (!$Apply) {
    Write-Output "Plan: $Action for F2 lab DNS. No changes without -Apply."
    return
}
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run as Administrator in the authorized Windows lab.'
}
if (!(Test-Path -LiteralPath $config)) { throw 'Install the OpenGuard Kids service first.' }
if ((Get-Item -LiteralPath $data).Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw 'Invalid OpenGuard Kids data directory.'
}

function Save-Json($Object, [string]$Path) {
    $pending = $Path + '.pending'
    [IO.File]::WriteAllText($pending, ($Object | ConvertTo-Json -Depth 10 -Compress),
                            [Text.UTF8Encoding]::new($false))
    if ([IO.File]::Exists($Path)) {
        [IO.File]::Replace($pending, $Path, [NullString]::Value)
    } else {
        [IO.File]::Move($pending, $Path)
    }
}
function Invoke-Netsh([string[]]$Arguments) {
    & netsh.exe @Arguments | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Windows DNS configuration failed.' }
}
function Set-DnsFamily($Index, $Family, [string[]]$Addresses) {
    $base = @('interface', $Family)
    if (!$Addresses.Count) {
        Invoke-Netsh ($base + @('set','dnsservers',"name=$Index",'source=dhcp'))
        return
    }
    Invoke-Netsh ($base + @('set','dnsservers',"name=$Index",'source=static',
                            "address=$($Addresses[0])",'validate=no'))
    for ($i=1; $i -lt $Addresses.Count; $i++) {
        Invoke-Netsh ($base + @('add','dnsservers',"name=$Index","address=$($Addresses[$i])",
                                "index=$($i+1)",'validate=no'))
    }
}
function Get-StaticDns($Guid, $Family) {
    $service = if ($Family -eq 'ipv4') { 'Tcpip' } else { 'Tcpip6' }
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$service\Parameters\Interfaces\$Guid"
    $values = Get-ItemProperty -LiteralPath $key -Name NameServer -ErrorAction SilentlyContinue
    @(([string]$values.NameServer -split '[,\s;]+') | Where-Object { $_ })
}
function Restore-Network($Manifest) {
    foreach ($entry in @($Manifest.adapters)) {
        $adapter = @(Get-NetAdapter -IncludeHidden | Where-Object { [string]$_.InterfaceGuid -eq $entry.guid })
        if ($adapter.Count -ne 1) { throw "Reattach the backed-up interface $($entry.guid) and retry Restore." }
        Set-DnsFamily $adapter[0].ifIndex ipv4 @($entry.ipv4 | Where-Object { $_ })
        Set-DnsFamily $adapter[0].ifIndex ipv6 @($entry.ipv6 | Where-Object { $_ })
    }
    foreach ($entry in $Manifest.browsers) {
        if ($entry.exists) {
            New-Item -Path $entry.path -Force | Out-Null
            New-ItemProperty -Path $entry.path -Name $mode -Value $entry.value -PropertyType String -Force | Out-Null
        } elseif (Test-Path -LiteralPath $entry.path) {
            Remove-ItemProperty -LiteralPath $entry.path -Name $mode -ErrorAction SilentlyContinue
        }
    }
    Clear-DnsClientCache
    $settings = Get-Content -Raw -LiteralPath $config | ConvertFrom-Json
    $settings.PSObject.Properties.Remove('dns')
    if ($Manifest.previous_dns) { $settings | Add-Member -NotePropertyName dns -NotePropertyValue $Manifest.previous_dns }
    Save-Json $settings $config
    if (!$SkipRestart -and (Get-Service -Name $name -ErrorAction SilentlyContinue).Status -eq 'Running') {
        Restart-Service -Name $name
    }
    Remove-Item -LiteralPath $backup
}

function Restart-IfRunning {
    if (!$SkipRestart -and (Get-Service -Name $name -ErrorAction SilentlyContinue).Status -eq 'Running') {
        Restart-Service -Name $name
    }
}

if ($Action -eq 'Restore') {
    if (Test-Path -LiteralPath $backup) {
        Restore-Network (Get-Content -Raw -LiteralPath $backup | ConvertFrom-Json)
    }
    return
}

if ($Action -eq 'AutoOff') {
    $settings = Get-Content -Raw -LiteralPath $config | ConvertFrom-Json
    $settings.PSObject.Properties.Remove('dns_auto')
    Save-Json $settings $config
    if (Test-Path -LiteralPath $backup) {
        Restore-Network (Get-Content -Raw -LiteralPath $backup | ConvertFrom-Json)
    } else {
        Restart-IfRunning
    }
    Write-Output 'Website filtering disabled; original DNS kept or restored.'
    return
}

$address = $null
if (!$InterfaceAlias -or ![Net.IPAddress]::TryParse($Upstream,[ref]$address) -or
    ([Net.IPAddress]::IsLoopback($address) -and $UpstreamPort -eq 53) -or
    $address.Equals([Net.IPAddress]::Any) -or $address.Equals([Net.IPAddress]::IPv6Any)) {
    throw 'Supply the lab interface alias and a separate upstream resolver IP.'
}
$adapter = @(Get-NetAdapter | Where-Object { $_.Name -ceq $InterfaceAlias -and $_.Status -eq 'Up' })
$other = @(Get-NetAdapter | Where-Object { $_.Name -cne $InterfaceAlias -and $_.Status -eq 'Up' })
if ($adapter.Count -ne 1) { throw "Network adapter '$InterfaceAlias' is not active." }
if ($other.Count -and !$AllowAdditionalAdapters) { throw 'Use a lab guest with a single active network adapter.' }

if ($Action -eq 'Auto') {
    $settings = Get-Content -Raw -LiteralPath $config | ConvertFrom-Json
    $auto = @{ interface=$InterfaceAlias; upstream=$address.ToString(); port=$UpstreamPort
               manage_browser_dns=[bool]$ManageBrowserDns; allow_additional_adapters=[bool]$AllowAdditionalAdapters }
    $settings | Add-Member -NotePropertyName dns_auto -NotePropertyValue $auto -Force
    Save-Json $settings $config
    Restart-IfRunning
    if ($other.Count) {
        Write-Warning "Other active adapters are not filtered: $(($other | ForEach-Object Name) -join ', ')"
    }
    Write-Output "Website filtering saved for '$InterfaceAlias' (upstream $($address.ToString())). DNS switches to the agent while the child's tray runs."
    return
}

if (Test-Path -LiteralPath $backup) { throw 'Restore the previous lab network configuration first.' }
$guid = ([Guid]$adapter[0].InterfaceGuid).ToString('B')
$settings = Get-Content -Raw -LiteralPath $config | ConvertFrom-Json
$browsers = @()
if ($ManageBrowserDns) {
    $browsers = @(foreach ($key in $browserKeys) {
        $previous = Get-ItemProperty -LiteralPath $key -Name $mode -ErrorAction SilentlyContinue
        if ($null -ne $previous -and (Get-Item -LiteralPath $key).GetValueKind($mode) -ne 'String') {
            throw 'Unexpected existing browser DNS policy type.'
        }
        @{ path=$key; exists=$null -ne $previous; value=$previous.$mode }
    })
}
$manifest = @{
    adapters=@(@{ guid=$guid; ipv4=@(Get-StaticDns $guid ipv4); ipv6=@(Get-StaticDns $guid ipv6) })
    browsers=$browsers; previous_dns=$settings.dns
}
Save-Json $manifest $backup
try {
    $settings | Add-Member -NotePropertyName dns -NotePropertyValue @{ upstream=$address.ToString(); port=$UpstreamPort } -Force
    Save-Json $settings $config
    if (!$SkipRestart) { Restart-Service -Name $name }
    $ready = $false
    for ($attempt = 0; $attempt -lt 60 -and !$ready; $attempt++) {
        $probe = New-Object Net.Sockets.TcpClient
        try {
            $probe.Connect('127.0.0.1', 53)
            $ready = $true
        } catch [Net.Sockets.SocketException] {
            Start-Sleep -Milliseconds 250
        } finally { $probe.Dispose() }
    }
    if (!$ready) { throw 'Start the tray in the managed child console before enabling lab DNS.' }
    Set-DnsFamily $adapter[0].ifIndex ipv4 @('127.0.0.1')
    Invoke-Netsh @('interface','ipv6','set','dnsservers',"name=$($adapter[0].ifIndex)",
                   'source=static','address=none','validate=no')
    foreach ($entry in $browsers) {
        New-Item -Path $entry.path -Force | Out-Null
        New-ItemProperty -Path $entry.path -Name $mode -Value 'off' -PropertyType String -Force | Out-Null
    }
    Clear-DnsClientCache
} catch {
    if (Test-Path -LiteralPath $backup) {
        Restore-Network (Get-Content -Raw -LiteralPath $backup | ConvertFrom-Json)
    }
    throw
}
