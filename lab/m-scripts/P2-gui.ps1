# Host: open 10 allowed Wikipedia articles as Edge tabs in the VM console (child session) and scroll them.
$ns = 'root\virtualization\v2'
$vm = Get-CimInstance -Namespace $ns -ClassName Msvm_ComputerSystem -Filter "ElementName='OGK-Child-A'"
$kb = Get-CimAssociatedInstance -InputObject $vm -ResultClassName Msvm_Keyboard
function Key($code) { Invoke-CimMethod -InputObject $kb -MethodName TypeKey -Arguments @{ keyCode = [uint32]$code } | Out-Null }
$pages = 'Domain_Name_System', 'Hyper-V', 'Internet_protocol_suite', 'Transport_Layer_Security', 'Packet_analyzer',
         'Network_address_translation', 'Firewall_(computing)', 'Proxy_server', 'Network_time_protocol', 'Child_development'
foreach ($p in $pages) {
    Invoke-CimMethod -InputObject $kb -MethodName PressKey -Arguments @{ keyCode = [uint32]0x5B } | Out-Null   # Win
    Key 0x52                                                                                                  # R
    Invoke-CimMethod -InputObject $kb -MethodName ReleaseKey -Arguments @{ keyCode = [uint32]0x5B } | Out-Null
    Start-Sleep -Milliseconds 900
    Invoke-CimMethod -InputObject $kb -MethodName TypeText -Arguments @{ asciiText = "msedge https://en.wikipedia.org/wiki/$p" } | Out-Null
    Key 0x0D
    "[{0}] opened {1}" -f (Get-Date -Format 'HH:mm:ss.fff'), $p
    Start-Sleep -Seconds 3
}
$end = (Get-Date).AddSeconds(20)
while ((Get-Date) -lt $end) { Key 0x22; Start-Sleep -Milliseconds 700 }   # PageDown
"[{0}] scrolling done" -f (Get-Date -Format 'HH:mm:ss.fff')
