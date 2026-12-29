# Keep the child's console session "active" (GetLastInputInfo) during fault tests: move the VM's synthetic mouse
# every 20 s between two points. No clicks, no keys. Stops when lab\queue\STOP-JIGGLE exists.
$ns = 'root\virtualization\v2'
$vm = Get-CimInstance -Namespace $ns -ClassName Msvm_ComputerSystem -Filter "ElementName='OGK-Child-A'"
$mouse = Get-CimAssociatedInstance -InputObject $vm -ResultClassName Msvm_SyntheticMouse
$stop = Join-Path $PSScriptRoot '..\queue\STOP-JIGGLE'
$log = Join-Path $PSScriptRoot '..\queue\jiggle.log'
$i = 0
while (-not (Test-Path $stop)) {
    $x = 560 + 40 * ($i % 2); $i++
    $r = Invoke-CimMethod -InputObject $mouse -MethodName SetAbsolutePosition -Arguments @{ horizontalPosition = [int32]$x; verticalPosition = [int32]500 }
    ("[{0}] move x={1} rc={2}" -f (Get-Date -Format 'HH:mm:ss'), $x, $r.ReturnValue) | Out-File $log -Append -Encoding utf8
    Start-Sleep -Seconds 20
}
