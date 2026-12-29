# Host helper (dot-source): Hyper-V synthetic keyboard/mouse for OGK-Child-A, plus a console screenshot.
$script:ns = 'root\virtualization\v2'
$script:vmObj = Get-CimInstance -Namespace $ns -ClassName Msvm_ComputerSystem -Filter "ElementName='OGK-Child-A'"
$script:kb = Get-CimAssociatedInstance -InputObject $vmObj -ResultClassName Msvm_Keyboard
$script:mouse = Get-CimAssociatedInstance -InputObject $vmObj -ResultClassName Msvm_SyntheticMouse
function Send-Text([string]$t) { Invoke-CimMethod -InputObject $kb -MethodName TypeText -Arguments @{ asciiText = $t } | Out-Null }
function Send-Key([int]$code) { Invoke-CimMethod -InputObject $kb -MethodName TypeKey -Arguments @{ keyCode = [uint32]$code } | Out-Null }
function Send-Combo([int[]]$mods, [int]$code) {
    foreach ($m in $mods) { Invoke-CimMethod -InputObject $kb -MethodName PressKey -Arguments @{ keyCode = [uint32]$m } | Out-Null }
    Send-Key $code
    foreach ($m in $mods) { Invoke-CimMethod -InputObject $kb -MethodName ReleaseKey -Arguments @{ keyCode = [uint32]$m } | Out-Null }
}
function Send-Click([int]$x, [int]$y, [int]$button = 1) {
    Invoke-CimMethod -InputObject $mouse -MethodName SetAbsolutePosition -Arguments @{ horizontalPosition = [int32]$x; verticalPosition = [int32]$y } | Out-Null
    Start-Sleep -Milliseconds 200
    Invoke-CimMethod -InputObject $mouse -MethodName ClickButton -Arguments @{ buttonIndex = [uint32]$button } | Out-Null
}
function Save-Shot([string]$path) { & (Join-Path $PSScriptRoot 'vm-shot.ps1') -Out $path | Out-Null; $path }
# Virtual-key codes used: ENTER 0x0D, ESC 0x1B, TAB 0x09, WIN 0x5B, CTRL 0x11, SHIFT 0x10, ALT 0x12, SPACE 0x20
