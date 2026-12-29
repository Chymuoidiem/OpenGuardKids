"""The child's Windows had notifications of the tray icon switched off (Enabled=0). Put the Windows default back in the VM and look at one block notice."""
from zlab import *
log = Log(EV / "Z2-warnings" / "Z2-notify.log"); ps = PS(); child_session(ps); out = EV / "Z2-warnings"
KEY = r"$sid=(New-Object Security.Principal.NTAccount('ogk.child')).Translate([Security.Principal.SecurityIdentifier]).Value; $k=\"Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\"; ".replace('\\"', '"')
SHOW = KEY + r"Get-ChildItem $k | ForEach-Object { $_.PSChildName + ' Enabled=' + $_.GetValue('Enabled') + ' count=' + $_.GetValue('PeriodicNotificationCount') }"
log("before:\n" + ps.guest(SHOW))
log("set to the Windows default:\n" + ps.guest(KEY + r"Get-ChildItem $k | Where-Object { $_.PSChildName -like 'NotifyIconGeneratedAumid*' } | ForEach-Object { Remove-ItemProperty -LiteralPath ($k + '\' + $_.PSChildName) -Name Enabled -ErrorAction SilentlyContinue }; " + SHOW))
for i, name in enumerate(("simulated-block-07.test", "simulated-block-08.test")):
    t = time.time(); as_child(ps, f"cmd /c 'nslookup {name} 2>nul' | Out-Null"); log(f"child asks {name}")
    for k in range(4): time.sleep(.6); ps.shot(LAB / "shots" / f"notify-{i}-{k}.png")
    time.sleep(6)
log("after:\n" + ps.guest(SHOW))
