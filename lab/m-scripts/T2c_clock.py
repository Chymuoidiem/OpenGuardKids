"""D104: two separate forward clock changes in the VM must give two agent.clock_tamper audits. Hyper-V time sync and W32Time
are off only during the test and restored afterwards. Usage: T2c_clock.py <out dir> <device id>"""
import sqlite3, sys, time
from pathlib import Path
from vmlab import *
out, device = Path(sys.argv[1]), sys.argv[2]
log = Log(out / "T2c-clock.log"); ps = PS(); t0 = int(time.time())
def db(q, *a):
    c = sqlite3.connect(f"file:{(MAIN/'data'/'lan.sqlite3').as_posix()}?mode=ro", uri=True)
    try: return c.execute(q, a).fetchall()
    finally: c.close()
def snap(label):
    log(f"{label}: guest {ps.guest('(Get-Date).ToString(chr) '.replace('chr', repr('yyyy-MM-dd HH:mm:ss'))).strip()}; presence {db('select agent_state, quota_used_sec from agent_presence where device_id=?', device)}; ledgers {db('select day, consumed_sec from quota_accounts where child_id=? and day>=? order by day', CHILD, datetime.date.today().isoformat())}; "
        f"clock audits {[(a, ts - t0) for a, ts in db('select action, timestamp from audit_logs where timestamp>=? and action like ? order by timestamp', t0, 'agent.%')]}")
mode = ps.guest("(Get-CimInstance Win32_Service -Filter \"Name='W32Time'\").StartMode").strip()
sync = "Get-VMIntegrationService -VMName OGK-Child-A | Where-Object Id -like '*2497F4DE-E9FA-4204-80E4-4B75C46419C0'"
def restore_time(): ps.guest(f"Set-Date ([DateTimeOffset]::FromUnixTimeMilliseconds({int(time.time()*1000)}).LocalDateTime) | Out-Null")
log(f"W32Time start mode {mode}; host sync: {ps(f'({sync}).Enabled')}")
try:
    ps(f"{sync} | Disable-VMIntegrationService"); ps.guest("Stop-Service W32Time -Force; Set-Service W32Time -StartupType Disabled")
    snap("before")
    for i in (1, 2):
        ps.guest("Set-Date (Get-Date).AddDays(1) | Out-Null"); log(f"change {i}: +1 day"); time.sleep(25); snap(f"change {i} +25 s")
        restore_time(); log(f"change {i}: restored"); time.sleep(20); snap(f"restored {i}")
finally:
    restore_time(); ps.guest(f"Set-Service W32Time -StartupType {'Automatic' if mode == 'Auto' else mode}; Start-Service W32Time"); ps(f"{sync} | Enable-VMIntegrationService")
    log(f"cleanup: W32Time {ps.guest('Get-Service W32Time | ForEach-Object { $_.Status.ToString() + chr + $_.StartType }'.replace('chr', repr(' ')))}; host sync {ps(f'({sync}).Enabled')}; offset {ps.offset()[1]*1000:.0f} ms")
