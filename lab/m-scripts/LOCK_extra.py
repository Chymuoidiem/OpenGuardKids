"""Timed lock: expiry, network loss, reboot without network, cancel; then T4 (reboot offline without a lock).
Usage: LOCK_extra.py <out dir> <device id>"""
import sys, time
from pathlib import Path
from vmlab import *
out, device = Path(sys.argv[1]), sys.argv[2]
log = Log(out / "LOCK-extra.log"); ps = PS(); api = parent(); _, off = ps.offset()
def fmt(rows): return [(datetime.datetime.fromtimestamp(a - off).strftime("%H:%M:%S.%f")[:-3], "LOCKED" if b else "unlocked") for a, b in rows]
def try_signin(w, label, settle=7):
    n = len(w.rows()); ps.signin(); time.sleep(settle); r = w.rows(); log(f"{label}: sign-in events {fmt(r[n:])}; now {'LOCKED' if r[-1][1] else 'unlocked'}"); return r[-1][1] == 0
def nic(on): ps(f"{'Connect' if on else 'Disconnect'}-VMNetworkAdapter -VMName {VM}" + (" -SwitchName OGK-LAN" if on else "")); log("NIC " + ("CONNECTED" if on else "DISCONNECTED"))
def reboot():
    log("guest reboot"); ps.guest("Restart-Computer -Force"); time.sleep(25); ps.connect(); time.sleep(15); log("guest is back")
def first_signin():
    ps.signin(); end = time.time() + 60
    while time.time() < end:
        if "ogk.child" in ps.guest("(query user 2>$null) -join ' '") : return True
        time.sleep(1)
    return False
try:
    w = Watch(ps, "lock-extra1", 1500)
    applied(api, command(api, device, "cancel_lock")["id"])
    if w.rows()[-1][1]: try_signin(w, "prepare")
    log("== A expiry: lock_now ttl 60"); c = command(api, device, "lock_now", 60); w.wait(lambda r: r[-1][1] == 1, 15); log(f"ack {applied(api, c['id'])}, expires in {c['expires_at'] - time.time():.0f} s")
    try_signin(w, "A during the lock"); time.sleep(max(0, c["expires_at"] - time.time() + 3)); log(f"A after expiry: {'PASS' if try_signin(w, 'A after expiry') else 'FAIL'}")
    log("== B network loss: lock_now ttl 1200, then NIC off"); c = command(api, device, "lock_now", 1200); w.wait(lambda r: r[-1][1] == 1, 15); log(f"ack {applied(api, c['id'])}")
    nic(False); time.sleep(20); log(f"B offline sign-in: {'FAIL' if try_signin(w, 'B offline +20 s') else 'PASS (locked again)'}")
    time.sleep(30); log(f"B offline sign-in: {'FAIL' if try_signin(w, 'B offline +60 s') else 'PASS (locked again)'}"); ps.shot(out / "LOCK-B-offline.png"); w.stop()
    log("== C reboot without network while the lock runs"); reboot(); ps.shot(out / "LOCK-C-before-signin.png"); log(f"signed in: {first_signin()}")
    w = Watch(ps, "lock-extra2", 1500); time.sleep(20); log(f"C events after first sign-in: {fmt(w.rows())}")
    log(f"C second sign-in: {'FAIL' if try_signin(w, 'C second sign-in', 10) else 'PASS (locked again)'}"); ps.shot(out / "LOCK-C-after.png")
    log("== D back online, cancel"); nic(True); c = command(api, device, "cancel_lock"); log(f"D cancel ack {applied(api, c['id'], 55)}"); log(f"D after cancel: {'PASS' if try_signin(w, 'D') else 'FAIL'}"); w.stop()
    log("== T4 reboot without network, no lock"); nic(False); time.sleep(5); reboot(); log(f"signed in: {first_signin()}")
    w = Watch(ps, "lock-extra3", 600); time.sleep(45); log(f"T4 events: {fmt(w.rows())}"); ps.shot(out / "T4-offline-desktop.png")
    log("T4 agent.log: " + ps.guest(r'Get-Content "$env:ProgramData\OpenGuardKids\agent.log" -Tail 5')); w.stop()
finally:
    nic(True); time.sleep(15); log("end; heartbeat check " + str((api('GET', '/devices/' + device)[1] or {}).get('status')))
