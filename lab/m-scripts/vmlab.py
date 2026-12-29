"""Host helpers for the 28/12 tests: parent API (password from env OGK_PARENT_PASSWORD), a persistent elevated PowerShell
holding the VM keyboard and one PowerShell Direct session (guest password from env OGK_GUEST_PASSWORD), log."""
import datetime, os, subprocess, sys, time, uuid
from pathlib import Path
HERE = Path(__file__).resolve().parent
MAIN = Path(r"C:\Users\Admin\Documents\Coding\Project MMT\OpenGuardKids-main")
VM = "OGK-Child-A"
CHILD = "a838ab6d-4f76-4dce-895a-0a02a0a71673"
sys.path.insert(0, str(MAIN / "scripts"))
from benchmark_m4 import ParentAPI  # noqa: E402

class Log:
    def __init__(self, path): self.f = open(path, "a", encoding="utf-8")
    def __call__(self, text):
        line = f"[{datetime.datetime.now().isoformat(timespec='milliseconds')}] {text}"
        print(line, flush=True); self.f.write(line + "\n"); self.f.flush()

class PS:
    def __init__(self):
        self.p = subprocess.Popen(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", "-"], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace", bufsize=1)
        self("[Console]::OutputEncoding=[Text.Encoding]::UTF8")
        self(f". '{HERE / 'vm-input.ps1'}'")
        self("$cred=New-Object System.Management.Automation.PSCredential('ogkadmin',(ConvertTo-SecureString $env:OGK_GUEST_PASSWORD -AsPlainText -Force))")
        self.connect()
    def __call__(self, cmd):
        tag = uuid.uuid4().hex
        self.p.stdin.write(f"{cmd}; Write-Output '{tag}'\n\n"); self.p.stdin.flush()
        out = []
        while True:
            line = self.p.stdout.readline()
            if not line: raise RuntimeError("powershell ended: " + "".join(out))
            if tag in line: return "".join(out).strip()
            out.append(line)
    def connect(self, wait=240):
        end = time.time() + wait
        while time.time() < end:
            r = self(f"$s=$null; try {{ $s=New-PSSession -VMName {VM} -Credential $cred -ErrorAction Stop; 'UP' }} catch {{ 'down' }}")
            if r.endswith("UP"): return
            time.sleep(3)
        raise RuntimeError("guest did not come up")
    def guest(self, block): return self(f"Invoke-Command -Session $s {{ {block} }} | Out-String -Width 300")
    def offset(self, n=30):
        r = self("$best=$null; 1..%d | %% { $a=[DateTime]::UtcNow; $g=Invoke-Command -Session $s {[DateTime]::UtcNow.Ticks}; $b=[DateTime]::UtcNow; $r=($b-$a).TotalMilliseconds; $o=($g-($a.Ticks+$b.Ticks)/2)/10000; if(!$best -or $r -lt $best[0]){$best=@($r,$o)} }; [string]::Format([Globalization.CultureInfo]::InvariantCulture,'{0} {1}',$best[0],$best[1])" % n)
        rtt, off = map(float, r.split()[-2:]); return rtt / 1000, off / 1000
    def signin(self): self("Send-Key 0x20; Start-Sleep -Milliseconds 2500; Send-Text $env:OGK_CHILD_PASSWORD; Send-Key 0x0D")
    def shot(self, path): self(f"Save-Shot '{path}' | Out-Null")

class Watch:
    """lock_watch.py in the guest; rows() -> [(guest_epoch, locked)]"""
    def __init__(self, ps, name, seconds):
        self.ps, self.csv = ps, rf"C:\lab\out\{name}.csv"
        ps(f"Copy-Item -ToSession $s '{HERE / 'lock_watch.py'}' C:\\lab\\lock_watch.py -Force")
        text = ps.guest("(query user 2>$null | Select-String 'ogk.child').Line")
        self.session = int(next(t for t in text.split() if t.isdigit()))
        ps.guest(rf"Remove-Item {self.csv},{self.csv}.stop -ErrorAction SilentlyContinue; Start-Process -WindowStyle Hidden -FilePath 'C:\Program Files\OpenGuardKids\.venv\Scripts\python.exe' -ArgumentList 'C:\lab\lock_watch.py {self.session} {self.csv} {seconds}'")
        self.wait(lambda r: r, 15)
    def rows(self):
        text = self.ps.guest(f"Get-Content {self.csv} -ErrorAction SilentlyContinue")
        return [(float(a), int(b)) for a, b in (l.strip().split(",") for l in text.splitlines() if l.strip()[:1].isdigit())]
    def wait(self, test, timeout):
        end = time.time() + timeout
        while time.time() < end:
            r = self.rows()
            if test(r): return r
            time.sleep(0.15)
        return None
    def stop(self): self.ps.guest(f"New-Item -ItemType File -Force {self.csv}.stop | Out-Null")

def parent():
    api = ParentAPI("https://192.168.2.216:8443", str(MAIN / "data" / "lan-ca.pem"))
    api.login("abc", os.environ["OGK_PARENT_PASSWORD"]); return api

def command(api, device, kind, ttl=60):
    status, data, _ = api("POST", "/commands", {"operation_id": str(uuid.uuid4()), "device_id": device, "kind": kind, "ttl_seconds": ttl})
    if status != 201: raise RuntimeError(f"{kind}: HTTP {status}")
    return data

def applied(api, cid, timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        st = (api("GET", "/commands/" + cid)[1] or {}).get("status")
        if st in ("applied", "failed", "expired"): return st
        time.sleep(0.6)
    return "timeout"
