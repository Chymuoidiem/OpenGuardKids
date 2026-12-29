"""F2 SafeSearch in the browser: the child opens the providers' own status pages in Edge (Win+R in the VM console); before and after ipconfig /flushdns."""
from zlab import *
log = Log(EV / "Z4-safesearch" / "Z4-browser.log"); ps = PS(); child_session(ps); out = EV / "Z4-safesearch"
PAGES = {"google": "https://www.google.com/safesearch", "youtube": "https://www.youtube.com/check_content_restrictions", "bing": "https://www.bing.com/account/general"}
def run(cmd): ps("Send-Combo 0x5B 0x52; Start-Sleep -Milliseconds 900"); ps(f"Send-Text '{cmd}'; Send-Key 0x0D")
for name in (sys.argv[1:] or PAGES):
    log(f"flush: {as_child(ps, 'ipconfig /flushdns | Out-Null; $LASTEXITCODE').strip()}; opens {PAGES[name]}"); run(f"msedge --new-window {PAGES[name]}"); time.sleep(11); ps.shot(out / f"Z4-{name}.png")
    log(as_child(ps, f"(Resolve-DnsName {PAGES[name].split('/')[2]} -Type A -ErrorAction SilentlyContinue | Select-Object Name,Type,NameHost,IPAddress | Format-Table -AutoSize | Out-String).Trim()").strip())
