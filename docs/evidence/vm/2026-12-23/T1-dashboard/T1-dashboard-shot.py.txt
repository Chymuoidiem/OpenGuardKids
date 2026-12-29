"""T1 evidence: parent dashboard audit row 'Cáº£nh bÃ¡o chá»‰nh Ä‘á»“ng há»“' (agent.clock_tamper), via Playwright + installed Edge.
Password from env OGK_PARENT_PASSWORD (process memory only). Usage: T1-dashboard-shot.py OUTDIR"""
import os, sys
from pathlib import Path
from playwright.sync_api import sync_playwright
out = Path(sys.argv[1]); out.mkdir(parents=True, exist_ok=True)
password = os.environ.pop("OGK_PARENT_PASSWORD")
with sync_playwright() as p:
    browser = p.chromium.launch(channel="msedge", headless=True)
    page = browser.new_context(ignore_https_errors=True, viewport={"width": 1280, "height": 900}, locale="vi-VN").new_page()
    page.goto("https://192.168.2.216:8443/", wait_until="networkidle")
    page.fill("#login", "abc"); page.fill("#password", password)
    page.click("#signIn")
    page.wait_for_selector('#auditLog details', state='attached', timeout=30000)
    page.click('a.nav-item[data-destination=audit]'); page.wait_for_timeout(1500)
    clicks = 0
    while page.locator('#auditLog details[data-action="agent.clock_tamper"]').count() == 0 and clicks < 80:
        more = page.locator("#moreAudit")
        if not more.is_visible():
            break
        more.click(); clicks += 1; page.wait_for_timeout(700)
    rows = page.locator('#auditLog details[data-action="agent.clock_tamper"]')
    print("clock_tamper rows:", rows.count(), "after", clicks, "'more' clicks")
    if rows.count():
        row = rows.first
        row.evaluate("e => e.open = true"); row.scroll_into_view_if_needed(); page.wait_for_timeout(500)
        page.screenshot(path=str(out / "T1-dashboard-audit-clock-tamper.png"))
        row.screenshot(path=str(out / "T1-dashboard-audit-clock-tamper-row.png"))
        print(row.inner_text())
    browser.close()


