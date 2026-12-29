# Evidence manifest — 2026-12-29

VM `OGK-Child-A` (Windows 11 Pro 26H2 build 26300, 4 vCPU, 6 GB), agent installed as a service, child account `ogk.child`
(Standard User). **Code under test: commit `9669fd3`** (branch `fix/dns-offline-boot-db-locked` after `main` was merged into it).
54 installed files were already equal to that commit, `agent\transport.py` and `server\app\reports.py` were updated.

- Checkpoint `pre-Z-measurements-2026-12-29` taken at 17:19:14 with the VM switched off, before any change.
- Server: a throw-away instance on the host with the same certificate and address (`https://192.168.2.216:8443`), its own empty
  database and a test family (`lab.parent`, child "Bé thử nghiệm"). The LAN database of the group was not opened for writing.
- Guest admin and child sessions through PowerShell Direct, keyboard and mouse through the Hyper-V console devices. Passwords
  only in process memory.
- Lock times come from `lock_watch.py` (WTS session state every 10 ms), process times from `pwatch.py` (every 20 ms).
  Guest clock against host clock: between -5.3 and +0.5 ms.
- Scripts: `lab/m-scripts/zlab.py`, `Z0_setup.py` … `Z8_uninstall.py`.

| ID | File | What was done | Time | Result |
|---|---|---|---|---|
| Z0 | `Z0/Z0-setup.log` | code comparison by SHA-256, update of two files, pairing with a new code | 17:21:59–17:22:08 | paired, device `240ab8aa-…` |
| Z1 run 1 | `Z1-quota/run1.log` | quota 180 s, automatic sign-in without any click | 17:22:40–17:28:15 | **INVALID**: no window in the foreground, so nothing was counted until the first click at 17:27:27. Test procedure, not the agent |
| Z1 run 2 (F101, W-F1-01) | `Z1-quota/run2.log` | quota 180 s, T0 = first mouse click | 17:27:27.231–17:30:28.560 | **PASS**: Windows locked after 181.33 s; server ledger 180/180; `quota_warning` at 17:29:27 (60 s left) |
| Z2 run 3 (F104) | `Z2-warnings/run3.log`, `Z2-*.png` | quota raised to 840 s with 180 s already used, T0 = Windows unlocked at 17:30:55.722 | 17:30:55–17:41:56 | **PASS** for the timing: warnings at 17:31:55, 17:36:55 and 17:40:55 (10, 5 and 1 minute left), locked after 660.57 s of 660 s. Display: see the two findings below |
| **FINDING** notices hidden | `Z2-warnings/Z2-notify.log` | the 10-minute and 5-minute notices did not appear on the screen | until 17:38:04 | Windows refused them: `ToastSettingDisabled`. The notification switch of the tray icon was off in the child account since an earlier session (who switched it off is unknown). After switching it on again (`s:toast` 0 → 1) the notices are visible. The agent has no second channel: a child who turns notifications off no longer sees the time warnings unless the board is open |
| **FINDING** stale text | `Z2-warnings/Z2-1min-stale-text.png`, `Z2-1min-correct-text.png` | the notice at 1 minute left | 17:40:57–17:41:09 | **BUG, not fixed**: Windows first shows "Còn 5 phút" for about 5 s, then "Còn 1 phút". `agent/runtime.py` 1086 renews the notice id before the new text is known |
| Z5 (F204, W-F2-DNS) | `Z5-domains/Z5-60-domains.csv`, `Z5-domains.log` | `tests/f2_domains.csv` asked as the child through the Windows resolver (127.0.0.1) | 17:31:40–17:31:53 | **PASS**: main set 50/50, must-block 13/13, education wrongly blocked 0/20, extra set 10/10 |
| Z4 (F206, W-F2-SAFE) | `Z4-safesearch/Z4-nslookup-child.txt`, `Z4-browser.log`, `Z4-google.png`, `Z4-youtube.png`, `Z4-bing.png` | nslookup and the providers' own status pages in Edge, as the child | 17:32:03, 17:47:00–17:47:37 | **PASS**: Google says the setting is controlled by someone else, YouTube says "DNS restrictions are on, Strict", Bing says a strict setting is required |
| Z6 rename (F201, F202, NT04, W-F2-APP) | `Z6-app/Z6-rename.log`, `Z6-1` … `Z6-4` | `notepad.exe` copied as `game.exe`; rule "notepad.exe" with the SHA-256 `2D0B3948…` | 17:42:29–17:42:54 | **PASS**: the running `game.exe` was closed 0.3 s after the rule was saved, a second start was closed after 0.19 s. Notice and board name the app, the reason, the rule and who set it |
| Z6 group, attempt 1 (F106) | `Z6-app/Z6-group.log`, `Z6-5`, `Z6-6` | `charmap.exe` of `C:\Windows\System32` put in the group "games", 60 s | 17:43:04–17:44:51 | counter right (60/60), app **not closed**: by design the agent never ends Windows' own files. Wrong test app |
| Z6 group, run 2 (F106, W-F1-03) | `Z6-app/Z6-group-run2.log`, `Z6-7`, `Z6-8` | same with a copy outside `C:\Windows`, 60 s left | 17:45:35–17:46:51 | **PASS**: closed after 61.13 s, a new start closed after 0.42 s; common quota keeps counting separately, Windows not locked |
| Z3 (F102, W-F1-SCH) | `Z3-schedule/Z3-1800.log` | the 18:00 slot switched off in the weekly schedule beforehand, child signed in | 17:52–18:00:00 | **PASS**: Windows locked 0.38 s after 18:00:00. The relock part of this log (n=0/5) is **INVALID**: the lock screen ignored the key press, so nobody signed in |
| Z3 relock (F102) | `Z3-schedule/Z3-relock.log` | sign in again five times outside the schedule | 18:03:54–18:04:26 | **PASS**: locked again 5/5, 0.368–0.427 s (limit 5 s); inside the schedule the session stays unlocked |
| Z5 safety (NT06) | `Z5-domains/Z5-safety.log` | the always-allowed safety domains asked as the child | 17:56:24 | **PASS**: `tongdai111.vn` and `canhsatpccc.gov.vn` resolve |
| Z9 (F406) | `Z9-pause/Z9-pause.log`, `Z9-paused.png` | parental pause for 2 hours, cancelled after 25 s | 17:52:23–17:52:48 | **PASS**: effective after 0.25 s, quota used stays 1351 s, cancel effective after 0.44 s, both in the audit log. The full 2 hours were not waited for |
| Z9 crop | `Z9-pause/Z9-notice-example-org-crop.png` | the notice cut out of `Z9-paused.png` (pixels 646,542 to 1010,707), nothing else changed | – | used in figure 3 of the technical report |
| Z10 (NT03, F303, V-AG02) | `Z10-request/*` | the child asks for more time and reports a wrongly blocked site from the board, the parent answers; report page; eye reminder | see log | **PASS**: answers visible on the board, reward of 900 s given once although the approval was repeated, `example.org` resolves 0.49 s after approval, child report 25 min 52 s against 1556 s on the server |
| Z7 offline (F304) | `Z7-delete/Z7-offline.log`, `Z7-offline-child-screen.png` | profile deleted while the VM network adapter was disconnected | 18:04:40–18:05:16 | **PASS**: all server tables 0 rows at once, device pending; acknowledged 3.6 s after the network came back, local tables 0. `Z7-offline-attempt1-INVALID-script-error.log`: quoting error in the script, nothing measured |
| Z7 restore (V14) | `Z7-delete/Z7-restore.log`, `Z7-after-restore.log` | database copy from before the deletion put back, current deletion journal kept, server started | after 18:05 | **PASS**: the copy held 1 profile and 1210 events, after the start 0 rows and an empty profile list |
| Z7 online (F304) | `Z7-delete/Z7-pair.log`, `Z7-online.log`, `Z7-online-child-screen.png` | new pairing, profile deleted while connected | 18:06:51–18:06:55 | **PASS**: acknowledged after 1.2 s, local tables 0, the child is told |
| Z8 wrong password (F405, V-AG07) | `Z8-uninstall/Z8-uninstall.log`, `Z8-1` … `Z8-3` | elevated console, `Install-WindowsAgent.ps1 -Action RemoveService -Apply`, wrong parent password | 18:11:27–18:11:32 | **PASS**: refused, service, files, DNS and firewall rules unchanged. `Z8-attempt1-INVALID-text-not-typed.log`: the console ignores injected text, the command never ran |
| Z8 uninstall (F405, F211, V-AG07) | `Z8-uninstall/Z8-uninstall.log`, `Z8-leftover.log`, `Z8-4-removed.png`, `Z8-5-second-run.png` | same command, right password | 18:11:48–18:14:07 | **PARTIAL**: service, `ProgramData`, firewall rules, browser policies and tray gone, adapter DNS back to 192.168.2.1, device revoked, no live credential, audit `device.uninstall_authorized`. **`C:\Program Files\OpenGuardKids` was left behind** (4169 files, 75 MB): "Access to the path '_rust.pyd' is denied". The same command a second time removed it ("OpenGuard Kids was removed."). "files removed 90.7 s" in the log is the script's time limit, not a removal time |
| **FINDING** folder left behind | `Z8-uninstall/Z8-4-removed.png` | see Z8 | 18:11–18:13 | **BUG, not fixed**: the script deletes the folder right after the service has stopped. Probable cause: a child process of the agent had not ended yet and still held the file. Not proven, the holder was not recorded; no such process was left at 18:13:34 |

Closing state: at 18:14:27 the VM was switched off and set back to `pre-Z-measurements-2026-12-29`, which undoes everything above, including
the notification switch and the pairing. The throw-away server was stopped. The checkpoint is kept.

NOT TESTED today: 72 h expiry, two devices offline, HTTPS path proxy, pin rotation, sleep and wake, VPN, reward tasks, midnight reset,
allowed-site TTL, timed 15-minute installation, uninstall without network.
