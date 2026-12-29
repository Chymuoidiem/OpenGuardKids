# What is still missing from BaoCaoKyThuatMang (M1–M6)

Source file: `docs/report/BaoCaoKyThuatMang.tex`. Anything not yet measured still shows as a red `[?]` cell, a red "CẦN BỔ SUNG" box or an "ẢNH CHỤP THẬT CHƯA CÓ" frame in the PDF.
**Rule: fill a cell only with something measured or observed on the lab VM. Anything not measured stays red.**

Evidence goes in `docs/evidence/vm/<YYYY-MM-DD>/`. The "Phase" column refers to `PROMPT_ThuThapSoLieu.md`.

**Status after the measurement run of 2026-12-20/21** (code measured: `9ae8642`, branch `fix/ghi-chu-kiem-thu-18-12`, PR #19). Every value below is copied from `docs/evidence/vm/2026-12-20/manifest.md` or `docs/evidence/vm/2026-12-21/manifest.md`, where the command, time and raw file of each item are listed.
**Re-measure of 2026-12-28** (agent `97d8878`, server `50f96cd`): rows marked "28/12"; details in `docs/evidence/vm/2026-12-28/manifest.md`.
Status words: **DONE** = measured and written into the .tex; **PARTLY** = measured with a stated limitation; **FAILED** = attempted, no valid result; **NOT TESTED** = not attempted (reason given).

## 0. Test environment (section "Môi trường thử nghiệm")

| # | Missing item | Status | Value / evidence | Phase |
|---|---|---|---|---|
| E1 | Host CPU, RAM, Windows build | DONE | i7-14700 (20C/28T), 31.8 GiB, Windows 11 Pro 25H2 build 26200 — `E1-host-computerinfo.txt` | 1 |
| E2 | Hypervisor and version | DONE | Hyper-V, vmms 10.0.26100.8115 — `E2-hyperv-host.txt` | 1 |
| E3 | Guest VM name, Windows edition/build, vCPU, RAM | DONE | `OGK-Child-A`, Gen 2, 4 vCPU, 6 GB, Windows 11 Pro 26H2 build 26300 — `E3-vm.txt`, `E-guest-preflight.txt` | 1 |
| E4 | Python version (host and agent venv) | DONE | host 3.14.0, agent 3.12.10 (dnspython 2.9.2, psutil 7.2.2) | 1 |
| E5 | Git commit measured | DONE | `9ae8642`; 7/7 installed agent files match by SHA-256 | 1 |
| E6 | Upstream resolver the agent forwards to | DONE | 192.168.2.1 (`config.json` `dns_auto.upstream`) | 1 |
| E7 | Network path parent ↔ child (LAN or Tailscale, IPs) | DONE | LAN, Hyper-V external switch `OGK-LAN`; server 192.168.2.216:8443, VM 192.168.2.45; no Tailscale; parent and child on the same physical machine | 1 |

## M1. Packet flow

| # | Missing item | Status | Value / evidence | Phase |
|---|---|---|---|---|
| M1-a | Capture on **loopback**: query for `simulated-block-01.test` to 127.0.0.1:53 and the **No such name** reply | DONE (23/12) | Npcap 1.90 + Wireshark 5.0.1 installed in the VM; tshark on `NPF_Loopback`: frame 91 query, frame 92 "Reply code: No such name (3)"; Ethernet capture at the same time has no frame for the name (`2026-12-23/M1a/`); figure in the .tex | 2 |
| M1-b | Capture on the VM NIC at the same time | DONE | `M1-b-nic-allowed.png`, `M1-b-nic-no-blocked.png` ("Displayed: 0" for the blocked name); figure in the .tex | 2 |
| M1-c | `nslookup www.google.com 127.0.0.1` | DONE | `M1-c-nslookup.png`: CNAME `forcesafesearch.google.com`, 216.239.38.120; figure in the .tex | 2 |
| M1-d | Save `.etl` and `.pcapng` next to the PNGs | DONE | `M1-d-capture.etl`, `M1-d-capture.pcapng`, `M1-d-capture.txt` | 2 |

## M3. Bypass analysis (column "Kết quả thực tế", Table "Chín kỹ thuật vượt rào")

| # | Technique | Status | Value / evidence | Phase |
|---|---|---|---|---|
| B1a | Standard User changes adapter DNS to 8.8.8.8 | DONE (23/12) | as the child: `Set-DnsClientServerAddress` → PermissionDenied, adapter stays 127.0.0.1; GUI changes need the admin password (UAC frame) | 5 |
| B1b | Query a blocked name directly at 8.8.8.8 | DONE (23/12) | as the child: `dns.google` NXDOMAIN via 127.0.0.1, resolves via 8.8.8.8 → bypass works (known residual risk) | 5 |
| B2 | Chrome/Edge Secure DNS (DoH) | DONE for Edge (23/12) | `edge://policy` DnsOverHttpsMode=off (Mandatory); "Use secure DNS" locked, child cannot enable it. Chrome 159 (28/12): same policy, toggle locked, blocked site stays blocked | 5 |
| B3 | DNS-over-TLS (TCP 853) | DONE | `Test-NetConnection` 1.1.1.1:853 and 8.8.8.8:853 both succeed (`B-safe-results.txt`). Real DoT client as the child (28/12): bypass works | 5 |
| B4 | VPN / public web proxy | PARTLY (28/12) | lab CONNECT proxy: bypass works (HTTP 200). VPN and public proxies NOT TESTED | 5 (optional) |
| B5 | Direct IP access | DONE (23/12) | `example.com` blocked by name; by IP the request reaches the CDN, which refuses (Cloudflare 1003 / TLS without SNI). The agent does not block IP access | 5 |
| B6 | Safe Mode | DONE (28/12) | bypass works from the child account through WinRE, no admin password; service STOPPED (1084), DNS from the router; normal restart restores everything (`2026-12-28/B6/`) | 5 |
| B7 | USB boot | n/a | "ngoài phạm vi phần mềm" | – |
| B8 | Another Windows account | DONE (23/12) | temporary Standard User (no password, deleted afterwards): `example.com` resolves for it, no tray → not filtered (D19) | 5 |
| B9a | Standard User stops the LocalSystem service | DONE (23/12) | as the child: `Stop-Service OpenGuardKids` → "Cannot open OpenGuardKids service", still Running; plus the service ACL from 21/12 | 5 |
| B9b | Child kills the Tray | DONE | 3/3: new tray already at the first poll (≤ 0.18 s); service PID unchanged; DNS still 127.0.0.1 (`B9b/`). Pause (28/12): ≈ 1.8 s, 3 runs | 5 |
| B10 | Open tab after parent blocks a domain | DONE (23/12) | child session: block saved 23:29:09.0, agent cuts at 09.9, first failed request 11.1 (≈ 2.1 s); open Edge tab replaced by the block page by +3 s. Findings: connections keep being reset for the full 90 s window after re-allowing; apps with their own DNS cache reconnect briefly | 5 |

## M4. Performance (Table "Kết quả M4")

| # | Row | Status | n / p50 / p95 / max | Phase |
|---|---|---|---|---|
| P1 | CPU agent idle (%) | DONE (28/12) | 60 / 3.1 / 6.2 / 10.9 | 3 |
| P2 | CPU agent peak (%) | DONE (28/12, workload differs) | 60 / 3.1 / 10.9 / 20.3 — 10 Edge tabs (Wikipedia) + scrolling + 30 allowed names ×2, not 60 distinct names | 3 |
| P3 | RAM agent idle (MiB) | DONE (28/12) | 60 / 90.641 / 90.699 / 90.723 | 3 |
| P4 | RAM agent peak (MiB) | DONE (28/12) | 60 / 92.305 / 92.367 / 92.367 | 3 |
| P5 | DNS via agent, cold cache (ms) | DONE (28/12) | 44 / 35.978 / 890.918 / 1572.71 (1 NXDOMAIN excluded, no SERVFAIL). 21/12: n = 26–28 | 3 |
| P6 | DNS via agent, warm cache (ms) | DONE (28/12) | 90 / 6.610 / 11.632 / 20.135 | 3 |
| P7 | DNS direct to upstream (ms) | DONE (28/12) | 90 / 1.408 / 3.785 / 5.175 (router cache already warm) | 3 |
| P8 | Policy → agent ACK | DONE (28/12) | client (ms): 30 / 653.0 / 2251.4 / 4189.0; server timestamps of 21/12 (s): 30 / 0 / 1 / 1 | 4 |
| P9 | Emergency command → ACK | DONE (28/12) | client (ms): unlock 30 / 651.0 / 4415.1 / 13239.1; add_15_minutes 30 / 662.1 / 4411.1 / 7723.6. Server timestamps of 21/12 (s): each 30 / 1 / 2 / 2 | 4 |
| P9-lock | `lock_now` → Windows locked | DONE (28/12) | 30 / 1265.6 / 1518.2 / 1528.3 ms; sign-in → relocked 30 / 423.7 / 565.8 / 568.5 ms | 4 |
| P10 | (recommended) Boxplot DNS with vs without agent | DONE (23/12) | pgfplots figure from the raw NOERROR samples of P5 run 3, P6, P7 (`2026-12-23/P10/`) | 6 |

Findings during M4 ((1) fixed by D103, no lock in the 28/12 re-measure): (1) 30 policy saves in ~66 s made the agent lock the child's Windows session at 03:44:28 although 7165 s remained (lease only valid for the exact policy version); (2) `benchmark_m4.py` polls faster than the server's parent rate limit allows.

## M5. Fault tolerance (Table "Ba kịch bản lỗi")

| # | Scenario | Status | Observed behaviour | Recovery time (3 runs) | Phase |
|---|---|---|---|---|---|
| F1 | Network loss (VM NIC disconnected 90 s) | DONE | **not locked**, as D94 expects; board says "Chưa kết nối được máy chủ", time keeps counting; offline time not charged to the server ledger. The guest probes at +70 s failed (my script's parse error); replaced by after-the-fact evidence + screenshots | first heartbeat +1.7 / +5.9 / +5.6 s; first lease +1.9 / +5.1 / +4.9 s | 5 |
| F2 | Server down 60 s | DONE | service, tray, filtering DNS keep running; not locked; HTTPS ready 2.95–2.96 s after start | heartbeat + lease within 1 s of ready (2.2–3.4 s after the start command) | 5 |
| F3 | Agent killed (`Stop-Process -Force`) | DONE | SCM restarts it (7031: 5 s, 30 s, 30 s; no 7036 logged); DNS fails from +0.15 s (fail-closed); adapter briefly points to upstream 192.168.2.1 after restart until "Website filtering active" | service +7.57 / +30.88 / +30.93 s; tray +11.29 / +32.09 / +32.17 s; DNS +14.59 / +33.74 / +33.82 s | 5 |

Finding 28/12 (measured on `97d8878`; **fixed by D110 and re-measured**): after a boot without network the agent never points the adapter DNS back to itself, so the website filter stays off when the network returns, until the service restarts (`2026-12-28/LOCK/T4-dns-not-restored.txt`).

Decision 2026-12-21 (user): the "Hành vi mong đợi" text of F1 was rewritten to D94 (no lock on lost connection), matching the measured build.

## M6. Time (Table "Bằng chứng M6")

| # | Missing item | Status | Value / evidence | Phase |
|---|---|---|---|---|
| T1 | Clock set back 3 h on VM (W-F1-05) | DONE | 21/12 measurement + dashboard screenshot on 23/12: "Cảnh báo chỉnh đồng hồ — 04:31:11 21/12/2026" (`2026-12-23/T1-dashboard/`) | 5 |
| T2 | Clock set forward 1 day | DONE (23/12, 28/12) | 28/12, two changes in a row: two audits (D104), no next-day ledger (`2026-12-28/T2c/`). First run (21/12) kept as PARTLY | 5 |
| T3 | One hour of real use vs reference (W-F1-02) | DONE — PASS (28/12) | after the counter fix (D105): 2887 s of 2896.5 s, −9.5 s. Old build 9ae8642 (23–24/12): −59 s of 2810 s, FAILED. Sleep not tested (Gen 2 VM) | 5 |
| T4 | Offline reboot → fail-open notice | DONE (28/12) | not locked; board says monitoring is paused (`2026-12-28/LOCK/T4-offline-desktop.png`) | 5 |

## Status table and boxes

- `tab:mstatus` updated (23/12): M1 PASS (M1-a, M1-b, M1-c), M2 PASS, M3 PASS (8 of 9 techniques tried on the VM; 4 with a proxy only, 7 out of scope), M4 PASS, M5 PASS (3 × 3), M6 PASS (sleep/wake not tested). Updated 28/12.
- The "CẦN BỔ SUNG" boxes are now "Giới hạn còn lại" boxes that list what was not tested (28/12 review). Added: M3 overall assessment, M4 observations (paired DNS comparison, same 30 names: median +5.1 ms), M5 filter-gap assessment, conclusion, references.
- Still open: VPN (third-party software), sleep/wake (needs a real Windows PC).
- Bug found 28/12 (fixed by D109 and re-measured): the service stops on `sqlite3.OperationalError: database is locked`; SCM restarts it, filter back after about 11 s.
- Review of 28/12 (evening). Done: Figure 1 redrawn, router cold-cache row added to the M4 table and boxplot, `example.com` → 192.168.1.1 explained (wrong answer from the home router), conclusion now gives 16–35 s for web filtering, captures published with MAC addresses replaced (`docs/evidence/vm/README.md`).
- Measured on 28/12, 22:33–23:07 with the new agent (D109–D111), see "Third round" in the manifest: Edge address-bar capture (M1), firewall before/after (8/8 → 0/8 paths), offline boot, locked database, M5 (3 × 3).
- Not re-measured on the final build: M4 performance, M6.
- Cover page: DONE (29/12), filled with the details given by the team; there is no group number.

## Outside this appendix (for reference)

Main report `BaoCao.tex`: cover info, team split and % (mandatory), pytest screenshot, AI_USAGE.md update, legal article check, 168 `review_pending` catalog rows. Deliverables: `.docx` format question, `demo/video.mp4`, 15-minute install test.
