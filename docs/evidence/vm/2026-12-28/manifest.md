# Evidence manifest — 2026-12-28

Same VM and LAN server as `../2026-12-23/manifest.md`. **Measured agent: commit `97d8878`** (branch
`fix/quota-lease-version-clock-audit`; D-numbers in code comments were renumbered later in the merge `50f96cd`).
The six agent files checked in the VM (quota, runtime, protocol, notices, child_board, tray) match by SHA-256.
Server: merge `50f96cd`.

- The user started the VM, installed this package with the launcher (16:22) and paired it again (16:25) with the LAN
  account `demo.parent`, child profile "Mây", device `2b945025-…`. Daily quota 5400 s.
- Guest admin through PowerShell Direct, password in process memory only. No checkpoint taken (host C: 12.3 GB free).
- Guest clock vs host clock: -8.8 ms (minimum round trip 1.0 ms).

| ID | File | Command run | Time | Result | Notes |
|---|---|---|---|---|---|
| P5 (cold DNS, re-measure) | `P5/P5-dns-agent-cold45.csv`, `P5/P5-cold45.dat`, `P5/P5-cold45.result.txt`, script `lab/m-scripts/P5-cold45.job.ps1` | service restarted; `ipconfig /flushdns`; `benchmark_m4.py dns --server 127.0.0.1 --samples 45`, 45 distinct education names of the catalog (`names-allowed-45.txt`) | 16:49:46–16:49:54 | DONE: n = 44, p50 35.978, p95 890.918, max 1572.71 ms | NOERROR rows only; 1 NXDOMAIN excluded (`library.vnu.edu.vn`), no SERVFAIL. The tool's own summary (n = 45, same percentiles) counts the NXDOMAIN row |
| W-F1-02 (one hour, re-measure) | `WF102-full/` (`WF102-full-analysis.txt`) | `WF102-full2.ps1`, `WF102-rec2.py`: active 15 min, idle 10, Windows locked 10, active 25 | 16:50–17:54 | PASS: 2887 s counted of 2896.5 s, −9.5 s (−0.33 %) | One 35 s interval counted as 25 s (`fail_open`, loop gap > 2 s, cause unknown). Previous build: −59 s of 2810 s. Sleep not tested |
| Pairing | `LOCK/PAIR.log` | VM re-paired to the LAN account `abc`, child "Bé cu bự", device `55beda71-…` (approved by the user) | before LOCK | DONE | Device `2b945025-…` stays listed under `demo.parent` until revoked there. One pairing code expired unused (script error) |
| LOCK (`lock_now`) | `LOCK/LOCK-cycles.csv`, `.log`, `LOCK-wts-events.csv`, scripts `LOCK_cycles.py`, `lock_watch.py` | 30 cycles: lock 15 min, child signs in, relock, cancel, child signs in; WTS state polled every 10 ms | before 18:07 | PASS 30/30. Command → Windows locked: 30 / 1265.6 / 1518.2 / 1528.3 ms. Sign-in → relocked: 30 / 423.7 / 565.8 / 568.5 ms | n / p50 / p95 / max. Clock offset 0.7 to −6.0 ms |
| LOCK extras A–D | `LOCK/LOCK-extra.log`, `LOCK-B-offline.png`, `LOCK-C-*.png`, script `LOCK_extra.py` | A expiry; B network off +20/+60 s; C reboot without network; D online again, cancel | until 18:10:08 | PASS (one run each) | C: desktop visible about 4.75 s at the first sign-in (lower bound, starts at the watcher's first row), 0.4 s at the second |
| T4 (offline reboot, no lock) | `LOCK/LOCK-extra.log`, `LOCK/T4-offline-desktop.png` | NIC off, reboot, child signs in | 18:10:08–18:12:03 | PASS: not locked, board says monitoring is paused | See next row |
| **FINDING** DNS after offline boot | `LOCK/T4-dns-not-restored.txt` | same boot, NIC reconnected 18:11:47 | 18:11–18:17 | **BUG, not fixed**: adapter DNS stays 192.168.2.1, website filter off, until the service is restarted | `enable_auto_dns` runs once at service start, no retry |
| P8 (policy → ACK, client) | `P8P9/P8-policy-v2.csv`, `P8P9-v2.log`, script `P8P9_v2.py` | 30 saves, 0.3 s polling | 18:12:39–18:13:49 | DONE: 30 / 653.0 / 2251.4 / 4189.0 ms; no Windows lock (D103) | |
| P9 (command → ACK, client) | `P8P9/P9-unlock-v2.csv`, `P9-add_15_minutes-v2.csv` | 30 × `unlock`, 30 × `add_15_minutes` | 18:14:04–18:17:09 | DONE: unlock 30 / 651.0 / 4415.1 / 13239.1 ms; add_15 30 / 662.1 / 4411.1 / 7723.6 ms; 60/60 applied | One `HTTPError` in agent.log and one cluster of 3–4 slow samples per run (P8 too). Status code not logged; hypothesis: server limit of 45 agent-control requests/min. Side effect: +450 min reward on 28/12 |
| T2c (two clock changes) | `T2c/T2c-clock.log`; `T2c-attempt1-INVALID-unlock-active.log` | +1 day twice, W32Time and Hyper-V time sync off | 18:19:32–18:21:03 | PASS: two `agent.clock_tamper` audits (D104), no 29/12 ledger | Attempt 1 INVALID: an active `unlock` paused the counter and its clock check. The tray restarted 4–5 s after each clock restore, cause unknown. Clock services restored |
| BOARD | `BOARD/board-normal.png`, `board-maximized.png` | child board, normal and maximized | – | layout and snow correct | D107 |
| B6 (Safe Mode) | `B6/` (`B6-1` … `B6-10`, `B6-steps.txt`, `B6-after-normal-restart.txt`) | as the child: `shutdown /r /o /t 0`, WinRE, Startup Settings, 5 | 18:23:16–18:28:23 | **Bypass works**, no admin password asked. Service STOPPED (1084), DNS 192.168.2.1, browser online | Normal restart restored service, tray and filter. Checkpoint `pre-B6-safemode-2026-12-28` was created before and removed afterwards |

## Second round, 20:35–20:49 (same agent and server)

Checkpoint `pre-X-measurements-2026-12-28` taken before (kept). Guest admin and child through PowerShell Direct; the user gave the
password for this run, held in process memory only. Scripts: `lab/m-scripts/X1_job.ps1`, `X2_pause.py`, `X3_child.py`, `X4_proxy.py`, `X5-peak.job.ps1`, `P2-gui.ps1`.
Percentiles are nearest-rank over NOERROR samples, n / p50 / p95 / max.

| ID | File | Command run | Time | Result | Notes |
|---|---|---|---|---|---|
| X1 (idle CPU/RAM) | `X1/X1-process-idle*.csv` | `benchmark_m4.py process --samples 60 --interval 1` | 20:37:39–20:38:39 | CPU 60 / 3.1 / 6.2 / 10.9 %; RSS 60 / 90.641 / 90.699 / 90.723 MiB | |
| X1 (DNS, 45 names, first direct pass) | `X1/X1-1-direct-first.csv` | `dns --server 192.168.2.1` | 20:37:27 | 43 / 29.216 / 787.447 ms | 1 NXDOMAIN, 1 timeout excluded |
| X1b (DNS warm vs direct, 45 names) | `X1/X1b-*.csv`, `X1b.result.txt` | 4 interleaved passes; passes 2–4 pooled | 20:40:28–20:40:37 | agent 132 / 15.800 / 23.504 / 51.831; direct 132 / 1.368 / 3.797 / 5.655 ms | Pass 1 had 4 names at 0.8–1.0 s. Paired difference: median 14.4 ms |
| X1c (DNS warm vs direct, the 30 names of 21/12) | `X1/X1c-*.csv`, `X1c-*-pooled.dat` | pass 0 warms the caches and is not counted; passes 1–3 pooled | after 20:44:33 | agent 90 / 6.610 / 11.632 / 20.135; direct 90 / 1.408 / 3.785 / 5.175 ms | Paired difference: median 5.1 ms, 90/90 slower. File name `X1c-0-warm` is the warm-up pass |
| X2 (9b, tray killed) | `X2/X2-pause.csv`, `X2.result.txt` | kill the tray, ask `example.org` every 20 ms for 15 s, 3 runs | 20:38:52–20:40 | name resolves from +36–52 ms to +1.77–1.84 s, then blocked again (≈ 1.8 s) | tray restarted each time |
| X3 (real DoT client) | `X3/X3-dot-run3.txt` | child, `dns.query.tls` to 1.1.1.1 and 8.8.8.8, certificates verified | 20:44:33 | **Bypass works**: NXDOMAIN via the agent, NOERROR via both DoT servers | Attempts 1 and 2 INVALID (no CA bundle in the guest Python), kept |
| X4 (proxy) | `X3/X3-proxy.txt`, `X3/X4-proxy-host.log` | child, `curl` to `https://example.org/` without and with a CONNECT proxy on the host (LAN server stopped, port 8443, 45 s, VM and that site only) | 20:47:29 | **Bypass works**: without proxy curl error 6, with proxy HTTP 200 | Other log lines are the agent's TLS attempts to the stopped server |
| X5 (peak CPU/RAM) | `X5/` | 10 Edge tabs, scrolling, 30 names twice | 20:45:50–20:46:50 | CPU 60 / 3.1 / 10.9 / 20.3 %; RSS 60 / 92.305 / 92.367 / 92.367 MiB | service had restarted at 20:42 |
| X6 (Chrome DoH) | `X6/X6-1-policy.png` … `X6-5-security-end.png` | Chrome 159.0.8154.113 installed (signature Google LLC valid); child session | 20:45 | not bypassed: `DnsOverHttpsMode = off` (Mandatory, Machine), "Use secure DNS" locked off, `example.org` → DNS_PROBE_FINISHED_NXDOMAIN | |
| **FINDING** service crash | `X6/X6-service-crash-traceback.txt`, `X6-service-restart-events.txt` | Windows event log | 20:42:36 (and 16:26:35) | **BUG, not fixed**: `sqlite3.OperationalError: database is locked` ends the service; SCM restarts it, filter active again 20:42:47 | Chrome was being installed. Slow disk is a hypothesis |

Sleep/wake: NOT TESTED, `powercfg /a` in the VM lists no available sleep state. VPN: NOT TESTED (needs third-party software).
Afterwards: LAN server and proxy stopped, VM shut down. Chrome is still installed in the VM.

Agent log of the first round: `agent-log-1228.txt`.

## Third round, 22:33–23:07 (agent with D109–D111, branch `fix/dns-offline-boot-db-locked`, uncommitted at the time)

Approved by the user. Checkpoint `pre-Y-fixes-2026-12-28` taken before (kept). Server code: `main` `09323d9`. The agent files were copied into the
installed folder; SHA-256 values in `Y2/Y12.log`. Build A = first version with the fixes; build B (final) creates the firewall rule in
parallel with the DNS switch, the only difference (`agent/windows_service.py`). Passwords through process environment only.

| ID | File | What was done | Build | Result |
|---|---|---|---|---|
| Y1 | `Y1/` , `Y1_capture.ps1`, `Y12_run.py edge` | child types `example.org`, then `wikipedia.org` in the Edge address bar; tshark on loopback and Ethernet, 45 s | A | `example.org`: loopback frames 50 → 58, rcode 3, 47 ms; 0 frames on Ethernet. `wikipedia.org`: Ethernet frames 6 → 8 |
| Y2 | `Y2/Y2-*.txt`, `Y2_direct.py` | `example.org` asked directly: UDP and TCP 53 at 3 resolvers, DoT at 2 | before: `97d8878`; after: A; after-final: B | child 8/8 paths work before, 0/8 after; admin not affected |
| Y3 | `Y3/lock.log`, `Y3_lockdb.py` | write lock held on the agent database 10.7 / 17.9 / 17.9 s | A | service PID unchanged 3/3, no 7031; DNS correct but 3.4–6.8 s per query; some events not queued (warnings) |
| Y4 | `Y4/boot.log`, `block-before.log` (A), `block-final.log` (B) | NIC off, reboot, child signs in, NIC on; 3 runs each | A, B | adapter DNS back to 127.0.0.1 after 1.9–2.1 s (A). First NXDOMAIN after reconnect: A 15.9 / 0.4 / 2.4 s, B 3.2 / 3.4 / 4.5 s. Filtering needs the first server contact |
| Y5 net | `Y5/Y5-net.log`, `Y5-net-r*.png` | NIC off 90 s, 3 runs | A | not locked, still filtering; heartbeat and lease 1.2 / 1.8 / 4.7 s after reconnect. A Sticky Keys dialog in the screenshots comes from the Shift key used to keep the session active |
| Y5 server | `Y5/Y5-server.log` | server killed 60 s, 3 runs | A | not locked; HTTPS ready 3.37 / 2.77 / 3.36 s, heartbeat and lease 4.2 / 4.5 / 3.8 s after the start command |
| Y5 kill | `Y5/F3-*`, `Y5b/F3-*`, `Y5c/F3-*` | `Stop-Process -Force`, 3 runs | A, B, B | Reported: **Y5c** (after a reboot, so SCM waits 5/30/30 s): service 6.4 / 31.1 / 31.1 s, filter 12.8 / 35.9 / 35.8 s. Y5 (A) showed a longer unfiltered gap (6.1 / 5.1 / 4.8 s), which led to build B. `Y5b/F3-summary.txt` also repeats the three Y5 runs |

Afterwards: VM shut down, LAN server stopped, no change on the host's DNS or firewall.
