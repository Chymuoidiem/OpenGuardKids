# Ma trận yêu cầu OpenGuard Kids

Ngày lập: 2026-11-12. Phạm vi gồm toàn bộ DOCX gốc, các bổ sung MASTER_PROMPT và ràng buộc AGENTS. Mọi yêu cầu được phép đều trong kế hoạch triển khai; mức NÊN CÓ/CÓ THÌ TỐT giữ nguyên mức gốc để truy vết, không phải lý do bỏ tính năng.

## Nguồn và quy ước

- **D**: [DoAn_UD_QL_SD_PC_TreEm.docx](requirements/DoAn_UD_QL_SD_PC_TreEm.docx), SHA-256 `B7D073673F54B919CF131BBD45FA58A3E65E54EDCA1A93E2FA7D3D0D6CD7F1AE`.
- **M**: [MASTER_PROMPT.md](MASTER_PROMPT.md), SHA-256 `7F59DCFB693B984B390851D29431EE61B5FC701271722AE08C77C239237ED5E1`.
- **A**: [AGENTS.md](../AGENTS.md), SHA-256 `44A1E85AF032A87819EDDB9289607AAE69B85CECC477E964E57E057E2AEA40BC`.
- TnRm = bảng thứ n, hàng m (tính header); Pn = đoạn cấp body thứ n trong OOXML. Định vị không dựa trên số trang cached trong footer.
- **B** = BẮT BUỘC; **N** = NÊN CÓ; **T** = CÓ THÌ TỐT; **C** = CẤM. Bổ sung bắt buộc theo M/A được ghi rõ nguồn, không gán nhầm là yêu cầu nguyên văn DOCX.
- Module: **S** server; **Agt** agent; **UI** dashboard/tray; **Ops** setup/cleanup; **QA** tests/evidence/docs. Phase P00–P14 ở [kế hoạch](IMPLEMENTATION_PLAN.md). Test `V-<ID>` là định danh kiểm chứng dự kiến, chưa phải test đã chạy.
- Các hàng dưới đây giữ acceptance dự kiến của kế hoạch gốc; kết quả tự động/backend/P07/F1 cập nhật ở các bảng bằng chứng cuối file. F1: **F1 IMPLEMENTATION COMPLETE – WINDOWS E2E PENDING**, 30/30 test F1 và 56/56 toàn repository (0 fail/skip); các V-ID Windows chưa chạy vẫn **NOT TESTED**. Ba sản phẩm học thuật FNL01–03 được **hoãn ngoài đợt phát triển**; không phải NOT APPLICABLE. Cấm được kiểm tra như yêu cầu phủ định, không phải chức năng sẽ xây.

## Bối cảnh và kiến trúc gốc

| ID | Mức | Yêu cầu và nguồn | Module / phase | Acceptance và bằng chứng dự kiến |
|---|---|---|---|---|
| GEN01 | B | Nhóm 3 sinh viên, 6 tuần, Windows 10/11 x64; sản phẩm và vấn đáp cá nhân — D T1R2–6 | QA P00/P14 | V-GEN01: kế hoạch 6 tuần, VM cả hai OS, người phụ trách và bằng chứng chạy sạch |
| LO01 | B | Kiến trúc client–server và giao thức cấu hình/sự kiện — D P5 | S/Agt P01/P04/P06 | V-LO01: giải thích component, sequence, contract và fault boundaries |
| LO02 | B | Kiểm soát DNS/process Windows — D P6 | Agt P09/P10 | V-LO02: tích hợp thật trên VM, giải thích tầng kiểm soát |
| LO03 | B | Phân tích bypass và biện pháp tương xứng — D P7 | QA P13 | V-LO03: kết quả 9 kỹ thuật, giới hạn rõ |
| LO04 | B | Auth, encryption, authorization, audit, data minimisation — D P8 | S/Agt P02/P06/P12 | V-LO04: security suite và inventory dữ liệu |
| LO05 | B | Liên hệ khung pháp lý Việt Nam với quyết định mã nguồn — D P9/P40 | QA P02/P14 | V-LO05: consent record, privacy purpose và rà soát pháp lý trước ngoài lab; không coi pairing là đủ tuân thủ |
| LO06 | B | Đo, thử và bảo vệ lựa chọn kỹ thuật — D P10 | QA P13/P14 | V-LO06: dữ liệu đo thật, phương pháp, tái lập |
| ARC01 | B | Service LocalSystem, pywin32/psutil, SCM Recovery — D sơ đồ §4.1, T3R2 | Agt P07/P13 | V-ARC01: service thật, khởi động/recovery có minh bạch |
| ARC02 | B | Tray quyền user, IPC, không hiển thị từ Session 0 — D T3R3; M III | Agt/UI P07 | V-ARC02: SID/peer authentication, session lock thật, không UI Session 0 |
| ARC03 | B | FastAPI/Uvicorn TLS, SQLite/SQLAlchemy WAL, pagination/rate limit — D T1/T3R4 | S P01/P02 | V-ARC03: runtime thật, FK/WAL, giới hạn truy vấn và tải |
| ARC04 | B | Web phụ huynh và child-view dùng được trên điện thoại — D T3R5/T8R4; M III | UI P11 | V-ARC04: viewport nhỏ, API thật, đọc/ghi và accessibility cơ bản |
| ARC05 | B | Cache policy và queue SQLite ProgramData, ACL SYSTEM/Administrators ghi — D T3R6 | Agt P07/P08 | V-ARC05: Standard User không sửa DB/secret, offline durable |
| ARC06 | B | Stack và cấu trúc tối thiểu M III–IV, Jinja2/HTMX, PySide6, named pipe | Toàn bộ P01–P14 | V-ARC06: map thư mục, dependency pin, không thay stack chủ chốt |
| NET01 | B | Pairing 8 ký tự, 10 phút, fingerprint, access/refresh, consent — D P40; M XII | S/Agt P02/P07 | V-NET01: một lần, hết hạn, brute force, owner binding |
| NET02 | B | Heartbeat mỗi 60s, version/quota/status, GET policy khi lệch — D P41; M XI | S/Agt P04/P08 | V-NET02: nhịp 60s, xác thực timestamp, lease reconciliation |
| NET03 | B | WS lock/unlock/add15 dưới 5s — D P42; M XIII | S/Agt P04/P07 | V-NET03: command lifecycle ACK trạng thái thật, retry không lặp |
| NET04 | B | Offline policy/cache/count/queue, batch idempotency — D P43 | S/Agt P03/P06/P08 | V-NET04: ngắt mạng, reboot, gửi lại không nhân usage/event |
| NET05 | B | Quyết định hết hạn N ngày — D P44; M XV/A §4: N=3 fail-open | Agt P08 | V-NET05: 72h trusted elapsed, thiếu clock qua reboot, không activity khi open |

## Sáu nguyên tắc minh bạch

| ID | Mức | Yêu cầu và nguồn | Module / phase | Acceptance và bằng chứng dự kiến |
|---|---|---|---|---|
| NT01 | B | Icon khi agent chạy, thông báo startup, màn hình giải thích cho trẻ — D T2R2; M II | UI/Agt P07 | V-NT01: quan sát phiên thật; kill tray/shell thì cleanup và dừng; no-session chỉ chờ |
| NT02 | B | Chỉ metadata app/domain/duration/time — D T2R3; M II/XIX | S/Agt P06/P12 | V-NT02: schema/log/DB/traffic không có nội dung cấm |
| NT03 | B | Xin giờ, báo chặn nhầm, mọi yêu cầu có trạng thái/phản hồi — D T2R4; M XIV | S/UI P05/P11 | V-NT03: gửi/duyệt/từ chối/lịch sử, offline queue và response |
| NT04 | B | Giải thích đối tượng, lý do và ai đặt rule khi chặn — D T2R5 | Agt/UI P09–P11 | V-NT04: app dialog, DNS tray, HTTPS lab page; không giả lỗi Internet |
| NT05 | B | Trẻ xem cùng báo cáo và audit luật của mình — D T2R6; M XX/XXII | S/UI P06/P11 | V-NT05: số liệu khớp parent, bảo vệ IP/security fields và trẻ khác |
| NT06 | B | Miễn chặn trường học/nguồn hỗ trợ 111/cứu hộ; không cản emergency OS — D T2R7 | Agt P04/P09/P10 | V-NT06: allowlist trước block; không tuyên bố browser trên lock screen; kiểm tra safety OS |

## Chức năng F1

| ID | Mức | Yêu cầu và nguồn | Module / phase | Acceptance và bằng chứng dự kiến |
|---|---|---|---|---|
| F101 | B | Quota ngày thường/cuối tuần — D T4R2; M VI | S/Agt P03/P08 | V-F101: quota 180s, bắt đầu lock tại deadline, xác nhận khóa và ghi latency riêng |
| F102 | B | Lịch 7×48, ngoài lịch khóa ≤5s — D T4R3 | S/UI/Agt P04/P08/P11 | V-F102: mọi biên slot/ngày, ngoài lịch thắng grace |
| F103 | B | Chỉ dùng thực, không tính locked/idle >5 phút — D T4R4 | Agt P08 | V-F103: đo độc lập 1h sai số ≤±30s, sleep/resume và input không thu phím |
| F104 | B | Cảnh báo 10/5/1 phút, ân hạn 60s — D T4R5; M §6.3 | Agt/UI P08 | V-F104: 180s gồm phút lưu bài cuối, quota dài đủ 3 mốc, restart không lặp |
| F105 | B | Chống lùi giờ kéo dài quota — D T4R6; M XVI | S/Agt P03/P08 | V-F105: lùi 3h không tăng quota, audit riêng, reboot không tạo grant mới |
| F106 | N | Ngân sách nhóm ứng dụng, hai counter độc lập — D T4R7; M §6.8 | S/Agt P03/P09 | V-F106: game trừ chung+nhóm, học chỉ trừ chung; foreground, nhóm hết không khóa cả máy |
| F107 | T | Nhiệm vụ thưởng giờ — D T4R8; M §6.9 | S/UI P05/P11 | V-F107: duyệt lặp/concurrent chỉ thưởng một lần, đúng ngày, không tự vượt lịch |
| F108 | B | Mở rộng M V/VI: quota chung, additive, online/offline escrow | S/Agt P03/P08 | V-F108: hai máy online/offline không cấp vượt ngân sách; ACK mất/crash không giải phóng sớm |
| F109 | B | M §6.5: reset theo timezone, tách nửa đêm | S/Agt P03/P08 | V-F109: UTC/local boundary, boot/time không tin cậy không reset |
| F110 | B | M §6.1/6.4: unlimited có cấu hình, UI quota/reward/schedule copy | S/UI P04/P11 | V-F110: null-unlimited khác 0; copy ngày và preset không làm sai 336 slot |

## Chức năng F2

| ID | Mức | Yêu cầu và nguồn | Module / phase | Acceptance và bằng chứng dự kiến |
|---|---|---|---|---|
| F201 | B | Allow/block app theo tên và SHA-256 — D T5R2; M VII | Agt P09 | V-F201: copy Notepad rename game.exe vẫn đúng hash; cache invalidation/file lỗi |
| F202 | B | Kill process vi phạm và giải thích — D T5R3 | Agt/UI P09 | V-F202: đúng SID/PID, không kill critical OS, dialog với actor/reason |
| F203 | B | DNS 127.0.0.1:53, domain và subdomain — D T5R4; M VIII | Agt P10 | V-F203: UDP/TCP, label boundary, IPv4/IPv6, timeout/cache/rollback |
| F204 | B | Hiệu quả bộ 50, ≥95%, 0 false positive trên 20 giáo dục — D T5R4/P52; M §8.4 | QA P10/P13 | V-F204: ≥48/50 đúng, recall blocked ≥95%, 0/20 FP; báo mẫu số và ca chưa chạy |
| F205 | B | Sáu nhóm, ≥200 mục, default 6–11 tuổi — D T5R5; M §8.3 | S/QA P04/P10 | V-F205: đủ sáu nhóm/200 mục có nguồn/xác minh; safe synthetic gắn nhãn rõ |
| F206 | B | SafeSearch bằng DNS — D T5R6; M IX | Agt P10 | V-F206: mapping nhà cung cấp hỗ trợ, nslookup+browser trước/sau flush cache |
| F207 | N | DoH endpoint, canary NXDOMAIN, browser policy — D T5R7 | Agt/Ops P10/P13 | V-F207: bật Chrome DoH và custom resolver, kết quả/giới hạn, script VM |
| F208 | N | Ngăn cấu hình DNS thủ công hoặc nêu giới hạn — D T5R8 | Ops/Agt P10/P13 | V-F208: Standard User đổi 8.8.8.8 bị từ chối hoặc vẫn lọc; admin bypass ghi rõ |
| F209 | T | HTTP/HTTPS path proxy hoặc WFP — D T5R9; M X chọn proxy | Agt P10 | V-F209: lab /allowed thành công, /blocked giải thích; TLS/CA/proxy lỗi và gỡ; ngoài scope không decrypt |
| F210 | B | M VII: system safety > hash > name > group > default | Agt P09 | V-F210: rule xung đột, inaccessible executable, PID reuse, không lưu path |
| F211 | B | M VIII/IX: phục hồi DNS, DoH limits, resolver kiểm soát | Ops P10/P14 | V-F211: crash/pause/fail-open/uninstall trả mạng dùng được, không external activity export |
| DATA01 | B | Phụ lục 20 education/10 entertainment/8 social/7 game/5 DoH/10 simulated — D T9R2–7 | QA P10/P13 | V-DATA01: 60 mục, 50 chính+10 bổ sung; miền an toàn, không truy cập adult |

## Chức năng F3 và F4

| ID | Mức | Yêu cầu và nguồn | Module / phase | Acceptance và bằng chứng dự kiến |
|---|---|---|---|---|
| F301 | B | Bảy field, chín type, subject app hoặc domain — D P54; M XIX | S/Agt P06 | V-F301: DB/API đúng field set, enum đóng, reject extra, eTLD+1 PSL co.uk |
| F302 | B | Parent ngày/tuần, top10 apps/domains, blocks, requests — D P55 | S/UI P06/P11 | V-F302: aggregate khớp dữ liệu thật; DNS query count không phải thời lượng web |
| F303 | B | Hôm nay em đã dùng gì, cùng dữ liệu, ngôn ngữ/hình phù hợp — D P56 | UI P11 | V-F303: parity parent/child, icon minh họa local, quyền đọc |
| F304 | B | Retention 90 ngày, tự xóa, nút xóa server và cache — D P57; M XXI | S/Agt P12 | V-F304: purge/boundary/queue/backup, pending offline, anti-resurrection |
| F305 | B | PRIVACY bảng từng field–purpose–retention–viewer — D P58/T8R8 | QA P12/P14 | V-F305: inventory toàn schema, phiên bản cho trẻ; field vô mục đích bị bỏ |
| F306 | N | Báo cáo tuần PDF hoặc CSV; chọn CSV — D P59; M XX | S/UI P06/P11 | V-F306: UTF-8, timezone, ownership, formula injection, khớp dashboard |
| F307 | T | Nghỉ mắt 20-20-20 — D P60; M §6.10 | Agt/UI P08 | V-F307: 20 phút active, nhắc 6m/20s, không tự khóa, không nhắc khi locked |
| F401 | B | 1 parent:n children:m devices — D P62; M V | S P02 | V-F401: ownership, nhiều profile/device, không trộn quota |
| F402 | B | Policy ≤60s; command ≤5s — D P63; M XI/XIII | S/Agt P04/P13 | V-F402: đo từ save đến apply; WS hỏng có poll, offline báo pending |
| F403 | B | Version + integrity HMAC/chữ ký — D P64; M XI | S/Agt P04/P08 | V-F403: tamper, rollback, wrong-device/key, rotation, canonical vectors |
| F404 | B | Audit actor/time/IP/old/new, trẻ xem luật — D P65 | S/UI P02/P11 | V-F404: audit atomic mọi mutation, redaction secret, child view từ cùng nguồn |
| F405 | N | Uninstall bằng mật khẩu parent trên máy trẻ, có log — D P66; M XXIV | Ops P12/P14 | V-F405: reauth/revoke/restore, offline admin recovery hợp pháp, không chống gỡ |
| F406 | T | Parent pause toàn kiểm soát 2h có log — D P67; M XVIII | S/Agt/UI P05/P08/P11 | V-F406: toàn thiết bị, tự hết/hủy, không quota/activity, lock_now mới thắng |
| F407 | B | M XIII/XIV: unlock mặc định 15m, requests lifecycle, command dedup | S/Agt/UI P04/P05 | V-F407: unlock chỉ bỏ OGK restriction, Windows vẫn cần credential; request trước khóa và response sau |

## Bảo mật F5

| ID | Mức | Yêu cầu và nguồn | Module / phase | Acceptance và bằng chứng dự kiến |
|---|---|---|---|---|
| F501 | B | Argon2id/scrypt, ≥10 ký tự, 5 sai khóa 15m, IP limit — D T6R2; M chọn Argon2id | S P02 | V-F501: boundary/concurrency, generic error, không plaintext |
| F502 | T | TOTP là điểm cộng — D T6R2; M §22.3 yêu cầu đầy đủ | S/UI P02/P11 | V-F502: secret CSPRNG, QR local, 6 số/30s, confirm, anti-replay/rate limit, recovery một lần |
| F503 | B | Cookie HttpOnly/Secure/Lax, 12h, logout server, CSRF mọi ghi — D T6R3 | S/UI P02/P11 | V-F503: fixation/expiry/logout, thiếu token/Origin sai bị từ chối |
| F504 | B | TLS1.2+, CA lab, pinning và reject mismatch — D T6R4 | S/Agt/Ops P02/P07/P12 | V-F504: hostname/chain/pin, substitution và pin rotation, không verify=false |
| F505 | B | Access 15m+refresh, device binding, revoke — D T6R5; M XII | S/Agt P02 | V-F505: refresh rotation/replay, expiry/revoke, không plaintext token server |
| F506 | B | AES-GCM, env/DPAPI keys, hash device secrets — D T6R6 | S/Agt P02/P07/P12 | V-F506: nonce unique/AAD, ciphertext tamper, key missing/rotation, ACL |
| F507 | B | parent/child-view/admin; ownership tại query chống IDOR — D T6R7 | S P02/P11 | V-F507: mọi object/query/export/WS kiểm scope, admin không đọc activity mặc định |
| F508 | B | Trẻ Standard User; ACL chỉ SYSTEM/Admin ghi — D T6R8 | Agt/Ops P07/P12 | V-F508: ghi cache/IPC giả bị từ chối; tray không có quyền admin |
| F509 | B | STRIDE ≥8 gồm trẻ tấn công và stalkerware — D T6R9; M XXIII 14 tình huống | QA P12/P13 | V-F509: 14 threat có mitigation/residual/test, ASVS checklist |
| F510 | B | Không ẩn, không hiển thị icon thì tự dừng; phạm vi hợp pháp — D T6R10 | Agt/QA P07/P14 | V-F510: thiếu tray dừng an toàn, docs mô tả consent/authorized lab |
| F511 | B | M XXII: authenticated IPC, sensitive audit redaction, server-side checks | S/Agt P07/P12 | V-F511: forged pipe JSON/WS replay/SQLi/CSRF/security logging |

## Kỹ thuật đào sâu và bàn giao

| ID | Mức | Yêu cầu và nguồn | Module / phase | Acceptance và bằng chứng dự kiến |
|---|---|---|---|---|
| M01 | B | Luồng browser→stub→proxy→lookup→response + packet capture — D T7R2 | QA P10/P13 | V-M01: trace và Wireshark/tcpdump thật trong VM, không agent screen capture |
| M02 | B | hosts/DNS/HTTP(S)/WFP theo 5 tiêu chí — D T7R3 | QA P13 | V-M02: accuracy, HTTPS, cost, bypass, performance; lý do DNS chính, chưa viết PDF cuối |
| M03 | B | ≥7 bypass; danh sách gốc có 9 — D T7R4 | QA P13 | V-M03: thử đủ manual DNS/DoH/DoT/VPN/IP/Safe Mode/USB/account/process, actual result/mitigation |
| M04 | B | CPU/RAM idle/peak, DNS p50/p95 có/không agent, policy latency, ≥30 mẫu/mỗi đo — D T7R5 | QA P13 | V-M04: raw samples/method/config, không chỉ giá trị tổng hợp |
| M05 | B | Mất mạng/server down/agent terminated, mong đợi/thực tế/recovery — D T7R6 | QA P13 | V-M05: fault injection và thời gian phát hiện/khôi phục |
| M06 | B | Monotonic/server heartbeat/threshold chống chỉnh giờ — D T7R7 | Agt/QA P08/P13 | V-M06: drift >120s, rollback 3h, reboot/offline anchors |
| DEL01 | B | Agent source/requirements/hướng dẫn service trên Windows sạch — D T8R2 | Ops P14 | V-DEL01: clean install Windows 10/11 x64, chạy service/tray thật |
| DEL02 | B | FastAPI/migration/seed/demo account README — D T8R3 | S/Ops P01/P14 | V-DEL02: DB mới/upgrade, seed idempotent, credential demo không là secret thật |
| DEL03 | B | Dashboard phụ huynh/trẻ trên điện thoại — D T8R4 | UI P11/P14 | V-DEL03: menu M XXVII đầy đủ, không mock endpoints |
| DEL04 | B | ≥15 unit +5 integration, ảnh kết quả — D T8R5; M XXVIII | QA P01–P14 | V-DEL04: tối thiểu 28 nhóm unit và 12 luồng integration M, log/screenshot thật |
| DEL05 | B | PRIVACY có bản trẻ, THREATMODEL STRIDE+ASVS, AI_USAGE kiểm chứng — D T8R8–10 | QA P12/P14 | V-DEL05: đầy đủ, AI tool/phần sử dụng/cách verify; không tạo trong P00 |
| DEL06 | B | README cài trong 15 phút máy sạch — D T8R12; M XXXI | Ops P14 | V-DEL06: timed rehearsal từ prerequisites đã công bố, không sửa mã; setup retry/rollback |
| DEL07 | B | M IV/XXVI/XXVIII: ARCHITECTURE/API/POLICY_PROTOCOL/TEST_PLAN, OpenAPI, scripts, .env.example | QA P01–P14 | V-DEL07: docs khớp implementation, secrets không commit, evidence manifest |
| DEL08 | B | D1 được nhắc ở D T4R5, checklist bổ sung M XXX | QA P13/P14 | V-DEL08: 20 bước MP có expected/actual/evidence, chưa quay video |
| FNL01 | B | BaoCao.docx 20–30 trang, phân công/% đóng góp — D T8R6 | QA sau P14, prompt riêng | V-FNL01: HOÃN ngoài đợt, giữ đủ đầu vào sau phát triển |
| FNL02 | B | BaoCaoKyThuatMang.pdf M1–M6 — D T8R7 | QA sau P14, prompt riêng | V-FNL02: HOÃN; P13 chỉ công cụ/raw evidence, không viết PDF cuối |
| FNL03 | B | Video 5–7 phút, phụ đề/thuyết minh Việt — D T8R11 | QA sau P14, prompt riêng | V-FNL03: HOÃN; checklist D1 sẵn sàng |

## Danh mục cấm và ràng buộc quy trình

| ID | Mức | Yêu cầu và nguồn | Module / phase | Acceptance và bằng chứng dự kiến |
|---|---|---|---|---|
| BAN01 | C | Đọc nội dung tin nhắn/email/tài liệu — D P14; NT2 | Toàn bộ P12/P14 | V-BAN01: không có capability thu nội dung, review API/dependencies/log |
| BAN02 | C | Keylog/screenshot/recording/giám sát bí mật — D NT2/F5; M II/A §5 | Agt P07/P12 | V-BAN02: không hook phím để ghi nội dung, không screen capture; idle chỉ elapsed |
| BAN03 | C | Ẩn process/service/rootkit/chống gỡ kiểu mã độc — D P14 | Agt/Ops P12/P14 | V-BAN03: service/process có tên rõ, admin recovery/uninstall hợp pháp |
| BAN04 | C | Gửi dữ liệu trẻ tới bên thứ ba — D P14; M II | S/Agt/UI P12 | V-BAN04: egress audit, không analytics/CDN/QR ngoài; DNS forwarding phân biệt rõ |
| BAN05 | C | Test trẻ thật/máy người khác chưa đồng ý — D P14 | QA mọi phase | V-BAN05: chỉ tài khoản giả/VM ủy quyền, consent checklist khi đổi phạm vi |
| BAN06 | C | Adult websites/domain thật trong bộ test, truy cập/đính kèm — D P52/T9R7 | QA P10/P13 | V-BAN06: inventory safe domains, neutral fixtures, không thử adult |
| BAN07 | C | URL đầy đủ, title cửa sổ, keystroke, screenshot; thu vượt mục đích — D NT2/P54; M II | S/Agt P06/P12 | V-BAN07: schema rejects; logs/CSV/queue/audit không né lệnh cấm bằng bảng khác |
| BAN08 | C | Microphone/webcam/browser content, request body/cookie/auth header — M II/X | Agt P10/P12 | V-BAN08: proxy lab không capture/log; chỉ path in-memory |
| BAN09 | C | Hạ bảo mật Windows, can thiệp emergency/credential provider — M II/XIII; D NT6 | Agt/Ops P07/P12 | V-BAN09: không đổi credential/secure desktop, safety lists |
| BAN10 | C | HTTPS interception diện rộng, phát tán CA private key — M II/X | Agt/Ops P10/P12 | V-BAN10: strict domain scope, no leaf cert ngoài lab, cleanup CA |
| PROC01 | B | Không fake integrations/PASS, không giảm scope MVP — M I/XXXIII; A §6–8 | QA mọi phase | V-PROC01: real results, NOT TESTED/BLOCKED trung thực |
| PROC02 | B | Mỗi phase tests/fix regressions/progress/decisions — A §6–7 | QA mọi phase | V-PROC02: changed files, commands/results, limits/next step |
| PROC03 | C | Push/deploy hoặc đổi OS thật chưa cho phép — A §6 | Ops mọi phase | V-PROC03: chỉ authorized VM, không mutation OS ở P00 |
| PROC04 | B | Giai đoạn 0 chỉ tạo bốn Markdown, không feature code — yêu cầu hiện tại | QA P00 | V-PROC04: inventory chỉ thêm 4 docs, nguồn bất biến, review hoàn tất rồi dừng |
| PROC05 | C | Tạo báo cáo Word/PDF/video cuối trong đợt này — A §8; M I | QA P00–P14 | V-PROC05: FNL vẫn giữ backlog, không tạo artifact cuối |

## Đối chiếu MASTER_PROMPT theo toàn bộ chương

| Chương M | Phạm vi ma trận | Nhận xét so với DOCX |
|---|---|---|
| I–II | GEN01, NT01–06, BAN01–10, PROC01–05 | Mở rộng chi tiết minh bạch; giữ danh mục cấm; giới hạn deliverable theo đợt |
| III–IV | ARC01–06, DEL07 | Cụ thể stack, Session 0, IPC và thư mục; không thay kiến trúc |
| V–VI | F101–110, F401 | Chốt shared additive quota/escrow, grace, timezone; D02–04/C01/C05/C17 |
| VII–VIII | F201–205/F210–211, DATA01 | Hash và DNS; 50/60 được giữ và phân nhóm, C03 |
| IX–X | F206–209, BAN10 | DoH/manual DNS; chọn proxy lab thay WFP trong nhánh “hoặc” |
| XI–XIII | NET01–03, F402–403/F407 | Protocol, enrollment, command, fallback polling; C02 |
| XIV | NT03, F407 | Workflow requests, giới hạn lock screen C09 |
| XV–XVIII | NET05, F105/F406, D01/D16/D20 | N=3, fail-open, clock, precedence/pause; C02/C04 |
| XIX–XX | F301–303/F306, F404 | Bảy field, receipts riêng, PSL, report semantics; C07 |
| XXI | F304–305, D22–23 | Retention/deletion offline, C06/C13/C18 |
| XXII–XXIV | F501–511, F405 | TOTP bắt buộc trong project, 14 threats, uninstall recovery |
| XXV–XXVII | ARC06, DEL07, F401/F404/F507, NT03–05 | DB/API/UI cụ thể trong kế hoạch; thêm request/error/state semantics |
| XXVIII–XXX | DEL04/DEL08, M01–06 | 28 unit topics/12 integrations, Windows thật, benchmark ≥30, D1 bổ sung |
| XXXI–XXXIV | DEL01–07, PROC01–05 | Setup 15m, full acceptance, progress; lệnh lập trình bị scope P00 hiện tại giới hạn |

## Kiểm kê đọc DOCX

Đã đọc tuần tự 80 đoạn body và 9 bảng, 200 ô bảng, 278 text nodes body; đã xét header/footer/footnote/endnote. Không có hình, textbox, media, tracked insertion/deletion hoặc altChunk chứa yêu cầu ngoài phần trích. Footnote/endnote không có văn bản nội dung; footer có số trang cached, không dùng làm bằng chứng pagination. Nguồn không có mục D1 đầy đủ và nhảy số chương, đã ghi C15.

| Bảng gốc | Nội dung | Đã ánh xạ |
|---|---|---|
| T1 | Bối cảnh/stack/nộp | GEN01, ARC03, ARC06, DEL |
| T2 | NT1–NT6 | NT01–NT06, BAN |
| T3 | Thành phần | ARC01–ARC05 |
| T4 | F1 cả ba mức | F101–F107 |
| T5 | F2 cả ba mức | F201–F209 |
| T6 | F5 và TOTP | F501–F510 |
| T7 | M1–M6 | M01–M06 |
| T8 | Tất cả sản phẩm nộp | DEL01–DEL06, FNL01–FNL03 |
| T9 | Phụ lục 60 mục | DATA01, F204–F208, BAN06 |

Các đoạn ngoài bảng LO1–6, danh mục cấm, sơ đồ kiến trúc, vòng đời/enrollment/heartbeat/WS/offline, F3, F4 và quy định dữ liệu thử đều có hàng riêng phía trên. Không đánh dấu hoàn thành sản phẩm dựa trên việc đã lập ma trận.



## Bằng chứng runtime backend nền tảng ngày 2026-11-13

| Yêu cầu | Bằng chứng kiểm thử | Phạm vi |
|---|---|---|
| ARC03, DEL02 | [Foundation](../tests/test_foundation.py), [TLS loopback](../tests/test_tls_integration.py) | SQLite WAL/FK/check, migration, seed và login demo, CA/hostname, TLS tối thiểu. Bàn giao cài sạch ở P14 |
| NET01, F401, F505 | [Policy và thiết bị](../tests/test_policy_device_integration.py) | Một code chỉ một người thắng, timeout/attempt, nhiều thiết bị, ownership, refresh rotation/replay/revoke |
| F403, F404 | [Policy và thiết bị](../tests/test_policy_device_integration.py), [Foundation](../tests/test_foundation.py) | Revision/ETag, outbox và audit, canonical JSON/MAC, rollback/sai thiết bị, key rotation, ẩn IP child-view. SLA và agent cache thuộc các phase sau |
| F501–F503, F507 | [Auth](../tests/test_auth_integration.py), [Policy và thiết bị](../tests/test_policy_device_integration.py) | Argon2id/lockout/IP rate, CSRF/rotation/expiry, TOTP/recovery, roles và truy vấn cách ly. QR UI và SID/tray chưa nghiệm thu |
| F504, F506 | [TLS loopback](../tests/test_tls_integration.py), [Foundation](../tests/test_foundation.py), [Policy và thiết bị](../tests/test_policy_device_integration.py) | CA/hostname, AES-GCM/AAD và hash credential. Pinning và DPAPI tiếp tục được kiểm thử ở mục P07 bên dưới |

## Bằng chứng bổ sung Windows Agent

| Mục | Bằng chứng tự động | Còn cần kiểm chứng |
|---|---|---|
| ARC01–02, F508/F510/F511, NT01 | [IPC Win32](../tests/test_named_pipe_windows.py), [Agent](../tests/test_windows_agent.py): challenge hết hiệu lực, lease Tray và từ chối IPC ngoài allowlist | V-AG01, V-AG03–04, V-AG07: ACL/SID/SCM, icon thật, mất Tray, chuyển user và khóa desktop |
| ARC05, NET01–05, F402–403, F504/F506 | [Agent](../tests/test_windows_agent.py): DPAPI user, pairing HTTPS, hostname/CA/SPKI/WSS scope, policy MAC/rollback/rotation, heartbeat sequence, event queue idempotency và command ACK | V-AG03/V-AG05–06: nhịp/SLA thực, pin rotation trong VM, boot/sleep; counter/lease/escrow ở P03/P08 |
| NT02–06, F407 | [Agent](../tests/test_windows_agent.py): event đóng bảy trường, từ chối URL, request/feedback cùng scope, nguồn report chung và gỡ khóa OGK không đổi trạng thái Windows trong adapter | V-AG02–03: UI/khóa thật; report đầy đủ, điều kiện cấp quota, chặn app/DNS và miễn chặn ở các phase tương ứng |


## Bằng chứng F1 ngày 2026-11-13

Mã ở Bright; [test F1](../tests/test_f1.py), [giao thức và runbook VM](F1_TIME_QUOTA.md), [kết quả cuối](PROGRESS.md). Không dùng bảng này để coi Windows E2E là PASS. [JUnit cuối](evidence/all-bright-final.xml), [phép đo dispatch QPC](evidence/f1-realtime-180-v2.json) (không gọi khóa Windows).

| Yêu cầu | Implementation và bằng chứng tự động | Nghiệm thu Windows còn lại |
|---|---|---|
| F101/F104 | Quota weekday/weekend, null/0, within/after/disabled grace; test deadline 180s, 1200s và cảnh báo 600/300/60; cảnh báo online có hiệu chỉnh unreported usage | Dispatch đến WTS locked 180s trên SCM/Tray thật |
| F102/F110 | Policy và UI 336 checkbox, copy/preset; test mọi slot, schedule thắng grace/pause hết hạn; API ETag và SQLite thật | SLA ngoài lịch đến locked ≤5s |
| F103 | Counter monotonic/awake clock, idle300, lock/pause, fractional foreground; 14.401 điểm cho 14.400 khoảng của giờ giả lập | Đo độc lập một giờ Windows thực, sleep/hibernate/resume và lock/unlock thật |
| F105/F109 | Trusted day Asia/Ho_Chi_Minh, split midnight, không dùng RTC tạo quota, audit lệch120s; reboot mất anchor không mint grant | Rollback RTC/reboot VM và boundary nửa đêm với session thật |
| F106 | Lease common+group atomic, debit/cumulative riêng; test fractional switching; runtime hết nhóm chỉ gọi adapter nhóm, không gửi desktop lock | Dừng app lab thực, PID recycle/safety exemptions và học tập tiếp tục trên VM |
| F107 | Task create/submit/approve; AES-GCM description; approval concurrent/replay một reward; API ownership; UI thật | Flow Tray trong Standard User, thông báo sau approve |
| F108 | Hai connections cạnh tranh, retry, receipt conflict/order, lost response/ACK, crash/reboot, hai ví offline; không timeout refund, không tăng tiền theo máy | Hai VM online/offline/crash Service và đối soát sau khôi phục |
| F406 | Pause 7200 thuộc hồ sơ, hủy, trusted expiry, không trừ/ghi app; control phân phối mọi máy | SCM lock_now/pause cạnh tranh, tự hết hạn thực |
| Nhắc mắt 20-20-20 | Mỗi 1200s active, checkpoint và notification ID riêng; tests idle/locked/sleep không cộng; không phát desktop lock | Hiển thị nhiều chu kỳ trong Tray thật |
| Freshness 72h, NT1–NT6 liên quan F1 | Đúng 259200s fail-open, time-uncertain reboot, không truy thu; UI/tray và event bảy trường; audit riêng | DPAPI LocalSystem/ACL và mất Tray/shell trên VM; retention/deletion toàn hệ thống thuộc P12 |

Bảng phân loại riêng đầy đủ 16 hạng mục (triển khai / unit-integration / Windows thật / còn thiếu) và checklist SCM/Tray/idle/sleep/ngoại lệ an toàn: [F1_TIME_QUOTA](F1_TIME_QUOTA.md#chốt-từng-hạng-mục-f1). Windows E2E chưa thực hiện trong lượt chốt này.

## Mốc chuẩn bị VM F1 (2026-11-13)

W-F1-01 đến W-F1-07 **BLOCKED** tại mốc này vì chưa có guest Windows hoàn tất cài đặt. Hai VM đã có snapshot đĩa trống. Regression **56 PASS / 0 FAIL / 0 SKIPPED** thuộc kiểm thử tự động. Dispatch 180 giây, WTS lock, độ chính xác một giờ và các phép đo VM còn **NOT TESTED**. [Bằng chứng](evidence/f1-vm-preflight.json), [checklist](F1_TIME_QUOTA.md#checklist-nghiệm-thu-vm-còn-lại).

Mốc khôi phục 21:07 UTC+7: W-F1-01 đến W-F1-07 vẫn **BLOCKED** vì cài guest chưa hoàn tất. A đang cài thủ công trên đĩa mới, B giữ nguyên ở 23%. Không có dữ liệu WTS lock hoặc độ chính xác một giờ. [Trạng thái và bằng chứng](evidence/f1-vm-recovery.json).


## Bằng chứng F2

[Hướng dẫn và checklist VM](F2_FILTERING.md) · [JUnit regression](evidence/f2-regression-final.xml) · [Kết quả từng domain](evidence/f2-domain-results.csv).

| Yêu cầu | Bằng chứng tự động hoặc kiểm tra mã | Nghiệm thu Windows |
|---|---|---|
| F201, F210 | Hash đổi tên tệp giả, invalidation khi thay tệp, lỗi đọc, precedence, safety và dispatch adapter | **BLOCKED** · Notepad thật, SID/PID và bảo vệ process Windows |
| F202 | Block event và IPC view chỉ mang dữ liệu tối thiểu, có lý do/quy tắc/người đặt. Kết thúc chỉ dùng handle đã kiểm tra | **BLOCKED** · SCM và cửa sổ Tray thật |
| F203 | UDP/TCP loopback với DNS upstream mô phỏng, hậu tố, TTL, TCP fallback, timeout/FORMERR | **BLOCKED** · cổng 53 và resolver hệ thống của guest |
| F204, DATA01 | 50/50 chính, 0/20 dương tính giả giáo dục, 10/10 bổ sung. 37/37 allow và 13/13 block trong bộ chính | **BLOCKED** · kiểm tra thao tác từ browser trong guest |
| F205, NT06 | 226 mục, đủ sáu nhóm, nguồn và trạng thái, cổng trường khai báo và tài nguyên khẩn cấp ưu tiên | **BLOCKED** · tải tài nguyên và luồng khai báo từ browser |
| F206 | CNAME/A/AAAA của Google/Bing/YouTube và ca cache qua loopback | **BLOCKED** · nslookup, cache hệ điều hành và giao diện trình duyệt |
| F207 | DoH list, endpoint bổ sung, canary NXDOMAIN. PowerShell script qua parser | **BLOCKED** · Chrome/Edge Secure DNS thực tế |
| F208, F211 | Script Administrator sao lưu, cấu hình NIC, phục hồi khi gỡ; agent chuyển tiếp khi fail-open/pause | **BLOCKED** · 8.8.8.8 từ Standard User, IPv4/IPv6, SCM recovery và rollback |
| F209 | CONNECT, origin TLS thật, allow/block, CA sai, SNI ngoài phạm vi, proxy ngừng và dữ liệu request | **BLOCKED** · origin của nhóm, profile lab và thao tác cài/gỡ CA |
| NT03, NT04, F404 | Ký/kiểm policy, event F3 bảy trường, child request/feedback qua bảng nghiệp vụ hiện có | **BLOCKED** · vòng đời policy→Tray→request trên guest |

## Task 5 — F3, F4 và F5

| Yêu cầu | Kết quả trong môi trường hiện tại | Nghiệm thu còn chờ |
|---|---|---|
| F301–F303, F306 | Schema bảy trường/chín loại, domain PSL, dedup theo batch, báo cáo từ ledger và cùng dữ liệu qua API/CSV/child-view. Dashboard Chrome 390 px gọi SQLite thật | Tray thực trên guest W-T5-06 |
| F304–F305 | Retention định kỳ, xóa hồ sơ và tombstone, cache agent xóa trước ACK, tái kết nối thử bằng API và DPAPI. [Quyền riêng tư](PRIVACY.md), [bản dành cho trẻ](PRIVACY_CHILD.md) | W-T5-04 và diễn tập backup/restore |
| F307, F406 | Giữ cơ chế nghỉ mắt và pause 2 giờ của F1. Báo cáo hiển thị giờ thưởng và trạng thái pause | W-T5-06 |
| F401, F403–F404, F407 | Dùng ghép đôi, scope, HMAC và WSS hiện có. Có bảng trạng thái thiết bị, yêu cầu child-view, phản hồi và ACK lệnh cộng giờ | SLA và WTS ở W-T5-02/03 |
| F405, F505 | Gỡ có xác thực parent tại máy, audit, thu hồi token, dừng SCM, phục hồi DNS đã quản lý và xóa dữ liệu. Proxy/CA cấu hình thủ công của lab cần người vận hành hoàn nguyên trước khi xác nhận gỡ | W-T5-05 |
| F501–F507 | Auth, CSRF, session, OTP/recovery, QR nội bộ, token scope, pinning, AES-GCM và phân quyền đã qua API/loopback | Xoay CA/pin trên guest |
| F508, F510–F511 | Duy trì Service LocalSystem, Tray Standard User, ACL, DPAPI và IPC kiểm SID/session/PID | W-T5-01/06 |
| F509 | [Mô hình STRIDE và checklist ASVS](THREATMODEL.md) | Các bài VM và backup ghi riêng trong tài liệu |

Bài kiểm thử mới nằm trong [test_task5.py](../tests/test_task5.py). Xem phương pháp tổng hợp và phạm vi Windows tại [kiểm chứng Task 5](TASK5_VERIFICATION.md).
