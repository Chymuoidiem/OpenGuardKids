# OpenGuard Kids — Repository Instructions

## 1. Project

Build the complete OpenGuard Kids client-server system for Windows 10/11 x64.

Primary requirements:
- docs/requirements/DoAn_UD_QL_SD_PC_TreEm.docx

Detailed implementation specification:
- docs/MASTER_PROMPT.md

Read both documents for initial planning. For later tasks, consult relevant sections and the implementation plan.

## 2. Requirements

Implement ALL levels:
- BẮT BUỘC
- NÊN CÓ
- CÓ THÌ TỐT

Never implement anything explicitly prohibited by the original assignment.

The original DOCX is authoritative. Explicitly approved project decisions in MASTER_PROMPT.md refine ambiguous requirements but must never override prohibitions.

## 3. Architecture

Use:
- Python 3.11+
- FastAPI
- SQLite / SQLAlchemy / Alembic
- Windows Service with pywin32
- psutil
- Windows Tray UI
- Local DNS proxy
- HTTPS communication
- Responsive web dashboard

Preserve the required client-server architecture.

## 4. Confirmed decisions

- Policy expiry: N = 3 days.
- Expiry behavior: fail-open.
- Timezone: Asia/Ho_Chi_Minh.
- Quota belongs to the child profile.
- Multiple devices share the same quota.
- Simultaneous device usage is additive.
- Offline budgets require server reservations.
- Parent rewards and task approvals are idempotent.
- Weekly report export: CSV.
- HTTPS path filtering: controlled lab domain only.
- Default 3-minute acceptance test: hard deadline at 180 seconds.
- No final Word/PDF reports or demo video during this development phase.

Record other decisions in docs/DECISIONS.md.

## 5. Privacy and prohibitions

Strictly enforce NT1–NT6.

NEVER implement:
- Keylogging.
- Screen recording or screenshots.
- Reading messages, emails, or documents.
- Hidden processes or services.
- Rootkits or malware-like uninstall prevention.
- Undisclosed monitoring.
- Third-party transfer of child activity data.
- Full URL or browsing-content storage.
- Testing on real children without proper consent.
- Testing with actual adult-content websites.

Preserve the exact required seven-field activity event schema and its allowed event types.

## 6. Development rules

- Write functioning code, not pseudocode.
- Build real integrations rather than fake implementations.
- Follow the approved implementation plan.
- Work on one phase at a time.
- Add relevant automated tests.
- Run tests after meaningful changes.
- Fix regressions before marking a task complete.
- Keep security checks server-side.
- Do not expose secrets or commit credentials.
- Do not change real Windows DNS, proxy, certificates, firewall rules, or service configuration without explicit approval.
- Test privileged enforcement inside authorized Windows VMs.
- Do not push or deploy without permission.

## 7. Progress tracking

Maintain:
- docs/IMPLEMENTATION_PLAN.md
- docs/PROGRESS.md
- docs/DECISIONS.md
- docs/REQUIREMENTS_MATRIX.md

Record:
- Completed tasks.
- Remaining tasks.
- Files changed.
- Tests run.
- Actual results.
- Known limitations.
- Next implementation step.

Never claim PASS without evidence.

## 8. Completion policy

The system is not complete until every permitted required, recommended, and bonus feature has been implemented and verified.

Do not generate the final academic report yet.
