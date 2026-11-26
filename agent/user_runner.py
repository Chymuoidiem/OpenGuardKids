"""User-Mode Child Runner (EmbeddedChildRunner) powered by the real agent core.

Runs under the current user session inside .venv without requiring Administrator rights,
Windows Service installation, Program Files Python, or modifying host DNS/CA/Firewall.
"""
from __future__ import annotations

import argparse
import ctypes
import json
import math
import os
from pathlib import Path
import re
import secrets
import sys
from threading import Event, Lock, Thread
import time
from typing import Callable
from uuid import uuid4

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import psutil

from .notices import LOCK_NOTICE, UNLOCK_NOTICE, friendly_notice
from .protocol import normalize_domain
from .runtime import WORK_ERRORS, Agent, TrayBridge
from .storage import DPAPI, Store
from .transport import Transport

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_RUNTIME_DIR = ROOT / ".ogk-child-runtime"
PROFILE_META_FILE = "profile.json"
_EXE_NAME_RE = re.compile(r'^[^\\/:?*<>"|\x00-\x1f]{1,120}\.exe$')


def _windows_awake_clock() -> float:
    """Return Windows unbiased interrupt time (excludes sleep) in seconds, with monotonic fallback."""
    if sys.platform == "win32":
        try:
            ticks = ctypes.c_uint64(0)
            if ctypes.windll.kernel32.QueryUnbiasedInterruptTime(ctypes.byref(ticks)):
                return ticks.value / 1e7
        except Exception:
            pass
    return time.monotonic()


def _fallback_tray_sample() -> dict | None:
    """Pure-ctypes fallback for reading foreground PID and idle seconds on Windows."""
    if sys.platform != "win32":
        return None
    try:
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32

        class _LASTINPUTINFO(ctypes.Structure):
            _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]

        lii = _LASTINPUTINFO()
        lii.cbSize = ctypes.sizeof(_LASTINPUTINFO)
        idle_sec = 0.0
        if user32.GetLastInputInfo(ctypes.byref(lii)):
            tick_now = int(kernel32.GetTickCount()) & 0xFFFFFFFF
            elapsed_ms = (tick_now - int(lii.dwTime)) & 0xFFFFFFFF
            if elapsed_ms >= 0x80000000:
                elapsed_ms = 0
            idle_sec = min(86400.0, max(0.0, elapsed_ms / 1000.0))

        hwnd = user32.GetForegroundWindow()
        pid = ctypes.c_ulong(0)
        if hwnd:
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        return {"pid": int(pid.value), "idle_sec": idle_sec}
    except Exception:
        return None


def _detect_windows_session_and_sid() -> tuple[int, str | None]:
    """Read the current Windows interactive session ID and user SID without brittle imports."""
    if sys.platform != "win32":
        return 1, None
    session_id = 1
    sid: str | None = None
    pid = os.getpid()
    try:
        import win32ts

        session_id = int(win32ts.ProcessIdToSessionId(pid))
    except Exception:
        try:
            sid_out = ctypes.c_ulong(1)
            if ctypes.windll.kernel32.ProcessIdToSessionId(pid, ctypes.byref(sid_out)):
                session_id = int(sid_out.value)
        except Exception:
            session_id = 1

    try:
        import win32api
        import win32con
        import win32security

        proc_handle = win32api.OpenProcess(win32con.PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        try:
            token = win32security.OpenProcessToken(proc_handle, win32security.TOKEN_QUERY)
            try:
                user_sid, _ = win32security.GetTokenInformation(token, win32security.TokenUser)
                sid = win32security.ConvertSidToStringSid(user_sid)
            finally:
                win32api.CloseHandle(token)
        finally:
            win32api.CloseHandle(proc_handle)
    except Exception:
        sid = None
    return session_id, sid


class _UserModeActivityAdapter:
    """Read-only Windows foreground/idle adapter for user-mode screen-time accounting.

    Uses the real Identity adapter when available and falls back safely to psutil/ctypes
    so standard-user sessions always count foreground activity accurately without ever
    terminating host processes.
    """

    def __init__(self) -> None:
        self._identity = None
        self._tray_sample = None
        try:
            from .activity_windows import Identity

            self._identity = Identity()
        except Exception:
            self._identity = None
        try:
            from .activity_windows import tray_sample

            self._tray_sample = tray_sample
        except Exception:
            self._tray_sample = None

    def pulse_activity(self) -> dict | None:
        raw = None
        if self._tray_sample is not None:
            try:
                raw = self._tray_sample()
            except Exception:
                raw = None
        if raw is None:
            raw = _fallback_tray_sample()
        if (
            isinstance(raw, dict)
            and isinstance(raw.get("pid"), int)
            and isinstance(raw.get("idle_sec"), (int, float))
        ):
            return {
                "pid": max(0, raw["pid"]),
                "idle_sec": max(0.0, min(86400.0, float(raw["idle_sec"]))),
            }
        return None

    def sample(self, value, session, expected_sid=None):
        if not value:
            return None
        if self._identity is not None:
            try:
                result = self._identity.sample(value, session, expected_sid)
                if result is not None:
                    return result
            except Exception:
                pass
        pid = int(value.get("pid") or 0)
        if pid <= 0:
            try:
                active_console = None
                try:
                    import win32ts

                    active_console = int(win32ts.WTSGetActiveConsoleSessionId())
                except Exception:
                    active_console = int(ctypes.windll.kernel32.WTSGetActiveConsoleSessionId())
                if active_console is not None and active_console != session:
                    return None
                return {
                    "app": "explorer.exe",
                    "sha256": None,
                    "hash_state": "failed",
                    "study_browser": False,
                    "protected": True,
                    "idle_sec": float(value.get("idle_sec", 0.0)),
                    "pid": 0,
                    "created": 0.0,
                    "sid": None,
                    "awake_mono": _windows_awake_clock(),
                    "image_identity": None,
                }
            except Exception:
                return None
        # Fallback for elevated/protected foreground windows or UWP hosts in the same
        # active console session: count screen time safely without allowing termination.
        try:
            active_console = None
            proc_session = None
            try:
                import win32ts

                active_console = int(win32ts.WTSGetActiveConsoleSessionId())
                proc_session = int(win32ts.ProcessIdToSessionId(pid))
            except Exception:
                active_console = int(ctypes.windll.kernel32.WTSGetActiveConsoleSessionId())
                out = ctypes.c_ulong(0)
                if ctypes.windll.kernel32.ProcessIdToSessionId(pid, ctypes.byref(out)):
                    proc_session = int(out.value)

            if active_console is not None and active_console != session:
                return None
            if proc_session is not None and proc_session != session:
                return None

            proc = psutil.Process(pid)
            name = (proc.name() or "").casefold()
            if not _EXE_NAME_RE.fullmatch(name):
                return None
            return {
                "app": name,
                "sha256": None,
                "hash_state": "failed",
                "study_browser": False,
                "protected": True,
                "idle_sec": float(value.get("idle_sec", 0.0)),
                "pid": pid,
                "created": proc.create_time(),
                "sid": None,
                "awake_mono": _windows_awake_clock(),
                "image_identity": None,
            }
        except Exception:
            return None

    def block_group(self, _sample, _session) -> bool:
        # User-mode runner does not terminate host processes; it only accounts time & alerts.
        return False

    def close(self) -> None:
        if self._identity is not None:
            try:
                self._identity.close()
            except Exception:
                pass


def _build_activity_adapter() -> _UserModeActivityAdapter | None:
    if sys.platform != "win32":
        return None
    try:
        return _UserModeActivityAdapter()
    except Exception:
        return None


class LocalAESProtector:
    """Fallback protector when DPAPI is unavailable (e.g. non-Windows platforms)."""

    def __init__(self, directory: Path):
        self.key_file = directory / ".runner.key"
        directory.mkdir(parents=True, exist_ok=True)
        if self.key_file.is_file():
            raw = self.key_file.read_bytes()
            if len(raw) == 32:
                self._aead = AESGCM(raw)
                return
        raw = AESGCM.generate_key(bit_length=256)
        self.key_file.write_bytes(raw)
        self._aead = AESGCM(raw)

    def protect(self, data: bytes) -> bytes:
        nonce = secrets.token_bytes(12)
        return nonce + self._aead.encrypt(nonce, data, None)

    def unprotect(self, raw: bytes) -> bytes:
        return self._aead.decrypt(raw[:12], raw[12:], None)


def build_user_protector(directory: Path):
    """Return user-scoped DPAPI on Windows (or AES-GCM fallback elsewhere)."""
    directory.mkdir(parents=True, exist_ok=True)
    if sys.platform == "win32":
        dpapi = DPAPI()
        try:
            probe = dpapi.protect(b"ogk-probe")
            if dpapi.unprotect(probe) == b"ogk-probe":
                return dpapi
        except Exception:
            pass
    return LocalAESProtector(directory)


def read_runner_profile(runtime_dir: Path = DEFAULT_RUNTIME_DIR) -> dict:
    """Read non-secret runner metadata (origin, pins, ca_pem, child_name, child_id, device_id)."""
    path = Path(runtime_dir) / PROFILE_META_FILE
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_runner_profile(runtime_dir: Path, payload: dict) -> None:
    runtime_dir.mkdir(parents=True, exist_ok=True)
    # Never write secrets or tokens into profile metadata; credentials stay encrypted in Store.
    clean = {
        "origin": payload.get("origin", ""),
        "pins": list(payload.get("pins") or []),
        "ca_pem": payload.get("ca_pem", "") or "",
        "child_id": payload.get("child_id", "") or "",
        "child_name": payload.get("child_name", "") or "",
        "device_id": payload.get("device_id", "") or "",
    }
    tmp = runtime_dir / (PROFILE_META_FILE + ".tmp")
    tmp.write_text(json.dumps(clean, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(runtime_dir / PROFILE_META_FILE)


class EmbeddedChildRunner:
    """In-process user-mode controller around real Store, Transport, TrayBridge, and Agent."""

    def __init__(
        self,
        origin: str,
        pins: list[str] | tuple[str, ...],
        ca_pem: Path | str | None = None,
        *,
        runtime_dir: Path = DEFAULT_RUNTIME_DIR,
        child_name: str = "",
        session_id: int | None = None,
        on_update: Callable[[dict], None] | None = None,
    ):
        self.origin = origin.strip().rstrip("/")
        self.pins = [p.strip() for p in pins if p and p.strip()]
        self.ca_pem = str(ca_pem) if ca_pem else None
        self.runtime_dir = Path(runtime_dir)
        self.runtime_dir.mkdir(parents=True, exist_ok=True)

        detected_session, detected_sid = _detect_windows_session_and_sid()
        self.session_id = detected_session if session_id is None else int(session_id)
        self._user_sid = detected_sid
        self._activity = _build_activity_adapter()
        self.on_update = on_update

        saved_meta = read_runner_profile(self.runtime_dir)
        self.child_name = child_name.strip() or saved_meta.get("child_name", "")
        self.protector = build_user_protector(self.runtime_dir)
        self.store = Store(self.runtime_dir, self.protector)
        self.transport = Transport(self.origin, self.pins, self.ca_pem)
        self.bridge = TrayBridge()
        self.stop_event = Event()
        self.agent = Agent(
            self.store,
            self.transport,
            self.bridge,
            self.stop_event,
            activity=self._activity,
            sid=self._user_sid,
        )

        self._lock = Lock()
        self._agent_thread: Thread | None = None
        self._pulse_thread: Thread | None = None
        self._running = False
        self._last_action_id: str | None = None
        self._dismissed_locks: set[str] = set()
        self._dismissed_quota_sig: tuple | None = None
        self._lock_source: str | None = None
        self._lock_reason: str | None = None
        self._lock_quota_sig: tuple | None = None
        self._simulated_locked = False
        self._lock_notice = ""
        self._last_view: dict = {}
        self._last_results_seen: dict[str, str] = {}
        self._last_job_feedback = ""
        self._was_enrolled = bool(self.agent.credentials)

        if self.agent.credentials:
            self._persist_profile()

    def _persist_profile(self) -> None:
        creds = self.agent.credentials or {}
        if not creds:
            return
        _write_runner_profile(
            self.runtime_dir,
            {
                "origin": self.origin,
                "pins": self.pins,
                "ca_pem": self.ca_pem or "",
                "child_id": creds.get("child_id", ""),
                "child_name": self.child_name,
                "device_id": creds.get("device_id", ""),
            },
        )

    def _build_pulse(self) -> dict:
        if self._activity is not None:
            sample = self._activity.pulse_activity()
            if sample is not None:
                return {"op": "pulse", "activity": sample}
        return {"op": "pulse"}

    def _quota_epoch_sig(self, reply: dict) -> tuple:
        transparency = reply.get("transparency") or {}
        f1 = reply.get("f1") or {}
        return (
            reply.get("version", 0),
            transparency.get("bonus_seconds_today", 0),
            self.agent.last_credit,
            f1.get("pause_until", 0),
            reply.get("override_until"),
        )

    def enroll(self, code: str, *, child_name: str = "") -> str:
        """Complete pairing against /api/v1/enroll/complete using real Agent.enroll()."""
        cleaned = code.strip().upper()
        if child_name.strip():
            self.child_name = child_name.strip()
        msg = self.agent.enroll(cleaned)
        if self.agent.credentials:
            self._was_enrolled = True
            self._persist_profile()
        self._emit_update()
        return msg

    def start(self, *, wait_sync_seconds: float = 0.0) -> None:
        """Start the real Agent control loop and TrayBridge pulse loop."""
        with self._lock:
            if self._running:
                return
            self.stop_event.clear()
            self.bridge.attach(self.session_id)
            self.bridge.receive(self.session_id, self._build_pulse())
            self._running = True
            self._pulse_thread = Thread(target=self._pulse_loop, name="ogk-user-pulse", daemon=True)
            self._agent_thread = Thread(target=self._run_agent, name="ogk-user-agent", daemon=True)
            self._pulse_thread.start()
            self._agent_thread.start()

        if wait_sync_seconds > 0 and self.agent.credentials:
            self.wait_until_synced(timeout=wait_sync_seconds)

    def _run_agent(self) -> None:
        try:
            self.agent.run()
        finally:
            with self._lock:
                self._running = False
            self._emit_update()

    def _sync_child_name_from_view(self, view: dict) -> None:
        transparency = view.get("transparency") or self.agent.snapshot or {}
        report = transparency.get("report") or {}
        candidate = (
            report.get("nickname")
            or report.get("child_name")
            or transparency.get("nickname")
            or transparency.get("child_name")
            or ""
        )
        if isinstance(candidate, str) and candidate.strip() and candidate.strip() != self.child_name:
            self.child_name = candidate.strip()
            self._persist_profile()

    def _pulse_loop(self) -> None:
        last_snapshot_sig = None
        while not self.stop_event.is_set():
            if self._was_enrolled and not self.agent.credentials:
                (self.runtime_dir / PROFILE_META_FILE).unlink(missing_ok=True)
                self._was_enrolled = False
                self._simulated_locked = False
                self._lock_source = None
                self._lock_reason = None
                self._lock_quota_sig = None
                self._lock_notice = ""
                self.bridge.session_change(self.session_id, False)
                self._emit_update()
                break
            reply = self.bridge.receive(self.session_id, self._build_pulse())
            if isinstance(reply, dict) and "error" not in reply:
                self._last_view = reply
                self._sync_child_name_from_view(reply)
                for res in reply.get("results", []):
                    jid = res.get("id", "")
                    msg = res.get("message", "")
                    if jid and self._last_results_seen.get(jid) != msg:
                        self._last_results_seen[jid] = msg
                        self._last_job_feedback = msg

                action = reply.get("action")
                active_lock = (self.agent.state or {}).get("active_lock")
                quota_sig = self._quota_epoch_sig(reply)

                if action and action.get("type") == "lock":
                    aid = action.get("id")
                    if isinstance(active_lock, dict) and active_lock.get("id"):
                        lock_id = active_lock["id"]
                        if aid != self._last_action_id and lock_id not in self._dismissed_locks:
                            self._last_action_id = aid
                            self._lock_source = "command"
                            self._lock_reason = None
                            self._lock_quota_sig = None
                            self._simulated_locked = True
                            self._lock_notice = action.get("notice") or LOCK_NOTICE
                            # Simulate lock confirmation safely without calling LockWorkStation().
                            self.bridge.session_change(self.session_id, True)
                            self._emit_update()
                    else:
                        # Quota/schedule deadline lock: avoid re-popping after parent dismisses in same epoch.
                        if aid != self._last_action_id and quota_sig != self._dismissed_quota_sig:
                            notice_text = action.get("notice") or LOCK_NOTICE
                            self._last_action_id = aid
                            self._lock_source = "quota"
                            self._lock_reason = "schedule" if "khung giờ" in notice_text.lower() else "quota"
                            self._lock_quota_sig = quota_sig
                            self._simulated_locked = True
                            self._lock_notice = notice_text
                            self.bridge.session_change(self.session_id, True)
                            self._emit_update()

                if self._simulated_locked:
                    should_unlock = False
                    if self._lock_source == "command" and active_lock is None:
                        should_unlock = True
                    elif self._lock_source == "quota":
                        f1_state = reply.get("f1") or {}
                        schedule_reopened = (
                            self._lock_reason == "schedule" and f1_state.get("reason") != "schedule"
                        )
                        quota_restored = (
                            self._lock_reason == "quota"
                            and f1_state.get("reason") is None
                            and not f1_state.get("time_uncertain")
                            and (f1_state.get("remaining") is None or f1_state.get("remaining") > 0)
                        )
                        if (
                            schedule_reopened
                            or quota_restored
                            or quota_sig != self._lock_quota_sig
                            or bool(reply.get("override_until"))
                            or f1_state.get("pause_until", 0) > (self.agent.now() or time.time())
                        ):
                            should_unlock = True
                    if should_unlock:
                        self._simulated_locked = False
                        self._lock_source = None
                        self._lock_reason = None
                        self._lock_quota_sig = None
                        self._lock_notice = ""
                        self.bridge.session_change(self.session_id, False)
                        self._emit_update()

                remaining_sec = self._effective_remaining_sec(reply)
                used_sec = self._effective_used_sec(reply, remaining_sec)
                f1_state = reply.get("f1") or {}
                today_report = ((reply.get("transparency") or {}).get("report") or {}).get("today") or {}
                now_ts = int(self.agent.now() or time.time())
                today_day = today_report.get("day") or ""
                local_map = f1_state.get("local_consumed") or self.agent.counter.data.get("daily_consumed") or {}
                local_today = int(local_map.get(today_day, 0) or 0) if today_day else sum(int(v or 0) for v in local_map.values())
                sig = (
                    bool(self.agent.credentials),
                    bool(self.agent.anchor is not None),
                    bool(reply.get("transparency")),
                    reply.get("enrolled"),
                    reply.get("state"),
                    reply.get("version"),
                    reply.get("notice"),
                    reply.get("server_offline"),
                    self._simulated_locked,
                    remaining_sec,
                    used_sec,
                    local_today,
                    today_report.get("quota_sec"),
                    today_report.get("reward_sec"),
                    today_report.get("remaining_sec"),
                    today_report.get("study_used_sec"),
                    (reply.get("transparency") or {}).get("bonus_seconds_today"),
                    f1_state.get("pause_until", 0),
                    bool((f1_state.get("pause_until") or 0) > now_ts),
                    reply.get("override_until") or 0,
                    bool((reply.get("override_until") or 0) > now_ts),
                    f1_state.get("reason") or "",
                    tuple((h.get("id"), h.get("status"), h.get("feedback")) for h in (reply.get("history") or ())),
                    tuple((t.get("id"), t.get("state"), t.get("title"), t.get("reward_sec")) for t in (reply.get("tasks") or ())),
                    self.agent.last_credit,
                    self.child_name,
                    self._last_job_feedback,
                    self.agent.ws_ready.is_set(),
                )
                if sig != last_snapshot_sig:
                    last_snapshot_sig = sig
                    self._emit_update()
            self.stop_event.wait(0.1)

    def _effective_remaining_sec(self, view: dict | None = None) -> int | None:
        """Return live countdown remaining seconds from Counter, falling back to synced report."""
        src = view if view is not None else (self._last_view or {})
        policy = self.agent.policy
        stamp = self.agent.now()
        if policy and stamp is not None:
            from datetime import datetime
            from zoneinfo import ZoneInfo

            local = datetime.fromtimestamp(stamp, ZoneInfo(policy["timezone"]))
            if policy["quota"]["weekend_sec" if local.weekday() >= 5 else "weekday_sec"] is None:
                return None
        f1 = src.get("f1") or self.agent.quota_view or {}
        state_val = src.get("state") or ("active" if self.agent.policy else "")
        live = (
            f1.get("remaining")
            if state_val in ("active", "locked") and not f1.get("time_uncertain")
            else None
        )
        if live is not None:
            val = float(live)
            return max(0, int(math.ceil(val - 1e-7)))
        snapshot = src.get("transparency") or self.agent.snapshot or {}
        today = (snapshot.get("report") or {}).get("today") or {}
        return today.get("remaining_sec")

    def _effective_used_sec(self, view: dict | None, remaining_sec: int | None) -> int:
        src = view if view is not None else (self._last_view or {})
        f1 = src.get("f1") or self.agent.quota_view or {}
        snapshot = src.get("transparency") or self.agent.snapshot or {}
        report = snapshot.get("report") or {}
        today = report.get("today") or {}
        today_day = today.get("day")
        quota_sec = today.get("quota_sec")
        reward_sec = int(today.get("reward_sec", 0) or 0)
        study_used_sec = int(today.get("study_used_sec", 0) or 0)
        used_sec = int(today.get("used_sec", 0) or 0)
        local_map = f1.get("local_consumed") or self.agent.counter.data.get("daily_consumed") or {}
        snap_local_map = self.agent.snapshot_local_consumed or {}
        with self.agent.counter.guard:
            counter_day = self.agent.counter.context[0] if self.agent.counter.context else None
            counter_credit = float(self.agent.counter.credit or 0.0)
        if counter_day and today_day and today_day != counter_day:
            local_cur = int(local_map.get(counter_day, 0) or 0)
            return max(0, int(math.floor(local_cur - counter_credit + 1e-7)))
        if today_day:
            credit = counter_credit if (counter_day is None or counter_day == today_day) else 0.0
            local_today = int(local_map.get(today_day, 0) or 0)
            local_elapsed = max(0, int(math.floor(local_today - credit + 1e-7)))
            snap_local_today = int(snap_local_map.get(today_day, 0) or 0)
            unreported_local = max(0, local_elapsed - snap_local_today)
            used_sec = max(used_sec + unreported_local, local_elapsed + study_used_sec)
        cur_version = (self.agent.policy or {}).get("version")
        snap_version = report.get("policy_version")
        snap_bonus = snapshot.get("bonus_seconds_today")
        cur_bonus = self.agent.last_credit
        snapshot_matches_live = (
            cur_version is not None
            and snap_version == cur_version
            and (cur_bonus is None or snap_bonus == cur_bonus)
            and (counter_day is None or not today_day or today_day == counter_day)
        )
        if snapshot_matches_live and quota_sec is not None and remaining_sec is not None:
            live_cap = max(0, int(quota_sec) + reward_sec - int(remaining_sec)) + study_used_sec
            if (
                not f1.get("time_uncertain")
                and f1.get("remaining") is not None
                and int(today.get("used_sec", 0) or 0) <= int(quota_sec) + reward_sec + study_used_sec
            ):
                used_sec = live_cap
            else:
                used_sec = max(used_sec, live_cap)
        return used_sec

    def wait_until_synced(self, timeout: float = 8.0) -> bool:
        """Wait until initial heartbeat, policy verification, and active state confirmation finish."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and not self.stop_event.is_set():
            if (
                self.agent.policy is not None
                and self.agent.snapshot is not None
                and self.agent.anchor is not None
                and self.agent.last_heartbeat_state in ("active", "locked")
            ):
                return True
            self.stop_event.wait(0.05)
        return (
            self.agent.policy is not None
            and self.agent.anchor is not None
            and self.agent.last_heartbeat_state in ("active", "locked")
        )

    def dismiss_simulated_lock(self) -> None:
        """Safely dismiss the simulated lock screen on the host PC without locking Windows."""
        active_lock = (self.agent.state or {}).get("active_lock")
        if isinstance(active_lock, dict) and active_lock.get("id"):
            self._dismissed_locks.add(active_lock["id"])
        if self._lock_source == "quota":
            self._dismissed_quota_sig = self._quota_epoch_sig(self._last_view or {})
        self._simulated_locked = False
        self._lock_source = None
        self._lock_reason = None
        self._lock_quota_sig = None
        self._lock_notice = ""
        self.bridge.session_change(self.session_id, False)
        self._emit_update()

    def request_more_time(self) -> dict:
        job_id = str(uuid4())
        res = self.bridge.receive(self.session_id, {"id": job_id, "op": "submit", "kind": "more_time", "domain": None})
        self.agent.changed.set()
        return res

    def report_blocked_domain(self, domain: str) -> dict:
        try:
            clean = normalize_domain(domain.strip())
        except ValueError as exc:
            raise ValueError("Tên miền không hợp lệ. Ví dụ: school.example") from exc
        job_id = str(uuid4())
        res = self.bridge.receive(self.session_id, {"id": job_id, "op": "submit", "kind": "blocked_by_mistake", "domain": clean})
        self.agent.changed.set()
        return res

    def submit_task(self, task_id: str) -> dict:
        job_id = str(uuid4())
        res = self.bridge.receive(self.session_id, {"id": job_id, "op": "task_submit", "task_id": task_id})
        self.agent.changed.set()
        return res

    def refresh_view(self) -> dict:
        job_id = str(uuid4())
        res = self.bridge.receive(self.session_id, {"id": job_id, "op": "refresh_view"})
        self.agent.changed.set()
        return res

    def stop(self) -> None:
        """Stop the background Agent and pulse threads cleanly."""
        should_flush = (
            self.agent.offline_since is None
            and bool(self.agent.credentials)
            and self.agent.now() is not None
            and self.agent.policy is not None
        )
        self.stop_event.set()
        with self._lock:
            agent_t = self._agent_thread
            pulse_t = self._pulse_thread
            self._running = False
        if agent_t and agent_t.is_alive():
            agent_t.join(timeout=5)
        if pulse_t and pulse_t.is_alive():
            pulse_t.join(timeout=2)
        self.agent.counter.seal_active_online()
        if should_flush and self.agent.credentials and self.agent.now() is not None and self.agent.policy is not None:
            old_timeout = getattr(self.transport, "timeout", None)
            try:
                if old_timeout is not None:
                    self.transport.timeout = 1.5
                self.agent._send_pending()
                self.agent.counter.reconcile(
                    self.agent._api,
                    self.agent.credentials,
                    self.agent.state["keys"],
                    self.agent.now(),
                    self.agent.policy,
                )
            except WORK_ERRORS:
                pass
            finally:
                if old_timeout is not None:
                    self.transport.timeout = old_timeout
        if self._activity is not None:
            try:
                self._activity.close()
            except Exception:
                pass
        try:
            self.transport.close()
        except Exception:
            pass
        self._emit_update()

    def disconnect(self) -> None:
        """Stop the runner and clear local pairing state so the user can pair again."""
        self.stop()
        self.agent._revoke_local()
        (self.runtime_dir / PROFILE_META_FILE).unlink(missing_ok=True)
        self.child_name = ""
        self._simulated_locked = False
        self._lock_source = None
        self._lock_reason = None
        self._lock_quota_sig = None
        self._dismissed_quota_sig = None
        self._lock_notice = ""
        self._last_view = {}
        self._last_job_feedback = ""
        self._emit_update()

    def status_snapshot(self) -> dict:
        creds = self.agent.credentials or {}
        policy = self.agent.policy or {}
        view = self._last_view or {}
        self._sync_child_name_from_view(view)
        snapshot = view.get("transparency") or self.agent.snapshot or {}
        report = snapshot.get("report") or {}
        today = report.get("today") or {}
        f1 = view.get("f1") or self.agent.quota_view or {}
        state = self.agent.state or {}
        raw_notice = view.get("notice") or self.agent.notice or ""
        if not creds:
            state_label = "unpaired"
        elif self._simulated_locked:
            state_label = "locked"
        elif self._running:
            state_label = view.get("state") or ("active" if self.agent.policy else "waiting_policy")
        else:
            state_label = "stopped"

        remaining_sec = self._effective_remaining_sec(view)
        quota_sec = today.get("quota_sec")
        reward_sec = int(today.get("reward_sec", 0) or 0)
        used_sec = self._effective_used_sec(view, remaining_sec)

        return {
            "running": self._running,
            "enrolled": bool(creds),
            "origin": self.origin,
            "child_id": creds.get("child_id", ""),
            "child_name": self.child_name,
            "device_id": creds.get("device_id", ""),
            "policy_version": int(policy.get("version") or view.get("version") or 0),
            "agent_state": state_label,
            "online": self._running and self.agent.offline_since is None and self.agent.anchor is not None,
            "ws_connected": self.agent.ws_ready.is_set(),
            "remaining_sec": remaining_sec,
            "quota_sec": quota_sec,
            "used_sec": used_sec,
            "reward_sec": reward_sec,
            "bonus_seconds_today": snapshot.get("bonus_seconds_today", 0),
            "pause_until": int(f1.get("pause_until") or state.get("pause_until") or 0),
            "override_until": int(view.get("override_until") or state.get("override_until") or 0),
            "f1_reason": f1.get("reason") or "",
            "server_now": int(self.agent.now() or time.time()),
            "notice": friendly_notice(raw_notice) if raw_notice else "",
            "job_feedback": self._last_job_feedback,
            "simulated_locked": self._simulated_locked and bool(creds),
            "lock_notice": self._lock_notice if creds else "",
            "transparency": snapshot,
            "history": view.get("history") or self.agent.history or [],
            "tasks": view.get("tasks") or self.agent.tasks or [],
            "exceptions": view.get("exceptions") or policy.get("permanent_exceptions") or [],
            "revisions": snapshot.get("revisions") or [],
            "unlock_notice": raw_notice == UNLOCK_NOTICE,
        }

    def _emit_update(self) -> None:
        if self.on_update is not None:
            try:
                self.on_update(self.status_snapshot())
            except Exception:
                pass


def _stdio_loop(runtime_dir: Path) -> int:
    emit_lock = Lock()
    runner_holder: dict[str, EmbeddedChildRunner | None] = {"runner": None}

    def emit(event_name: str, payload: dict | str) -> None:
        with emit_lock:
            line = json.dumps({"event": event_name, "data": payload}, ensure_ascii=False)
            print(line, flush=True)

    def on_status(snap: dict) -> None:
        emit("status", snap)

    try:
        for raw in sys.stdin:
            line = raw.strip()
            if not line:
                continue
            try:
                cmd = json.loads(line)
                op = cmd.get("cmd")
                if op == "start":
                    existing = runner_holder["runner"]
                    if existing is not None:
                        existing.stop()
                    runner = EmbeddedChildRunner(
                        cmd["origin"],
                        cmd["pins"],
                        cmd.get("ca_pem") or None,
                        runtime_dir=runtime_dir,
                        child_name=cmd.get("child_name", ""),
                        on_update=on_status,
                    )
                    runner_holder["runner"] = runner
                    code = (cmd.get("code") or "").strip().upper()
                    if code:
                        runner.enroll(code, child_name=cmd.get("child_name", ""))
                    runner.start(wait_sync_seconds=float(cmd.get("wait_sync", 4.0)))
                    emit("started", runner.status_snapshot())
                elif op == "more_time":
                    r = runner_holder["runner"]
                    if r is not None:
                        emit("ack", r.request_more_time())
                elif op == "report_domain":
                    r = runner_holder["runner"]
                    if r is not None:
                        emit("ack", r.report_blocked_domain(cmd.get("domain", "")))
                elif op == "task_submit":
                    r = runner_holder["runner"]
                    if r is not None:
                        emit("ack", r.submit_task(cmd.get("task_id", "")))
                elif op == "refresh_view":
                    r = runner_holder["runner"]
                    if r is not None:
                        emit("ack", r.refresh_view())
                elif op == "dismiss_lock":
                    r = runner_holder["runner"]
                    if r is not None:
                        r.dismiss_simulated_lock()
                elif op == "status":
                    r = runner_holder["runner"]
                    emit("status", r.status_snapshot() if r is not None else {"running": False, "enrolled": False})
                elif op == "disconnect":
                    r = runner_holder["runner"]
                    if r is not None:
                        r.disconnect()
                        runner_holder["runner"] = None
                    else:
                        (runtime_dir / PROFILE_META_FILE).unlink(missing_ok=True)
                    emit("disconnected", {})
                elif op == "stop":
                    r = runner_holder["runner"]
                    if r is not None:
                        r.stop()
                        runner_holder["runner"] = None
                    emit("stopped", {})
                    return 0
            except Exception as exc:
                emit("error", {"type": type(exc).__name__, "message": str(exc)})
    finally:
        r = runner_holder["runner"]
        if r is not None:
            r.stop()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stdio", action="store_true", help="Run JSON-line control loop over stdin/stdout.")
    parser.add_argument("--runtime-dir", default=str(DEFAULT_RUNTIME_DIR), help="Directory for user-mode agent state.")
    args = parser.parse_args(argv)
    if args.stdio:
        return _stdio_loop(Path(args.runtime_dir))
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
