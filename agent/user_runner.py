"""User-Mode Child Runner (EmbeddedChildRunner) powered by the real agent core.

Runs under the current user session inside .venv without requiring Administrator rights,
Windows Service installation, Program Files Python, or modifying host DNS/CA/Firewall.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import secrets
import sys
from threading import Event, Lock, Thread
import time
from typing import Callable
from uuid import uuid4

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .notices import LOCK_NOTICE, UNLOCK_NOTICE, friendly_notice
from .protocol import normalize_domain
from .runtime import Agent, TrayBridge
from .storage import DPAPI, Store
from .transport import Transport

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_RUNTIME_DIR = ROOT / ".ogk-child-runtime"
PROFILE_META_FILE = "profile.json"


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
        session_id: int = 1,
        on_update: Callable[[dict], None] | None = None,
    ):
        self.origin = origin.strip().rstrip("/")
        self.pins = [p.strip() for p in pins if p and p.strip()]
        self.ca_pem = str(ca_pem) if ca_pem else None
        self.runtime_dir = Path(runtime_dir)
        self.runtime_dir.mkdir(parents=True, exist_ok=True)
        self.session_id = session_id
        self.on_update = on_update

        saved_meta = read_runner_profile(self.runtime_dir)
        self.child_name = child_name.strip() or saved_meta.get("child_name", "")
        self.protector = build_user_protector(self.runtime_dir)
        self.store = Store(self.runtime_dir, self.protector)
        self.transport = Transport(self.origin, self.pins, self.ca_pem)
        self.bridge = TrayBridge()
        self.stop_event = Event()
        self.agent = Agent(self.store, self.transport, self.bridge, self.stop_event)

        self._lock = Lock()
        self._agent_thread: Thread | None = None
        self._pulse_thread: Thread | None = None
        self._running = False
        self._last_action_id: str | None = None
        self._dismissed_locks: set[str] = set()
        self._simulated_locked = False
        self._lock_notice = ""
        self._last_view: dict = {}
        self._last_results_seen: dict[str, str] = {}
        self._last_job_feedback = ""

        if self.agent.credentials:
            _write_runner_profile(
                self.runtime_dir,
                {
                    "origin": self.origin,
                    "pins": self.pins,
                    "ca_pem": self.ca_pem or "",
                    "child_id": self.agent.credentials.get("child_id", ""),
                    "child_name": self.child_name,
                    "device_id": self.agent.credentials.get("device_id", ""),
                },
            )

    def enroll(self, code: str, *, child_name: str = "") -> str:
        """Complete pairing against /api/v1/enroll/complete using real Agent.enroll()."""
        cleaned = code.strip().upper()
        if child_name.strip():
            self.child_name = child_name.strip()
        msg = self.agent.enroll(cleaned)
        if self.agent.credentials:
            _write_runner_profile(
                self.runtime_dir,
                {
                    "origin": self.origin,
                    "pins": self.pins,
                    "ca_pem": self.ca_pem or "",
                    "child_id": self.agent.credentials.get("child_id", ""),
                    "child_name": self.child_name,
                    "device_id": self.agent.credentials.get("device_id", ""),
                },
            )
        self._emit_update()
        return msg

    def start(self, *, wait_sync_seconds: float = 0.0) -> None:
        """Start the real Agent control loop and TrayBridge pulse loop."""
        with self._lock:
            if self._running:
                return
            self.stop_event.clear()
            self.bridge.attach(self.session_id)
            self.bridge.receive(self.session_id, {"op": "pulse"})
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

    def _pulse_loop(self) -> None:
        last_snapshot_sig = None
        while not self.stop_event.is_set():
            reply = self.bridge.receive(self.session_id, {"op": "pulse"})
            if isinstance(reply, dict) and "error" not in reply:
                self._last_view = reply
                for res in reply.get("results", []):
                    jid = res.get("id", "")
                    msg = res.get("message", "")
                    if jid and self._last_results_seen.get(jid) != msg:
                        self._last_results_seen[jid] = msg
                        self._last_job_feedback = msg
                        if msg.startswith("Đã gửi"):
                            self.refresh_view()

                action = reply.get("action")
                active_lock = (self.agent.state or {}).get("active_lock")
                if action and action.get("type") == "lock":
                    aid = action.get("id")
                    lock_id = active_lock.get("id") if isinstance(active_lock, dict) else aid
                    if aid != self._last_action_id and lock_id not in self._dismissed_locks:
                        self._last_action_id = aid
                        self._simulated_locked = True
                        self._lock_notice = action.get("notice") or LOCK_NOTICE
                        # Simulate lock confirmation safely without calling LockWorkStation().
                        self.bridge.session_change(self.session_id, True)
                        self._emit_update()

                if self._simulated_locked and active_lock is None:
                    self._simulated_locked = False
                    self._lock_notice = ""
                    self.bridge.session_change(self.session_id, False)
                    self._emit_update()

                today = ((reply.get("transparency") or {}).get("report") or {}).get("today") or {}
                sig = (
                    bool(self.agent.credentials),
                    reply.get("enrolled"),
                    reply.get("state"),
                    reply.get("version"),
                    reply.get("notice"),
                    reply.get("server_offline"),
                    self._simulated_locked,
                    today.get("remaining_sec"),
                    (reply.get("transparency") or {}).get("bonus_seconds_today"),
                    len(reply.get("history") or ()),
                    len(reply.get("tasks") or ()),
                    self._last_job_feedback,
                    self.agent.ws_ready.is_set(),
                )
                if sig != last_snapshot_sig:
                    last_snapshot_sig = sig
                    self._emit_update()
            self.stop_event.wait(0.35)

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
        self._simulated_locked = False
        self._lock_notice = ""
        self.bridge.session_change(self.session_id, False)
        self._emit_update()

    def request_more_time(self) -> dict:
        job_id = str(uuid4())
        res = self.bridge.receive(self.session_id, {"id": job_id, "op": "submit", "kind": "more_time", "domain": None})
        self.agent.changed.set()
        return res

    def report_blocked_domain(self, domain: str) -> dict:
        clean = normalize_domain(domain.strip())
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
        self.stop_event.set()
        with self._lock:
            agent_t = self._agent_thread
            pulse_t = self._pulse_thread
            self._running = False
        if agent_t and agent_t.is_alive():
            agent_t.join(timeout=5)
        if pulse_t and pulse_t.is_alive():
            pulse_t.join(timeout=2)
        self._emit_update()

    def disconnect(self) -> None:
        """Stop the runner and clear local pairing state so the user can pair again."""
        self.stop()
        self.agent._revoke_local()
        (self.runtime_dir / PROFILE_META_FILE).unlink(missing_ok=True)
        self.child_name = ""
        self._simulated_locked = False
        self._lock_notice = ""
        self._last_view = {}
        self._last_job_feedback = ""
        self._emit_update()

    def status_snapshot(self) -> dict:
        creds = self.agent.credentials or {}
        policy = self.agent.policy or {}
        view = self._last_view or {}
        snapshot = view.get("transparency") or self.agent.snapshot or {}
        report = snapshot.get("report") or {}
        today = report.get("today") or {}
        raw_notice = view.get("notice") or self.agent.notice or ""
        if self._simulated_locked:
            state_label = "locked"
        elif self._running:
            state_label = view.get("state") or ("active" if self.agent.policy else "waiting_policy")
        elif creds:
            state_label = "stopped"
        else:
            state_label = "unpaired"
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
            "remaining_sec": today.get("remaining_sec"),
            "quota_sec": today.get("quota_sec"),
            "used_sec": today.get("used_sec", 0),
            "reward_sec": today.get("reward_sec", 0),
            "bonus_seconds_today": snapshot.get("bonus_seconds_today", 0),
            "notice": friendly_notice(raw_notice) if raw_notice else "",
            "job_feedback": self._last_job_feedback,
            "simulated_locked": self._simulated_locked,
            "lock_notice": self._lock_notice,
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
