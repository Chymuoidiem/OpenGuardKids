"""Agent control loop; Windows adapters only supply presence and session events."""
from collections import deque
from datetime import datetime
from queue import Empty, Full, Queue
import hashlib
import logging
import secrets
from threading import Event, Lock, Thread
import time
from uuid import UUID, uuid4
from zoneinfo import ZoneInfo

import psutil
from pydantic import ValidationError
from websockets.exceptions import WebSocketException

from server.app.policy import policy_digest, study_setting, verify_envelope
from server.app.quota import lease_pools
from server.app.schemas import DeviceTokens, EnrollmentResult, PolicyKey

from .browser_study import browser_peer
from .filter_policy import Decision, approved_study_rule, decide_app, event_domain, study_access_open, study_slot_open
from .notices import CANCEL_UNLOCK_NOTICE, DISCONNECTED_NOTICE, LOCK_ENDED_NOTICE, RECONNECTED_NOTICE, UNLOCK_NOTICE, lock_notice
from .protocol import AGENT_APP_NAME, ChildRequestCreate, Control, EventReceipt, RequestHistory, Transparency
from .storage import StoreBusy
from .transport import HTTPError

LOG = logging.getLogger("ogk.agent")
HEARTBEAT_SECONDS = 60
POLL_SECONDS = 2
# Coalesce dashboard changes below the server's 20 transparency reads/minute.
VIEW_MIN_SECONDS = 3.2
FRESH_SECONDS = 259200
TRAY_LEASE_SECONDS = 3
# The extension reports every 0.7 s, but only while the browser is the child's foreground app.
# Without a report for this long the tray stops claiming the extension is connected.
EXTENSION_SEEN_SECONDS = 60
WORK_ERRORS = (OSError, ValueError, KeyError, TypeError, WebSocketException)


class TrayBridge:
    """IPC boundary. Only the selected, authenticated process can call this adapter."""
    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.guard = Lock()
        self.last_pulse = None
        self.session = None
        self.locked = False
        self.lock_reported = False
        self.transitions = deque(maxlen=32)
        self.view = {}
        self.jobs = Queue(8)
        self.results = {}
        self.action = None
        self.quota_action = None
        self.activity = None
        self.block_notice = None
        self.f1 = None

    def attach(self, session):
        with self.guard:
            self.session, self.last_pulse, self.locked = session, None, False
            self.lock_reported = False
            self.action = None
            self.quota_action = self.activity = None
            self.block_notice = None
            self.f1 = None
            self.transitions.clear()
            self.results.clear()
            while not self.jobs.empty():
                try:
                    self.jobs.get_nowait()
                except Empty:
                    break

    def forget_child(self):
        with self.guard:
            self.view = {}
            self.action = self.quota_action = self.block_notice = self.f1 = None
            self.activity = None
            self.results.clear()
            self.transitions.clear()
            while not self.jobs.empty():
                self.jobs.get_nowait()

    def receive(self, session, body):
        with self.guard:
            if session != self.session:
                return {"error": "Phiên người dùng đã thay đổi."}
            if body["op"] == "pulse":
                if not self._present():
                    self.action = None
                self.last_pulse = self.clock()
                self.activity = body.get("activity")
                view = dict(self.view)
                if self.f1 is not None:
                    view["f1"] = self.f1
                return {**view, "action": self.action or self.quota_action, "results": list(self.results.values()),
                        "block": self.block_notice}
            if not self._present():
                return {"error": "Hãy mở lại ứng dụng trong khay hệ thống."}
            job_id = body["id"]
            if job_id not in self.results or self.results[job_id].get("retryable"):
                try:
                    self.jobs.put_nowait((session, body))
                except Full:
                    return {"error": "Ứng dụng đang bận. Em hãy thử lại."}
                self._record(job_id, "Đang gửi yêu cầu…")
            return {"queued": job_id}

    def _present(self):
        return self.last_pulse is not None and self.clock() - self.last_pulse < TRAY_LEASE_SECONDS

    def presence(self):
        with self.guard:
            return self._present(), self.locked, self.session

    def session_change(self, session, locked):
        with self.guard:
            if session == self.session:
                self.locked = locked
                self.lock_reported = True
                self.transitions.append((session, locked))

    def initial_lock(self, session, locked):
        """Lock state read from Windows right after attach. Lock/unlock events only report changes,
        so a service started while the session is already locked would otherwise assume it unlocked.
        An event that arrived meanwhile is newer and wins; None (unknown) keeps the default."""
        with self.guard:
            if session == self.session and locked is not None and not self.lock_reported:
                self.locked = locked

    def changes(self):
        with self.guard:
            changes = list(self.transitions)
            self.transitions.clear()
            return changes

    def publish(self, view):
        with self.guard:
            self.view = view
            if "f1" in view:
                self.f1 = view["f1"]

    def set_quota_view(self, view):
        with self.guard:
            self.f1 = view

    def set_action(self, action):
        with self.guard:
            self.action = action

    def set_quota_action(self, action):
        with self.guard:
            self.quota_action = action

    def notify_block(self, session, notice):
        with self.guard:
            if session == self.session and self._present():
                self.block_notice = notice

    def activity_sample(self):
        with self.guard:
            return dict(self.activity) if self._present() and self.activity else None

    def _record(self, job_id, message, retryable=False):
        self.results[job_id] = {"id": job_id, "message": message, "retryable": retryable}
        if len(self.results) > 24:
            self.results.pop(next(iter(self.results)))

    def result(self, session, job_id, message, retryable=False):
        with self.guard:
            if session == self.session:
                self._record(job_id, message, retryable)


class Agent:
    def __init__(self, store, transport, bridge, stop, *, clock=time.monotonic, activity=None, sid=None,
                 windows_lock_available=True):
        self.store, self.transport, self.bridge, self.stop, self.clock = store, transport, bridge, stop, clock
        self.windows_lock_available = windows_lock_available
        self.state = self.store.read()
        self.boot = str(uuid4())
        self.sequence = 0
        self.last_heartbeat_state = None
        self.anchor = None
        self.server_floor = 0
        self.access_deadline = 0
        self.policy = None
        self.notice = ""
        self.snapshot = None
        self.snapshot_local_consumed = {}
        self.history = None
        self.last_credit = None
        self.lock_attempt = None
        self.changed = Event()
        self.quota_needed = Event()
        self._view_dirty = False
        self.ws_ready = Event()
        self.ws_guard = Lock()
        self.ws_identity = None
        from .quota import Counter
        self.counter = Counter(store)
        self.activity_adapter, self.sid = activity, sid
        self.quota_view = {}
        self.quota_notice = ("", None)
        self.quota_lock_sent = False
        self.study_verification = (None, 0)
        self.browser_verification = (None, 0, 0)
        self.browser_study = None
        self.tasks = []
        self.domain_filter = None
        self.flush_dns = None
        self.connection_cutter = None
        self.web_filter_active = False  # set by the service while the DNS filter runs
        self.extension_seen = None  # clock() of the last verified signal from the browser extension
        self.cutter_warned = False
        self.website_balances = None
        self.block_guard = Lock()
        self.recent_blocks = {}
        self.offline_since = None
        self.offline_notice_shown = False
        self.unsaved = None  # a write the locked database refused; run() repeats it first

    @property
    def credentials(self):
        return self.state.get("credentials")

    def now(self):
        if self.anchor is not None:
            timestamp, started = self.anchor
            delta = self.clock() - started
            if 0 <= delta < FRESH_SECONDS:
                return max(self.server_floor, int(timestamp + delta))
        return None

    def _save(self, **updates):
        value = {**self.state, **updates}
        self.store.write(value)
        self.state = value

    def _set_identity(self):
        with self.ws_guard:
            cred = self.credentials
            self.ws_identity = (cred["device_id"], cred["access_token"]) if cred else None

    def enroll(self, code):
        if self.credentials:
            return "Máy đã được ghép đôi."
        if self.state.get("deletion"):
            return "Máy đang xác nhận việc xóa dữ liệu. Hãy thử lại sau."
        proof = bytes.fromhex(self.state["proof"]) if "proof" in self.state else secrets.token_bytes(32)
        self._save(proof=proof.hex())
        result = EnrollmentResult.model_validate(self.transport.http(
            "POST", "/enroll/complete", body={"code": code, "device_proof": proof.hex(),
                                             "installation_id_hash": hashlib.sha256(proof).hexdigest()}))
        data = result.model_dump(mode="json")
        key = data.pop("policy_key")
        self._save(credentials=data, active_key=key["key_id"], keys={key["key_id"]: key["key"]})
        self.access_deadline = self.clock() + 840
        self._set_identity()
        self.changed.set()
        self.notice = "Máy đã ghép đôi. Đang tải quy tắc của em."
        return self.notice

    def _revoke_local(self, pending=None):
        with self.counter.guard, self.block_guard:
            self.state = pending or {}
            self.policy = None
            self.counter.ready = False
            self.counter.data = {"leases": {}, "warnings": [], "eye_seconds": 0, "alerts": [],
                                 "closed": {}, "warning_outbox": [], "daily_consumed": {}}
            self.counter.segment = None
            self.counter.credit = 0
            busy = None
            try:
                self.store.clear(pending)
            except StoreBusy as exc:
                busy, self.unsaved = exc, lambda: self.store.clear(pending)
        self.recent_blocks.clear()
        self.website_balances = None
        self.quota_view = {}
        self.quota_notice = ("", None)
        self.tasks = []
        self.anchor = self.policy = self.snapshot = self.history = self.lock_attempt = None
        self.snapshot_local_consumed = {}
        self.server_floor = 0
        self.access_deadline = 0
        self.last_credit = None
        self.bridge.forget_child()
        if self.browser_study:
            self.browser_study.clear()
        self._set_identity()
        self.notice = "Quyền kết nối đã hết hoặc đã bị thu hồi. Hãy nhờ phụ huynh ghép đôi lại."
        if busy:
            raise busy  # deletion must not be acknowledged while data is still on disk

    def _deletion_control(self):
        pending = self.state.get("deletion")
        if pending is None:
            proof = self.state.get("proof") or self.state.get("retired_proof")
            if not proof:
                return False
            try:
                instruction = self.transport.http("POST", "/device-control/check", body={"proof": proof})
            except HTTPError as exc:
                if exc.status == 404:
                    return False
                raise
            pending = {"proof": proof, "job_id": str(UUID(instruction["job_id"]))}
            self._revoke_local({"deletion": pending})
        self.transport.http("POST", "/device-control/deletion-ack", body=pending)
        self.store.clear()
        self.state = {}
        self.notice = "Dữ liệu trên máy đã được xóa. Hãy nhờ phụ huynh ghép đôi lại nếu cần."
        return True

    def _refresh(self):
        try:
            pair = DeviceTokens.model_validate(self.transport.http(
                "POST", "/auth/device/refresh", body={"refresh_token": self.credentials["refresh_token"]}))
        except HTTPError as exc:
            if exc.status == 401 and not self._deletion_control():
                proof = self.state.get("proof")
                self._revoke_local({"retired_proof": proof} if proof else None)
            raise
        if str(pair.device_id) != self.credentials["device_id"]:
            raise ValueError("Refresh scope mismatch")
        credentials = {**self.credentials, **pair.model_dump(mode="json")}
        try:
            self._save(credentials=credentials)
        except StoreBusy:
            # The server already retired the old refresh token. Dropping the new pair would end
            # the pairing, so keep it in memory; run() writes it once the database is free.
            self.state = {**self.state, "credentials": credentials}
            self.unsaved = self._save
        self.access_deadline = self.clock() + 840
        self._set_identity()

    def _api(self, method, path, body=None):
        if self.clock() >= self.access_deadline:
            self._refresh()
        try:
            return self.transport.http(method, path, body=body, token=self.credentials["access_token"])
        except HTTPError as exc:
            if exc.status != 401:
                raise
        self._refresh()
        return self.transport.http(method, path, body=body, token=self.credentials["access_token"])

    def _binding(self, key_id):
        return {name: self.credentials[name] for name in ("device_id", "child_id", "credential_epoch")} | {
            "key_id": key_id, "trusted_now": self.now()}

    def verify(self, envelope, *, network=False):
        import base64

        if not isinstance(envelope, dict):
            raise ValueError("Invalid policy envelope")
        key_id = envelope.get("key_id")
        accepted_keys = {self.state.get("active_key"), self.state.get("pending_key")}
        if not network and (self.now() or 0) < self.state.get("retire_at", 0):
            accepted_keys.add(self.state.get("retiring_key"))
        encoded = self.state["keys"].get(key_id) if key_id in accepted_keys else None
        if not encoded or not verify_envelope(
                envelope, base64.urlsafe_b64decode(encoded + "="), **self._binding(key_id),
                previous_version=self.state.get("highest_version", 0),
                previous_digest=self.state.get("highest_digest")):
            raise ValueError("Policy signature, binding, or revision rejected")
        return envelope["payload"]

    def fetch_policy(self):
        path = "/policy/" + self.credentials["child_id"]
        env = self._api("GET", path)
        payload = self.verify(env, network=True)
        version, digest = payload["version"], policy_digest(payload)
        self._save(envelope=env, highest_version=version, highest_digest=digest, policy_ack_pending=True)
        previous, self.policy = self.policy, payload
        if self.flush_dns and (previous is None or previous["version"] != version):
            # Cached answers (and cached NXDOMAINs) would otherwise outlive the parent's change
            # until the browser is restarted; the filter already decides with the new policy.
            try:
                self.flush_dns()
            except OSError:
                LOG.warning("Windows DNS cache could not be flushed after a policy change.")
        if self.notice == "Máy đã ghép đôi. Đang tải quy tắc của em.":
            self.notice = ""

    def _ack_policy(self):
        if self.policy and self.state.get("policy_ack_pending") and self.bridge.presence()[0]:
            self._api("POST", "/policy/" + self.credentials["child_id"] + "/ack",
                      {"version": self.policy["version"], "digest": self.state["highest_digest"], "result": "applied"})
            self._save(policy_ack_pending=False)

    def rotate_policy_key(self):
        stamp = self.now()
        if stamp is None:
            return
        retiring = self.state.get("retiring_key")
        if retiring and stamp >= self.state["retire_at"]:
            self._save(keys={k: v for k, v in self.state["keys"].items() if k != retiring}, retiring_key=None)
        pending = self.state.get("pending_key")
        if not pending and not self.state.get("rotation_due"):
            self._save(rotation_due=stamp + 30 * 86400)
        elif pending or stamp >= self.state["rotation_due"]:
            base = "/devices/" + self.credentials["device_id"] + "/policy-key/"
            if not pending:
                key = PolicyKey.model_validate(self._api("POST", base + "prepare"))
                pending = str(key.key_id)
                self._save(pending_key=pending, keys={**self.state["keys"], pending: key.key},
                           rotation_started_at=stamp)
            self._api("POST", base + pending + "/activate")
            self._save(active_key=pending, pending_key=None, retiring_key=self.state["active_key"],
                       retire_at=self.state["rotation_started_at"] + FRESH_SECONDS,
                       rotation_due=stamp + 30 * 86400)
            self.fetch_policy()

    def publish(self):
        present, locked, _ = self.bridge.presence()
        stamp = self.now()
        fresh = stamp is not None
        agent_state = ("waiting_tray" if not present else "fail_open" if not fresh else
                       "waiting_policy" if not self.policy else "locked" if locked else "active")
        policy = self.policy if fresh and present else None
        message, notice_id = self.quota_notice
        self.bridge.publish({
            "enrolled": bool(self.credentials), "state": agent_state, "notice": message or self.notice,
            "notice_id": notice_id,
            "version": policy["version"] if policy else 0,
            "quota": [policy["quota"]["weekday_sec"], policy["quota"]["weekend_sec"]] if policy else [None, None],
            "exceptions": policy["permanent_exceptions"] if policy else [],
            "transparency": self.snapshot, "history": self.history,
            "f1": self.quota_view, "tasks": self.tasks, "server_offline": self.offline_since is not None,
            "emergency_lock": self.state.get("active_lock") is not None and fresh,
            "override_until": self.state.get("override_until") if fresh and
                              (self.state.get("override_until") or 0) > stamp else None,
            "browser_extension": {"needed": self.web_filter_active, "seen": self.extension_seen is not None
                                  and self.clock() - self.extension_seen < EXTENSION_SEEN_SECONDS},
        })
        return agent_state

    def _controls(self, *, heartbeat):
        if heartbeat and self._deletion_control():
            return
        nonce = secrets.token_hex(16)
        credentials = self.credentials
        data = {"device_id": credentials["device_id"], "nonce": nonce}
        if heartbeat:
            self.sequence += 1
            sent_state = self.publish()
            stamp = self.now()
            used = self.counter.common_used(stamp, self.policy["timezone"]) if stamp is not None and self.policy else None
            data.update(boot_id=self.boot, sequence=self.sequence, policy_version=self.state.get("highest_version", 0),
                        agent_state=sent_state, tray_present=self.bridge.presence()[0],
                        queued_events=self.store.count(), quota_used_sec=used)
        else:
            sent_state = None
        started = self.clock()
        response = Control.model_validate(self._api("POST", "/heartbeat" if heartbeat else "/agent/control", data))
        if (response.nonce != nonce or str(response.device_id) != credentials["device_id"]
                or response.credential_epoch != credentials["credential_epoch"] or self.clock() - started > 12):
            raise ValueError("Stale or mismatched control response")
        if self.now() is not None and response.server_time + 5 < self.now():
            self.anchor = None
            self.server_floor = 0
            self.bridge.set_action(None)
            raise ValueError("Server time moved backwards")
        if heartbeat:
            self.anchor = response.server_time, started
        self.server_floor = max(self.server_floor, response.server_time)
        self._back_online()
        old_pause = self.state.get("pause_until", 0)
        old_override = self.state.get("override_until") or 0
        old_credit = self.last_credit
        if response.pause_until != old_pause:
            self._save(pause_until=response.pause_until)
            self._view_dirty = True
            if response.pause_until < old_pause or response.pause_until <= response.server_time < old_pause:
                self.counter.reset_funding_wait(seal_common_online=True, keep_credit=True)
                self.quota_needed.set()
        if ((old_credit is not None and response.bonus_seconds_today > old_credit)
                or (old_credit is None and response.bonus_seconds_today > 0 and self.counter.remaining == 0)):
            if old_credit is not None and response.bonus_seconds_today > old_credit:
                self.notice = "Phụ huynh đã cộng thêm thời gian cho hồ sơ của em."
            self.counter.reset_funding_wait(seal_common_online=True, keep_credit=True)
            self.quota_needed.set()
            self._view_dirty = True
        elif old_credit is not None and response.bonus_seconds_today != old_credit:
            self._view_dirty = True
        self.last_credit = response.bonus_seconds_today
        for command in response.commands:
            if (str(command.device_id) != credentials["device_id"] or str(command.child_id) != credentials["child_id"]
                    or command.status != "delivered" or command.created_at > response.server_time
                    or command.expires_at <= response.server_time):
                continue
            was_seen = str(command.id) in self.state.get("results", {})
            self._command(command)
            if not was_seen:
                self._view_dirty = True
                if command.kind in ("add_15_minutes", "unlock"):
                    self.counter.reset_funding_wait(seal_common_online=True, keep_credit=True)
                    self.quota_needed.set()
        if (self.state.get("override_until") or 0) > old_override:
            self.counter.reset_funding_wait(seal_common_online=True, keep_credit=True)
            self.quota_needed.set()
        if self.bridge.presence()[0] and self.now() is not None:
            if self.policy is None and "envelope" in self.state:
                try:
                    self.policy = self.verify(self.state["envelope"])
                except ValueError:
                    pass
            if (self.policy is None or response.latest_version > self.policy["version"]
                    or self.state["envelope"]["key_id"] != self.state.get("active_key")):
                old_ver = self.policy["version"] if self.policy else None
                self.fetch_policy()
                if self.policy and self.policy["version"] != old_ver:
                    self.counter.reset_funding_wait(seal_common_online=True, keep_credit=True)
                    self.quota_needed.set()
                    self._view_dirty = True
            self._record_bonus(response)
            if response.pause_until > max(old_pause, response.server_time):
                self._record_request_event("override_granted")
            self._tick_lock()
            self._ack_policy()
        if heartbeat:
            self.last_heartbeat_state = sent_state

    def _record_request_event(self, kind):
        """Queue `unlock_request` or `override_granted` (D113).

        The request or the parent's decision already took effect, so a full or locked queue is only logged."""
        stamp = self.now()
        if self.policy is None or stamp is None or not self.bridge.presence()[0]:
            return False
        try:
            added = self.store.add_event({
                "ts": stamp, "device_id": self.credentials["device_id"],
                "child_id": self.credentials["child_id"], "policy_id": self.policy["policy_id"],
                "type": kind, "subject": AGENT_APP_NAME, "duration_sec": 0,
            })
        except StoreBusy:
            added = False
        if not added:
            LOG.warning("Could not queue the %s event.", kind)
        return added

    def _record_bonus(self, response):
        """One `override_granted` when today's bonus grew: +15 minutes, an approved request or a rewarded task.

        The amount already recorded is kept with its day, so a restart neither repeats nor loses the event."""
        if self.policy is None:
            return
        day = datetime.fromtimestamp(response.server_time, ZoneInfo(self.policy["timezone"])).date().isoformat()
        seen = self.state.get("bonus_seen") or {}
        if response.bonus_seconds_today > (seen.get("seconds", 0) if seen.get("day") == day else 0):
            if self._record_request_event("override_granted"):
                self._save(bonus_seen={"day": day, "seconds": response.bonus_seconds_today})

    def _command(self, command):
        command_id = str(command.id)
        if command_id in self.state.get("results", {}):
            return
        if command.kind == "add_15_minutes":
            self._record_command(command_id, "applied")
        elif command.kind == "unlock":
            self.lock_attempt = None
            self.bridge.set_action(None)
            self._record_command(command_id, "applied", active_lock=None,
                                 override_until=(self.now() or command.created_at) + 900)
            self._record_request_event("override_granted")
            self.notice = UNLOCK_NOTICE
        elif command.kind == "cancel_lock":
            # Opposite of lock_now only: stop re-locking. Schedule and quota limits stay in force,
            # and Windows itself stays locked until the child signs in.
            self.lock_attempt = None
            self.bridge.set_action(None)
            self._record_command(command_id, "applied", active_lock=None)
            self.notice = UNLOCK_NOTICE
        elif command.kind == "cancel_unlock":
            # Ends "Mở giới hạn tạm thời" early: limits apply again at once. It never locks by itself.
            self._record_command(command_id, "applied", override_until=None)
            self.notice = CANCEL_UNLOCK_NOTICE
        elif command.kind == "lock_now":
            if not self.windows_lock_available:
                self._record_command(command_id, "failed", active_lock=None)
                self.notice = "Chế độ mô phỏng không thể khóa phiên Windows."
                return
            active = self.state.get("active_lock")
            if active is None or active["id"] != command_id:
                self.lock_attempt = None
                self.bridge.set_action(None)
                self._save(active_lock={"id": command_id, "created_at": command.created_at,
                                        "expires_at": command.expires_at}, override_until=None)
                self.notice = self._lock_text(command.expires_at)

    def _record_command(self, command_id, result, **updates):
        results = self.state.get("results", {})
        self._save(results={**dict(list(results.items())[-255:]),
                            command_id: {"result": result, "acked": False}}, **updates)

    def _lock_confirmed(self, command_id):
        if command_id not in self.state.get("results", {}):
            self._record_command(command_id, "applied")
            if self.policy and self.bridge.presence()[0] and self.now() is not None:
                added = self.store.add_event({
                    "ts": self.now(), "device_id": self.credentials["device_id"],
                    "child_id": self.credentials["child_id"], "policy_id": self.policy["policy_id"],
                    "type": "locked", "subject": AGENT_APP_NAME, "duration_sec": 0,
                })
                if not added:
                    self.notice = "Hàng đợi đã đầy. Ứng dụng tạm dừng khóa cho đến khi đồng bộ."
                    self._save(active_lock=None)
                    LOG.warning("Local event queue reached its capacity.")

    def _lock_text(self, expires_at):
        zone = (self.policy or {}).get("timezone") or "Asia/Ho_Chi_Minh"
        return lock_notice(datetime.fromtimestamp(expires_at, ZoneInfo(zone)))

    def lock_held(self):
        """The parent's lock once Windows confirmed it, until it ends or is cancelled (D106).

        quota_loop locks again whenever the child signs in during this time, also offline. After a
        restart without network there is no server time yet; the Windows clock, which a child
        account cannot change, is used then."""
        active = self.state.get("active_lock")
        if not active or not self.windows_lock_available or active["id"] not in self.state.get("results", {}):
            return None
        stamp = self.now()
        if stamp is None:
            stamp = time.time()
            if stamp < active.get("created_at", active["expires_at"]):
                return None
        return active if stamp < active["expires_at"] else None

    def _tick_lock(self):
        present, locked, session = self.bridge.presence()
        stamp = self.now()
        active = self.state.get("active_lock")
        transitions = self.bridge.changes()
        if not self.windows_lock_available:
            if active:
                if active["id"] in self.state.get("results", {}):
                    self._save(active_lock=None)
                else:
                    self._record_command(active["id"], "failed", active_lock=None)
            return
        if active is None or stamp is None or not present or self.policy is None or stamp >= active["expires_at"]:
            self.lock_attempt = None
            self.bridge.set_action(None)
            if active and stamp is not None and stamp >= active["expires_at"]:
                self._save(active_lock=None)
                self.notice = LOCK_ENDED_NOTICE
            return
        if active["id"] in self.state.get("results", {}):
            # Confirmed once: quota_loop keeps the computer locked from here (lock_held).
            self.lock_attempt = None
            self.bridge.set_action(None)
            return
        if self.lock_attempt:
            attempt_session, deadline = self.lock_attempt
            if (attempt_session == session and locked
                    and any(change_session == session and change_locked for change_session, change_locked in transitions)):
                self._lock_confirmed(active["id"])
                self.lock_attempt = None
                self.bridge.set_action(None)
                return
            if self.clock() < deadline and session == attempt_session:
                return
            self.lock_attempt = None
            self.bridge.set_action(None)
            self._record_command(active["id"], "failed", active_lock=None)
            self.notice = "Windows chưa xác nhận khóa phiên. Em có thể tiếp tục dùng máy."
            return
        if locked:
            self._lock_confirmed(active["id"])
            return
        self.lock_attempt = (session, self.clock() + 4)
        self.bridge.set_action({"type": "lock", "id": str(uuid4()),
                                "notice": self._lock_text(active["expires_at"]),
                                "deadline": time.monotonic() + 3})

    def _send_pending(self):
        for command_id, info in list(self.state.get("results", {}).items()):
            if not info["acked"]:
                self._api("POST", "/commands/" + command_id + "/ack", {"result": info["result"]})
                self._save(results={**self.state["results"], command_id: {**info, "acked": True}})
        stamp = self.now()
        if stamp is not None and self.credentials:
            batch = self.store.batch(stamp)
            if batch:
                receipt = EventReceipt.model_validate(self._api("POST", "/events/batch", batch))
                if str(receipt.batch_id) == batch["batch_id"] and receipt.accepted == len(batch["events"]):
                    self.store.ack(batch["batch_id"])

    def refresh_view(self):
        base = "/children/" + self.credentials["child_id"]
        with self.counter.guard:
            local_before = dict(self.counter.data.get("daily_consumed", {}))
        fresh = Transparency.model_validate(self._api("GET", base + "/transparency")).model_dump(mode="json")
        self.snapshot = fresh
        self.snapshot_local_consumed = local_before
        report = fresh.get("report") or {}
        today = report.get("today") or {}
        fresh_version = report.get("policy_version")
        today_day = today.get("day")
        policy = self.policy
        if policy and fresh_version == policy["version"] and today_day and "remaining_sec" in today:
            recovered = self.counter.sync_server_remaining(
                today_day, fresh_version, today["remaining_sec"], local_before.get(today_day, 0),
                available_sec=today.get("available_sec", 0),
            )
            if recovered:
                self.quota_needed.set()
        history = RequestHistory.model_validate(
            self._api("GET", base + "/agent-requests")).model_dump(mode="json")["items"]
        if self.history:
            pending = {row["id"] for row in self.history if row["status"] == "pending"}
            if any(row["id"] in pending and row["status"] != "pending" for row in history):
                self.notice = "Em có câu trả lời mới từ phụ huynh."
        self.history = history
        if self.domain_filter and self.policy:
            active = self.policy
            balances = self._api("GET", "/quota/" + self.credentials["child_id"])
            self.website_balances = (active["policy_id"], self.clock(), balances)
        self.tasks = self._api("GET", base + "/tasks")["items"]

    def process_job(self):
        try:
            session, body = self.bridge.jobs.get_nowait()
        except Empty:
            return False
        present, _, current_session = self.bridge.presence()
        if not present or current_session != session:
            return False
        job_id = body["id"]
        retryable = False
        try:
            if body["op"] == "enroll":
                message = self.enroll(body["code"])
            elif not self.credentials:
                message = "Hãy nhờ phụ huynh ghép đôi máy trước."
                retryable = True
            elif body["op"] == "refresh_view":
                self._send_pending()
                self.sync_quota()
                self.refresh_view()
                self._view_dirty = False
                message = "Đã tải dữ liệu mới nhất."
            elif body["op"] == "task_submit":
                self._api("POST", "/tasks/" + body["task_id"] + "/submit")
                self._view_dirty = True
                try:
                    self.refresh_view()
                    self._view_dirty = False
                except WORK_ERRORS:
                    pass
                message = "Đã gửi nhiệm vụ để phụ huynh duyệt."
            else:
                draft = ChildRequestCreate(operation_id=UUID(job_id), kind=body["kind"], domain=body.get("domain"))
                self._api("POST", "/agent/requests", draft.model_dump(mode="json"))
                self._record_request_event("unlock_request")
                self._view_dirty = True
                try:
                    self.refresh_view()
                    self._view_dirty = False
                except WORK_ERRORS:
                    pass
                message = "Đã gửi. Em có thể xem yêu cầu và câu trả lời trong khay hệ thống."
        except (HTTPError, ValidationError) as exc:
            retryable = True
            server_msg = exc.detail.get("message_vi") if isinstance(exc, HTTPError) else None
            message = server_msg or ("Hãy kiểm tra lại mã hoặc tên miền và thử lại."
                       if not isinstance(exc, HTTPError) or exc.status in (400, 422)
                       else "Chưa gửi được. Em có thể thử lại.")
        except WORK_ERRORS:
            retryable = True
            message = "Chưa kết nối được máy chủ an toàn. Em có thể thử lại."
        self.bridge.result(session, job_id, message, retryable)
        return body["op"] == "enroll" and bool(self.credentials)

    def socket_loop(self):
        delay = 1
        while not self.stop.is_set():
            with self.ws_guard:
                identity = self.ws_identity
            if identity is None:
                self.stop.wait(0.25)
                continue
            try:
                with self.transport.socket(*identity) as ws:
                    delay = 1
                    self.ws_ready.set()
                    self.changed.set()
                    while not self.stop.is_set():
                        with self.ws_guard:
                            if identity != self.ws_identity:
                                break
                        try:
                            message = ws.recv(timeout=0.5)
                        except TimeoutError:
                            continue
                        if isinstance(message, str) and "control_changed" in message:
                            self.changed.set()
            except WORK_ERRORS:
                self.stop.wait(delay)
                delay = min(20, delay * 2)
            finally:
                self.ws_ready.clear()
                self.changed.set()

    def filter_context(self):
        present, locked, session = self.bridge.presence()
        stamp, policy, credentials = self.now(), self.policy, self.credentials
        if (self.stop.is_set() or not present or locked or stamp is None or not policy or not credentials
                or stamp < self.state.get("pause_until", 0)):
            return None
        return stamp, policy, credentials, session

    def child_session(self):
        present, _, session = self.bridge.presence()
        return session if present else None

    def cut_blocked_connections(self):
        """Reset the child's open connections to sites the filter now blocks (see connection_cutter)."""
        if not self.connection_cutter:
            return
        try:
            self.connection_cutter.tick()
            self.cutter_warned = False
        except Exception as exc:  # psutil/ctypes failures must never stop the agent loop.
            if not self.cutter_warned:
                LOG.warning("Open connections to blocked sites could not be closed: %s", type(exc).__name__)
                self.cutter_warned = True

    def browser_update(self, remote, local, host):
        """Active-tab signal from the OpenGuard Kids browser extension (agent/study_extension).

        Study time: counts the foreground learning tab. Website filter: when the tab's site is
        blocked right now (parent rule, category, schedule or quota), tell the extension to replace
        the open tab with its blocked page at once, instead of waiting for the child to reload."""
        unavailable = {"enabled": False, "blocked": False}
        context = self.filter_context()
        activity = self.bridge.activity_sample()
        if not self.browser_study or not context or not activity or activity["idle_sec"] >= 300:
            return unavailable
        stamp, policy, _, session = context
        study = study_setting(policy) is not None and stamp >= (self.state.get("override_until") or 0)
        if not study:
            self.browser_study.clear()
            if not self.web_filter_active:
                return unavailable
        try:
            peer = browser_peer(remote, local, activity["pid"], session=session, sid=self.sid)
        except (OSError, psutil.Error):
            return unavailable
        latest = self.bridge.activity_sample()
        current = self.filter_context()
        if not peer or not latest or latest["pid"] != activity["pid"] or not current or current[1:] != context[1:]:
            return unavailable
        self.extension_seen = self.clock()
        if study and self.browser_study.update((session, *peer), host):
            return {"enabled": True, "blocked": True, "page": {"kind": "study"}}
        if host and self.web_filter_active and self.domain_filter:
            decision = self.domain_decision(host)
            if decision is not None and decision.action == "block":
                self.domain_blocked(host, decision)  # same tray notice and event as a DNS block
                return {"enabled": True, "blocked": True,
                        "page": {"kind": "site", "site": event_domain(host) or host, "reason": decision.reason}}
        return {"enabled": True, "blocked": False}

    def domain_decision(self, domain):
        context = self.filter_context()
        if context and self.domain_filter:
            stamp, policy, _, session = context
            activity = self.bridge.activity_sample()
            studying = (self.browser_study is not None and activity and study_setting(policy) is not None
                        and self.browser_study.connected(session, activity["pid"])
                        and self.domain_filter.study_site(policy, domain, stamp))
            return self.domain_filter.decide(policy, domain, stamp,
                                             lambda group: self.website_budget(stamp, policy, group, study=bool(studying)))

    def website_budget(self, stamp, policy, group, *, study=False):
        if self.counter.website_budget(stamp, policy, group, study=study):
            return True
        cached = self.website_balances
        if not cached or not self.ws_ready.is_set() or cached[0] != policy["policy_id"] or self.clock() - cached[1] >= 25:
            return False
        data = cached[2]
        local = datetime.fromtimestamp(stamp, ZoneInfo(policy["timezone"]))
        if local.date().isoformat() != data["day"]:
            return False
        pools = data["pools"]
        if study:
            return (study_slot_open(policy, local.weekday(), local.hour * 2 + local.minute // 30)
                    and (pools.get("study", {}).get("available") or 0) > 0)
        amounts = [pools["common"]["available"]]
        if group and "group:" + group in pools:
            amounts.append(pools["group:" + group]["available"])
        return all(amount is None or amount > 0 for amount in amounts)

    def domain_queried(self, domain):
        context = self.filter_context()
        subject = event_domain(domain)
        if not context or not subject or not self.domain_filter or domain == self.domain_filter.service_domain:
            return
        stamp, policy, credentials, _ = context
        try:
            with self.block_guard:
                if self.credentials is credentials and self.filter_context():
                    if not self.store.add_event({"ts": stamp, "device_id": credentials["device_id"],
                            "child_id": credentials["child_id"], "type": "domain_query",
                            "subject": subject, "duration_sec": 0, "policy_id": policy["policy_id"]}):
                        self.notice = "Hàng đợi đã đầy. Một số truy vấn chưa thể ghi nhận."
        except (OSError, ValueError):
            LOG.warning("DNS query event could not be queued")

    def domain_blocked(self, domain, decision):
        context = self.filter_context()
        subject = event_domain(domain)
        if context and subject:
            self.record_block(context, "blocked_domain", subject, decision)

    def record_block(self, context, kind, subject, decision):
        stamp, policy, credentials, session = context
        active = self.filter_context()
        if not active or active[1:] != context[1:]:
            return
        with self.block_guard:
            if self.credentials is not credentials:
                return
            key = (policy["policy_id"], session, kind, subject, decision.rule)
            if stamp - self.recent_blocks.get(key, -30) < 10:
                return
            self.recent_blocks[key] = stamp
            if len(self.recent_blocks) > 256:
                self.recent_blocks.pop(next(iter(self.recent_blocks)))
            self.bridge.notify_block(session, {
                "id": str(uuid4()), "subject": subject, "reason": decision.reason,
                "rule": decision.rule, "actor": decision.actor,
                "kind": "domain" if kind == "blocked_domain" else "application",
                "version": policy["version"],
            })
            try:
                if not self.store.add_event({"ts": stamp, "device_id": credentials["device_id"],
                        "child_id": credentials["child_id"], "type": kind,
                        "subject": subject, "duration_sec": 0, "policy_id": policy["policy_id"]}):
                    LOG.warning("F2 activity queue is full")
            except (OSError, ValueError):
                LOG.warning("F2 block event could not be queued")

    def enforce_application(self, sample, context):
        stamp, policy, _, session = context
        name = sample["app"]
        if not name.endswith(".exe") or len(name) > 124 or sample.get("sid") != self.sid:
            return False
        decision = decide_app(policy, name, sample.get("sha256"), sample.get("protected", True), stamp=stamp)
        if (sample.get("hash_state") != "ready" and not sample.get("sha256")
                and any(rule.get("sha256") for rule in policy["application_rules"])):
            return False
        active = self.filter_context()
        if (decision.action == "block" and active and active[1:] == context[1:]
                and self.activity_adapter.block_group(sample, session)):
            self.record_block(context, "blocked_app", name, decision)
            return True
        return False

    def enforce_app_quota(self, sample, stamp, session, context, reason, *, web_available=False):
        messages = {
            "group": "Nhóm ứng dụng này đã hết giờ.",
            "study_schedule": "Chưa đến khung giờ học tập.",
            "quota": "Đã hết hạn mức chung. Em có thể mở nội dung học tập đã được phép.",
        }
        message = messages[reason]
        name = sample["app"]
        checking_study_app = False
        if reason == "quota" and sample.get("hash_state") == "pending" and any(
                rule["name"] == name and approved_study_rule(rule) for rule in self.policy["application_rules"]):
            identity = (sample["pid"], sample["created"])
            if identity != self.study_verification[0]:
                self.study_verification = (identity, time.monotonic() + 2)
            checking_study_app = time.monotonic() < self.study_verification[1]
        checking_browser = False
        if reason == "quota" and web_available and sample.get("study_browser"):
            identity = (sample["pid"], sample["created"])
            current, until, retry_at = self.browser_verification
            mono = time.monotonic()
            if current != identity and mono >= retry_at:
                self.browser_verification = (identity, mono + 3, mono + 12)
                current, until, _ = self.browser_verification
            checking_browser = current == identity and mono < until
        exceptions = {r["subject"] for r in self.policy.get("permanent_exceptions", []) if r["kind"] == "application"}
        if (not (checking_study_app or checking_browser) and name not in exceptions
                and self.activity_adapter.block_group(sample, session)):
            if context:
                self.record_block(context, "blocked_app", name,
                                  Decision("block", message, "Lịch và hạn mức ứng dụng", "Phụ huynh"))
            else:
                self.counter.event(self.policy, stamp, "blocked_app", name)
        self.quota_notice = (message, None)
        self.bridge.set_quota_action(None)

    def _quota_notices(self, notices):
        # Publish a new ID together with its text. Online warnings wait for
        # the shared claim, otherwise the tray repeats the previous message.
        for kind, amount in notices:
            if kind == "eye":
                self.quota_notice = ("Em hãy nhìn một vật ở xa khoảng 6 mét trong 20 giây nhé!", str(uuid4()))
            elif not self.ws_ready.is_set():
                with self.counter.guard:
                    for pending in self.counter.data["warning_outbox"]:
                        if pending["threshold"] == amount and not pending["delivered"]:
                            pending["delivered"] = True
                    self.counter.save()
                self._warn_remaining(amount)

    def _warn_remaining(self, seconds):
        self.quota_notice = (f"Còn {seconds // 60} phút. Em hãy lưu bài trước khi hết giờ.", str(uuid4()))

    def quota_loop(self):
        """Deadline enforcement never waits on a blocked HTTPS request."""
        scan_due = 0
        scan = None
        scan_session = None
        last_locked = False
        last_paused = False
        last_quota_day = None
        while not self.stop.is_set():
            tick_started = time.monotonic()
            next_check = 0.1
            try:
                present, locked, session = self.bridge.presence()
                value = self.bridge.activity_sample()
                stamp = self.now()
                credentials = self.credentials
                if credentials is None:
                    last_locked = False
                    last_paused = False
                    last_quota_day = None
                    self.stop.wait(0.1)
                    continue
                paused = stamp is not None and stamp < max(self.state.get("pause_until", 0), self.state.get("override_until") or 0)
                if (last_locked and not locked) or (last_paused and not paused):
                    with self.counter.guard:
                        ctx = self.counter.context
                        if ctx is not None and ctx not in self.counter.server_exhausted:
                            self.counter.restart_funding_wait(ctx)
                        self.counter.prefetch_capped = None
                    self.quota_needed.set()
                last_locked = locked
                last_paused = paused
                sample = (self.activity_adapter.sample(value, session, self.sid)
                          if present and self.activity_adapter and stamp is not None and self.policy and not paused and not locked else None)
                f2 = self.filter_context()
                if f2 and self.activity_adapter and self.sid and f2[3] == session:
                    if sample and self.enforce_application(sample, f2):
                        sample = None
                    if scan_session != session:
                        scan = None
                        scan_due = 0
                        scan_session = session
                    if hasattr(self.activity_adapter, "candidates") and tick_started >= scan_due:
                        if scan is None:
                            scan = iter(self.activity_adapter.candidates(session, self.sid))
                        for _ in range(8):
                            candidate = next(scan, None)
                            if candidate is None:
                                scan = None
                                scan_due = tick_started + 1
                                break
                            if sample is None or candidate["pid"] != sample["pid"]:
                                if not self.filter_context():
                                    break
                                self.enforce_application(candidate, f2)
                else:
                    scan = None
                signal = None
                if self.browser_study:
                    identity = (session, sample["pid"], sample["created"]) if sample and sample.get("study_browser") else None
                    signal = self.browser_study.current(identity)
                active_lock = self.state.get("active_lock")
                with self.counter.guard:
                    if self.credentials is not credentials:
                        continue
                    if signal and self.policy and study_setting(self.policy) is not None and self.domain_filter:
                        sample["study_website"] = self.domain_filter.study_site(self.policy, signal[1], stamp)
                    result = self.counter.step(mono=time.monotonic(), stamp=stamp, policy=self.policy,
                        credentials=credentials, sample=sample, locked=locked,
                        pause_until=self.state.get("pause_until", 0), override_until=self.state.get("override_until") or 0,
                        wall=time.time(), online=(self.transport is not None and self.offline_since is None),
                        disconnected=self.offline_since is not None)
                next_check = result.get("next_check", 0.1)
                if not paused and self.policy is not None and stamp is not None and self.counter.ready:
                    if result.get("waiting_budget"):
                        self.quota_needed.set()
                    elif not locked and self.transport is not None and self.offline_since is None:
                        with self.counter.guard:
                            ctx = self.counter.context
                            if (ctx is not None and ctx not in self.counter.server_exhausted
                                    and ctx not in self.counter.funding_checked and ctx[2] == self.policy["version"]):
                                day, group, version = ctx
                                pools = lease_pools(self.policy, group)
                                has_offline = any(
                                    r["grant"]["mode"] == "offline" and self.counter.usable(r, stamp, day, pools, version)
                                    for r in self.counter.data["leases"].values()
                                )
                                if not has_offline:
                                    balance = sum(
                                        r["grant"]["seconds"] - r["consumed"]
                                        for r in self.counter.data["leases"].values()
                                        if self.counter.usable(r, stamp, day, pools, version) and r["grant"]["mode"] == "online"
                                    )
                                    if balance <= 5:
                                        self.quota_needed.set()
                if result.get("elapsed_gap"):
                    self.anchor = None
                    self.quota_needed.set()
                    self.changed.set()
                if not result.get("time_uncertain"):
                    with self.counter.guard:
                        cur_day = self.counter.context[0] if self.counter.context else None
                    if cur_day and last_quota_day and cur_day != last_quota_day:
                        self._view_dirty = True
                        self.quota_needed.set()
                    if cur_day:
                        last_quota_day = cur_day
                self.quota_view = {**result, "pause_until": self.state.get("pause_until", 0),
                                   "override_until": self.state.get("override_until") or 0,
                                   "offline": not self.ws_ready.is_set()}
                self.bridge.set_quota_view(self.quota_view)
                offline_allowance = bool(result.get("offline_allowance"))
                if offline_allowance and not self.offline_notice_shown:
                    self.quota_notice = (DISCONNECTED_NOTICE, str(uuid4()))
                    self.offline_notice_shown = True
                elif not offline_allowance and self.offline_since is None:
                    if self.offline_notice_shown and self.quota_notice[0] == DISCONNECTED_NOTICE:
                        self.quota_notice = (RECONNECTED_NOTICE, str(uuid4()))
                    self.offline_notice_shown = False
                self._quota_notices(result["notices"])
                if locked and self.quota_lock_sent and stamp is not None and self.policy:
                    self.counter.event(self.policy, stamp, "locked")
                    self.quota_lock_sent = False
                reason = result["reason"]
                web_available = self.browser_study is not None
                keep_study_open = reason == "quota" and study_access_open(self.policy, stamp, include_web=web_available)
                tab_blocked = reason in {"group", "study_schedule"} or keep_study_open
                if signal:
                    self.browser_study.restrict(signal, tab_blocked)
                held = self.lock_held() if present else None
                if held:
                    action = self.bridge.quota_action
                    if locked:
                        self.bridge.set_quota_action(None)
                    elif action is None or action["deadline"] <= time.monotonic():
                        self.bridge.set_quota_action({"type": "lock", "id": str(uuid4()),
                            "notice": self._lock_text(held["expires_at"]),
                            "deadline": time.monotonic()+2, "immediate": True})
                elif signal and tab_blocked:
                    self.quota_notice = ("Tab hiện tại đã hết giờ hoặc nằm ngoài khung giờ được phép.", None)
                    self.bridge.set_quota_action(None)
                elif sample and tab_blocked:
                    self.enforce_app_quota(sample, stamp, session, f2, reason, web_available=web_available)
                elif reason and stamp is not None and present and not active_lock:
                    message = ("Đã hết khung giờ được phép sử dụng." if reason == "schedule" else
                               "Đã hết ngân sách trên máy này. Em hãy lưu bài và kết nối để cập nhật thời gian.")
                    self.quota_notice = (message, None)
                    if locked:
                        if self.quota_lock_sent:
                            self.counter.event(self.policy, stamp, "locked")
                            self.quota_lock_sent = False
                        self.bridge.set_quota_action(None)
                    else:
                        action = self.bridge.quota_action
                        if action is None or action["deadline"] <= time.monotonic():
                            self.bridge.set_quota_action({"type": "lock", "id": str(uuid4()), "notice": message,
                                "deadline": time.monotonic()+2, "immediate": True})
                            self.quota_lock_sent = True
                else:
                    self.bridge.set_quota_action(None)
                    self.quota_lock_sent = False
            except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
                self.counter.ready = False
                self.bridge.set_quota_action(None)
                self.quota_notice = ("Ứng dụng tạm dừng kiểm soát vì chưa xác minh được bộ đếm.", None)
                LOG.error("F1 counter safely stopped: %s", type(exc).__name__)
            self.stop.wait(max(0.001, next_check - (time.monotonic()-tick_started)))

    def _back_online(self):
        """The server answered. Whichever call notices it first (heartbeat, control poll or quota
        sync after a retry or a tray refresh) gives the counter a fresh grant wait, so a context
        that timed out while offline does not stay locked as "out of time" after reconnecting."""
        if self.offline_since is not None:
            self.offline_since = None
            self.counter.restart_funding_wait()
            self.quota_needed.set()

    def sync_quota(self):
        if self.now() is None or self.policy is None:
            return
        self.counter.reconcile(self._api, self.credentials, self.state["keys"], self.now(), self.policy)
        self.counter.renew(self._api, self.credentials, self.state["keys"], self.now(), self.policy)
        if self.counter.policy_stale:
            # The lease request named an older policy version than the server holds: fetch it now
            # instead of waiting for the next control poll, so the funding wait can still succeed.
            self.counter.policy_stale = False
            old_version = self.policy["version"]
            self.fetch_policy()
            if self.policy["version"] != old_version:
                self.counter.reset_funding_wait(seal_common_online=True, keep_credit=True)
                self.quota_needed.set()
                self._view_dirty = True
        with self.counter.guard:
            now_stamp = self.now()
            if now_stamp is not None:
                online_starts = [
                    r["grant"]["valid_from"]
                    for r in self.counter.data["leases"].values()
                    if not r["sealed"]
                    and r["grant"]["mode"] == "online"
                    and r["consumed"] < r["grant"]["seconds"]
                    and now_stamp < r["grant"]["valid_from"] <= now_stamp + 2
                    and r["grant"]["valid_from"] < r["grant"]["expires_at"]
                ]
                if online_starts:
                    self.server_floor = max(self.server_floor, max(online_starts))
        self._back_online()
        with self.counter.guard:
            alerts = [dict(row) for row in self.counter.data["alerts"] if not row.get("synced")]
            warnings = [dict(row) for row in self.counter.data["warning_outbox"] if not row["synced"]]
        for row in alerts:
            self._api("POST", "/agent/security", {k: row[k] for k in ("operation_id", "ts", "code")})
            with self.counter.guard:
                for stored in self.counter.data["alerts"]:
                    if stored["operation_id"] == row["operation_id"]:
                        stored["synced"] = True
                self.counter.save()
        for row in warnings:
            try:
                response = self._api("POST", "/quota/warnings/claim", {k: row[k] for k in ("day", "version", "threshold")})
            except HTTPError as exc:
                if exc.status != 409:
                    raise
                response = {"claimed": False}
            with self.counter.guard:
                stored = next(w for w in self.counter.data["warning_outbox"] if w["key"] == row["key"])
                deliver = response["claimed"] and not stored["delivered"]
                stored["synced"] = stored["delivered"] = True
                self.counter.save()
            if deliver:
                self._warn_remaining(row["threshold"])

    def run(self):
        self._set_identity()
        socket_worker = Thread(target=self.socket_loop, name="ogk-wss", daemon=True)
        socket_worker.start()
        counter_worker = Thread(target=self.quota_loop, name="ogk-counter", daemon=True)
        counter_worker.start()
        heartbeat_due = poll_due = flush_due = view_due = 0
        reanchor_due = quota_due = view_not_before = 0
        errors = 0
        retry_due = prune_due = deletion_due = 0
        busy = False
        try:
            while not self.stop.is_set():
                try:
                    current = self.clock()
                    if self.unsaved:
                        self.unsaved()
                        self.unsaved = None
                    self._tick_lock()
                    self.publish()
                    self.cut_blocked_connections()
                    if current >= prune_due:
                        try:
                            self.store.prune(self.now() or max(self.server_floor, int(time.time())))
                        except OSError:
                            LOG.warning("Local activity retention could not run")
                        prune_due = current + 900
                    if (current >= deletion_due and not self.credentials
                            and (self.state.get("deletion") or self.state.get("retired_proof"))):
                        try:
                            self._deletion_control()
                            deletion_due = current + 60
                        except WORK_ERRORS:
                            deletion_due = current + 5
                    if current >= retry_due and self.process_job():
                        heartbeat_due = poll_due = view_due = view_not_before = 0
                        retry_due = 0
                    if not self.credentials or current < retry_due:
                        self.stop.wait(0.1)
                        continue
                    try:
                        was_changed = self.changed.is_set()
                        if was_changed:
                            self.changed.clear()
                            self._view_dirty = True
                        if current >= heartbeat_due or (self.anchor is None and current >= reanchor_due):
                            self._controls(heartbeat=True)
                            next_state = self.publish()
                            if self.last_heartbeat_state in ("fail_open", "waiting_policy") and next_state in ("active", "locked"):
                                heartbeat_due = 0
                            else:
                                heartbeat_due = current + HEARTBEAT_SECONDS
                            reanchor_due = current + 3
                            poll_due = current + (25 if self.ws_ready.is_set() else POLL_SECONDS)
                        elif current >= poll_due or was_changed:
                            self._controls(heartbeat=False)
                            poll_due = current + (25 if self.ws_ready.is_set() else POLL_SECONDS)
                        if not self.credentials:
                            continue
                        needs_ack = any(not item["acked"] for item in self.state.get("results", {}).values())
                        if needs_ack or current >= flush_due or (self.quota_needed.is_set() and current >= quota_due):
                            self.quota_needed.clear()
                            self._send_pending()
                            self.rotate_policy_key()
                            flush_due = current + 1.0
                            quota_due = current + 0.25
                            if self.credentials:
                                self.sync_quota()
                        if (self.credentials and self.bridge.presence()[0] and current >= view_not_before
                                and (self._view_dirty or current >= view_due)):
                            try:
                                self.refresh_view()
                            except HTTPError as exc:
                                if exc.status != 429:
                                    raise
                                # A throttled report must not back off controls, ACKs or quota.
                                view_not_before = self.clock() + 12
                            else:
                                self._view_dirty = False
                                view_not_before = self.clock() + VIEW_MIN_SECONDS
                                view_due = self.clock() + 12
                        errors = 0
                        busy = False
                    except StoreBusy:
                        raise
                    except WORK_ERRORS as exc:
                        errors += 1
                        if self.offline_since is None:
                            self.offline_since = self.clock()
                        retry_due = self.clock() + min(20, 2 ** min(errors - 1, 5))
                        if errors == 1:
                            LOG.info("Backend operation unavailable: %s", type(exc).__name__)
                    self.stop.wait(0.1)
                except StoreBusy:
                    # Not a network failure: stay online and retry shortly. A confirmed lock whose
                    # record failed is confirmed again from the current session state.
                    self.lock_attempt = None
                    self.changed.set()
                    if not busy:
                        LOG.warning("Local database is locked; retrying.")
                    busy = True
                    self.stop.wait(0.5)
        finally:
            self.bridge.set_action(None)
            self.bridge.set_quota_action(None)
            counter_worker.join(timeout=3)
            socket_worker.join(timeout=6)
