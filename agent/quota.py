"""Durable escrow wallet and monotonic foreground counter; never mints quota locally.

While the parent machine is unreachable and no offline reservation exists, the counter keeps
counting on the device instead of locking (D94): it spends only the remaining time it last
learned from the server and never adds time."""
import base64
import copy
from datetime import datetime
import hmac
from threading import RLock
from uuid import uuid4
from zoneinfo import ZoneInfo

from server.app.policy import study_setting
from server.app.quota import STUDY_POOL, grant_mac, lease_pools
from .browser_study import STUDY_BROWSERS
from .filter_policy import app_group, approved_study_app, study_slot_open
from .protocol import AGENT_APP_NAME
from .transport import HTTPError


EXHAUSTED_RETRY_SECONDS = 5
# How long the counter waits for the first online grant before it treats the device as
# unfunded. A lease request is one HTTPS round trip after the control calls of the same
# loop, and each request opens a new TLS connection: about 0.5 s on a relayed link
# (phone hotspot + Tailscale DERP), so 3 s locked children who still had time left.
FUNDING_WAIT_SECONDS = 12
# After the server answers 409 quota_day_version (this request named an older policy version
# or another day), wait this long before asking again so the runtime can fetch the policy.
STALE_RETRY_SECONDS = 2


class Counter:
    def __init__(self, store):
        self.store = store
        self.guard = RLock()
        self.data = store.read_quota() or {"leases": {}, "warnings": [], "eye_seconds": 0, "alerts": []}
        self.data.setdefault("warning_outbox", [])
        self.data.setdefault("closed", {})
        self.data.setdefault("daily_consumed", {})
        self.last = None
        self.awake_last = None
        self.credit = 0.0
        self.credit_key = None
        self.group_credit = {}
        self.group_keys = {}
        self.active = False
        self.segment = None
        self.fraction = 0.0
        self.context = None
        self.studying = False
        self.study_wait = (None, 0)
        self.remaining = None
        self.reason = None
        self.ready = False
        self.funding_checked = set()
        self.server_exhausted = {}
        self.exhausted_retry_at = 0
        self.eligible = True
        self.prefetch_capped = None
        self.credentials = None
        self.local_offline = False  # the last paid second came from the disconnected allowance
        self.policy_stale = False  # set by renew() on 409 quota_day_version; the runtime fetches the policy
        self.stale_retry_at = 0
        self.recover_segment()
        self.save()

    def recover_segment(self):
        """Close a foreground segment left open by a crash, using its last durable length.

        The checkpoint rides on the wallet writes made for every paid second, so at most
        about one second of app duration is lost. A duplicate app_stop after a crash between
        the two local writes has the same start and is not double counted by reports.
        """
        row = self.data.pop("open_segment", None)
        if not row or int(row["seconds"]) < 1:
            return
        try:
            self.store.add_event({"ts": row["ts"], "device_id": row["device_id"], "child_id": row["child_id"],
                                  "policy_id": row["policy_id"], "type": "app_stop", "subject": row["app"],
                                  "duration_sec": int(row["seconds"])})
        except (OSError, ValueError, KeyError, TypeError):
            pass

    def save(self):
        if self.segment and self.credentials:
            policy, stamp, app, seconds = self.segment
            self.data["open_segment"] = {
                "ts": int(stamp), "app": app, "seconds": seconds, "policy_id": policy["policy_id"],
                "device_id": self.credentials["device_id"], "child_id": self.credentials["child_id"]}
        else:
            self.data.pop("open_segment", None)
        self.store.write_quota(self.data)

    def alert(self, code, stamp):
        """Queue one security signal per episode.

        Repeats while the same condition lasts are collapsed. An episode that end_alert() closed
        (for clock_tamper: the clock was back within the threshold) lets the next one be recorded,
        so a second clock change after a correction is audited too."""
        last = self.data["alerts"][-1] if self.data["alerts"] else None
        if last is None or last["code"] != code or last.get("ended"):
            self.data["alerts"] = (self.data["alerts"] + [{"code": code, "ts": int(stamp), "operation_id": str(uuid4()), "synced": False}])[-32:]
            self.save()

    def end_alert(self, code):
        last = self.data["alerts"][-1] if self.data["alerts"] else None
        if last is not None and last["code"] == code and not last.get("ended"):
            last["ended"] = True
            self.save()

    def accept(self, envelope, credentials, keys):
        p = envelope["payload"]
        encoded = keys.get(p["key_id"])
        if (not encoded or p["device_id"] != credentials["device_id"] or p["child_id"] != credentials["child_id"]
                or p["credential_epoch"] != credentials["credential_epoch"]
                or not hmac.compare_digest(envelope["mac"], grant_mac(base64.urlsafe_b64decode(encoded + "="), p))):
            raise ValueError("Invalid quota grant signature or scope")
        with self.guard:
            if p["id"] not in self.data["leases"] and p["id"] not in self.data["closed"]:
                self.data["leases"][p["id"]] = {"grant": p, "consumed": 0, "sequence": 0,
                    "group_consumed": 0,
                    "sealed": False, "acked": False, "pending": None}
                self.save()

    def seal(self, row):
        if not row["sealed"]:
            row["sealed"] = True
            self.save()

    def event(self, policy, stamp, kind, subject=AGENT_APP_NAME, duration=0):
        if not self.store.add_event({"ts": int(stamp), "device_id": self.credentials["device_id"],
            "child_id": self.credentials["child_id"], "policy_id": policy["policy_id"],
            "type": kind, "subject": subject, "duration_sec": duration}):
            raise OSError("Activity queue is full; stop transparently")

    def common_used(self, stamp, timezone):
        day = datetime.fromtimestamp(stamp, ZoneInfo(timezone)).date().isoformat()
        with self.guard:
            return self.data["daily_consumed"].get(day, 0)

    def end_segment(self):
        if self.segment:
            policy, stamp, app, seconds = self.segment
            whole = int(seconds + self.fraction + 1e-7)
            self.fraction = seconds + self.fraction - whole
            self.event(policy, stamp, "app_stop", app, whole)
            self.segment = None
            if "open_segment" in self.data:
                self.save()

    def reset_funding_wait(self, *, seal_common_online=False, day=None, keep_credit=False):
        with self.guard:
            if day is None:
                self.funding_checked.clear()
                self.server_exhausted.clear()
            else:
                self.funding_checked = {ctx for ctx in self.funding_checked if ctx[0] != day}
                self.server_exhausted = {k: v for k, v in self.server_exhausted.items() if k[0] != day}
            self.study_wait = (None, 0)
            self.exhausted_retry_at = 0
            self.stale_retry_at = 0
            self.prefetch_capped = None
            self.data["exhausted_group"] = None
            if seal_common_online:
                for row in self.data["leases"].values():
                    p = row["grant"]
                    if p["mode"] == "online" and "common" in p["pools"] and not row["sealed"]:
                        self.seal(row)
                if not keep_credit:
                    self.credit = 0
                    self.credit_key = None
            self.save()

    def restart_funding_wait(self, context=None):
        """Give the counter a fresh grant wait after unlock, unpause or reconnect.

        Contexts the server reported as exhausted stay blocked until their retry time.
        Clearing study_wait matters: its deadline survives the lock, so without this the
        next step after signing back in finds it expired and locks again at once.
        """
        with self.guard:
            self.funding_checked = {ctx for ctx in self.funding_checked
                                    if ctx in self.server_exhausted
                                    or (context is not None and ctx != context)}
            if context is None or self.study_wait[0] == context:
                self.study_wait = (None, 0)
            self.prefetch_capped = None

    def _has_usable_common(self, stamp, day, version):
        return any("common" in r["grant"]["pools"] and
                   self.usable(r, stamp, day, r["grant"]["pools"], version)
                   for r in self.data["leases"].values())

    def _refresh_remaining(self, day, version):
        row = self.data["leases"].get(self.credit_key)
        if (row and row["grant"]["day"] == day and row["grant"]["version"] == version
                and "common" in row["grant"]["pools"] and not row["sealed"]):
            p = row["grant"]
            total = p["remaining"]["common"]
            unreported = max(0, self.data["daily_consumed"].get(day, 0) - p.get("device_consumed", 0))
            self.remaining = None if total is None else max(0, total - unreported + self.credit)
            return
        candidates = [
            r for r in self.data["leases"].values()
            if r["grant"]["day"] == day and r["grant"]["version"] == version
            and "common" in r["grant"]["pools"]
        ]
        if candidates:
            candidates.sort(key=lambda r: (not r["sealed"], r["grant"].get("valid_from", 0), r["grant"]["id"]))
            best = candidates[-1]
            p = best["grant"]
            total = p["remaining"]["common"]
            unreported = max(0, self.data["daily_consumed"].get(day, 0) - p.get("device_consumed", 0))
            self.remaining = None if total is None else max(0, total - unreported + self.credit)

    def _clear_available_pools(self, day, version, pools):
        recovered = False
        for context, exhausted in list(self.server_exhausted.items()):
            if (context[0], context[2]) != (day, version) or not exhausted.intersection(pools):
                continue
            recovered = True
            pending = exhausted.difference(pools)
            if pending:
                self.server_exhausted[context] = pending
            else:
                del self.server_exhausted[context]
                self.funding_checked.discard(context)
        return recovered

    def sync_server_remaining(self, day, version, server_remaining, local_at_fetch=0, *, available_sec=0):
        if not day or version is None:
            return False
        with self.guard:
            if self.context and (self.context[0], self.context[2]) != (day, version):
                return False
            recovered = (available_sec is None or available_sec > 0) and self._clear_available_pools(
                day, version, {"common"})
            has_live_common = any(
                "common" in r["grant"]["pools"]
                and r["grant"]["day"] == day
                and r["grant"]["version"] == version
                and (not r["sealed"] or not r["acked"])
                for r in self.data["leases"].values()
            )
            if has_live_common:
                return recovered
            common_exhausted = any(
                key[0] == day and key[2] == version and "common" in exhausted
                for key, exhausted in self.server_exhausted.items()
            )
            if common_exhausted:
                return recovered
            if server_remaining is None:
                self.remaining = None
            else:
                unreported = max(0, self.data["daily_consumed"].get(day, 0) - max(0, int(local_at_fetch or 0)))
                self.remaining = max(0, int(server_remaining) - unreported + self.credit)
            if self.remaining is None or self.remaining > 0:
                self.funding_checked = {
                    ctx for ctx in self.funding_checked
                    if not (ctx[0] == day and ctx[2] == version and ctx not in self.server_exhausted)
                }
            return recovered

    def seal_active_online(self):
        with self.guard:
            self.end_segment()
            paid = self.data["leases"].get(self.credit_key)
            for row in self.data["leases"].values():
                if row["grant"]["mode"] == "online" and not row["sealed"]:
                    self.seal(row)
            if paid and paid["sealed"] and not self.studying:
                self.credit = 0
            if self.context:
                self._refresh_remaining(self.context[0], self.context[2])
            self.active = False
            self.save()

    def disconnected_allowance(self, day, version, studying):
        """D94: losing the connection to the parent machine must not lock the child out.

        Without a parent reservation for offline use, this device keeps counting foreground
        time locally (daily_consumed, app events) until the remaining time it last learned
        from the server reaches zero. A parent offline reservation for the day stays the
        limit, and a pool the server already reported exhausted stays closed."""
        if any(r["grant"]["mode"] == "offline" and r["grant"]["day"] == day and r["grant"]["version"] == version
               for r in self.data["leases"].values()):
            return False
        if not studying and any(key[0] == day and key[2] == version and "common" in exhausted
                                for key, exhausted in self.server_exhausted.items()):
            return False
        return studying or self.remaining is None or self.remaining > 0

    def usable(self, row, stamp, day, pools, version):
        p = row["grant"]
        return (not row["sealed"] and p["day"] == day and p["version"] == version
                and p["valid_from"] <= stamp < p["expires_at"] and p["pools"] == pools
                and row["consumed"] < p["seconds"])

    def step(self, *, mono, stamp, policy, credentials, sample, locked=False, pause_until=0,
             override_until=0, wall=None, online=True, disconnected=False):
        """Called at 10 Hz independently of networking. Prepay at most one second.

        The residual prepaid fraction survives ordinary idle/app transitions in memory;
        after a crash the last quantum remains charged (at most one second).
        """
        with self.guard:
            self.credentials = credentials
            delta = 0 if self.last is None else mono - self.last
            self.last = mono
            awake_elapsed = delta
            if sample is not None and "awake_mono" in sample:
                if self.awake_last is not None:
                    awake_elapsed = max(0, sample["awake_mono"]-self.awake_last)
                self.awake_last = sample["awake_mono"]
            notices = []
            has_gap = delta < 0 or delta > 2
            if has_gap:
                self.ready = False
                self.alert("elapsed_gap", stamp or 0)
            invalid = (stamp is None or policy is None or credentials is None or not self.ready)
            if not invalid and sample is not None and wall is not None:
                if abs(wall-stamp) > 120:
                    self.alert("clock_tamper", stamp)
                else:
                    self.end_alert("clock_tamper")
            if invalid:
                self.end_segment()
                for row in self.data["leases"].values():
                    if row["grant"]["mode"] == "online":
                        self.seal(row)
                self.active, self.reason, self.context = False, None, None
                self.studying = False
                return {"reason": None, "notices": [], "time_uncertain": not self.ready,
                        "elapsed_gap": has_gap,
                        "local_consumed": dict(self.data.get("daily_consumed", {}))}
            local = datetime.fromtimestamp(stamp, ZoneInfo(policy["timezone"]))
            day = local.date().isoformat()
            slot = local.hour * 2 + local.minute // 30
            paused = stamp < max(pause_until, override_until)
            scheduled = policy["schedule"]["days"][local.weekday()][slot]
            if self.context and (self.context[0], self.context[2]) != (day, policy["version"]):
                self.credit = 0
                self.credit_key = None
                self.remaining = None
                self.group_credit.clear()
                self.group_keys.clear()
            for row in self.data["leases"].values():
                p = row["grant"]
                if not row["sealed"] and (p["expires_at"] <= stamp or p["version"] != policy["version"]):
                    self.seal(row)
            paid = self.data["leases"].get(self.credit_key)
            if paid and (paid["grant"]["expires_at"] <= stamp or paid["grant"]["version"] != policy["version"]):
                self.credit = 0
            if sample is None:
                self.end_segment()
                prior_group = (self.context[1] if self.context
                               and (self.context[0], self.context[2]) == (day, policy["version"]) else None)
                pools = lease_pools(policy, prior_group)
                studying = STUDY_POOL in pools
                context = (day, prior_group, policy["version"])
                self.context = context
                self.studying = studying
                self.eligible = False
                if locked or paused:
                    for row in self.data["leases"].values():
                        p = row["grant"]
                        if p["mode"] == "online" and not row["sealed"] and STUDY_POOL not in p["pools"]:
                            self.seal(row)
                    if paid and paid["sealed"]:
                        self.credit = 0
                self._refresh_remaining(day, policy["version"])
                reason = None if paused else ("schedule" if not scheduled else None)
                if reason is None and locked and not paused and scheduled and not studying:
                    if self.remaining == 0 or (context in self.funding_checked and self.credit <= 1e-7
                                               and not self._has_usable_common(stamp, day, policy["version"])):
                        reason = "quota"
                self.active, self.reason = False, reason
                return {"reason": reason, "notices": [], "remaining": self.remaining,
                        "group": prior_group, "time_uncertain": False, "elapsed_gap": False, "waiting_budget": False,
                        "local_consumed": dict(self.data.get("daily_consumed", {})),
                        "next_check": 0.1}
            groups = {r["group_id"] for r in policy["group_budgets"]}
            group = app_group(policy["application_rules"], sample["app"], sample.get("sha256"))
            group = group if group in groups else None
            if study_setting(policy) is not None:
                if sample["app"] in STUDY_BROWSERS and sample.get("study_website") is True:
                    group = "education"
                elif group == "education" and not approved_study_app(policy, sample["app"], sample.get("sha256")):
                    group = None
            pools = lease_pools(policy, group)
            studying = STUDY_POOL in pools
            group_pool = pools[-1] if group else None
            context = (day, group, policy["version"])
            study_closed = scheduled and studying and not study_slot_open(policy, local.weekday(), slot)
            current_active = not locked and not paused and scheduled and not study_closed and sample["idle_sec"] < 300
            self.eligible = current_active
            # One clock only: taking the smaller of two clocks at every step loses the rounding
            # of the coarser one (15.6 ms ticks on Python 3.12), about 1-2 % of the hour (D104).
            observed = max(0, awake_elapsed) if self.active else 0
            if sample["idle_sec"] >= 300:
                observed = min(observed, max(0, 300-(sample["idle_sec"]-delta)))
            if locked or paused:
                observed = 0
            elapsed = observed if self.studying else min(observed, self.credit)
            if self.active and self.context and self.context[1]:
                elapsed = min(elapsed, self.group_credit.get(self.context[1], 0))
            overrun = (max(0, observed-elapsed) if self.context and current_active and self.studying == studying and
                       (self.context[0], self.context[2]) == (day, policy["version"]) else 0)
            if not self.studying:
                self.credit -= elapsed
            if self.context and self.context[1]:
                prior_group = self.context[1]
                self.group_credit[prior_group] = max(0, self.group_credit.get(prior_group, 0)-elapsed)
            if self.segment and elapsed:
                self.segment[3] += elapsed
                self.data["eye_seconds"] += elapsed
            if self.segment and (not current_active or self.context != context or self.segment[2] != sample["app"]):
                self.end_segment()
            self.context = context
            self.studying = studying
            for row in self.data["leases"].values():
                p = row["grant"]
                if (not row["sealed"] and p["mode"] == "online" and not studying
                        and p["pools"] != pools and STUDY_POOL not in p["pools"]):
                    self.seal(row)
            reason = None if paused else "schedule" if not scheduled else None
            if not paused and study_closed:
                reason = "study_schedule"
            if current_active:
                candidates = [r for r in self.data["leases"].values()
                    if "common" in r["grant"]["pools"] and
                    self.usable(r, stamp, day, r["grant"]["pools"], policy["version"])]
                candidates.sort(key=lambda r: (r["grant"]["mode"] != "online", r["grant"]["expires_at"]))
                group_rows = [r for r in self.data["leases"].values() if not r["sealed"] and
                    r["grant"]["day"] == day and r["grant"]["version"] == policy["version"] and
                    r["grant"]["valid_from"] <= stamp < r["grant"]["expires_at"] and
                    group_pool in r["grant"]["pools"] and
                    (r["consumed"] if studying else r.get("group_consumed", r["consumed"])) < r["grant"]["seconds"]]
                group_paid = self.data["leases"].get(self.group_keys.get(group))
                if group_paid and group_paid["grant"]["expires_at"] <= stamp:
                    self.group_credit[group] = 0
                need_common = not studying and self.credit <= 1e-7
                need_group = group and self.group_credit.get(group, 0) <= 1e-7
                local_ok = (disconnected and ((need_common and not candidates) or (need_group and not group_rows))
                            and self.disconnected_allowance(day, policy["version"], studying))
                if need_group and not group_rows and not local_ok and (
                        candidates or not need_common or self.data.get("exhausted_group") == group):
                    reason = "group"
                elif need_common and not candidates and not local_ok:
                    reason = "quota"
                if reason is None:
                    if need_common:
                        self.data["daily_consumed"][day] = self.data["daily_consumed"].get(day, 0)+1
                        self.credit = 1.0
                        if candidates:
                            row = candidates[0]
                            row["consumed"] += 1
                            self.credit_key = row["grant"]["id"]
                            self.local_offline = False
                        else:  # disconnected allowance: counted on this device only
                            self.credit_key = None
                            self.local_offline = True
                            if self.remaining is not None:
                                self.remaining = max(0, self.remaining - 1)
                    if need_group:
                        if group_rows:
                            row = group_rows[0]
                            if studying:
                                row["consumed"] += 1
                                self.funding_checked.add(context)
                            else:
                                row["group_consumed"] = row.get("group_consumed", row["consumed"]) + 1
                            self.group_keys[group] = row["grant"]["id"]
                        else:
                            self.group_keys.pop(group, None)
                            self.local_offline = True
                        self.group_credit[group] = 1.0
                    if need_common or need_group:
                        self.save()
                if reason is None and self.segment is None:
                    self.event(policy, stamp, "app_start", sample["app"])
                    self.segment = [copy.deepcopy(policy), stamp, sample["app"], 0.0]
                if reason is None and overrun:
                    paid_tail = min(overrun, self.group_credit[group] if studying else self.credit)
                    if not studying:
                        if group:
                            paid_tail = min(paid_tail, self.group_credit[group])
                        self.credit -= paid_tail
                    if group:
                        self.group_credit[group] -= paid_tail
                    self.segment[3] += paid_tail
                    self.data["eye_seconds"] += paid_tail
                row = self.data["leases"].get(self.credit_key)
                if row and not row["sealed"]:
                    p = row["grant"]
                    total = p["remaining"]["common"]
                    unreported = max(0, self.data["daily_consumed"].get(day, 0)-p.get("device_consumed", 0))
                    self.remaining = None if total is None else max(0, total-unreported+self.credit)
                else:
                    self._refresh_remaining(day, policy["version"])
                    row = row or self.data["leases"].get(self.credit_key)
                if (row or (disconnected and self.local_offline)) and not studying:
                    grace = policy["warnings"]["grace_duration_sec"] if policy["warnings"]["grace_mode"] == "after_quota" else 0
                    nominal = None if self.remaining is None else max(0, self.remaining-grace)
                    for threshold in policy["warnings"]["thresholds_sec"]:
                        key = f"{day}/{policy['version']}/{threshold}"
                        initial = policy["quota"]["weekend_sec" if local.weekday() >= 5 else "weekday_sec"]
                        if (threshold in (600, 300, 60) and nominal is not None and initial is not None
                                and initial > threshold and nominal <= threshold + 1e-7 and key not in self.data["warnings"]):
                            self.data["warnings"].append(key)
                            self.data["warning_outbox"].append({"key": key, "day": day, "version": policy["version"],
                                "threshold": threshold, "delivered": False, "synced": False})
                            self.save()
                            notices.append(("warning", threshold))
                            self.event(policy, stamp, "quota_warning")
                if self.data["eye_seconds"] >= 1200 - 1e-7:
                    self.data["eye_seconds"] = max(0, self.data["eye_seconds"] - 1200)
                    self.save()
                    notices.append(("eye", 20))
            waiting_budget = False
            any_common_exhausted = (not studying) and any(
                key[0] == day and key[2] == policy["version"] and "common" in exhausted
                for key, exhausted in self.server_exhausted.items()
            )
            if reason in ("quota", "group") and context not in self.funding_checked:
                has_offline = any(
                    r["grant"]["mode"] == "offline" and r["grant"]["day"] == day
                    and r["grant"]["version"] == policy["version"]
                    and (STUDY_POOL in r["grant"]["pools"]) == studying
                    for r in self.data["leases"].values()
                )
                upcoming_online = any(
                    not r["sealed"] and r["grant"]["mode"] == "online"
                    and r["grant"]["day"] == day and r["grant"]["version"] == policy["version"]
                    and r["grant"]["pools"] == pools and r["consumed"] < r["grant"]["seconds"]
                    and stamp < r["grant"]["valid_from"] <= stamp + 3
                    for r in self.data["leases"].values()
                )
                pool_has_budget = True if studying else (self.remaining is None or self.remaining > 0)
                online_budget_possible = (
                    online and not has_offline and pool_has_budget
                    and not any_common_exhausted
                    and (context not in self.server_exhausted or upcoming_online)
                )
                waiting_budget = upcoming_online or online_budget_possible
                if waiting_budget:
                    if upcoming_online:
                        self.study_wait = (context, max(self.study_wait[1] if self.study_wait[0] == context else 0, mono + 1.0))
                    elif self.study_wait[0] != context:
                        self.study_wait = (context, mono + FUNDING_WAIT_SECONDS)
                    waiting_budget = mono < self.study_wait[1]
                    if not waiting_budget:
                        self.funding_checked.add(context)
            if waiting_budget:
                reason = None
            elif reason is None and self.study_wait[0] == context:
                self.study_wait = (None, 0)
            if reason == "quota" and not waiting_budget and any_common_exhausted:
                self.remaining = 0
            self.active = current_active and reason is None and not waiting_budget
            self.reason = reason
            if not self.active:
                self.end_segment()
                if not current_active:
                    for row in self.data["leases"].values():
                        if row["grant"]["mode"] == "online" and STUDY_POOL not in row["grant"]["pools"]:
                            self.seal(row)
                    if paid and paid["sealed"] and not studying:
                        self.credit = 0
                    self._refresh_remaining(day, policy["version"])
            return {"reason": reason, "notices": notices, "remaining": self.remaining,
                    "group": group, "time_uncertain": False, "elapsed_gap": False,
                    "waiting_budget": waiting_budget,
                    "offline_allowance": bool(disconnected and self.local_offline and self.active),
                    "local_consumed": dict(self.data.get("daily_consumed", {})),
                    "next_check": min([0.1] + ([self.credit] if not studying and self.credit > 1e-7 else []) +
                                      ([self.group_credit[group]] if group and self.group_credit.get(group, 0) > 1e-7 else []))}

    def reconcile(self, api, credentials, keys, stamp, policy):
        """All network calls happen outside the counter lock."""
        response = api("GET", "/quota/leases")
        for item in response["items"]:
            env = item["envelope"]
            with self.guard:
                known = env["payload"]["id"] in self.data["leases"]
            self.accept(env, credentials, keys)
            with self.guard:
                if env["payload"]["id"] in self.data["closed"]:
                    continue
                row = self.data["leases"][env["payload"]["id"]]
                if (self.data.get("request") or {}).get("operation_id") == env["payload"]["id"]:
                    self.data["request"] = None
                    self.save()
                if not known and (item["consumed"] or item["sequence"]):
                    row["consumed"] = row["grant"]["seconds"]
                    day = row["grant"]["day"]
                    if "common" in row["grant"]["pools"]:
                        self.data["daily_consumed"][day] = self.data["daily_consumed"].get(day, 0)+row["consumed"]
                    row["group_consumed"] = row["grant"]["seconds"]
                    row["sealed"] = True
                    row["sequence"] = item["sequence"]
                    self.save()
        with self.guard:
            ids = list(self.data["leases"])
        for identity in ids:
            with self.guard:
                row = self.data["leases"][identity]
                if row["acked"]:
                    continue
                if (row["grant"]["expires_at"] <= stamp or row["grant"]["version"] != policy["version"]
                        or row["consumed"] == row["grant"]["seconds"]):
                    self.seal(row)
                totals = [row["consumed"], row.get("group_consumed", row["consumed"]), row["sealed"]]
                if row["pending"] is None and totals == row.get("reported", [0, 0, False]):
                    continue
                if row["pending"] is None:
                    row["sequence"] += 1
                    row["pending"] = {"sequence": row["sequence"], "cumulative": row["consumed"],
                        "group_cumulative": row.get("group_consumed", row["consumed"]), "sealed": row["sealed"]}
                    self.save()
                body = dict(row["pending"])
            try:
                api("POST", f"/quota/leases/{identity}/" + ("close" if body["sealed"] else "usage"), body)
            except HTTPError as exc:
                if exc.status != 404 or row["grant"]["expires_at"] >= stamp - 90 * 86400:
                    raise
                with self.guard:
                    self.data["leases"].pop(identity, None)
                    self.save()
                continue
            with self.guard:
                row["pending"] = None
                row["acked"] = body["sealed"]
                row["reported"] = [body["cumulative"], body.get("group_cumulative", body["cumulative"]), body["sealed"]]
                self.save()
        with self.guard:
            for identity, row in list(self.data["leases"].items()):
                if row["acked"] and (identity != self.credit_key or self.credit <= 1e-7) and identity not in self.group_keys.values():
                    self.data["closed"][identity] = row["grant"]["expires_at"]
                    del self.data["leases"][identity]
            self.data["closed"] = {k:v for k,v in self.data["closed"].items() if v+259200 > stamp}
            self.save()
            self.ready = True

    def website_budget(self, stamp, policy, group, *, study=False):
        """Check prepaid credit and valid local reservations without spending them."""
        local = datetime.fromtimestamp(stamp, ZoneInfo(policy["timezone"]))
        day, version = local.date().isoformat(), policy["version"]
        if study:
            if not study_slot_open(policy, local.weekday(), local.hour * 2 + local.minute // 30):
                return False
            with self.guard:
                paid = self.data["leases"].get(self.group_keys.get("education"))
                prepaid = (paid is not None and self.context == (day, "education", version)
                           and paid["grant"]["expires_at"] > stamp and self.group_credit.get("education", 0) > 0)
                return prepaid or any(self.usable(row, stamp, day, [STUDY_POOL], version)
                                      for row in self.data["leases"].values())
        limit = policy["quota"]["weekday_sec" if local.weekday() < 5 else "weekend_sec"]
        if STUDY_POOL in lease_pools(policy, group):
            group = None
        group_limit = next((r["daily_limit_sec"] for r in policy["group_budgets"]
                            if r["group_id"] == group), None)
        with self.guard:
            grants = [row for row in self.data["leases"].values()
                      if "common" in row["grant"]["pools"] and
                      self.usable(row, stamp, day, row["grant"]["pools"], version)]
            context_matches = self.context is not None and (self.context[0], self.context[2]) == (day, version)
            common = limit is None or bool(grants) or (context_matches and self.credit > 0)
            group_ok = group_limit is None or (context_matches and self.group_credit.get(group, 0) > 0)
            if not group_ok:
                group_ok = any("group:" + group in row["grant"]["pools"] and
                               row.get("group_consumed", row["consumed"]) < row["grant"]["seconds"]
                               for row in grants)
            return common and group_ok

    def renew(self, api, credentials, keys, stamp, policy):
        with self.guard:
            if not self.ready or self.context is None or not self.eligible or stamp < self.stale_retry_at:
                return
            day, group, version = self.context
            current_day = datetime.fromtimestamp(stamp, ZoneInfo(policy["timezone"])).date().isoformat()
            if day != current_day:
                return
            if version != policy["version"]:
                version = policy["version"]
                if group is not None and group not in {r["group_id"] for r in policy["group_budgets"]}:
                    group = None
                self.context = (day, group, version)
            pools = lease_pools(policy, group)
            studying = STUDY_POOL in pools
            has_offline = any(
                r["grant"]["mode"] == "offline" and self.usable(r, stamp, day, pools, version)
                for r in self.data["leases"].values()
            )
            if has_offline:
                return
            blocked = (day, group, version) in self.server_exhausted or (
                not studying and any(key[0] == day and key[2] == version and "common" in exhausted
                                     for key, exhausted in self.server_exhausted.items())
            )
            if blocked and stamp < self.exhausted_retry_at:
                return
            usable_online = [
                r for r in self.data["leases"].values()
                if self.usable(r, stamp, day, pools, version) and r["grant"]["mode"] == "online"
            ]
            balance = sum(r["grant"]["seconds"] - r["consumed"] for r in usable_online)
            if balance > 5:
                return
            usable_ids = frozenset(r["grant"]["id"] for r in usable_online)
            if usable_ids and self.prefetch_capped == (day, version, tuple(pools), usable_ids):
                return
            if not usable_ids:
                self.prefetch_capped = None
            body = self.data.get("request")
            if body is None:
                body = {"operation_id": str(uuid4()), "day": day, "version": version,
                        "group_id": group, "requested_sec": 10}
                self.data["request"] = body
                self.save()
            request_context = (body["day"], body["group_id"], body["version"])
        try:
            env = api("POST", "/quota/leases", body)
        except Exception as exc:
            if isinstance(exc, HTTPError) and exc.status == 409:
                with self.guard:
                    self.data["request"] = None
                    if exc.detail.get("code") == "quota_day_version":
                        # The server holds a newer policy (or another day) than this request named.
                        # That says nothing about the budget, so the funding wait keeps running:
                        # ending it here locked children during rapid policy edits (P8, 21/12/2026).
                        self.policy_stale = True
                        self.stale_retry_at = stamp + STALE_RETRY_SECONDS
                        self.save()
                        return
                    if usable_ids and exc.detail.get("code") in ("quota_exhausted", "reconcile_first"):
                        self.prefetch_capped = (day, version, tuple(pools), usable_ids)
                        self.save()
                        return
                    self.funding_checked.add(request_context)
                    if exc.detail.get("code") == "quota_exhausted":
                        message = exc.detail.get("message_vi", "")
                        names = set(message.split(","))
                        if "common" in message.split():
                            names.add("common")
                        exhausted = frozenset(names.intersection(lease_pools(policy, request_context[1])))
                        if exhausted:
                            self.server_exhausted[request_context] = exhausted
                            self.exhausted_retry_at = stamp + EXHAUSTED_RETRY_SECONDS
                        if ("common" in exhausted and self.context
                                and (self.context[0], self.context[2]) == (request_context[0], request_context[2])):
                            self.remaining = 0
                        elif exhausted and self.context == request_context:
                            self.data["exhausted_group"] = request_context[1]
                    self.save()
                return
            with self.guard:
                self.funding_checked.add(request_context)
            raise
        self.accept(env, credentials, keys)
        with self.guard:
            grant = env["payload"]
            self._clear_available_pools(grant["day"], grant["version"], grant["pools"])
            self.funding_checked.discard(request_context)
            self.prefetch_capped = None
            self.data["request"] = None
            self.data["exhausted_group"] = None
            if self.context and (self.context[0], self.context[2]) == (day, version):
                self._refresh_remaining(day, version)
            self.save()
