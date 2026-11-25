"""Durable escrow wallet and monotonic foreground counter; never mints quota locally."""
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
from .transport import HTTPError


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
        self.ready = False  # reboot always needs authenticated reconciliation first
        self.funding_checked = set()
        # Sealing an unspent online grant (lock, idle, app-group switch) must not read as an
        # exhausted wallet: wait (bounded) for a fresh grant to become usable before locking.
        # None = not armed; 0 = armed, deadline starts when the empty wallet is first seen.
        self.reseal_wait = None
        self.credentials = None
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
        if not self.data["alerts"] or self.data["alerts"][-1]["code"] != code:
            self.data["alerts"] = (self.data["alerts"] + [{"code": code, "ts": int(stamp), "operation_id": str(uuid4()), "synced": False}])[-32:]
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
                self.save()  # commit before a single second can be consumed

    def seal_unspent(self, row, stamp):
        p = row["grant"]
        if (not row["sealed"] and p["mode"] == "online" and row["consumed"] < p["seconds"]
                and (stamp is None or stamp < p["expires_at"])):
            self.reseal_wait = 0
        self.seal(row)

    def seal(self, row):
        if not row["sealed"]:
            row["sealed"] = True
            self.save()

    def event(self, policy, stamp, kind, subject="OpenGuardKids", duration=0):
        if not self.store.add_event({"ts": int(stamp), "device_id": self.credentials["device_id"],
            "child_id": self.credentials["child_id"], "policy_id": policy["policy_id"],
            "type": kind, "subject": subject, "duration_sec": duration}):
            raise OSError("Activity queue is full; stop transparently")

    def end_segment(self):
        if self.segment:
            policy, stamp, app, seconds = self.segment
            whole = int(seconds + self.fraction + 1e-7)
            self.fraction = seconds + self.fraction - whole
            self.event(policy, stamp, "app_stop", app, whole)
            self.segment = None
            if "open_segment" in self.data:
                self.save()

    def usable(self, row, stamp, day, pools, version):
        p = row["grant"]
        return (not row["sealed"] and p["day"] == day and p["version"] == version
                and p["valid_from"] <= stamp < p["expires_at"] and p["pools"] == pools
                and row["consumed"] < p["seconds"])

    def step(self, *, mono, stamp, policy, credentials, sample, locked=False, pause_until=0,
             override_until=0, wall=None):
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
            if delta < 0 or delta > 2:
                self.ready = False
                self.alert("elapsed_gap", stamp or 0)
            valid = (stamp is not None and policy is not None and credentials is not None and sample is not None and self.ready)
            if valid and wall is not None and abs(wall-stamp) > 120:
                self.alert("clock_tamper", stamp)
            if not valid:
                self.end_segment()
                for row in self.data["leases"].values():
                    if row["grant"]["mode"] == "online":
                        self.seal_unspent(row, stamp)
                self.active, self.reason, self.context = False, None, None
                self.studying = False
                return {"reason": None, "notices": [], "time_uncertain": not self.ready}
            local = datetime.fromtimestamp(stamp, ZoneInfo(policy["timezone"]))
            day = local.date().isoformat()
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
            slot = local.hour * 2 + local.minute // 30
            paused = stamp < max(pause_until, override_until)
            scheduled = policy["schedule"]["days"][local.weekday()][slot]
            study_closed = scheduled and studying and not study_slot_open(policy, local.weekday(), slot)
            current_active = not locked and not paused and scheduled and not study_closed and sample["idle_sec"] < 300
            observed = min(max(0, delta), awake_elapsed) if self.active else 0
            if sample["idle_sec"] >= 300:
                observed = min(observed, max(0, 300-(sample["idle_sec"]-delta)))
            if locked or paused:
                observed = 0
            elapsed = observed if self.studying else min(observed, self.credit)
            if self.active and self.context and self.context[1]:
                elapsed = min(elapsed, self.group_credit.get(self.context[1], 0))
            # A scheduler wake-up can straddle a paid quantum. Carry its tail
            # into the next *already reserved* quantum instead of discarding a
            # few milliseconds every second. Never carry across day/policy or
            # bill a fail-open interval, and never exceed an existing grant.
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
            if self.context and (self.context[0], self.context[2]) != (day, policy["version"]):
                # Online grants are bound to one day and policy version (the server even ends
                # them at midnight), so a new day or parent edit leaves an empty wallet until the
                # next lease request settles: wait for it (bounded) instead of locking at once.
                if any(r["grant"]["mode"] == "online" for r in self.data["leases"].values()):
                    self.reseal_wait = 0
                self.credit = 0
                self.credit_key = None
                self.remaining = None
                self.group_credit.clear()
                self.group_keys.clear()
            self.context = context
            self.studying = studying
            for row in self.data["leases"].values():
                p = row["grant"]
                if not row["sealed"] and (p["expires_at"] <= stamp or p["version"] != policy["version"] or
                    (p["mode"] == "online" and not studying and p["pools"] != pools and STUDY_POOL not in p["pools"])):
                    # A new policy version (any parent edit, e.g. a website rule) retires the
                    # unspent grant too; wait for a grant under the new version instead of locking.
                    self.seal_unspent(row, stamp)
            paid = self.data["leases"].get(self.credit_key)
            if paid and (paid["grant"]["expires_at"] <= stamp or paid["grant"]["version"] != policy["version"]):
                self.credit = 0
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
                if need_group and not group_rows and (candidates or not need_common or self.data.get("exhausted_group") == group):
                    reason = "group"
                elif need_common and not candidates:
                    reason = "quota"
                if reason is None:
                    if need_common:
                        row = candidates[0]
                        self.reseal_wait = None  # a fresh grant is being spent again
                        row["consumed"] += 1
                        self.data["daily_consumed"][day] = self.data["daily_consumed"].get(day, 0)+1
                        self.credit_key = row["grant"]["id"]
                        self.credit = 1.0
                    if need_group:
                        row = group_rows[0]
                        if studying:
                            row["consumed"] += 1
                            self.funding_checked.add(context)
                        else:
                            row["group_consumed"] = row.get("group_consumed", row["consumed"]) + 1
                        self.group_keys[group] = row["grant"]["id"]
                        self.group_credit[group] = 1.0
                    if need_common or need_group:
                        self.save()  # both debits committed before permitting the quantum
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
                # Display the latest server total adjusted for this lease's local use.
                row = self.data["leases"].get(self.credit_key)
                if row:
                    p = row["grant"]
                    total = p["remaining"]["common"]
                    unreported = max(0, self.data["daily_consumed"].get(day, 0)-p.get("device_consumed", 0))
                    self.remaining = None if total is None else max(0, total-unreported+self.credit)
                if row and not studying:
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
            waiting_budget = (reason in ("quota", "group") and context not in self.funding_checked
                              and (studying or not self.data["leases"]))
            if studying and waiting_budget:
                if self.study_wait[0] != context:
                    self.study_wait = (context, mono + 3)
                waiting_budget = mono < self.study_wait[1]
                if not waiting_budget:
                    self.funding_checked.add(context)
            # During initial enrollment, allow the first lease request to finish
            # before declaring an empty wallet exhausted. No retroactive usage.
            if reason in ("quota", "group") and current_active and self.reseal_wait is not None and not waiting_budget:
                if not self.reseal_wait:
                    self.reseal_wait = mono + 6
                waiting_budget = mono < self.reseal_wait
                if not waiting_budget:
                    self.reseal_wait = None
            if waiting_budget:
                reason = None
            self.active = current_active and reason is None and not waiting_budget
            self.reason = reason
            if not self.active:
                self.end_segment()
                if not current_active:
                    for row in self.data["leases"].values():
                        if row["grant"]["mode"] == "online" and STUDY_POOL not in row["grant"]["pools"]:
                            self.seal_unspent(row, stamp)
            return {"reason": reason, "notices": notices, "remaining": self.remaining,
                    "group": group, "time_uncertain": False,
                    "waiting_budget": waiting_budget,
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
                    # Lost/corrupt wallet must never recover spendable money from a
                    # possibly stale server receipt. Conservatively settle all of it.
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
            if not self.ready or self.context is None:
                return
            day, group, version = self.context
            if version != policy["version"]:
                return
            pools = lease_pools(policy, group)
            balance = sum(r["grant"]["seconds"]-r["consumed"] for r in self.data["leases"].values()
                          if self.usable(r, stamp, day, pools, version) and r["grant"]["mode"] == "online")
            if balance > 5:
                return
            body = self.data.get("request")
            if body is None:
                body = {"operation_id": str(uuid4()), "day": day, "version": version,
                        "group_id": group, "requested_sec": 10}
                self.data["request"] = body
                self.save()
        try:
            env = api("POST", "/quota/leases", body)
        except Exception as exc:
            from .transport import HTTPError
            if isinstance(exc, HTTPError) and exc.status == 409:
                with self.guard:
                    self.funding_checked.add((day, group, version))
                    self.reseal_wait = None  # the server confirmed there is nothing left to grant
                    self.data["request"] = None
                    # Only a server-confirmed group exhaustion can block an app.
                    if (exc.detail.get("code") == "quota_exhausted" and
                            "common" not in exc.detail.get("message_vi", "") and
                            ("group:" in exc.detail.get("message_vi", "") or
                             exc.detail.get("message_vi") == STUDY_POOL)):
                        self.data["exhausted_group"] = group
                    self.save()
                return
            with self.guard:
                self.funding_checked.add((day, group, version))
            raise
        self.accept(env, credentials, keys)
        with self.guard:
            self.funding_checked.add((day, group, version))
            self.data["request"] = None
            self.data["exhausted_group"] = None
            self.save()
