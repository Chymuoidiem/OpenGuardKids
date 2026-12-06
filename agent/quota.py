"""Durable escrow wallet and monotonic foreground counter; never mints quota locally."""
import _ogk_rust

from .protocol import AGENT_APP_NAME

EXHAUSTED_RETRY_SECONDS = 5


class Counter:
    def __init__(self, store):
        _ogk_rust.cnt_init(self, store)

    def recover_segment(self):
        return _ogk_rust.cnt_recover_segment(self)

    def save(self):
        return _ogk_rust.cnt_save(self)

    def alert(self, code, stamp):
        return _ogk_rust.cnt_alert(self, code, stamp)

    def accept(self, envelope, credentials, keys):
        return _ogk_rust.cnt_accept(self, envelope, credentials, keys)

    def seal(self, row):
        return _ogk_rust.cnt_seal(self, row)

    def event(self, policy, stamp, kind, subject=AGENT_APP_NAME, duration=0):
        return _ogk_rust.cnt_event(self, policy, stamp, kind, subject=subject, duration=duration)

    def common_used(self, stamp, timezone):
        return _ogk_rust.cnt_common_used(self, stamp, timezone)

    def end_segment(self):
        return _ogk_rust.cnt_end_segment(self)

    def reset_funding_wait(self, *, seal_common_online=False, day=None, keep_credit=False):
        return _ogk_rust.cnt_reset_funding_wait(
            self, seal_common_online=seal_common_online, day=day, keep_credit=keep_credit
        )

    def _has_usable_common(self, stamp, day, version):
        return _ogk_rust.cnt_has_usable_common(self, stamp, day, version)

    def _refresh_remaining(self, day, version):
        return _ogk_rust.cnt_refresh_remaining(self, day, version)

    def _clear_available_pools(self, day, version, pools):
        return _ogk_rust.cnt_clear_available_pools(self, day, version, pools)

    def sync_server_remaining(self, day, version, server_remaining, local_at_fetch=0, *, available_sec=0):
        return _ogk_rust.cnt_sync_server_remaining(
            self, day, version, server_remaining, local_at_fetch, available_sec=available_sec
        )

    def seal_active_online(self):
        return _ogk_rust.cnt_seal_active_online(self)

    def usable(self, row, stamp, day, pools, version):
        return _ogk_rust.cnt_usable(row, stamp, day, pools, version)

    def step(
        self,
        *,
        mono,
        stamp,
        policy,
        credentials,
        sample,
        locked=False,
        pause_until=0,
        override_until=0,
        wall=None,
        online=True,
    ):
        return _ogk_rust.cnt_step(
            self,
            mono=mono,
            stamp=stamp,
            policy=policy,
            credentials=credentials,
            sample=sample,
            locked=locked,
            pause_until=pause_until,
            override_until=override_until,
            wall=wall,
            online=online,
        )

    def reconcile(self, api, credentials, keys, stamp, policy):
        return _ogk_rust.cnt_reconcile(self, api, credentials, keys, stamp, policy)

    def website_budget(self, stamp, policy, group, *, study=False):
        return _ogk_rust.cnt_website_budget(self, stamp, policy, group, study=study)

    def renew(self, api, credentials, keys, stamp, policy):
        return _ogk_rust.cnt_renew(self, api, credentials, keys, stamp, policy)
