"""Agent control loop; Windows adapters only supply presence and session events."""
import logging
import time

from websockets.exceptions import WebSocketException

import _ogk_rust

from .browser_study import browser_peer

LOG = logging.getLogger("ogk.agent")
HEARTBEAT_SECONDS = 60
POLL_SECONDS = 2
FRESH_SECONDS = 259200
TRAY_LEASE_SECONDS = 3
WORK_ERRORS = (OSError, ValueError, KeyError, TypeError, WebSocketException)


class TrayBridge:
    """IPC boundary. Only the selected, authenticated process can call this adapter."""

    def __init__(self, clock=time.monotonic):
        _ogk_rust.tb_init(self, clock)

    def attach(self, session):
        return _ogk_rust.tb_attach(self, session)

    def forget_child(self):
        return _ogk_rust.tb_forget_child(self)

    def receive(self, session, body):
        return _ogk_rust.tb_receive(self, session, body)

    def _present(self):
        return _ogk_rust.tb_present(self)

    def presence(self):
        return _ogk_rust.tb_presence(self)

    def session_change(self, session, locked):
        return _ogk_rust.tb_session_change(self, session, locked)

    def changes(self):
        return _ogk_rust.tb_changes(self)

    def publish(self, view):
        return _ogk_rust.tb_publish(self, view)

    def set_quota_view(self, view):
        return _ogk_rust.tb_set_quota_view(self, view)

    def set_action(self, action):
        return _ogk_rust.tb_set_action(self, action)

    def set_quota_action(self, action):
        return _ogk_rust.tb_set_quota_action(self, action)

    def notify_block(self, session, notice):
        return _ogk_rust.tb_notify_block(self, session, notice)

    def activity_sample(self):
        return _ogk_rust.tb_activity_sample(self)

    def _record(self, job_id, message, retryable=False):
        return _ogk_rust.tb_record(self, job_id, message, retryable=retryable)

    def result(self, session, job_id, message, retryable=False):
        return _ogk_rust.tb_result(self, session, job_id, message, retryable=retryable)


class Agent:
    def __init__(
        self,
        store,
        transport,
        bridge,
        stop,
        *,
        clock=time.monotonic,
        activity=None,
        sid=None,
        windows_lock_available=True,
    ):
        _ogk_rust.ag_init(
            self,
            store,
            transport,
            bridge,
            stop,
            clock=clock,
            activity=activity,
            sid=sid,
            windows_lock_available=windows_lock_available,
        )

    @property
    def credentials(self):
        return _ogk_rust.ag_credentials(self)

    def now(self):
        return _ogk_rust.ag_now(self)

    def _save(self, **updates):
        return _ogk_rust.ag_save(self, updates)

    def _set_identity(self):
        return _ogk_rust.ag_set_identity(self)

    def enroll(self, code):
        return _ogk_rust.ag_enroll(self, code)

    def _revoke_local(self, pending=None):
        return _ogk_rust.ag_revoke_local(self, pending=pending)

    def _deletion_control(self):
        return _ogk_rust.ag_deletion_control(self)

    def _refresh(self):
        return _ogk_rust.ag_refresh(self)

    def _api(self, method, path, body=None):
        return _ogk_rust.ag_api(self, method, path, body=body)

    def _binding(self, key_id):
        return _ogk_rust.ag_binding(self, key_id)

    def verify(self, envelope, *, network=False):
        return _ogk_rust.ag_verify(self, envelope, network=network)

    def fetch_policy(self):
        return _ogk_rust.ag_fetch_policy(self)

    def _ack_policy(self):
        return _ogk_rust.ag_ack_policy(self)

    def rotate_policy_key(self):
        return _ogk_rust.ag_rotate_policy_key(self)

    def publish(self):
        return _ogk_rust.ag_publish(self)

    def _controls(self, *, heartbeat):
        return _ogk_rust.ag_controls(self, heartbeat=heartbeat)

    def _command(self, command):
        return _ogk_rust.ag_command(self, command)

    def _record_command(self, command_id, result, **updates):
        return _ogk_rust.ag_record_command(self, command_id, result, updates or None)

    def _lock_confirmed(self, command_id):
        return _ogk_rust.ag_lock_confirmed(self, command_id)

    def _tick_lock(self):
        return _ogk_rust.ag_tick_lock(self)

    def _send_pending(self):
        return _ogk_rust.ag_send_pending(self)

    def refresh_view(self):
        return _ogk_rust.ag_refresh_view(self)

    def process_job(self):
        return _ogk_rust.ag_process_job(self)

    def socket_loop(self):
        return _ogk_rust.ag_socket_loop(self)

    def filter_context(self):
        return _ogk_rust.ag_filter_context(self)

    def browser_update(self, remote, local, host):
        return _ogk_rust.ag_browser_update(self, remote, local, host)

    def domain_decision(self, domain):
        return _ogk_rust.ag_domain_decision(self, domain)

    def website_budget(self, stamp, policy, group, *, study=False):
        return _ogk_rust.ag_website_budget(self, stamp, policy, group, study=study)

    def domain_queried(self, domain):
        return _ogk_rust.ag_domain_queried(self, domain)

    def domain_blocked(self, domain, decision):
        return _ogk_rust.ag_domain_blocked(self, domain, decision)

    def record_block(self, context, kind, subject, decision):
        return _ogk_rust.ag_record_block(self, context, kind, subject, decision)

    def enforce_application(self, sample, context):
        return _ogk_rust.ag_enforce_application(self, sample, context)

    def enforce_app_quota(self, sample, stamp, session, context, reason, *, web_available=False):
        return _ogk_rust.ag_enforce_app_quota(
            self, sample, stamp, session, context, reason, web_available=web_available
        )

    def quota_loop(self):
        return _ogk_rust.ag_quota_loop(self)

    def sync_quota(self):
        return _ogk_rust.ag_sync_quota(self)

    def run(self):
        return _ogk_rust.ag_run(self)
