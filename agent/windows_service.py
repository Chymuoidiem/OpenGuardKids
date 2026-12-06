"""SCM entry point. A standard user's tray is launched only in the bound console session."""
from logging.handlers import RotatingFileHandler
import logging
import os
from pathlib import Path
import subprocess
import sys
from threading import Event, Thread
import time
from urllib.parse import urlsplit

import _ogk_rust
import pywintypes
import win32api
import win32con
import win32event
import win32process
import win32profile
import win32security
import win32service
import win32serviceutil
import win32ts

from . import ipc
from .activity_windows import Identity, elapsed_clock
from .browser_study import BrowserStudy, StudySignalServer
from .dns_proxy import DNSListeners, DNSProxy, Resolver
from .filter_policy import DomainFilter, load_catalog
from .lab_https import LabHTTPS
from .runtime import Agent, TrayBridge
from .storage import DPAPI, Store
from .transport import Transport

LOG = logging.getLogger("ogk.agent")
WTS_LOCK, WTS_UNLOCK = 7, 8
TRAY_START_TIMEOUT = 10


class Console:
    def __init__(self, target_sid, bridge, stop):
        _ogk_rust.ws_console_init(self, target_sid, bridge, stop)

    def token(self, session):
        return _ogk_rust.ws_console_token(self, session)

    def launch(self, token, session, capability):
        return _ogk_rust.ws_console_launch(self, token, session, capability)

    def run(self):
        return _ogk_rust.ws_console_run(self)


def run_network_script(arguments, timeout):
    return _ogk_rust.ws_run_network_script(arguments, timeout)


def restore_lab_network(path):
    return _ogk_rust.ws_restore_lab_network(path)


def auto_dns_settings(settings):
    """Return the validated website-filter intent saved by Set-F2LabNetwork.ps1 -Action Auto, or None."""
    return _ogk_rust.ws_auto_dns_settings(settings)


def auto_dns_arguments(auto):
    return _ogk_rust.ws_auto_dns_arguments(auto)


def enable_auto_dns(auto):
    return _ogk_rust.ws_enable_auto_dns(auto)


class OpenGuardService(win32serviceutil.ServiceFramework):
    _svc_name_ = ipc.NAME
    _svc_display_name_ = "OpenGuard Kids"
    _svc_description_ = "OpenGuard Kids: kết nối quy tắc của phụ huynh và thông báo công khai trong khay hệ thống."

    def __init__(self, args):
        _ogk_rust.ws_service_init(self, args)

    def GetAcceptedControls(self):
        return _ogk_rust.ws_service_accepted_controls(self)

    def SvcStop(self):
        return _ogk_rust.ws_service_svc_stop(self)

    def SvcShutdown(self):
        return _ogk_rust.ws_service_svc_stop(self)

    def SvcOtherEx(self, control, event_type, data):
        return _ogk_rust.ws_service_svc_other_ex(self, control, event_type, data)

    def SvcDoRun(self):
        return _ogk_rust.ws_service_svc_do_run(self)


def start():
    return _ogk_rust.ws_start()
