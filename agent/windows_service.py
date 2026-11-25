"""SCM entry point. A standard user's tray is launched only in the bound console session."""
from logging.handlers import RotatingFileHandler
import logging
import os
from pathlib import Path
import secrets
import subprocess
import sys
from threading import Event, Thread
from urllib.parse import urlsplit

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

from server.app.json_input import parse_json

from . import ipc
from .browser_study import BrowserStudy, StudySignalServer
from .dns_proxy import DNSListeners, DNSProxy, Resolver, flush_system_cache
from .filter_policy import DomainFilter, load_catalog
from .lab_https import LabHTTPS
from .runtime import Agent, TrayBridge
from .storage import DPAPI, Store
from .transport import Transport
from .activity_windows import Identity, elapsed_clock

LOG = logging.getLogger("ogk.agent")
WTS_LOCK, WTS_UNLOCK = 7, 8


class Console:
    def __init__(self, target_sid, bridge, stop):
        self.sid, self.bridge, self.stop = target_sid, bridge, stop

    def token(self, session):
        if session in (0, 0xFFFFFFFF):
            return None
        try:
            token = win32ts.WTSQueryUserToken(session)
        except pywintypes.error:
            return None
        try:
            if (ipc.token_sid(token) == self.sid
                    and not win32security.GetTokenInformation(token, win32security.TokenElevation)
                    and win32security.GetTokenInformation(token, win32security.TokenElevationType) == 1
                    and not any(win32security.ConvertSidToStringSid(group) == 'S-1-5-32-544'
                                for group, _ in win32security.GetTokenInformation(token, win32security.TokenGroups))):
                return token
        except BaseException:
            token.Close()
            raise
        token.Close()
        return None

    def launch(self, token, session, capability):
        launcher = Path(sys.executable).with_name("pythonw.exe")
        root = Path(__file__).resolve().parents[1]
        command = subprocess.list2cmdline([
            str(launcher), "-I", "-S", str(root / "agent_bootstrap.py"), "tray",
            str(session), capability.hex(),
        ])
        startup = win32process.STARTUPINFO()
        startup.lpDesktop = r"winsta0\default"
        environment = win32profile.CreateEnvironmentBlock(token, False)
        process, thread, pid, _ = win32process.CreateProcessAsUser(
            token, str(launcher), command, None, None, False,
            win32con.CREATE_UNICODE_ENVIRONMENT, environment, str(root), startup)
        thread.Close()
        return process, pid

    def run(self):
        while not self.stop.is_set():
            session = win32ts.WTSGetActiveConsoleSessionId()
            process = None
            try:
                token = self.token(session)
                if token is not None:
                    with ipc.managed_handle(token), ipc.managed_handle(ipc.open_listener(session, self.sid)) as listener:
                        capability = secrets.token_bytes(32)
                        self.bridge.attach(session)
                        process, pid = self.launch(token, session, capability)
                        while (not self.stop.is_set() and win32ts.WTSGetActiveConsoleSessionId() == session
                               and win32event.WaitForSingleObject(process, 0) == win32event.WAIT_TIMEOUT):
                            ipc.serve_once(listener, pid, self.sid, session, capability, self.bridge.receive)
                            self.stop.wait(0.025)
            except (OSError, pywintypes.error, ValueError) as exc:
                LOG.info("Tray session unavailable: %s (%s)", type(exc).__name__, getattr(exc, "winerror", ""))
            finally:
                self.bridge.attach(None)
                if process is not None:
                    # The authenticated tray observes service loss and removes its own icon.
                    process.Close()
            self.stop.wait(1)


class OpenGuardService(win32serviceutil.ServiceFramework):
    _svc_name_ = ipc.NAME
    _svc_display_name_ = "OpenGuard Kids"
    _svc_description_ = "OpenGuard Kids: kết nối quy tắc của phụ huynh và thông báo công khai trong khay hệ thống."

    def __init__(self, args):
        super().__init__(args)
        self.stop = Event()
        self.bridge = TrayBridge()

    def GetAcceptedControls(self):
        return super().GetAcceptedControls() | win32service.SERVICE_ACCEPT_SESSIONCHANGE

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING, waitHint=12000)
        self.stop.set()

    def SvcShutdown(self):
        self.SvcStop()

    def SvcOtherEx(self, control, event_type, data):
        if (control == win32service.SERVICE_CONTROL_SESSIONCHANGE
                and event_type in (WTS_LOCK, WTS_UNLOCK) and isinstance(data, tuple) and data):
            self.bridge.session_change(data[0], event_type == WTS_LOCK)
        return 0

    def SvcDoRun(self):
        with ipc.managed_handle(win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)) as token:
            if ipc.token_sid(token) != ipc.SYSTEM:
                raise PermissionError("OpenGuard Kids requires LocalSystem")
        path = Path(os.environ["ProgramData"]) / "OpenGuardKids"
        handler = RotatingFileHandler(path / "agent.log", maxBytes=256000, backupCount=2, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        LOG.setLevel(logging.INFO)
        LOG.addHandler(handler)
        console = dns = lab = browser = None
        identity = Identity()
        try:
            settings = parse_json((path / "config.json").read_bytes(), max_bytes=8192)
            transport = Transport(settings["origin"], settings["pins"],
                                  path / "ca.pem" if (path / "ca.pem").is_file() else None)
            store = Store(path, DPAPI(), publish_removal_proof=True)
            agent = Agent(store, transport, self.bridge, self.stop,
                          clock=elapsed_clock, activity=identity, sid=settings["sid"])
            store.write_removal_proof(agent.state.get("proof"))
            agent.domain_filter = DomainFilter(load_catalog(), urlsplit(settings["origin"]).hostname)
            try:
                agent.browser_study = BrowserStudy(clock=elapsed_clock)
                browser = StudySignalServer(agent.browser_update)
            except OSError:
                agent.browser_study = None
                LOG.warning("Study browser listener could not start. Browser use will follow the common quota.")
            network = settings.get("dns")
            if network:
                upstream = Resolver(network["upstream"], network.get("port", 53))
                dns = DNSListeners(DNSProxy(upstream, agent.domain_decision,
                                               agent.domain_blocked, agent.domain_queried))
                agent.flush_dns = flush_system_cache
            lab_settings = settings.get("https_lab")
            if lab_settings:
                try:
                    lab = LabHTTPS(lab_settings["domain"], lab_settings["address"],
                                   lab_settings.get("origin_port", 443), path / "lab-leaf.pem",
                                   path / "lab-key.pem", path / "lab-origin-ca.pem",
                                   agent.filter_context, agent.domain_blocked,
                                   port=lab_settings.get("port", 8443))
                except (OSError, ValueError):
                    LOG.error("HTTPS lab listener could not start")
            console = Thread(target=Console(settings["sid"], self.bridge, self.stop).run, daemon=True, name="ogk-tray")
            console.start()
            LOG.info("Service started under LocalSystem.")
            agent.run()
        finally:
            if browser:
                browser.close()
            if lab:
                lab.close()
            if dns:
                dns.close()
            identity.close()
            self.stop.set()
            self.bridge.attach(None)
            if console:
                console.join(2)
            LOG.removeHandler(handler)
            handler.close()


def start():
    import servicemanager

    servicemanager.Initialize()
    servicemanager.PrepareToHostSingle(OpenGuardService)
    servicemanager.StartServiceCtrlDispatcher()
