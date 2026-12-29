"""SCM entry point. A standard user's tray is launched only in the bound console session."""
from collections import deque
import ctypes
from ctypes import wintypes
from logging.handlers import RotatingFileHandler
import ipaddress
import logging
import os
from pathlib import Path
import secrets
import subprocess
import sys
from threading import Event, Thread
import time
from urllib.parse import urlsplit

import psutil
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
from .ipc import TRAY_START_TIMEOUT
from .browser_study import BrowserStudy, StudySignalServer
from .connection_cutter import ConnectionCutter, allow_direct_dns, allow_quic, block_direct_dns, block_quic
from .dns_proxy import DNSListeners, DNSProxy, Resolver, flush_system_cache
from .filter_policy import DomainFilter, load_catalog
from .lab_https import LabHTTPS
from .runtime import Agent, TrayBridge
from .storage import DPAPI, Store
from .transport import Transport
from .activity_windows import Identity, elapsed_clock

LOG = logging.getLogger("ogk.agent")
WTS_LOCK, WTS_UNLOCK = 7, 8
# A Tray that stops answering (for example while Windows switches Wi-Fi) is replaced at most
# this many times per window; after that the service stops as NT1 requires (D75).
TRAY_RESTART_LIMIT = 5
TRAY_RESTART_WINDOW = 600
DNS_RETRY_SECONDS = (5, 15, 60)  # wait after the 1st, 2nd and every later failed attempt (D110)
DNS_SCRIPT_TIMEOUT = 40
WTS_SESSION_INFO_EX = 25
WTS_SESSIONSTATE_LOCK, WTS_SESSIONSTATE_UNLOCK = 0, 1


class _WTSInfoExLevel1(ctypes.Structure):
    _fields_ = [("SessionId", wintypes.ULONG), ("SessionState", ctypes.c_int), ("SessionFlags", wintypes.LONG),
                ("WinStationName", wintypes.WCHAR * 33), ("UserName", wintypes.WCHAR * 21),
                ("DomainName", wintypes.WCHAR * 18), ("LogonTime", wintypes.LARGE_INTEGER),
                ("ConnectTime", wintypes.LARGE_INTEGER), ("DisconnectTime", wintypes.LARGE_INTEGER),
                ("LastInputTime", wintypes.LARGE_INTEGER), ("CurrentTime", wintypes.LARGE_INTEGER),
                ("IncomingBytes", wintypes.DWORD), ("OutgoingBytes", wintypes.DWORD),
                ("IncomingFrames", wintypes.DWORD), ("OutgoingFrames", wintypes.DWORD),
                ("IncomingCompressedBytes", wintypes.DWORD), ("OutgoingCompressedBytes", wintypes.DWORD)]


class _WTSInfoEx(ctypes.Structure):
    _fields_ = [("Level", wintypes.DWORD), ("Data", _WTSInfoExLevel1)]  # WTSINFOEXW, level 1


def session_locked(session):
    """Whether Windows reports the session's desktop as locked: True/False, or None if unknown.

    Lock/unlock notifications only report changes, so this is read once when the Tray attaches
    (for example after the service restarted while the child's screen was locked)."""
    wtsapi = ctypes.WinDLL("wtsapi32")
    query = wtsapi.WTSQuerySessionInformationW
    query.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_int,
                      ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.DWORD)]
    query.restype = wintypes.BOOL
    wtsapi.WTSFreeMemory.argtypes = [ctypes.c_void_p]
    buffer, size = ctypes.c_void_p(), wintypes.DWORD()
    if not query(None, session, WTS_SESSION_INFO_EX, ctypes.byref(buffer), ctypes.byref(size)):
        return None
    try:
        if not buffer.value or size.value < ctypes.sizeof(_WTSInfoEx):
            return None
        info = ctypes.cast(buffer, ctypes.POINTER(_WTSInfoEx)).contents
        if info.Level != 1 or info.Data.SessionId != session:
            return None
        return {WTS_SESSIONSTATE_LOCK: True, WTS_SESSIONSTATE_UNLOCK: False}.get(info.Data.SessionFlags)
    finally:
        wtsapi.WTSFreeMemory(buffer)


class Console:
    def __init__(self, target_sid, bridge, stop):
        self.sid, self.bridge, self.stop = target_sid, bridge, stop
        self.ready = Event()
        self.unavailable = Event()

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

    def watch(self, listener, process, pid, session, capability):
        """Serve one Tray process. Returns stopped, session, lost or failed.

        Monitoring follows the bridge lease, so it pauses as soon as pulses stop; the
        outcome only decides whether a new Tray may be shown (NT1, D75).
        """
        deadline = time.monotonic() + TRAY_START_TIMEOUT
        confirmed = False
        while not self.stop.is_set():
            if win32ts.WTSGetActiveConsoleSessionId() != session:
                return "session"
            exited = win32event.WaitForSingleObject(process, 0) != win32event.WAIT_TIMEOUT
            present, _, _ = self.bridge.presence()
            if present and not exited:
                confirmed = True
                self.ready.set()
            elif confirmed:
                return "lost"
            elif exited or time.monotonic() >= deadline:
                return "failed"
            ipc.serve_once(listener, pid, self.sid, session, capability, self.bridge.receive)
            self.stop.wait(0.025)
        return "stopped"

    def run(self):
        restarts = deque()
        try:
            while not self.stop.is_set():
                session = win32ts.WTSGetActiveConsoleSessionId()
                token = self.token(session)
                if token is None:
                    self.stop.wait(1)
                    continue
                with ipc.managed_handle(token), ipc.managed_handle(ipc.open_listener(session, self.sid)) as listener:
                    capability = secrets.token_bytes(32)
                    self.bridge.attach(session)
                    try:
                        self.bridge.initial_lock(session, session_locked(session))
                    except OSError:
                        LOG.warning("Windows lock state unavailable; assuming the session is unlocked.")
                    process, pid = self.launch(token, session, capability)
                    try:
                        outcome = self.watch(listener, process, pid, session, capability)
                        if outcome == "lost" and win32event.WaitForSingleObject(process, 0) == win32event.WAIT_TIMEOUT:
                            win32process.TerminateProcess(process, 1)
                    finally:
                        process.Close()
                self.bridge.attach(None)
                if outcome in ("stopped", "failed"):
                    return
                if outcome == "session":
                    LOG.info("Console session changed; waiting for the child to return.")
                    continue
                now = time.monotonic()
                while restarts and now - restarts[0] > TRAY_RESTART_WINDOW:
                    restarts.popleft()
                if len(restarts) >= TRAY_RESTART_LIMIT:
                    LOG.warning("The tray stopped responding %d times in %d minutes.",
                                len(restarts) + 1, TRAY_RESTART_WINDOW // 60)
                    return
                restarts.append(now)
                LOG.warning("The tray stopped responding; monitoring paused while it restarts.")
        except Exception as exc:
            LOG.error("Tray session unavailable: %s (%s)", type(exc).__name__, getattr(exc, "winerror", ""))
        finally:
            self.bridge.attach(None)
            if not self.stop.is_set():
                LOG.warning("Stopping the service because the tray is unavailable.")
                self.unavailable.set()
                self.stop.set()


def run_network_script(arguments, timeout):
    powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    script = Path(__file__).resolve().parents[1] / "scripts/Set-F2LabNetwork.ps1"
    subprocess.run([str(powershell), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                    "-File", str(script), *arguments],
                   check=True, timeout=timeout, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


def restore_lab_network(path):
    if not (path / "f2-network-backup.json").is_file():
        return
    try:
        run_network_script(["-Action", "Restore", "-Apply", "-SkipRestart"], 25)
    except (OSError, subprocess.SubprocessError) as exc:
        LOG.error("Could not restore lab DNS: %s", type(exc).__name__)


def auto_dns_settings(settings):
    """Return the validated website-filter intent saved by Set-F2LabNetwork.ps1 -Action Auto, or None."""
    auto = settings.get("dns_auto")
    if not isinstance(auto, dict):
        return None
    interface = auto.get("interface")
    port = auto.get("port", 53)
    try:
        upstream = ipaddress.ip_address(auto.get("upstream", ""))
    except ValueError:
        return None
    if (not isinstance(interface, str) or not interface.strip() or len(interface) > 256
            or not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535
            or upstream.is_unspecified or (upstream.is_loopback and port == 53)):
        return None
    return {
        "interface": interface, "upstream": str(upstream), "port": port,
        "manage_browser_dns": auto.get("manage_browser_dns") is True,
        "allow_additional_adapters": auto.get("allow_additional_adapters") is True,
    }


def auto_dns_arguments(auto):
    arguments = ["-Action", "Enable", "-InterfaceAlias", auto["interface"], "-Upstream", auto["upstream"],
                 "-UpstreamPort", str(auto["port"]), "-Apply", "-SkipRestart"]
    if auto["manage_browser_dns"]:
        arguments.append("-ManageBrowserDns")
    if auto["allow_additional_adapters"]:
        arguments.append("-AllowAdditionalAdapters")
    return arguments


def enable_auto_dns(auto):
    try:
        run_network_script(auto_dns_arguments(auto), DNS_SCRIPT_TIMEOUT)
    except (OSError, subprocess.SubprocessError) as exc:
        LOG.error("Could not point %s DNS at the agent: %s", auto["interface"], type(exc).__name__)
        return False
    LOG.info("Website filtering active on %s.", auto["interface"])
    return True


def adapter_up(name):
    stats = psutil.net_if_stats().get(name)
    return stats is not None and stats.isup


def keep_auto_dns(auto, stop):
    """Turn the website filter on as soon as the adapter has a network, also after an offline boot.

    One attempt at service start left filtering off until the next restart when the computer
    started without network: a child only had to unplug the cable and restart (D110)."""
    failures = 0
    waiting = False
    while not stop.is_set():
        if not adapter_up(auto["interface"]):
            if not waiting:
                LOG.info("%s has no network; website filtering starts when it returns.", auto["interface"])
            waiting = True
            stop.wait(1)
            continue
        waiting = False
        if enable_auto_dns(auto):
            return
        stop.wait(DNS_RETRY_SECONDS[min(failures, len(DNS_RETRY_SECONDS) - 1)])
        failures += 1


def guard_direct_dns(sid):
    try:
        block_direct_dns(sid)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        LOG.warning("Direct DNS (ports 53, 853) could not be blocked: %s", type(exc).__name__)


def start_filtering(auto, sid, stop):
    """Slow network setup, in its own thread so that quota and lock enforcement start at once.

    The firewall rule is created alongside: doing it first left the adapter on the upstream
    resolver about 2 s longer after a service restart (measured in the VM)."""
    firewall = Thread(target=guard_direct_dns, args=(sid,), daemon=True, name="ogk-firewall")
    firewall.start()
    if auto:
        keep_auto_dns(auto, stop)
    firewall.join()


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
        console = console_thread = dns_thread = dns = lab = browser = identity = auto_dns = None
        quic_blocked = False
        try:
            settings = parse_json((path / "config.json").read_bytes(), max_bytes=8192)
            auto_dns = auto_dns_settings(settings)
            if auto_dns and (path / "f2-network-backup.json").is_file():
                restore_lab_network(path)
                settings = parse_json((path / "config.json").read_bytes(), max_bytes=8192)
            console = Console(settings["sid"], self.bridge, self.stop)
            console_thread = Thread(target=console.run, daemon=True, name="ogk-tray")
            console_thread.start()
            while not self.stop.is_set() and not console.ready.wait(0.25):
                pass
            if self.stop.is_set():
                return
            identity = Identity()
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
            network = settings.get("dns") or auto_dns
            if network:
                upstream = Resolver(network["upstream"], network.get("port", 53))
                cutter = ConnectionCutter(agent.domain_decision, agent.child_session)
                try:
                    dns = DNSListeners(DNSProxy(upstream, agent.domain_decision,
                                                   agent.domain_blocked, agent.domain_queried,
                                                   cutter.resolved))
                except OSError:
                    if not auto_dns:
                        raise
                    LOG.error("DNS listener could not start on 127.0.0.1:53; website filtering is off.")
                if dns:
                    agent.flush_dns = flush_system_cache
                    agent.connection_cutter = cutter
                    agent.web_filter_active = True
                    try:
                        block_quic()
                        quic_blocked = True
                    except (OSError, subprocess.SubprocessError) as exc:
                        LOG.warning("QUIC could not be blocked; HTTP/3 tabs may stay open after a block: %s",
                                    type(exc).__name__)
            if dns:
                dns_thread = Thread(target=start_filtering, args=(auto_dns, settings["sid"], self.stop),
                                    daemon=True, name="ogk-dns")
                dns_thread.start()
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
            LOG.info("Service started under LocalSystem.")
            agent.run()
        finally:
            self.stop.set()
            self.bridge.attach(None)
            if dns_thread and dns_thread.is_alive():
                # Never restore DNS while the enable script may still be changing it.
                self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING, waitHint=60000)
                dns_thread.join(DNS_SCRIPT_TIMEOUT + 5)
            if (console and console.unavailable.is_set()) or auto_dns:
                self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING, waitHint=30000)
                restore_lab_network(path)
            if dns_thread:
                try:
                    allow_direct_dns()
                except (OSError, subprocess.SubprocessError) as exc:
                    LOG.error("Could not remove the direct DNS firewall rule: %s", type(exc).__name__)
            if quic_blocked:
                try:
                    allow_quic()
                except (OSError, subprocess.SubprocessError) as exc:
                    LOG.error("Could not remove the QUIC firewall rule: %s", type(exc).__name__)
            if browser:
                browser.close()
            if lab:
                lab.close()
            if dns:
                dns.close()
            if identity:
                identity.close()
            if console_thread:
                console_thread.join(2)
            LOG.removeHandler(handler)
            handler.close()


def start():
    import servicemanager

    servicemanager.Initialize()
    servicemanager.PrepareToHostSingle(OpenGuardService)
    servicemanager.StartServiceCtrlDispatcher()
