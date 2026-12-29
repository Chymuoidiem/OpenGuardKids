"""Close the child's open connections to a site as soon as the filter starts blocking it.

The DNS filter only answers new lookups. A browser tab keeps working through its own DNS cache and
already-open keep-alive connections, so a newly blocked site stays usable until the browser is
restarted. The DNS proxy reports which IPv4 addresses it handed out for each allowed domain; once a
domain's decision turns into "block" (parent rule, category change, schedule or quota running out),
TCP connections from the child's session to those addresses are reset for a short window. The
window outlasts the capped DNS answer TTL, so the browser's next lookup gets NXDOMAIN. QUIC
(UDP 443) cannot be reset this way, so it is blocked by a firewall rule while filtering runs and
browsers fall back to TCP.

A second rule stops the child's own programs from asking an outside resolver directly (plain DNS on
port 53, DNS over TLS/QUIC on port 853). It is bound to the child's SID: the agent, Windows services
and other accounts are not affected, and loopback queries to the agent still work (D111).
"""
from collections import OrderedDict
import ctypes
from ctypes import wintypes
import ipaddress
import logging
import os
from pathlib import Path
import re
import socket
import subprocess
from threading import Lock
import time

LOG = logging.getLogger("ogk.agent")
MIB_TCP_STATE_DELETE_TCB = 12
CUT_STATES = frozenset({"ESTABLISHED", "SYN_SENT"})
WEB_PORTS = frozenset({80, 443})
QUIC_RULE = "OpenGuard Kids - QUIC (UDP 443)"
DNS_RULE = "OpenGuard Kids - direct DNS (53, 853)"


class MIB_TCPROW(ctypes.Structure):
    _fields_ = [("dwState", wintypes.DWORD), ("dwLocalAddr", wintypes.DWORD), ("dwLocalPort", wintypes.DWORD),
                ("dwRemoteAddr", wintypes.DWORD), ("dwRemotePort", wintypes.DWORD)]


def tcp_row(local, remote):
    """MIB_TCPROW asking Windows to drop the IPv4 connection local -> remote (addresses and ports
    are stored in network byte order, as GetTcpTable returns them)."""
    def address(ip):
        return int.from_bytes(socket.inet_aton(ip), "little")

    def port(number):
        return socket.htons(number)

    return MIB_TCPROW(MIB_TCP_STATE_DELETE_TCB, address(local[0]), port(local[1]), address(remote[0]), port(remote[1]))


def reset_tcp(local, remote):
    """SetTcpEntry(DELETE_TCB) sends RST to both ends; needs administrator or LocalSystem."""
    result = ctypes.WinDLL("iphlpapi").SetTcpEntry(ctypes.byref(tcp_row(local, remote)))
    if result:
        raise OSError(result, "SetTcpEntry failed")


def tcp_connections():
    import psutil

    return psutil.net_connections(kind="tcp4")


def session_of(pid):
    import win32ts

    return win32ts.ProcessIdToSessionId(pid)


class ConnectionCutter:
    def __init__(self, decide, child_session, *, clock=time.monotonic, connections=tcp_connections,
                 reset=reset_tcp, session_of=session_of, window=90, retention=900, capacity=1024):
        self.decide, self.child_session, self.clock = decide, child_session, clock
        self.connections, self.reset, self.session_of = connections, reset, session_of
        self.window, self.retention, self.capacity = window, retention, capacity
        self.guard = Lock()
        self.seen = OrderedDict()   # domain -> (addresses, last answered)
        self.blocked = set()        # domains whose current decision is "block"
        self.targets = {}           # address -> cut until
        self.next_tick = 0

    def resolved(self, domain, addresses):
        """DNS proxy thread: remember the IPv4 addresses just handed out for an allowed domain."""
        valid = set()
        for value in addresses:
            try:
                address = ipaddress.ip_address(value)
            except ValueError:
                continue
            if address.version == 4 and address.is_global:
                valid.add(str(address))
        if not valid:
            return
        with self.guard:
            previous = self.seen.pop(domain, (frozenset(), 0))[0]
            self.seen[domain] = (frozenset(previous | valid), self.clock())
            while len(self.seen) > self.capacity:
                self.seen.popitem(last=False)

    def tick(self):
        """Agent loop: re-check remembered domains and reset connections to newly blocked ones.
        Returns how many connections were reset."""
        now = self.clock()
        if now < self.next_tick:
            return 0
        self.next_tick = now + 1
        with self.guard:
            for domain in [name for name, (_, stamp) in self.seen.items() if now - stamp > self.retention]:
                del self.seen[domain]
            remembered = list(self.seen.items())
        blocked = set()
        for domain, (addresses, _) in remembered:
            decision = self.decide(domain)
            if decision is not None and decision.action == "block":
                blocked.add(domain)
                if domain not in self.blocked:
                    for address in addresses:
                        self.targets[address] = now + self.window
                    LOG.info("Closing open connections to a newly blocked site.")
        self.blocked = blocked
        self.targets = {address: until for address, until in self.targets.items() if until > now}
        session = self.child_session()
        if not self.targets or session is None:
            return 0
        closed = 0
        for connection in self.connections():
            remote = connection.raddr
            if (not remote or remote[0] not in self.targets or remote[1] not in WEB_PORTS
                    or connection.status not in CUT_STATES or not connection.pid):
                continue
            try:
                if self.session_of(connection.pid) != session:
                    continue  # Only the child's own programs, never the admin's or system services.
                self.reset(tuple(connection.laddr), tuple(remote))
                closed += 1
            except OSError:
                continue  # The connection or process went away meanwhile.
        return closed


def _netsh(*arguments, check):
    netsh = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "netsh.exe"
    return subprocess.run([str(netsh), "advfirewall", "firewall", *arguments], check=check, timeout=20,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


def block_quic(run=_netsh):
    """Outbound UDP 443 is blocked while filtering runs; browsers then use TCP, which can be reset."""
    run("delete", "rule", f"name={QUIC_RULE}", check=False)
    run("add", "rule", f"name={QUIC_RULE}", "dir=out", "action=block", "protocol=UDP", "remoteport=443",
        "profile=any", "enable=yes", check=True)


def allow_quic(run=_netsh):
    run("delete", "rule", f"name={QUIC_RULE}", check=False)


def _powershell(command):
    exe = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    return subprocess.run([str(exe), "-NoProfile", "-NonInteractive", "-Command", command], check=True, timeout=40,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


def block_direct_dns(sid, run=_netsh, powershell=_powershell):
    """netsh cannot bind a rule to a user, so New-NetFirewallRule adds one rule per protocol."""
    if not re.fullmatch(r"S-1-5-21(-\d{1,10}){4}", sid):
        raise ValueError("Unexpected child SID")
    allow_direct_dns(run)
    powershell("$ErrorActionPreference='Stop'; foreach ($protocol in 'UDP','TCP') { "
               f"New-NetFirewallRule -DisplayName '{DNS_RULE}' -Direction Outbound -Action Block "
               f"-Protocol $protocol -RemotePort 53,853 -Profile Any -LocalUser 'D:(A;;CC;;;{sid})' | Out-Null }}")


def allow_direct_dns(run=_netsh):
    run("delete", "rule", f"name={DNS_RULE}", check=False)
