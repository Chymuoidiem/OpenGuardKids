"""Windows foreground/idle adapters. No keys, titles, paths or content are logged."""
import ctypes
from concurrent.futures import ThreadPoolExecutor
from ctypes import wintypes
import os
from pathlib import Path
import sys
import time

import psutil
import pywintypes
import win32api
import win32con
import win32gui
import win32process
import win32security
import win32ts
from .browser_study import browser_roots
from .ipc import managed_handle
from .executable import file_identity, hash_file
from .filter_policy import SAFETY_APPS, SHELL_COMPONENT_APPS

_realtime = ctypes.WinDLL("api-ms-win-core-realtime-l1-1-2.dll", winmode=0x00000800)
_unbiased_precise = _realtime.QueryUnbiasedInterruptTimePrecise
_unbiased_precise.argtypes = [ctypes.POINTER(ctypes.c_ulonglong)]
_unbiased_precise.restype = None


def trusted_roots():
    """Locations a Standard User cannot write: Windows and the interpreter hosting the agent."""
    roots = [os.environ.get("SystemRoot", r"C:\Windows"), Path(sys.executable).parent, sys.base_prefix]
    return tuple(dict.fromkeys(Path(root) for root in roots if root))


TRUSTED_OWNERS = frozenset({"S-1-5-18", "S-1-5-32-544",
                            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"})


def image_owner(path):
    descriptor = win32security.GetFileSecurity(str(path), win32security.OWNER_SECURITY_INFORMATION)
    return win32security.ConvertSidToStringSid(descriptor.GetSecurityDescriptorOwner())


def protected_image(path, roots=None, owner=image_owner):
    """True only for an administrator-owned image below Windows or the agent's interpreter."""
    if not any(path.is_relative_to(root) for root in roots or trusted_roots()):
        return False
    try:
        return owner(path) in TRUSTED_OWNERS
    except (OSError, pywintypes.error):
        return False


def system_component_roots():
    """Install locations of Windows shell components outside %SystemRoot%: packaged
    Windows features (Widgets) and the WebView2 runtime. Standard Users cannot write there."""
    roots = []
    for name in ("ProgramW6432", "ProgramFiles"):
        base = os.environ.get(name)
        if base:
            roots.append(("packages", Path(base) / "WindowsApps"))
    for name in ("ProgramFiles(x86)", "ProgramW6432", "ProgramFiles"):
        base = os.environ.get(name)
        if base:
            roots.append(("webview", Path(base) / "Microsoft" / "EdgeWebView"))
    return tuple(dict.fromkeys(roots))


def system_component_image(path, roots=None, owner=image_owner):
    """True for an administrator/TrustedInstaller-owned image of a Microsoft package in
    WindowsApps, or of the Edge WebView2 runtime. Third-party Store packages do not qualify."""
    for kind, root in roots if roots is not None else system_component_roots():
        if not path.is_relative_to(root):
            continue
        if kind == "packages":
            parts = path.relative_to(root).parts
            if not parts or not parts[0].casefold().startswith(("microsoftwindows.", "microsoft.")):
                continue
        try:
            if owner(path) in TRUSTED_OWNERS:
                return True
        except (OSError, pywintypes.error):
            return False
    return False


_query_image = ctypes.WinDLL("kernel32", use_last_error=True).QueryFullProcessImageNameW
_query_image.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
_query_image.restype = wintypes.BOOL


def image_path(handle):
    buffer = ctypes.create_unicode_buffer(32768)
    length = wintypes.DWORD(len(buffer))
    if not _query_image(int(handle), 0, buffer, ctypes.byref(length)):
        raise ctypes.WinError(ctypes.get_last_error())
    return Path(buffer.value)


class LastInput(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.UINT), ("dwTime", wintypes.DWORD)]


_get_tick_count64 = ctypes.windll.kernel32.GetTickCount64
_get_tick_count64.restype = ctypes.c_ulonglong


def elapsed_clock():
    return _get_tick_count64() / 1000


def awake_clock():
    value = ctypes.c_ulonglong()
    _unbiased_precise(ctypes.byref(value))
    return value.value / 10_000_000


def tray_sample():
    value = LastInput(ctypes.sizeof(LastInput), 0)
    if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(value)):
        raise ctypes.WinError()
    hwnd = win32gui.GetForegroundWindow()
    pid = win32process.GetWindowThreadProcessId(hwnd)[1] if hwnd else 0
    now_ms = int(_get_tick_count64()) & 0xFFFFFFFF
    idle_ms = (now_ms - value.dwTime) & 0xFFFFFFFF
    if idle_ms >= 0x80000000:
        idle_ms = 0
    return {"idle_sec": min(idle_ms / 1000, 86400), "pid": pid}


class Identity:
    def __init__(self):
        self.roots = trusted_roots()
        self.cache = {}
        self.protected = {}
        self.browsers = {}
        self.hash_worker = ThreadPoolExecutor(max_workers=1, thread_name_prefix="ogk-identity")
        self.pending = {}

    @staticmethod
    def user_sid(handle):
        with managed_handle(win32security.OpenProcessToken(handle, win32con.TOKEN_QUERY)) as token:
            return win32security.ConvertSidToStringSid(
                win32security.GetTokenInformation(token, win32security.TokenUser)[0])

    def sample(self, value, session, expected_sid=None):
        if not value or value["pid"] <= 0:
            return None
        try:
            pid = value["pid"]
            if (win32ts.WTSGetActiveConsoleSessionId() != session
                    or win32ts.ProcessIdToSessionId(pid) != session):
                return None
            process = psutil.Process(pid)
            created = process.create_time()
            with managed_handle(win32api.OpenProcess(win32con.PROCESS_QUERY_LIMITED_INFORMATION, False, pid)) as handle:
                sid = self.user_sid(handle)
                if expected_sid and sid != expected_sid:
                    return None
                path = image_path(handle)
            if not path.drive or path.drive.startswith("\\\\") or ctypes.windll.kernel32.GetDriveTypeW(path.anchor) != win32con.DRIVE_FIXED:
                return None
            identity = file_identity(path.stat())
            key = (path, identity)
            hashed = self.cache.get(key)
            state = "ready" if hashed else "pending"
            if hashed is None:
                for stale in tuple(self.pending):
                    pending = self.pending[stale]
                    if pending.done():
                        del self.pending[stale]
                        try:
                            digest = pending.result()
                        except OSError:
                            digest = None
                        self.cache[stale] = digest
                if key in self.cache:
                    hashed = self.cache[key]
                    state = "ready" if hashed else "failed"
                elif key not in self.pending and len(self.pending) < 8:
                    self.pending[key] = self.hash_worker.submit(hash_file, path, identity)
                if len(self.cache) > 128:
                    self.cache.pop(next(iter(self.cache)))
            if key not in self.browsers:
                if len(self.browsers) > 128:
                    self.browsers.pop(next(iter(self.browsers)))
                roots = browser_roots(path)
                self.browsers[key] = bool(roots) and protected_image(path, roots)
            return {"app": path.name.casefold(), "sha256": hashed, "hash_state": state,
                    "study_browser": self.browsers[key],
                    "protected": self.is_protected(path, identity),
                    "idle_sec": value["idle_sec"], "pid": pid, "created": created, "sid": sid,
                    "awake_mono": awake_clock(), "image_identity": identity}
        except (OSError, psutil.Error, pywintypes.error):
            return None

    def is_protected(self, path, identity):
        key = (path, identity)
        if key not in self.protected:
            if len(self.protected) > 256:
                self.protected.pop(next(iter(self.protected)))
            self.protected[key] = protected_image(path, self.roots) or (
                path.name.casefold() in SHELL_COMPONENT_APPS and system_component_image(path))
        return self.protected[key]

    def candidates(self, session, sid):
        for pid in psutil.pids():
            if pid > 4:
                sample = self.sample({"pid": pid, "idle_sec": 0}, session, sid)
                if sample:
                    yield sample

    def close(self):
        self.hash_worker.shutdown(wait=False, cancel_futures=True)

    def block_group(self, sample, session):
        """Use the same kernel handle for final validation and termination."""
        if ((sample["app"] in SAFETY_APPS and sample.get("protected", True))
                or session is None or not sample.get("sid")):
            return False
        try:
            if win32ts.WTSGetActiveConsoleSessionId() != session:
                return False
            pid = sample["pid"]
            access = win32con.PROCESS_QUERY_LIMITED_INFORMATION | win32con.PROCESS_TERMINATE
            with managed_handle(win32api.OpenProcess(access, False, pid)) as handle:
                if (win32ts.ProcessIdToSessionId(pid) != session or self.user_sid(handle) != sample["sid"]
                        or psutil.Process(pid).create_time() != sample["created"]):
                    return False
                critical = wintypes.BOOL()
                if not ctypes.windll.kernel32.IsProcessCritical(wintypes.HANDLE(int(handle)), ctypes.byref(critical)):
                    return False
                if critical.value:
                    return False
                path = image_path(handle).resolve(strict=True)
                windows = Path(os.environ["SystemRoot"]).resolve(strict=True)
                if ((path.is_relative_to(windows) and protected_image(path, (windows,)))
                        or path.name.casefold() != sample["app"]
                        or file_identity(path.stat()) != sample["image_identity"]):
                    return False
                if win32ts.WTSGetActiveConsoleSessionId() != session:
                    return False
                win32api.TerminateProcess(handle, 1)
                return True
        except (OSError, psutil.Error, pywintypes.error):
            return False
