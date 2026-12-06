"""Visible console observer for an authorized OGK Windows VM only.

Run in the test Standard User console. Writes only elapsed time and event names.
The observer never calls LockWorkStation, changes policy, or captures input content.
"""

import ctypes
from ctypes import wintypes
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import _ogk_rust  # noqa: E402

SESSION_CHANGE = 0x02B1
SESSION_EVENTS = {7: "wts_lock", 8: "wts_unlock"}
POWER_EVENTS = {4: "power_suspend", 7: "power_resume_suspend", 18: "power_resume_automatic"}


class LastInput(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.UINT), ("dwTime", wintypes.DWORD)]


def idle_ms():
    return _ogk_rust.cli_obs_idle_ms()


class Observer:
    def __init__(self, root, output, session):
        _ogk_rust.cli_obs_init(self, root, output, session)

    def record(self, event, qpc=None, **fields):
        return _ogk_rust.cli_obs_record(self, event, qpc, fields)

    def wndproc(self, hwnd, message, wparam, lparam):
        return _ogk_rust.cli_obs_wndproc(self, hwnd, message, wparam, lparam)

    def poll(self):
        return _ogk_rust.cli_obs_poll(self)

    def start(self):
        return _ogk_rust.cli_obs_start(self)

    def run(self):
        return _ogk_rust.cli_obs_run(self)


def main():
    return _ogk_rust.cli_obs_main(sys.modules.get(__name__) or _ogk_rust.GlobalsView(globals()))


if __name__ == "__main__":
    main()
