"""Visible console observer for an authorized OGK Windows VM only.

Run in the test Standard User console. Writes only elapsed time and event names.
The observer never calls LockWorkStation, changes policy, or captures input content.
"""
import argparse
import ctypes
from ctypes import wintypes
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
import time
import tkinter as tk
from uuid import uuid4

import win32api
import win32con
import win32gui
import win32ts

SESSION_CHANGE = 0x02B1
SESSION_EVENTS = {7: "wts_lock", 8: "wts_unlock"}
POWER_EVENTS = {4: "power_suspend", 7: "power_resume_suspend", 18: "power_resume_automatic"}


class LastInput(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.UINT), ("dwTime", wintypes.DWORD)]


def idle_ms():
    sample = LastInput(ctypes.sizeof(LastInput), 0)
    if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(sample)):
        raise ctypes.WinError()
    return (ctypes.windll.kernel32.GetTickCount() - sample.dwTime) & 0xFFFFFFFF


class Observer:
    def __init__(self, root, output, session):
        self.root = root
        self.output = output
        self.session = session
        self.started = None
        self.is_idle = None
        self.window = None
        self.registered = False
        self.previous_sample = None

    def record(self, event, qpc=None, **fields):
        qpc = time.perf_counter_ns() if qpc is None else qpc
        row = {"event": event, "qpc_ns": qpc,
               "utc": datetime.now(timezone.utc).isoformat(), "session": self.session,
               **fields}
        if self.started is not None:
            row["since_start_sec"] = (qpc - self.started) / 1_000_000_000
        self.output.write(json.dumps(row) + "\n")
        self.output.flush()
        return row

    def wndproc(self, hwnd, message, wparam, lparam):
        qpc = time.perf_counter_ns()
        if message == SESSION_CHANGE and lparam == self.session and wparam in SESSION_EVENTS:
            self.record(SESSION_EVENTS[wparam], qpc)
            return 0
        if message == win32con.WM_POWERBROADCAST and wparam in POWER_EVENTS:
            self.record(POWER_EVENTS[wparam], qpc)
            return 1
        return win32gui.DefWindowProc(hwnd, message, wparam, lparam)

    def poll(self):
        win32gui.PumpWaitingMessages()
        stamp = time.perf_counter_ns()
        if self.previous_sample is not None and stamp - self.previous_sample > 1_000_000_000:
            self.record("observer_gap", stamp, gap_sec=(stamp - self.previous_sample) / 1e9)
        self.previous_sample = stamp
        idle = idle_ms()
        is_idle = idle >= 300_000
        if self.is_idle != is_idle:
            self.record("idle_at_least_300s" if is_idle else "idle_below_300s", stamp, idle_ms=idle)
            self.is_idle = is_idle
        self.root.after(25, self.poll)

    def start(self):
        if self.started is None:
            self.started = time.perf_counter_ns()
            self.record("operator_start", self.started)

    def run(self):
        window_class = win32gui.WNDCLASS()
        window_class.hInstance = win32api.GetModuleHandle(None)
        window_class.lpszClassName = "OGKLabObserver" + uuid4().hex
        window_class.lpfnWndProc = self.wndproc
        atom = win32gui.RegisterClass(window_class)
        try:
            self.window = win32gui.CreateWindow(atom, "OGK lab notifications", 0, 0, 0, 0, 0,
                                                0, 0, window_class.hInstance, None)
            win32ts.WTSRegisterSessionNotification(self.window, 0)  # NOTIFY_FOR_THIS_SESSION
            self.registered = True
            self.record("observer_ready", os_build=sys.getwindowsversion().build)
            self.root.title("OpenGuard Kids F1 - VM observer")
            tk.Label(self.root, text="Records lab timestamps and Windows session/power events.").pack(padx=18, pady=12)
            tk.Button(self.root, text="Mark test start", command=self.start).pack(fill="x")
            for event, label in [("operator_warning_seen", "Mark warning seen"),
                                 ("operator_policy_submitted", "Mark policy submission"),
                                 ("operator_end", "Mark test end")]:
                tk.Button(self.root, text=label, command=lambda event=event: self.record(event)).pack(fill="x")
            self.root.after(0, self.poll)
            self.root.mainloop()
        finally:
            if self.registered:
                win32ts.WTSUnRegisterSessionNotification(self.window)
            if self.window is not None:
                win32gui.DestroyWindow(self.window)
            win32gui.UnregisterClass(atom, window_class.hInstance)
            self.record("observer_closed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--authorized-vm", action="store_true", required=True)
    parser.add_argument("--output", type=Path, required=True, help="New JSONL file in the guest lab directory")
    args = parser.parse_args()
    session = win32ts.ProcessIdToSessionId(os.getpid())
    if session == 0 or session != win32ts.WTSGetActiveConsoleSessionId():
        parser.error("Run in the VM's interactive console session, not Session 0 or RDP.")
    with args.output.open("x", encoding="utf-8") as output:
        Observer(tk.Tk(), output, session).run()


if __name__ == "__main__":
    main()
