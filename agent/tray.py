"""Visible tray and child-facing controls. Runs as the selected standard user."""
from datetime import datetime
import tkinter as tk
from tkinter import messagebox, simpledialog, ttk

import _ogk_rust
import pywintypes
import win32api
import win32con
import win32gui
import win32ts

from .activity_windows import tray_sample
from .ipc import exchange
from .notices import PRIVACY, STARTUP, block_message, friendly_notice
from .protocol import normalize_domain

TITLE = "OpenGuard Kids"
TITLE_FULL = "OpenGuard Kids – Người Bạn Đồng Hành"
CANVAS, SURFACE, INK, MUTED = "#f8f9fc", "#ffffff", "#293042", "#606a7d"
HEADER, LAVENDER, PEACH = "#3c344f", "#eceaf5", "#fff0e5"
REQUEST_STATUS = {"pending": "Đang chờ", "reviewed": "Đã xem xét", "approved": "Đã duyệt", "rejected": "Đã từ chối"}
TRAY_MESSAGE = win32con.WM_USER + 24
NIF_MESSAGE, NIF_ICON, NIF_TIP, NIF_INFO = 1, 2, 4, 16
NIM_ADD, NIM_MODIFY, NIM_DELETE = 0, 1, 2
STATE_TEXT = {
    "waiting_tray": "Đang kết nối với khay hệ thống.",
    "waiting_policy": "Đang tải quy tắc.",
    "active": "Đã nhận quy tắc của phụ huynh.",
    "locked": "Windows đang khóa.",
    "fail_open": "Chưa xác minh được kết nối. Ứng dụng đang tạm ngừng kiểm soát.",
}


def duration(seconds):
    return _ogk_rust.tray_duration(seconds)


def lock_interactive():
    return _ogk_rust.tray_lock_interactive()


class Tray:
    def __init__(self, session, capability):
        _ogk_rust.tray_init(self, session, capability)

    def scrollable(self, parent):
        return _ogk_rust.tray_scrollable(parent)

    def label(self, parent, *, bg=CANVAS, fg=INK, size=11, bold=False, **options):
        return _ogk_rust.tray_label(parent, bg=bg, fg=fg, size=size, bold=bold, options=options)

    def button(self, parent, text, action):
        return _ogk_rust.tray_button(parent, text, action)

    def icon_data(self):
        return _ogk_rust.tray_icon_data(self)

    def install_icon(self):
        return _ogk_rust.tray_install_icon(self)

    def balloon(self, message):
        return _ogk_rust.tray_balloon(self, message)

    def window_proc(self, hwnd, message, wparam, lparam):
        return _ogk_rust.tray_window_proc(self, hwnd, message, wparam, lparam)

    def show(self):
        return _ogk_rust.tray_show(self)

    def enqueue(self, op, **fields):
        return _ogk_rust.tray_enqueue(self, op, fields=fields)

    def pair(self):
        return _ogk_rust.tray_pair(self)

    def privacy(self):
        return _ogk_rust.tray_privacy(self)

    def emergency(self):
        return _ogk_rust.tray_emergency(self)

    def submit(self, kind, domain):
        return _ogk_rust.tray_submit(self, kind, domain)

    def report_domain(self):
        return _ogk_rust.tray_report_domain(self)

    def refresh(self):
        return _ogk_rust.tray_refresh(self)

    def show_tasks(self):
        return _ogk_rust.tray_show_tasks(self)

    def render_tasks(self):
        return _ogk_rust.tray_render_tasks(self)

    def text_window(self, title):
        return _ogk_rust.tray_text_window(self, title)

    def show_data(self):
        return _ogk_rust.tray_show_data(self)

    def render_data(self):
        return _ogk_rust.tray_render_data(self)

    def exchange_job(self, body):
        return _ogk_rust.tray_exchange_job(self, body)

    def ipc_loop(self):
        return _ogk_rust.tray_ipc_loop(self)

    def apply_lock(self, action):
        return _ogk_rust.tray_apply_lock(self, action)

    def render_status(self, reply):
        return _ogk_rust.tray_render_status(self, reply)

    def show_request_updates(self, previous, current):
        return _ogk_rust.tray_show_request_updates(self, previous, current)

    def update(self):
        return _ogk_rust.tray_update(self)

    def run(self):
        return _ogk_rust.tray_run(self)


def start(session, capability):
    return _ogk_rust.tray_start(session, capability)
