"""Visible tray and child-facing controls. Runs as the selected standard user."""
from datetime import datetime
import ctypes
import os
from pathlib import Path
import subprocess
from queue import Empty, Full, Queue
from threading import Event, Thread
import time
import tkinter as tk
from tkinter import messagebox, simpledialog, ttk
from uuid import uuid4
from zoneinfo import ZoneInfo

import pywintypes
import win32api
import win32con
import win32gui
import win32ts

from .ipc import TRAY_START_TIMEOUT, exchange
from .notices import PRIVACY, STARTUP, block_message, friendly_notice
from .protocol import normalize_domain
from .activity_windows import tray_sample

TITLE = "OpenGuard Kids"
TITLE_FULL = "OpenGuard Kids – Người Bạn Đồng Hành"
CANVAS, SURFACE, INK, MUTED = "#f8f9fc", "#ffffff", "#293042", "#606a7d"
HEADER, LAVENDER, PEACH = "#3c344f", "#eceaf5", "#fff0e5"
REQUEST_STATUS = {"pending": "Đang chờ", "reviewed": "Đã xem xét", "approved": "Đã duyệt", "rejected": "Đã từ chối"}
TRAY_MESSAGE = win32con.WM_USER + 24
NIF_MESSAGE, NIF_ICON, NIF_TIP, NIF_INFO = 1, 2, 4, 16
NIM_ADD, NIM_MODIFY, NIM_DELETE = 0, 1, 2
EXTENSION_DIR = Path(__file__).resolve().parent / "study_extension"
EXTENSION_PAGE = "edge://extensions"
STATE_TEXT = {
    "waiting_tray": "Đang kết nối với khay hệ thống.",
    "waiting_policy": "Đang tải quy tắc.",
    "active": "Đã nhận quy tắc của phụ huynh.",
    "locked": "Windows đang khóa.",
    "fail_open": "Chưa xác minh được kết nối. Ứng dụng đang tạm ngừng kiểm soát.",
}


def duration(seconds):
    hours, rest = divmod(max(0, int(seconds)), 3600)
    minutes, remainder = divmod(rest, 60)
    parts = [f"{value} {unit}" for value, unit in ((hours, "giờ"), (minutes, "phút"), (remainder, "giây")) if value]
    return " ".join(parts) or "0 phút"


def browser_executable():
    """Edge first (always on Windows 11), then Chrome; per-machine or per-user installs."""
    roots = [os.environ.get(name) for name in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA")]
    for relative in (r"Microsoft\Edge\Application\msedge.exe", r"Google\Chrome\Application\chrome.exe"):
        for root in roots:
            if root and (Path(root) / relative).is_file():
                return Path(root) / relative
    return None


def lock_interactive():
    if win32ts.ProcessIdToSessionId(win32api.GetCurrentProcessId()) == 0:
        return False
    return bool(ctypes.windll.user32.LockWorkStation())


class Tray:
    def __init__(self, session, capability):
        self.session, self.capability = session, capability
        self.closed = Event()
        self.work = Queue(8)
        self.replies = Queue(8)
        self.visible = Event()
        self.last_reply = time.monotonic()
        self.view = {}
        self.last_notice = None
        self.last_block = None
        self.last_gui_tick = 0.0
        self.last_action = None
        self.last_result = {}
        self.pending = {}
        self.root = tk.Tk()
        self.root.title(TITLE_FULL)
        self.root.geometry("630x670")
        self.root.minsize(420, 410)
        self.root.configure(background=CANVAS)
        self.root.protocol("WM_DELETE_WINDOW", self.root.withdraw)
        self.banner = tk.StringVar(value=STARTUP)
        self.state = tk.StringVar(value="Đang kết nối với dịch vụ…")
        self.remaining = tk.StringVar(value="Đang tải…")
        self.balance_detail = tk.StringVar()
        self.block = tk.StringVar()
        self.request_notice = tk.StringVar()
        self.feedback = tk.StringVar()
        style = ttk.Style(self.root)
        style.configure("Child.TButton", font=("Segoe UI", 11), padding=(10, 7))
        style.configure("Child.Vertical.TScrollbar", arrowsize=16)
        frame = self.scrollable(self.root)
        header = tk.Frame(frame, bg=HEADER, padx=16, pady=12)
        header.pack(fill="x", padx=12, pady=(12, 0))
        self.label(header, text=TITLE_FULL, bg=HEADER, fg=SURFACE, size=16, bold=True)
        self.label(header, text="● Ứng dụng đang chạy công khai", bg=HEADER, fg=LAVENDER)
        quota = tk.Frame(frame, bg=LAVENDER, padx=16, pady=12)
        quota.pack(fill="x", padx=12, pady=(10, 0))
        self.label(quota, text="Thời gian còn lại hôm nay", bg=LAVENDER, bold=True)
        self.label(quota, textvariable=self.remaining, bg=LAVENDER, size=21, bold=True)
        self.quota_progress = ttk.Progressbar(quota, mode="determinate")
        self.balance_label = self.label(quota, textvariable=self.balance_detail, bg=LAVENDER, fg=MUTED)
        self.label(quota, textvariable=self.state, bg=LAVENDER)

        notices = tk.Frame(frame, bg=PEACH, padx=16, pady=8)
        notices.pack(fill="x", padx=12, pady=(10, 0))
        self.label(notices, text="Nhắc em", bg=PEACH, bold=True)
        self.label(notices, textvariable=self.banner, bg=PEACH)
        self.block_label = self.label(notices, textvariable=self.block, bg=PEACH, bold=True)
        self.block_label.pack_forget()

        # Browser extension card: shown only while website filtering runs (see render_status).
        self.extension_status = tk.StringVar()
        self.extension_box = tk.Frame(frame, bg=SURFACE, padx=16, pady=8)
        self.label(self.extension_box, text="Tiện ích trình duyệt", bg=SURFACE, bold=True)
        self.label(self.extension_box, textvariable=self.extension_status, bg=SURFACE)
        self.extension_button = self.button(self.extension_box, "Hướng dẫn cài tiện ích", self.extension_guide)

        actions = tk.Frame(frame, bg=CANVAS, padx=12, pady=6)
        actions.pack(fill="x")
        self.actions_frame = actions
        self.more_time = self.button(actions, "Xin thêm giờ", lambda: self.submit("more_time", None))
        self.false_block = self.button(actions, "Báo trang bị chặn nhầm", self.report_domain)
        self.button(actions, "Báo cáo, quy tắc và phản hồi", self.refresh)
        self.button(actions, "Ứng dụng này ghi nhận gì về em?", self.privacy)
        self.button(actions, "Nhiệm vụ của em", self.show_tasks)
        self.pair_button = self.button(actions, "Ghép đôi với phụ huynh", self.pair)
        self.button(actions, "Trợ giúp · Tổng đài 111", self.emergency)
        self.label(frame, textvariable=self.feedback)
        self.label(frame, textvariable=self.request_notice)
        self.taskbar_created = win32gui.RegisterWindowMessage("TaskbarCreated")
        cls = win32gui.WNDCLASS()
        cls.hInstance = win32api.GetModuleHandle(None)
        cls.lpszClassName = "OpenGuardKids.Tray"
        cls.lpfnWndProc = self.window_proc
        self.atom = win32gui.RegisterClass(cls)
        self.hwnd = win32gui.CreateWindowEx(0, self.atom, TITLE, 0, 0, 0, 0, 0, 0, 0, cls.hInstance, None)
        self.icon = win32gui.LoadIcon(0, 32518)
        self.start_deadline = time.monotonic() + TRAY_START_TIMEOUT
        self.start_when_visible()

    def start_when_visible(self):
        # Explorer may not have created the notification area yet. Never send
        # a pulse or sample activity while waiting for the first visible icon.
        if (time.monotonic() >= self.start_deadline
                or win32ts.WTSGetActiveConsoleSessionId() != self.session):
            self.root.after(0, self.root.quit)
            return
        if not self.visible.is_set():
            self.install_icon()
        if not self.visible.is_set():
            self.root.after(500, self.start_when_visible)
            return
        self.last_reply = time.monotonic()
        self.balloon(STARTUP)
        self.root.after(100, self.update)
        Thread(target=self.ipc_loop, name="ogk-tray-ipc", daemon=True).start()

    def scrollable(self, parent):
        outer = tk.Frame(parent, bg=CANVAS)
        outer.pack(fill="both", expand=True)
        canvas = tk.Canvas(outer, bg=CANVAS, highlightthickness=0)
        scroll = ttk.Scrollbar(outer, orient="vertical", command=canvas.yview, style="Child.Vertical.TScrollbar")
        canvas.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        frame = tk.Frame(canvas, bg=CANVAS)
        window = canvas.create_window(0, 0, window=frame, anchor="nw")
        canvas.bind("<Configure>", lambda event: canvas.itemconfigure(window, width=event.width))
        frame.bind("<Configure>", lambda _: canvas.configure(scrollregion=canvas.bbox("all")))

        def show_focused(event):
            top = event.widget.winfo_rooty() - frame.winfo_rooty()
            start, end = canvas.yview()
            height = max(1, frame.winfo_height())
            if top / height < start:
                canvas.yview_moveto(top / height)
            elif (top + event.widget.winfo_height()) / height > end:
                canvas.yview_moveto((top + event.widget.winfo_height() - canvas.winfo_height()) / height)

        def scroll_mouse(event):
            if str(event.widget).startswith(str(outer) + "."):
                canvas.yview_scroll(-(event.delta // 120), "units")

        parent.bind("<MouseWheel>", scroll_mouse, add="+")
        frame.scroll_focus = show_focused
        return frame

    def label(self, parent, *, bg=CANVAS, fg=INK, size=11, bold=False, **options):
        widget = tk.Label(parent, bg=bg, fg=fg, font=("Segoe UI", size, "bold" if bold else "normal"),
                          anchor="w", justify="left", wraplength=360, **options)
        widget.pack(fill="x", pady=2)
        widget.bind("<Configure>", lambda event: widget.configure(wraplength=max(110, event.width - 4)))
        return widget

    def button(self, parent, text, action):
        widget = ttk.Button(parent, text=text, command=action, style="Child.TButton")
        widget.pack(fill="x", pady=2)
        ancestor = parent
        while ancestor is not None and not hasattr(ancestor, "scroll_focus"):
            ancestor = ancestor.master
        if ancestor is not None:
            widget.bind("<FocusIn>", ancestor.scroll_focus)
        return widget

    def icon_data(self):
        return (self.hwnd, 1, NIF_MESSAGE | NIF_ICON | NIF_TIP, TRAY_MESSAGE, self.icon, TITLE)

    def install_icon(self):
        try:
            win32gui.Shell_NotifyIcon(NIM_ADD, self.icon_data())
            self.visible.set()
        except pywintypes.error:
            self.visible.clear()

    def balloon(self, message):
        if self.visible.is_set():
            try:
                win32gui.Shell_NotifyIcon(NIM_MODIFY, (self.hwnd, 1, NIF_INFO, 0, 0, "", message[:250],
                                                    2500, TITLE, 1))
            except pywintypes.error:
                self.visible.clear()

    def window_proc(self, hwnd, message, wparam, lparam):
        if message == self.taskbar_created:
            self.visible.clear()
            self.install_icon()
        elif message == TRAY_MESSAGE and lparam in (win32con.WM_LBUTTONUP, win32con.WM_RBUTTONUP):
            self.root.after_idle(self.show)
        return win32gui.DefWindowProc(hwnd, message, wparam, lparam)

    def show(self):
        self.root.deiconify()
        self.root.lift()

    def enqueue(self, op, **fields):
        key = (op, fields.get("kind"), fields.get("domain"), fields.get("task_id"))
        job_id = self.pending.get(key, str(uuid4()))
        try:
            self.work.put_nowait({"id": job_id, "op": op, **fields})
            self.pending[key] = job_id
            self.feedback.set("Đang gửi yêu cầu…")
        except Full:
            self.feedback.set("Ứng dụng đang bận. Em hãy thử lại.")

    def pair(self):
        if self.view.get("enrolled"):
            self.feedback.set("Máy đã ghép đôi.")
            return
        code = simpledialog.askstring(TITLE, "Nhập mã 8 ký tự do phụ huynh cung cấp.", parent=self.root)
        if code:
            self.enqueue("enroll", code=code.strip().upper())

    def privacy(self):
        if getattr(self, "privacy_window", None) is not None and self.privacy_window.winfo_exists():
            self.privacy_window.lift()
            return
        self.privacy_window, copy = self.text_window("Ứng dụng này ghi nhận gì về em?")
        copy.insert("1.0", PRIVACY)
        copy.configure(state="disabled")

    def copy_text(self, value, label):
        self.root.clipboard_clear()
        self.root.clipboard_append(value)
        self.extension_note.set(f"Đã chép {label}. Em dán bằng Ctrl+V.")

    def open_browser(self):
        browser = browser_executable()
        if browser is None:
            self.extension_note.set("Không tìm thấy Edge hay Chrome trên máy này.")
            return
        try:
            subprocess.Popen([str(browser)], close_fds=True)
            self.extension_note.set(f"Đã mở {browser.stem}. Làm tiếp bước 2.")
        except OSError:
            self.extension_note.set("Chưa mở được trình duyệt. Em hãy tự mở Edge hoặc Chrome.")

    def extension_guide(self):
        """Step-by-step install of agent/study_extension in this child's own browser profile.
        Edge/Chrome only install extensions silently from their stores, and they refuse edge://
        addresses passed from outside, so the child follows these steps once."""
        if getattr(self, "extension_window", None) is not None and self.extension_window.winfo_exists():
            self.extension_window.lift()
            return
        window = self.extension_window = tk.Toplevel(self.root, bg=CANVAS)
        window.title("Cài tiện ích OpenGuard Kids")
        window.geometry("560x560")
        frame = self.scrollable(window)
        self.extension_note = tk.StringVar()
        self.label(frame, text="Cài tiện ích OpenGuard Kids", size=15, bold=True)
        self.label(frame, text="Tiện ích giúp đóng ngay trang bố mẹ vừa chặn và tính giờ học. "
                               "Tiện ích chỉ gửi tên miền của tab đang mở cho ứng dụng trên máy này.", fg=MUTED)
        steps = (
            ("1. Mở trình duyệt Edge (hoặc Chrome).", "Mở trình duyệt", self.open_browser),
            (f"2. Dán địa chỉ {EXTENSION_PAGE} vào thanh địa chỉ rồi nhấn Enter. "
             "Chrome dùng chrome://extensions.", "Chép địa chỉ trang tiện ích",
             lambda: self.copy_text(EXTENSION_PAGE, "địa chỉ trang tiện ích")),
            ("3. Bật \"Chế độ dành cho nhà phát triển\" (Developer mode), thường ở góc dưới bên trái.", None, None),
            ("4. Bấm \"Tải tiện ích đã giải nén\" (Load unpacked).", None, None),
            ("5. Ở ô đường dẫn thư mục phía trên cửa sổ chọn thư mục, dán đường dẫn, nhấn Enter, "
             "rồi bấm \"Chọn thư mục\".", "Chép đường dẫn thư mục",
             lambda: self.copy_text(str(EXTENSION_DIR), "đường dẫn thư mục tiện ích")),
            ("6. Mở một trang web bất kỳ. Ô Tiện ích trình duyệt trong OpenGuard Kids sẽ báo đã kết nối.", None, None),
        )
        for text, button, action in steps:
            card = tk.Frame(frame, bg=SURFACE, padx=12, pady=8)
            card.pack(fill="x", padx=12, pady=4)
            self.label(card, text=text, bg=SURFACE)
            if button:
                self.button(card, button, action)
        self.label(frame, text=f"Thư mục tiện ích: {EXTENSION_DIR}", fg=MUTED, size=9)
        self.label(frame, textvariable=self.extension_note, bold=True)

    def emergency(self):
        messagebox.showinfo(TITLE, "Nếu em cần giúp đỡ, hãy gọi Tổng đài bảo vệ trẻ em 111. "
                            "Windows vẫn quản lý màn hình đăng nhập và các tính năng khẩn cấp.", parent=self.root)

    def submit(self, kind, domain):
        self.enqueue("submit", kind=kind, domain=domain)

    def report_domain(self):
        notice = self.view.get("block") or {}
        initial = notice.get("subject", "") if notice.get("kind") == "domain" else ""
        domain = simpledialog.askstring(TITLE, "Nhập tên miền, ví dụ school.example. Không nhập cả địa chỉ trang.",
                                        initialvalue=initial, parent=self.root)
        if domain:
            try:
                self.submit("blocked_by_mistake", normalize_domain(domain.strip()))
            except ValueError:
                self.feedback.set("Em chỉ cần nhập tên miền, ví dụ school.example.")

    def refresh(self):
        self.enqueue("refresh_view")
        self.show_data()

    def show_tasks(self):
        self.enqueue("refresh_view")
        if getattr(self, "task_window", None) is not None and self.task_window.winfo_exists():
            self.task_window.lift()
            return
        self.task_window = tk.Toplevel(self.root)
        self.task_window.title("Nhiệm vụ và thời gian thưởng")
        self.task_window.geometry("560x450")
        self.task_frame = self.scrollable(self.task_window)
        self.render_tasks()

    def render_tasks(self):
        if getattr(self, "task_window", None) is None or not self.task_window.winfo_exists():
            return
        frame = self.task_frame
        for widget in frame.winfo_children():
            widget.destroy()
        for row in self.view.get("tasks", []):
            status = {"open":"Chưa gửi", "submitted":"Đang chờ duyệt", "approved":"Đã thưởng", "rejected":"Chưa được duyệt", "expired":"Đã hết hạn"}[row["state"]]
            card = tk.Frame(frame, bg=SURFACE, padx=12, pady=8)
            card.pack(fill="x", padx=12, pady=5)
            self.label(card, text=row["title"], bg=SURFACE, bold=True)
            self.label(card, text=f"{status} · Thưởng {duration(row['reward_sec'])}", bg=SURFACE)
            self.label(card, text=row["description"], bg=SURFACE)
            if row["state"] == "open":
                self.button(card, "Em đã hoàn thành", lambda identity=row["id"]:
                            self.enqueue("task_submit", task_id=identity))
        if not self.view.get("tasks"):
            self.label(frame, text="Đang tải hoặc chưa có nhiệm vụ.")

    def text_window(self, title):
        window = tk.Toplevel(self.root, bg=CANVAS)
        window.title(title)
        window.geometry("620x470")
        self.label(window, text=title, size=16, bold=True)
        frame = ttk.Frame(window, padding=12)
        frame.pack(fill="both", expand=True)
        scroll = ttk.Scrollbar(frame, orient="vertical")
        copy = tk.Text(frame, wrap="word", padx=12, pady=10, bg=SURFACE, fg=INK,
                       font=("Segoe UI", 11), yscrollcommand=scroll.set)
        scroll.config(command=copy.yview)
        scroll.pack(side="right", fill="y")
        copy.pack(fill="both", expand=True)
        return window, copy

    def show_data(self):
        if getattr(self, "data_window", None) is not None and self.data_window.winfo_exists():
            self.data_window.lift()
            return
        self.data_window, self.data_text = self.text_window("Báo cáo của em")
        self.render_data()

    def render_data(self):
        if getattr(self, "data_window", None) is None or not self.data_window.winfo_exists():
            return
        data = self.view.get("transparency")
        if data is None:
            lines = ["Chưa tải được dữ liệu. Em có thể đóng rồi mở lại cửa sổ này để thử lại."]
        else:
            report = data.get("report") or {}
            today = report.get("today", {})
            used, remaining = today.get("used_sec", 0), today.get("remaining_sec")
            lines = [f"Hôm nay em đã dùng {duration(used)}.",
                     "Em không có giới hạn phút." if remaining is None else
                     f"Em còn {duration(remaining)} theo số liệu đã đồng bộ.",
                     "", "Các ứng dụng em dùng nhiều:"]
            lines += [f"{row['name']} · {duration(row['seconds'])}"
                      for row in report.get("today_apps", [])] or ["Chưa có dữ liệu."]
            lines += ["", "Nhóm website máy đã hỏi địa chỉ:"]
            lines += [f"{row['name']} · {row['queries']} lượt hỏi địa chỉ"
                      for row in report.get("today_categories", [])] or ["Chưa có dữ liệu."]
            if self.view.get("server_offline"):
                lines.insert(0, "Chưa kết nối được máy chủ. Đây là dữ liệu lần trước.")
            lines += [f"Bố mẹ đã thưởng hôm nay {duration(data['bonus_seconds_today'])}.",
                      "", "Các lần thay đổi quy tắc:"]
            zone = ZoneInfo(report.get("timezone") or "Asia/Ho_Chi_Minh")
            lines += [f"Quy tắc số {version} · {datetime.fromtimestamp(stamp, zone):%d/%m/%Y %H:%M}"
                      for version, stamp in data["revisions"]]
            exceptions = self.view.get("exceptions", [])
            if exceptions:
                lines += ["", "Tài nguyên được miễn lọc:"]
                lines += [item["subject"] for item in exceptions]
        lines += ["", "Yêu cầu và phản hồi của bố mẹ"]
        history = self.view.get("history")
        if not history:
            lines += ["Đang tải hoặc chưa có yêu cầu."]
        for row in history or []:
            title = "Xin thêm giờ" if row["kind"] == "more_time" else f"Báo chặn nhầm · {row['domain']}"
            lines.append(f"{title} · {REQUEST_STATUS[row['status']]}" +
                         (f"\nBố mẹ nhắn em · {row['feedback']}" if row["feedback"] else ""))
        scroll, _ = self.data_text.yview()
        self.data_text.configure(state="normal")
        self.data_text.delete("1.0", "end")
        self.data_text.insert("1.0", "\n".join(lines))
        self.data_text.configure(state="disabled")
        self.data_text.yview_moveto(scroll)

    def exchange_job(self, body):
        deadline = time.monotonic() + 1.5
        while True:
            try:
                return exchange(self.session, self.capability, body)
            except pywintypes.error as exc:
                if exc.winerror not in (2, 231) or time.monotonic() >= deadline:
                    raise
            self.closed.wait(0.05)

    def ipc_loop(self):
        while not self.closed.is_set():
            if self.visible.is_set() and time.monotonic() - self.last_gui_tick < 1.5:
                try:
                    view = exchange(self.session, self.capability, {"op": "pulse", "activity": tray_sample()})
                    try:
                        self.replies.put_nowait(view)
                    except Full:
                        pass
                    try:
                        body = self.work.get_nowait()
                    except Empty:
                        body = None
                    if body:
                        try:
                            response = self.exchange_job(body)
                            if response.get("error"):
                                self.replies.put_nowait(response)
                        except (OSError, ValueError, pywintypes.error):
                            self.replies.put_nowait({"error": "Chưa gửi được. Em có thể thử lại."})
                except (OSError, ValueError, pywintypes.error, Full):
                    pass
            self.closed.wait(0.35)

    def apply_lock(self, action):
        latest = self.view.get("action")
        if (latest and latest["id"] == action["id"] and self.visible.is_set()
                and time.monotonic() < action["deadline"]):
            lock_interactive()

    def render_status(self, reply):
        enrolled = reply.get("enrolled")
        offline = reply.get("server_offline")
        if not enrolled:
            connection = "Máy chưa ghép đôi với bố mẹ."
            self.pair_button.state(["!disabled"])
        else:
            self.pair_button.state(["disabled"])
            connection = ("Đang dùng dữ liệu trên máy · Mất kết nối máy chủ." if offline else
                          "Đã kết nối máy chủ." if reply.get("version") else "Đang chờ kết nối để cập nhật quy tắc.")
        for control in (self.more_time, self.false_block):
            control.state(["!disabled" if enrolled else "disabled"])
        extension = reply.get("browser_extension") or {}
        if extension.get("needed"):
            self.extension_status.set(
                "Đã kết nối. Trang bố mẹ vừa chặn sẽ tự đóng trong trình duyệt." if extension.get("seen") else
                "Chưa thấy tiện ích OpenGuard Kids trong Edge/Chrome. Nếu chưa cài, em bấm nút bên dưới; "
                "nếu đã cài, em mở trình duyệt là được.")
            self.extension_button.configure(text="Xem lại cách cài" if extension.get("seen") else "Hướng dẫn cài tiện ích")
            if not self.extension_box.winfo_manager():
                self.extension_box.pack(fill="x", padx=12, pady=(10, 0), before=self.actions_frame)
        elif self.extension_box.winfo_manager():
            self.extension_box.pack_forget()

        state = STATE_TEXT.get(reply.get("state"), "Đang kết nối…")
        if reply.get("override_until"):
            state += f" Đã gỡ khóa khẩn đến {datetime.fromtimestamp(reply['override_until']):%H:%M}."
        active = reply.get("state") in ("active", "locked")
        counter = reply.get("f1", {})
        if active and counter.get("pause_until", 0) > time.time():
            state += " Bố mẹ đang tạm dừng giới hạn."
        self.state.set(f"{connection}\n{state}")

        report = (reply.get("transparency") or {}).get("report") or {}
        today = report.get("today")
        remaining = counter.get("remaining") if active and not counter.get("time_uncertain") else None
        if remaining is not None:
            self.remaining.set(duration(remaining))
            detail = "Ước tính từ bộ đếm trên máy này."
        elif today:
            last = today["remaining_sec"]
            self.remaining.set("Không giới hạn" if last is None else duration(last))
            detail = "Theo lần đồng bộ trước."
        else:
            self.remaining.set("Chưa có số liệu")
            detail = ""
        self.balance_detail.set(detail)
        if today and today["quota_sec"] is not None:
            total = today["quota_sec"] + today["reward_sec"]
            used = today.get("common_used_sec", today["used_sec"])
            self.quota_progress.configure(maximum=total or 1, value=min(total, used) if total else 1)
            if not self.quota_progress.winfo_manager():
                self.quota_progress.pack(fill="x", pady=5, before=self.balance_label)
            self.balance_detail.set(f"{detail} Đã dùng {duration(used)} trong tổng {duration(total)} đã đồng bộ.")
        else:
            self.quota_progress.pack_forget()

    def show_request_updates(self, previous, current):
        pending = {row["id"] for row in previous or [] if row["status"] == "pending"}
        updated = [row for row in current or [] if row["id"] in pending and row["status"] != "pending"]
        if not updated:
            return False
        messages = []
        for row in updated:
            if row["status"] == "approved" and row["kind"] == "more_time":
                text = "Bố mẹ đã đồng ý cho em thêm giờ."
            elif row["status"] == "rejected":
                text = "Bố mẹ chưa đồng ý với yêu cầu của em."
            else:
                text = "Bố mẹ đã xem yêu cầu của em."
            messages.append(text + (f" Bố mẹ nhắn em · {row['feedback']}" if row["feedback"] else ""))
        self.request_notice.set("\n".join(messages))
        self.balloon(messages[0] if len(messages) == 1 else
                     "Bố mẹ đã trả lời các yêu cầu của em. Mở OpenGuard Kids để đọc phản hồi.")
        return True

    def update(self):
        win32gui.PumpWaitingMessages()
        if not self.visible.is_set():
            self.root.quit()
            return
        self.last_gui_tick = time.monotonic()
        if time.monotonic() - getattr(self, "last_icon_check", 0) > 1:
            self.last_icon_check = time.monotonic()
            try:
                win32gui.Shell_NotifyIcon(NIM_MODIFY, self.icon_data())
                self.visible.set()
            except pywintypes.error:
                self.visible.clear()
                self.install_icon()
                if not self.visible.is_set():
                    self.root.quit()
                    return
        previous = self.view
        while True:
            try:
                reply = self.replies.get_nowait()
            except Empty:
                break
            if "error" in reply:
                self.feedback.set(reply["error"])
                continue
            self.last_reply = time.monotonic()
            response_changed = self.show_request_updates(self.view.get("history"), reply.get("history"))
            self.view = reply
            notice = reply.get("notice")
            notice_key = (reply.get("notice_id"), notice)
            if notice and notice_key != self.last_notice:
                self.banner.set(friendly_notice(notice))
                if not (response_changed and notice == "Em có câu trả lời mới từ phụ huynh."):
                    self.balloon(self.banner.get())
                self.last_notice = notice_key
            blocked = reply.get("block")
            if blocked and blocked["id"] != self.last_block:
                self.last_block = blocked["id"]
                self.block.set(block_message(blocked))
                self.block_label.pack(fill="x", pady=2)
                self.balloon(self.block.get())
                self.show()
            elif not blocked and self.block.get():
                self.last_block = None
                self.block.set("")
                self.block_label.pack_forget()
            for result in reply.get("results", []):
                job, text = result["id"], result["message"]
                if self.last_result.get(job) != text:
                    self.last_result[job] = text
                    self.feedback.set(text)
                    for key, value in list(self.pending.items()):
                        if value == job and (text.startswith("Đã ") or text.startswith("Máy đã ")):
                            del self.pending[key]
            action = reply.get("action")
            if (action and action["type"] == "lock" and action["id"] != self.last_action
                    and time.monotonic() < action["deadline"] and self.visible.is_set()):
                self.last_action = action["id"]
                self.banner.set(friendly_notice(action["notice"]))
                self.balloon(self.banner.get())
                self.show()
                self.root.after(0 if action.get("immediate") else 450, self.apply_lock, action)
        if previous != self.view:
            self.render_status(self.view)
            if any(previous.get(key) != self.view.get(key) for key in
                   ("transparency", "history", "exceptions", "server_offline")):
                self.render_data()
            if previous.get("tasks") != self.view.get("tasks"):
                self.render_tasks()
        if (time.monotonic() - self.last_reply > 8
                or win32ts.WTSGetActiveConsoleSessionId() != self.session):
            self.root.quit()
        else:
            self.root.after(100, self.update)

    def run(self):
        try:
            self.root.mainloop()
        finally:
            self.closed.set()
            try:
                win32gui.Shell_NotifyIcon(NIM_DELETE, (self.hwnd, 1))
            except pywintypes.error:
                pass
            win32gui.DestroyWindow(self.hwnd)
            self.root.destroy()


def start(session, capability):
    if (session == 0 or len(capability) != 32
            or win32ts.ProcessIdToSessionId(win32api.GetCurrentProcessId()) != session):
        raise PermissionError("Tray must run in its authenticated user session")
    Tray(session, capability).run()
