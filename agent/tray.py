"""Visible tray and child-facing controls. Runs as the selected standard user."""
from datetime import datetime
import ctypes
from queue import Empty, Full, Queue
from threading import Event, Thread
import time
import tkinter as tk
from tkinter import messagebox, simpledialog, ttk
from uuid import uuid4

import pywintypes
import win32api
import win32con
import win32gui
import win32ts

from .ipc import exchange
from .notices import PRIVACY, STARTUP
from .protocol import normalize_domain
from .activity_windows import tray_sample

TITLE = "OpenGuard Kids"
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
        self.root.title(TITLE)
        self.root.geometry("570x510")
        self.root.protocol("WM_DELETE_WINDOW", self.root.withdraw)
        self.banner = tk.StringVar(value=STARTUP)
        self.state = tk.StringVar(value="Đang kết nối với dịch vụ…")
        self.feedback = tk.StringVar()
        frame = ttk.Frame(self.root, padding=18)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, textvariable=self.banner, wraplength=516, font=("Segoe UI", 12, "bold")).pack(anchor="w", pady=8)
        ttk.Label(frame, textvariable=self.state, wraplength=516).pack(anchor="w", pady=8)
        ttk.Label(frame, textvariable=self.feedback, wraplength=516).pack(anchor="w", pady=5)
        for title, action in (
            ("Ghép đôi với phụ huynh", self.pair),
            ("Ứng dụng này ghi nhận gì về em?", self.privacy),
            ("Xin thêm giờ", lambda: self.submit("more_time", None)),
            ("Em nghĩ trang này bị chặn nhầm", self.report_domain),
            ("Xem thời gian, lịch sử quy tắc và yêu cầu", self.refresh),
            ("Nhiệm vụ của em", self.show_tasks),
            ("Trợ giúp khẩn cấp · 111", self.emergency),
        ):
            ttk.Button(frame, text=title, command=action).pack(fill="x", pady=3)
        ttk.Button(frame, text="Thu nhỏ vào khay", command=self.root.withdraw).pack(anchor="e", pady=8)
        self.taskbar_created = win32gui.RegisterWindowMessage("TaskbarCreated")
        cls = win32gui.WNDCLASS()
        cls.hInstance = win32api.GetModuleHandle(None)
        cls.lpszClassName = "OpenGuardKids.Tray"
        cls.lpfnWndProc = self.window_proc
        self.atom = win32gui.RegisterClass(cls)
        self.hwnd = win32gui.CreateWindowEx(0, self.atom, TITLE, 0, 0, 0, 0, 0, 0, 0, cls.hInstance, None)
        self.icon = win32gui.LoadIcon(0, 32518)  # IDI_SHIELD
        self.install_icon()
        self.balloon(STARTUP)
        self.root.after(100, self.update)
        Thread(target=self.ipc_loop, name="ogk-tray-ipc", daemon=True).start()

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
        messagebox.showinfo(TITLE, PRIVACY, parent=self.root)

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
        self.task_frame = ttk.Frame(self.task_window, padding=14)
        self.task_frame.pack(fill="both", expand=True)
        self.render_tasks()

    def render_tasks(self):
        if getattr(self, "task_window", None) is None or not self.task_window.winfo_exists():
            return
        frame = self.task_frame
        for widget in frame.winfo_children():
            widget.destroy()
        for row in self.view.get("tasks", []):
            status = {"open":"Chưa gửi", "submitted":"Đang chờ duyệt", "approved":"Đã thưởng", "rejected":"Chưa được duyệt", "expired":"Đã hết hạn"}[row["state"]]
            ttk.Label(frame, text=f"{row['title']} · thưởng {row['reward_sec']//60} phút · {status}", wraplength=500).pack(anchor="w")
            ttk.Label(frame, text=row["description"], wraplength=500).pack(anchor="w")
            if row["state"] == "open":
                ttk.Button(frame, text="Em đã hoàn thành", command=lambda identity=row["id"]:
                           self.enqueue("task_submit", task_id=identity)).pack(anchor="w", pady=5)
        if not self.view.get("tasks"):
            ttk.Label(frame, text="Đang tải hoặc chưa có nhiệm vụ.").pack()

    def show_data(self):
        if getattr(self, "data_window", None) is not None and self.data_window.winfo_exists():
            self.data_window.lift()
            return
        self.data_window = tk.Toplevel(self.root)
        self.data_window.title("Hôm nay em đã dùng gì?")
        self.data_window.geometry("620x480")
        frame = ttk.Frame(self.data_window, padding=12)
        frame.pack(fill="both", expand=True)
        scroll = ttk.Scrollbar(frame, orient="vertical")
        self.data_text = tk.Text(frame, wrap="word", padx=8, pady=8, yscrollcommand=scroll.set)
        scroll.config(command=self.data_text.yview)
        scroll.pack(side="right", fill="y")
        self.data_text.pack(fill="both", expand=True)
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
            lines = [f"Hôm nay em đã dùng {used // 60} phút {used % 60} giây.",
                     "Em không có giới hạn phút." if remaining is None else
                     f"Em còn {remaining // 60} phút {remaining % 60} giây.",
                     "", "Các ứng dụng em dùng nhiều:"]
            lines += [f"{row['name']} · {row['seconds'] // 60} phút {row['seconds'] % 60} giây"
                      for row in report.get("today_apps", [])] or ["Chưa có dữ liệu."]
            lines += ["", "Nhóm website máy đã hỏi địa chỉ:"]
            lines += [f"{row['name']} · {row['queries']} lượt hỏi địa chỉ"
                      for row in report.get("today_categories", [])] or ["Chưa có dữ liệu."]
            if self.view.get("server_offline"):
                lines.insert(0, "Chưa kết nối được máy chủ. Đây là dữ liệu lần trước.")
            lines += [f"Phụ huynh đã cấp hôm nay: {data['bonus_seconds_today'] // 60} phút.",
                      "", "Các lần thay đổi quy tắc:"]
            lines += [f"Phiên bản {version}: {datetime.fromtimestamp(stamp):%d/%m/%Y %H:%M}"
                      for version, stamp in data["revisions"]]
            lines += ["", "Yêu cầu và phản hồi:"]
            history = self.view.get("history") or []
            if not history:
                lines += ["Chưa có yêu cầu."]
            for row in history:
                title = "Xin thêm giờ" if row["kind"] == "more_time" else f"Chặn nhầm: {row['domain']}"
                status = {"pending": "Đang chờ", "reviewed": "Đã trả lời", "approved": "Đồng ý", "rejected": "Không chấp thuận"}[row["status"]]
                lines.append(f"{title} — {status}" + (f": {row['feedback']}" if row["feedback"] else ""))
            exceptions = self.view.get("exceptions", [])
            if exceptions:
                lines += ["", "Tài nguyên được miễn lọc:"]
                lines += [item["subject"] for item in exceptions]
        self.data_text.configure(state="normal")
        self.data_text.delete("1.0", "end")
        self.data_text.insert("1.0", "\n".join(lines))
        self.data_text.configure(state="disabled")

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
                            response = exchange(self.session, self.capability, body)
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

    def update(self):
        win32gui.PumpWaitingMessages()
        self.last_gui_tick = time.monotonic()
        if time.monotonic() - getattr(self, "last_icon_check", 0) > 1:
            self.last_icon_check = time.monotonic()
            try:
                win32gui.Shell_NotifyIcon(NIM_MODIFY, self.icon_data())
                self.visible.set()
            except pywintypes.error:
                self.visible.clear()
                self.install_icon()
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
            self.view = reply
            state = STATE_TEXT.get(reply.get("state"), "Đang kết nối…")
            if reply.get("version"):
                state += f" Quy tắc phiên bản {reply['version']}."
                weekday, weekend = reply.get("quota", [None, None])
                state += (" Giới hạn theo quy tắc: "
                          f"ngày thường {weekday // 60 if weekday is not None else 'không giới hạn'}; "
                          f"cuối tuần {weekend // 60 if weekend is not None else 'không giới hạn'} (phút).")
            if reply.get("override_until"):
                state += f" Đã gỡ khóa khẩn đến {datetime.fromtimestamp(reply['override_until']):%H:%M}."
            f1 = reply.get("f1", {})
            if f1.get("remaining") is not None:
                state += f" Còn khoảng {max(0, int(f1['remaining']))} giây trong ngân sách chung."
            if f1.get("pause_until", 0) > time.time():
                state += " Phụ huynh đang tạm dừng giới hạn."
            self.state.set(state)
            notice = reply.get("notice")
            notice_key = (reply.get("notice_id"), notice)
            if notice and notice_key != self.last_notice:
                self.banner.set(notice)
                self.balloon(notice)
                self.last_notice = notice_key
            blocked = reply.get("block")
            if blocked and blocked["id"] != self.last_block:
                self.last_block = blocked["id"]
                help_text = ("Chọn “Em nghĩ trang này bị chặn nhầm” để gửi phụ huynh."
                             if blocked["kind"] == "domain" else
                             "Chọn “Xin thêm giờ” hoặc nhờ phụ huynh sửa quy tắc ứng dụng.")
                self.banner.set(f"{blocked['subject']} đã bị chặn. {blocked['reason']}\n"
                                f"{blocked['rule']} · {blocked['actor']} · phiên bản {blocked['version']}. {help_text}")
                self.balloon(self.banner.get())
                self.show()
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
                self.banner.set(action["notice"])
                self.balloon(action["notice"])
                self.show()
                self.root.after(0 if action.get("immediate") else 450, self.apply_lock, action)
        if previous != self.view:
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
