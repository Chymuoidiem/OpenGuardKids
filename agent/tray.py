"""Visible tray and child-facing controls. Runs as the selected standard user."""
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

import pywintypes
import win32api
import win32con
import win32gui
import win32ts

from .ipc import TRAY_START_TIMEOUT, exchange
from .child_board import (
    CANVAS,
    INK,
    MUTED,
    SURFACE,
    ChildBoard,
    apply_tk_dwm_titlebar,
    enable_windows_dpi_awareness,
    get_window_dpr,
    scrollable,
)
from .notices import STARTUP, block_message, friendly_notice
from .protocol import normalize_domain
from .activity_windows import tray_sample

TITLE = "OpenGuard Kids"
TITLE_FULL = "OpenGuard Kids – Người Bạn Đồng Hành"
TRAY_MESSAGE = win32con.WM_USER + 24
NIF_MESSAGE, NIF_ICON, NIF_TIP, NIF_INFO = 1, 2, 4, 16
NIM_ADD, NIM_MODIFY, NIM_DELETE = 0, 1, 2
EXTENSION_DIR = Path(__file__).resolve().parent / "study_extension"
EXTENSION_PAGE = "edge://extensions"
# The same block (kind + subject) shows a Windows balloon at most this often; every block is
# still written to the child's log page and shown in the window's alert line.
BLOCK_BALLOON_SECONDS = 300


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
        self.block_balloons = {}
        self.pending = {}
        self._ext_win_frame = None
        self._ext_win_cards: list[tk.Frame] = []
        self._ext_win_labels: list[tuple[tk.Label, str, str]] = []

        enable_windows_dpi_awareness()
        self.root = tk.Tk()
        self.dpr = get_window_dpr(self.root)
        self.root.title(TITLE_FULL)
        init_w = int(round(780 * self.dpr))
        init_h = min(int(round(780 * self.dpr)), max(int(round(410 * self.dpr)), self.root.winfo_screenheight() - 100))
        self.root.geometry(f"{init_w}x{init_h}")
        self.root.minsize(420, 410)
        self.root.configure(background=CANVAS)
        self.root.protocol("WM_DELETE_WINDOW", self.root.withdraw)

        self.style = ttk.Style(self.root)
        try:
            self.style.theme_use("clam")
        except tk.TclError:
            pass
        self.style.configure("Child.TButton", font=("Segoe UI", 11), padding=(10, 7))

        self.board = ChildBoard(
            self.root, refresh=lambda: self.enqueue("refresh_view"),
            more_time=lambda: self.submit("more_time", None), report_domain=self.report_domain,
            submit_task=lambda task: self.enqueue("task_submit", task_id=task),
            emergency=self.emergency, pair=self.pair,
            on_appearance_change=self._apply_board_appearance,
        )
        self.banner, self.block = self.board.banner, self.board.block
        self.feedback, self.request_notice = self.board.feedback, self.board.request_notice
        self.extension_status = tk.StringVar()
        self.extension_box = tk.Frame(self.board.extras, bg=SURFACE, padx=16, pady=8)
        self._ext_box_title = self.label(self.extension_box, text="Tiện ích trình duyệt", bg=SURFACE, bold=True)
        self._ext_box_status = self.label(self.extension_box, textvariable=self.extension_status, bg=SURFACE)
        self.extension_button = self.button(self.extension_box, "Hướng dẫn cài tiện ích", self.extension_guide)
        self._apply_board_appearance(self.board.palette())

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

    def time_warning(self, message):
        """A short in-app reminder even when Windows balloons are disabled."""
        old = getattr(self, "_time_warning", None)
        if old is not None and old.winfo_exists():
            old.destroy()
        window = self._time_warning = tk.Toplevel(self.root, bg=INK)
        window.withdraw()
        window.overrideredirect(True)
        window.attributes("-topmost", True)
        label = tk.Label(window, text=TITLE + "\n" + message, bg=SURFACE, fg=INK,
                         font=("Segoe UI", 11, "bold"), justify="left", padx=16, pady=12,
                         wraplength=min(380, self.root.winfo_screenwidth() - 80))
        label.pack(padx=2, pady=2)
        label.bind("<Button-1>", lambda _: window.destroy())
        window.geometry("-18-80")
        window.deiconify()
        window.after(10000, window.destroy)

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

    def _apply_board_appearance(self, pal: dict):
        canvas_bg = str(pal.get("canvas", CANVAS))
        surface_bg = str(pal.get("surface", SURFACE))
        ink_fg = str(pal.get("ink", INK))
        muted_fg = str(pal.get("muted", MUTED))
        border_col = str(pal.get("border") or "#d6ccfa")
        primary_bg = str(pal.get("primary_bg", "#603cb5"))
        primary_fg = str(pal.get("primary_fg", "#ffffff"))
        active_bg = str(pal.get("active_bg", "#5037ad"))
        active_fg = str(pal.get("active_fg", "#ffffff"))
        dis_fg = str(pal.get("disabled_fg", "#94a3b8"))
        dark = bool(pal.get("dark", False))

        self.root.configure(background=canvas_bg)
        apply_tk_dwm_titlebar(self.root, canvas_bg, ink_fg, dark=dark)

        self.style.configure(
            "Child.TButton",
            font=("Segoe UI", 11, "bold" if pal.get("christmas") else "normal"),
            padding=(10, 7),
            background=primary_bg if pal.get("christmas") else surface_bg,
            foreground=primary_fg if pal.get("christmas") else ink_fg,
            bordercolor=border_col,
            fieldbackground=surface_bg,
            insertcolor=ink_fg,
            disabledforeground=dis_fg,
        )
        self.style.map(
            "Child.TButton",
            background=[("active", active_bg), ("disabled", surface_bg)],
            foreground=[("active", active_fg), ("disabled", dis_fg)],
        )

        if hasattr(self, "extension_box") and self.extension_box.winfo_exists():
            self.extension_box.configure(
                bg=surface_bg,
                highlightbackground=border_col,
                highlightthickness=1 if pal.get("christmas") else 0,
            )
            self._ext_box_title.configure(bg=surface_bg, fg=ink_fg)
            self._ext_box_status.configure(bg=surface_bg, fg=muted_fg if pal.get("christmas") else ink_fg)

        ext_win = getattr(self, "extension_window", None)
        if ext_win is not None and ext_win.winfo_exists():
            ext_win.configure(bg=canvas_bg)
            if self._ext_win_frame is not None and self._ext_win_frame.winfo_exists():
                self._ext_win_frame.configure(bg=canvas_bg)
                self._ext_win_frame._scroll_canvas.configure(bg=canvas_bg)
                self._ext_win_frame._scroll_outer.configure(bg=canvas_bg)
            for card in self._ext_win_cards:
                if card.winfo_exists():
                    card.configure(
                        bg=surface_bg,
                        highlightbackground=border_col,
                        highlightthickness=1 if pal.get("christmas") else 0,
                    )
            for lbl, bg_role, fg_role in self._ext_win_labels:
                if lbl.winfo_exists():
                    lbl.configure(
                        bg=surface_bg if bg_role == "surface" else canvas_bg,
                        fg=muted_fg if fg_role == "muted" else ink_fg,
                    )
            apply_tk_dwm_titlebar(ext_win, canvas_bg, ink_fg, dark=dark)

    def extension_guide(self):
        """Step-by-step install of agent/study_extension in this child's own browser profile.
        Edge/Chrome only install extensions silently from their stores, and they refuse edge://
        addresses passed from outside, so the child follows these steps once."""
        if getattr(self, "extension_window", None) is not None and self.extension_window.winfo_exists():
            self.extension_window.lift()
            return
        pal = self.board.palette()
        canvas_bg = str(pal.get("canvas", CANVAS))
        surface_bg = str(pal.get("surface", SURFACE))
        ink_fg = str(pal.get("ink", INK))
        muted_fg = str(pal.get("muted", MUTED))
        window = self.extension_window = tk.Toplevel(self.root, bg=canvas_bg)
        window.title("Cài tiện ích OpenGuard Kids")
        win_sz = int(round(560 * self.dpr))
        window.geometry(f"{win_sz}x{min(win_sz, max(440, self.root.winfo_screenheight() - 100))}")
        frame = self._ext_win_frame = scrollable(window, bg=canvas_bg)
        self._ext_win_cards = []
        self._ext_win_labels = []
        self.extension_note = tk.StringVar()
        self._ext_win_labels.append((
            self.label(frame, text="Cài tiện ích OpenGuard Kids", bg=canvas_bg, fg=ink_fg, size=15, bold=True),
            "canvas", "ink",
        ))
        self._ext_win_labels.append((
            self.label(
                frame,
                text="Tiện ích giúp đóng ngay trang bố mẹ vừa chặn và tính giờ học. "
                     "Tiện ích chỉ gửi tên miền của tab đang mở cho ứng dụng trên máy này.",
                bg=canvas_bg, fg=muted_fg,
            ),
            "canvas", "muted",
        ))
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
            card = tk.Frame(frame, bg=surface_bg, padx=12, pady=8)
            card.pack(fill="x", padx=12, pady=4)
            self._ext_win_cards.append(card)
            self._ext_win_labels.append((
                self.label(card, text=text, bg=surface_bg, fg=ink_fg),
                "surface", "ink",
            ))
            if button:
                self.button(card, button, action)
        self._ext_win_labels.append((
            self.label(frame, text=f"Thư mục tiện ích: {EXTENSION_DIR}", bg=canvas_bg, fg=muted_fg, size=9),
            "canvas", "muted",
        ))
        self._ext_win_labels.append((
            self.label(frame, textvariable=self.extension_note, bg=canvas_bg, fg=ink_fg, bold=True),
            "canvas", "ink",
        ))
        self._apply_board_appearance(pal)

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
        self.board.render(reply)
        extension = reply.get("browser_extension") or {}
        if extension.get("needed"):
            self.extension_status.set(
                "Đã kết nối. Trang bố mẹ vừa chặn sẽ tự đóng trong trình duyệt." if extension.get("seen") else
                "Chưa thấy tiện ích OpenGuard Kids trong Edge/Chrome. Nếu chưa cài, em bấm nút bên dưới; "
                "nếu đã cài, em mở trình duyệt là được.")
            self.extension_button.configure(text="Xem lại cách cài" if extension.get("seen") else "Hướng dẫn cài tiện ích")
            if not self.extension_box.winfo_manager():
                self.extension_box.pack(fill="x", padx=12, pady=(10, 0))
        elif self.extension_box.winfo_manager():
            self.extension_box.pack_forget()

    def show_request_updates(self, previous, current):
        pending = {row["id"] for row in previous or [] if row["status"] == "pending"}
        updated = [row for row in current or [] if row["id"] in pending and row["status"] != "pending"]
        if not updated:
            return False
        messages = []
        for row in updated:
            if row["status"] == "approved" and row["kind"] == "more_time":
                text = "Bố mẹ đã đồng ý cho em thêm giờ."
            elif row["status"] == "approved" and row["kind"] == "blocked_by_mistake":
                text = f"Bố mẹ đã mở trang {row.get('domain') or ''} cho em."
            elif row["status"] == "rejected":
                text = "Bố mẹ chưa đồng ý với yêu cầu của em."
            else:
                text = "Bố mẹ đã xem yêu cầu của em."
            messages.append(text + (f" Bố mẹ nhắn em · {row['feedback']}" if row.get("feedback") else ""))
        self.request_notice.set("\n".join(messages))
        for text in messages:
            self.board.add_log(text, "reply")
        self.balloon(messages[0] if len(messages) == 1 else
                     "Bố mẹ đã trả lời các yêu cầu của em. Mở OpenGuard Kids để đọc phản hồi.")
        return True

    def update(self):
        """GUI tick. A problem in one reply must not stop the loop: a stopped loop stops the
        pulses, the service then treats the tray as gone and the child app restarts."""
        try:
            keep_running = self._update_once()
        except tk.TclError:
            raise
        except Exception:  # noqa: BLE001
            keep_running = True
        if keep_running:
            self.root.after(100, self.update)

    def _update_once(self):
        win32gui.PumpWaitingMessages()
        if not self.visible.is_set():
            self.root.quit()
            return False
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
                    return False
        previous = self.view
        while True:
            try:
                reply = self.replies.get_nowait()
            except Empty:
                break
            if "error" in reply:
                self.feedback.set(reply["error"])
                self.board.add_log(reply["error"], "request")
                continue
            self.last_reply = time.monotonic()
            response_changed = self.show_request_updates(self.view.get("history"), reply.get("history"))
            self.view = reply
            notice = reply.get("notice")
            notice_key = (reply.get("notice_id"), notice)
            if notice and notice_key != self.last_notice:
                self.banner.set(friendly_notice(notice))
                if not (response_changed and notice == "Em có câu trả lời mới từ phụ huynh."):
                    self.board.add_log(self.banner.get(), "notice")
                    if notice.startswith("Còn ") and not self.root.winfo_viewable():
                        self.time_warning(self.banner.get())
                    else:
                        self.balloon(self.banner.get())
                self.last_notice = notice_key
            blocked = reply.get("block")
            if blocked and blocked["id"] != self.last_block:
                # Log instead of interrupting: the child stays on the page they opened.
                self.last_block = blocked["id"]
                self.block.set(block_message(blocked))
                self.board.add_log(self.block.get(), "block")
                key = (blocked.get("kind"), blocked.get("subject"))
                now = time.monotonic()
                if now - self.block_balloons.get(key, -BLOCK_BALLOON_SECONDS) >= BLOCK_BALLOON_SECONDS:
                    self.block_balloons[key] = now
                    if len(self.block_balloons) > 64:
                        self.block_balloons.pop(next(iter(self.block_balloons)))
                    self.balloon(self.block.get())
            elif not blocked and self.block.get():
                self.last_block = None
                self.block.set("")
            for result in reply.get("results", []):
                job, text = result["id"], result["message"]
                if self.last_result.get(job) != text:
                    self.last_result[job] = text
                    self.feedback.set(text)
                    if text not in ("Đang gửi yêu cầu…", "Đã tải dữ liệu mới nhất."):
                        self.board.add_log(text, "request")
                    for key, value in list(self.pending.items()):
                        if value == job and (text.startswith("Đã ") or text.startswith("Máy đã ")):
                            del self.pending[key]
            action = reply.get("action")
            if (action and action["type"] == "lock" and action["id"] != self.last_action
                    and time.monotonic() < action["deadline"] and self.visible.is_set()):
                self.last_action = action["id"]
                self.banner.set(friendly_notice(action["notice"]))
                self.board.add_log(self.banner.get(), "lock")
                self.balloon(self.banner.get())
                self.show()
                self.root.after(0 if action.get("immediate") else 450, self.apply_lock, action)
        if previous != self.view:
            self.render_status(self.view)
        if (time.monotonic() - self.last_reply > 8
                or win32ts.WTSGetActiveConsoleSessionId() != self.session):
            self.root.quit()
            return False
        return True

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
