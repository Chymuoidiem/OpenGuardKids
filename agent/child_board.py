"""Child dashboard shared by the Windows tray and the optional demo launcher."""
import ctypes
import json
from pathlib import Path
import sys
from datetime import date, datetime
from math import ceil, cos, pi, sin
import time
import tkinter as tk
from tkinter import ttk
from zoneinfo import ZoneInfo

from .notices import PRIVACY, STARTUP


def _appearance(directory):
    try:
        config = (directory / ".ogk-launcher-config.json").read_text(encoding="utf-8")
        values = json.loads(config)
        if isinstance(values, dict):
            return (str(values.get("theme")).strip().lower() == "dark",
                    str(values.get("season")).strip().lower() == "christmas")
    except (OSError, ValueError):
        pass
    return False, False


def _caption(window, dark, christmas, ink):
    if sys.platform != "win32":
        return
    try:
        window.update_idletasks()
        hwnd = ctypes.windll.user32.GetParent(window.winfo_id()) or window.winfo_id()
        caption = (0x00050604 if christmas else 0) if dark else (0x00EFF4F6 if christmas else 0x00EFF3F4)
        text = int.from_bytes(bytes.fromhex(ink[1:]), "little")

        def apply(attribute, color):
            value = ctypes.c_int(color)
            return ctypes.windll.dwmapi.DwmSetWindowAttribute(
                ctypes.c_void_p(hwnd), attribute, ctypes.byref(value), ctypes.sizeof(value))

        if apply(20, int(dark)):
            apply(19, int(dark))
        apply(35, caption)
        apply(36, text)
    except (AttributeError, OSError, ValueError, ctypes.ArgumentError):
        pass


def _palette(dark, christmas):
    # App, elevated, subtle, ink, muted, button, accent text, border.
    if dark and christmas:
        return "#040B07", "#0A1810", "#0F2217", "#EEF3F0", "#B4CABB", "#1B5C45", "#52AD8E", "#395846"
    if dark:
        return "#000000", "#0D0D0E", "#151517", "#FFFFFF", "#BAC2C8", "#386870", "#92D3D9", "#45454A"
    if christmas:
        return "#F6F4EF", "#FFFFFF", "#FAF9F5", "#16221C", "#495D53", "#165B43", "#165B43", "#D6CBB7"
    return "#F4F3EF", "#FFFFFF", "#F8F8F6", "#18181B", "#50585A", "#166534", "#166534", "#D5D5CE"



DARK, CHRISTMAS = _appearance(Path(__file__).resolve().parents[1])
CANVAS, SURFACE, SUBTLE, INK, MUTED, BUTTON, ACCENT, BORDER = _palette(DARK, CHRISTMAS)
BLUE, SKY = ("#A4D9EA", "#122833") if DARK else ("#165265", "#E4F1F4")
TEAL, MINT = (ACCENT, SUBTLE) if DARK else (ACCENT, "#E2F0E9")
AMBER, PEACH = ("#E4BF77", "#2C2315") if DARK else ("#825E18", "#FBF1DC")
ROSE, PINK = ("#FFACAB", "#321B20") if DARK else ("#991B1B", "#FBEAE8")


def style_window(window):
    _caption(window, DARK, CHRISTMAS, INK)
    style = ttk.Style(window)
    if style.theme_use() != "clam" and "clam" in style.theme_names():
        style.theme_use("clam")
    style.configure("Child.TButton", font=("Segoe UI", 11), padding=(10, 7), background=BUTTON,
                    foreground="white", bordercolor=BUTTON, lightcolor=BUTTON, darkcolor=BUTTON)
    style.map("Child.TButton", background=[("disabled", SUBTLE), ("pressed", SURFACE), ("active", MINT)],
              foreground=[("disabled", MUTED), ("pressed", INK), ("active", ACCENT)])
    style.configure("TEntry", fieldbackground=SURFACE, foreground=INK, insertcolor=INK,
                    bordercolor=BORDER, selectbackground=BUTTON, selectforeground="white")


DAYS = ("Thứ Hai", "Thứ Ba", "Thứ Tư", "Thứ Năm", "Thứ Sáu", "Thứ Bảy", "Chủ nhật")
REQUEST_STATUS = {"pending": "Đang chờ", "reviewed": "Đã xem xét", "approved": "Đã duyệt", "rejected": "Đã từ chối"}
TASK_STATUS = {"open": "Chưa gửi", "submitted": "Đang chờ duyệt", "approved": "Đã thưởng",
               "rejected": "Chưa được duyệt", "expired": "Đã hết hạn"}
STATES = {
    "waiting_tray": "Đang kết nối với khay hệ thống.",
    "waiting_policy": "Đang tải quy tắc.",
    "active": "Đã nhận quy tắc của bố mẹ.",
    "locked": "Windows đang khóa.",
    "simulated_lock": "Đang mô phỏng khóa máy.",
    "fail_open": "Chưa xác minh được kết nối. Ứng dụng đang tạm ngừng kiểm soát.",
    "stopped": "Mô phỏng đã dừng.",
}


def change_detail(row, zone):
    actions = {
        "policy.updated": "Bố mẹ đổi quy tắc", "policy.applied": "Máy đã nhận quy tắc",
        "quota.pause": "Bố mẹ tạm dừng giới hạn", "quota.pause_cancelled": "Bố mẹ bật lại giới hạn",
        "quota.task_created": "Bố mẹ giao nhiệm vụ", "quota.task_approved": "Bố mẹ duyệt nhiệm vụ",
        "quota.task_rejected": "Bố mẹ chưa duyệt nhiệm vụ", "quota.offline_reserved": "Bố mẹ giữ giờ dùng khi mất mạng",
        "agent.command_created": "Bố mẹ gửi lệnh tới máy", "agent.request_reviewed": "Bố mẹ trả lời yêu cầu",
    }
    fields = {
        "quota": "hạn mức", "schedule": "lịch", "group_budgets": "giờ từng nhóm", "access": "quyền sử dụng",
        "application_rules": "ứng dụng", "domain_rules": "website", "safesearch": "tìm kiếm an toàn",
        "warnings": "nhắc giờ", "f2": "bộ lọc", "timezone": "múi giờ",
        "default_unknown_domain_action": "trang chưa phân loại", "permanent_exceptions": "miễn lọc",
    }
    text = actions.get(row["action"], "Cập nhật quy tắc")
    if row.get("version"):
        text += f" số {row['version']}"
    changes = [fields[k] for k in row.get("changed", []) if k in fields]
    if changes:
        text += " · " + ", ".join(changes)
    return f"{datetime.fromtimestamp(row['ts'], zone):%d/%m/%Y %H:%M}  ·  {text}"


def duration(seconds):
    if seconds is None:
        return "Không giới hạn"
    hours, rest = divmod(max(0, int(seconds)), 3600)
    minutes, remainder = divmod(rest, 60)
    parts = [f"{v} {unit}" for v, unit in ((hours, "giờ"), (minutes, "phút"), (remainder, "giây")) if v]
    return " ".join(parts) or "0 phút"


def periods(slots):
    def clock(index):
        return f"{index // 2:02d}:{index % 2 * 30:02d}"

    if all(slots):
        return "Cả ngày"
    edges = [clock(i) for i, (a, b) in enumerate(zip([False] + slots, slots + [False])) if a != b]
    return ", ".join(f"{a}–{b}" for a, b in zip(edges[::2], edges[1::2])) or "Không có khung giờ"


def quota_display(view, today):
    """Keep the live estimate separate from the last synced usage (which includes study)."""
    counter = view.get("f1") or {}
    live = view.get("remaining_sec")
    if counter and view.get("state") in ("active", "locked") and not counter.get("time_uncertain"):
        live = counter.get("remaining")
    remaining = live if live is not None else today.get("remaining_sec")
    if remaining is not None:
        hours, rest = divmod(max(0, ceil(remaining)), 3600)
        clock = f"{hours:02d}:{rest // 60:02d}:{rest % 60:02d}"
    elif "remaining_sec" in today and today.get("quota_sec") is None:
        clock = "∞"
    else:
        clock = "—"
    base = today.get("quota_sec")
    total = None if base is None else base + today.get("reward_sec", 0)
    common = today.get("common_used_sec", today.get("used_sec", 0))
    fraction = min(1, common / total) if total else float(total == 0)
    return clock, fraction, total, live is not None


def web_detail(row, zone):
    def clock(stamp):
        return datetime.fromtimestamp(stamp, zone).strftime("%H:%M")

    state = row.get("state")
    if state == "paused":
        return "Bố mẹ đang tạm dừng giới hạn."
    if state == "exhausted":
        text = "Đã hết thời gian bố mẹ đặt hôm nay."
    elif state == "outside_schedule":
        if row.get("opens_at"):
            return "Ngoài khung giờ bố mẹ đặt. Mở lại lúc " + clock(row["opens_at"]) + " hôm nay."
        return row.get("reason") or "Ngoài khung giờ hôm nay."
    elif not row["allowed"]:
        return f"{row.get('actor', 'Hệ thống')} đang giới hạn nhóm này."
    elif row.get("remaining_sec") is None:
        return "Không có giới hạn riêng theo nhóm web." if state else "Theo lịch và hạn mức dùng máy."
    else:
        basis = {"study": "giờ học riêng", "group": "giờ của nhóm", "common": "giờ dùng chung",
                 "schedule": "trong khung giờ"}.get(row.get("remaining_basis"), "")
        text = f"Còn {duration(row['remaining_sec'])} {basis}."
        if row.get("remaining_basis") == "schedule" and row.get("closes_at"):
            when = " ngày mai" if row["closes_at"] == row.get("reset_at") else ""
            return text + " Đến " + clock(row["closes_at"]) + when + "."
    if row.get("reset_at"):
        text += " Đặt lại lúc " + clock(row["reset_at"]) + " ngày mai."
    return text


def app_details(report):
    """Use the same daily balances and half-hour slots as the web child view."""
    access = report["access"]
    today = report["today"]
    weekday = date.fromisoformat(today["day"]).weekday()
    groups = access["groups"]
    preset = access.get("preset")

    def status(group, *, group_row=False):
        if access["paused"]:
            return "Bố mẹ đang tạm dừng giới hạn thời gian."
        if group_row and group == "games":
            if preset == "strict":
                return "Bố mẹ đang chặn trò chơi."
            if preset == "balanced" and weekday < 5:
                return "Bố mẹ cho chơi vào cuối tuần."
        study = access.get("study_slots") if group == "education" else None
        slots = study if study is not None else report["schedule"][weekday]
        if not slots[access["slot"]]:
            return "Ngoài khung giờ. Lịch hôm nay · " + periods(slots)
        common, left = today["remaining_sec"], groups.get(group)
        if study is not None:
            basis = "giờ học riêng"
        elif left is None or common is not None and common <= left:
            left, basis = common, "giờ dùng chung"
        else:
            basis = "giờ của nhóm"
        if left == 0:
            return f"Đã hết {basis} hôm nay."
        return "Trong khung giờ. " + ("Không giới hạn thời lượng." if left is None else
                                     f"Còn {duration(left)} {basis}.")

    lines = []
    if access["default_block"]:
        lines.append("Theo quy tắc mặc định, ứng dụng cần được bố mẹ cho phép.")
    else:
        lines.append("Ứng dụng chưa có quy tắc riêng · " + status(None))
    names = {"education": "Học tập", "games": "Trò chơi"}
    for group in groups:
        lines.append(f"{names.get(group, group)} · {status(group, group_row=True)}")
    for row in access["apps"]:
        if row["action"] == "conditional":
            text = "Tùy phiên bản. Em xem thông báo khi mở ứng dụng nhé."
        elif row["action"] == "block":
            text = "Bố mẹ đã chặn."
        else:
            text = "Bố mẹ cho phép. " + status(row.get("group"))
        lines.append(f"{row['name']} · {text}" + (" " + row["reason"] if row.get("reason") else ""))
    return lines


def access_note(report, offline):
    access = report.get("access") or {}
    if offline:
        return "Đây là quy tắc lần trước. Khi có mạng, em bấm Cập nhật để kiểm tra lại nhé."
    if access.get("paused"):
        return "Bố mẹ đang tạm dừng giới hạn."
    if access.get("open") is False:
        return "Hiện ngoài giờ dùng máy. Em xem lịch bố mẹ đặt trong Quy tắc dùng máy nhé."
    if report.get("today", {}).get("remaining_sec") == 0:
        return ("Đã hết giờ chung. Em vẫn có thể học nếu còn giờ học riêng." if report.get("separate_study")
                else "Đã hết giờ dùng máy hôm nay. Em có thể xin thêm giờ.")
    return "Từng trang vẫn theo lịch, thời gian còn lại và quy tắc riêng của bố mẹ."


def scrollable(parent):
    outer = tk.Frame(parent, bg=CANVAS)
    outer.pack(fill="both", expand=True)
    canvas = tk.Canvas(outer, bg=CANVAS, highlightthickness=0, yscrollincrement=24)
    scroll = ttk.Scrollbar(outer, orient="vertical", command=canvas.yview)
    canvas.configure(yscrollcommand=scroll.set)
    scroll.pack(side="right", fill="y")
    canvas.pack(side="left", fill="both", expand=True)
    frame = tk.Frame(canvas, bg=CANVAS)
    window = canvas.create_window(0, 0, window=frame, anchor="nw")
    canvas.bind("<Configure>", lambda e: canvas.itemconfigure(window, width=e.width))
    frame.bind("<Configure>", lambda _: canvas.configure(scrollregion=canvas.bbox("all")))

    def show_focused(event):
        top = event.widget.winfo_rooty() - frame.winfo_rooty()
        bottom = top + event.widget.winfo_height()
        start = canvas.canvasy(0)
        height = max(1, frame.winfo_height())
        if top < start:
            canvas.yview_moveto(max(0, top - 12) / height)
        elif bottom > start + canvas.winfo_height():
            canvas.yview_moveto((bottom - canvas.winfo_height() + 12) / height)

    def wheel(event):
        if str(event.widget).startswith(str(outer) + "."):
            canvas.yview_scroll(-int(event.delta / 120) * 3, "units")

    parent.winfo_toplevel().bind("<MouseWheel>", wheel, add="+")
    frame.scroll_focus = show_focused
    return frame


def panel(parent, color=SURFACE, pad=14):
    """Let Tk size the content normally, painting rounded corners behind it."""
    shell = tk.Frame(parent, bg=parent["bg"])
    back = tk.Canvas(shell, bg=parent["bg"], highlightthickness=0)
    back.place(relwidth=1, relheight=1)
    body = tk.Frame(shell, bg=color)
    body.pack(fill="both", expand=True, padx=pad, pady=pad)

    def paint(event):
        w, h = event.width, event.height
        r = min(pad + 3, w / 2, h / 2)
        back.delete("all")
        back.create_polygon(r, 0, w-r, 0, w, 0, w, r, w, h-r, w, h, w-r, h, r, h, 0, h,
                            0, h-r, 0, r, 0, 0, smooth=True, fill=color)
    back.bind("<Configure>", paint)
    return body


def label(parent, text="", *, fg=INK, size=11, bold=False, **options):
    widget = tk.Label(parent, text=text, bg=parent["bg"], fg=fg, anchor="w", justify="left",
                      font=("Segoe UI", size, "bold" if bold else "normal"), wraplength=320, **options)
    widget.pack(fill="x", pady=1)
    widget.bind("<Configure>", lambda e: widget.configure(wraplength=max(40, e.width - 6)))
    return widget


def draw_star(parent):
    """Local illustration, no image files or emoji fonts needed."""
    art = tk.Canvas(parent, width=96, height=78, highlightthickness=0, bg=parent["bg"])
    art.grid(row=0, column=0, padx=(0, 8))
    if CHRISTMAS:
        for x, y in ((12, 28), (75, 15), (87, 48)):
            art.create_line(x-4, y, x+4, y, fill=AMBER, width=2)
            art.create_line(x, y-4, x, y+4, fill=AMBER, width=2)
        art.create_rectangle(43, 56, 51, 73, fill="#996338", outline="")
        for top, half, green in ((31, 31, "#186248"), (21, 24, "#218062"), (11, 17, "#32A17A")):
            art.create_polygon(47, top, 47-half, top+31, 47+half, top+31, fill=green)
        for x, y, color in ((42, 35, "#FFE278"), (57, 45, "#FF7070"), (32, 55, "#FF7070"), (60, 56, "#FFE278")):
            art.create_oval(x-3, y-3, x+3, y+3, fill=color, outline="")
        art.create_polygon(47, 2, 50, 8, 57, 9, 52, 14, 53, 21, 47, 17,
                           41, 21, 42, 14, 37, 9, 44, 8, fill="#F8C34E", outline="#BC821F")
        return
    for i, color in enumerate((ACCENT, AMBER, BLUE)):
        art.create_line(6+i*7, 43+i*10, 50, 30+i*9, width=5, capstyle="round", fill=color)
    points = []
    for i in range(10):
        angle, radius = i*pi/5 - 1.4, 31 if i % 2 == 0 else 19
        points.extend((54 + cos(angle)*radius, 38 + sin(angle)*radius))
    art.create_polygon(points, fill="#ffda62", outline="#e48b28", width=3, joinstyle="round")
    for x in (47, 61):
        art.create_oval(x-2, 34, x+2, 40, fill="#243531", outline="")
    for x in (42, 66):
        art.create_oval(x-3, 41, x+3, 45, fill="#ef8578", outline="")
    art.create_arc(49, 38, 59, 47, start=200, extent=140, style="arc", outline="#243531", width=2)
    for x, y, color in ((15, 18, ACCENT), (85, 56, "#0f958c"), (81, 12, ROSE)):
        art.create_polygon(x, y-7, x+2, y-2, x+6, y, x+2, y+2, x, y+7, x-2, y+2, x-6, y,
                           x-2, y-2, fill=color)


class ChildBoard:
    def __init__(self, parent, *, refresh, more_time, report_domain, submit_task, emergency,
                 pair=None):
        self.frame = scrollable(parent)
        self.canvas = self.frame.master
        self.refresh, self.submit_task = refresh, submit_task
        self.view = {}
        self.page = "home"
        self.banner = tk.StringVar(parent, STARTUP)
        self.feedback = tk.StringVar(parent)
        self.request_notice = tk.StringVar(parent)
        self.block = tk.StringVar(parent)

        header = self.card(self.frame, SUBTLE)
        draw_star(header)
        self.reload = self.button(header, "↻  Cập nhật", refresh, ACCENT, SURFACE)
        header.columnconfigure(1, weight=1)
        self.reload.tile.grid(row=0, column=2, padx=(6, 0))
        header.bind("<Configure>", lambda e: self.reload.tile.grid_configure(
            row=1 if e.width < 510 else 0, column=1 if e.width < 510 else 2))
        title = tk.Frame(header, bg=SUBTLE)
        title.grid(row=0, column=1, sticky="ew")
        label(title, "OpenGuard Kids   •   Đang chạy công khai", fg=TEAL, size=10, bold=True)
        self.greeting = label(title, "Xin chào, em!", size=19, bold=True)
        self.date = label(title, fg=MUTED, size=10)

        self.connection = label(self.frame, "Đang kết nối với dịch vụ…", fg=TEAL, bold=True)
        self.connection.pack_configure(padx=22, pady=(7, 0))
        self.pair = None
        if pair:
            self.pair = self.button(self.frame, "Ghép đôi với phụ huynh", pair, "white", BUTTON)

        self.alerts = tk.Frame(self.frame, bg=CANVAS)
        self.alerts.pack(fill="x", padx=14)
        for variable, color in ((self.block, AMBER), (self.feedback, ACCENT), (self.request_notice, ROSE)):
            self.message(variable, color)
        self.home = tk.Frame(self.frame, bg=CANVAS)
        self.home.pack(fill="x")
        self.detail = tk.Frame(self.frame, bg=CANVAS)
        self.back = self.button(self.detail, "←  Về trang của em", self.go_home, ACCENT, SUBTLE)
        self.back.tile.pack(fill="x", padx=14, pady=(8, 0))
        self.content = tk.Frame(self.detail, bg=CANVAS)
        self.content.pack(fill="x")
        self.build_quota()
        self.build_access()
        self.update_access({})

        actions = tk.Frame(self.home, bg=CANVAS)
        actions.pack(fill="x", padx=9, pady=(6, 0))
        self.actions = [
            self.button(actions, "＋  Xin thêm giờ", more_time, "white", BUTTON),
            self.button(actions, "⚑  Báo trang bị chặn nhầm", report_domain, AMBER, PEACH),
            self.button(actions, "✉  Yêu cầu và phản hồi", lambda: self.open("history"), ROSE, PINK),
            self.button(actions, "▥  Báo cáo của em", lambda: self.open("report"), BLUE, SKY),
            self.button(actions, "★  Nhiệm vụ của em", lambda: self.open("tasks"), TEAL, MINT),
            self.button(actions, "☷  Quy tắc dùng máy", lambda: self.open("rules"), ACCENT, SUBTLE),
        ]
        actions.bind("<Configure>", lambda e: self.layout_actions(actions, e.width))
        self.columns = 0
        notice = self.card(self.home, PEACH)
        label(notice, "Nhắc em", fg=AMBER, bold=True)
        label(notice, textvariable=self.banner)
        self.extras = tk.Frame(self.home, bg=CANVAS)
        self.extras.pack(fill="x")
        links = tk.Frame(self.home, bg=CANVAS)
        links.pack(fill="x", padx=14, pady=10)
        self.button(links, "Quyền riêng tư", lambda: self.open("privacy"), TEAL, MINT).tile.pack(
            side="left", fill="both", expand=True)
        self.button(links, "Trợ giúp 111", emergency, ROSE, PINK).tile.pack(
            side="right", fill="both", expand=True)
        self.set_enabled(False)

    def card(self, parent, color=SURFACE):
        body = panel(parent, color)
        body.master.pack(fill="x", padx=14, pady=(10, 0))
        return body

    def button(self, parent, text, command, fg, bg):
        body = panel(parent, bg, pad=8)
        widget = tk.Button(body, text=text, command=command, fg=fg, bg=bg, activebackground=BUTTON,
                           activeforeground="white", disabledforeground=MUTED, font=("Segoe UI", 11, "bold"),
                           relief="flat", bd=0, cursor="hand2", pady=5, padx=6, wraplength=220,
                           highlightthickness=1, highlightcolor=INK, highlightbackground=bg)
        widget.tile = body.master
        widget.pack(fill="both", expand=True)
        widget.bind("<Configure>", lambda e: widget.configure(wraplength=max(45, e.width - 20)))
        widget.bind("<FocusIn>", self.frame.scroll_focus)
        widget.bind("<Return>", lambda _: widget.invoke())
        widget.bind("<Enter>", lambda _: widget.configure(highlightbackground=fg))
        widget.bind("<Leave>", lambda _: widget.configure(highlightbackground=bg))
        return widget

    def layout_actions(self, area, width):
        columns = 1 if width < 465 else 2 if width < 890 else 3
        if columns == self.columns:
            return
        self.columns = columns
        for i in range(3):
            area.columnconfigure(i, weight=int(i < columns), uniform="buttons" if i < columns else "")
        for i, button in enumerate(self.actions):
            button.tile.grid(row=i // columns, column=i % columns, sticky="nsew", padx=5, pady=4)

    def message(self, variable, color):
        item = label(self.alerts, textvariable=variable, fg=color, bold=True)
        item.pack_forget()

        def toggle(*_):
            if variable.get():
                item.pack(fill="x", padx=8, pady=(5, 0))
            else:
                item.pack_forget()
        variable.trace_add("write", toggle)

    def build_access(self):
        self.access_box = tk.Frame(self.home, bg=CANVAS)
        self.access_box.pack(fill="x", padx=14, pady=(10, 0))
        self.web_cards = tk.Frame(self.access_box, bg=CANVAS)
        self.web_cards.pack(fill="x")
        self.web_cards.columnconfigure(0, weight=1, uniform="access")
        self.web_names = {}
        cards = {}
        for allowed, title, fg, bg in ((True, "✓  Web em có thể mở", TEAL, MINT),
                                       (False, "◷  Web chưa thể mở", AMBER, PEACH)):
            card = panel(self.web_cards, bg, pad=11)
            label(card, title, fg=fg, size=12, bold=True)
            cards[allowed] = card.master
            self.web_names[allowed] = label(card, fg=fg)

        def layout(event):
            narrow = event.width < 570
            self.web_cards.columnconfigure(1, weight=0 if narrow else 1, uniform="" if narrow else "access")
            cards[True].grid(row=0, column=0, sticky="nsew", padx=(0, 0 if narrow else 5))
            cards[False].grid(row=int(narrow), column=int(not narrow), sticky="nsew",
                                                     padx=(0 if narrow else 5, 0), pady=(8 if narrow else 0, 0))

        self.web_cards.bind("<Configure>", layout)
        self.access_note = label(self.access_box, fg=MUTED, size=10)
        self.access_button = self.button(self.access_box, "Xem giờ, lý do và ứng dụng  →",
                                         lambda: self.open("access"), BLUE, SKY)
        self.access_button.tile.pack(fill="x", pady=(4, 0))

    def update_access(self, report):
        rows = report.get("web_groups")
        ready = (self.view.get("enrolled") and self.view.get("version")
                 and self.view["version"] == report.get("policy_version") and rows)
        if not ready:
            self.web_cards.pack_forget()
            self.access_button.tile.pack_forget()
            self.access_note.configure(text="Đang chờ cập nhật quy tắc web và ứng dụng." if self.view.get("enrolled") else "")
            return
        if not self.web_cards.winfo_manager():
            self.web_cards.pack(fill="x", before=self.access_note)
            self.access_button.tile.pack(fill="x", pady=(4, 0))
        for allowed, widget in self.web_names.items():
            names = [r["name"].capitalize() for r in rows if r["allowed"] == allowed]
            widget.configure(text="  •  ".join(names) or "Không có nhóm nào.")
        self.access_note.configure(text=access_note(report, self.view.get("server_offline")))

    def show_access(self, report):
        if not report.get("web_groups") or self.view.get("version") != report.get("policy_version"):
            self.section("Chờ cập nhật", ["Em bấm Cập nhật để xem quy tắc mới nhất nhé."], AMBER, PEACH)
            return
        zone = ZoneInfo(report.get("timezone") or "Asia/Ho_Chi_Minh")
        label(self.content, access_note(report, self.view.get("server_offline")), fg=MUTED).pack_configure(padx=16)
        for allowed, title, fg, bg in ((True, "Web em có thể mở hôm nay", TEAL, MINT),
                                       (False, "Web chưa thể mở hôm nay", AMBER, PEACH)):
            lines = [row["name"].capitalize() + "  ·  " + web_detail(row, zone)
                     for row in report["web_groups"] if row["allowed"] == allowed]
            self.section(title, lines or ["Không có nhóm nào."], fg, bg)
        access = report.get("access")
        if not access:
            self.section("Ứng dụng", ["Chưa có thông tin ứng dụng từ máy chủ."], ACCENT, SUBTLE)
            return
        self.section("Ứng dụng và thời gian theo nhóm", app_details(report), ACCENT, SUBTLE)
        if access["sites"]:
            lines = []
            for row in access["sites"]:
                action = "Bố mẹ đã chặn" if row["action"] == "block" else "Bố mẹ cho phép"
                scope = " (kể cả tên miền con)" if row["subdomains"] else ""
                lines.append(f"{row['name']}{scope}  ·  {action}." + (" " + row["reason"] if row.get("reason") else ""))
            self.section("Trang web có quy tắc riêng", lines, BLUE, SKY)
        if access.get("shortened"):
            self.section("Danh sách dài", ["Đây là một phần danh sách. Em có thể nhờ bố mẹ xem các quy tắc còn lại trên web."], AMBER, PEACH)

    def build_quota(self):
        body = self.card(self.home)
        self.ring = tk.Canvas(body, width=160, height=160, bg=SURFACE, highlightthickness=0)
        self.ring.pack(side="left", padx=(0, 14))
        self.ring.create_oval(9, 9, 151, 151, outline=BORDER, width=10)
        self.arc = self.ring.create_arc(9, 9, 151, 151, style="arc", start=90, extent=0,
                                        outline=ACCENT, width=10)
        self.clock = self.ring.create_text(80, 73, text="—", fill=ACCENT, font=("Segoe UI", -24, "bold"))
        self.caption = self.ring.create_text(80, 99, text="Còn lại hôm nay", fill=MUTED, font=("Segoe UI", -14))
        stats = tk.Frame(body, bg=SURFACE)
        stats.pack(fill="both", expand=True)
        label(stats, "Thời gian của em", size=15, bold=True)
        metrics = tk.Frame(stats, bg=SURFACE)
        metrics.pack(fill="x", pady=4)
        metrics.columnconfigure((0, 1), weight=1, uniform="stats")
        for i, (text, fg, bg) in enumerate((("Đã dùng", BLUE, SKY), ("Hạn mức chung", ACCENT, SUBTLE))):
            cell = panel(metrics, bg, pad=8)
            cell.master.grid(row=0, column=i, sticky="nsew", padx=(0, 6) if not i else (0, 0))
            label(cell, text, fg=fg, size=10)
            value = label(cell, "—", fg=fg, bold=True)
            if i:
                self.total = value
            else:
                self.used = value
        self.bonus = label(stats, fg=TEAL, bold=True)
        self.bonus.pack_forget()
        self.schedule = label(stats)
        self.source = label(stats, fg=MUTED, size=10)
        body.bind("<Configure>", lambda e: self.ring.pack_configure(
            side="top" if e.width < 490 else "left", padx=(0, 0 if e.width < 490 else 14)))

    def set_enabled(self, enabled):
        for button in (self.reload, *self.actions[:2]):
            button.configure(state="normal" if enabled else "disabled")

    def render(self, view):
        if not view.get("enrolled"):
            # A final runner update can race with revocation. Drop the entire old profile.
            view = {key: view.get(key) for key in ("enrolled", "running", "state", "notice")}
        previous, self.view = self.view, view
        report = (view.get("transparency") or {}).get("report") or {}
        today = report.get("today") or {}
        name = report.get("nickname") or view.get("child_name") or "em"
        self.greeting.configure(text=f"Xin chào, {name}!")
        day = date.fromisoformat(today["day"]) if today.get("day") else date.today()
        self.date.configure(text=f"{DAYS[day.weekday()]}, {day:%d/%m/%Y}")
        enrolled = bool(view.get("enrolled"))
        self.set_enabled(enrolled and view.get("running", True))
        if previous.get("enrolled") and not enrolled:
            self.request_notice.set("")
            self.feedback.set("")
            self.block.set("")
            self.banner.set(STARTUP)
            self.go_home()
        if self.pair:
            if enrolled:
                self.pair.tile.pack_forget()
            elif not self.pair.tile.winfo_manager():
                self.pair.tile.pack(fill="x", padx=14, pady=(8, 0), before=self.alerts)
        if not enrolled:
            status = "Máy chưa ghép đôi với bố mẹ."
        elif view.get("server_offline"):
            status = "Chưa kết nối được máy chủ. Báo cáo là dữ liệu lần trước."
        elif not view.get("version"):
            status = "Đang chờ đồng bộ với máy chủ."
        else:
            status = "Đã kết nối máy chủ."
        if enrolled:
            status += "  " + STATES.get(view.get("state"), "")
            now = view.get("server_now") or time.time()
            if (view.get("override_until") or 0) > now:
                status += f" Đã gỡ khóa khẩn đến {datetime.fromtimestamp(view['override_until']):%H:%M}."
            if ((view.get("f1") or {}).get("pause_until") or view.get("pause_until") or 0) > now:
                status += " Bố mẹ đang tạm dừng giới hạn."
        connected = enrolled and view.get("version") and not view.get("server_offline")
        self.connection.configure(text="●  " + status, fg=TEAL if connected else AMBER)

        clock, fraction, total, live = quota_display(view, today)
        self.ring.itemconfigure(self.clock, text=clock)
        self.ring.itemconfigure(self.caption, text="Không giới hạn" if clock == "∞" else "Còn lại hôm nay")
        self.ring.itemconfigure(self.arc, extent=-359.99 * fraction)
        self.used.configure(text=duration(today["used_sec"]) if today else "—")
        self.total.configure(text=duration(total) if today else "—")
        reward = today.get("reward_sec", 0)
        details = []
        if reward:
            details.append("★  Đã thưởng " + duration(reward))
        if report.get("separate_study"):
            details.append("Giờ học riêng đã dùng " + duration(today.get("study_used_sec", 0)))
        if details:
            self.bonus.configure(text="   ·   ".join(details))
            self.bonus.pack(fill="x", before=self.schedule)
        else:
            self.bonus.pack_forget()
        schedule = report.get("schedule")
        matching = view.get("version") == report.get("policy_version")
        self.schedule.configure(text=("Lịch hôm nay  ·  " + periods(schedule[day.weekday()]) if matching
                                      else "Đang cập nhật lịch…") if schedule else "")
        source = "Đồng hồ ước tính giờ còn lại. " if live else ""
        if today:
            source += "Vòng tròn cho biết phần hạn mức chung đã dùng khi đồng bộ."
        self.source.configure(text=source)
        if any(previous.get(k) != view.get(k) for k in ("transparency", "version", "server_offline", "enrolled")):
            self.update_access(report)
        dependencies = {
            "access": ("transparency", "version", "server_offline"),
            "history": ("history", "history_shortened"),
            "tasks": ("tasks", "tasks_shortened", "enrolled", "running"),
            "report": ("transparency",), "rules": ("transparency", "exceptions", "version"),
        }
        if any(previous.get(k) != view.get(k) for k in dependencies.get(self.page, ())):
            self.render_detail()

    def go_home(self):
        self.page = "home"
        self.detail.pack_forget()
        for widget in self.content.winfo_children():
            widget.destroy()
        self.home.pack(fill="x")
        self.canvas.yview_moveto(0)

    def open(self, page):
        self.page = page
        self.home.pack_forget()
        self.detail.pack(fill="x")
        self.render_detail()
        self.canvas.yview_moveto(0)
        self.back.focus_set()
        if page != "privacy" and self.reload["state"] == "normal":
            self.refresh()

    def section(self, title, lines, fg, bg):
        card = self.card(self.content, bg)
        label(card, title, size=13, bold=True, fg=fg)
        for line in lines:
            if line:
                label(card, line)
        return card

    def render_detail(self):
        for widget in self.content.winfo_children():
            widget.destroy()
        view = self.view
        data = view.get("transparency") or {}
        report = data.get("report") or {}
        today = report.get("today") or {}
        if self.page == "privacy":
            self.section("Ứng dụng này ghi nhận gì về em?", PRIVACY.split("\n\n"), TEAL, MINT)
        elif self.page == "history":
            rows = view.get("history") or []
            self.section("Yêu cầu và phản hồi", [] if rows else ["Chưa có yêu cầu để hiển thị."], ROSE, PINK)
            if view.get("history_shortened"):
                label(self.content, "Chỉ hiện những yêu cầu gần đây nhất.")
            for row in rows:
                title = "Xin thêm giờ" if row["kind"] == "more_time" else f"Báo chặn nhầm · {row['domain']}"
                self.section(title, [REQUEST_STATUS[row["status"]],
                                     "Bố mẹ nhắn em · " + row["feedback"] if row.get("feedback") else ""], ROSE, SURFACE)
        elif self.page == "tasks":
            tasks = view.get("tasks") or []
            self.section("Nhiệm vụ của em", [] if tasks else ["Chưa có nhiệm vụ để hiển thị."], TEAL, MINT)
            if view.get("tasks_shortened"):
                label(self.content, "Danh sách dài nên chỉ hiện một phần. Em có thể nhờ bố mẹ xem thêm.")
            for row in tasks:
                card = self.section(row["title"], [row.get("description"),
                                    f"{TASK_STATUS[row['state']]}  ·  Thưởng {duration(row['reward_sec'])}"], TEAL, SURFACE)
                if row["state"] == "open" and self.reload["state"] == "normal":
                    self.button(card, "Em đã hoàn thành", lambda task=row["id"]: self.submit_task(task),
                                TEAL, MINT).tile.pack(fill="x", pady=(6, 0))
        elif not today:
            self.section("Chưa có số liệu", ["Em có thể bấm Cập nhật để thử lại."], AMBER, PEACH)
        elif self.page == "access":
            self.show_access(report)
        elif self.page == "report":
            self.section("Hôm nay em đã dùng gì?", [
                "Tổng thời gian đã dùng  ·  " + duration(today["used_sec"]),
                "Giờ học riêng đã dùng  ·  " + duration(today["study_used_sec"]) if report.get("separate_study") else "",
                "Còn lại khi đồng bộ  ·  " + duration(today["remaining_sec"]),
                "Bố mẹ đã thưởng  ·  " + duration(data.get("bonus_seconds_today", 0)),
            ], BLUE, SKY)
            self.section("Ứng dụng em dùng nhiều", [
                f"{row['name']}  ·  {duration(row['seconds'])}" for row in report.get("today_apps", [])
            ] or ["Chưa có dữ liệu."], BLUE, SURFACE)
            self.section("Nhóm website máy đã hỏi địa chỉ", [
                f"{row['name']}  ·  {row['queries']} lượt hỏi địa chỉ" for row in report.get("today_categories", [])
            ] or ["Chưa có dữ liệu."], ACCENT, SUBTLE)
            if report.get("days"):
                self.section("Tuần này em dùng máy bao lâu?", [
                    f"{date.fromisoformat(row['day']):%d/%m}  ·  {duration(row['used_sec'])}"
                    for row in report["days"] if row["day"] <= today["day"]
                ], TEAL, MINT)
                self.section("Số lần bị chặn hôm nay", [
                    f"Ứng dụng · {today['blocked_apps']} lần", f"Website · {today['blocked_domains']} lần"
                ], AMBER, PEACH)
                self.section("Ứng dụng em dùng nhiều tuần này", [
                    f"{row['name']}  ·  {duration(row['seconds'])}" for row in report["top_apps"]
                ] or ["Chưa có dữ liệu."], BLUE, SURFACE)
                self.section("Tên miền tuần này · Số lượt truy vấn DNS", [
                    f"{row['name']}  ·  {row['queries']} lượt" for row in report["top_domains"]
                ] or ["Chưa có dữ liệu."], ACCENT, SUBTLE)
                self.section("Thời gian dùng máy mỗi tuần", [
                    f"Từ {date.fromisoformat(row['week']):%d/%m}  ·  {duration(row['used_sec'])}"
                    for row in report["weeks"]
                ], TEAL, MINT)
        elif self.page == "rules":
            zone = ZoneInfo(report.get("timezone") or "Asia/Ho_Chi_Minh")
            limits = report.get("limits") or view.get("quota")
            if report.get("policy_version") != view.get("version"):
                self.section("Đang cập nhật quy tắc", ["Máy đang chờ đồng bộ với bố mẹ."], AMBER, PEACH)
            else:
                self.section("Quy tắc dùng máy", [
                    "Hạn mức dùng chung cho các máy của em.",
                    *([f"Thứ Hai đến thứ Sáu  ·  {duration(limits[0])}",
                       f"Cuối tuần  ·  {duration(limits[1])}"] if limits else []),
                    *[f"{day}  ·  {periods(slots)}" for day, slots in zip(DAYS, report.get("schedule", []))],
                ], ACCENT, SUBTLE)
                if report.get("web_groups"):
                    self.button(self.content, "Xem quy tắc web và ứng dụng  →", lambda: self.open("access"),
                                BLUE, SKY).tile.pack(fill="x", padx=14, pady=(8, 0))
            if view.get("exceptions"):
                self.section("Tài nguyên được miễn lọc", [item["subject"] for item in view["exceptions"]], TEAL, MINT)
            changes = [change_detail(row, zone) for row in report.get("changes", [])]
            self.section("Thay đổi quy tắc", changes or [
                f"Quy tắc số {version}  ·  {datetime.fromtimestamp(stamp, zone):%d/%m/%Y %H:%M}"
                for version, stamp in data.get("revisions", [])
            ] or ["Chưa có thay đổi."], ROSE, PINK)
