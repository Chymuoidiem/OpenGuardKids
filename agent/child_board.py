"""Child dashboard shared by the Windows tray and the optional demo launcher."""
from __future__ import annotations

from collections import OrderedDict, deque
import ctypes
import ctypes.wintypes as _wintypes
from datetime import date, datetime
import json
from math import atan2, ceil, cos, hypot, pi, sin
import os
from pathlib import Path
import random
import struct
import sys
import time
import tkinter as tk
from tkinter import ttk
import zlib
from zoneinfo import ZoneInfo

from .notices import PRIVACY, STARTUP

try:
    from PIL import Image as _PILImage, ImageDraw as _PILImageDraw, ImageTk as _PILImageTk

    HAS_PIL = True
except ImportError:  # pragma: no cover - .venv runs pure-stdlib 4x AA when Pillow is absent
    _PILImage = None
    _PILImageDraw = None
    _PILImageTk = None
    HAS_PIL = False

CANVAS, SURFACE, INK, MUTED = "#f7f6ff", "#ffffff", "#30245c", "#544d73"
VIOLET, LILAC = "#5037ad", "#eee8ff"
BLUE, SKY = "#145985", "#e1f3ff"
TEAL, MINT = "#126353", "#dcf8ee"
AMBER, PEACH = "#805016", "#ffefd1"
ROSE, PINK = "#9b315d", "#ffe5f1"
PURPLE = "#603cb5"

REPO_ROOT = Path(__file__).resolve().parents[1]
CHILD_PREFS_FILENAME = "child_ui_prefs.json"
SNOW_INTERVAL_MS = 38
# Widest content column (logical px). On a maximized or fullscreen window the cards stay readable
# and centred instead of stretching across the whole screen.
BOARD_MAX_WIDTH = 1120
_AA_LRU_LIMIT = 256
_GLOBAL_AA_CACHE: OrderedDict[tuple, tk.PhotoImage] = OrderedDict()

# Two Light-Mode-Only palettes:
# 1) "default": 100% original ChildBoard colors (untouched).
# 2) "christmas": Bright Snow-White (#F9FBF9/#FFFFFF) + Pine Green (#15803D) & Crimson Red (#C81E1E)
#    with ultra-thin 1px hairline borders and borderless solid action buttons (Light Mode Only).
PALETTES: dict[str, dict[str, object]] = {
    "default": {
        "dark": False,
        "christmas": False,
        "canvas": CANVAS,
        "surface": SURFACE,
        "card_alt": LILAC,
        "notice_bg": PEACH,
        "border": "",
        "border_green": "",
        "border_red": "",
        "border_notice": "",
        "shadow": "",
        "accent_line": "",
        "ink": INK,
        "muted": MUTED,
        "violet": VIOLET,
        "lilac": LILAC,
        "blue": BLUE,
        "sky": SKY,
        "teal": TEAL,
        "mint": MINT,
        "amber": AMBER,
        "peach": PEACH,
        "rose": ROSE,
        "pink": PINK,
        "purple": PURPLE,
        "connection_ok": TEAL,
        "connection_warn": AMBER,
        "feedback_fg": VIOLET,
        "bonus_fg": TEAL,
        "notice_title_fg": AMBER,
        "primary_fg": SURFACE,
        "primary_bg": PURPLE,
        "active_bg": VIOLET,
        "active_fg": SURFACE,
        "disabled_fg": "#9186ac",
        "ring_track": "#e4dcff",
        "ring_arc": "#7554d5",
        "ring_clock": VIOLET,
        "ring_caption": MUTED,
        "season_fg": VIOLET,
        "season_bg": SURFACE,
        "season_hover": LILAC,
        "season_border": "#d6ccfa",
        "reload_fg": VIOLET,
        "reload_bg": SURFACE,
        "reload_hover": LILAC,
        "reload_border": "",
        "used_bg": SKY,
        "used_fg": BLUE,
        "used_border": "",
        "total_bg": LILAC,
        "total_fg": VIOLET,
        "total_border": "",
        "web_allow_bg": MINT,
        "web_allow_fg": TEAL,
        "web_allow_border": "",
        "web_block_bg": PEACH,
        "web_block_fg": AMBER,
        "web_block_border": "",
        "access_btn_bg": SKY,
        "access_btn_fg": BLUE,
        "access_btn_hover": "#d2ebff",
        "access_btn_border": "",
        "act0_bg": PURPLE, "act0_fg": SURFACE, "act0_hover": VIOLET, "act0_border": "",
        "act1_bg": PEACH, "act1_fg": AMBER, "act1_hover": "#ffe3b3", "act1_border": "",
        "act2_bg": PINK, "act2_fg": ROSE, "act2_hover": "#ffd4e7", "act2_border": "",
        "act3_bg": SKY, "act3_fg": BLUE, "act3_hover": "#cfeaff", "act3_border": "",
        "act4_bg": MINT, "act4_fg": TEAL, "act4_hover": "#c6f2e3", "act4_border": "",
        "act5_bg": LILAC, "act5_fg": VIOLET, "act5_hover": "#e1d6ff", "act5_border": "",
        "privacy_bg": MINT, "privacy_fg": TEAL, "privacy_hover": "#c6f2e3", "privacy_border": "",
        "emergency_bg": PINK, "emergency_fg": ROSE, "emergency_hover": "#ffd4e7", "emergency_border": "",
        "dwm_caption": 0x00FFF6F7,
        "dwm_text": 0x005C2430,
    },
    "christmas": {
        "dark": False,
        "christmas": True,
        "canvas": "#F9FBF9",
        "surface": "#FFFFFF",
        "card_alt": "#FFFFFF",
        "notice_bg": "#FFFDF8",
        "border": "#DBEBE0",
        "border_green": "#B2E8C4",
        "border_red": "#F5B8B8",
        "border_notice": "#F2DADA",
        "shadow": "#EAF0EC",
        "accent_line": "",
        "ink": "#1F2937",
        "muted": "#374151",
        "violet": "#C81E1E",
        "lilac": "#FEE2E2",
        "blue": "#14532D",
        "sky": "#DCFCE7",
        "teal": "#15803D",
        "mint": "#DCFCE7",
        "amber": "#991B1B",
        "peach": "#FEF2F2",
        "rose": "#B91C1C",
        "pink": "#FEE2E2",
        "purple": "#C81E1E",
        "connection_ok": "#15803D",
        "connection_warn": "#B91C1C",
        "feedback_fg": "#C81E1E",
        "bonus_fg": "#15803D",
        "notice_title_fg": "#991B1B",
        "primary_fg": "#FFFFFF",
        "primary_bg": "#C81E1E",
        "active_bg": "#991B1B",
        "active_fg": "#FFFFFF",
        "disabled_fg": "#9CA3AF",
        "ring_track": "#DCFCE7",
        "ring_arc": "#15803D",
        "ring_clock": "#C81E1E",
        "ring_caption": "#374151",
        "season_fg": "#FFFFFF",
        "season_bg": "#C81E1E",
        "season_hover": "#B91C1C",
        "season_border": "",
        "reload_fg": "#FFFFFF",
        "reload_bg": "#15803D",
        "reload_hover": "#166534",
        "reload_border": "",
        "used_bg": "#DCFCE7",
        "used_fg": "#166534",
        "used_border": "#B2E8C4",
        "total_bg": "#FEE2E2",
        "total_fg": "#B91C1C",
        "total_border": "#F5B8B8",
        "web_allow_bg": "#DCFCE7",
        "web_allow_fg": "#14532D",
        "web_allow_border": "#B2E8C4",
        "web_block_bg": "#FEF2F2",
        "web_block_fg": "#991B1B",
        "web_block_border": "#F5B8B8",
        "access_btn_bg": "#DCFCE7",
        "access_btn_fg": "#14532D",
        "access_btn_hover": "#BBF7D0",
        "access_btn_border": "#B2E8C4",
        "act0_bg": "#C81E1E", "act0_fg": "#FFFFFF", "act0_hover": "#B91C1C", "act0_border": "",
        "act1_bg": "#15803D", "act1_fg": "#FFFFFF", "act1_hover": "#166534", "act1_border": "",
        "act2_bg": "#FEE2E2", "act2_fg": "#991B1B", "act2_hover": "#FECACA", "act2_border": "#F5B8B8",
        "act3_bg": "#DCFCE7", "act3_fg": "#14532D", "act3_hover": "#BBF7D0", "act3_border": "#B2E8C4",
        "act4_bg": "#166534", "act4_fg": "#FFFFFF", "act4_hover": "#14532D", "act4_border": "",
        "act5_bg": "#B91C1C", "act5_fg": "#FFFFFF", "act5_hover": "#991B1B", "act5_border": "",
        "privacy_bg": "#DCFCE7", "privacy_fg": "#14532D", "privacy_hover": "#BBF7D0", "privacy_border": "#B2E8C4",
        "emergency_bg": "#FEE2E2", "emergency_fg": "#991B1B", "emergency_hover": "#FECACA", "emergency_border": "#F5B8B8",
        "dwm_caption": 0x00F9FBF9,
        "dwm_text": 0x0037291F,
    },
}
# Backwards-compatible alias if any caller inspects PALETTES["christmas_light"]
PALETTES["christmas_light"] = PALETTES["christmas"]

DAYS = ("Thứ Hai", "Thứ Ba", "Thứ Tư", "Thứ Năm", "Thứ Sáu", "Thứ Bảy", "Chủ nhật")
REQUEST_STATUS = {"pending": "Đang chờ", "reviewed": "Đã xem xét", "approved": "Đã duyệt", "rejected": "Đã từ chối"}
TASK_STATUS = {"open": "Chưa gửi", "submitted": "Đã gửi · Chờ bố mẹ duyệt", "approved": "Đã thưởng",
               "rejected": "Chưa được duyệt", "expired": "Đã hết hạn"}
# An optimistic "Đã gửi" stays until the server confirms the task left "open" or this many seconds pass.
TASK_SENDING_SECONDS = 30
LOG_LIMIT = 200
# Opening a page refreshes at most this often. The device API allows 20 transparency and history
# reads a minute; fast tab switching used to hit HTTP 429 and showed "Chưa gửi được" to the child.
PAGE_REFRESH_SECONDS = 15
LOG_KINDS = {"block": "Chặn", "notice": "Nhắc", "request": "Yêu cầu", "reply": "Bố mẹ trả lời",
             "task": "Nhiệm vụ", "lock": "Khóa máy", "info": "Thông báo"}
STATES = {
    "waiting_tray": "Đang kết nối với khay hệ thống.",
    "waiting_policy": "Đang tải quy tắc.",
    "active": "Đã nhận quy tắc của bố mẹ.",
    "locked": "Windows đang khóa.",
    "simulated_lock": "Đang mô phỏng khóa máy.",
    "fail_open": "Chưa xác minh được kết nối. Ứng dụng đang tạm ngừng kiểm soát.",
    "stopped": "Mô phỏng đã dừng.",
}

_RAM_CHILD_PREFS: dict[str, object] = {"child_christmas": False, "child_theme": "light"}


def enable_windows_dpi_awareness() -> bool:
    """Enable Per-Monitor V2 High-DPI awareness before creating tk.Tk() on Windows."""
    if sys.platform != "win32":
        return False
    try:
        if ctypes.windll.user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4)):
            return True
    except Exception:
        pass
    try:
        if ctypes.windll.shcore.SetProcessDpiAwareness(2) == 0:
            return True
    except Exception:
        pass
    try:
        return bool(ctypes.windll.user32.SetProcessDPIAware())
    except Exception:
        return False


def get_window_dpr(widget) -> float:
    """Return effective display scale factor >= 1.0 (1.0=100%, 1.25=125%, 1.5=150%, 2.0=200%)."""
    try:
        dpi = float(widget.winfo_fpixels("1i"))
        if dpi > 0:
            return max(1.0, round(dpi / 96.0, 2))
    except Exception:
        pass
    return 1.0


def _hex_rgb(color: str) -> tuple[int, int, int]:
    raw = (color or "#ffffff").lstrip("#")
    if len(raw) == 3:
        raw = "".join(ch * 2 for ch in raw)
    if len(raw) != 6:
        return (255, 255, 255)
    return (int(raw[0:2], 16), int(raw[2:4], 16), int(raw[4:6], 16))


def _rgb_colorref(color: str) -> int:
    r, g, b = _hex_rgb(color)
    return (b << 16) | (g << 8) | r


def apply_tk_dwm_titlebar(window, bg_hex: str, fg_hex: str, *, dark: bool = False) -> bool:
    """Sync Windows 10/11 DWM titlebar dark attribute, caption color, and text color."""
    if sys.platform != "win32" or window is None:
        return False
    try:
        window.update_idletasks()
        wid = int(window.winfo_id())
        hwnd = int(ctypes.windll.user32.GetParent(wid) or wid)
        if not hwnd:
            return False
        dwm_set = ctypes.windll.dwmapi.DwmSetWindowAttribute
        dark_val = ctypes.c_int(1 if dark else 0)
        hr = dwm_set(ctypes.c_void_p(hwnd), 20, ctypes.byref(dark_val), ctypes.sizeof(dark_val))
        if hr != 0:
            dwm_set(ctypes.c_void_p(hwnd), 19, ctypes.byref(dark_val), ctypes.sizeof(dark_val))
        cap_val = ctypes.c_uint32(_rgb_colorref(bg_hex))
        txt_val = ctypes.c_uint32(_rgb_colorref(fg_hex))
        dwm_set(ctypes.c_void_p(hwnd), 35, ctypes.byref(cap_val), ctypes.sizeof(cap_val))
        dwm_set(ctypes.c_void_p(hwnd), 36, ctypes.byref(txt_val), ctypes.sizeof(txt_val))
        return True
    except Exception:
        return False


def resolve_child_ui_prefs_path(prefs_path: str | Path | None = None) -> Path | None:
    """Resolve Child UI preference file path; use RAM-only storage under pytest unless injected."""
    if prefs_path is not None:
        return Path(prefs_path)
    env_override = os.environ.get("OGK_CHILD_UI_PREFS")
    if env_override:
        return Path(env_override)
    if "PYTEST_CURRENT_TEST" in os.environ or "pytest" in sys.modules:
        return None
    local_app = os.environ.get("LOCALAPPDATA")
    base = Path(local_app) if local_app else (Path.home() / "AppData" / "Local")
    return base / "OpenGuardKids" / CHILD_PREFS_FILENAME


def load_child_ui_prefs(prefs_path: str | Path | None = None) -> dict[str, object]:
    """Load independent Child UI preferences (Light Mode Only) without ever touching .ogk-launcher-config.json."""
    target = resolve_child_ui_prefs_path(prefs_path)
    if target is None:
        return {"child_christmas": False, "child_theme": "light"}
    try:
        if target.is_file():
            loaded = json.loads(target.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                return {"child_christmas": bool(loaded.get("child_christmas", False)), "child_theme": "light"}
    except (OSError, ValueError):
        pass
    return {"child_christmas": False, "child_theme": "light"}


def save_child_ui_prefs(
    christmas: bool,
    theme: str = "light",
    *,
    prefs_path: str | Path | None = None,
) -> dict[str, object]:
    """Persist independent Child UI preferences (locked to Light Mode) atomically."""
    del theme  # Child UI is strictly Light Mode Only
    clean = {
        "child_christmas": bool(christmas),
        "child_theme": "light",
    }
    target = resolve_child_ui_prefs_path(prefs_path)
    if target is None:
        _RAM_CHILD_PREFS.update(clean)
        return dict(clean)
    if target.name == ".ogk-launcher-config.json":
        raise ValueError("Child UI must never overwrite .ogk-launcher-config.json")
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(clean, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(str(tmp), str(target))
    except OSError:
        pass
    return clean


def _encode_png(width: int, height: int, rows: list[bytes], *, rgba: bool = False) -> bytes:
    def chunk(tag: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)

    color_type = 6 if rgba else 2
    ihdr = struct.pack(">IIBBBBB", width, height, 8, color_type, 0, 0, 0)
    raw = b"".join(rows)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw, 1)) + chunk(b"IEND", b"")


def _cache_get(master, key: tuple) -> tk.PhotoImage | None:
    interp_key = (str(getattr(master, "tk", "")), *key)
    img = _GLOBAL_AA_CACHE.get(interp_key)
    if img is not None:
        _GLOBAL_AA_CACHE.move_to_end(interp_key)
    return img


def _cache_put(master, key: tuple, img: tk.PhotoImage) -> tk.PhotoImage:
    interp_key = (str(getattr(master, "tk", "")), *key)
    _GLOBAL_AA_CACHE[interp_key] = img
    _GLOBAL_AA_CACHE.move_to_end(interp_key)
    while len(_GLOBAL_AA_CACHE) > _AA_LRU_LIMIT:
        _GLOBAL_AA_CACHE.popitem(last=False)
    return img


def _lanczos_attr():
    resampling = getattr(_PILImage, "Resampling", None)
    return resampling.LANCZOS if resampling is not None else _PILImage.LANCZOS


def _corner_caps_aa(
    master,
    radius: int,
    fill_hex: str,
    bg_hex: str,
    border_hex: str = "",
) -> tuple[tk.PhotoImage, tk.PhotoImage, tk.PhotoImage, tk.PhotoImage] | None:
    """Return 4 supersampled (4x) rounded corner PhotoImages (tl, tr, bl, br) without halo."""
    r = max(4, int(radius))
    cache_key = ("corners", r, fill_hex, bg_hex, border_hex, HAS_PIL)
    interp_prefix = str(getattr(master, "tk", ""))
    cached = _GLOBAL_AA_CACHE.get((interp_prefix, *cache_key))
    if cached is not None:
        _GLOBAL_AA_CACHE.move_to_end((interp_prefix, *cache_key))
        return cached  # type: ignore[return-value]

    fg_rgb = _hex_rgb(fill_hex)
    bg_rgb = _hex_rgb(bg_hex)
    bd_rgb = _hex_rgb(border_hex) if border_hex else fg_rgb
    has_bd = bool(border_hex)

    try:
        if HAS_PIL:
            ss = 4
            box = r * 2
            hi = _PILImage.new("RGBA", (box * ss, box * ss), (0, 0, 0, 0))
            draw = _PILImageDraw.Draw(hi)
            draw.rounded_rectangle(
                (0, 0, box * ss - 1, box * ss - 1),
                radius=r * ss,
                fill=(*fg_rgb, 255),
                outline=(*bd_rgb, 255) if has_bd else None,
                width=ss if has_bd else 0,
            )
            lo = hi.resize((box, box), _lanczos_attr())
            base = _PILImage.new("RGBA", (box, box), (*bg_rgb, 255))
            comp = _PILImage.alpha_composite(base, lo).convert("RGB")
            crops = (
                comp.crop((0, 0, r, r)),
                comp.crop((r, 0, box, r)),
                comp.crop((0, r, r, box)),
                comp.crop((r, r, box, box)),
            )
            caps = tuple(_PILImageTk.PhotoImage(c, master=master) for c in crops)
        else:
            # Pure-stdlib 4x4 supersampled SDF corner caps (16 subsamples/pixel, < 0.3ms for r<=18)
            offsets = (0.125, 0.375, 0.625, 0.875)
            caps_list: list[tk.PhotoImage] = []
            for cy_sign, cx_sign in ((1, 1), (1, -1), (-1, 1), (-1, -1)):
                cx = float(r) if cx_sign > 0 else 0.0
                cy = float(r) if cy_sign > 0 else 0.0
                rows: list[bytes] = []
                for py in range(r):
                    row = bytearray([0])
                    for px in range(r):
                        pr = pg = pb = 0.0
                        for oy in offsets:
                            dy = (py + oy) - cy
                            for ox in offsets:
                                dx = (px + ox) - cx
                                d = hypot(dx, dy)
                                if d > r:
                                    pr += bg_rgb[0]
                                    pg += bg_rgb[1]
                                    pb += bg_rgb[2]
                                elif has_bd and d >= r - 1.05:
                                    pr += bd_rgb[0]
                                    pg += bd_rgb[1]
                                    pb += bd_rgb[2]
                                else:
                                    pr += fg_rgb[0]
                                    pg += fg_rgb[1]
                                    pb += fg_rgb[2]
                        row.extend((int(pr / 16.0 + 0.5), int(pg / 16.0 + 0.5), int(pb / 16.0 + 0.5)))
                    rows.append(bytes(row))
                caps_list.append(tk.PhotoImage(master=master, data=_encode_png(r, r, rows, rgba=False)))
            caps = (caps_list[0], caps_list[1], caps_list[2], caps_list[3])
        _GLOBAL_AA_CACHE[(interp_prefix, *cache_key)] = caps  # type: ignore[assignment]
        while len(_GLOBAL_AA_CACHE) > _AA_LRU_LIMIT:
            _GLOBAL_AA_CACHE.popitem(last=False)
        return caps  # type: ignore[return-value]
    except Exception:
        return None


def render_ring_photo(
    master,
    size: int,
    fraction: float,
    *,
    bg_hex: str,
    track_hex: str,
    arc_hex: str,
    stroke: int = 10,
) -> tk.PhotoImage | None:
    """Render a 4x supersampled anti-aliased quota progress ring PhotoImage without halo."""
    px = max(64, int(size))
    q_frac = max(0.0, min(1.0, round(float(fraction), 3)))
    key = ("ring", px, q_frac, bg_hex, track_hex, arc_hex, stroke, HAS_PIL)
    cached = _cache_get(master, key)
    if cached is not None:
        return cached

    bg = _hex_rgb(bg_hex)
    trk = _hex_rgb(track_hex)
    fg = _hex_rgb(arc_hex)
    pad = max(8.0, stroke * 0.9)

    try:
        if HAS_PIL:
            ss = 4
            hi_sz = px * ss
            hi = _PILImage.new("RGBA", (hi_sz, hi_sz), (0, 0, 0, 0))
            draw = _PILImageDraw.Draw(hi)
            m = int(round(pad * ss))
            sw = max(4, int(round(stroke * ss)))
            bbox = (m - sw // 2, m - sw // 2, hi_sz - m + sw // 2, hi_sz - m + sw // 2)
            draw.ellipse(bbox, outline=(*trk, 255), width=sw)
            if q_frac > 0.002:
                if q_frac >= 0.998:
                    draw.ellipse(bbox, outline=(*fg, 255), width=sw)
                else:
                    # PIL arc goes clockwise from 3 o'clock (0 deg); 12 o'clock is -90 deg
                    end_deg = -90.0 + 360.0 * q_frac
                    draw.arc(bbox, start=-90.0, end=end_deg, fill=(*fg, 255), width=sw)
                    rad_mid = (hi_sz * 0.5) - m
                    cap_r = sw * 0.5
                    for deg in (-90.0, end_deg):
                        ang = deg * pi / 180.0
                        cx = hi_sz * 0.5 + cos(ang) * rad_mid
                        cy = hi_sz * 0.5 + sin(ang) * rad_mid
                        draw.ellipse((cx - cap_r, cy - cap_r, cx + cap_r, cy + cap_r), fill=(*fg, 255))
            lo = hi.resize((px, px), _lanczos_attr())
            base = _PILImage.new("RGBA", (px, px), (*bg, 255))
            img = _PILImageTk.PhotoImage(_PILImage.alpha_composite(base, lo).convert("RGB"), master=master)
        else:
            cx = cy = px * 0.5
            r_mid = cx - pad
            half_w = stroke * 0.5
            end_angle = q_frac * 2.0 * pi
            end_x = cx + sin(end_angle) * r_mid
            end_y = cy - cos(end_angle) * r_mid
            start_x, start_y = cx, cy - r_mid
            rows: list[bytes] = []
            for y in range(px):
                dy = (y + 0.5) - cy
                row = bytearray([0])
                for x in range(px):
                    dx = (x + 0.5) - cx
                    d = hypot(dx, dy)
                    ring_dist = abs(d - r_mid)
                    if ring_dist >= half_w + 0.8:
                        row.extend(bg)
                        continue
                    ring_cov = max(0.0, min(1.0, half_w + 0.5 - ring_dist))
                    if q_frac <= 0.002:
                        arc_cov = 0.0
                    elif q_frac >= 0.998:
                        arc_cov = 1.0
                    else:
                        cw = atan2(dx, -dy) % (2.0 * pi)
                        if cw <= end_angle:
                            arc_cov = 1.0
                        else:
                            cap_d = min(hypot((x + 0.5) - start_x, (y + 0.5) - start_y),
                                        hypot((x + 0.5) - end_x, (y + 0.5) - end_y))
                            arc_cov = max(0.0, min(1.0, half_w + 0.5 - cap_d))
                    cr = trk[0] + (fg[0] - trk[0]) * arc_cov
                    cg = trk[1] + (fg[1] - trk[1]) * arc_cov
                    cb = trk[2] + (fg[2] - trk[2]) * arc_cov
                    row.extend((
                        int(bg[0] + (cr - bg[0]) * ring_cov + 0.5),
                        int(bg[1] + (cg - bg[1]) * ring_cov + 0.5),
                        int(bg[2] + (cb - bg[2]) * ring_cov + 0.5),
                    ))
                rows.append(bytes(row))
            img = tk.PhotoImage(master=master, data=_encode_png(px, px, rows, rgba=False))
        return _cache_put(master, key, img)
    except Exception:
        return None


def _point_in_poly(px: float, py: float, poly: list[tuple[float, float]]) -> bool:
    inside = False
    n = len(poly)
    j = n - 1
    for i in range(n):
        xi, yi = poly[i]
        xj, yj = poly[j]
        if ((yi > py) != (yj > py)) and (px < (xj - xi) * (py - yi) / (yj - yi + 1e-12) + xi):
            inside = not inside
        j = i
    return inside


def _seg_dist(px: float, py: float, ax: float, ay: float, bx: float, by: float) -> float:
    vx, vy = bx - ax, by - ay
    wx, wy = px - ax, py - ay
    denom = vx * vx + vy * vy
    t = 0.0 if denom <= 1e-9 else max(0.0, min(1.0, (wx * vx + wy * vy) / denom))
    return hypot(px - (ax + t * vx), py - (ay + t * vy))


def _rasterize_supersampled_shapes(
    master,
    width: int,
    height: int,
    bg_hex: str | None,
    shapes: list[tuple],
    *,
    cache_key: tuple,
) -> tk.PhotoImage | None:
    """Render vector shapes at 4x supersampling (PIL LANCZOS when available, pure-stdlib 4x4 SS otherwise)."""
    cached = _cache_get(master, cache_key)
    if cached is not None:
        return cached

    w, h = max(8, int(width)), max(8, int(height))
    rgba_mode = bg_hex is None
    bg_rgb = (0, 0, 0) if rgba_mode else _hex_rgb(bg_hex)

    try:
        if HAS_PIL:
            ss = 4
            hi = _PILImage.new("RGBA", (w * ss, h * ss), (0, 0, 0, 0))
            draw = _PILImageDraw.Draw(hi)
            for item in shapes:
                kind = item[0]
                if kind == "poly":
                    _, pts, fill_h, out_h, out_w = item
                    scaled = [(x * ss, y * ss) for x, y in pts]
                    draw.polygon(scaled, fill=(*_hex_rgb(fill_h), 255))
                    if out_h and out_w > 0:
                        closed = [*scaled, scaled[0]]
                        draw.line(closed, fill=(*_hex_rgb(out_h), 255), width=max(1, int(round(out_w * ss))), joint="curve")
                elif kind == "circle":
                    _, cx, cy, rad, fill_h, alpha = item
                    c_rgb = _hex_rgb(fill_h)
                    draw.ellipse(
                        ((cx - rad) * ss, (cy - rad) * ss, (cx + rad) * ss, (cy + rad) * ss),
                        fill=(*c_rgb, int(round(alpha * 255))),
                    )
                elif kind == "ellipse":
                    _, cx, cy, rx, ry, fill_h = item
                    draw.ellipse(
                        ((cx - rx) * ss, (cy - ry) * ss, (cx + rx) * ss, (cy + ry) * ss),
                        fill=(*_hex_rgb(fill_h), 255),
                    )
                elif kind == "line":
                    _, x1, y1, x2, y2, stroke_w, col_h = item
                    c_rgb = _hex_rgb(col_h)
                    sw = max(1, int(round(stroke_w * ss)))
                    draw.line((x1 * ss, y1 * ss, x2 * ss, y2 * ss), fill=(*c_rgb, 255), width=sw)
                    cr = sw * 0.5
                    for lx, ly in ((x1 * ss, y1 * ss), (x2 * ss, y2 * ss)):
                        draw.ellipse((lx - cr, ly - cr, lx + cr, ly + cr), fill=(*c_rgb, 255))
                elif kind == "smile":
                    _, cx, cy, rad, stroke_w, col_h = item
                    sw = max(1, int(round(stroke_w * ss)))
                    draw.arc(
                        ((cx - rad) * ss, (cy - rad) * ss, (cx + rad) * ss, (cy + rad) * ss),
                        start=20,
                        end=160,
                        fill=(*_hex_rgb(col_h), 255),
                        width=sw,
                    )
            lo = hi.resize((w, h), _lanczos_attr())
            if rgba_mode:
                img = _PILImageTk.PhotoImage(lo, master=master)
            else:
                base = _PILImage.new("RGBA", (w, h), (*bg_rgb, 255))
                img = _PILImageTk.PhotoImage(_PILImage.alpha_composite(base, lo).convert("RGB"), master=master)
            return _cache_put(master, cache_key, img)

        # Pure-stdlib 4x4 supersampled vector rasterizer with bounding-box culling
        prepared = []
        for item in shapes:
            kind = item[0]
            if kind == "poly":
                _, pts, fill_h, out_h, out_w = item
                xs = [p[0] for p in pts]
                ys = [p[1] for p in pts]
                pad = (out_w * 0.6) if out_h else 0.0
                edges = list(zip(pts, pts[1:] + pts[:1])) if (out_h and out_w > 0) else []
                prepared.append((
                    "poly", min(xs) - pad, min(ys) - pad, max(xs) + pad, max(ys) + pad,
                    pts, _hex_rgb(fill_h), _hex_rgb(out_h) if out_h else None, out_w * 0.5, edges,
                ))
            elif kind == "circle":
                _, cx, cy, rad, fill_h, alpha = item
                prepared.append(("circle", cx - rad, cy - rad, cx + rad, cy + rad, cx, cy, rad, _hex_rgb(fill_h), float(alpha)))
            elif kind == "ellipse":
                _, cx, cy, rx, ry, fill_h = item
                prepared.append(("ellipse", cx - rx, cy - ry, cx + rx, cy + ry, cx, cy, max(0.5, rx), max(0.5, ry), _hex_rgb(fill_h)))
            elif kind == "line":
                _, x1, y1, x2, y2, stroke_w, col_h = item
                hw = stroke_w * 0.5
                prepared.append((
                    "line", min(x1, x2) - hw, min(y1, y2) - hw, max(x1, x2) + hw, max(y1, y2) + hw,
                    x1, y1, x2, y2, hw, _hex_rgb(col_h),
                ))
            elif kind == "smile":
                _, cx, cy, rad, stroke_w, col_h = item
                hw = stroke_w * 0.5
                prepared.append((
                    "smile", cx - rad - hw, cy - hw, cx + rad + hw, cy + rad + hw,
                    cx, cy, rad, hw, _hex_rgb(col_h),
                ))

        sub = (0.125, 0.375, 0.625, 0.875)
        rows: list[bytes] = []
        for py in range(h):
            y_min, y_max = float(py), float(py + 1)
            active_y = [s for s in prepared if s[2] <= y_max and s[4] >= y_min]
            row = bytearray([0])
            for px in range(w):
                x_min, x_max = float(px), float(px + 1)
                active = [s for s in active_y if s[1] <= x_max and s[3] >= x_min]
                if not active:
                    if rgba_mode:
                        row.extend((0, 0, 0, 0))
                    else:
                        row.extend(bg_rgb)
                    continue
                acc_r = acc_g = acc_b = acc_a = 0.0
                for oy in sub:
                    sy = py + oy
                    for ox in sub:
                        sx = px + ox
                        sr, sg, sb = float(bg_rgb[0]), float(bg_rgb[1]), float(bg_rgb[2])
                        sa = 0.0 if rgba_mode else 1.0
                        for sh in active:
                            sk = sh[0]
                            if sk == "poly":
                                _, _, _, _, _, pts, f_rgb, o_rgb, hw, edges = sh
                                hit_out = False
                                if o_rgb is not None:
                                    for (ax, ay), (bx, by) in edges:
                                        if _seg_dist(sx, sy, ax, ay, bx, by) <= hw:
                                            sr, sg, sb, sa = o_rgb[0], o_rgb[1], o_rgb[2], 1.0
                                            hit_out = True
                                            break
                                if not hit_out and _point_in_poly(sx, sy, pts):
                                    sr, sg, sb, sa = f_rgb[0], f_rgb[1], f_rgb[2], 1.0
                            elif sk == "circle":
                                _, _, _, _, _, cx, cy, rad, c_rgb, alpha = sh
                                if (sx - cx) ** 2 + (sy - cy) ** 2 <= rad * rad:
                                    if alpha >= 0.999:
                                        sr, sg, sb, sa = c_rgb[0], c_rgb[1], c_rgb[2], 1.0
                                    else:
                                        out_a = alpha + sa * (1.0 - alpha)
                                        if out_a > 1e-6:
                                            sr = (c_rgb[0] * alpha + sr * sa * (1.0 - alpha)) / out_a
                                            sg = (c_rgb[1] * alpha + sg * sa * (1.0 - alpha)) / out_a
                                            sb = (c_rgb[2] * alpha + sb * sa * (1.0 - alpha)) / out_a
                                            sa = out_a
                            elif sk == "ellipse":
                                _, _, _, _, _, cx, cy, rx, ry, c_rgb = sh
                                if ((sx - cx) / rx) ** 2 + ((sy - cy) / ry) ** 2 <= 1.0:
                                    sr, sg, sb, sa = c_rgb[0], c_rgb[1], c_rgb[2], 1.0
                            elif sk == "line":
                                _, _, _, _, _, x1, y1, x2, y2, hw, c_rgb = sh
                                if _seg_dist(sx, sy, x1, y1, x2, y2) <= hw:
                                    sr, sg, sb, sa = c_rgb[0], c_rgb[1], c_rgb[2], 1.0
                            elif sk == "smile":
                                _, _, _, _, _, cx, cy, rad, hw, c_rgb = sh
                                dy = sy - cy
                                if dy >= 0.0:
                                    dx = sx - cx
                                    d = hypot(dx, dy)
                                    if abs(d - rad) <= hw and abs(dx) <= rad * 0.94:
                                        sr, sg, sb, sa = c_rgb[0], c_rgb[1], c_rgb[2], 1.0
                        if rgba_mode:
                            acc_r += sr * sa
                            acc_g += sg * sa
                            acc_b += sb * sa
                            acc_a += sa
                        else:
                            acc_r += sr
                            acc_g += sg
                            acc_b += sb
                if rgba_mode:
                    if acc_a <= 1e-4:
                        row.extend((0, 0, 0, 0))
                    else:
                        row.extend((
                            min(255, int(acc_r / acc_a + 0.5)),
                            min(255, int(acc_g / acc_a + 0.5)),
                            min(255, int(acc_b / acc_a + 0.5)),
                            min(255, int((acc_a / 16.0) * 255.0 + 0.5)),
                        ))
                else:
                    row.extend((
                        int(acc_r / 16.0 + 0.5),
                        int(acc_g / 16.0 + 0.5),
                        int(acc_b / 16.0 + 0.5),
                    ))
            rows.append(bytes(row))
        img = tk.PhotoImage(master=master, data=_encode_png(w, h, rows, rgba=rgba_mode))
        return _cache_put(master, cache_key, img)
    except Exception:
        return None


def _star_points(cx: float, cy: float, r_outer: float, r_inner: float, n_tips: int = 5, rot: float = -pi / 2) -> list[tuple[float, float]]:
    pts: list[tuple[float, float]] = []
    for i in range(n_tips * 2):
        ang = rot + i * pi / n_tips
        rad = r_outer if i % 2 == 0 else r_inner
        pts.append((cx + cos(ang) * rad, cy + sin(ang) * rad))
    return pts


def render_classic_star_photo(master, bg_hex: str, dpr: float = 1.0) -> tk.PhotoImage | None:
    """4x supersampled anti-aliased rendering of the classic ChildBoard star mascot."""
    s = max(1.0, float(dpr))
    w, h = int(round(96 * s)), int(round(78 * s))
    shapes: list[tuple] = []
    for i, color in enumerate(("#a89aff", "#f498c1", "#54ccbd")):
        shapes.append(("line", (6 + i * 7) * s, (43 + i * 10) * s, 50 * s, (30 + i * 9) * s, 5.0 * s, color))
    star_pts = []
    for i in range(10):
        angle = i * pi / 5 - 1.4
        rad = (31 if i % 2 == 0 else 19) * s
        star_pts.append((54 * s + cos(angle) * rad, 38 * s + sin(angle) * rad))
    shapes.append(("poly", star_pts, "#ffda62", "#e48b28", 2.8 * s))
    for x in (47, 61):
        shapes.append(("ellipse", x * s, 37 * s, 2.1 * s, 3.1 * s, INK))
    for x in (42, 66):
        shapes.append(("ellipse", x * s, 43 * s, 3.1 * s, 2.1 * s, "#ef8578"))
    shapes.append(("smile", 54 * s, 42 * s, 4.8 * s, 1.9 * s, INK))
    for x, y, color in ((15, 18, PURPLE), (85, 56, "#0f958c"), (81, 12, ROSE)):
        spark = [
            (x * s, (y - 7) * s), ((x + 2) * s, (y - 2) * s), ((x + 6) * s, y * s), ((x + 2) * s, (y + 2) * s),
            (x * s, (y + 7) * s), ((x - 2) * s, (y + 2) * s), ((x - 6) * s, y * s), ((x - 2) * s, (y - 2) * s),
        ]
        shapes.append(("poly", spark, color, "", 0.0))
    return _rasterize_supersampled_shapes(
        master, w, h, bg_hex, shapes, cache_key=("classic_star", w, h, bg_hex, HAS_PIL)
    )


def render_shield_photo(
    master,
    size_px: int = 38,
    *,
    bg_hex: str | None = None,
    fill_hex: str = "#4f46e5",
    border_hex: str = "#a5b4fc",
    check_hex: str = "#ffffff",
) -> tk.PhotoImage | None:
    """4x supersampled anti-aliased shield badge for Tkinter launcher header & window icon."""
    sz = max(16, int(size_px))
    s = sz / 38.0
    pts = [
        (19.0 * s, 3.2 * s),
        (32.5 * s, 8.0 * s),
        (32.5 * s, 18.8 * s),
        (28.5 * s, 27.6 * s),
        (19.0 * s, 34.6 * s),
        (9.5 * s, 27.6 * s),
        (5.5 * s, 18.8 * s),
        (5.5 * s, 8.0 * s),
    ]
    shapes: list[tuple] = [
        ("poly", pts, fill_hex, border_hex, max(1.1, 1.6 * s)),
        ("line", 13.2 * s, 19.2 * s, 17.2 * s, 23.2 * s, max(1.5, 2.5 * s), check_hex),
        ("line", 17.2 * s, 23.2 * s, 25.2 * s, 14.2 * s, max(1.5, 2.5 * s), check_hex),
    ]
    return _rasterize_supersampled_shapes(
        master, sz, sz, bg_hex, shapes,
        cache_key=("shield_badge", sz, bg_hex, fill_hex, border_hex, check_hex, HAS_PIL),
    )


def _render_bulb_photo(master, radius_px: int, color_hex: str, bg_hex: str) -> tk.PhotoImage | None:
    """4x supersampled glowing festive bulb dot."""
    r = max(3, int(radius_px))
    dim = r * 2 + 4
    c = dim * 0.5
    shapes = [
        ("circle", c, c, r + 1.2, color_hex, 0.28),
        ("circle", c, c, float(r), color_hex, 1.0),
        ("circle", c - r * 0.28, c - r * 0.28, max(0.9, r * 0.32), "#FFFFFF", 0.75),
    ]
    return _rasterize_supersampled_shapes(
        master, dim, dim, bg_hex, shapes, cache_key=("festive_bulb", dim, color_hex, bg_hex, HAS_PIL)
    )


def discover_festive_repo_assets(asset_root: Path = REPO_ROOT) -> dict[str, Path]:
    """Discover downloaded festive artwork files (.webp/.png/.gif/.svg) in the repository."""
    found: dict[str, Path] = {}
    candidates = {
        "winter_webp": asset_root / "dashboard" / "winter-light.webp",
        "desktop_svg": asset_root / "svg" / "desktop-festive-symbols.svg",
        "web_svg": asset_root / "svg" / "web-icons-and-festive-symbols.svg",
    }
    for key, path in candidates.items():
        try:
            if path.is_file() and path.stat().st_size > 0:
                found[key] = path
        except OSError:
            continue
    return found


def render_festive_motif_photo(
    master,
    motif: str,
    bg_hex: str | None,
    *,
    dpr: float = 1.0,
    asset_root: Path = REPO_ROOT,
) -> tk.PhotoImage | None:
    """Render crisp 4x supersampled festive motifs aligned with downloaded repo assets."""
    s = max(1.0, float(dpr))
    assets = discover_festive_repo_assets(asset_root)
    has_svg_bundle = "desktop_svg" in assets or "web_svg" in assets

    # Optional raster path when Pillow is installed and winter-light.webp is requested directly
    if motif == "winter_tree_raster" and HAS_PIL and "winter_webp" in assets:
        key = ("winter_webp_crop", int(round(68 * s)), bg_hex)
        cached = _cache_get(master, key)
        if cached is not None:
            return cached
        try:
            with _PILImage.open(assets["winter_webp"]) as raw_im:
                rgba = raw_im.convert("RGBA")
                cw, ch = rgba.size
                # Tree region in the bottom-right quadrant of the 1536x1024 sprite
                tree_crop = rgba.crop((int(cw * 0.56), int(ch * 0.43), cw, ch))
                target_h = int(round(68 * s))
                target_w = max(16, int(round(target_h * (tree_crop.width / max(1, tree_crop.height)))))
                resized = tree_crop.resize((target_w, target_h), _lanczos_attr())
                if bg_hex:
                    base = _PILImage.new("RGBA", (target_w, target_h), (*_hex_rgb(bg_hex), 255))
                    out = _PILImage.alpha_composite(base, resized).convert("RGB")
                else:
                    out = resized
                return _cache_put(master, key, _PILImageTk.PhotoImage(out, master=master))
        except Exception:
            pass

    if motif == "tree":
        # Lush snowy Christmas pine tree + golden star + ornaments + red & green gift boxes underneath
        w, h = int(round(92 * s)), int(round(78 * s))
        shapes = [
            ("poly", [(41 * s, 56 * s), (51 * s, 56 * s), (51 * s, 71 * s), (41 * s, 71 * s)], "#7C4A32", "#5A3320", 0.9 * s),
            ("poly", [(46 * s, 26 * s), (17 * s, 60 * s), (75 * s, 60 * s)], "#15803D", "#14532D", 1.2 * s),
            ("poly", [(22 * s, 59 * s), (34 * s, 62 * s), (46 * s, 58 * s), (58 * s, 62 * s), (70 * s, 59 * s), (74 * s, 56 * s), (18 * s, 56 * s)], "#FFFFFF", "", 0.0),
            ("poly", [(46 * s, 16 * s), (23 * s, 45 * s), (69 * s, 45 * s)], "#16A34A", "#15803D", 1.1 * s),
            ("poly", [(26 * s, 44 * s), (37 * s, 47 * s), (46 * s, 43 * s), (56 * s, 47 * s), (66 * s, 44 * s), (68 * s, 41 * s), (24 * s, 41 * s)], "#FFFFFF", "", 0.0),
            ("poly", [(46 * s, 8 * s), (29 * s, 30 * s), (63 * s, 30 * s)], "#22C55E", "#15803D", 1.0 * s),
            ("line", 32 * s, 31 * s, 59 * s, 26 * s, 2.0 * s, "#FACC15"),
            ("line", 26 * s, 46 * s, 64 * s, 38 * s, 2.1 * s, "#FACC15"),
            ("circle", 38 * s, 26 * s, 3.4 * s, "#DC2626", 1.0),
            ("circle", 54 * s, 36 * s, 3.6 * s, "#FACC15", 1.0),
            ("circle", 34 * s, 49 * s, 3.7 * s, "#C81E1E", 1.0),
            ("circle", 58 * s, 51 * s, 3.5 * s, "#EF4444", 1.0),
            ("circle", 46 * s, 39 * s, 3.1 * s, "#DC2626", 1.0),
            ("poly", _star_points(46 * s, 9 * s, 8.5 * s, 4.0 * s), "#FACC15", "#D97706", 1.2 * s),
            # Left green gift box with red ribbon
            ("poly", [(12 * s, 56 * s), (28 * s, 56 * s), (28 * s, 72 * s), (12 * s, 72 * s)], "#16A34A", "#14532D", 0.9 * s),
            ("poly", [(18.5 * s, 56 * s), (21.5 * s, 56 * s), (21.5 * s, 72 * s), (18.5 * s, 72 * s)], "#DC2626", "", 0.0),
            ("poly", [(12 * s, 62 * s), (28 * s, 62 * s), (28 * s, 65 * s), (12 * s, 65 * s)], "#DC2626", "", 0.0),
            # Right crimson gift box with gold ribbon
            ("poly", [(61 * s, 53 * s), (81 * s, 53 * s), (81 * s, 72 * s), (61 * s, 72 * s)], "#C81E1E", "#991B1B", 1.0 * s),
            ("poly", [(59 * s, 49 * s), (83 * s, 49 * s), (83 * s, 54 * s), (59 * s, 54 * s)], "#EF4444", "#B91C1C", 0.9 * s),
            ("poly", [(69 * s, 49 * s), (73 * s, 49 * s), (73 * s, 72 * s), (69 * s, 72 * s)], "#FDE047", "", 0.0),
            ("line", 67 * s, 46 * s, 71 * s, 49 * s, 2.2 * s, "#FACC15"),
            ("line", 75 * s, 46 * s, 71 * s, 49 * s, 2.2 * s, "#FACC15"),
            ("poly", _star_points(13 * s, 18 * s, 4.2 * s, 1.8 * s, 4), "#F59E0B", "", 0.0),
            ("poly", _star_points(80 * s, 18 * s, 4.0 * s, 1.7 * s, 4), "#DC2626", "", 0.0),
        ]
        return _rasterize_supersampled_shapes(
            master, w, h, bg_hex, shapes, cache_key=("motif_tree_v2", w, h, bg_hex, has_svg_bundle, HAS_PIL)
        )

    if motif == "tree_mini":
        # Mini pine tree for Web Allowed card right corner
        sz = int(round(32 * s))
        shapes = [
            ("poly", [(14 * s, 24 * s), (18 * s, 24 * s), (18 * s, 30 * s), (14 * s, 30 * s)], "#7C4A32", "", 0.0),
            ("poly", [(16 * s, 12 * s), (5 * s, 25 * s), (27 * s, 25 * s)], "#15803D", "#14532D", 0.9 * s),
            ("poly", [(16 * s, 7 * s), (8 * s, 18 * s), (24 * s, 18 * s)], "#16A34A", "#15803D", 0.8 * s),
            ("poly", _star_points(16 * s, 6 * s, 3.8 * s, 1.8 * s), "#FACC15", "#D97706", 0.7 * s),
            ("circle", 13 * s, 15 * s, 1.7 * s, "#DC2626", 1.0),
            ("circle", 19 * s, 20 * s, 1.8 * s, "#FACC15", 1.0),
            ("circle", 12 * s, 22 * s, 1.7 * s, "#EF4444", 1.0),
        ]
        return _rasterize_supersampled_shapes(
            master, sz, sz, bg_hex, shapes, cache_key=("motif_tree_mini", sz, bg_hex, HAS_PIL)
        )

    if motif in ("snowman", "snowman_mini", "snowman_wave"):
        # Super cute chubby snowman inspired by uploaded reference sheets (top hat / beanie, carrot nose, red scarf!)
        base_sz = 48 if motif == "snowman" else 26
        k = base_sz / 48.0 * s
        w, h = int(round(44 * k)), int(round(48 * k))
        beanie = motif == "snowman_wave"
        shapes = [
            # Soft shadow under snowman
            ("ellipse", 22 * k, 44.5 * k, 13 * k, 2.5 * k, "#D1E4D8" if motif == "snowman" else "#B8D9C5"),
            # Little twig arms
            ("line", 10 * k, 29 * k, 3 * k, 23 * k if beanie else 26 * k, 2.0 * k, "#78350F"),
            ("line", 34 * k, 29 * k, 41 * k, 21 * k if beanie else 25 * k, 2.0 * k, "#78350F"),
            # Lower snow body + subtle icy blue rim
            ("circle", 22 * k, 34 * k, 11.2 * k, "#BFDBFE", 1.0),
            ("circle", 21.6 * k, 33.4 * k, 10.2 * k, "#FFFFFF", 1.0),
            # Head
            ("circle", 22 * k, 19.5 * k, 8.2 * k, "#BFDBFE", 1.0),
            ("circle", 21.6 * k, 19.0 * k, 7.4 * k, "#FFFFFF", 1.0),
            # Knitted crimson scarf + fluttering tail
            ("poly", [(14 * k, 24.5 * k), (30 * k, 24.5 * k), (30 * k, 28.5 * k), (14 * k, 28.5 * k)], "#C81E1E", "#991B1B", 0.8 * k),
            ("poly", [(25 * k, 27 * k), (31 * k, 27 * k), (33 * k, 35.5 * k), (27 * k, 36 * k)], "#DC2626", "#991B1B", 0.8 * k),
            ("line", 16 * k, 26.5 * k, 28 * k, 26.5 * k, 1.4 * k, "#16A34A"),
            # Coal buttons
            ("circle", 22 * k, 32.5 * k, 1.4 * k, "#1F2937", 1.0),
            ("circle", 22 * k, 37.0 * k, 1.4 * k, "#1F2937", 1.0),
            # Cute face: eyes, rosy cheeks, carrot nose, smile
            ("circle", 19.0 * k, 17.8 * k, 1.3 * k, "#1F2937", 1.0),
            ("circle", 25.0 * k, 17.8 * k, 1.3 * k, "#1F2937", 1.0),
            ("circle", 16.8 * k, 20.2 * k, 1.5 * k, "#FCA5A5", 0.85),
            ("circle", 27.2 * k, 20.2 * k, 1.5 * k, "#FCA5A5", 0.85),
            ("poly", [(22 * k, 19.2 * k), (28.5 * k, 20.4 * k), (22 * k, 21.6 * k)], "#F97316", "#C2410C", 0.5 * k),
            ("smile", 22 * k, 20.5 * k, 2.8 * k, 1.1 * k, "#1F2937"),
        ]
        if beanie:
            # Cozy Santa/winter red beanie with white pom-pom
            shapes.extend([
                ("poly", [(14 * k, 13 * k), (22 * k, 4 * k), (30 * k, 13 * k)], "#C81E1E", "#991B1B", 0.8 * k),
                ("poly", [(13 * k, 11.5 * k), (31 * k, 11.5 * k), (31 * k, 14.5 * k), (13 * k, 14.5 * k)], "#FFFFFF", "#CBD5E1", 0.7 * k),
                ("circle", 22 * k, 4.2 * k, 2.6 * k, "#FFFFFF", 1.0),
            ])
        else:
            # Classic cute dark top hat with red ribbon & holly leaf
            shapes.extend([
                ("poly", [(12 * k, 11.5 * k), (32 * k, 11.5 * k), (32 * k, 13.8 * k), (12 * k, 13.8 * k)], "#1F2937", "", 0.0),
                ("poly", [(15.5 * k, 4 * k), (28.5 * k, 4 * k), (29.5 * k, 12 * k), (14.5 * k, 12 * k)], "#374151", "#1F2937", 0.8 * k),
                ("poly", [(15 * k, 9.5 * k), (29 * k, 9.5 * k), (29.3 * k, 11.8 * k), (14.7 * k, 11.8 * k)], "#DC2626", "", 0.0),
                ("circle", 26.5 * k, 10.6 * k, 1.5 * k, "#16A34A", 1.0),
            ])
        return _rasterize_supersampled_shapes(
            master, w, h, bg_hex, shapes, cache_key=(f"motif_{motif}", w, h, bg_hex, HAS_PIL)
        )

    if motif in ("reindeer", "reindeer_head"):
        # Cute smiling red-nosed Rudolph reindeer (full for Quota card, head for button)
        base_sz = 44 if motif == "reindeer" else 26
        k = base_sz / 44.0 * s
        w, h = int(round(44 * k)), int(round(44 * k))
        shapes = [
            # Antlers
            ("line", 16 * k, 13 * k, 10 * k, 4 * k, 2.2 * k, "#78350F"),
            ("line", 13 * k, 8 * k, 17 * k, 5 * k, 1.8 * k, "#78350F"),
            ("line", 12 * k, 9 * k, 7 * k, 8 * k, 1.8 * k, "#78350F"),
            ("line", 28 * k, 13 * k, 34 * k, 4 * k, 2.2 * k, "#78350F"),
            ("line", 31 * k, 8 * k, 27 * k, 5 * k, 1.8 * k, "#78350F"),
            ("line", 32 * k, 9 * k, 37 * k, 8 * k, 1.8 * k, "#78350F"),
            # Ears
            ("ellipse", 11 * k, 16 * k, 4.5 * k, 2.6 * k, "#92400E"),
            ("ellipse", 33 * k, 16 * k, 4.5 * k, 2.6 * k, "#92400E"),
        ]
        if motif == "reindeer":
            # Cozy body + green scarf
            shapes.extend([
                ("ellipse", 22 * k, 36 * k, 10.5 * k, 7.5 * k, "#B45309"),
                ("poly", [(13 * k, 29 * k), (31 * k, 29 * k), (31 * k, 33 * k), (13 * k, 33 * k)], "#15803D", "#14532D", 0.8 * k),
                ("circle", 22 * k, 31.5 * k, 2.2 * k, "#FACC15", 1.0),
            ])
        cy_h = 20.5 if motif == "reindeer" else 24.0
        shapes.extend([
            ("ellipse", 22 * k, cy_h * k, 11.0 * k, 9.5 * k, "#B45309"),
            ("ellipse", 22 * k, (cy_h + 3.2) * k, 7.2 * k, 5.2 * k, "#FDE68A"),
            ("circle", 17.5 * k, (cy_h - 1.5) * k, 1.5 * k, "#1F2937", 1.0),
            ("circle", 26.5 * k, (cy_h - 1.5) * k, 1.5 * k, "#1F2937", 1.0),
            ("circle", 22 * k, (cy_h + 2.0) * k, 3.3 * k, "#DC2626", 1.0),
            ("circle", 21.0 * k, (cy_h + 1.0) * k, 1.0 * k, "#FFFFFF", 0.8),
            ("smile", 22 * k, (cy_h + 4.4) * k, 2.8 * k, 1.1 * k, "#78350F"),
        ])
        return _rasterize_supersampled_shapes(
            master, w, h, bg_hex, shapes, cache_key=(f"motif_{motif}", w, h, bg_hex, HAS_PIL)
        )

    if motif in ("santa_hat", "santa_hat_mini"):
        # Playful red Santa hat with crisp bright white-cream outline (pops clearly even on red buttons!)
        sz = int(round((24 if motif == "santa_hat" else 22) * s))
        k = sz / 24.0
        outline = "#FFF5F5" if motif == "santa_hat" else "#991B1B"
        out_w = 1.35 * k if motif == "santa_hat" else 0.8 * k
        shapes = [
            ("poly", [(3 * k, 17 * k), (10 * k, 4 * k), (18 * k, 7 * k), (21 * k, 13 * k), (18 * k, 17 * k)], "#DC2626", outline, out_w),
            ("poly", [(2 * k, 16 * k), (19 * k, 16 * k), (19 * k, 20.5 * k), (2 * k, 20.5 * k)], "#FFFFFF", "#CBD5E1", 0.8 * k),
            ("circle", 20.5 * k, 12.2 * k, 2.7 * k, "#FFFFFF", 1.0),
        ]
        return _rasterize_supersampled_shapes(
            master, sz, sz, bg_hex, shapes, cache_key=(f"motif_{motif}_v2", sz, bg_hex, HAS_PIL)
        )

    if motif == "holly":
        # Green holly / mistletoe sprig with 3 crimson berries
        sz = int(round(22 * s))
        k = sz / 22.0
        shapes = [
            ("poly", [(10 * k, 11 * k), (2 * k, 7 * k), (4 * k, 14 * k), (8 * k, 16 * k)], "#15803D", "#14532D", 0.8 * k),
            ("poly", [(12 * k, 11 * k), (20 * k, 7 * k), (18 * k, 14 * k), (14 * k, 16 * k)], "#16A34A", "#14532D", 0.8 * k),
            ("circle", 9.5 * k, 9.5 * k, 2.3 * k, "#DC2626", 1.0),
            ("circle", 13.0 * k, 9.8 * k, 2.3 * k, "#C81E1E", 1.0),
            ("circle", 11.2 * k, 6.8 * k, 2.2 * k, "#EF4444", 1.0),
        ]
        return _rasterize_supersampled_shapes(
            master, sz, sz, bg_hex, shapes, cache_key=("motif_holly", sz, bg_hex, HAS_PIL)
        )

    if motif == "gingerbread_house":
        # Cute gingerbread house with snowy icing roof & candy door for Web Blocked card
        sz = int(round(34 * s))
        k = sz / 34.0
        shapes = [
            ("poly", [(6 * k, 16 * k), (28 * k, 16 * k), (28 * k, 31 * k), (6 * k, 31 * k)], "#B45309", "#78350F", 0.9 * k),
            ("poly", [(17 * k, 4 * k), (3 * k, 17 * k), (31 * k, 17 * k)], "#92400E", "#78350F", 0.9 * k),
            # Snowy white icing roof trim
            ("line", 4 * k, 16.5 * k, 17 * k, 4.5 * k, 3.0 * k, "#FFFFFF"),
            ("line", 17 * k, 4.5 * k, 30 * k, 16.5 * k, 3.0 * k, "#FFFFFF"),
            # Red arched door & glowing window
            ("poly", [(13.5 * k, 21 * k), (20.5 * k, 21 * k), (20.5 * k, 31 * k), (13.5 * k, 31 * k)], "#DC2626", "#991B1B", 0.8 * k),
            ("circle", 17 * k, 13 * k, 2.6 * k, "#FDE047", 1.0),
            ("circle", 9.5 * k, 22 * k, 1.6 * k, "#16A34A", 1.0),
            ("circle", 24.5 * k, 22 * k, 1.6 * k, "#16A34A", 1.0),
            ("circle", 17 * k, 6.2 * k, 1.5 * k, "#DC2626", 1.0),
        ]
        return _rasterize_supersampled_shapes(
            master, sz, sz, bg_hex, shapes, cache_key=("motif_gingerbread_house", sz, bg_hex, HAS_PIL)
        )

    if motif == "gingerbread_man":
        # Cute smiling gingerbread man for Tasks button (24px)
        sz = int(round(26 * s))
        k = sz / 26.0
        shapes = [
            ("line", 5 * k, 13 * k, 21 * k, 13 * k, 4.0 * k, "#B45309"),
            ("line", 10 * k, 17 * k, 8 * k, 23 * k, 4.0 * k, "#B45309"),
            ("line", 16 * k, 17 * k, 18 * k, 23 * k, 4.0 * k, "#B45309"),
            ("ellipse", 13 * k, 15.5 * k, 4.5 * k, 5.2 * k, "#B45309"),
            ("circle", 13 * k, 7.2 * k, 4.8 * k, "#B45309", 1.0),
            # Cute icing eyes, smile & red/green candy buttons
            ("circle", 11.4 * k, 6.6 * k, 0.95 * k, "#FFFFFF", 1.0),
            ("circle", 14.6 * k, 6.6 * k, 0.95 * k, "#FFFFFF", 1.0),
            ("smile", 13 * k, 7.8 * k, 2.0 * k, 0.9 * k, "#FFFFFF"),
            ("circle", 13 * k, 13.5 * k, 1.3 * k, "#DC2626", 1.0),
            ("circle", 13 * k, 17.2 * k, 1.3 * k, "#22C55E", 1.0),
        ]
        return _rasterize_supersampled_shapes(
            master, sz, sz, bg_hex, shapes, cache_key=("motif_gingerbread_man", sz, bg_hex, HAS_PIL)
        )

    if motif == "gift_green":
        # Festive green gift box with bright crimson ribbon bow for Requests button (24px)
        sz = int(round(26 * s))
        k = sz / 26.0
        shapes = [
            ("poly", [(4 * k, 10 * k), (22 * k, 10 * k), (22 * k, 23 * k), (4 * k, 23 * k)], "#15803D", "#14532D", 0.8 * k),
            ("poly", [(3 * k, 7.5 * k), (23 * k, 7.5 * k), (23 * k, 11.2 * k), (3 * k, 11.2 * k)], "#16A34A", "#14532D", 0.8 * k),
            ("poly", [(11.5 * k, 7.5 * k), (14.5 * k, 7.5 * k), (14.5 * k, 23 * k), (11.5 * k, 23 * k)], "#DC2626", "", 0.0),
            ("poly", [(4 * k, 15.0 * k), (22 * k, 15.0 * k), (22 * k, 17.8 * k), (4 * k, 17.8 * k)], "#DC2626", "", 0.0),
            ("poly", [(13 * k, 7.5 * k), (7.5 * k, 3.5 * k), (9 * k, 8.2 * k)], "#EF4444", "", 0.0),
            ("poly", [(13 * k, 7.5 * k), (18.5 * k, 3.5 * k), (17 * k, 8.2 * k)], "#EF4444", "", 0.0),
        ]
        return _rasterize_supersampled_shapes(
            master, sz, sz, bg_hex, shapes, cache_key=("motif_gift_green", sz, bg_hex, HAS_PIL)
        )

    if motif == "bell":
        # Golden Christmas bell with red bow for Rules button (24px)
        sz = int(round(26 * s))
        k = sz / 26.0
        shapes = [
            ("circle", 13 * k, 20.5 * k, 2.8 * k, "#D97706", 1.0),
            ("poly", [(13 * k, 6 * k), (5 * k, 20 * k), (21 * k, 20 * k)], "#FACC15", "#B45309", 0.9 * k),
            ("circle", 13 * k, 10.5 * k, 4.2 * k, "#FACC15", 1.0),
            ("poly", [(13 * k, 6.5 * k), (7 * k, 3.5 * k), (8 * k, 8.5 * k)], "#DC2626", "", 0.0),
            ("poly", [(13 * k, 6.5 * k), (19 * k, 3.5 * k), (18 * k, 8.5 * k)], "#DC2626", "", 0.0),
            ("circle", 13 * k, 6.8 * k, 1.8 * k, "#991B1B", 1.0),
        ]
        return _rasterize_supersampled_shapes(
            master, sz, sz, bg_hex, shapes, cache_key=("motif_bell", sz, bg_hex, HAS_PIL)
        )

    if motif == "sleigh_cluster":
        # Footer bottom-right cluster: Santa's reindeer sleigh + mini pine tree + OpenGuard shield wearing Santa hat
        w, h = int(round(126 * s)), int(round(44 * s))
        shapes = [
            # 1) Santa's red & gold sleigh (left side)
            ("line", 8 * s, 37 * s, 44 * s, 37 * s, 2.2 * s, "#D97706"),
            ("line", 44 * s, 37 * s, 49 * s, 31 * s, 2.2 * s, "#D97706"),
            ("line", 15 * s, 32 * s, 15 * s, 37 * s, 1.8 * s, "#D97706"),
            ("line", 35 * s, 32 * s, 35 * s, 37 * s, 1.8 * s, "#D97706"),
            ("poly", [(9 * s, 20 * s), (22 * s, 24 * s), (42 * s, 24 * s), (44 * s, 32 * s), (12 * s, 32 * s)], "#C81E1E", "#991B1B", 1.0 * s),
            ("line", 10 * s, 20 * s, 42 * s, 24 * s, 1.8 * s, "#FACC15"),
            # Mini gift sack & Santa hat peeking in sleigh
            ("circle", 19 * s, 19 * s, 4.8 * s, "#15803D", 1.0),
            ("circle", 29 * s, 18 * s, 4.5 * s, "#FDE68A", 1.0),
            ("poly", [(24 * s, 15 * s), (29 * s, 8 * s), (34 * s, 15 * s)], "#DC2626", "", 0.0),
            ("circle", 29 * s, 8 * s, 1.8 * s, "#FFFFFF", 1.0),
            # 2) Mini snowy Christmas tree (center)
            ("poly", [(65 * s, 33 * s), (69 * s, 33 * s), (69 * s, 39 * s), (65 * s, 39 * s)], "#7C4A32", "", 0.0),
            ("poly", [(67 * s, 16 * s), (54 * s, 34 * s), (80 * s, 34 * s)], "#15803D", "#14532D", 1.0 * s),
            ("poly", [(67 * s, 9 * s), (58 * s, 23 * s), (76 * s, 23 * s)], "#16A34A", "#15803D", 0.9 * s),
            ("poly", _star_points(67 * s, 8 * s, 4.2 * s, 1.9 * s), "#FACC15", "#D97706", 0.7 * s),
            ("circle", 64 * s, 21 * s, 1.8 * s, "#DC2626", 1.0),
            ("circle", 71 * s, 28 * s, 1.9 * s, "#FACC15", 1.0),
            ("circle", 62 * s, 30 * s, 1.8 * s, "#EF4444", 1.0),
            # 3) OpenGuard Shield wearing a tilted Santa hat (right)
            ("poly", [(102 * s, 13 * s), (114 * s, 17 * s), (114 * s, 27 * s), (110 * s, 35 * s), (102 * s, 40 * s), (94 * s, 35 * s), (90 * s, 27 * s), (90 * s, 17 * s)], "#15803D", "#14532D", 1.2 * s),
            ("line", 97 * s, 26 * s, 100.5 * s, 30 * s, 2.3 * s, "#FFFFFF"),
            ("line", 100.5 * s, 30 * s, 108 * s, 21.5 * s, 2.3 * s, "#FFFFFF"),
            # Santa hat tilted on top of shield
            ("poly", [(91 * s, 16 * s), (101 * s, 4 * s), (111 * s, 12 * s), (108 * s, 16 * s)], "#C81E1E", "#991B1B", 0.9 * s),
            ("poly", [(90 * s, 14.5 * s), (109 * s, 14.5 * s), (109 * s, 17.8 * s), (90 * s, 17.8 * s)], "#FFFFFF", "#CBD5E1", 0.7 * s),
            ("circle", 112 * s, 11.5 * s, 2.6 * s, "#FFFFFF", 1.0),
        ]
        return _rasterize_supersampled_shapes(
            master, w, h, bg_hex, shapes, cache_key=("motif_sleigh_cluster", w, h, bg_hex, HAS_PIL)
        )

    if motif == "gift_bell":
        w, h = int(round(62 * s)), int(round(36 * s))
        shapes = [
            ("circle", 22 * s, 27 * s, 4.2 * s, "#D97706", 1.0),
            ("poly", [(22 * s, 8 * s), (12 * s, 26 * s), (32 * s, 26 * s)], "#FBBF24", "#D97706", 1.2 * s),
            ("circle", 22 * s, 13 * s, 5.2 * s, "#FBBF24", 1.0),
            ("poly", [(22 * s, 9 * s), (14 * s, 5 * s), (15 * s, 12 * s)], "#DC2626", "", 0.0),
            ("poly", [(22 * s, 9 * s), (30 * s, 5 * s), (29 * s, 12 * s)], "#DC2626", "", 0.0),
            ("circle", 22 * s, 9 * s, 2.4 * s, "#991B1B", 1.0),
            ("poly", [(38 * s, 15 * s), (54 * s, 15 * s), (54 * s, 30 * s), (38 * s, 30 * s)], "#C81E1E", "#991B1B", 0.9 * s),
            ("poly", [(44.5 * s, 15 * s), (47.5 * s, 15 * s), (47.5 * s, 30 * s), (44.5 * s, 30 * s)], "#FDE047", "", 0.0),
            ("poly", [(38 * s, 21 * s), (54 * s, 21 * s), (54 * s, 24 * s), (38 * s, 24 * s)], "#FDE047", "", 0.0),
            ("line", 43 * s, 12 * s, 46 * s, 15 * s, 2.0 * s, "#FACC15"),
            ("line", 49 * s, 12 * s, 46 * s, 15 * s, 2.0 * s, "#FACC15"),
        ]
        return _rasterize_supersampled_shapes(
            master, w, h, bg_hex, shapes, cache_key=("motif_gift_bell", w, h, bg_hex, has_svg_bundle, HAS_PIL)
        )

    if motif == "stocking":
        # Cute red & snow-white Christmas stocking for Quota card top-right (~30px)
        sz = int(round(32 * s))
        k = sz / 26.0
        shapes = [
            ("poly", [(9 * k, 6 * k), (18 * k, 6 * k), (18 * k, 18 * k), (22 * k, 20 * k), (21 * k, 24 * k), (8 * k, 22 * k), (9 * k, 15 * k)], "#C81E1E", "#991B1B", 0.9 * k),
            ("circle", 19.5 * k, 21.2 * k, 3.2 * k, "#C81E1E", 1.0),
            ("poly", [(8 * k, 3 * k), (19 * k, 3 * k), (19 * k, 8 * k), (8 * k, 8 * k)], "#FFFFFF", "#CBD5E1", 0.9 * k),
            ("circle", 18 * k, 6 * k, 2.2 * k, "#15803D", 1.0),
            ("circle", 16.5 * k, 6.5 * k, 1.5 * k, "#DC2626", 1.0),
        ]
        return _rasterize_supersampled_shapes(
            master, sz, sz, bg_hex, shapes, cache_key=("motif_stocking_v2", sz, bg_hex, has_svg_bundle, HAS_PIL)
        )

    # Default small motif: "flake" — crisp icy-blue crystal snowflake
    sz = int(round(26 * s))
    cx = cy = sz * 0.5
    rad = 9.5 * s
    shapes = []
    for k in range(3):
        ang = k * pi / 3.0
        dx, dy = cos(ang) * rad, sin(ang) * rad
        shapes.append(("line", cx - dx, cy - dy, cx + dx, cy + dy, 1.8 * s, "#60A5FA"))
        for sign in (-1.0, 1.0):
            bx, by = cx + sign * dx * 0.58, cy + sign * dy * 0.58
            for off in (pi / 3.0, -pi / 3.0):
                tx = bx + sign * cos(ang + off) * (3.2 * s)
                ty = by + sign * sin(ang + off) * (3.2 * s)
                shapes.append(("line", bx, by, tx, ty, 1.3 * s, "#93C5FD"))
    shapes.append(("circle", cx, cy, 2.2 * s, "#DBEAFE", 1.0))
    return _rasterize_supersampled_shapes(
        master, sz, sz, bg_hex, shapes, cache_key=("motif_flake", sz, bg_hex, has_svg_bundle, HAS_PIL)
    )


def _render_garland_segment(master, seg_w: int, h: int, bg_hex: str, dpr: float) -> tk.PhotoImage | None:
    """4x supersampled repeatable snowy pine garland swag with baubles, candy cane & mini gift."""
    s = max(1.0, float(dpr))
    w = max(80, int(seg_w))
    hh = max(28, int(h))
    shapes: list[tuple] = []
    # Scalloped pine bough arch from left (0,4) dipping to center (w/2, 16*s) and rising to (w, 4)
    steps = 11
    for i in range(steps + 1):
        t = i / steps
        px = t * w
        py = (4.5 + 10.5 * sin(t * pi)) * s
        rad = (7.2 if i % 2 == 0 else 6.0) * s
        shapes.append(("circle", px, py, rad, "#14532D" if i % 2 == 0 else "#15803D", 1.0))
        shapes.append(("circle", px, py - 1.8 * s, rad * 0.72, "#16A34A", 0.9))
        if i % 2 == 1:
            shapes.append(("circle", px, py - 3.6 * s, rad * 0.45, "#FFFFFF", 0.92))
    # Hanging baubles (red, gold, green) + candy cane + tiny gift
    b1x, b1y = w * 0.24, 18.0 * s
    shapes.extend([
        ("line", b1x, 10 * s, b1x, b1y - 2 * s, 1.0 * s, "#D97706"),
        ("circle", b1x, b1y, 4.2 * s, "#DC2626", 1.0),
        ("circle", b1x - 1.2 * s, b1y - 1.2 * s, 1.2 * s, "#FFFFFF", 0.75),
    ])
    # Candy cane at center
    cx = w * 0.50
    shapes.extend([
        ("line", cx, 13 * s, cx, 24 * s, 2.6 * s, "#FFFFFF"),
        ("line", cx, 13 * s, cx + 4 * s, 11.5 * s, 2.4 * s, "#DC2626"),
        ("line", cx - 1 * s, 16 * s, cx + 1 * s, 17.5 * s, 1.6 * s, "#DC2626"),
        ("line", cx - 1 * s, 20.5 * s, cx + 1 * s, 22 * s, 1.6 * s, "#DC2626"),
    ])
    # Gold bauble & tiny gift at right
    b2x, b2y = w * 0.76, 18.5 * s
    shapes.extend([
        ("line", b2x, 10 * s, b2x, b2y - 2 * s, 1.0 * s, "#D97706"),
        ("circle", b2x, b2y, 4.0 * s, "#FACC15", 1.0),
        ("circle", b2x - 1.1 * s, b2y - 1.1 * s, 1.1 * s, "#FFFFFF", 0.8),
        ("circle", w * 0.37, 15.5 * s, 2.3 * s, "#EF4444", 1.0),
        ("circle", w * 0.63, 15.5 * s, 2.3 * s, "#22C55E", 1.0),
    ])
    return _rasterize_supersampled_shapes(
        master, w, hh, bg_hex, shapes, cache_key=("garland_seg", w, hh, bg_hex, HAS_PIL)
    )


def render_snow_sprites(master, *, dark: bool = False, dpr: float = 1.0) -> list[tk.PhotoImage]:
    """Build 3-layer icy-blue & white snow sprites visible on bright snow-white background."""
    del dark
    s = max(1.0, float(dpr))
    specs = (
        (max(12, int(round(16 * s))), "#60A5FA", "#FFFFFF", 0.58),
        (max(10, int(round(13 * s))), "#93C5FD", "#EFF6FF", 0.52),
        (max(6, int(round(7 * s))), "#BFDBFE", "#FFFFFF", 0.65),
    )
    sprites: list[tk.PhotoImage] = []
    for dim, halo_hex, core_hex, peak_alpha in specs:
        key = ("snow_sprite_light", dim, halo_hex, core_hex, peak_alpha)
        cached = _cache_get(master, key)
        if cached is not None:
            sprites.append(cached)
            continue
        halo = _hex_rgb(halo_hex)
        core = _hex_rgb(core_hex)
        cx = cy = dim * 0.5
        max_r = max(1.5, dim * 0.48)
        rows: list[bytes] = []
        for y in range(dim):
            row = bytearray([0])
            for x in range(dim):
                d = hypot((x + 0.5) - cx, (y + 0.5) - cy) / max_r
                if d >= 1.0:
                    row.extend((0, 0, 0, 0))
                else:
                    mix = min(1.0, d * 1.45)
                    r = int(core[0] + (halo[0] - core[0]) * mix + 0.5)
                    g = int(core[1] + (halo[1] - core[1]) * mix + 0.5)
                    b = int(core[2] + (halo[2] - core[2]) * mix + 0.5)
                    falloff = (1.0 - d * d) ** 1.5
                    a = min(255, max(0, int(round(peak_alpha * falloff * 255.0))))
                    row.extend((r, g, b, a))
            rows.append(bytes(row))
        try:
            img = tk.PhotoImage(master=master, data=_encode_png(dim, dim, rows, rgba=True))
            sprites.append(_cache_put(master, key, img))
        except Exception:
            continue
    return sprites


class _BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [
        ("biSize", _wintypes.DWORD),
        ("biWidth", _wintypes.LONG),
        ("biHeight", _wintypes.LONG),
        ("biPlanes", _wintypes.WORD),
        ("biBitCount", _wintypes.WORD),
        ("biCompression", _wintypes.DWORD),
        ("biSizeImage", _wintypes.DWORD),
        ("biXPelsPerMeter", _wintypes.LONG),
        ("biYPelsPerMeter", _wintypes.LONG),
        ("biClrUsed", _wintypes.DWORD),
        ("biClrImportant", _wintypes.DWORD),
    ]


class _BLENDFUNCTION(ctypes.Structure):
    _fields_ = [
        ("BlendOp", ctypes.c_byte),
        ("BlendFlags", ctypes.c_byte),
        ("SourceConstantAlpha", ctypes.c_byte),
        ("AlphaFormat", ctypes.c_byte),
    ]


class _Win32SnowOverlay:
    """Full-window, 100% click-through snowfall matching the Parent Desktop UI (ui/festive.js).

    Replicates ui/festive.js Light Christmas mode faithfully via Win32 UpdateLayeredWindow
    + msimg32.AlphaBlend (< 1 ms/frame):
      - Rotating double-branched 6-point icy-slate snow crystals
      - Twinkling 4-point warm gold stars (pulsing alpha)
      - Scroll-responsive parallax acceleration, wind drift & burst snowfalls
      - Live accumulating anti-aliased bottom snowbank (icy aura + white snowdrift + sky-blue rim)
    """

    BIN_SIZE = 18
    BURST_CAP = 24

    def __init__(self, target_widget, dpr: float = 1.0):
        self._target = target_widget
        self._dpr = max(1.0, float(dpr))
        self._win: tk.Toplevel | None = None
        self._hwnd = 0
        self._owner_hwnd = 0
        self._active = False
        self._paused = False
        self._after_id: str | None = None
        self._last_ts = 0.0
        self._buf_w = 0
        self._buf_h = 0
        self._last_geom: tuple[int, int, int, int] = (0, 0, 0, 0)
        self._mem_dc = 0
        self._hbmp = 0
        self._old_bmp = 0
        self._bits_ptr = 0
        self._bank_dc = 0
        self._bank_bmp = 0
        self._bank_old = 0
        self._bank_bits = 0
        self._bank_w = 0
        self._bank_h = 0
        self._bank_dirty = True
        self._bank_frame_skip = 0
        self._bin_count = 0
        self._bin_dx = float(self.BIN_SIZE)
        self._snow_map: list[float] = []
        self._snow_cap: list[float] = []
        self._scroll_vel = 0.0
        self._wind_vel = 0.0
        self._sprites: dict[str, list[tuple[int, int, int, int, int]]] = {}
        self._particles: list[dict[str, float | int | str | bool]] = []
        self._burst_pool: list[dict[str, float | int | str | bool]] = []
        self._win32_ready = False
        self._init_win32_api()

    def _init_win32_api(self) -> None:
        if sys.platform != "win32" or "PYTEST_CURRENT_TEST" in os.environ:
            return
        try:
            u = ctypes.windll.user32
            g = ctypes.windll.gdi32
            m = ctypes.windll.msimg32
            g.CreateCompatibleDC.argtypes = [_wintypes.HDC]
            g.CreateCompatibleDC.restype = _wintypes.HDC
            g.CreateDIBSection.argtypes = [
                _wintypes.HDC, ctypes.c_void_p, _wintypes.UINT,
                ctypes.POINTER(ctypes.c_void_p), _wintypes.HANDLE, _wintypes.DWORD,
            ]
            g.CreateDIBSection.restype = _wintypes.HBITMAP
            g.SelectObject.argtypes = [_wintypes.HDC, _wintypes.HGDIOBJ]
            g.SelectObject.restype = _wintypes.HGDIOBJ
            g.DeleteObject.argtypes = [_wintypes.HGDIOBJ]
            g.DeleteDC.argtypes = [_wintypes.HDC]
            u.GetDC.argtypes = [_wintypes.HWND]
            u.GetDC.restype = _wintypes.HDC
            u.ReleaseDC.argtypes = [_wintypes.HWND, _wintypes.HDC]
            u.GetParent.argtypes = [_wintypes.HWND]
            u.GetParent.restype = _wintypes.HWND
            u.GetAncestor.argtypes = [_wintypes.HWND, _wintypes.UINT]
            u.GetAncestor.restype = _wintypes.HWND
            u.SetWindowLongPtrW.argtypes = [_wintypes.HWND, ctypes.c_int, ctypes.c_ssize_t]
            u.SetWindowLongPtrW.restype = ctypes.c_ssize_t
            u.UpdateLayeredWindow.argtypes = [
                _wintypes.HWND, _wintypes.HDC, ctypes.POINTER(_wintypes.POINT),
                ctypes.POINTER(_wintypes.SIZE), _wintypes.HDC, ctypes.POINTER(_wintypes.POINT),
                _wintypes.COLORREF, ctypes.POINTER(_BLENDFUNCTION), _wintypes.DWORD,
            ]
            u.UpdateLayeredWindow.restype = _wintypes.BOOL
            m.AlphaBlend.argtypes = [
                _wintypes.HDC, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                _wintypes.HDC, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                _BLENDFUNCTION,
            ]
            m.AlphaBlend.restype = _wintypes.BOOL
            self._u, self._g, self._m = u, g, m
            self._win32_ready = True
        except Exception:
            self._win32_ready = False

    def _make_dib_sprite(self, dim: int, bgra_bytes: bytes) -> tuple[int, int, int, int, int] | None:
        sdc = self._u.GetDC(0)
        dc = self._g.CreateCompatibleDC(sdc)
        self._u.ReleaseDC(0, sdc)
        if not dc:
            return None
        bmi = _BITMAPINFOHEADER(
            biSize=ctypes.sizeof(_BITMAPINFOHEADER),
            biWidth=dim, biHeight=-dim, biPlanes=1, biBitCount=32,
        )
        bits = ctypes.c_void_p()
        hbmp = self._g.CreateDIBSection(dc, ctypes.byref(bmi), 0, ctypes.byref(bits), None, 0)
        if not hbmp or not bits.value:
            self._g.DeleteDC(dc)
            return None
        old = self._g.SelectObject(dc, hbmp)
        ctypes.memmove(bits.value, bgra_bytes, len(bgra_bytes))
        return (dc, hbmp, old, dim, dim)

    def _ensure_sprites(self) -> None:
        if self._sprites or not self._win32_ready:
            return
        s = self._dpr

        # 1) Double-branched 6-point snow crystals matching ui/festive.js drawCrystal()
        #    3 sizes x 6 rotation angles (smooth rotation, icy-slate blue #5C7C91 visible on light bg)
        for tier, base_r, stroke_rgb in (
            ("crystal_lg", 5.2, (74, 114, 146)),
            ("crystal_md", 4.1, (82, 122, 152)),
            ("crystal_sm", 3.1, (92, 130, 158)),
        ):
            frames = []
            rad = base_r * s
            dim = max(9, int(ceil(rad * 2.45)) | 1)
            cx = cy = dim * 0.5
            line_hw = max(0.55, 0.55 * s)
            aa_edge = max(1.35, 1.35 * s)
            for rot_i in range(6):
                rot = rot_i * (pi / 18.0)
                segs: list[tuple[float, float, float, float]] = []
                for k in range(3):
                    a = rot + k * (pi / 3.0)
                    ca, sa = cos(a), sin(a)
                    segs.append((cx - ca * rad, cy - sa * rad, cx + ca * rad, cy + sa * rad))
                    if base_r >= 3.3:
                        la, ra = a + pi / 3.0, a - pi / 3.0
                        tip = rad * 0.28
                        for sign in (1.0, -1.0):
                            bx, by = cx + sign * ca * rad * 0.62, cy + sign * sa * rad * 0.62
                            segs.append((bx, by, bx + sign * cos(la) * tip, by + sign * sin(la) * tip))
                            segs.append((bx, by, bx + sign * cos(ra) * tip, by + sign * sin(ra) * tip))
                        if base_r >= 4.0:
                            tip2 = rad * 0.19
                            for sign in (1.0, -1.0):
                                ix, iy = cx + sign * ca * rad * 0.36, cy + sign * sa * rad * 0.36
                                segs.append((ix, iy, ix + sign * cos(la) * tip2, iy + sign * sin(la) * tip2))
                                segs.append((ix, iy, ix + sign * cos(ra) * tip2, iy + sign * sin(ra) * tip2))
                buf = bytearray(dim * dim * 4)
                pos = 0
                for y in range(dim):
                    py = y + 0.5
                    for x in range(dim):
                        px = x + 0.5
                        md = 999.0
                        for ax, ay, bx, by in segs:
                            dd = _seg_dist(px, py, ax, ay, bx, by)
                            if dd < md:
                                md = dd
                        if md < aa_edge:
                            cov = 1.0 if md <= line_hw else (1.0 - (md - line_hw) / (aa_edge - line_hw))
                            a = max(0.0, min(1.0, cov * 0.88))
                            buf[pos] = int(stroke_rgb[2] * a + 0.5)
                            buf[pos + 1] = int(stroke_rgb[1] * a + 0.5)
                            buf[pos + 2] = int(stroke_rgb[0] * a + 0.5)
                            buf[pos + 3] = int(a * 255.0 + 0.5)
                        pos += 4
                sp = self._make_dib_sprite(dim, bytes(buf))
                if sp:
                    frames.append(sp)
            self._sprites[tier] = frames

        # 2) Twinkling 4-point warm gold stars matching ui/festive.js drawStar4() (#825E18 / #B8892D)
        star_frames = []
        star_rgb = (182, 134, 42)
        for base_r, rot in ((4.2, 0.0), (3.5, 0.20), (3.0, 0.40), (4.0, 0.60)):
            rad = base_r * s
            inner = rad * 0.34
            dim = max(9, int(ceil(rad * 2.5)) | 1)
            cx = cy = dim * 0.5
            pts = []
            for k in range(8):
                ang = rot + k * (pi / 4.0)
                rr = rad if k % 2 == 0 else inner
                pts.append((cx + cos(ang) * rr, cy + sin(ang) * rr))
            sub = (0.25, 0.75)
            buf = bytearray(dim * dim * 4)
            pos = 0
            for y in range(dim):
                for x in range(dim):
                    hits = 0
                    for oy in sub:
                        for ox in sub:
                            if _point_in_poly(x + ox, y + oy, pts):
                                hits += 1
                    if hits:
                        a = (hits / 4.0) * 0.92
                        buf[pos] = int(star_rgb[2] * a + 0.5)
                        buf[pos + 1] = int(star_rgb[1] * a + 0.5)
                        buf[pos + 2] = int(star_rgb[0] * a + 0.5)
                        buf[pos + 3] = int(a * 255.0 + 0.5)
                    pos += 4
            sp = self._make_dib_sprite(dim, bytes(buf))
            if sp:
                star_frames.append(sp)
        self._sprites["star"] = star_frames

    def _free_bank(self) -> None:
        if self._bank_dc:
            if self._bank_old:
                self._g.SelectObject(self._bank_dc, self._bank_old)
                self._bank_old = 0
            if self._bank_bmp:
                self._g.DeleteObject(self._bank_bmp)
                self._bank_bmp = 0
            self._g.DeleteDC(self._bank_dc)
            self._bank_dc = 0
        self._bank_bits = 0
        self._bank_w = 0
        self._bank_h = 0

    def _free_backbuffer(self) -> None:
        self._free_bank()
        if self._mem_dc:
            if self._old_bmp:
                self._g.SelectObject(self._mem_dc, self._old_bmp)
                self._old_bmp = 0
            if self._hbmp:
                self._g.DeleteObject(self._hbmp)
                self._hbmp = 0
            self._g.DeleteDC(self._mem_dc)
            self._mem_dc = 0
        self._bits_ptr = 0
        self._buf_w = 0
        self._buf_h = 0

    def _init_snow_grid(self, w: int, h: int) -> None:
        next_count = max(24, int(ceil(w / self.BIN_SIZE)) + 1)
        old_map = self._snow_map
        old_count = self._bin_count
        max_center = min(34.0 * self._dpr, max(18.0 * self._dpr, h * 0.044))
        max_edge = min(68.0 * self._dpr, max(36.0 * self._dpr, h * 0.088))
        next_map = [0.0] * next_count
        next_cap = [0.0] * next_count
        for i in range(next_count):
            u = i / (next_count - 1)
            edge_boost = cos(u * pi) ** 2
            hill = 0.86 + 0.14 * sin(u * pi * 3.0 + 0.6)
            cap = (max_center + (max_edge - max_center) * edge_boost) * hill
            next_cap[i] = cap
            if old_map and old_count >= 2:
                pos = u * (old_count - 1)
                i0 = int(pos)
                i1 = min(old_count - 1, i0 + 1)
                t = pos - i0
                next_map[i] = min(cap, old_map[i0] * (1.0 - t) + old_map[i1] * t)
            else:
                # Start with a gentle fresh winter dusting so the icy snowbank edge is subtly visible immediately
                next_map[i] = min(cap, (3.2 + 5.0 * edge_boost) * hill * self._dpr)
        self._bin_count = next_count
        self._bin_dx = w / max(1, next_count - 1)
        self._snow_map = next_map
        self._snow_cap = next_cap
        self._smooth_snow_step(2)
        self._bank_dirty = True

    def _sample_snow_at(self, x: float) -> float:
        if not self._snow_map or self._bin_count < 2:
            return 0.0
        pos = max(0.0, min(float(self._bin_count - 1), x / self._bin_dx))
        i0 = int(pos)
        i1 = min(self._bin_count - 1, i0 + 1)
        t = pos - i0
        return self._snow_map[i0] * (1.0 - t) + self._snow_map[i1] * t

    def _deposit_snow_at(self, x: float, amount: float) -> None:
        if not self._snow_map or self._bin_count < 3:
            return
        idx = max(0, min(self._bin_count - 1, int(round(x / self._bin_dx))))
        for offset, weight in ((-2, 0.10), (-1, 0.22), (0, 0.36), (1, 0.22), (2, 0.10)):
            b = idx + offset
            if 0 <= b < self._bin_count:
                cap = self._snow_cap[b]
                headroom = max(0.18, 1.0 - self._snow_map[b] / max(1.0, cap))
                self._snow_map[b] = min(cap, self._snow_map[b] + amount * weight * headroom)
        self._bank_dirty = True

    def _smooth_snow_step(self, passes: int = 1) -> None:
        n = self._bin_count
        if n < 3 or not self._snow_map:
            return
        sm = self._snow_map
        cap = self._snow_cap
        for _ in range(passes):
            sc = list(sm)
            for i in range(n - 1):
                diff = sc[i] - sc[i + 1]
                if diff > 1.8:
                    move = (diff - 1.8) * 0.24
                    sc[i] -= move
                    sc[i + 1] += move
                elif diff < -1.8:
                    move = (-diff - 1.8) * 0.24
                    sc[i] += move
                    sc[i + 1] -= move
            for i in range(n):
                sm[i] = cap[i] if sc[i] > cap[i] else sc[i]

    def _ensure_backbuffer(self, w: int, h: int) -> bool:
        if w <= 8 or h <= 8:
            return False
        if self._mem_dc and self._buf_w == w and self._buf_h == h:
            return True
        self._free_backbuffer()
        sdc = self._u.GetDC(0)
        dc = self._g.CreateCompatibleDC(sdc)
        self._u.ReleaseDC(0, sdc)
        if not dc:
            return False
        bmi = _BITMAPINFOHEADER(
            biSize=ctypes.sizeof(_BITMAPINFOHEADER),
            biWidth=w, biHeight=-h, biPlanes=1, biBitCount=32,
        )
        bits = ctypes.c_void_p()
        hbmp = self._g.CreateDIBSection(dc, ctypes.byref(bmi), 0, ctypes.byref(bits), None, 0)
        if not hbmp or not bits.value:
            self._g.DeleteDC(dc)
            return False
        self._old_bmp = self._g.SelectObject(dc, hbmp)
        self._mem_dc = dc
        self._hbmp = hbmp
        self._bits_ptr = int(bits.value)
        self._buf_w = w
        self._buf_h = h
        self._init_snow_grid(w, h)

        # Dedicated bottom snowbank strip DIB (<= 96px tall)
        bank_h = min(96, max(48, int(ceil(max(self._snow_cap) * 1.28)) + 8))
        sdc2 = self._u.GetDC(0)
        bdc = self._g.CreateCompatibleDC(sdc2)
        self._u.ReleaseDC(0, sdc2)
        if bdc:
            bbmi = _BITMAPINFOHEADER(
                biSize=ctypes.sizeof(_BITMAPINFOHEADER),
                biWidth=w, biHeight=-bank_h, biPlanes=1, biBitCount=32,
            )
            bbits = ctypes.c_void_p()
            bbmp = self._g.CreateDIBSection(bdc, ctypes.byref(bbmi), 0, ctypes.byref(bbits), None, 0)
            if bbmp and bbits.value:
                self._bank_old = self._g.SelectObject(bdc, bbmp)
                self._bank_dc = bdc
                self._bank_bmp = bbmp
                self._bank_bits = int(bbits.value)
                self._bank_w = w
                self._bank_h = bank_h
                self._bank_dirty = True
            else:
                self._g.DeleteDC(bdc)
        return True

    def _rebuild_snowbank_dib(self) -> None:
        """Render the exact 3-layer Light-mode snowbank from ui/festive.js onto the bottom strip DIB."""
        if not self._bank_dc or not self._bank_bits or not self._snow_map:
            return
        w, bh = self._bank_w, self._bank_h
        peak = max(self._snow_map)
        if peak < 0.25:
            ctypes.memset(self._bank_bits, 0, w * bh * 4)
            self._bank_dirty = False
            return

        # Pre-sample smooth snow surface height & aura height per column (every 2px for ultra-fast <0.5ms rebuild)
        sm = self._snow_map
        n_bins = self._bin_count
        inv_dx = 1.0 / max(1.0, self._bin_dx)
        step = 2
        cols = (w + step - 1) // step
        main_y = [float(bh)] * cols
        aura_y = [float(bh)] * cols
        for ci in range(cols):
            x = ci * step
            pos = x * inv_dx
            if pos >= n_bins - 1:
                hv = sm[n_bins - 1]
            else:
                i0 = int(pos)
                t = pos - i0
                hv = sm[i0] * (1.0 - t) + sm[i0 + 1] * t
            if hv > 0.08:
                main_y[ci] = max(2.0, bh - hv)
                ripple = sin(pos * 0.42 + 1.35) * min(1.4, hv * 0.22)
                aura_y[ci] = max(0.0, bh - max(0.0, hv * 1.22 + ripple))

        # Colors matching ui/festive.js renderSnowbank(isLight=True):
        # Aura: rgba(156, 210, 246, 0.58)
        # Body: linear gradient rgba(255,255,255,0.99) -> rgba(226,243,255,0.97)
        # Rim : rgba(66, 168, 232, 0.95), width ~2px
        aura_px = bytes((int(246 * 0.58), int(210 * 0.58), int(156 * 0.58), int(255 * 0.58)))
        rim_px = bytes((int(232 * 0.95), int(168 * 0.95), int(66 * 0.95), int(255 * 0.95)))
        zero_px = b"\x00\x00\x00\x00"
        buf = bytearray(w * bh * 4)
        top_row = max(0, int(min(aura_y)) - 1)
        span = max(1.0, bh - top_row)

        for y in range(top_row, bh):
            grad_t = (y - top_row) / span
            br = int((255 + (226 - 255) * grad_t) * 0.98)
            bg = int((255 + (243 - 255) * grad_t) * 0.98)
            bb = int(255 * 0.98)
            body_px = bytes((bb, bg, br, 250))
            row_off = y * w * 4
            yf = float(y)
            for ci in range(cols):
                my = main_y[ci]
                ay = aura_y[ci]
                if yf < ay - 1.0:
                    continue
                if yf >= my + 1.6:
                    px = body_px
                elif yf >= my - 0.6:
                    px = rim_px
                elif yf >= ay:
                    px = aura_px
                else:
                    cov = max(0.0, min(1.0, yf - (ay - 1.0))) * 0.58
                    px = bytes((int(246 * cov), int(210 * cov), int(156 * cov), int(255 * cov)))
                off = row_off + (ci * step) * 4
                buf[off : off + 4] = px
                if off + 8 <= row_off + w * 4:
                    buf[off + 4 : off + 8] = px
        ctypes.memmove(self._bank_bits, bytes(buf), len(buf))
        self._bank_dirty = False

    def _make_particle(self, w: int, h: int, rng: random.Random, *, random_y: bool, is_burst: bool) -> dict[str, float | int | str | bool]:
        roll = rng.random()
        if is_burst:
            kind = "crystal_lg" if roll < 0.45 else "crystal_md"
        elif roll < 0.22:
            kind = "star"
        elif roll < 0.50:
            kind = "crystal_lg"
        elif roll < 0.78:
            kind = "crystal_md"
        else:
            kind = "crystal_sm"
        return {
            "kind": kind,
            "x": rng.uniform(0.0, float(w)),
            "y": rng.uniform(0.0, float(h)) if random_y else -10.0 - rng.uniform(0.0, 24.0),
            "vy": (rng.uniform(0.60, 1.25) if is_burst else rng.uniform(0.26, 0.68)) * self._dpr,
            "depth": rng.uniform(0.9, 1.5) if is_burst else rng.uniform(0.6, 1.25),
            "amp": rng.uniform(0.16, 0.48) * self._dpr,
            "freq": rng.uniform(0.006, 0.014),
            "phase": rng.uniform(0.0, 2.0 * pi),
            "rot": rng.uniform(0.0, 6.0),
            "rot_speed": rng.uniform(-0.045, 0.045),
            "alpha": rng.uniform(0.65, 1.0) if is_burst else rng.uniform(0.54, 0.96),
            "burst": is_burst,
            "active": not is_burst,
        }

    def _ensure_particles(self, w: int, h: int) -> None:
        target = max(24, min(64, int(round((w * h) / 26000))))
        if not self._particles:
            rng = random.Random(20261225)
            self._particles = [self._make_particle(w, h, rng, random_y=True, is_burst=False) for _ in range(target)]
            self._burst_pool = [self._make_particle(w, h, rng, random_y=False, is_burst=True) for _ in range(self.BURST_CAP)]
            return
        # On resize / Maximize: rescale particle pool & spread particles across the full new viewport
        rng = random.Random()
        while len(self._particles) < target:
            self._particles.append(self._make_particle(w, h, rng, random_y=True, is_burst=False))
        if len(self._particles) > target:
            del self._particles[target:]
        for p in self._particles:
            if float(p["x"]) > w:
                p["x"] = rng.uniform(0.0, float(w))
            if float(p["y"]) > h:
                p["y"] = rng.uniform(0.0, float(h))

    def apply_scroll_impulse(self, dy: float) -> None:
        """Scroll-responsive parallax acceleration & snow burst matching ui/festive.js."""
        if not self._active or self._paused or self._buf_w <= 0:
            return
        if dy > 1.5:
            clamped = min(dy, 110.0)
            self._scroll_vel = min(18.0, self._scroll_vel + clamped * 0.085)
            self._wind_vel = max(-2.2, min(2.2, self._wind_vel + (random.random() - 0.5) * 0.45))
            spawn_n = min(6, max(1, int(round(clamped / 18.0))))
            spawned = 0
            for bf in self._burst_pool:
                if spawned >= spawn_n:
                    break
                if not bf["active"]:
                    bf["active"] = True
                    bf["x"] = random.uniform(0.0, float(self._buf_w))
                    bf["y"] = -8.0 - random.uniform(0.0, self._buf_h * 0.12)
                    bf["phase"] = random.uniform(0.0, 2.0 * pi)
                    bf["vy"] = random.uniform(0.65, 1.35) * self._dpr
                    spawned += 1
            # Subtle snowbank settle on scroll
            ratio = min(0.015, clamped * 0.00014)
            if self._snow_map and ratio > 0:
                for i in range(self._bin_count):
                    floor = self._snow_cap[i] * 0.72
                    if self._snow_map[i] > floor:
                        self._snow_map[i] = floor + (self._snow_map[i] - floor) * (1.0 - ratio * 0.45)
                self._bank_dirty = True
        elif dy < -1.5:
            self._scroll_vel = max(-2.2, self._scroll_vel + max(dy, -60.0) * 0.025)

    def _sync_hwnd(self) -> None:
        """Follow the overlay's current outer window and keep it layered and click-through.

        Tk destroys and recreates that window when the board is maximized, made fullscreen or
        reopened. The new one has none of the extended styles: the snow vanished and a plain
        window lay over the board and took the mouse clicks."""
        wid = int(self._win.winfo_id())
        # Resolve the TRUE outer TkTopLevel Win32 HWND (winfo_id() is the inner TkChild frame!)
        hwnd = int(self._u.GetAncestor(wid, 2) or self._u.GetParent(wid) or wid)
        board = int(self._u.GetAncestor(int(self._target.winfo_id()), 2) or 0)
        if (hwnd, board) == (self._hwnd, self._owner_hwnd):
            return
        # GWLP_HWNDPARENT: an owned window stays in front of the board. Tk does not set the owner of a
        # borderless window, so a click on the board used to bring it in front of the snow.
        self._u.SetWindowLongPtrW(hwnd, -8, board)
        self._owner_hwnd = board
        ex = int(self._u.GetWindowLongW(hwnd, -20))
        # WS_EX_LAYERED | WS_EX_TRANSPARENT (click-through) | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW
        self._u.SetWindowLongW(hwnd, -20, ex | 0x00080000 | 0x00000020 | 0x08000000 | 0x00000080)
        self._hwnd = hwnd

    def start(self) -> bool:
        if not self._win32_ready:
            return False
        self._active = True
        self._paused = False
        try:
            if not self._target.winfo_exists() or not self._target.winfo_ismapped():
                return False
            top = self._target.winfo_toplevel()
            rx = int(self._target.winfo_rootx())
            ry = int(self._target.winfo_rooty())
            w = max(64, int(self._target.winfo_width()))
            h = max(64, int(self._target.winfo_height()))
            if self._win is None or not self._win.winfo_exists():
                ov = tk.Toplevel(top)
                ov.overrideredirect(True)
                ov.transient(top)
                ov.geometry(f"{w}x{h}+{rx}+{ry}")
                ov.withdraw()
                ov.update_idletasks()
                self._win = ov
                self._hwnd = 0
                self._sync_hwnd()
                ov.deiconify()
                self._last_geom = (w, h, rx, ry)
            else:
                self._win.geometry(f"{w}x{h}+{rx}+{ry}")
                self._last_geom = (w, h, rx, ry)
                self._win.deiconify()
            self._ensure_sprites()
            self._last_ts = time.perf_counter()
            if self._after_id is None:
                self._after_id = self._target.after(20, self._tick)
            return True
        except Exception:
            self.stop()
            return False

    def pause(self) -> None:
        self._paused = True
        if self._after_id is not None:
            try:
                self._target.after_cancel(self._after_id)
            except Exception:
                pass
            self._after_id = None
        if self._win is not None:
            try:
                if self._win.winfo_exists():
                    self._win.withdraw()
            except Exception:
                pass

    def resume(self) -> None:
        if not self._active:
            return
        self._paused = False
        self.start()

    def _step_particle(self, p: dict[str, float | int | str | bool], w: int, h: int, dt: float) -> None:
        kind = str(p["kind"])
        pool = self._sprites.get(kind)
        if not pool:
            return
        phase = float(p["phase"]) + float(p["freq"]) * dt
        depth = float(p["depth"])
        scroll_drop = (self._scroll_vel * 0.28 * depth) if self._scroll_vel > 0 else (self._scroll_vel * 0.08 * depth)
        ny = float(p["y"]) + (float(p["vy"]) + scroll_drop) * dt
        nx = float(p["x"]) + (sin(phase) * float(p["amp"]) + self._wind_vel * 0.22 * depth) * dt
        rot = (float(p["rot"]) + (float(p["rot_speed"]) + self._scroll_vel * 0.008) * dt) % len(pool)

        if nx < -12.0:
            nx = float(w) + 10.0
        elif nx > w + 12.0:
            nx = -10.0

        if kind == "star":
            if ny > h + 10.0:
                ny = -10.0
                nx = random.uniform(0.0, float(w))
            alpha_f = 0.34 + 0.22 * sin(phase * 1.4)
        else:
            surface_y = h - self._sample_snow_at(nx) * 0.92
            if ny + 3.0 >= surface_y:
                self._deposit_snow_at(nx, (3.4 if p["burst"] else 2.4) * self._dpr)
                if p["burst"]:
                    p["active"] = False
                    return
                ny = -10.0
                nx = random.uniform(0.0, float(w))
            alpha_f = float(p["alpha"])

        p["phase"], p["x"], p["y"], p["rot"] = phase, nx, ny, rot
        sp_dc, _, _, sw, sh = pool[int(rot) % len(pool)]
        dx = int(nx - sw * 0.5)
        dy = int(ny - sh * 0.5)
        if dx + sw <= 0 or dy + sh <= 0 or dx >= w or dy >= h:
            return
        a_byte = max(20, min(255, int(round(alpha_f * 255.0))))
        self._m.AlphaBlend(
            self._mem_dc, dx, dy, sw, sh, sp_dc, 0, 0, sw, sh,
            _BLENDFUNCTION(0, 0, a_byte, 1),
        )

    def _tick(self) -> None:
        self._after_id = None
        if not self._active or self._paused or not self._win32_ready:
            return
        try:
            if (
                self._win is None
                or not self._win.winfo_exists()
                or not self._target.winfo_exists()
                or not self._target.winfo_ismapped()
            ):
                self.pause()
                return
            rx = int(self._target.winfo_rootx())
            ry = int(self._target.winfo_rooty())
            w = int(self._target.winfo_width())
            h = int(self._target.winfo_height())
            if w < 32 or h < 32:
                self._after_id = self._target.after(80, self._tick)
                return
            geom = (w, h, rx, ry)
            resized = (w != self._buf_w or h != self._buf_h)
            if geom != self._last_geom:
                self._last_geom = geom
                self._win.geometry(f"{w}x{h}+{rx}+{ry}")
            self._sync_hwnd()
            if not self._ensure_backbuffer(w, h):
                return
            if resized and self._particles:
                # Re-spread existing particles smoothly across the newly resized/maximized viewport
                rng = random.Random()
                for p in self._particles:
                    p["x"] = rng.uniform(0.0, float(w))
                    p["y"] = rng.uniform(0.0, float(h))
                self._rebuild_snowbank_dib()
            self._ensure_particles(w, h)

            now = time.perf_counter()
            dt = min(2.5, max(0.2, (now - self._last_ts) / 0.0166667)) if self._last_ts else 1.0
            self._last_ts = now
            self._scroll_vel *= 0.90 ** dt
            if abs(self._scroll_vel) < 0.01:
                self._scroll_vel = 0.0
            self._wind_vel *= 0.95 ** dt
            if abs(self._wind_vel) < 0.01:
                self._wind_vel = 0.0

            ctypes.memset(self._bits_ptr, 0, w * h * 4)
            for p in self._particles:
                self._step_particle(p, w, h, dt)
            for bf in self._burst_pool:
                if bf["active"]:
                    self._step_particle(bf, w, h, dt)

            self._smooth_snow_step(1)
            self._bank_frame_skip = (self._bank_frame_skip + 1) % 3
            if self._bank_dirty and self._bank_frame_skip == 0:
                self._rebuild_snowbank_dib()
            if self._bank_dc and self._bank_h > 0:
                self._m.AlphaBlend(
                    self._mem_dc, 0, h - self._bank_h, self._bank_w, self._bank_h,
                    self._bank_dc, 0, 0, self._bank_w, self._bank_h,
                    _BLENDFUNCTION(0, 0, 255, 1),
                )

            sdc = self._u.GetDC(0)
            pt_dst = _wintypes.POINT(rx, ry)
            sz = _wintypes.SIZE(w, h)
            pt_src = _wintypes.POINT(0, 0)
            bf_full = _BLENDFUNCTION(0, 0, 255, 1)
            self._u.UpdateLayeredWindow(
                self._hwnd, sdc, ctypes.byref(pt_dst), ctypes.byref(sz),
                self._mem_dc, ctypes.byref(pt_src), 0, ctypes.byref(bf_full), 2,
            )
            self._u.ReleaseDC(0, sdc)
            self._after_id = self._target.after(22, self._tick)
        except Exception:
            self._after_id = None

    def stop(self) -> None:
        self._active = False
        self._paused = False
        self._scroll_vel = 0.0
        self._wind_vel = 0.0
        if self._after_id is not None:
            try:
                self._target.after_cancel(self._after_id)
            except Exception:
                pass
            self._after_id = None
        self._particles.clear()
        self._burst_pool.clear()
        self._snow_map.clear()
        self._snow_cap.clear()
        self._bin_count = 0
        if self._win is not None:
            try:
                if self._win.winfo_exists():
                    self._win.destroy()
            except Exception:
                pass
            self._win = None
            self._hwnd = self._owner_hwnd = 0
        self._last_geom = (0, 0, 0, 0)
        self._free_backbuffer()
        for pool in self._sprites.values():
            for dc, hbmp, old, _, _ in pool:
                try:
                    self._g.SelectObject(dc, old)
                    self._g.DeleteObject(hbmp)
                    self._g.DeleteDC(dc)
                except Exception:
                    pass
        self._sprites.clear()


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


def scrollable(parent, bg: str = CANVAS, *, max_width: int | None = None):
    """Vertical scroll area. With max_width the content stays centred on wide windows."""
    outer = tk.Frame(parent, bg=bg)
    outer.pack(fill="both", expand=True)
    canvas = tk.Canvas(outer, bg=bg, highlightthickness=0, yscrollincrement=24)
    scroll = ttk.Scrollbar(outer, orient="vertical", command=canvas.yview)
    canvas.configure(yscrollcommand=scroll.set)
    scroll.pack(side="right", fill="y")
    canvas.pack(side="left", fill="both", expand=True)
    frame = tk.Frame(canvas, bg=bg)
    window = canvas.create_window(0, 0, window=frame, anchor="nw")

    def fit(_event=None):
        # The region always starts at x=0, or Tk would scroll the centred content to the left.
        canvas.configure(scrollregion=(0, 0, canvas.winfo_width(), frame.winfo_height()))

    def place(event):
        width = min(event.width, max_width) if max_width else event.width
        canvas.itemconfigure(window, width=width)
        canvas.coords(window, (event.width - width) // 2, 0)
        fit()

    canvas.bind("<Configure>", place)
    frame.bind("<Configure>", fit)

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
    frame._scroll_outer = outer
    frame._scroll_canvas = canvas
    return frame


def panel(parent, color=SURFACE, pad=14, *, border="", accent_line="", radius=None, shadow=""):
    """Let Tk size the content normally, painting 4x supersampled anti-aliased rounded corners behind it."""
    shell = tk.Frame(parent, bg=parent["bg"])
    back = tk.Canvas(shell, bg=parent["bg"], highlightthickness=0)
    back.place(relwidth=1, relheight=1)
    body = tk.Frame(shell, bg=color)
    body.pack(fill="both", expand=True, padx=pad, pady=pad)
    cfg = {
        "color": color,
        "border": border,
        "accent_line": accent_line,
        "radius": radius,
        "shadow": shadow,
        "caps": None,
    }

    def repaint(w: int | None = None, h: int | None = None):
        width = int(w if w is not None else back.winfo_width())
        height = int(h if h is not None else back.winfo_height())
        if width <= 2 or height <= 2:
            return
        parent_bg = parent["bg"]
        fill = str(cfg["color"])
        bd = str(cfg["border"] or "")
        acc = str(cfg["accent_line"] or "")
        sh = str(cfg["shadow"] or "")
        sh_h = 2 if (sh and height > 12) else 0
        draw_h = height - sh_h
        shell.configure(bg=parent_bg)
        back.configure(bg=parent_bg)
        body.configure(bg=fill)
        back.delete("panel_bg")
        base_r = int(cfg["radius"]) if cfg["radius"] is not None else (pad + 2)
        r = int(min(base_r, width // 2, draw_h // 2))
        caps = _corner_caps_aa(back, r, fill, parent_bg, bd) if r >= 4 else None
        cfg["caps"] = caps
        if sh_h:
            back.create_rectangle(
                max(2, r // 2), draw_h - 1, width - max(2, r // 2), height,
                fill=sh, outline="", tags=("panel_bg",),
            )
        if caps is not None:
            tl, tr, bl, br = caps
            back.create_rectangle(r, 0, width - r, draw_h, fill=fill, outline="", tags=("panel_bg",))
            back.create_rectangle(0, r, width, draw_h - r, fill=fill, outline="", tags=("panel_bg",))
            if bd:
                back.create_line(r, 0, width - r, 0, fill=bd, width=1, tags=("panel_bg",))
                back.create_line(r, draw_h - 1, width - r, draw_h - 1, fill=bd, width=1, tags=("panel_bg",))
                back.create_line(0, r, 0, draw_h - r, fill=bd, width=1, tags=("panel_bg",))
                back.create_line(width - 1, r, width - 1, draw_h - r, fill=bd, width=1, tags=("panel_bg",))
            if acc:
                back.create_rectangle(r + 2, 0, width - r - 2, 2, fill=acc, outline="", tags=("panel_bg",))
            back.create_image(0, 0, image=tl, anchor="nw", tags=("panel_bg",))
            back.create_image(width - r, 0, image=tr, anchor="nw", tags=("panel_bg",))
            back.create_image(0, draw_h - r, image=bl, anchor="nw", tags=("panel_bg",))
            back.create_image(width - r, draw_h - r, image=br, anchor="nw", tags=("panel_bg",))
            back.tag_lower("panel_bg")
        else:
            back.create_rectangle(
                0, 0, width - 1, draw_h - 1,
                fill=fill,
                outline=bd or fill,
                width=1,
                tags=("panel_bg",),
            )
            if acc:
                back.create_rectangle(1, 0, width - 2, 2, fill=acc, outline="", tags=("panel_bg",))
            back.tag_lower("panel_bg")

    def set_panel_colors(new_color: str, *, new_border: str = "", new_accent: str = "", new_shadow: str = ""):
        cfg["color"] = new_color
        cfg["border"] = new_border
        cfg["accent_line"] = new_accent
        cfg["shadow"] = new_shadow
        body.configure(bg=new_color)
        repaint()

    back.bind("<Configure>", lambda event: repaint(event.width, event.height))
    body._panel_canvas = back
    body._set_panel_colors = set_panel_colors
    body._repaint_panel = repaint
    return body


def label(parent, text="", *, fg=INK, size=11, bold=False, **options):
    widget = tk.Label(parent, text=text, bg=parent["bg"], fg=fg, anchor="w", justify="left",
                      font=("Segoe UI Semibold" if bold and size <= 11 else "Segoe UI", size,
                            "bold" if bold else "normal"),
                      wraplength=320, **options)
    widget.pack(fill="x", pady=1)
    widget.bind("<Configure>", lambda e: widget.configure(wraplength=max(40, e.width - 6)))
    return widget


def draw_star(parent, *, dpr: float = 1.0):
    """Local 4x supersampled anti-aliased illustration, keeping underlying #ffda62 polygon contract."""
    s = max(1.0, float(dpr))
    w, h = int(round(96 * s)), int(round(78 * s))
    art = tk.Canvas(parent, width=w, height=h, highlightthickness=0, bg=parent["bg"])
    art.grid(row=1, column=0, padx=(0, 8))
    points = []
    for i in range(10):
        angle, radius = i * pi / 5 - 1.4, (31 if i % 2 == 0 else 19) * s
        points.extend((54 * s + cos(angle) * radius, 38 * s + sin(angle) * radius))
    art._star_poly = art.create_polygon(points, fill="#ffda62", outline="#e48b28", width=1, state="hidden")
    photo = render_classic_star_photo(art, parent["bg"], dpr=s)
    art._aa_photo = photo
    if photo is not None:
        art._img_item = art.create_image(0, 0, image=photo, anchor="nw")
    else:
        art.itemconfigure(art._star_poly, state="normal")
    return art


class ChildBoard:
    def __init__(
        self,
        parent,
        *,
        refresh,
        more_time,
        report_domain,
        submit_task,
        emergency,
        pair=None,
        prefs_path: str | Path | None = None,
        asset_root: Path | None = None,
        on_appearance_change=None,
    ):
        self._parent = parent
        self._prefs_path = prefs_path
        self._asset_root = Path(asset_root) if asset_root is not None else REPO_ROOT
        self._on_appearance_change = on_appearance_change
        self.dpr = get_window_dpr(parent)
        self._aa_images: dict[str, object] = {}
        self._festive_images: dict[str, tk.PhotoImage] = {}
        self._themed_buttons: list[tuple[tk.Button, str, str, str, str, str]] = []
        self._themed_labels: list[tuple[tk.Label, str]] = []
        self._snow_after_id: str | None = None
        self._snow_particles: list[dict[str, float | int]] = []
        self._snow_sprites: list[tk.PhotoImage] = []
        self._snow_paused = False
        self._destroying = False
        self._last_fraction = 0.0

        prefs = load_child_ui_prefs(self._prefs_path)
        self.christmas = bool(prefs.get("child_christmas", False))
        # Child UI is strictly Light Mode Only
        self.child_theme = "light"

        self.frame = scrollable(parent, max_width=int(round(BOARD_MAX_WIDTH * self.dpr)))
        self.canvas = self.frame.master
        self._snow_overlay = _Win32SnowOverlay(self.canvas, dpr=self.dpr)
        self.refresh, self.submit_task = refresh, submit_task
        self.view = {}
        self.page = "home"
        # D96: notices are written to this log (page "Nhật ký thông báo") instead of popping up
        # the window or moving the child back to the main page. Kept in memory only (NT3).
        self.log_entries: deque = deque(maxlen=LOG_LIMIT)
        self.submitted_tasks: dict[str, float] = {}
        self._last_page_refresh = float("-inf")
        self.banner = tk.StringVar(parent, STARTUP)
        self.feedback = tk.StringVar(parent)
        self.request_notice = tk.StringVar(parent)
        self.block = tk.StringVar(parent)

        # Header card with full-bleed top pine garland slot (0 white gap at top/left/right in Christmas mode)
        self.header_card = panel(self.frame, LILAC, pad=0, radius=12)
        self.header_card.master.pack(fill="x", padx=14, pady=(10, 0))

        garland_h = int(round(32 * self.dpr))
        self.snow_banner = tk.Canvas(self.header_card, height=garland_h, bg=LILAC, highlightthickness=0, bd=0)
        self.snow_banner.pack(side="top", fill="x", padx=1, pady=(1, 0))
        self.snow_banner.pack_forget()

        self.header = tk.Frame(self.header_card, bg=LILAC)
        self.header.pack(fill="both", expand=True, padx=14, pady=12)
        self.header.columnconfigure(1, weight=1)

        self.art = draw_star(self.header, dpr=self.dpr)
        self._aa_images["art"] = getattr(self.art, "_aa_photo", None)

        # Header right controls: ONLY 2 single-line buttons (10px gap, uniform height, no wrap, no Light/Dark button)
        self.header_controls = tk.Frame(self.header, bg=LILAC)
        self.header_controls.grid(row=1, column=2, padx=(10, 0), sticky="e")

        self.season_button = self.button(
            self.header_controls,
            "❄ Giáng sinh: Tắt",
            self.toggle_christmas,
            VIOLET,
            SURFACE,
            role_fg="season_fg",
            role_bg="season_bg",
            role_hover="season_hover",
            role_border="season_border",
            compact=True,
            nowrap=True,
        )
        self.season_button.tile.pack(side="left", padx=(0, 10))

        self.reload = self.button(
            self.header_controls,
            "↻ Cập nhật",
            refresh,
            VIOLET,
            SURFACE,
            role_fg="reload_fg",
            role_bg="reload_bg",
            role_hover="reload_hover",
            role_border="reload_border",
            compact=True,
            nowrap=True,
        )
        self.reload.tile.pack(side="left")

        def _layout_header(event):
            narrow = event.width < 520
            self.header_controls.grid_configure(
                row=2 if narrow else 1,
                column=1 if narrow else 2,
                sticky="w" if narrow else "e",
                padx=(0, 0) if narrow else (10, 0),
                pady=(8, 0) if narrow else (0, 0),
            )

        self.header.bind("<Configure>", _layout_header)

        self.title_frame = tk.Frame(self.header, bg=LILAC)
        self.title_frame.grid(row=1, column=1, sticky="ew")
        self.kicker_label = self._track_label(
            label(self.title_frame, "OpenGuard Kids   •   Đang chạy công khai", fg=TEAL, size=10, bold=True),
            "teal",
        )
        self.greeting_row = tk.Frame(self.title_frame, bg=LILAC)
        self.greeting_row.pack(fill="x", pady=1)
        self.greeting = tk.Label(
            self.greeting_row, text="Xin chào, em!", bg=LILAC, fg=INK, anchor="w", justify="left",
            font=("Segoe UI", 19, "bold"),
        )
        self.greeting.pack(side="left")
        self._track_label(self.greeting, "ink")
        self.greeting_hat_lbl = tk.Label(self.greeting_row, bg=LILAC, bd=0)
        self.greeting_holly_lbl = tk.Label(self.greeting_row, bg=LILAC, bd=0)
        self.date = self._track_label(label(self.title_frame, fg=MUTED, size=10), "muted")

        self.connection = label(self.frame, "Đang kết nối với dịch vụ…", fg=TEAL, bold=True)
        self.connection.pack_configure(padx=20, pady=(6, 0))
        self.pair = None
        if pair:
            self.pair = self.button(
                self.frame, "Ghép đôi với phụ huynh", pair, SURFACE, PURPLE,
                role_fg="primary_fg", role_bg="primary_bg", role_hover="active_bg",
            )

        self.alerts = tk.Frame(self.frame, bg=CANVAS)
        self.alerts.pack(fill="x", padx=14)
        for variable, color, role in (
            (self.block, AMBER, "amber"),
            (self.feedback, VIOLET, "feedback_fg"),
            (self.request_notice, ROSE, "rose"),
        ):
            self.message(variable, color, role)
        self.home = tk.Frame(self.frame, bg=CANVAS)
        self.home.pack(fill="x")
        self.detail = tk.Frame(self.frame, bg=CANVAS)
        self.back = self.button(
            self.detail, "←  Về trang của em", self.go_home, VIOLET, LILAC,
            role_fg="violet", role_bg="lilac", role_border="border_red",
        )
        self.back.tile.pack(fill="x", padx=14, pady=(8, 0))
        self.content = tk.Frame(self.detail, bg=CANVAS)
        self.content.pack(fill="x")
        self.build_quota()
        self.build_access()
        self.update_access({})

        self.actions_frame = tk.Frame(self.home, bg=CANVAS)
        self.actions_frame.pack(fill="x", padx=9, pady=(6, 0))
        self.actions = [
            self.button(
                self.actions_frame, "＋  Xin thêm giờ", more_time, SURFACE, PURPLE,
                role_fg="act0_fg", role_bg="act0_bg", role_hover="act0_hover",
                role_border="act0_border", festive_icon="santa_hat",
            ),
            self.button(
                self.actions_frame, "⚑  Báo trang bị chặn nhầm", report_domain, AMBER, PEACH,
                role_fg="act1_fg", role_bg="act1_bg", role_hover="act1_hover",
                role_border="act1_border", festive_icon="reindeer_head",
            ),
            self.button(
                self.actions_frame, "✉  Yêu cầu và phản hồi", lambda: self.open("history"), ROSE, PINK,
                role_fg="act2_fg", role_bg="act2_bg", role_hover="act2_hover",
                role_border="act2_border", festive_icon="gift_green",
            ),
            self.button(
                self.actions_frame, "▥  Báo cáo của em", lambda: self.open("report"), BLUE, SKY,
                role_fg="act3_fg", role_bg="act3_bg", role_hover="act3_hover",
                role_border="act3_border", festive_icon="snowman_mini",
            ),
            self.button(
                self.actions_frame, "★  Nhiệm vụ của em", lambda: self.open("tasks"), TEAL, MINT,
                role_fg="act4_fg", role_bg="act4_bg", role_hover="act4_hover",
                role_border="act4_border", festive_icon="gingerbread_man",
            ),
            self.button(
                self.actions_frame, "☷  Quy tắc dùng máy", lambda: self.open("rules"), VIOLET, LILAC,
                role_fg="act5_fg", role_bg="act5_bg", role_hover="act5_hover",
                role_border="act5_border", festive_icon="bell",
            ),
        ]
        self.actions_frame.bind("<Configure>", lambda e: self.layout_actions(self.actions_frame, e.width))
        self.columns = 0
        self.notice_card = self.card(self.home, PEACH)
        self.notice_body_row = tk.Frame(self.notice_card, bg=PEACH)
        self.notice_body_row.pack(fill="x")
        self.notice_text_col = tk.Frame(self.notice_body_row, bg=PEACH)
        self.notice_text_col.pack(side="left", fill="both", expand=True)
        self.notice_head = tk.Frame(self.notice_text_col, bg=PEACH)
        self.notice_head.pack(fill="x")
        self.notice_title = tk.Label(
            self.notice_head, text="Nhắc em", bg=PEACH, fg=AMBER, anchor="w", font=("Segoe UI", 11, "bold")
        )
        self.notice_title.pack(side="left", fill="x", expand=True)
        self._track_label(self.notice_title, "notice_title_fg")
        self.notice_body = self._track_label(label(self.notice_text_col, textvariable=self.banner), "ink")
        self.notice_motif = tk.Label(self.notice_body_row, bg=PEACH, bd=0)
        self.extras = tk.Frame(self.home, bg=CANVAS)
        self.extras.pack(fill="x")
        self.links_frame = tk.Frame(self.home, bg=CANVAS)
        self.links_frame.pack(fill="x", padx=14, pady=10)
        self.privacy_btn = self.button(
            self.links_frame, "Quyền riêng tư", lambda: self.open("privacy"), TEAL, MINT,
            role_fg="privacy_fg", role_bg="privacy_bg", role_hover="privacy_hover", role_border="privacy_border",
        )
        self.privacy_btn.tile.pack(side="left", fill="both", expand=True, padx=(0, 5))
        self.log_btn = self.button(
            self.links_frame, "☰  Nhật ký thông báo", lambda: self.open("log"), BLUE, SKY,
            role_fg="access_btn_fg", role_bg="access_btn_bg", role_hover="access_btn_hover",
            role_border="access_btn_border",
        )
        self.log_btn.tile.pack(side="left", fill="both", expand=True, padx=5)
        self.emergency_btn = self.button(
            self.links_frame, "Trợ giúp 111", emergency, ROSE, PINK,
            role_fg="emergency_fg", role_bg="emergency_bg", role_hover="emergency_hover", role_border="emergency_border",
        )
        self.emergency_btn.tile.pack(side="right", fill="both", expand=True, padx=(5, 0))
        self.set_enabled(False)

        self.snow_banner.bind("<Configure>", self._on_snow_banner_configure)
        self.frame.bind("<Unmap>", self._on_unmap, add="+")
        self.frame.bind("<Map>", self._on_map, add="+")
        self.frame.bind("<Destroy>", self._on_destroy, add="+")
        self.frame.winfo_toplevel().bind(
            "<MouseWheel>",
            lambda e: self._snow_overlay.apply_scroll_impulse(-float(getattr(e, "delta", 0)) * 0.55)
            if self.christmas else None,
            add="+",
        )

        if self.christmas:
            self.apply_appearance()
        else:
            self._sync_dwm()

    def palette(self) -> dict[str, object]:
        return PALETTES["christmas"] if self.christmas else PALETTES["default"]

    def _track_label(self, widget: tk.Label, fg_role: str) -> tk.Label:
        self._themed_labels.append((widget, fg_role))
        return widget

    def card(self, parent, color=SURFACE):
        pal = self.palette()
        outer_px = 8 if self.christmas else 14
        body = panel(
            parent, color, pad=12 if self.christmas else 14,
            border=str(pal["border"]), shadow=str(pal["shadow"]), radius=12,
        )
        body.master.pack(fill="x", padx=outer_px, pady=(8 if self.christmas else 10, 0))
        return body

    def button(
        self,
        parent,
        text,
        command,
        fg,
        bg,
        *,
        role_fg="",
        role_bg="",
        role_hover="",
        role_border="",
        festive_icon="",
        compact=False,
        nowrap=False,
    ):
        pad = 3 if compact else 7
        pal = self.palette()
        bd = str(pal.get(role_border, "")) if role_border else ""
        body = panel(parent, bg, pad=pad, border=bd, radius=10, shadow=str(pal["shadow"]) if self.christmas else "")
        font_size = 10 if compact else 11
        row_inner = tk.Frame(body, bg=bg)
        row_inner.pack(fill="both", expand=True)
        widget = tk.Button(
            row_inner, text=text, command=command, fg=fg, bg=bg,
            activebackground=str(pal["active_bg"]), activeforeground=str(pal["active_fg"]),
            disabledforeground=str(pal["disabled_fg"]), font=("Segoe UI", font_size, "bold"),
            relief="flat", bd=0, cursor="hand2",
            pady=6 if compact else 5,
            padx=14 if nowrap else (8 if compact else 8),
            wraplength=0 if nowrap else 220,
            anchor="center" if nowrap else "w",
            justify="center" if nowrap else "left",
            highlightthickness=0 if self.christmas else 1,
            highlightcolor=str(pal["ink"]), highlightbackground=bg,
        )
        widget.tile = body.master
        widget._panel_body = body
        widget._btn_row = row_inner
        widget._btn_nowrap = nowrap
        widget._festive_icon_name = festive_icon
        widget._festive_icon_lbl = tk.Label(row_inner, bg=bg, bd=0, cursor="hand2")
        widget._festive_icon_lbl.bind("<Button-1>", lambda _e, b=widget: b.invoke() if str(b["state"]) == "normal" else None)
        widget.pack(side="left", fill="both", expand=True)
        if not nowrap and not compact:
            widget.bind("<Configure>", lambda e: widget.configure(wraplength=max(45, e.width - 14)))
        widget.bind("<FocusIn>", self.frame.scroll_focus)
        widget.bind("<Return>", lambda _: widget.invoke())

        def _hover_in(_e, b=widget, rh=role_hover, rb=role_bg):
            if str(b["state"]) != "normal":
                return
            p = self.palette()
            if self.christmas and rh and rh in p:
                hov = str(p[rh])
                b.configure(bg=hov)
                b._btn_row.configure(bg=hov)
                b._festive_icon_lbl.configure(bg=hov)
                b._panel_body._set_panel_colors(
                    hov,
                    new_border=str(p.get(role_border, "")) if role_border else "",
                    new_shadow=str(p["shadow"]),
                )
            elif not self.christmas:
                b.configure(highlightbackground=b["fg"])

        def _hover_out(_e, b=widget, rb=role_bg):
            p = self.palette()
            if self.christmas and rb and rb in p:
                base_bg = str(p[rb])
                b.configure(bg=base_bg)
                b._btn_row.configure(bg=base_bg)
                b._festive_icon_lbl.configure(bg=base_bg)
                b._panel_body._set_panel_colors(
                    base_bg,
                    new_border=str(p.get(role_border, "")) if role_border else "",
                    new_shadow=str(p["shadow"]),
                )
            elif not self.christmas:
                b.configure(highlightbackground=b["bg"])

        widget.bind("<Enter>", _hover_in)
        widget.bind("<Leave>", _hover_out)
        widget._festive_icon_lbl.bind("<Enter>", _hover_in)
        widget._festive_icon_lbl.bind("<Leave>", _hover_out)
        if role_fg and role_bg:
            self._themed_buttons.append((widget, role_fg, role_bg, role_hover, role_border, festive_icon))
        return widget

    def toggle_christmas(self):
        """Independent Child UI Christmas toggle (Light Mode Only, never overridden by Web/Desktop UI)."""
        self.set_christmas(not self.christmas)

    def set_christmas(self, enabled: bool, *, theme: str | None = None, persist: bool = True):
        del theme  # Child UI is strictly Light Mode Only
        self.christmas = bool(enabled)
        self.child_theme = "light"
        if persist:
            save_child_ui_prefs(self.christmas, "light", prefs_path=self._prefs_path)
        self.apply_appearance()

    def _sync_dwm(self):
        pal = self.palette()
        try:
            top = self.frame.winfo_toplevel()
            apply_tk_dwm_titlebar(top, str(pal["canvas"]), str(pal["ink"]), dark=False)
        except Exception:
            pass

    def _stop_snow(self):
        self._snow_overlay.stop()
        if self._snow_after_id is not None:
            try:
                self._parent.after_cancel(self._snow_after_id)
            except Exception:
                pass
            self._snow_after_id = None
        self._snow_particles.clear()
        try:
            if self.snow_banner.winfo_exists():
                self.snow_banner.delete("snow")
        except tk.TclError:
            pass

    def _ensure_snow_particles(self, width: int, height: int):
        w = max(220, int(width))
        h = max(28, int(height))
        self._snow_sprites = render_snow_sprites(self.snow_banner, dpr=self.dpr)
        target = max(12, min(22, w // 36))
        if len(self._snow_particles) == target:
            return
        rng = random.Random(1225)
        self._snow_particles = []
        for idx in range(target):
            px = rng.uniform(12.0, max(40.0, w - 58.0))
            py = rng.uniform(2.0, h - 2.0)
            sp_idx = idx % max(1, len(self._snow_sprites))
            if self._snow_sprites:
                item = self.snow_banner.create_image(
                    px, py, image=self._snow_sprites[sp_idx], anchor="center", tags=("snow",)
                )
            else:
                rad = 2.0 if idx % 2 == 0 else 3.0
                item = self.snow_banner.create_oval(
                    px - rad, py - rad, px + rad, py + rad, fill="#93C5FD", outline="", tags=("snow",)
                )
            self._snow_particles.append({
                "item": item,
                "x": px,
                "y": py,
                "vy": rng.uniform(0.35, 0.85) * self.dpr,
                "amp": rng.uniform(0.25, 0.65) * self.dpr,
                "phase": rng.uniform(0.0, 2.0 * pi),
                "freq": rng.uniform(0.05, 0.10),
            })
        self.snow_banner.tag_lower("snow")

    def _paint_snow_banner_decor(self, width: int, height: int):
        hdr_bg = str(self.palette()["card_alt"])
        self.snow_banner.configure(bg=hdr_bg)
        self.snow_banner.delete("decor")
        w = max(240, int(width))
        h = max(28, int(height))

        # Full-bleed snowy pine garland swags spanning 100% width with baubles, candy canes & mini gifts
        seg_w = max(120, int(round(160 * self.dpr)))
        seg_img = _render_garland_segment(self.snow_banner, seg_w, h, hdr_bg, self.dpr)
        if seg_img is not None:
            self._aa_images["garland_seg"] = seg_img
            x = 0
            while x < w:
                self.snow_banner.create_image(x, 0, image=seg_img, anchor="nw", tags=("decor",))
                x += seg_w

        # Cute peeking mini snowman at top-left of garland (RGBA transparent)
        sn_mini = render_festive_motif_photo(
            self.snow_banner, "snowman_mini", None, dpr=self.dpr, asset_root=self._asset_root
        )
        if sn_mini is not None:
            self._festive_images["garland_snowman"] = sn_mini
            self.snow_banner.create_image(int(round(18 * self.dpr)), h // 2 + 1, image=sn_mini, anchor="center", tags=("decor",))

        # Golden Christmas bell & red bow at right corner (RGBA transparent)
        bell_img = render_festive_motif_photo(
            self.snow_banner, "gift_bell", None, dpr=self.dpr, asset_root=self._asset_root
        )
        if bell_img is not None:
            self._festive_images["banner_gift_bell"] = bell_img
            self.snow_banner.create_image(w - 6, h // 2, image=bell_img, anchor="e", tags=("decor",))
        self.snow_banner.tag_lower("snow")

    def _on_snow_banner_configure(self, event):
        if not self.christmas or self._destroying:
            return
        self._paint_snow_banner_decor(event.width, event.height)
        self.snow_banner.delete("snow")
        self._snow_particles.clear()
        self._ensure_snow_particles(event.width, event.height)
        self._start_snow_if_ready()

    def _tick_snow(self):
        self._snow_after_id = None
        if self._destroying or not self.christmas or self._snow_paused:
            return
        try:
            if not self.snow_banner.winfo_exists() or not self.snow_banner.winfo_ismapped():
                return
            w = max(220, self.snow_banner.winfo_width())
            h = max(28, self.snow_banner.winfo_height())
            self._ensure_snow_particles(w, h)
            max_snow_x = max(40.0, w - 64.0 * self.dpr)
            for p in self._snow_particles:
                phase = float(p["phase"]) + float(p["freq"])
                nx = float(p["x"]) + sin(phase) * float(p["amp"]) + 0.14 * self.dpr
                ny = float(p["y"]) + float(p["vy"])
                if ny > h + 4.0:
                    ny = -3.0
                    nx = (nx + 37.0) % max_snow_x
                elif nx > max_snow_x:
                    nx = 6.0
                elif nx < 4.0:
                    nx = max_snow_x - 4.0
                p["phase"], p["x"], p["y"] = phase, nx, ny
                self.snow_banner.coords(int(p["item"]), nx, ny)
            self.snow_banner.tag_lower("snow")
            self._snow_after_id = self._parent.after(SNOW_INTERVAL_MS, self._tick_snow)
        except tk.TclError:
            self._snow_after_id = None

    def _start_snow_if_ready(self):
        if self._destroying or not self.christmas or self._snow_paused:
            return
        # Full-window 3-layer per-pixel alpha click-through overlay on live Windows; banner snow fallback otherwise
        if self._snow_overlay.start():
            if self._snow_after_id is not None:
                try:
                    self._parent.after_cancel(self._snow_after_id)
                except Exception:
                    pass
                self._snow_after_id = None
            return
        if self._snow_after_id is not None:
            return
        try:
            if self.snow_banner.winfo_exists() and self.snow_banner.winfo_ismapped():
                self._snow_after_id = self._parent.after(SNOW_INTERVAL_MS, self._tick_snow)
        except tk.TclError:
            self._snow_after_id = None

    def _on_unmap(self, _event=None):
        self._snow_paused = True
        self._snow_overlay.pause()
        if self._snow_after_id is not None:
            try:
                self._parent.after_cancel(self._snow_after_id)
            except Exception:
                pass
            self._snow_after_id = None

    def _on_map(self, _event=None):
        self._snow_paused = False
        if self.christmas:
            self._start_snow_if_ready()

    def _on_destroy(self, event=None):
        if event is not None and event.widget is not self.frame:
            return
        self._destroying = True
        self._stop_snow()

    def _refresh_mascot_and_motifs(self):
        pal = self.palette()
        hdr_bg = str(pal["card_alt"])
        surf_bg = str(pal["surface"])
        notice_bg = str(pal["notice_bg"])
        self.art.configure(bg=hdr_bg)
        self.art.delete("mascot_img")

        if self.christmas:
            self.art.itemconfigure(self.art._star_poly, state="hidden")
            if hasattr(self.art, "_img_item"):
                self.art.itemconfigure(self.art._img_item, state="hidden")  # its edges showed beside the tree
            tree_img = render_festive_motif_photo(self.art, "tree", hdr_bg, dpr=self.dpr, asset_root=self._asset_root)
            if tree_img is not None:
                self._festive_images["tree"] = tree_img
                self.art.create_image(
                    int(self.art["width"]) // 2, int(self.art["height"]) // 2,
                    image=tree_img, anchor="center", tags=("mascot_img",),
                )
            else:
                self.art.itemconfigure(self.art._star_poly, state="normal")

            # Mini Santa hat & holly sprig right next to greeting text (true RGBA transparent)
            hat_img = render_festive_motif_photo(self.greeting_row, "santa_hat_mini", None, dpr=self.dpr)
            holly_img = render_festive_motif_photo(self.greeting_row, "holly", None, dpr=self.dpr)
            if hat_img is not None:
                self._festive_images["greeting_hat"] = hat_img
                self.greeting_hat_lbl.configure(image=hat_img, bg=hdr_bg)
                if not self.greeting_hat_lbl.winfo_manager():
                    self.greeting_hat_lbl.pack(side="left", padx=(6, 2))
            if holly_img is not None:
                self._festive_images["greeting_holly"] = holly_img
                self.greeting_holly_lbl.configure(image=holly_img, bg=hdr_bg)
                if not self.greeting_holly_lbl.winfo_manager():
                    self.greeting_holly_lbl.pack(side="left", padx=(2, 0))

            # Quota card icons: Stocking (top-right), Snowman (bottom-left beside ring), Reindeer (bottom-right)
            stocking = render_festive_motif_photo(self.quota_head, "stocking", None, dpr=self.dpr, asset_root=self._asset_root)
            if stocking is not None:
                self._festive_images["stocking"] = stocking
                self.quota_motif.configure(image=stocking, text="", bg=surf_bg)
            else:
                self.quota_motif.configure(image="", text="❄", fg="#C81E1E", bg=surf_bg)
            self.quota_motif.pack(side="right", padx=(6, 0))

            snowman_img = render_festive_motif_photo(self.ring_wrap, "snowman", None, dpr=self.dpr)
            if snowman_img is not None:
                self._festive_images["quota_snowman"] = snowman_img
                self.quota_snowman_lbl.configure(image=snowman_img, bg=surf_bg)
                self.quota_snowman_lbl.place(relx=0.0, rely=1.0, anchor="sw", x=0, y=-2)

            reindeer_img = render_festive_motif_photo(self.quota_bottom_row, "reindeer", None, dpr=self.dpr)
            if reindeer_img is not None:
                self._festive_images["quota_reindeer"] = reindeer_img
                self.quota_reindeer_lbl.configure(image=reindeer_img, bg=surf_bg)
                if not self.quota_reindeer_lbl.winfo_manager():
                    self.quota_reindeer_lbl.pack(side="right", anchor="s", padx=(8, 0))

            # 2 Web status cards: Mini pine tree (Allowed) & Gingerbread house (Blocked)
            allow_bg = str(pal["web_allow_bg"])
            block_bg = str(pal["web_block_bg"])
            tree_m = render_festive_motif_photo(self.web_card_bodies[True], "tree_mini", None, dpr=self.dpr)
            if tree_m is not None:
                self._festive_images["web_tree"] = tree_m
                self.web_card_motifs[True].configure(image=tree_m, bg=allow_bg)
                if not self.web_card_motifs[True].winfo_manager():
                    self.web_card_motifs[True].pack(side="right", anchor="center", padx=(8, 0))

            gb_house = render_festive_motif_photo(self.web_card_bodies[False], "gingerbread_house", None, dpr=self.dpr)
            if gb_house is not None:
                self._festive_images["web_gb_house"] = gb_house
                self.web_card_motifs[False].configure(image=gb_house, bg=block_bg)
                if not self.web_card_motifs[False].winfo_manager():
                    self.web_card_motifs[False].pack(side="right", anchor="center", padx=(8, 0))

            # Footer Nhắc em bottom-right cluster: Santa Sleigh + Tree + OpenGuard Santa-hat Shield
            cluster = render_festive_motif_photo(self.notice_body_row, "sleigh_cluster", None, dpr=self.dpr)
            if cluster is not None:
                self._festive_images["sleigh_cluster"] = cluster
                self.notice_motif.configure(image=cluster, text="", bg=notice_bg)
            else:
                self.notice_motif.configure(image="", text="★ ❄", fg="#C81E1E", bg=notice_bg)
            if not self.notice_motif.winfo_manager():
                self.notice_motif.pack(side="right", anchor="s", padx=(10, 0))
        else:
            self._festive_images.clear()
            self.greeting_hat_lbl.configure(image="")
            self.greeting_hat_lbl.pack_forget()
            self.greeting_holly_lbl.configure(image="")
            self.greeting_holly_lbl.pack_forget()
            self.quota_motif.configure(image="", text="")
            self.quota_motif.pack_forget()
            self.quota_snowman_lbl.configure(image="")
            self.quota_snowman_lbl.place_forget()
            self.quota_reindeer_lbl.configure(image="")
            self.quota_reindeer_lbl.pack_forget()
            for allowed in (True, False):
                self.web_card_motifs[allowed].configure(image="")
                self.web_card_motifs[allowed].pack_forget()
            self.notice_motif.configure(image="", text="")
            self.notice_motif.pack_forget()
            star_img = render_classic_star_photo(self.art, hdr_bg, dpr=self.dpr)
            self._aa_images["art"] = star_img
            if hasattr(self.art, "_img_item"):
                self.art.delete(self.art._img_item)
            if star_img is not None:
                self.art.itemconfigure(self.art._star_poly, state="hidden")
                self.art._img_item = self.art.create_image(0, 0, image=star_img, anchor="nw")
            else:
                self.art.itemconfigure(self.art._star_poly, state="normal")

    def apply_appearance(self):
        """Update all colors, tight full-bleed margins, 1px hairline borders, 4x icons, and 3-layer snow."""
        pal = self.palette()
        canvas_bg = str(pal["canvas"])
        surface_bg = str(pal["surface"])
        hdr_bg = str(pal["card_alt"])
        notice_bg = str(pal["notice_bg"])
        bd = str(pal["border"])
        sh = str(pal["shadow"])
        outer_px = 8 if self.christmas else 14
        top_py = (2, 0) if self.christmas else (10, 0)

        # Outer scroll containers & tight full-bleed padding
        self.frame.configure(bg=canvas_bg)
        self.frame._scroll_canvas.configure(bg=canvas_bg)
        self.frame._scroll_outer.configure(bg=canvas_bg)
        for container in (self.alerts, self.home, self.detail, self.content, self.actions_frame,
                          self.extras, self.links_frame, self.access_box, self.web_cards):
            container.configure(bg=canvas_bg)

        self.header_card.master.pack_configure(padx=outer_px, pady=top_py)
        self.connection.pack_configure(padx=outer_px + 6, pady=(5 if self.christmas else 7, 0))
        self.alerts.pack_configure(padx=outer_px)
        self.quota_card.master.pack_configure(padx=outer_px, pady=(7 if self.christmas else 10, 0))
        self.access_box.pack_configure(padx=outer_px, pady=(8 if self.christmas else 10, 0))
        self.actions_frame.pack_configure(padx=max(3, outer_px - 4), pady=(6, 0))
        self.notice_card.master.pack_configure(padx=outer_px, pady=(8 if self.christmas else 10, 0))
        self.links_frame.pack_configure(padx=outer_px, pady=(8 if self.christmas else 10, 10))
        self.back.tile.pack_configure(padx=outer_px)

        # Header card, garland strip & controls
        self.header_card._set_panel_colors(hdr_bg, new_border=bd, new_shadow=sh)
        self.header.configure(bg=hdr_bg)
        self.header_controls.configure(bg=hdr_bg)
        self.title_frame.configure(bg=hdr_bg)
        self.greeting_row.configure(bg=hdr_bg)

        # Independent Christmas button (always normal & clickable; strictly 1 horizontal line)
        self.season_button.configure(
            text="❄ Giáng sinh: Bật" if self.christmas else "❄ Giáng sinh: Tắt",
            state="normal",
        )
        if self.christmas:
            if not self.snow_banner.winfo_manager():
                self.snow_banner.pack(side="top", fill="x", padx=1, pady=(1, 0), before=self.header)
            w = max(240, self.snow_banner.winfo_width() or self.header_card.winfo_width() or 760)
            h = max(28, int(round(32 * self.dpr)))
            self._paint_snow_banner_decor(w, h)
            self.snow_banner.delete("snow")
            self._snow_particles.clear()
            self._ensure_snow_particles(w, h)
            self._start_snow_if_ready()
        else:
            self._stop_snow()
            self.snow_banner.pack_forget()

        # Quota card, metrics & supersampled ring
        self.quota_card._set_panel_colors(surface_bg, new_border=bd, new_shadow=sh)
        self.ring_wrap.configure(bg=surface_bg)
        self.stats_frame.configure(bg=surface_bg)
        self.quota_head.configure(bg=surface_bg)
        self.quota_bottom_row.configure(bg=surface_bg)
        self.quota_bottom_text.configure(bg=surface_bg)
        self.metrics_frame.configure(bg=surface_bg)
        self.used_cell._set_panel_colors(str(pal["used_bg"]), new_border=str(pal["used_border"]))
        self.total_cell._set_panel_colors(str(pal["total_bg"]), new_border=str(pal["total_border"]))
        self._update_ring_visual(self._last_fraction)

        # Web access cards & reminder card (1px subtle hairline borders)
        self.web_card_bodies[True]._set_panel_colors(
            str(pal["web_allow_bg"]), new_border=str(pal["web_allow_border"]), new_shadow=sh
        )
        self.web_card_rows[True].configure(bg=str(pal["web_allow_bg"]))
        self.web_card_cols[True].configure(bg=str(pal["web_allow_bg"]))
        self.web_card_bodies[False]._set_panel_colors(
            str(pal["web_block_bg"]), new_border=str(pal["web_block_border"]), new_shadow=sh
        )
        self.web_card_rows[False].configure(bg=str(pal["web_block_bg"]))
        self.web_card_cols[False].configure(bg=str(pal["web_block_bg"]))

        self.notice_card._set_panel_colors(notice_bg, new_border=str(pal["border_notice"]), new_shadow=sh)
        self.notice_body_row.configure(bg=notice_bg)
        self.notice_text_col.configure(bg=notice_bg)
        self.notice_head.configure(bg=notice_bg)

        # All semantic buttons (solid buttons = 0px border; light tinted buttons = 1px hairline) + 24px icons
        for btn, fg_role, bg_role, hover_role, border_role, icon_name in self._themed_buttons:
            if not btn.winfo_exists():
                continue
            b_fg = str(pal[fg_role])
            b_bg = str(pal[bg_role])
            b_hov = str(pal[hover_role]) if hover_role and hover_role in pal else str(pal["active_bg"])
            b_bd = str(pal.get(border_role, "")) if border_role else ""
            btn._panel_body._set_panel_colors(b_bg, new_border=b_bd, new_shadow=sh if self.christmas else "")
            btn._btn_row.configure(bg=b_bg)
            btn.configure(
                fg=b_fg,
                bg=b_bg,
                activebackground=b_hov,
                activeforeground=b_fg,
                disabledforeground=str(pal["disabled_fg"]),
                highlightthickness=0 if self.christmas else 1,
                highlightcolor=str(pal["ink"]),
                highlightbackground=b_bg,
            )
            if self.christmas and icon_name:
                icon_img = render_festive_motif_photo(btn._btn_row, icon_name, None, dpr=self.dpr)
                if icon_img is not None:
                    self._festive_images[f"btn_{id(btn)}"] = icon_img
                    btn._festive_icon_lbl.configure(image=icon_img, bg=b_bg)
                    if not btn._festive_icon_lbl.winfo_manager():
                        btn._festive_icon_lbl.pack(side="right", padx=(4, 4))
            else:
                btn._festive_icon_lbl.configure(image="", bg=b_bg)
                btn._festive_icon_lbl.pack_forget()

        # All tracked labels adopt their parent's new background and semantic text color
        for lbl, fg_role in self._themed_labels:
            if lbl.winfo_exists():
                lbl.configure(bg=lbl.master["bg"], fg=str(pal[fg_role]))

        enrolled = bool(self.view.get("enrolled"))
        connected = enrolled and self.view.get("version") and not self.view.get("server_offline")
        self.connection.configure(
            bg=canvas_bg,
            fg=str(pal["connection_ok"] if connected else pal["connection_warn"]),
        )

        if self.view.get("transparency") and (self.view["transparency"].get("report") or {}).get("today"):
            if self.christmas:
                self.source.configure(
                    text=("Đồng hồ ước tính giờ còn lại. " if self._last_live else "")
                    + "Vòng xanh lá là phần hạn mức chung đã dùng khi đồng bộ."
                )
            else:
                self.source.configure(
                    text=("Đồng hồ ước tính giờ còn lại. " if self._last_live else "")
                    + "Vòng tím là phần hạn mức chung đã dùng khi đồng bộ."
                )

        self._refresh_mascot_and_motifs()
        if self.page != "home":
            self.render_detail()
        self._sync_dwm()
        if callable(self._on_appearance_change):
            self._on_appearance_change(pal)

    def layout_actions(self, area, width):
        columns = 1 if width < 465 else 2 if width < 890 else 3
        if columns == self.columns:
            return
        self.columns = columns
        for i in range(3):
            area.columnconfigure(i, weight=int(i < columns), uniform="buttons" if i < columns else "")
        for i, button in enumerate(self.actions):
            button.tile.grid(row=i // columns, column=i % columns, sticky="nsew", padx=4, pady=4)

    def message(self, variable, color, role: str):
        item = self._track_label(label(self.alerts, textvariable=variable, fg=color, bold=True), role)
        item.pack_forget()

        def toggle(*_):
            if variable.get():
                item.pack(fill="x", padx=6, pady=(4, 0))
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
        self.web_card_bodies = {}
        self.web_card_rows = {}
        self.web_card_cols = {}
        self.web_card_motifs = {}
        cards = {}
        for allowed, title, fg, bg, role in (
            (True, "✓  Web em có thể mở", TEAL, MINT, "web_allow_fg"),
            (False, "◷  Web chưa thể mở", AMBER, PEACH, "web_block_fg"),
        ):
            card = panel(self.web_cards, bg, pad=11, radius=12)
            row = tk.Frame(card, bg=bg)
            row.pack(fill="both", expand=True)
            col = tk.Frame(row, bg=bg)
            col.pack(side="left", fill="both", expand=True)
            self._track_label(label(col, title, fg=fg, size=12, bold=True), role)
            cards[allowed] = card.master
            self.web_card_bodies[allowed] = card
            self.web_card_rows[allowed] = row
            self.web_card_cols[allowed] = col
            self.web_names[allowed] = self._track_label(label(col, fg=fg), role)
            self.web_card_motifs[allowed] = tk.Label(row, bg=bg, bd=0)

        def layout(event):
            narrow = event.width < 570
            self.web_cards.columnconfigure(1, weight=0 if narrow else 1, uniform="" if narrow else "access")
            cards[True].grid(row=0, column=0, sticky="nsew", padx=(0, 0 if narrow else 4))
            cards[False].grid(row=int(narrow), column=int(not narrow), sticky="nsew",
                              padx=(0 if narrow else 4, 0), pady=(8 if narrow else 0, 0))

        self.web_cards.bind("<Configure>", layout)
        self.access_note = self._track_label(label(self.access_box, fg=MUTED, size=10), "muted")
        self.access_button = self.button(
            self.access_box, "Xem giờ, lý do và ứng dụng  →",
            lambda: self.open("access"), BLUE, SKY,
            role_fg="access_btn_fg", role_bg="access_btn_bg",
            role_hover="access_btn_hover", role_border="access_btn_border",
            festive_icon="snowman_wave",
        )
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
        pal = self.palette()
        if not report.get("web_groups") or self.view.get("version") != report.get("policy_version"):
            self.section("Chờ cập nhật", ["Em bấm Cập nhật để xem quy tắc mới nhất nhé."], str(pal["amber"]), str(pal["peach"]))
            return
        zone = ZoneInfo(report.get("timezone") or "Asia/Ho_Chi_Minh")
        label(self.content, access_note(report, self.view.get("server_offline")), fg=str(pal["muted"])).pack_configure(padx=16)
        for allowed, title, fg, bg in (
            (True, "Web em có thể mở hôm nay", str(pal["teal"]), str(pal["mint"])),
            (False, "Web chưa thể mở hôm nay", str(pal["amber"]), str(pal["peach"])),
        ):
            lines = [row["name"].capitalize() + "  ·  " + web_detail(row, zone)
                     for row in report["web_groups"] if row["allowed"] == allowed]
            self.section(title, lines or ["Không có nhóm nào."], fg, bg)
        access = report.get("access")
        if not access:
            self.section("Ứng dụng", ["Chưa có thông tin ứng dụng từ máy chủ."], str(pal["violet"]), str(pal["lilac"]))
            return
        self.section("Ứng dụng và thời gian theo nhóm", app_details(report), str(pal["violet"]), str(pal["lilac"]))
        if access["sites"]:
            lines = []
            for row in access["sites"]:
                action = "Bố mẹ đã chặn" if row["action"] == "block" else "Bố mẹ cho phép"
                scope = " (kể cả tên miền con)" if row["subdomains"] else ""
                lines.append(f"{row['name']}{scope}  ·  {action}." + (" " + row["reason"] if row.get("reason") else ""))
            self.section("Trang web có quy tắc riêng", lines, str(pal["blue"]), str(pal["sky"]))
        if access.get("shortened"):
            self.section("Danh sách dài", ["Đây là một phần danh sách. Em có thể nhờ bố mẹ xem các quy tắc còn lại trên web."], str(pal["amber"]), str(pal["peach"]))

    def _update_ring_visual(self, fraction: float):
        pal = self.palette()
        surface_bg = str(pal["surface"])
        track_col = str(pal["ring_track"])
        arc_col = str(pal["ring_arc"])
        clock_col = str(pal["ring_clock"])
        muted_col = str(pal["muted"])

        self.ring.configure(bg=surface_bg)
        self.ring.itemconfigure(self._ring_track_oval, outline=track_col)
        self.ring.itemconfigure(self.arc, outline=arc_col, extent=-359.99 * fraction)
        self.ring.itemconfigure(self.clock, fill=clock_col)
        self.ring.itemconfigure(self.caption, fill=muted_col)

        ring_photo = render_ring_photo(
            self.ring,
            self._ring_px,
            fraction,
            bg_hex=surface_bg,
            track_hex=track_col,
            arc_hex=arc_col,
            stroke=max(8, int(round(10 * self.dpr))),
        )
        if ring_photo is not None:
            self._aa_images["ring"] = ring_photo
            self.ring.itemconfigure(self._ring_track_oval, state="hidden")
            self.ring.itemconfigure(self.arc, state="hidden")
            if self._ring_img_item is None:
                self._ring_img_item = self.ring.create_image(0, 0, image=ring_photo, anchor="nw")
            else:
                self.ring.itemconfigure(self._ring_img_item, image=ring_photo, state="normal")
            self.ring.tag_lower(self._ring_img_item)
        else:
            if self._ring_img_item is not None:
                self.ring.itemconfigure(self._ring_img_item, state="hidden")
            self.ring.itemconfigure(self._ring_track_oval, state="normal")
            self.ring.itemconfigure(self.arc, state="normal")

    def build_quota(self):
        self._last_live = False
        self.quota_card = self.card(self.home)
        self._ring_px = int(round(160 * self.dpr))
        self._ring_img_item = None
        pad = int(round(9 * self.dpr))
        sw = max(8, int(round(10 * self.dpr)))
        self.ring_wrap = tk.Frame(self.quota_card, bg=SURFACE)
        self.ring_wrap.pack(side="left", padx=(0, 14))
        self.ring = tk.Canvas(self.ring_wrap, width=self._ring_px, height=self._ring_px, bg=SURFACE, highlightthickness=0)
        self.ring.pack()
        self.quota_snowman_lbl = tk.Label(self.ring_wrap, bg=SURFACE, bd=0)
        self._ring_track_oval = self.ring.create_oval(
            pad, pad, self._ring_px - pad, self._ring_px - pad, outline="#e4dcff", width=sw
        )
        self.arc = self.ring.create_arc(
            pad, pad, self._ring_px - pad, self._ring_px - pad,
            style="arc", start=90, extent=0, outline="#7554d5", width=sw,
        )
        cx = self._ring_px // 2
        self.clock = self.ring.create_text(
            cx, int(round(73 * self.dpr)), text="—", fill=VIOLET,
            font=("Segoe UI", -int(round(24 * self.dpr)), "bold"),
        )
        self.caption = self.ring.create_text(
            cx, int(round(99 * self.dpr)), text="Còn lại hôm nay", fill=MUTED,
            font=("Segoe UI", -int(round(14 * self.dpr))),
        )
        self._update_ring_visual(0.0)

        self.stats_frame = tk.Frame(self.quota_card, bg=SURFACE)
        self.stats_frame.pack(fill="both", expand=True)
        self.quota_head = tk.Frame(self.stats_frame, bg=SURFACE)
        self.quota_head.pack(fill="x")
        self.quota_motif = tk.Label(self.quota_head, bg=SURFACE, bd=0)
        self.quota_title = tk.Label(
            self.quota_head, text="Thời gian của em", bg=SURFACE, fg=INK, anchor="w", font=("Segoe UI", 15, "bold")
        )
        self.quota_title.pack(side="left", fill="x", expand=True)
        self._track_label(self.quota_title, "ink")

        self.metrics_frame = tk.Frame(self.stats_frame, bg=SURFACE)
        self.metrics_frame.pack(fill="x", pady=4)
        self.metrics_frame.columnconfigure((0, 1), weight=1, uniform="stats")
        for i, (text, fg, bg, role) in enumerate((
            ("Đã dùng", BLUE, SKY, "used_fg"),
            ("Hạn mức chung", VIOLET, LILAC, "total_fg"),
        )):
            cell = panel(self.metrics_frame, bg, pad=8, radius=10)
            cell.master.grid(row=0, column=i, sticky="nsew", padx=(0, 6) if not i else (0, 0))
            self._track_label(label(cell, text, fg=fg, size=10), role)
            value = self._track_label(label(cell, "—", fg=fg, bold=True), role)
            if i:
                self.total = value
                self.total_cell = cell
            else:
                self.used = value
                self.used_cell = cell
        self.quota_bottom_row = tk.Frame(self.stats_frame, bg=SURFACE)
        self.quota_bottom_row.pack(fill="x")
        self.quota_bottom_text = tk.Frame(self.quota_bottom_row, bg=SURFACE)
        self.quota_bottom_text.pack(side="left", fill="both", expand=True)
        self.bonus = self._track_label(label(self.quota_bottom_text, fg=TEAL, bold=True), "bonus_fg")
        self.bonus.pack_forget()
        self.schedule = self._track_label(label(self.quota_bottom_text), "ink")
        self.source = self._track_label(label(self.quota_bottom_text, fg=MUTED, size=10), "muted")
        self.quota_reindeer_lbl = tk.Label(self.quota_bottom_row, bg=SURFACE, bd=0)
        self.quota_card.bind("<Configure>", lambda e: self.ring_wrap.pack_configure(
            side="top" if e.width < 490 else "left", padx=(0, 0 if e.width < 490 else 14)))

    def set_enabled(self, enabled):
        for button in (self.reload, *self.actions[:2]):
            button.configure(state="normal" if enabled else "disabled")
        # Independent Child Christmas toggle ALWAYS stays normal & clickable
        self.season_button.configure(state="normal")

    def render(self, view):
        if not view.get("enrolled"):
            # A final runner update can race with revocation. Drop the entire old profile.
            view = {key: view.get(key) for key in ("enrolled", "running", "state", "notice")}
        previous, self.view = self.view, view
        pal = self.palette()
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
        self.connection.configure(
            text="●  " + status,
            fg=str(pal["connection_ok"] if connected else pal["connection_warn"]),
        )

        clock, fraction, total, live = quota_display(view, today)
        self._last_fraction = fraction
        self._last_live = live
        self.ring.itemconfigure(self.clock, text=clock)
        self.ring.itemconfigure(self.caption, text="Không giới hạn" if clock == "∞" else "Còn lại hôm nay")
        self._update_ring_visual(fraction)
        self.used.configure(text=duration(today.get("used_sec", 0)) if today else "—")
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
            source += ("Vòng xanh lá là phần hạn mức chung đã dùng khi đồng bộ."
                       if self.christmas else "Vòng tím là phần hạn mức chung đã dùng khi đồng bộ.")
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
            self.render_detail(keep_scroll=True)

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
        now = time.monotonic()
        if (page not in ("privacy", "log") and self.reload["state"] == "normal"
                and now - self._last_page_refresh >= PAGE_REFRESH_SECONDS):
            self._last_page_refresh = now
            self.refresh()

    def add_log(self, text, kind="info"):
        """Record a notice for the child's log page. Repeats within a minute are merged."""
        text = " ".join(str(text or "").split())
        if not text:
            return
        now = datetime.now()
        if self.log_entries:
            last_when, last_kind, last_text = self.log_entries[-1]
            if last_text == text and (now - last_when).total_seconds() < 60:
                return
        self.log_entries.append((now, kind, text))
        if self.page == "log":
            self.render_detail(keep_scroll=True)

    def _submit_task(self, task_id, title=""):
        self.submitted_tasks[task_id] = time.monotonic()
        self.submit_task(task_id)
        self.add_log(f"Em đã gửi nhiệm vụ “{title}” để bố mẹ duyệt." if title else
                     "Em đã gửi nhiệm vụ để bố mẹ duyệt.", "task")
        if self.page == "tasks":
            self.render_detail(keep_scroll=True)

    def task_display_state(self, row):
        """Server state, or "submitted" right after the child pressed the button (until confirmed)."""
        task_id, state = row.get("id"), row.get("state")
        sent_at = self.submitted_tasks.get(task_id)
        if sent_at is None:
            return state
        if state != "open" or time.monotonic() - sent_at > TASK_SENDING_SECONDS:
            self.submitted_tasks.pop(task_id, None)
            return state
        return "submitted"

    def section(self, title, lines, fg, bg):
        pal = self.palette()
        card = self.card(self.content, bg)
        label(card, title, size=13, bold=True, fg=fg)
        for line in lines:
            if line:
                label(card, line, fg=str(pal["ink"]))
        return card

    def render_detail(self, *, keep_scroll=False):
        """Rebuild the open page. A data problem shows a message instead of breaking the window."""
        top = None
        if keep_scroll:
            try:
                top = self.canvas.yview()[0]
            except tk.TclError:
                top = None
        try:
            self._render_detail_body()
        except tk.TclError:
            raise
        except Exception:  # noqa: BLE001 - malformed or partial data must never close the child board
            for widget in self.content.winfo_children():
                widget.destroy()
            pal = self.palette()
            self.section("Chưa hiển thị được mục này",
                         ["Em bấm Cập nhật để tải lại, hoặc quay về trang của em rồi mở lại nhé."],
                         str(pal["amber"]), str(pal["peach"]))
        if top:
            try:
                self.canvas.update_idletasks()
                self.canvas.yview_moveto(top)
            except tk.TclError:
                pass

    def _render_detail_body(self):
        for widget in self.content.winfo_children():
            widget.destroy()
        pal = self.palette()
        p_surface = str(pal["surface"])
        p_ink = str(pal["ink"])
        p_teal, p_mint = str(pal["teal"]), str(pal["mint"])
        p_rose, p_pink = str(pal["rose"]), str(pal["pink"])
        p_amber, p_peach = str(pal["amber"]), str(pal["peach"])
        p_blue, p_sky = str(pal["blue"]), str(pal["sky"])
        p_violet, p_lilac = str(pal["violet"]), str(pal["lilac"])

        view = self.view
        data = view.get("transparency") or {}
        report = data.get("report") or {}
        today = report.get("today") or {}
        if self.page == "privacy":
            self.section("Ứng dụng này ghi nhận gì về em?", PRIVACY.split("\n\n"), p_teal, p_mint)
        elif self.page == "history":
            rows = view.get("history") or []
            self.section("Yêu cầu và phản hồi", [] if rows else ["Chưa có yêu cầu để hiển thị."], p_rose, p_pink)
            if view.get("history_shortened"):
                label(self.content, "Chỉ hiện những yêu cầu gần đây nhất.", fg=p_ink)
            for row in rows:
                title = ("Xin thêm giờ" if row.get("kind") == "more_time"
                         else f"Báo chặn nhầm · {row.get('domain') or ''}")
                status = REQUEST_STATUS.get(row.get("status"), "Đang cập nhật")
                if row.get("kind") == "blocked_by_mistake" and row.get("status") == "approved":
                    status += " · Bố mẹ đã mở trang này cho em"
                self.section(title, [status,
                                     "Bố mẹ nhắn em · " + row["feedback"] if row.get("feedback") else ""], p_rose, p_surface)
        elif self.page == "tasks":
            tasks = view.get("tasks") or []
            self.section("Nhiệm vụ của em", [] if tasks else ["Chưa có nhiệm vụ để hiển thị."], p_teal, p_mint)
            if view.get("tasks_shortened"):
                label(self.content, "Danh sách dài nên chỉ hiện một phần. Em có thể nhờ bố mẹ xem thêm.", fg=p_ink)
            for row in tasks:
                state = self.task_display_state(row)
                card = self.section(row.get("title") or "Nhiệm vụ", [row.get("description"),
                                    f"{TASK_STATUS.get(state, 'Đang cập nhật')}  ·  "
                                    f"Thưởng {duration(row.get('reward_sec', 0))}"], p_teal, p_surface)
                if state == "open" and self.reload["state"] == "normal":
                    self.button(card, "Em đã hoàn thành",
                                lambda task=row["id"], title=row.get("title") or "": self._submit_task(task, title),
                                p_teal, p_mint).tile.pack(fill="x", pady=(6, 0))
        elif self.page == "log":
            entries = list(self.log_entries)[::-1]
            self.section("Nhật ký thông báo của em", [
                "Thông báo về chặn, nhắc giờ, yêu cầu và nhiệm vụ được ghi ở đây, mới nhất ở trên. "
                "Nhật ký chỉ nằm trên máy này và sẽ xóa khi ứng dụng khởi động lại.",
            ] if entries else ["Chưa có thông báo nào."], p_violet, p_lilac)
            if entries:
                self.section("Gần đây", [
                    f"{when:%H:%M:%S}  ·  {LOG_KINDS.get(kind, 'Thông báo')}  ·  {text}"
                    for when, kind, text in entries
                ], p_blue, p_surface)
        elif not today:
            self.section("Chưa có số liệu", ["Em có thể bấm Cập nhật để thử lại."], p_amber, p_peach)
        elif self.page == "access":
            self.show_access(report)
        elif self.page == "report":
            self.section("Hôm nay em đã dùng gì?", [
                "Tổng thời gian đã dùng  ·  " + duration(today["used_sec"]),
                "Giờ học riêng đã dùng  ·  " + duration(today["study_used_sec"]) if report.get("separate_study") else "",
                "Còn lại khi đồng bộ  ·  " + duration(today["remaining_sec"]),
                "Bố mẹ đã thưởng  ·  " + duration(data.get("bonus_seconds_today", 0)),
            ], p_blue, p_sky)
            self.section("Ứng dụng em dùng nhiều", [
                f"{row['name']}  ·  {duration(row['seconds'])}" for row in report.get("today_apps", [])
            ] or ["Chưa có dữ liệu."], p_blue, p_surface)
            self.section("Nhóm website máy đã hỏi địa chỉ", [
                f"{row['name']}  ·  {row['queries']} lượt hỏi địa chỉ" for row in report.get("today_categories", [])
            ] or ["Chưa có dữ liệu."], p_violet, p_lilac)
            if report.get("days"):
                self.section("Tuần này em dùng máy bao lâu?", [
                    f"{date.fromisoformat(row['day']):%d/%m}  ·  {duration(row['used_sec'])}"
                    for row in report["days"] if row["day"] <= today["day"]
                ], p_teal, p_mint)
                self.section("Số lần bị chặn hôm nay", [
                    f"Ứng dụng · {today['blocked_apps']} lần", f"Website · {today['blocked_domains']} lần"
                ], p_amber, p_peach)
                self.section("Ứng dụng em dùng nhiều tuần này", [
                    f"{row['name']}  ·  {duration(row['seconds'])}" for row in report["top_apps"]
                ] or ["Chưa có dữ liệu."], p_blue, p_surface)
                self.section("Tên miền tuần này · Số lượt truy vấn DNS", [
                    f"{row['name']}  ·  {row['queries']} lượt" for row in report["top_domains"]
                ] or ["Chưa có dữ liệu."], p_violet, p_lilac)
                self.section("Thời gian dùng máy mỗi tuần", [
                    f"Từ {date.fromisoformat(row['week']):%d/%m}  ·  {duration(row['used_sec'])}"
                    for row in report["weeks"]
                ], p_teal, p_mint)
        elif self.page == "rules":
            zone = ZoneInfo(report.get("timezone") or "Asia/Ho_Chi_Minh")
            limits = report.get("limits") or view.get("quota")
            if report.get("policy_version") != view.get("version"):
                self.section("Đang cập nhật quy tắc", ["Máy đang chờ đồng bộ với bố mẹ."], p_amber, p_peach)
            else:
                self.section("Quy tắc dùng máy", [
                    "Hạn mức dùng chung cho các máy của em.",
                    *([f"Thứ Hai đến thứ Sáu  ·  {duration(limits[0])}",
                       f"Cuối tuần  ·  {duration(limits[1])}"] if limits else []),
                    *[f"{day}  ·  {periods(slots)}" for day, slots in zip(DAYS, report.get("schedule", []))],
                ], p_violet, p_lilac)
                if report.get("web_groups"):
                    self.button(self.content, "Xem quy tắc web và ứng dụng  →", lambda: self.open("access"),
                                p_blue, p_sky).tile.pack(fill="x", padx=14, pady=(8, 0))
            if view.get("exceptions"):
                self.section("Tài nguyên được miễn lọc", [item["subject"] for item in view["exceptions"]], p_teal, p_mint)
            changes = [change_detail(row, zone) for row in report.get("changes", [])]
            self.section("Thay đổi quy tắc", changes or [
                f"Quy tắc số {version}  ·  {datetime.fromtimestamp(stamp, zone):%d/%m/%Y %H:%M}"
                for version, stamp in data.get("revisions", [])
            ] or ["Chưa có thay đổi."], p_rose, p_pink)
