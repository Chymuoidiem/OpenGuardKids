"""Child dashboard shared by the Windows tray and the optional demo launcher."""
from __future__ import annotations

from collections import OrderedDict
import ctypes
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
_AA_LRU_LIMIT = 256
_GLOBAL_AA_CACHE: OrderedDict[tuple, tk.PhotoImage] = OrderedDict()

# Three balanced palettes:
# 1) "default": 100% original ChildBoard colors (untouched).
# 2) "christmas_light": Warm Winter Snowfield (multi-color candy red / ice blue / warm gold / berry, NOT overly green).
# 3) "christmas_dark": Cozy Christmas Night (neutral midnight slate #0F1420, ZERO dark-green background tint).
PALETTES: dict[str, dict[str, object]] = {
    "default": {
        "dark": False,
        "christmas": False,
        "canvas": CANVAS,
        "surface": SURFACE,
        "card_alt": LILAC,
        "notice_bg": PEACH,
        "border": "",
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
        "primary_fg": SURFACE,
        "primary_bg": PURPLE,
        "active_bg": VIOLET,
        "active_fg": SURFACE,
        "disabled_fg": "#9186ac",
        "ring_track": "#e4dcff",
        "ring_arc": "#7554d5",
        "ring_clock": VIOLET,
        "season_fg": VIOLET,
        "season_bg": SURFACE,
        "season_border": "#d6ccfa",
        "theme_fg": VIOLET,
        "theme_bg": SURFACE,
        "sky_bg": LILAC,
        "dwm_caption": 0x00FFF6F7,
        "dwm_text": 0x005C2430,
    },
    "christmas_light": {
        "dark": False,
        "christmas": True,
        "canvas": "#F7F9FC",
        "surface": "#FFFFFF",
        "card_alt": "#FFF8EE",
        "notice_bg": "#FFF8EE",
        "border": "#E2E8F0",
        "accent_line": "#D9A441",
        "ink": "#1E293B",
        "muted": "#475569",
        "violet": "#B91C1C",
        "lilac": "#FFF1F2",
        "blue": "#0369A1",
        "sky": "#E0F2FE",
        "teal": "#15803D",
        "mint": "#ECFDF5",
        "amber": "#92400E",
        "peach": "#FEF3C7",
        "rose": "#BE185D",
        "pink": "#FCE7F3",
        "purple": "#C81E1E",
        "primary_fg": "#FFFFFF",
        "primary_bg": "#C81E1E",
        "active_bg": "#991B1B",
        "active_fg": "#FFFFFF",
        "disabled_fg": "#94A3B8",
        "ring_track": "#E0F2FE",
        "ring_arc": "#0284C7",
        "ring_clock": "#C81E1E",
        "season_fg": "#FFFFFF",
        "season_bg": "#C81E1E",
        "season_border": "#D9A441",
        "theme_fg": "#92400E",
        "theme_bg": "#FEF3C7",
        "sky_bg": "#EAF3FB",
        "dwm_caption": 0x00FCF9F7,
        "dwm_text": 0x003B291E,
    },
    "christmas_dark": {
        "dark": True,
        "christmas": True,
        "canvas": "#0F1420",
        "surface": "#182032",
        "card_alt": "#212B42",
        "notice_bg": "#212B42",
        "border": "#334155",
        "accent_line": "#E5B965",
        "ink": "#F8FAFC",
        "muted": "#B6C2D4",
        "violet": "#E5B965",
        "lilac": "#212B42",
        "blue": "#38BDF8",
        "sky": "#162A40",
        "teal": "#6EE7B7",
        "mint": "#152B28",
        "amber": "#E5B965",
        "peach": "#2A2317",
        "rose": "#F472B6",
        "pink": "#2D1B2E",
        "purple": "#C93B3B",
        "primary_fg": "#FFFFFF",
        "primary_bg": "#C93B3B",
        "active_bg": "#E5B965",
        "active_fg": "#111622",
        "disabled_fg": "#64748B",
        "ring_track": "#26344D",
        "ring_arc": "#E5B965",
        "ring_clock": "#F8FAFC",
        "season_fg": "#111622",
        "season_bg": "#E5B965",
        "season_border": "#F3D28F",
        "theme_fg": "#38BDF8",
        "theme_bg": "#162A40",
        "sky_bg": "#141C2E",
        "dwm_caption": 0x0020140F,
        "dwm_text": 0x00FCFAF8,
    },
}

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
    """Load independent Child UI preferences without ever touching .ogk-launcher-config.json."""
    target = resolve_child_ui_prefs_path(prefs_path)
    if target is None:
        return {"child_christmas": False, "child_theme": "light"}
    try:
        if target.is_file():
            loaded = json.loads(target.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                christmas = bool(loaded.get("child_christmas", False))
                theme = "dark" if str(loaded.get("child_theme", "light")).strip().lower() == "dark" else "light"
                return {"child_christmas": christmas, "child_theme": theme}
    except (OSError, ValueError):
        pass
    return {"child_christmas": False, "child_theme": "light"}


def save_child_ui_prefs(
    christmas: bool,
    theme: str = "light",
    *,
    prefs_path: str | Path | None = None,
) -> dict[str, object]:
    """Persist independent Child UI preferences atomically (or to RAM under pytest without prefs_path)."""
    clean = {
        "child_christmas": bool(christmas),
        "child_theme": "dark" if str(theme).strip().lower() == "dark" else "light",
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
        # Warm festive tree + snow garlands + gold star + colorful baubles + red gift box (from art-festive-tree & art-parcel)
        w, h = int(round(92 * s)), int(round(76 * s))
        shapes = [
            # Trunk
            ("poly", [(41 * s, 56 * s), (51 * s, 56 * s), (51 * s, 70 * s), (41 * s, 70 * s)], "#7C4A32", "", 0.0),
            # Three warm pine tiers with snow trim
            ("poly", [(46 * s, 26 * s), (17 * s, 60 * s), (75 * s, 60 * s)], "#1F7A54", "#155E40", 1.2 * s),
            ("poly", [(22 * s, 59 * s), (34 * s, 62 * s), (46 * s, 58 * s), (58 * s, 62 * s), (70 * s, 59 * s), (74 * s, 56 * s), (18 * s, 56 * s)], "#FFFFFF", "", 0.0),
            ("poly", [(46 * s, 16 * s), (23 * s, 45 * s), (69 * s, 45 * s)], "#268C62", "#176646", 1.1 * s),
            ("poly", [(26 * s, 44 * s), (37 * s, 47 * s), (46 * s, 43 * s), (56 * s, 47 * s), (66 * s, 44 * s), (68 * s, 41 * s), (24 * s, 41 * s)], "#FFFFFF", "", 0.0),
            ("poly", [(46 * s, 8 * s), (29 * s, 30 * s), (63 * s, 30 * s)], "#32A374", "#1E7551", 1.0 * s),
            # Warm gold garland lines
            ("line", 32 * s, 31 * s, 59 * s, 26 * s, 2.0 * s, "#F3C462"),
            ("line", 26 * s, 46 * s, 64 * s, 38 * s, 2.1 * s, "#F3C462"),
            # Multi-color ornaments (candy red, ice blue, berry pink, star gold)
            ("circle", 38 * s, 26 * s, 3.3 * s, "#DC2626", 1.0),
            ("circle", 54 * s, 36 * s, 3.5 * s, "#0284C7", 1.0),
            ("circle", 34 * s, 49 * s, 3.7 * s, "#E11D48", 1.0),
            ("circle", 58 * s, 51 * s, 3.5 * s, "#F59E0B", 1.0),
            ("circle", 46 * s, 39 * s, 3.1 * s, "#DC2626", 1.0),
            # Golden star topper
            ("poly", _star_points(46 * s, 9 * s, 8.5 * s, 4.0 * s), "#FACC15", "#D97706", 1.2 * s),
            # Cute candy-red gift box at right base
            ("poly", [(61 * s, 53 * s), (81 * s, 53 * s), (81 * s, 71 * s), (61 * s, 71 * s)], "#C81E1E", "#991B1B", 1.0 * s),
            ("poly", [(59 * s, 49 * s), (83 * s, 49 * s), (83 * s, 54 * s), (59 * s, 54 * s)], "#EF4444", "#B91C1C", 0.9 * s),
            ("poly", [(69 * s, 49 * s), (73 * s, 49 * s), (73 * s, 71 * s), (69 * s, 71 * s)], "#FDE047", "", 0.0),
            ("line", 67 * s, 46 * s, 71 * s, 49 * s, 2.2 * s, "#FACC15"),
            ("line", 75 * s, 46 * s, 71 * s, 49 * s, 2.2 * s, "#FACC15"),
            # Twinkling accent stars
            ("poly", _star_points(13 * s, 18 * s, 4.5 * s, 1.9 * s, 4), "#F59E0B", "", 0.0),
            ("poly", _star_points(80 * s, 18 * s, 4.0 * s, 1.7 * s, 4), "#38BDF8", "", 0.0),
        ]
        return _rasterize_supersampled_shapes(
            master, w, h, bg_hex, shapes, cache_key=("motif_tree", w, h, bg_hex, has_svg_bundle, HAS_PIL)
        )

    if motif == "gift_bell":
        # Banner right ornament: Golden bell + red ribbon bow + candy gift & stars (from art-festive-bell)
        w, h = int(round(62 * s)), int(round(36 * s))
        shapes = [
            # Jingle bell body
            ("circle", 22 * s, 27 * s, 4.2 * s, "#D97706", 1.0),
            ("poly", [(22 * s, 8 * s), (12 * s, 26 * s), (32 * s, 26 * s)], "#FBBF24", "#D97706", 1.2 * s),
            ("circle", 22 * s, 13 * s, 5.2 * s, "#FBBF24", 1.0),
            # Red ribbon bow on bell
            ("poly", [(22 * s, 9 * s), (14 * s, 5 * s), (15 * s, 12 * s)], "#DC2626", "", 0.0),
            ("poly", [(22 * s, 9 * s), (30 * s, 5 * s), (29 * s, 12 * s)], "#DC2626", "", 0.0),
            ("circle", 22 * s, 9 * s, 2.4 * s, "#991B1B", 1.0),
            # Berry & mini gift parcel beside bell
            ("poly", [(38 * s, 15 * s), (54 * s, 15 * s), (54 * s, 30 * s), (38 * s, 30 * s)], "#C81E1E", "#991B1B", 0.9 * s),
            ("poly", [(44.5 * s, 15 * s), (47.5 * s, 15 * s), (47.5 * s, 30 * s), (44.5 * s, 30 * s)], "#FDE047", "", 0.0),
            ("poly", [(38 * s, 21 * s), (54 * s, 21 * s), (54 * s, 24 * s), (38 * s, 24 * s)], "#FDE047", "", 0.0),
            ("line", 43 * s, 12 * s, 46 * s, 15 * s, 2.0 * s, "#FACC15"),
            ("line", 49 * s, 12 * s, 46 * s, 15 * s, 2.0 * s, "#FACC15"),
            ("poly", _star_points(7 * s, 11 * s, 3.6 * s, 1.5 * s, 4), "#E5B965", "", 0.0),
            ("poly", _star_points(56 * s, 8 * s, 3.4 * s, 1.4 * s, 4), "#38BDF8", "", 0.0),
        ]
        return _rasterize_supersampled_shapes(
            master, w, h, bg_hex, shapes, cache_key=("motif_gift_bell", w, h, bg_hex, has_svg_bundle, HAS_PIL)
        )

    if motif == "stocking":
        # Cute red & snow-white Christmas stocking (from art-festive-stocking, ~24px)
        sz = int(round(26 * s))
        shapes = [
            ("poly", [(9 * s, 6 * s), (18 * s, 6 * s), (18 * s, 18 * s), (22 * s, 20 * s), (21 * s, 24 * s), (8 * s, 22 * s), (9 * s, 15 * s)], "#DC2626", "#991B1B", 0.9 * s),
            ("circle", 19.5 * s, 21.2 * s, 3.2 * s, "#DC2626", 1.0),
            ("poly", [(8 * s, 3 * s), (19 * s, 3 * s), (19 * s, 8 * s), (8 * s, 8 * s)], "#FFFFFF", "#CBD5E1", 0.9 * s),
            ("circle", 18 * s, 6 * s, 2.2 * s, "#15803D", 1.0),
            ("circle", 16.5 * s, 6.5 * s, 1.5 * s, "#E11D48", 1.0),
        ]
        return _rasterize_supersampled_shapes(
            master, sz, sz, bg_hex, shapes, cache_key=("motif_stocking", sz, bg_hex, has_svg_bundle, HAS_PIL)
        )

    # Default small motif: "flake" — 6-branch ice-blue & gold crystal snowflake (from art-festive-flake, ~24px)
    sz = int(round(26 * s))
    cx = cy = sz * 0.5
    rad = 9.5 * s
    shapes = []
    for k in range(3):
        ang = k * pi / 3.0
        dx, dy = cos(ang) * rad, sin(ang) * rad
        shapes.append(("line", cx - dx, cy - dy, cx + dx, cy + dy, 1.8 * s, "#0284C7"))
        for sign in (-1.0, 1.0):
            bx, by = cx + sign * dx * 0.58, cy + sign * dy * 0.58
            for off in (pi / 3.0, -pi / 3.0):
                tx = bx + sign * cos(ang + off) * (3.2 * s)
                ty = by + sign * sin(ang + off) * (3.2 * s)
                shapes.append(("line", bx, by, tx, ty, 1.3 * s, "#38BDF8"))
    shapes.append(("circle", cx, cy, 2.2 * s, "#E5B965", 1.0))
    return _rasterize_supersampled_shapes(
        master, sz, sz, bg_hex, shapes, cache_key=("motif_flake", sz, bg_hex, has_svg_bundle, HAS_PIL)
    )


def render_snow_sprites(master, *, dark: bool, dpr: float = 1.0) -> list[tk.PhotoImage]:
    """Build 4 soft radial-glow anti-aliased RGBA snowflake sprites (4x supersampled)."""
    s = max(1.0, float(dpr))
    specs = (
        (max(6, int(round(7 * s))), "#FFFFFF" if dark else "#5B9BD5", 0.90 if dark else 0.72),
        (max(8, int(round(10 * s))), "#F8FAFC" if dark else "#3B82F6", 0.85 if dark else 0.62),
        (max(10, int(round(13 * s))), "#E2E8F0" if dark else "#FFFFFF", 0.72 if dark else 0.92),
        (max(8, int(round(9 * s))), "#E5B965" if dark else "#60A5FA", 0.82 if dark else 0.66),
    )
    sprites: list[tk.PhotoImage] = []
    for dim, hex_col, peak_alpha in specs:
        key = ("snow_sprite", dim, hex_col, peak_alpha)
        cached = _cache_get(master, key)
        if cached is not None:
            sprites.append(cached)
            continue
        rgb = _hex_rgb(hex_col)
        cx = cy = dim * 0.5
        max_r = max(1.5, dim * 0.46)
        rows: list[bytes] = []
        for y in range(dim):
            row = bytearray([0])
            for x in range(dim):
                d = hypot((x + 0.5) - cx, (y + 0.5) - cy) / max_r
                if d >= 1.0:
                    row.extend((0, 0, 0, 0))
                else:
                    falloff = (1.0 - d * d) ** 1.6
                    a = min(255, max(0, int(round(peak_alpha * falloff * 255.0))))
                    row.extend((rgb[0], rgb[1], rgb[2], a))
            rows.append(bytes(row))
        try:
            img = tk.PhotoImage(master=master, data=_encode_png(dim, dim, rows, rgba=True))
            sprites.append(_cache_put(master, key, img))
        except Exception:
            continue
    return sprites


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


def scrollable(parent, bg: str = CANVAS):
    outer = tk.Frame(parent, bg=bg)
    outer.pack(fill="both", expand=True)
    canvas = tk.Canvas(outer, bg=bg, highlightthickness=0, yscrollincrement=24)
    scroll = ttk.Scrollbar(outer, orient="vertical", command=canvas.yview)
    canvas.configure(yscrollcommand=scroll.set)
    scroll.pack(side="right", fill="y")
    canvas.pack(side="left", fill="both", expand=True)
    frame = tk.Frame(canvas, bg=bg)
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
    frame._scroll_outer = outer
    frame._scroll_canvas = canvas
    return frame


def panel(parent, color=SURFACE, pad=14, *, border="", accent_line=""):
    """Let Tk size the content normally, painting 4x supersampled anti-aliased rounded corners behind it."""
    shell = tk.Frame(parent, bg=parent["bg"])
    back = tk.Canvas(shell, bg=parent["bg"], highlightthickness=0)
    back.place(relwidth=1, relheight=1)
    body = tk.Frame(shell, bg=color)
    body.pack(fill="both", expand=True, padx=pad, pady=pad)
    cfg = {"color": color, "border": border, "accent_line": accent_line, "caps": None}

    def repaint(w: int | None = None, h: int | None = None):
        width = int(w if w is not None else back.winfo_width())
        height = int(h if h is not None else back.winfo_height())
        if width <= 2 or height <= 2:
            return
        parent_bg = parent["bg"]
        fill = str(cfg["color"])
        bd = str(cfg["border"] or "")
        acc = str(cfg["accent_line"] or "")
        shell.configure(bg=parent_bg)
        back.configure(bg=parent_bg)
        body.configure(bg=fill)
        back.delete("panel_bg")
        r = int(min(pad + 2, width // 2, height // 2))
        caps = _corner_caps_aa(back, r, fill, parent_bg, bd) if r >= 4 else None
        cfg["caps"] = caps
        if caps is not None:
            tl, tr, bl, br = caps
            back.create_rectangle(r, 0, width - r, height, fill=fill, outline="", tags=("panel_bg",))
            back.create_rectangle(0, r, width, height - r, fill=fill, outline="", tags=("panel_bg",))
            if bd:
                back.create_line(r, 0, width - r, 0, fill=bd, width=1, tags=("panel_bg",))
                back.create_line(r, height - 1, width - r, height - 1, fill=bd, width=1, tags=("panel_bg",))
                back.create_line(0, r, 0, height - r, fill=bd, width=1, tags=("panel_bg",))
                back.create_line(width - 1, r, width - 1, height - r, fill=bd, width=1, tags=("panel_bg",))
            if acc:
                back.create_rectangle(r + 2, 0, width - r - 2, 2, fill=acc, outline="", tags=("panel_bg",))
            back.create_image(0, 0, image=tl, anchor="nw", tags=("panel_bg",))
            back.create_image(width - r, 0, image=tr, anchor="nw", tags=("panel_bg",))
            back.create_image(0, height - r, image=bl, anchor="nw", tags=("panel_bg",))
            back.create_image(width - r, height - r, image=br, anchor="nw", tags=("panel_bg",))
            back.tag_lower("panel_bg")
        else:
            # Crisp integer-grid 1px fallback without jagged create_polygon stair-stepping
            back.create_rectangle(
                0, 0, width - 1, height - 1,
                fill=fill,
                outline=bd or fill,
                width=1,
                tags=("panel_bg",),
            )
            if acc:
                back.create_rectangle(1, 0, width - 2, 2, fill=acc, outline="", tags=("panel_bg",))
            back.tag_lower("panel_bg")

    def set_panel_colors(new_color: str, *, new_border: str = "", new_accent: str = ""):
        cfg["color"] = new_color
        cfg["border"] = new_border
        cfg["accent_line"] = new_accent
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
        self._themed_buttons: list[tuple[tk.Button, str, str]] = []
        self._themed_labels: list[tuple[tk.Label, str]] = []
        self._snow_after_id: str | None = None
        self._snow_particles: list[dict[str, float | int]] = []
        self._snow_sprites: list[tk.PhotoImage] = []
        self._snow_paused = False
        self._destroying = False
        self._last_fraction = 0.0

        prefs = load_child_ui_prefs(self._prefs_path)
        self.christmas = bool(prefs.get("child_christmas", False))
        self.child_theme = "dark" if prefs.get("child_theme") == "dark" else "light"

        self.frame = scrollable(parent)
        self.canvas = self.frame.master
        self.refresh, self.submit_task = refresh, submit_task
        self.view = {}
        self.page = "home"
        self.banner = tk.StringVar(parent, STARTUP)
        self.feedback = tk.StringVar(parent)
        self.request_notice = tk.StringVar(parent)
        self.block = tk.StringVar(parent)

        self.header = self.card(self.frame, LILAC)
        self.header.columnconfigure(1, weight=1)

        # Panoramic winter sky & snow banner inside header (visible only in Christmas mode; 0 trace in default)
        sky_h = int(round(38 * self.dpr))
        self.snow_banner = tk.Canvas(self.header, height=sky_h, bg=LILAC, highlightthickness=0)
        self.snow_banner.grid(row=0, column=0, columnspan=3, sticky="ew", pady=(0, 6))
        self.snow_banner.grid_remove()

        self.art = draw_star(self.header, dpr=self.dpr)
        self._aa_images["art"] = getattr(self.art, "_aa_photo", None)

        self.header_controls = tk.Frame(self.header, bg=LILAC)
        self.header_controls.grid(row=1, column=2, padx=(6, 0), sticky="e")

        self.season_button = self.button(
            self.header_controls,
            "❄ Giáng sinh: Tắt",
            self.toggle_christmas,
            VIOLET,
            SURFACE,
            role_fg="season_fg",
            role_bg="season_bg",
            compact=True,
        )
        self.season_button.tile.pack(side="left", padx=(0, 6))

        self.theme_button = self.button(
            self.header_controls,
            "☾ Tối",
            self.toggle_christmas_theme,
            VIOLET,
            SURFACE,
            role_fg="theme_fg",
            role_bg="theme_bg",
            compact=True,
        )
        self.theme_button.tile.pack(side="left", padx=(0, 6))
        self.theme_button.tile.pack_forget()

        self.reload = self.button(
            self.header_controls, "↻  Cập nhật", refresh, VIOLET, SURFACE, role_fg="violet", role_bg="surface"
        )
        self.reload.tile.pack(side="left")

        def _layout_header(event):
            narrow = event.width < 600
            self.header_controls.grid_configure(
                row=2 if narrow else 1,
                column=1 if narrow else 2,
                sticky="w" if narrow else "e",
                padx=(0, 0) if narrow else (6, 0),
                pady=(6, 0) if narrow else (0, 0),
            )

        self.header.bind("<Configure>", _layout_header)

        self.title_frame = tk.Frame(self.header, bg=LILAC)
        self.title_frame.grid(row=1, column=1, sticky="ew")
        self.kicker_label = self._track_label(
            label(self.title_frame, "OpenGuard Kids   •   Đang chạy công khai", fg=TEAL, size=10, bold=True),
            "teal",
        )
        self.greeting = self._track_label(label(self.title_frame, "Xin chào, em!", size=19, bold=True), "ink")
        self.date = self._track_label(label(self.title_frame, fg=MUTED, size=10), "muted")

        self.connection = label(self.frame, "Đang kết nối với dịch vụ…", fg=TEAL, bold=True)
        self.connection.pack_configure(padx=22, pady=(7, 0))
        self.pair = None
        if pair:
            self.pair = self.button(
                self.frame, "Ghép đôi với phụ huynh", pair, SURFACE, PURPLE, role_fg="primary_fg", role_bg="primary_bg"
            )

        self.alerts = tk.Frame(self.frame, bg=CANVAS)
        self.alerts.pack(fill="x", padx=14)
        for variable, color, role in (
            (self.block, AMBER, "amber"),
            (self.feedback, VIOLET, "violet"),
            (self.request_notice, ROSE, "rose"),
        ):
            self.message(variable, color, role)
        self.home = tk.Frame(self.frame, bg=CANVAS)
        self.home.pack(fill="x")
        self.detail = tk.Frame(self.frame, bg=CANVAS)
        self.back = self.button(
            self.detail, "←  Về trang của em", self.go_home, VIOLET, LILAC, role_fg="violet", role_bg="lilac"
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
            self.button(self.actions_frame, "＋  Xin thêm giờ", more_time, SURFACE, PURPLE, role_fg="primary_fg", role_bg="primary_bg"),
            self.button(self.actions_frame, "⚑  Báo trang bị chặn nhầm", report_domain, AMBER, PEACH, role_fg="amber", role_bg="peach"),
            self.button(self.actions_frame, "✉  Yêu cầu và phản hồi", lambda: self.open("history"), ROSE, PINK, role_fg="rose", role_bg="pink"),
            self.button(self.actions_frame, "▥  Báo cáo của em", lambda: self.open("report"), BLUE, SKY, role_fg="blue", role_bg="sky"),
            self.button(self.actions_frame, "★  Nhiệm vụ của em", lambda: self.open("tasks"), TEAL, MINT, role_fg="teal", role_bg="mint"),
            self.button(self.actions_frame, "☷  Quy tắc dùng máy", lambda: self.open("rules"), VIOLET, LILAC, role_fg="violet", role_bg="lilac"),
        ]
        self.actions_frame.bind("<Configure>", lambda e: self.layout_actions(self.actions_frame, e.width))
        self.columns = 0
        self.notice_card = self.card(self.home, PEACH)
        self.notice_head = tk.Frame(self.notice_card, bg=PEACH)
        self.notice_head.pack(fill="x")
        self.notice_motif = tk.Label(self.notice_head, bg=PEACH, bd=0)
        self.notice_title = tk.Label(
            self.notice_head, text="Nhắc em", bg=PEACH, fg=AMBER, anchor="w", font=("Segoe UI", 11, "bold")
        )
        self.notice_title.pack(side="left", fill="x", expand=True)
        self._track_label(self.notice_title, "amber")
        self.notice_body = self._track_label(label(self.notice_card, textvariable=self.banner), "ink")
        self.extras = tk.Frame(self.home, bg=CANVAS)
        self.extras.pack(fill="x")
        self.links_frame = tk.Frame(self.home, bg=CANVAS)
        self.links_frame.pack(fill="x", padx=14, pady=10)
        self.privacy_btn = self.button(
            self.links_frame, "Quyền riêng tư", lambda: self.open("privacy"), TEAL, MINT, role_fg="teal", role_bg="mint"
        )
        self.privacy_btn.tile.pack(side="left", fill="both", expand=True)
        self.emergency_btn = self.button(
            self.links_frame, "Trợ giúp 111", emergency, ROSE, PINK, role_fg="rose", role_bg="pink"
        )
        self.emergency_btn.tile.pack(side="right", fill="both", expand=True)
        self.set_enabled(False)

        self.snow_banner.bind("<Configure>", self._on_snow_banner_configure)
        self.frame.bind("<Unmap>", self._on_unmap, add="+")
        self.frame.bind("<Map>", self._on_map, add="+")
        self.frame.bind("<Destroy>", self._on_destroy, add="+")

        if self.christmas:
            self.apply_appearance()
        else:
            self._sync_dwm()

    def palette(self) -> dict[str, object]:
        if not self.christmas:
            return PALETTES["default"]
        return PALETTES["christmas_dark" if self.child_theme == "dark" else "christmas_light"]

    def _track_label(self, widget: tk.Label, fg_role: str) -> tk.Label:
        self._themed_labels.append((widget, fg_role))
        return widget

    def card(self, parent, color=SURFACE):
        pal = self.palette()
        body = panel(parent, color, border=str(pal["border"]), accent_line=str(pal["accent_line"]))
        body.master.pack(fill="x", padx=14, pady=(10, 0))
        return body

    def button(self, parent, text, command, fg, bg, *, role_fg="", role_bg="", compact=False):
        pad = 6 if compact else 8
        pal = self.palette()
        bd = str(pal["season_border"]) if role_bg == "season_bg" and self.christmas else str(pal["border"])
        body = panel(parent, bg, pad=pad, border=bd)
        font_size = 10 if compact else 11
        widget = tk.Button(
            body, text=text, command=command, fg=fg, bg=bg,
            activebackground=str(pal["active_bg"]), activeforeground=str(pal["active_fg"]),
            disabledforeground=str(pal["disabled_fg"]), font=("Segoe UI", font_size, "bold"),
            relief="flat", bd=0, cursor="hand2", pady=3 if compact else 5, padx=5 if compact else 6,
            wraplength=220, highlightthickness=1, highlightcolor=str(pal["ink"]), highlightbackground=bg,
        )
        widget.tile = body.master
        widget._panel_body = body
        widget.pack(fill="both", expand=True)
        if not compact:
            widget.bind("<Configure>", lambda e: widget.configure(wraplength=max(45, e.width - 20)))
        widget.bind("<FocusIn>", self.frame.scroll_focus)
        widget.bind("<Return>", lambda _: widget.invoke())
        widget.bind("<Enter>", lambda _: widget.configure(highlightbackground=widget["fg"]))
        widget.bind("<Leave>", lambda _: widget.configure(highlightbackground=widget["bg"]))
        if role_fg and role_bg:
            self._themed_buttons.append((widget, role_fg, role_bg))
        return widget

    def toggle_christmas(self):
        """Independent Child UI Christmas toggle (never muted or overridden by Web or Desktop UI)."""
        self.set_christmas(not self.christmas)

    def toggle_christmas_theme(self):
        """Switch between Warm Light Christmas and Cozy Dark Christmas on Child UI."""
        next_theme = "dark" if self.child_theme != "dark" else "light"
        self.set_christmas(self.christmas, theme=next_theme)

    def set_christmas(self, enabled: bool, *, theme: str | None = None, persist: bool = True):
        self.christmas = bool(enabled)
        if theme in ("light", "dark"):
            self.child_theme = theme
        if persist:
            save_child_ui_prefs(self.christmas, self.child_theme, prefs_path=self._prefs_path)
        self.apply_appearance()

    def _sync_dwm(self):
        pal = self.palette()
        try:
            top = self.frame.winfo_toplevel()
            apply_tk_dwm_titlebar(top, str(pal["canvas"]), str(pal["ink"]), dark=bool(pal["dark"]))
        except Exception:
            pass

    def _stop_snow(self):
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
        pal = self.palette()
        self._snow_sprites = render_snow_sprites(self.snow_banner, dark=bool(pal["dark"]), dpr=self.dpr)
        target = max(16, min(34, w // 22))
        if len(self._snow_particles) == target:
            return
        rng = random.Random(1225)
        fallback_cols = ("#F8FAFC", "#CBD5E1", "#E5B965") if pal["dark"] else ("#FFFFFF", "#9ECAE8", "#CFE6F7")
        self._snow_particles = []
        for idx in range(target):
            px = rng.uniform(6.0, max(24.0, w - 70.0))
            py = rng.uniform(2.0, h - 2.0)
            sp_idx = idx % max(1, len(self._snow_sprites))
            if self._snow_sprites:
                item = self.snow_banner.create_image(
                    px, py, image=self._snow_sprites[sp_idx], anchor="center", tags=("snow",)
                )
            else:
                rad = 2.0 if idx % 2 == 0 else 3.0
                col = fallback_cols[idx % len(fallback_cols)]
                item = self.snow_banner.create_oval(
                    px - rad, py - rad, px + rad, py + rad, fill=col, outline="", tags=("snow",)
                )
            self._snow_particles.append({
                "item": item,
                "x": px,
                "y": py,
                "vy": rng.uniform(0.45, 1.05) * self.dpr,
                "amp": rng.uniform(0.28, 0.72) * self.dpr,
                "phase": rng.uniform(0.0, 2.0 * pi),
                "freq": rng.uniform(0.05, 0.11),
            })
        self.snow_banner.tag_lower("snow")

    def _paint_snow_banner_decor(self, width: int, height: int):
        pal = self.palette()
        sky_bg = str(pal["sky_bg"])
        self.snow_banner.configure(bg=sky_bg)
        self.snow_banner.delete("decor")
        w = max(240, int(width))
        h = max(28, int(height))

        # Festive warm string-light cord & 4x supersampled glowing multi-color bulbs
        bulb_colors = ("#DC4C4C", "#E5B965", "#38BDF8", "#F472B6", "#E5B965", "#2EA07A")
        cord_col = "#64748B" if pal["dark"] else "#94A3B8"
        step = max(56, int(round(74 * self.dpr)))
        max_x = max(90, w - int(round(82 * self.dpr)))
        prev_x, prev_y = 8, 4
        idx = 0
        bulb_refs: list[tk.PhotoImage] = []
        for bx in range(36, max_x, step):
            by = int(round(10 * self.dpr + (3 * self.dpr if idx % 2 else 0)))
            self.snow_banner.create_line(prev_x, prev_y, bx, by - 3, fill=cord_col, width=1, tags=("decor",))
            col = bulb_colors[idx % len(bulb_colors)]
            r = max(3, int(round(3.5 * self.dpr)))
            bulb_img = _render_bulb_photo(self.snow_banner, r, col, sky_bg)
            if bulb_img is not None:
                bulb_refs.append(bulb_img)
                self.snow_banner.create_image(bx, by, image=bulb_img, anchor="center", tags=("decor",))
            else:
                self.snow_banner.create_oval(bx - r, by - r, bx + r, by + r, fill=col, outline="", tags=("decor",))
            prev_x, prev_y = bx, by - 3
            idx += 1
        self._aa_images["banner_bulbs"] = bulb_refs

        # Right-side festive gift & golden bell motif (4x supersampled)
        motif = render_festive_motif_photo(
            self.snow_banner, "gift_bell", sky_bg, dpr=self.dpr, asset_root=self._asset_root
        )
        if motif is not None:
            self._festive_images["banner_gift_bell"] = motif
            self.snow_banner.create_image(w - 8, h // 2, image=motif, anchor="e", tags=("decor",))
        else:
            self.snow_banner.create_text(
                w - 12, h // 2, text="★  ❄  ★", fill=str(pal["amber"]),
                font=("Segoe UI", 10, "bold"), anchor="e", tags=("decor",),
            )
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
            max_snow_x = max(40.0, w - 72.0 * self.dpr)
            for p in self._snow_particles:
                phase = float(p["phase"]) + float(p["freq"])
                nx = float(p["x"]) + sin(phase) * float(p["amp"]) + 0.16 * self.dpr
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
        if self._destroying or not self.christmas or self._snow_paused or self._snow_after_id is not None:
            return
        try:
            if self.snow_banner.winfo_exists() and self.snow_banner.winfo_ismapped():
                self._snow_after_id = self._parent.after(SNOW_INTERVAL_MS, self._tick_snow)
        except tk.TclError:
            self._snow_after_id = None

    def _on_unmap(self, _event=None):
        self._snow_paused = True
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
        self.art.configure(bg=hdr_bg)
        self.art.delete("mascot_img")
        if self.christmas:
            self.art.itemconfigure(self.art._star_poly, state="hidden")
            tree_img = render_festive_motif_photo(
                self.art, "tree", hdr_bg, dpr=self.dpr, asset_root=self._asset_root
            )
            if tree_img is not None:
                self._festive_images["tree"] = tree_img
                self.art.create_image(
                    int(self.art["width"]) // 2, int(self.art["height"]) // 2,
                    image=tree_img, anchor="center", tags=("mascot_img",),
                )
            else:
                self.art.itemconfigure(self.art._star_poly, state="normal")

            stocking = render_festive_motif_photo(
                self.quota_head, "stocking", str(pal["surface"]), dpr=self.dpr, asset_root=self._asset_root
            )
            if stocking is not None:
                self._festive_images["stocking"] = stocking
                self.quota_motif.configure(image=stocking, text="", bg=str(pal["surface"]))
            else:
                self.quota_motif.configure(image="", text="❄", fg=str(pal["blue"]), bg=str(pal["surface"]))
            self.quota_motif.pack(side="right", padx=(6, 0))

            flake = render_festive_motif_photo(
                self.notice_head, "flake", str(pal["notice_bg"]), dpr=self.dpr, asset_root=self._asset_root
            )
            if flake is not None:
                self._festive_images["flake"] = flake
                self.notice_motif.configure(image=flake, text="", bg=str(pal["notice_bg"]))
            else:
                self.notice_motif.configure(image="", text="❄", fg=str(pal["blue"]), bg=str(pal["notice_bg"]))
            self.notice_motif.pack(side="right", padx=(6, 0))
        else:
            self._festive_images.clear()
            self.quota_motif.configure(image="", text="")
            self.quota_motif.pack_forget()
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
        """Update all colors, 4x supersampled graphics, snow loop, motifs, and DWM in-place without losing form state."""
        pal = self.palette()
        canvas_bg = str(pal["canvas"])
        surface_bg = str(pal["surface"])
        hdr_bg = str(pal["card_alt"])
        notice_bg = str(pal["notice_bg"])
        bd = str(pal["border"])
        acc = str(pal["accent_line"])

        # Outer scroll containers
        self.frame.configure(bg=canvas_bg)
        self.frame._scroll_canvas.configure(bg=canvas_bg)
        self.frame._scroll_outer.configure(bg=canvas_bg)
        for container in (self.alerts, self.home, self.detail, self.content, self.actions_frame,
                          self.extras, self.links_frame, self.access_box, self.web_cards):
            container.configure(bg=canvas_bg)

        # Header card & controls
        self.header._set_panel_colors(hdr_bg, new_border=bd, new_accent=acc)
        self.header_controls.configure(bg=hdr_bg)
        self.title_frame.configure(bg=hdr_bg)

        # Independent Christmas button & Light/Dark Christmas toggle button (always normal & clickable)
        self.season_button.configure(
            text="❄ Giáng sinh: Bật" if self.christmas else "❄ Giáng sinh: Tắt",
            state="normal",
        )
        if self.christmas:
            self.theme_button.configure(
                text="☀ Sáng" if self.child_theme == "dark" else "☾ Tối",
                state="normal",
            )
            if not self.theme_button.tile.winfo_manager():
                self.theme_button.tile.pack(side="left", padx=(0, 6), before=self.reload.tile)
            self.snow_banner.grid()
            w = max(240, self.snow_banner.winfo_width() or self.header.winfo_width() or 680)
            h = max(28, int(round(38 * self.dpr)))
            self._paint_snow_banner_decor(w, h)
            self.snow_banner.delete("snow")
            self._snow_particles.clear()
            self._ensure_snow_particles(w, h)
            self._start_snow_if_ready()
        else:
            self._stop_snow()
            self.snow_banner.grid_remove()
            if self.theme_button.tile.winfo_manager():
                self.theme_button.tile.pack_forget()

        # Quota card, metrics & supersampled ring
        self.quota_card._set_panel_colors(surface_bg, new_border=bd, new_accent=acc)
        self.stats_frame.configure(bg=surface_bg)
        self.quota_head.configure(bg=surface_bg)
        self.metrics_frame.configure(bg=surface_bg)
        self.used_cell._set_panel_colors(str(pal["sky"]), new_border=bd)
        self.total_cell._set_panel_colors(str(pal["lilac"]), new_border=bd)
        self._update_ring_visual(self._last_fraction)

        # Web access cards & reminder card
        self.web_card_bodies[True]._set_panel_colors(str(pal["mint"]), new_border=bd)
        self.web_card_bodies[False]._set_panel_colors(str(pal["peach"]), new_border=bd)
        self.notice_card._set_panel_colors(notice_bg, new_border=bd, new_accent=acc)
        self.notice_head.configure(bg=notice_bg)

        # All semantic buttons
        for btn, fg_role, bg_role in self._themed_buttons:
            if not btn.winfo_exists():
                continue
            b_fg = str(pal[fg_role])
            b_bg = str(pal[bg_role])
            b_bd = str(pal["season_border"]) if bg_role == "season_bg" and self.christmas else bd
            btn._panel_body._set_panel_colors(b_bg, new_border=b_bd)
            btn.configure(
                fg=b_fg,
                bg=b_bg,
                activebackground=str(pal["active_bg"]),
                activeforeground=str(pal["active_fg"]),
                disabledforeground=str(pal["disabled_fg"]),
                highlightcolor=str(pal["ink"]),
                highlightbackground=b_bg,
            )

        # All tracked labels adopt their parent's new background and semantic text color
        for lbl, fg_role in self._themed_labels:
            if lbl.winfo_exists():
                lbl.configure(bg=lbl.master["bg"], fg=str(pal[fg_role]))

        enrolled = bool(self.view.get("enrolled"))
        connected = enrolled and self.view.get("version") and not self.view.get("server_offline")
        self.connection.configure(bg=canvas_bg, fg=str(pal["teal"] if connected else pal["amber"]))

        if self.view.get("transparency") and (self.view["transparency"].get("report") or {}).get("today"):
            if self.christmas:
                self.source.configure(
                    text=("Đồng hồ ước tính giờ còn lại. " if self._last_live else "")
                    + "Vòng màu là phần hạn mức chung đã dùng khi đồng bộ."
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
            button.tile.grid(row=i // columns, column=i % columns, sticky="nsew", padx=5, pady=4)

    def message(self, variable, color, role: str):
        item = self._track_label(label(self.alerts, textvariable=variable, fg=color, bold=True), role)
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
        self.web_card_bodies = {}
        cards = {}
        for allowed, title, fg, bg, role in (
            (True, "✓  Web em có thể mở", TEAL, MINT, "teal"),
            (False, "◷  Web chưa thể mở", AMBER, PEACH, "amber"),
        ):
            card = panel(self.web_cards, bg, pad=11)
            self._track_label(label(card, title, fg=fg, size=12, bold=True), role)
            cards[allowed] = card.master
            self.web_card_bodies[allowed] = card
            self.web_names[allowed] = self._track_label(label(card, fg=fg), role)

        def layout(event):
            narrow = event.width < 570
            self.web_cards.columnconfigure(1, weight=0 if narrow else 1, uniform="" if narrow else "access")
            cards[True].grid(row=0, column=0, sticky="nsew", padx=(0, 0 if narrow else 5))
            cards[False].grid(row=int(narrow), column=int(not narrow), sticky="nsew",
                              padx=(0 if narrow else 5, 0), pady=(8 if narrow else 0, 0))

        self.web_cards.bind("<Configure>", layout)
        self.access_note = self._track_label(label(self.access_box, fg=MUTED, size=10), "muted")
        self.access_button = self.button(
            self.access_box, "Xem giờ, lý do và ứng dụng  →",
            lambda: self.open("access"), BLUE, SKY, role_fg="blue", role_bg="sky",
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
        self.ring = tk.Canvas(self.quota_card, width=self._ring_px, height=self._ring_px, bg=SURFACE, highlightthickness=0)
        self.ring.pack(side="left", padx=(0, 14))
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
            ("Đã dùng", BLUE, SKY, "blue"),
            ("Hạn mức chung", VIOLET, LILAC, "violet"),
        )):
            cell = panel(self.metrics_frame, bg, pad=8)
            cell.master.grid(row=0, column=i, sticky="nsew", padx=(0, 6) if not i else (0, 0))
            self._track_label(label(cell, text, fg=fg, size=10), role)
            value = self._track_label(label(cell, "—", fg=fg, bold=True), role)
            if i:
                self.total = value
                self.total_cell = cell
            else:
                self.used = value
                self.used_cell = cell
        self.bonus = self._track_label(label(self.stats_frame, fg=TEAL, bold=True), "teal")
        self.bonus.pack_forget()
        self.schedule = self._track_label(label(self.stats_frame), "ink")
        self.source = self._track_label(label(self.stats_frame, fg=MUTED, size=10), "muted")
        self.quota_card.bind("<Configure>", lambda e: self.ring.pack_configure(
            side="top" if e.width < 490 else "left", padx=(0, 0 if e.width < 490 else 14)))

    def set_enabled(self, enabled):
        for button in (self.reload, *self.actions[:2]):
            button.configure(state="normal" if enabled else "disabled")
        # Independent Child Christmas toggle ALWAYS stays normal & clickable
        self.season_button.configure(state="normal")
        self.theme_button.configure(state="normal")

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
        self.connection.configure(text="●  " + status, fg=str(pal["teal"] if connected else pal["amber"]))

        clock, fraction, total, live = quota_display(view, today)
        self._last_fraction = fraction
        self._last_live = live
        self.ring.itemconfigure(self.clock, text=clock)
        self.ring.itemconfigure(self.caption, text="Không giới hạn" if clock == "∞" else "Còn lại hôm nay")
        self._update_ring_visual(fraction)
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
            source += ("Vòng màu là phần hạn mức chung đã dùng khi đồng bộ."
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
        pal = self.palette()
        card = self.card(self.content, bg)
        label(card, title, size=13, bold=True, fg=fg)
        for line in lines:
            if line:
                label(card, line, fg=str(pal["ink"]))
        return card

    def render_detail(self):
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
                title = "Xin thêm giờ" if row["kind"] == "more_time" else f"Báo chặn nhầm · {row['domain']}"
                self.section(title, [REQUEST_STATUS[row["status"]],
                                     "Bố mẹ nhắn em · " + row["feedback"] if row.get("feedback") else ""], p_rose, p_surface)
        elif self.page == "tasks":
            tasks = view.get("tasks") or []
            self.section("Nhiệm vụ của em", [] if tasks else ["Chưa có nhiệm vụ để hiển thị."], p_teal, p_mint)
            if view.get("tasks_shortened"):
                label(self.content, "Danh sách dài nên chỉ hiện một phần. Em có thể nhờ bố mẹ xem thêm.", fg=p_ink)
            for row in tasks:
                card = self.section(row["title"], [row.get("description"),
                                    f"{TASK_STATUS[row['state']]}  ·  Thưởng {duration(row['reward_sec'])}"], p_teal, p_surface)
                if row["state"] == "open" and self.reload["state"] == "normal":
                    self.button(card, "Em đã hoàn thành", lambda task=row["id"]: self.submit_task(task),
                                p_teal, p_mint).tile.pack(fill="x", pady=(6, 0))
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
