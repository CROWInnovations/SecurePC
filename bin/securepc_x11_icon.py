#!/usr/bin/env python3
"""
SecurePC — Native X11 Window & Taskbar Icon Setter (_NET_WM_ICON)
=================================================================
Ensures any open SecurePC Console window (e.g. Chromium --app=http://127.0.0.1:...)
displays the official SecurePC Banner Shield icon on X11 window managers and
panel taskbars (XFCE4 tasklist, MATE, Cinnamon, KDE X11, GNOME XWayland).
"""
from __future__ import annotations

import ctypes
import ctypes.util
import os
import subprocess
import sys


def _find_shield_png() -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    for cand in (
        "/usr/local/lib/securepc/web/shield-icon.png",
        os.path.join(os.path.dirname(here), "web", "shield-icon.png"),
        "/usr/share/pixmaps/securepc.png",
        "/usr/local/lib/securepc/web/shield-icon-64.png",
    ):
        if os.path.isfile(cand):
            return cand
    return ""


def _build_net_wm_icon_cardinals(png_path: str) -> list[int]:
    from PIL import Image

    src = Image.open(png_path).convert("RGBA")
    out: list[int] = []
    for sz in (64, 32, 16):
        im = src.resize((sz, sz), Image.Resampling.LANCZOS)
        out.append(sz)
        out.append(sz)
        for r, g, b, a in im.getdata():
            out.append(((a & 0xFF) << 24) | ((r & 0xFF) << 16) | ((g & 0xFF) << 8) | (b & 0xFF))
    return out


def _find_securepc_window_ids() -> list[int]:
    wids: set[int] = set()
    for pat in (
        "SecurePC — Linux Kernel Firewall",
        "SecurePC - Linux Kernel Firewall",
        "127.0.0.1:1844",
    ):
        try:
            pr = subprocess.run(
                ["xdotool", "search", "--name", pat],
                capture_output=True,
                text=True,
                timeout=1.5,
            )
            for ln in pr.stdout.splitlines():
                s = ln.strip()
                if s.isdigit():
                    wids.add(int(s))
        except Exception:
            pass
    try:
        pr_c = subprocess.run(
            ["xdotool", "search", "--class", "SecurePC"],
            capture_output=True,
            text=True,
            timeout=1.5,
        )
        for ln in pr_c.stdout.splitlines():
            s = ln.strip()
            if s.isdigit():
                wids.add(int(s))
    except Exception:
        pass
    return sorted(wids)


def apply_shield_icon_to_open_windows() -> int:
    if not os.environ.get("DISPLAY"):
        return 0
    png_path = _find_shield_png()
    if not png_path:
        return 0
    try:
        cardinals = _build_net_wm_icon_cardinals(png_path)
    except Exception:
        return 0
    wids = _find_securepc_window_ids()
    if not wids:
        return 0

    x11_name = ctypes.util.find_library("X11") or "libX11.so.6"
    try:
        x11 = ctypes.cdll.LoadLibrary(x11_name)
    except Exception:
        return 0

    x11.XOpenDisplay.argtypes = [ctypes.c_char_p]
    x11.XOpenDisplay.restype = ctypes.c_void_p
    x11.XInternAtom.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
    x11.XInternAtom.restype = ctypes.c_ulong
    x11.XChangeProperty.argtypes = [
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_int,
    ]
    x11.XChangeProperty.restype = ctypes.c_int
    x11.XFlush.argtypes = [ctypes.c_void_p]
    x11.XCloseDisplay.argtypes = [ctypes.c_void_p]

    dpy = x11.XOpenDisplay(None)
    if not dpy:
        return 0

    updated = 0
    try:
        atom_icon = x11.XInternAtom(dpy, b"_NET_WM_ICON", 0)
        XA_CARDINAL = 6
        PropModeReplace = 0
        arr_type = ctypes.c_ulong * len(cardinals)
        buf = arr_type(*cardinals)
        for wid in wids:
            try:
                x11.XChangeProperty(
                    dpy,
                    ctypes.c_ulong(wid),
                    atom_icon,
                    ctypes.c_ulong(XA_CARDINAL),
                    32,
                    PropModeReplace,
                    ctypes.byref(buf),
                    len(cardinals),
                )
                updated += 1
            except Exception:
                pass
        x11.XFlush(dpy)
    finally:
        x11.XCloseDisplay(dpy)
    return updated


if __name__ == "__main__":
    cnt = apply_shield_icon_to_open_windows()
    if "--verbose" in sys.argv:
        print(f"Updated _NET_WM_ICON on {cnt} SecurePC X11 window(s).")
