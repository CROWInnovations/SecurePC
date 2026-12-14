#!/usr/bin/env python3
"""
SecurePC — Native GTK3 System Tray Shield (Out of Window Space)
Author:  CROW Innovations (https://crowinnovations.com)
License: GNU General Public License v3.0 (GPL-3.0)
GitHub:  https://github.com/CROWInnovations/SecurePC

Lives quietly in the XFCE / GNOME / KDE system tray via AyatanaAppIndicator3
without cluttering desktop window space. Displays color-coded shield states
(Emerald = Enforcing, Amber = Inbound/Non-US Flag, Crimson = Outbound Threat,
Red = Offline), live LAN peer & throughput counters in the tray menu, and
launches the offline localhost forensic console on demand.
"""

import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.request
import webbrowser

import gi

gi.require_version("Gtk", "3.0")
from gi.repository import GLib, Gtk

try:
    gi.require_version("AyatanaAppIndicator3", "0.1")
    from gi.repository import AyatanaAppIndicator3 as AppIndicator
    HAS_INDICATOR = True
except Exception:
    try:
        gi.require_version("AppIndicator3", "0.1")
        from gi.repository import AppIndicator3 as AppIndicator
        HAS_INDICATOR = True
    except Exception:
        AppIndicator = None
        HAS_INDICATOR = False


SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
SOCK_PATH = "/run/securepc/control.sock"
CONSOLE_SCRIPT = (
    "/usr/local/lib/securepc/bin/securepc-console.py"
    if os.path.isfile("/usr/local/lib/securepc/bin/securepc-console.py")
    else os.path.join(SCRIPT_DIR, "securepc-console.py")
)
ADMIN_HELPER = (
    "/usr/local/lib/securepc/bin/securepc-admin-helper"
    if os.path.isfile("/usr/local/lib/securepc/bin/securepc-admin-helper")
    else os.path.join(SCRIPT_DIR, "securepc-admin-helper")
)

CACHE_DIR = os.path.join(os.path.expanduser("~"), ".cache", "securepc")
ICON_DIR = os.path.join(CACHE_DIR, "icons")


def _fmt_bps(bps: int) -> str:
    n = int(bps or 0)
    if n >= 1048576:
        return f"{n / 1048576:.1f} MB/s"
    if n >= 1024:
        return f"{n / 1024:.1f} KB/s"
    return f"{n} B/s"


def _find_banner_shield_png() -> str:
    for cand in (
        "/usr/local/lib/securepc/web/shield-icon-64.png",
        os.path.join(os.path.dirname(SCRIPT_DIR), "web", "shield-icon-64.png"),
        "/usr/share/pixmaps/securepc.png",
    ):
        if os.path.isfile(cand):
            return cand
    return ""


def _ensure_shield_icons() -> None:
    """Generate crisp PNG tray shield icons from the official SecurePC banner shield (with vector fallback)."""
    os.makedirs(ICON_DIR, mode=0o700, exist_ok=True)
    src_png = _find_banner_shield_png()
    if src_png:
        try:
            Gtk.Window.set_default_icon_from_file(src_png)
        except Exception:
            pass
        try:
            from PIL import Image, ImageDraw

            # Remove legacy .svg files in ICON_DIR so AyatanaAppIndicator3 / GdkPixbuf loads the real RGBA .png icons
            for old_fn in os.listdir(ICON_DIR):
                if old_fn.startswith("securepc-") and old_fn.endswith(".svg"):
                    try:
                        os.unlink(os.path.join(ICON_DIR, old_fn))
                    except OSError:
                        pass

            base = Image.open(src_png).convert("RGBA").resize((64, 64), Image.Resampling.LANCZOS)
            badges = {
                "securepc-enforcing": None,
                "securepc-outbound-alert": ((255, 76, 106, 255), (8, 12, 18, 255)),
                "securepc-outbound-flash": ((255, 255, 255, 255), (255, 76, 106, 255)),
                "securepc-inbound-alert": ((250, 176, 16, 255), (8, 12, 18, 255)),
                "securepc-offline": ((239, 68, 68, 255), (8, 12, 18, 255)),
            }
            for name, cols in badges.items():
                im = base.copy()
                if cols is not None:
                    fill_c, rim_c = cols
                    d = ImageDraw.Draw(im)
                    d.ellipse([40, 40, 62, 62], fill=rim_c)
                    d.ellipse([43, 43, 59, 59], fill=fill_c)
                im.save(os.path.join(ICON_DIR, f"{name}.png"), format="PNG")
            return
        except Exception:
            pass

    palettes = {
        "securepc-enforcing": ("#080e16", "#00e070", "#4af29e"),
        "securepc-outbound-alert": ("#2a0a12", "#ff4c6a", "#ffbec8"),
        "securepc-outbound-flash": ("#ff4c6a", "#ffffff", "#080c12"),
        "securepc-inbound-alert": ("#2a1806", "#fab010", "#fee276"),
        "securepc-offline": ("#1a090c", "#ef4444", "#f87171"),
    }
    for name, (fill, rim, inner) in palettes.items():
        svg = (
            '<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32" viewBox="0 0 32 32">'
            f'<polygon points="16,2 28.5,6.2 27,18 16,30 5,18 3.5,6.2" fill="{fill}" stroke="{rim}" stroke-width="2.5" stroke-linejoin="round"/>'
            f'<polygon points="16,7.5 23.2,10.2 22.1,17.2 16,24.2 9.9,17.2 8.8,10.2" fill="{inner}" opacity="0.92"/>'
            "</svg>\n"
        )
        p = os.path.join(ICON_DIR, f"{name}.svg")
        with open(p, "w", encoding="utf-8") as f:
            f.write(svg)


def _ensure_console_url(tab_hash: str = "") -> str:
    """Ensure localhost forensic console is running and return authenticated URL."""
    token_file = os.path.join(CACHE_DIR, "console.token")
    port_file = os.path.join(CACHE_DIR, "console.port")

    def _check_alive() -> str:
        if os.path.isfile(token_file) and os.path.isfile(port_file):
            try:
                with open(token_file, "r", encoding="utf-8") as fh:
                    tok = fh.read().strip()
                with open(port_file, "r", encoding="utf-8") as fh:
                    port = int(fh.read().strip())
                # AUD-06: Mint single-use 20s bootstrap nonce so browser CLI never holds reusable token
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/v1/bootstrap",
                    data=b"{}",
                    method="POST",
                    headers={"X-SecurePC-Token": tok, "Content-Type": "application/json"},
                )
                with urllib.request.urlopen(req, timeout=1.2) as r:
                    if r.status == 200:
                        boot = json.loads(r.read().decode("utf-8", errors="replace"))
                        nonce = boot.get("nonce", "")
                        if nonce:
                            return f"http://127.0.0.1:{port}/?boot={nonce}" + (f"#{tab_hash}" if tab_hash else "")
            except Exception:
                pass
        return ""

    url = _check_alive()
    if url:
        return url

    subprocess.Popen(
        [sys.executable, "-I", CONSOLE_SCRIPT],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    for _ in range(25):
        time.sleep(0.15)
        url = _check_alive()
        if url:
            return url
    return ""


def _pulse_x11_window_icon() -> None:
    x11_helper = (
        "/usr/local/lib/securepc/bin/securepc_x11_icon.py"
        if os.path.isfile("/usr/local/lib/securepc/bin/securepc_x11_icon.py")
        else os.path.join(SCRIPT_DIR, "securepc_x11_icon.py")
    )
    if not os.path.isfile(x11_helper):
        return
    for delay in (0.6, 1.4, 2.6, 4.2):
        time.sleep(delay)
        try:
            subprocess.run([sys.executable, "-I", x11_helper], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
        except Exception:
            pass


def _open_console(tab_hash: str = "") -> None:
    url = _ensure_console_url(tab_hash)
    if not url:
        return
    # Prefer clean frameless app-window if Chromium/Chrome/Brave is present, else default browser
    for browser in ("chromium", "chromium-browser", "google-chrome", "brave-browser"):
        bpath = shutil.which(browser)
        if bpath:
            try:
                subprocess.Popen(
                    [
                        bpath,
                        f"--app={url}",
                        "--class=SecurePC",
                        "--window-size=1520,920",
                        "--disable-gpu-compositing",
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
                threading.Thread(target=_pulse_x11_window_icon, daemon=True).start()
                return
            except Exception:
                pass
    try:
        webbrowser.open(url)
        threading.Thread(target=_pulse_x11_window_icon, daemon=True).start()
    except Exception:
        pass


class SecurePCTrayApp:
    def __init__(self):
        _ensure_shield_icons()
        self.running = True
        self.flash_phase = False
        self.cur_state = "offline"
        self.latest_status: dict = {}

        self.menu = Gtk.Menu()
        self.mi_header = Gtk.MenuItem(label="SecurePC — Connecting…")
        self.mi_header.set_sensitive(False)
        self.menu.append(self.mi_header)

        self.mi_traffic = Gtk.MenuItem(label="LAN Peers: 0  |  ↓ 0 B/s  ↑ 0 B/s")
        self.mi_traffic.set_sensitive(False)
        self.menu.append(self.mi_traffic)

        self.mi_pqc = Gtk.MenuItem(label="PQC Vault: Initializing…")
        self.mi_pqc.set_sensitive(False)
        self.menu.append(self.mi_pqc)

        self.menu.append(Gtk.SeparatorMenuItem())

        mi_open = Gtk.MenuItem(label="Open Forensic Console")
        mi_open.connect("activate", lambda *_: threading.Thread(target=_open_console, args=("live",), daemon=True).start())
        self.menu.append(mi_open)

        mi_lan = Gtk.MenuItem(label="Local Network (LAN & Docker) View")
        mi_lan.connect("activate", lambda *_: threading.Thread(target=_open_console, args=("lan",), daemon=True).start())
        self.menu.append(mi_lan)

        mi_blk = Gtk.MenuItem(label="Blocked Threats & Alerts")
        mi_blk.connect("activate", lambda *_: threading.Thread(target=_open_console, args=("blocked",), daemon=True).start())
        self.menu.append(mi_blk)

        mi_scan = Gtk.MenuItem(label="Blue Team Log Scanner & Forensics")
        mi_scan.connect("activate", lambda *_: threading.Thread(target=_open_console, args=("scanner",), daemon=True).start())
        self.menu.append(mi_scan)

        mi_priv = Gtk.MenuItem(label="PrivEsc & SUID Audit Scanner")
        mi_priv.connect("activate", lambda *_: threading.Thread(target=_open_console, args=("privesc",), daemon=True).start())
        self.menu.append(mi_priv)

        mi_harden = Gtk.MenuItem(label="Hardening, Self-Heal & System Twin")
        mi_harden.connect("activate", lambda *_: threading.Thread(target=_open_console, args=("hardening",), daemon=True).start())
        self.menu.append(mi_harden)

        mi_about = Gtk.MenuItem(label="About & Check GitHub Updates")
        mi_about.connect("activate", lambda *_: threading.Thread(target=_open_console, args=("about",), daemon=True).start())
        self.menu.append(mi_about)

        self.menu.append(Gtk.SeparatorMenuItem())

        mi_qb = Gtk.MenuItem(label="Quick Block IP / Domain…")
        mi_qb.connect("activate", self._on_quick_block)
        self.menu.append(mi_qb)

        mi_ack = Gtk.MenuItem(label="Acknowledge All Alerts")
        mi_ack.connect("activate", self._on_ack)
        self.menu.append(mi_ack)

        self.menu.append(Gtk.SeparatorMenuItem())

        mi_quit = Gtk.MenuItem(label="Quit Tray (Firewall Stays Active)")
        mi_quit.connect("activate", self._on_quit)
        self.menu.append(mi_quit)
        self.menu.show_all()

        if HAS_INDICATOR:
            self.indicator = AppIndicator.Indicator.new(
                "securepc-tray",
                "securepc-enforcing",
                AppIndicator.IndicatorCategory.SYSTEM_SERVICES,
            )
            self.indicator.set_icon_theme_path(ICON_DIR)
            self.indicator.set_status(AppIndicator.IndicatorStatus.ACTIVE)
            self.indicator.set_menu(self.menu)
            self.indicator.set_title("SecurePC Firewall & Forensics")
        else:
            self.status_icon = Gtk.StatusIcon()
            p_en = os.path.join(ICON_DIR, "securepc-enforcing.png")
            if not os.path.isfile(p_en):
                p_en = os.path.join(ICON_DIR, "securepc-enforcing.svg")
            self.status_icon.set_from_file(p_en)
            self.status_icon.set_tooltip_text("SecurePC Firewall & Forensics")
            self.status_icon.connect("popup-menu", self._popup_legacy)
            self.status_icon.connect("activate", lambda *_: threading.Thread(target=_open_console, args=("live",), daemon=True).start())

        GLib.timeout_add(900, self._flash_tick)
        threading.Thread(target=self._ipc_listener_loop, daemon=True).start()

    def _popup_legacy(self, icon, button, activate_time):
        self.menu.popup(None, None, Gtk.StatusIcon.position_menu, icon, button, activate_time)

    def _set_icon_name(self, icon_name: str, label: str = "") -> None:
        if HAS_INDICATOR:
            self.indicator.set_icon_full(icon_name, "SecurePC")
            if label:
                self.indicator.set_label(label, "")
        else:
            p = os.path.join(ICON_DIR, f"{icon_name}.png")
            if not os.path.isfile(p):
                p = os.path.join(ICON_DIR, f"{icon_name}.svg")
            if os.path.isfile(p):
                self.status_icon.set_from_file(p)
            if label:
                self.status_icon.set_tooltip_text(f"SecurePC {label}")

    def _flash_tick(self) -> bool:
        if not self.running:
            return False
        if self.cur_state in ("blocked_outbound", "emergency_lockdown"):
            self.flash_phase = not self.flash_phase
            self._set_icon_name("securepc-outbound-flash" if self.flash_phase else "securepc-outbound-alert")
        return True

    def _apply_status_ui(self, st: dict) -> bool:
        self.latest_status = st or {}
        if not st:
            self.cur_state = "offline"
            self._set_icon_name("securepc-offline", "OFF")
            self.mi_header.set_label("SecurePC — Monitor Offline (Check securepc-monitor.service)")
            return False

        sh = st.get("shield_state", "enforcing")
        self.cur_state = sh
        out_b = int(st.get("unread_outbound_blocks", 0))
        in_b = int(st.get("unread_inbound_blocks", 0))
        non_us = int(st.get("unread_non_us", 0))
        lan_n = int(st.get("lan_peer_count", 0))
        rx_s = _fmt_bps(st.get("rx_bps", 0))
        tx_s = _fmt_bps(st.get("tx_bps", 0))
        ver = st.get("version", "3.0.3")

        if sh == "emergency_lockdown" or st.get("emergency_lockdown"):
            self.cur_state = "emergency_lockdown"
            self._set_icon_name("securepc-outbound-alert", " LOCKDOWN")
            hdr_st = "EMERGENCY LOCKDOWN"
        elif sh == "blocked_outbound":
            self._set_icon_name("securepc-outbound-alert", f" !{out_b}")
            hdr_st = f"ALERT ({out_b} Outbound Block)"
        elif sh == "blocked_inbound":
            self._set_icon_name("securepc-inbound-alert", f" {in_b + non_us}")
            hdr_st = f"FLAG ({in_b} In / {non_us} Non-US)"
        else:
            self._set_icon_name("securepc-enforcing", f" LAN:{lan_n}")
            hdr_st = "ENFORCING"

        self.mi_header.set_label(f"SecurePC v{ver} — {hdr_st}")
        self.mi_traffic.set_label(f"LAN Peers: {lan_n}  |  ↓ {rx_s}  ↑ {tx_s}  |  OutBlk: {out_b}  In/Flags: {in_b + non_us}")
        pqc = st.get("pqc_vault") or {}
        tier = pqc.get("pqc_tier") or ("CNSA-2.0" if pqc.get("cnsa_2_0_compliant") else "PQC")
        h_sc = st.get("hardening_score")
        h_gr = st.get("hardening_grade") or ""
        dr = int(st.get("drift_regressions") or 0)
        h_txt = f"Posture: {h_sc}/100 ({h_gr})" + (f" · Drift:{dr}" if dr > 0 else "") if h_sc is not None else "Posture: Scanning…"
        self.mi_pqc.set_label(f"{tier}  |  {h_txt}")
        return False

    def _ipc_listener_loop(self) -> None:
        while self.running:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(5.0)
            try:
                s.connect(SOCK_PATH)
                s.sendall((json.dumps({"op": "subscribe"}) + "\n").encode("utf-8"))
                buf = b""
                while self.running:
                    try:
                        chunk = s.recv(8192)
                    except socket.timeout:
                        continue
                    if not chunk:
                        break
                    buf += chunk
                    while b"\n" in buf:
                        line, buf = buf.split(b"\n", 1)
                        if not line:
                            continue
                        try:
                            msg = json.loads(line.decode("utf-8", errors="replace"))
                            if msg.get("type") in ("hello", "heartbeat") and msg.get("status"):
                                GLib.idle_add(self._apply_status_ui, msg["status"])
                        except Exception:
                            pass
            except Exception:
                GLib.idle_add(self._apply_status_ui, {})
                time.sleep(3.0)
            finally:
                try:
                    s.close()
                except Exception:
                    pass

    def _run_polkit(self, action: str, args: list[str]) -> None:
        def _worker():
            cmd = [ADMIN_HELPER, action] + args
            if os.geteuid() != 0 and shutil.which("pkexec"):
                cmd = ["pkexec"] + cmd
            try:
                subprocess.run(cmd, timeout=60)
            except Exception:
                pass
        threading.Thread(target=_worker, daemon=True).start()

    def _on_quick_block(self, *_args) -> None:
        dlg = Gtk.Dialog(title="SecurePC Quick Block", flags=0)
        dlg.add_buttons(Gtk.STOCK_CANCEL, Gtk.ResponseType.CANCEL, "Block Now", Gtk.ResponseType.OK)
        dlg.set_default_size(380, 120)
        box = dlg.get_content_area()
        box.set_spacing(8)
        box.set_margin_top(10)
        box.set_margin_bottom(10)
        box.set_margin_start(12)
        box.set_margin_end(12)
        lbl = Gtk.Label(label="Enter IPv4/IPv6, CIDR, or domain to block immediately:")
        lbl.set_xalign(0)
        entry = Gtk.Entry()
        entry.set_placeholder_text("e.g. 203.0.113.45 or malicious.example")
        box.add(lbl)
        box.add(entry)
        dlg.show_all()
        resp = dlg.run()
        target = entry.get_text().strip()
        dlg.destroy()
        if resp == Gtk.ResponseType.OK and target:
            self._run_polkit("block", [target])

    def _on_ack(self, *_args) -> None:
        self._run_polkit("ack", [])

    def _on_quit(self, *_args) -> None:
        self.running = False
        Gtk.main_quit()


def main() -> int:
    if len(sys.argv) >= 2 and sys.argv[1] in ("--open", "open"):
        tab = sys.argv[2] if len(sys.argv) >= 3 else "live"
        _open_console(tab)
        # Stay alive briefly so background X11 _NET_WM_ICON pulse completes
        time.sleep(5.0)
        return 0
    if not os.environ.get("DISPLAY") and not os.environ.get("WAYLAND_DISPLAY"):
        sys.stderr.write("No graphical session detected (DISPLAY/WAYLAND_DISPLAY unset).\n")
        return 1
    app = SecurePCTrayApp()
    Gtk.main()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
