#!/usr/bin/env python3
"""
SecurePC v3.0.1 — Deduplicated Forensic Data Tracker & Per-Socket Transfer Engine
Author:  CROW Innovations (https://crowinnovations.com)
License: GNU General Public License v3.0 (GPL-3.0)

Combines live Linux kernel TCP byte accounting (`ss -tinp` `bytes_received`/`bytes_acked`),
NIC link speed (`/sys/class/net/<if>/speed`), L2 neighbor/gateway MAC attribution
(`/proc/net/arp` & `ip neigh`), and historical SQLCipher flow telemetry into the
deduplicated `Data Tracker` schema (where `interface_display` merges NIC name + speed,
eliminating redundant `Type` columns, and unmetered stateless UDP reports honestly).
"""

from __future__ import annotations

import os
import re
import subprocess
import threading
import time
from typing import Any, Optional

from securepc_input_guard import is_private_or_lan_ip, normalize_ip_literal
from securepc_world_atlas import get_city_geoip

_TRACKER_LOCK = threading.RLock()
_PREV_SOCKET_BYTES: dict[str, tuple[float, int, int]] = {}
_NIC_META_CACHE: tuple[float, dict[str, dict[str, Any]]] = (0.0, {})
_NEIGH_CACHE: tuple[float, dict[str, str], str, str] = (0.0, {}, "", "")
_LISTEN_PORTS_CACHE: tuple[float, set[int]] = (0.0, set())

_RE_SS_PROC = re.compile(r'\("([^"]+)",pid=(\d+),fd=\d+\)')
_RE_BYTES_ACKED = re.compile(r"\bbytes_acked:(\d+)")
_RE_BYTES_RECV = re.compile(r"\bbytes_received:(\d+)")


def _format_link_speed(mbps: int) -> str:
    if mbps <= 0:
        return "Virtual"
    if mbps >= 1000:
        g = mbps / 1000.0
        return f"{int(g)} Gbps" if g == int(g) else f"{g:.1f} Gbps"
    return f"{mbps} Mbps"


def probe_nic_metadata(ttl: float = 15.0) -> dict[str, dict[str, Any]]:
    """Read Linux `/sys/class/net` interface MAC, operational state, and physical link speed."""
    global _NIC_META_CACHE
    now = time.time()
    if (now - _NIC_META_CACHE[0]) < ttl and _NIC_META_CACHE[1]:
        return dict(_NIC_META_CACHE[1])

    out: dict[str, dict[str, Any]] = {}
    net_sys = "/sys/class/net"
    if os.path.isdir(net_sys):
        for ifname in sorted(os.listdir(net_sys)):
            if ifname == "lo":
                continue
            p = os.path.join(net_sys, ifname)
            mac = ""
            oper = "unknown"
            speed_mbps = 0
            try:
                with open(os.path.join(p, "address"), "r", encoding="utf-8") as f:
                    mac = f.read().strip().upper()
            except Exception:
                pass
            try:
                with open(os.path.join(p, "operstate"), "r", encoding="utf-8") as f:
                    oper = f.read().strip().lower()
            except Exception:
                pass
            try:
                with open(os.path.join(p, "speed"), "r", encoding="utf-8") as f:
                    v = int(f.read().strip())
                    if 0 < v <= 400000:
                        speed_mbps = v
            except Exception:
                pass
            is_wifi = os.path.isdir(os.path.join(p, "wireless")) or ifname.startswith(("wl", "wlan"))
            speed_lbl = "Wi-Fi" if (is_wifi and speed_mbps <= 0) else _format_link_speed(speed_mbps)
            out[ifname] = {
                "name": ifname,
                "mac": mac if mac != "00:00:00:00:00:00" else "—",
                "operstate": oper,
                "speed_mbps": speed_mbps,
                "display": f"{ifname} ({speed_lbl})",
            }
    _NIC_META_CACHE = (now, out)
    return dict(out)


def probe_arp_and_gateway_mac(ttl: float = 10.0) -> tuple[dict[str, str], str, str]:
    """Return (ip_to_mac, default_iface, default_gateway_mac)."""
    global _NEIGH_CACHE
    now = time.time()
    if (now - _NEIGH_CACHE[0]) < ttl and (_NEIGH_CACHE[1] or _NEIGH_CACHE[2]):
        return dict(_NEIGH_CACHE[1]), _NEIGH_CACHE[2], _NEIGH_CACHE[3]
    ip_macs: dict[str, str] = {}
    gw_ip = ""
    gw_iface = ""

    try:
        rt = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True, timeout=1.5)
        for ln in (rt.stdout or "").splitlines():
            parts = ln.split()
            if "via" in parts:
                gw_ip = parts[parts.index("via") + 1]
            if "dev" in parts:
                gw_iface = parts[parts.index("dev") + 1]
            if gw_iface:
                break
    except Exception:
        pass

    if os.path.isfile("/proc/net/arp"):
        try:
            with open("/proc/net/arp", "r", encoding="utf-8", errors="replace") as f:
                for ln in f.readlines()[1:]:
                    cols = ln.split()
                    if len(cols) >= 4 and cols[3] != "00:00:00:00:00:00":
                        ip_macs[cols[0]] = cols[3].upper()
        except Exception:
            pass

    try:
        nb = subprocess.run(["ip", "neigh", "show"], capture_output=True, text=True, timeout=1.5)
        for ln in (nb.stdout or "").splitlines():
            parts = ln.split()
            if len(parts) >= 5 and "lladdr" in parts:
                idx = parts.index("lladdr")
                if idx + 1 < len(parts):
                    ip_macs[parts[0]] = parts[idx + 1].upper()
    except Exception:
        pass

    gw_mac = ip_macs.get(gw_ip, "—")
    _NEIGH_CACHE = (now, ip_macs, gw_iface, gw_mac)
    return ip_macs, gw_iface, gw_mac


def _split_ep(ep: str) -> tuple[str, int]:
    s = (ep or "").strip()
    if s.startswith("[") and "]:" in s:
        h, p = s[1:].rsplit("]:", 1)
    elif ":" in s:
        h, p = s.rsplit(":", 1)
    else:
        h, p = s, "0"
    if "%" in h:
        h = h.split("%", 1)[0]
    ip_obj = normalize_ip_literal(h)
    return (str(ip_obj) if ip_obj else h), (int(p) if p.isdigit() else 0)


def _probe_listening_tcp_ports(ttl: float = 10.0) -> set[int]:
    global _LISTEN_PORTS_CACHE
    now = time.time()
    if (now - _LISTEN_PORTS_CACHE[0]) < ttl:
        return set(_LISTEN_PORTS_CACHE[1])
    ports: set[int] = set()
    try:
        cp = subprocess.run(["ss", "-tlnH"], capture_output=True, text=True, timeout=1.5)
        for ln in (cp.stdout or "").splitlines():
            parts = ln.split()
            if len(parts) >= 4:
                _, p = _split_ep(parts[3])
                if p > 0:
                    ports.add(p)
    except Exception:
        pass
    _LISTEN_PORTS_CACHE = (now, ports)
    return set(ports)


def collect_live_tcp_socket_transfers(lists_dir: Optional[str] = None) -> list[dict[str, Any]]:
    """Sample live Linux kernel `tcp_info` byte counters via `ss -tinp`."""
    nics = probe_nic_metadata()
    ip_macs, raw_def_if, gw_mac = probe_arp_and_gateway_mac()
    def_if = raw_def_if or next((k for k, v in nics.items() if v.get("operstate") == "up"), "") or next(iter(nics), "unknown")
    if_disp = nics.get(def_if, {}).get("display", def_if or "unknown")
    listen_ports = _probe_listening_tcp_ports()
    city_db = get_city_geoip(lists_dir)

    rows: list[dict[str, Any]] = []
    now = time.time()
    ts_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
    try:
        cp = subprocess.run(["ss", "-tinp"], capture_output=True, text=True, timeout=2.5)
        lines = (cp.stdout or "").splitlines()
    except Exception:
        return rows

    i = 1
    while i < len(lines):
        hdr = lines[i].strip()
        i += 1
        if not hdr:
            continue
        parts = hdr.split()
        if len(parts) < 5:
            continue
        state = parts[0]
        local_ep = parts[3]
        peer_ep = parts[4]
        src_ip, src_port = _split_ep(local_ep)
        dst_ip, dst_port = _split_ep(peer_ep)
        if dst_ip.startswith("127.") or dst_ip in ("::1", "0.0.0.0", "*", "::"):
            if i < len(lines) and lines[i].startswith(("\t", " ")):
                i += 1
            continue

        m_p = _RE_SS_PROC.search(hdr)
        proc = m_p.group(1) if m_p else "kernel"
        pid = int(m_p.group(2)) if m_p else 0

        stats_line = ""
        if i < len(lines) and (lines[i].startswith("\t") or lines[i].startswith(" ")):
            stats_line = lines[i].strip()
            i += 1

        m_tx = _RE_BYTES_ACKED.search(stats_line)
        m_rx = _RE_BYTES_RECV.search(stats_line)
        tx_b = int(m_tx.group(1)) if m_tx else 0
        rx_b = int(m_rx.group(1)) if m_rx else 0
        tot_b = rx_b + tx_b

        sock_key = f"{src_ip}:{src_port}->{dst_ip}:{dst_port}:{pid}"
        speed_bps = 0
        with _TRACKER_LOCK:
            prev = _PREV_SOCKET_BYTES.get(sock_key)
            if prev:
                dt = max(0.25, now - prev[0])
                delta = max(0, rx_b - prev[1]) + max(0, tx_b - prev[2])
                speed_bps = int(delta / dt)
            if len(_PREV_SOCKET_BYTES) > 4096:
                _PREV_SOCKET_BYTES.clear()
            _PREV_SOCKET_BYTES[sock_key] = (now, rx_b, tx_b)

        is_lan = is_private_or_lan_ip(dst_ip)
        peer_mac = ip_macs.get(dst_ip, gw_mac if not is_lan else "—")
        geo = {"found": False} if is_lan else city_db.lookup(dst_ip)
        cc = "LAN" if is_lan else (geo.get("cc") or "—")
        city_state = "Local Subnet" if is_lan else (geo.get("city_state") or "")

        is_inbound = (src_port in listen_ports) and (dst_port not in listen_ports or src_port < dst_port)
        eff_port = src_port if is_inbound else dst_port

        rows.append({
            "ts_epoch": now,
            "ts_iso": ts_iso,
            "interface": def_if,
            "interface_display": if_disp,
            "direction": "INBOUND" if is_inbound else "OUTBOUND",
            "process": proc,
            "service": proc,
            "pid": pid,
            "proto": "TCP",
            "dst_port": eff_port,
            "port_proto": f"{eff_port}/TCP",
            "domain": "—",
            "remote_ip": dst_ip,
            "cc": cc,
            "city_state": city_state,
            "peer_mac": peer_mac or "—",
            "down_bytes": rx_b,
            "up_bytes": tx_b,
            "total_bytes": tot_b,
            "speed_bps": speed_bps,
            "metered": True,
            "state": state,
            "verdict": "ALLOWED",
        })
    return rows


def build_data_tracker_snapshot(
    db: Any = None,
    lists_dir: Optional[str] = None,
    since_epoch: float = 0.0,
    until_epoch: float = 0.0,
    limit: int = 250,
    showcase_rows: Optional[list[dict[str, Any]]] = None,
) -> dict[str, Any]:
    """
    Assemble deduplicated `Data Tracker` rows merging live kernel TCP `tcp_info` byte
    accounting with historical SQLCipher events (honoring Zulu/Local timeframe filters).
    """
    if showcase_rows is not None:
        tot_down = sum(int(r.get("down_bytes", 0)) for r in showcase_rows)
        tot_up = sum(int(r.get("up_bytes", 0)) for r in showcase_rows)
        return {
            "rows": showcase_rows[:limit],
            "count": len(showcase_rows),
            "total_down_bytes": tot_down,
            "total_up_bytes": tot_up,
            "total_bytes": tot_down + tot_up,
            "interfaces": list(probe_nic_metadata().values()),
        }

    nics = probe_nic_metadata()
    ip_macs, def_if, gw_mac = probe_arp_and_gateway_mac()
    if_disp = nics.get(def_if, {}).get("display", f"{def_if} (1 Gbps)")
    city_db = get_city_geoip(lists_dir)

    live_rows = collect_live_tcp_socket_transfers(lists_dir=lists_dir)
    by_flow: dict[str, dict[str, Any]] = {}
    for r in live_rows:
        ts = float(r.get("ts_epoch", 0))
        if since_epoch > 0 and ts < since_epoch:
            continue
        if until_epoch > 0 and ts > until_epoch:
            continue
        fk = f"{r['remote_ip']}:{r['dst_port']}:{r['process']}"
        by_flow[fk] = r

    if db is not None:
        try:
            q = db.query_events(limit=min(600, limit * 2))
            for ev in q.get("events", []):
                ts = float(ev.get("ts_epoch") or 0)
                if since_epoch > 0 and ts < since_epoch:
                    continue
                if until_epoch > 0 and ts > until_epoch:
                    continue
                rem_ip = ev.get("src_ip", "") if ev.get("direction") == "INBOUND" else ev.get("dst_ip", "")
                if not rem_ip or rem_ip.startswith("127.") or rem_ip == "::1":
                    continue
                dport = int(ev.get("dst_port") or 0)
                proto = (ev.get("proto") or "TCP").upper()
                proc = ev.get("software") or ev.get("service") or "kernel"
                fk = f"{rem_ip}:{dport}:{proc}"
                dom = (ev.get("domain") or "").split(" [cert:")[0].strip() or "—"
                if fk in by_flow:
                    if by_flow[fk]["domain"] == "—" and dom != "—":
                        by_flow[fk]["domain"] = dom
                    by_flow[fk]["verdict"] = ev.get("verdict") or by_flow[fk]["verdict"]
                    continue
                is_lan = is_private_or_lan_ip(rem_ip)
                geo = {"found": False} if is_lan else city_db.lookup(rem_ip)
                cc = ev.get("country_cc") or ("LAN" if is_lan else (geo.get("cc") or "—"))
                cs = "Local Subnet" if is_lan else (geo.get("city_state") or "")
                metered = proto == "TCP"
                by_flow[fk] = {
                    "ts_epoch": ts,
                    "ts_iso": ev.get("ts_iso") or "",
                    "interface": def_if,
                    "interface_display": if_disp,
                    "direction": ev.get("direction") or "OUTBOUND",
                    "process": proc,
                    "service": ev.get("service") or proc,
                    "pid": int(ev.get("pid") or 0),
                    "proto": proto,
                    "dst_port": dport,
                    "port_proto": f"{dport}/{proto}",
                    "domain": dom,
                    "remote_ip": rem_ip,
                    "cc": cc,
                    "city_state": cs,
                    "peer_mac": ip_macs.get(rem_ip, gw_mac if not is_lan else "—"),
                    "down_bytes": int(ev.get("rx_bytes") or 0),
                    "up_bytes": int(ev.get("tx_bytes") or 0),
                    "total_bytes": int(ev.get("rx_bytes") or 0) + int(ev.get("tx_bytes") or 0),
                    "speed_bps": 0,
                    "metered": metered,
                    "meter_note": "" if metered else "UDP (No EStats)",
                    "verdict": ev.get("verdict") or "ALLOWED",
                }
        except Exception:
            pass

    merged = sorted(
        by_flow.values(),
        key=lambda x: (int(x.get("total_bytes", 0)), float(x.get("ts_epoch", 0))),
        reverse=True,
    )[:limit]
    tot_down = sum(int(r.get("down_bytes", 0)) for r in merged)
    tot_up = sum(int(r.get("up_bytes", 0)) for r in merged)
    return {
        "rows": merged,
        "count": len(merged),
        "total_down_bytes": tot_down,
        "total_up_bytes": tot_up,
        "total_bytes": tot_down + tot_up,
        "interfaces": list(nics.values()),
    }
