#!/usr/bin/env python3
"""
SecurePC — Unix Domain Socket IPC Server, Live Telemetry Hub & LAN Inspector
Author:  CROW Innovations (https://crowinnovations.com)
License: GNU General Public License v3.0 (GPL-3.0)
GitHub:  https://github.com/CROWInnovations/SecurePC

Serves read-only live telemetry, Local Network (LAN/Docker/Listeners) snapshots,
Blue Team SQLCipher queries, Process Forensics graphs, OpenSSL Cert inspection,
239-country policy data, and PQC audit verification over /run/securepc/control.sock
(0660 root:securepc) with SO_PEERCRED verification.
"""

from __future__ import annotations

import collections
import grp
import ipaddress
import json
import os
import queue
import re
import shutil
import socket
import struct
import subprocess
import threading
import time
from typing import Any, Callable, Optional

from securepc_forensics import investigate_process, lookup_virustotal_hash, read_proc_snapshot
from securepc_geo_cert import ALL_BLOCKED_COUNTRY_CODES, COUNTRY_NAMES
from securepc_hardening import run_hardening_audit
from securepc_platform import probe_platform_twin
from securepc_pqc_crypto import sha512_hex
from securepc_privesc_scanner import run_full_privesc_audit
from securepc_remediate import HardeningRemediationManager


DEFAULT_SOCK_PATH = "/run/securepc/control.sock"
FVEY_CODES = {"US", "GB", "CA", "AU", "NZ"}


def _read_net_dev_bytes() -> tuple[int, int]:
    rx_tot = 0
    tx_tot = 0
    try:
        with open("/proc/net/dev", "r", encoding="utf-8", errors="replace") as f:
            for line in f.readlines()[2:]:
                if ":" not in line:
                    continue
                iface, rest = line.split(":", 1)
                iface = iface.strip()
                if iface == "lo" or iface.startswith(("veth", "docker", "br-")):
                    continue
                cols = rest.split()
                if len(cols) >= 9:
                    rx_tot += int(cols[0])
                    tx_tot += int(cols[8])
    except Exception:
        pass
    return rx_tot, tx_tot


def collect_local_interfaces() -> list[dict[str, Any]]:
    ifaces: list[dict[str, Any]] = []
    try:
        res = subprocess.run(["ip", "-o", "addr", "show"], capture_output=True, text=True, timeout=2.0)
        by_name: dict[str, dict[str, Any]] = {}
        for line in res.stdout.splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            name = parts[1]
            if name == "lo":
                continue
            fam = parts[2]
            addr = parts[3]
            if fam not in ("inet", "inet6"):
                continue
            rec = by_name.setdefault(
                name,
                {
                    "name": name,
                    "kind": "docker-bridge" if (name == "docker0" or name.startswith("br-")) else ("veth" if name.startswith("veth") else "lan-nic"),
                    "ipv4": [],
                    "ipv6": [],
                },
            )
            if fam == "inet":
                rec["ipv4"].append(addr)
            elif not addr.startswith("fe80::"):
                rec["ipv6"].append(addr)
        for rec in by_name.values():
            if rec["ipv4"] or rec["ipv6"]:
                ifaces.append(rec)
    except Exception:
        pass
    return ifaces


def collect_listening_sockets() -> list[dict[str, Any]]:
    listeners: list[dict[str, Any]] = []
    re_u = re.compile(r'\("([^"]+)",pid=(\d+),fd=\d+\)')
    try:
        res = subprocess.run(["ss", "-tulnp"], capture_output=True, text=True, timeout=2.5)
        for line in res.stdout.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 5:
                continue
            proto = parts[0].upper()
            local = parts[4]
            if local.startswith("[") and "]:" in local:
                addr, port_s = local[1:].rsplit("]:", 1)
            elif ":" in local:
                addr, port_s = local.rsplit(":", 1)
            else:
                addr, port_s = local, "0"
            m = re_u.search(line)
            proc_name = m.group(1) if m else "kernel"
            pid = int(m.group(2)) if m else 0
            scope = "loopback" if addr in ("127.0.0.1", "::1") or addr.startswith("127.") else ("lan-all" if addr in ("0.0.0.0", "*", "::") else "lan-bound")
            snap = read_proc_snapshot(pid, deep=False) if pid > 0 else None
            listeners.append({
                "proto": proto,
                "addr": addr,
                "port": int(port_s) if port_s.isdigit() else 0,
                "scope": scope,
                "pid": pid,
                "process": proc_name,
                "user": snap["user"] if snap else "root",
                "service": snap["service"] if snap else proc_name,
                "binary": snap["exe"] if snap else "",
                "container": (snap["container"].get("name", "") if snap and snap.get("container") else ""),
            })
    except Exception:
        pass
    listeners.sort(key=lambda x: (0 if x["scope"] != "loopback" else 1, x["port"], x["proto"]))
    return listeners[:128]


def load_country_catalog(lists_dir: str, conf_path: str = "/etc/securepc/securepc.conf") -> list[dict[str, Any]]:
    """Return sorted list of all ~239 countries in world-geoip-v4.tsv with policy status."""
    counts: dict[str, int] = collections.Counter()
    tsv4 = os.path.join(lists_dir, "world-geoip-v4.tsv")
    if os.path.isfile(tsv4):
        try:
            with open(tsv4, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if not line or line[0] == "#":
                        continue
                    parts = line.split("\t")
                    if len(parts) >= 3:
                        counts[parts[2].strip().upper()] += 1
        except Exception:
            pass

    extra_blocked: set[str] = set()
    if os.path.isfile(conf_path):
        try:
            with open(conf_path, "r", encoding="utf-8", errors="replace") as f:
                for raw in f:
                    line = raw.split("#", 1)[0].strip()
                    if line.startswith("EXTRA_BLOCKED_COUNTRIES="):
                        val = line.split("=", 1)[1].strip().strip('"').strip("'")
                        extra_blocked = {t.strip().upper() for t in re.split(r"[\s,]+", val) if len(t.strip()) == 2}
        except Exception:
            pass

    out = []
    for cc, spans in sorted(counts.items()):
        core_blocked = cc in ALL_BLOCKED_COUNTRY_CODES
        custom_blocked = cc in extra_blocked
        out.append({
            "cc": cc,
            "name": COUNTRY_NAMES.get(cc, cc),
            "v4_spans": spans,
            "fvey": cc in FVEY_CODES,
            "core_blocked": core_blocked,
            "custom_blocked": custom_blocked,
            "blocked": core_blocked or custom_blocked,
        })
    return out


class SecurePCIPCServer:
    """Thread-safe Unix socket telemetry & forensic control plane."""

    def __init__(
        self,
        *,
        sock_path: str = DEFAULT_SOCK_PATH,
        db=None,
        vault=None,
        geo_db=None,
        cert_inspector=None,
        lists_dir: str = "/var/lib/securepc/lists",
        conf_dir: str = "/etc/securepc",
        unread_log_path: str = "/var/log/securepc/unread-alerts.log",
        unread_non_us_path: str = "/var/log/securepc/unread-non-us.log",
        version: str = "3.0.3",
        status_callback: Optional[Callable[[], dict[str, Any]]] = None,
        db_recover_callback: Optional[Callable[[], Any]] = None,
        state_root_dir: str = "",
        showcase_mode: bool = False,
    ):
        self.sock_path = sock_path
        self.db = db
        self.vault = vault
        self.geo_db = geo_db
        self.cert_inspector = cert_inspector
        self.lists_dir = lists_dir
        self.conf_dir = conf_dir
        self.unread_log_path = unread_log_path
        self.unread_non_us_path = unread_non_us_path
        self.version = version
        self.status_callback = status_callback
        self.db_recover_callback = db_recover_callback

        self._running = False
        self._srv_sock: Optional[socket.socket] = None
        self._lock = threading.RLock()
        self._recent_events: collections.deque = collections.deque(maxlen=300)
        self._recent_lan: collections.deque = collections.deque(maxlen=200)
        self._lan_peers: dict[str, dict[str, Any]] = {}
        self._rate_history: collections.deque = collections.deque(maxlen=60)
        self._cur_rx_bps = 0
        self._cur_tx_bps = 0
        self._subscribers: set[queue.Queue] = set()
        self._client_sem = threading.BoundedSemaphore(16)
        self._max_subscribers = 12
        self._scan_lock = threading.Lock()
        self._cert_rate: dict[int, list[float]] = {}
        self._last_scan_ts: dict[str, float] = {}
        self._country_cache: list[dict[str, Any]] = []
        self._last_verify: Optional[dict[str, Any]] = None
        self._last_privesc: Optional[dict[str, Any]] = None
        self._last_hardening: Optional[dict[str, Any]] = None
        self._last_drift: dict[str, Any] = {"drift_detected": False, "drift_count": 0, "regressions": 0, "events": []}
        self._last_heal: dict[str, Any] = {"ok": True, "healed_count": 0, "actions": [], "recent_heal_log": []}
        self._twin_profile: str = "auto"
        self._remediate_mgr = HardeningRemediationManager(vault=vault)
        self._enable_twin_loop: bool = (os.geteuid() == 0) and (not showcase_mode)
        self._daemon_started_epoch: float = time.time()  # SECUREPC_ABOUT_REDESIGN_PATCH_V6
        self._showcase_mode: bool = showcase_mode
        self._state_root = state_root_dir or (
            "/var/lib/securepc" if (os.path.isdir("/var/lib/securepc") and os.access("/var/lib/securepc", os.W_OK))
            else os.path.join(os.path.dirname(self.sock_path) or "/tmp", "spc_state")
        )
        self._lockdown_state_path = os.path.join(self._state_root, "emergency_lockdown.state")
        self._emergency_lockdown: bool = (not showcase_mode) and os.path.isfile(self._lockdown_state_path)
        self._llama_mgr: Any = None
        self._llm_engine: Any = None
        self._comms_engine: Any = None
        self._telemetry_db: Any = None

    def _ensure_db_active(self):
        """Ensure forensic DB handle is active (and its backing file exists); hot-recover via callback if degraded."""
        if (
            self.db is not None
            and getattr(self.db, "_conn", None) is not None
            and os.path.isfile(getattr(self.db, "db_path", ""))
        ):
            return self.db
        if self.db_recover_callback is not None:
            try:
                rec_db = self.db_recover_callback()
                if rec_db is not None:
                    self.db = rec_db
                    if getattr(rec_db, "vault", None) is not None:
                        self.vault = rec_db.vault
                        if self._remediate_mgr is not None:
                            self._remediate_mgr.vault = rec_db.vault
                    with self._lock:
                        need_warm = len(self._recent_events) == 0
                    if need_warm:
                        try:
                            self._prewarm_recent_buffers()
                        except Exception:
                            pass
                    return self.db
            except Exception:
                pass
        return self.db

    def start(self) -> None:
        self._running = True
        parent = os.path.dirname(self.sock_path)
        os.makedirs(parent, mode=0o750, exist_ok=True)
        try:
            gid = grp.getgrnam("securepc").gr_gid
            os.chown(parent, 0, gid)
            os.chmod(parent, 0o750)
        except Exception:
            pass
        if os.path.exists(self.sock_path):
            try:
                os.unlink(self.sock_path)
            except Exception:
                pass

        self._srv_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._srv_sock.bind(self.sock_path)
        try:
            gid = grp.getgrnam("securepc").gr_gid
            os.chown(self.sock_path, 0, gid)
            os.chmod(self.sock_path, 0o660)
        except Exception:
            try:
                os.chmod(self.sock_path, 0o660)
            except Exception:
                pass
        self._srv_sock.listen(32)
        self._srv_sock.settimeout(1.0)

        # SECUREPC_LIVE_SCANNER_PATCH_V5: Pre-warm live ring buffers from SQLCipher so service restarts never blank Live Connections
        try:
            self._prewarm_recent_buffers()
        except Exception:
            pass

        threading.Thread(target=self._accept_loop, daemon=True, name="spc-ipc-accept").start()
        threading.Thread(target=self._rate_sampler_loop, daemon=True, name="spc-rate-sampler").start()
        if self._enable_twin_loop:
            threading.Thread(target=self._system_twin_loop, daemon=True, name="spc-system-twin").start()
        if not self._showcase_mode:
            try:
                self._get_comms_engine()
                llm_e = self._get_llm_engine()
                if llm_e.config.get("activate_llm") and llm_e.config.get("saved_mode") == "AUTO":
                    llm_e.set_mode("AUTO", sweep_trigger=lambda: self._dispatch_v3_ops("llm_sweep", {}, 0))
            except Exception:
                pass

    def stop(self) -> None:
        self._running = False
        if self._srv_sock:
            try:
                self._srv_sock.close()
            except Exception:
                pass
            self._srv_sock = None
        if os.path.exists(self.sock_path):
            try:
                os.unlink(self.sock_path)
            except Exception:
                pass

    # SECUREPC_LIVE_SCANNER_PATCH_V5: Pre-warm from SQLCipher + merge currently-ESTABLISHED sockets
    @staticmethod
    def _split_ss_endpoint(ep: str) -> tuple[str, int]:
        s = ep.strip()
        if s.startswith("[") and "]" in s:
            addr_part, rest = s[1:].split("]", 1)
            prt = rest.rsplit(":", 1)[1] if ":" in rest else "0"
            addr = addr_part
        elif ":" in s:
            addr, prt = s.rsplit(":", 1)
        else:
            addr, prt = s, "0"
        if "%" in addr:
            addr = addr.split("%", 1)[0]
        addr = addr.strip("[]")
        if addr.lower().startswith("::ffff:"):
            addr = addr[7:]
        return addr, (int(prt) if prt.isdigit() else 0)

    def _record_lan_peer_unlocked(self, ev: dict[str, Any]) -> None:
        peer = ev.get("src_ip", "") if ev.get("direction") == "INBOUND" else ev.get("dst_ip", "")
        if peer and not peer.startswith("127.") and peer != "::1":
            p = self._lan_peers.get(peer, {"ip": peer, "hits": 0, "services": [], "containers": []})
            p["hits"] = int(p.get("hits", 0)) + 1
            p["last_seen"] = ev.get("ts_iso", "")
            p["last_direction"] = ev.get("direction", "OUTBOUND")
            p["last_port"] = ev.get("dst_port", 0)
            p["last_proto"] = ev.get("proto", "TCP")
            p["last_software"] = ev.get("software", "")
            svc = ev.get("service", "")
            if svc and svc not in p["services"] and len(p["services"]) < 6:
                p["services"].append(svc)
            cname = ev.get("container_name", "")
            if cname and cname not in p["containers"] and len(p["containers"]) < 6:
                p["containers"].append(cname)
            self._lan_peers[peer] = p
            if len(self._lan_peers) > 128:
                oldest = next(iter(self._lan_peers))
                self._lan_peers.pop(oldest, None)

    def _prewarm_recent_buffers(self) -> None:
        if not self.db:
            return
        ig_rules = self._load_ignore_rules()
        r_pub = self.db.query_events(scope="PUBLIC", limit=90, offset=0)
        r_all = self.db.query_events(limit=180, offset=0)
        by_id: dict[Any, dict[str, Any]] = {}
        for item in list(r_pub.get("events", [])) + list(r_all.get("events", [])):
            if item.get("scope") == "LOOPBACK":
                continue
            eid = item.get("id")
            if eid not in by_id:
                ev_c = dict(item)
                if ig_rules:
                    m_ig = self._match_ignore_rule_for_ev(ev_c, ig_rules)
                    if m_ig is not None:
                        ev_c["ignored_rule_id"] = str(m_ig.get("id", ""))
                by_id[eid] = ev_c
        ordered = sorted(by_id.values(), key=lambda r: float(r.get("ts_epoch") or 0.0))
        with self._lock:
            for ev_c in ordered[-260:]:
                self._recent_events.appendleft(ev_c)
                if ev_c.get("scope") == "LAN":
                    self._recent_lan.appendleft(ev_c)
                    self._record_lan_peer_unlocked(ev_c)

    def _collect_established_flows(self) -> list[dict[str, Any]]:
        now = time.time()
        cache = getattr(self, "_estab_cache", None)
        if cache and (now - cache[0]) < 2.0:
            return cache[1]

        listen_ports: set[tuple[str, int]] = set()
        for l_rec in collect_listening_sockets():
            listen_ports.add((str(l_rec.get("proto", "TCP")).upper(), int(l_rec.get("port") or 0)))

        # Map known recent peer_ip -> domain/cert so established sockets inherit resolved domain names
        known_dom: dict[str, tuple[str, str]] = {}
        with self._lock:
            for rev in self._recent_events:
                rip = str(rev.get("dst_ip") or "")
                rdom = str(rev.get("domain") or "")
                if rip and rdom and rdom not in ("—", "unknown", "private-lan.local"):
                    known_dom.setdefault(rip, (rdom, str(rev.get("cert_summary") or "no-tls-cert")))

        ig_rules = self._load_ignore_rules()
        re_u = re.compile(r'\("([^"]+)",pid=(\d+),fd=\d+\)')
        pid_snaps: dict[int, Optional[dict[str, Any]]] = {}
        ts_iso = time.strftime("%Y-%m-%d %H:%M:%S EST", time.localtime(now))
        flows: list[dict[str, Any]] = []

        try:
            res = subprocess.run(["ss", "-tunp", "state", "established"], capture_output=True, text=True, timeout=1.5)
            for idx, line in enumerate(res.stdout.splitlines()[1:], 1):
                parts = line.split()
                if len(parts) < 5:
                    continue
                proto = parts[0].upper()
                loc_ip, loc_port = self._split_ss_endpoint(parts[3])
                rem_ip, rem_port = self._split_ss_endpoint(parts[4])
                if not loc_ip or not rem_ip:
                    continue
                if loc_ip.startswith("127.") or rem_ip.startswith("127.") or loc_ip == "::1" or rem_ip == "::1":
                    continue

                is_in = (proto, loc_port) in listen_ports and (proto, rem_port) not in listen_ports
                if is_in:
                    direction = "INBOUND"
                    src_ip, src_port, dst_ip, dst_port = rem_ip, rem_port, loc_ip, loc_port
                    peer_ip = src_ip
                else:
                    direction = "OUTBOUND"
                    src_ip, src_port, dst_ip, dst_port = loc_ip, loc_port, rem_ip, rem_port
                    peer_ip = dst_ip

                try:
                    ip_o = ipaddress.ip_address(peer_ip)
                    is_pub = ip_o.is_global and not (ip_o.is_private or ip_o.is_loopback or ip_o.is_link_local)
                except ValueError:
                    is_pub = False
                scope = "PUBLIC" if is_pub else "LAN"

                m = re_u.search(line)
                proc_comm = m.group(1) if m else "netstack"
                pid = int(m.group(2)) if m else 0
                if pid > 0 and pid not in pid_snaps:
                    pid_snaps[pid] = read_proc_snapshot(pid, deep=False)
                snap = pid_snaps.get(pid) if pid > 0 else None

                cc = "LAN" if scope == "LAN" else "UNK"
                c_label = "LAN (Private Network)" if scope == "LAN" else "UNKNOWN (Unmapped)"
                if is_pub and self.geo_db:
                    try:
                        g = self.geo_db.lookup_ip(peer_ip) or {}
                        raw_cc = str(g.get("country_code") or "").strip().upper()
                        if raw_cc and raw_cc not in ("UNK", "UNKNOWN", "—"):
                            cc = raw_cc
                            c_name = str(g.get("country_name") or COUNTRY_NAMES.get(cc, cc))
                            c_label = f"{cc} ({c_name})"
                    except Exception:
                        cc, c_label = "UNK", "UNKNOWN (Unmapped)"

                dom, cert_s = known_dom.get(peer_ip, ("private-lan.local" if scope == "LAN" else "—", "no-tls-cert"))
                ev_obj: dict[str, Any] = {
                    "id": -900000 - idx,
                    "active_socket": True,
                    "ts_epoch": now,
                    "ts_iso": ts_iso,
                    "direction": direction,
                    "scope": scope,
                    "verdict": "ALLOWED",
                    "category": "ESTABLISHED",
                    "country_cc": cc,
                    "country_label": c_label,
                    "proto": proto,
                    "src_ip": src_ip,
                    "src_port": src_port,
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "iface": "",
                    "domain": dom,
                    "cert_summary": cert_s,
                    "pid": pid,
                    "ppid": int(snap["ppid"]) if snap and snap.get("ppid") else 0,
                    "uid": int(snap["uid"]) if snap and snap.get("uid") is not None else 0,
                    "user": snap["user"] if snap else "root",
                    "service": snap["service"] if snap else proc_comm,
                    "software": proc_comm if proc_comm != "netstack" else (snap["comm"] if snap else "kernel"),
                    "binary": snap["exe"] if snap else "",
                    "sha256": "",
                    "container_name": (snap["container"].get("name", "") if snap and snap.get("container") else ""),
                    "cmdline": snap["cmdline"] if snap else "",
                    "note": "Active ESTABLISHED connection",
                }
                if ig_rules:
                    m_ig = self._match_ignore_rule_for_ev(ev_obj, ig_rules)
                    if m_ig is not None:
                        ev_obj["ignored_rule_id"] = str(m_ig.get("id", ""))
                flows.append(ev_obj)
        except Exception:
            pass

        self._estab_cache = (now, flows)
        return flows

    def publish_event(self, ev: dict[str, Any]) -> None:
        """Record an event in memory ring buffers and push to all live subscribers."""
        with self._lock:
            self._recent_events.appendleft(ev)
            if ev.get("scope") == "LAN":
                self._recent_lan.appendleft(ev)
                peer = ev["src_ip"] if ev.get("direction") == "INBOUND" else ev["dst_ip"]
                if peer and not peer.startswith("127.") and peer != "::1":
                    p = self._lan_peers.get(peer, {"ip": peer, "hits": 0, "services": [], "containers": []})
                    p["hits"] = int(p.get("hits", 0)) + 1
                    p["last_seen"] = ev.get("ts_iso", "")
                    p["last_direction"] = ev.get("direction", "OUTBOUND")
                    p["last_port"] = ev.get("dst_port", 0)
                    p["last_proto"] = ev.get("proto", "TCP")
                    p["last_software"] = ev.get("software", "")
                    svc = ev.get("service", "")
                    if svc and svc not in p["services"] and len(p["services"]) < 6:
                        p["services"].append(svc)
                    cname = ev.get("container_name", "")
                    if cname and cname not in p["containers"] and len(p["containers"]) < 6:
                        p["containers"].append(cname)
                    self._lan_peers[peer] = p
                    if len(self._lan_peers) > 128:
                        oldest = next(iter(self._lan_peers))
                        self._lan_peers.pop(oldest, None)
            subs = list(self._subscribers)

        msg = {"type": "event", "event": ev}
        for q in subs:
            try:
                q.put_nowait(msg)
            except queue.Full:
                pass

    def _rate_sampler_loop(self) -> None:
        prev_rx, prev_tx = _read_net_dev_bytes()
        prev_t = time.time()
        while self._running:
            time.sleep(1.0)
            if not self._running:
                break
            now = time.time()
            rx, tx = _read_net_dev_bytes()
            dt = max(0.2, now - prev_t)
            rx_bps = max(0, int((rx - prev_rx) / dt))
            tx_bps = max(0, int((tx - prev_tx) / dt))
            prev_rx, prev_tx, prev_t = rx, tx, now
            sample = {"t": int(now), "rx_bps": rx_bps, "tx_bps": tx_bps}
            with self._lock:
                self._cur_rx_bps = rx_bps
                self._cur_tx_bps = tx_bps
                self._rate_history.append(sample)
                subs = list(self._subscribers)
            hb = {"type": "heartbeat", "status": self._build_compact_status(), "rate": sample}
            for q in subs:
                try:
                    q.put_nowait(hb)
                except queue.Full:
                    pass

    def _run_twin_cycle(self, profile: Optional[str] = None, auto_heal: bool = True, record_db: bool = True) -> dict[str, Any]:
        """Execute one Continuous System Twin probe + Hardening audit + Self-Heal + Drift check."""
        prof = profile or self._twin_profile or "auto"
        twin = probe_platform_twin()
        heal_res = self._last_heal
        if auto_heal and self._remediate_mgr and os.geteuid() == 0:
            try:
                heal_res = self._remediate_mgr.run_self_heal(
                    twin=twin,
                    check_firewall=True,
                    db=self.db,
                    db_recover_cb=self._ensure_db_active,
                    heal_audit_chain=False,
                )
            except Exception as exc:
                heal_res = {"ok": False, "healed_count": 0, "actions": [], "error": str(exc)}
        pqc_st = self.vault.get_status() if self.vault else {}
        rep = run_hardening_audit(profile=prof, twin=twin, pqc_status=pqc_st)
        drift_res = {"drift_detected": False, "drift_count": 0, "regressions": 0, "events": []}
        if self._remediate_mgr:
            try:
                drift_res = self._remediate_mgr.evaluate_twin_drift(rep)
            except Exception:
                pass
        if record_db and self.db:
            try:
                self.db.record_hardening_snapshot(
                    profile=rep["profile"],
                    score=rep["score"],
                    grade=rep["grade"],
                    posture_fp=rep["posture_fingerprint"],
                    topology_fp=twin.get("topology_fingerprint", ""),
                    drift_count=drift_res.get("drift_count", 0),
                    regressions=drift_res.get("regressions", 0),
                    healed_count=heal_res.get("healed_count", 0),
                    summary=rep["counts"],
                )
            except Exception:
                pass
        with self._lock:
            self._last_hardening = rep
            self._last_heal = heal_res
            self._last_drift = drift_res
        return rep

    def _system_twin_loop(self) -> None:
        # Delay 15s after startup so firewall, sockets & post-install `securepc doctor` finish uncontended first
        for _ in range(15):
            if not self._running:
                return
            time.sleep(1.0)
        while self._running:
            try:
                self._run_twin_cycle(auto_heal=True, record_db=True)
            except Exception:
                pass
            # Run every 5 minutes (300s) in small interruptible slices
            for _ in range(300):
                if not self._running:
                    return
                time.sleep(1.0)

    # SECUREPC_BLOCKS_ALLOW_PATCH_V2: Read-only unread alert queue parser (never mutates SQLCipher events.db)
    _RE_ALERT_HDR = re.compile(
        r"^\[(?P<ts>[^\]]+)\]\s+\[(?P<tag>[^\]]+)\]\s+COUNTRY=\"(?P<country>[^\"]*)\"\s+"
        r"PROTO=(?P<proto>\S+)\s+PORT=(?P<port>\d+)\s+"
        r"\(SRC=(?P<src_ip>[^:\s)]+):(?P<src_port>\d+)\s*->\s*DST=(?P<dst_ip>[^:\s)]+):(?P<dst_port>\d+)\)\s+"
        r"DOMAIN=\"(?P<domain>[^\"]*)\"(?P<rest>.*)$"
    )
    _RE_KV_IF = re.compile(r"\(IF=([^)\s]+)\)")
    _RE_KV_CERT = re.compile(r'CERT="([^"]*)"')
    _RE_KV_PID = re.compile(r"\bPID=(\d+)")
    _RE_KV_PPID = re.compile(r"\bPPID=(\d+)")
    _RE_KV_USER = re.compile(r"\bUSER=(\S+)")
    _RE_KV_BIN = re.compile(r"\bBINARY=(\S+)")
    _RE_KV_CMD = re.compile(r'\bCMD="([^"]*)"')
    _RE_KV_SVC_ALERT = re.compile(r"\bSERVICE=(\S+)")
    _RE_KV_SVC_NONUS = re.compile(r"\bSERVICE=(.+?)\s+USER=")

    @staticmethod
    def _parse_log_ts(ts_raw: str) -> tuple[float, str]:
        s = ts_raw.strip()
        for tz_tok in (" EST", " EDT", " UTC"):
            if s.endswith(tz_tok):
                s = s[: -len(tz_tok)].strip()
                break
        for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
            try:
                struct_t = time.strptime(s.split(".")[0], "%Y-%m-%d %H:%M:%S")
                frac = float("0." + s.split(".")[1]) if "." in s else 0.0
                ep = time.mktime(struct_t) + frac
                iso = time.strftime("%Y-%m-%dT%H:%M:%S", struct_t)
                return ep, iso
            except Exception:
                continue
        return 0.0, ts_raw.strip()

    @classmethod
    def _parse_unread_line(cls, line: str, is_non_us: bool, seq_idx: int) -> Optional[dict[str, Any]]:
        s = line.strip()
        if not s:
            return None
        m = cls._RE_ALERT_HDR.match(s)
        if not m:
            return None
        ts_ep, ts_iso = cls._parse_log_ts(m.group("ts"))
        tag = m.group("tag")
        country_label = m.group("country")
        cc = country_label.split(" ", 1)[0].strip().upper()
        if cc == "LAN" or len(cc) > 3:
            cc = "LAN" if "LAN" in country_label.upper() else cc[:2]
        proto = m.group("proto").upper()
        src_ip = m.group("src_ip")
        src_port = int(m.group("src_port"))
        dst_ip = m.group("dst_ip")
        dst_port = int(m.group("dst_port"))
        domain = m.group("domain")
        rest = m.group("rest") or ""

        if is_non_us or tag.startswith("NON-US"):
            verdict = "FLAGGED"
            direction = "OUTBOUND"
            category = tag
        else:
            verdict = "BLOCKED"
            if "INBOUND" in tag or "UNSOLICITED-IN" in tag:
                direction = "INBOUND"
            else:
                direction = "OUTBOUND"
            category = tag.split(":", 1)[1] if ":" in tag else tag

        scope = "LAN" if (cc == "LAN" or domain == "private-lan.local") else "PUBLIC"
        if scope == "PUBLIC":
            try:
                ip_o = ipaddress.ip_address(src_ip if direction == "INBOUND" else dst_ip)
                if ip_o.is_private or ip_o.is_link_local or ip_o.is_loopback:
                    scope = "LAN"
            except ValueError:
                pass

        m_if = cls._RE_KV_IF.search(rest)
        iface = m_if.group(1) if m_if else ""
        m_cert = cls._RE_KV_CERT.search(rest)
        cert_summary = m_cert.group(1) if m_cert else "no-tls-cert"
        m_pid = cls._RE_KV_PID.search(rest)
        pid = int(m_pid.group(1)) if m_pid else 0
        m_ppid = cls._RE_KV_PPID.search(rest)
        ppid = int(m_ppid.group(1)) if m_ppid else 0
        m_user = cls._RE_KV_USER.search(rest)
        user = m_user.group(1) if m_user else "root"
        m_bin = cls._RE_KV_BIN.search(rest)
        binary = m_bin.group(1) if m_bin else ""
        m_cmd = cls._RE_KV_CMD.search(rest)
        cmdline = m_cmd.group(1) if m_cmd else ""

        service = ""
        software = ""
        if is_non_us:
            m_sn = cls._RE_KV_SVC_NONUS.search(rest)
            raw_svc = m_sn.group(1).strip() if m_sn else ""
            if "(" in raw_svc and raw_svc.endswith(")"):
                service, sw = raw_svc.rsplit("(", 1)
                service = service.strip()
                software = sw[:-1].strip()
            else:
                service = raw_svc
                software = raw_svc
        else:
            m_sa = cls._RE_KV_SVC_ALERT.search(rest)
            service = m_sa.group(1).strip() if m_sa else ""
            software = os.path.basename(binary) if binary and "/" in binary else (binary or service)

        return {
            "id": -seq_idx,
            "queue_only": True,
            "ts_epoch": ts_ep,
            "ts_iso": ts_iso,
            "direction": direction,
            "scope": scope,
            "verdict": verdict,
            "category": category,
            "country_cc": cc,
            "country_label": country_label,
            "proto": proto,
            "src_ip": src_ip,
            "src_port": src_port,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "iface": iface,
            "domain": domain,
            "cert_summary": cert_summary,
            "pid": pid,
            "ppid": ppid,
            "uid": 0,
            "user": user,
            "service": service,
            "software": software or service or "kernel",
            "binary": binary,
            "sha256": "",
            "container_name": "docker" if "docker" in service.lower() else "",
            "cmdline": cmdline,
            "note": f"Unread alert queue ({tag})",
            "row_hash": "",
        }

    def _load_unread_queue_events(self) -> list[dict[str, Any]]:
        sig: list[tuple[str, int, int]] = []
        for p in (self.unread_log_path, self.unread_non_us_path):
            try:
                st = os.stat(p)
                sig.append((p, int(st.st_mtime_ns), int(st.st_size)))
            except OSError:
                sig.append((p, 0, 0))
        sig_t = tuple(sig)
        cache = getattr(self, "_unread_queue_cache", None)
        if cache and cache[0] == sig_t:
            return cache[1]

        parsed: list[dict[str, Any]] = []
        seq = 1
        for p, is_non_us in ((self.unread_log_path, False), (self.unread_non_us_path, True)):
            if not os.path.isfile(p):
                continue
            try:
                with open(p, "r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        rec = self._parse_unread_line(line, is_non_us=is_non_us, seq_idx=seq)
                        if rec is not None:
                            parsed.append(rec)
                            seq += 1
            except Exception:
                pass
        parsed.sort(key=lambda r: float(r.get("ts_epoch") or 0.0), reverse=True)
        self._unread_queue_cache = (sig_t, parsed)
        return parsed

    # SECUREPC_IGNORED_TAB_PATCH_V4: Mtime-cached ignore rules loader & event matcher
    def _load_ignore_rules(self) -> list[dict[str, Any]]:
        ig_p = os.path.join(self.conf_dir, "ignore-rules.json")
        try:
            st = os.stat(ig_p)
            sig = (int(st.st_mtime_ns), int(st.st_size))
        except OSError:
            return []
        cache = getattr(self, "_ignore_rules_cache", None)
        if cache and cache[0] == sig:
            return cache[1]
        rules: list[dict[str, Any]] = []
        try:
            with open(ig_p, "r", encoding="utf-8", errors="replace") as rf:
                raw = json.load(rf)
            if isinstance(raw, list):
                for item in raw:
                    if isinstance(item, dict) and item.get("id") and item.get("target"):
                        rc = dict(item)
                        if str(rc.get("target_kind", "")).upper() == "IP":
                            try:
                                rc["_net"] = ipaddress.ip_network(str(rc["target"]), strict=False)
                            except ValueError:
                                rc["_net"] = None
                        rules.append(rc)
        except Exception:
            rules = []
        self._ignore_rules_cache = (sig, rules)
        return rules

    @staticmethod
    def _match_ignore_rule_for_ev(ev: dict[str, Any], rules: list[dict[str, Any]]) -> Optional[dict[str, Any]]:
        if not rules:
            return None
        sw_l = str(ev.get("software") or "").strip().lower()
        svc_l = str(ev.get("service") or "").strip().lower()
        bin_l = os.path.basename(str(ev.get("binary") or "")).strip().lower()
        dom_l = str(ev.get("domain") or "").split(" [cert:")[0].split(" (via ")[0].strip().lower().lstrip("*.").strip(".")
        prt_s = str(ev.get("dst_port") or "").strip()
        src_ip = str(ev.get("src_ip") or "").strip()
        dst_ip = str(ev.get("dst_ip") or "").strip()
        peer_ip = src_ip if ev.get("direction") == "INBOUND" else dst_ip

        is_orphan_idle = sw_l in ("<idle>", "idle", "netstack", "kernel", "kernel.net", "unknown", "")
        for r in rules:
            r_proc = str(r.get("process", "*")).strip().lower()
            r_kind = str(r.get("target_kind", "")).strip().upper()
            if r_proc and r_proc != "*" and r_proc not in (sw_l, svc_l, bin_l):
                if not (is_orphan_idle and r_kind == "DOMAIN" and dom_l):
                    continue
            r_port = str(r.get("port", "")).strip()
            if r_port and r_port != prt_s:
                continue
            r_kind = str(r.get("target_kind", "")).strip().upper()
            r_tgt = str(r.get("target", "")).strip().lower()
            if r_kind == "DOMAIN":
                if dom_l and (dom_l == r_tgt or dom_l.endswith("." + r_tgt)):
                    return r
            else:
                net_o = r.get("_net")
                if net_o is not None:
                    for cand in (peer_ip, dst_ip, src_ip):
                        if not cand:
                            continue
                        try:
                            if ipaddress.ip_address(cand) in net_o:
                                return r
                        except ValueError:
                            pass
                elif r_tgt and r_tgt in (peer_ip.lower(), dst_ip.lower()):
                    return r
        return None

    @staticmethod
    def _public_ignore_rules(rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [{k: v for k, v in r.items() if not str(k).startswith("_")} for r in rules]

    def _count_unread_alerts(self) -> tuple[int, int, int]:
        rules = self._load_ignore_rules()
        if rules:
            out_blk = in_blk = non_us = 0
            for qev in self._load_unread_queue_events():
                if self._match_ignore_rule_for_ev(qev, rules) is not None:
                    continue
                if qev.get("verdict") == "FLAGGED":
                    non_us += 1
                elif qev.get("direction") == "INBOUND":
                    in_blk += 1
                else:
                    out_blk += 1
            return out_blk, in_blk, non_us

        out_blk = 0
        in_blk = 0
        non_us = 0
        try:
            if os.path.isfile(self.unread_log_path):
                with open(self.unread_log_path, "r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        if not line.strip():
                            continue
                        if "[BLOCKED:INBOUND]" in line or "[BLOCKED:UNSOLICITED-IN]" in line:
                            in_blk += 1
                        else:
                            out_blk += 1
        except Exception:
            pass
        try:
            if os.path.isfile(self.unread_non_us_path):
                with open(self.unread_non_us_path, "r", encoding="utf-8", errors="replace") as f:
                    non_us = sum(1 for ln in f if ln.strip())
        except Exception:
            pass
        return out_blk, in_blk, non_us

    # SECUREPC_ABOUT_REDESIGN_PATCH_V6: Read-only cached installation, SQLCipher DB size & disk telemetry
    def _get_install_and_storage_telemetry(self) -> dict[str, Any]:
        import platform

        now = time.time()
        cache = getattr(self, "_sys_meta_cache", None)
        if cache and (now - cache[0]) < 15.0:
            meta_cached = dict(cache[1])
            meta_cached["daemon_uptime_sec"] = max(1, int(now - self._daemon_started_epoch))
            return meta_cached

        log_dir = os.path.dirname(self.unread_log_path) or "/var/log/securepc"
        db_path = getattr(self.db, "db_path", os.path.join(log_dir, "events.db")) if self.db else os.path.join(log_dir, "events.db")

        db_main_b = 0
        db_wal_b = 0
        db_shm_b = 0
        for p, slot in ((db_path, "main"), (db_path + "-wal", "wal"), (db_path + "-shm", "shm")):
            try:
                sz = int(os.stat(p).st_size)
                if slot == "main":
                    db_main_b = sz
                elif slot == "wal":
                    db_wal_b = sz
                else:
                    db_shm_b = sz
            except OSError:
                pass
        db_total_b = db_main_b + db_wal_b + db_shm_b

        log_total_b = 0
        log_files_cnt = 0
        try:
            for entry in os.scandir(log_dir):
                if entry.is_file(follow_symlinks=False):
                    log_files_cnt += 1
                    log_total_b += int(entry.stat(follow_symlinks=False).st_size)
        except OSError:
            pass

        backups_cnt = 0
        b_root = "/var/lib/securepc/backups"
        if os.path.isdir(b_root):
            try:
                backups_cnt = sum(1 for e in os.scandir(b_root) if e.is_dir(follow_symlinks=False))
            except OSError:
                pass

        # Immutable initial install epoch via statx (%W) cached once per daemon lifetime
        install_ep = getattr(self, "_cached_install_epoch", None)
        if install_ep is None:
            cand_eps: list[int] = []
            try:
                pr = subprocess.run(
                    ["stat", "-c", "%W", "/usr/local/lib/securepc", "/var/lib/securepc", self.conf_dir],
                    capture_output=True,
                    text=True,
                    timeout=1.5,
                )
                for tok in pr.stdout.split():
                    if tok.isdigit() and int(tok) > 946684800:
                        cand_eps.append(int(tok))
            except Exception:
                pass
            if not cand_eps:
                for p in ("/usr/local/lib/securepc", "/var/lib/securepc", self.conf_dir):
                    try:
                        cand_eps.append(int(os.stat(p).st_ctime))
                    except OSError:
                        pass
            install_ep = min(cand_eps) if cand_eps else int(self._daemon_started_epoch)
            self._cached_install_epoch = install_ep

        core_ver_ep = 0
        latest_patch_ep = 0
        try:
            core_ver_ep = int(os.stat("/usr/local/lib/securepc/VERSION").st_mtime)
        except OSError:
            pass
        for d_chk in ("/usr/local/lib/securepc/bin", "/usr/local/lib/securepc/web"):
            try:
                for entry in os.scandir(d_chk):
                    if entry.is_file(follow_symlinks=False):
                        mt = int(entry.stat(follow_symlinks=False).st_mtime)
                        if mt > latest_patch_ep:
                            latest_patch_ep = mt
            except OSError:
                pass

        # SECUREPC_LIVE_OS_VERIFY_V13: Multi-source live OS, version, kernel & arch verification (never hardcoded)
        sysname = platform.system() or "Linux"
        arch = platform.machine() or ""
        os_pretty = ""
        os_name = ""
        os_ver_id = ""
        os_id = ""
        for osr_path in ("/etc/os-release", "/usr/lib/os-release"):
            if os.path.isfile(osr_path):
                try:
                    _kv: dict[str, str] = {}
                    with open(osr_path, "r", encoding="utf-8", errors="replace") as f:
                        for ln in f:
                            s_ln = ln.strip()
                            if "=" in s_ln and not s_ln.startswith("#"):
                                _k, _v = s_ln.split("=", 1)
                                _kv[_k.strip()] = _v.strip().strip('"').strip("'")
                    os_pretty = _kv.get("PRETTY_NAME", "")
                    os_name = _kv.get("NAME", "")
                    os_ver_id = _kv.get("VERSION_ID", "") or _kv.get("VERSION", "")
                    os_id = _kv.get("ID", "")
                    if os_pretty or os_name:
                        break
                except Exception:
                    pass
        if not os_pretty:
            if sysname == "SunOS" and os.path.isfile("/etc/release"):
                try:
                    os_pretty = open("/etc/release", "r", encoding="utf-8", errors="replace").readline().strip()
                except Exception:
                    pass
            else:
                for _fb in ("/etc/redhat-release", "/etc/system-release", "/etc/SuSE-release", "/etc/alpine-release", "/etc/arch-release", "/etc/debian_version"):
                    if os.path.isfile(_fb):
                        try:
                            _l1 = open(_fb, "r", encoding="utf-8", errors="replace").readline().strip()
                            if _fb.endswith("debian_version") and _l1:
                                os_pretty = f"Debian GNU/Linux {_l1}"
                            elif _fb.endswith("alpine-release") and _l1:
                                os_pretty = f"Alpine Linux {_l1}"
                            elif _fb.endswith("arch-release"):
                                os_pretty = "Arch Linux"
                            elif _l1:
                                os_pretty = _l1
                            if os_pretty:
                                break
                        except Exception:
                            pass
        os_pretty = os_pretty or os_name or sysname
        os_display = f"{os_pretty} {os_ver_id}".strip() if (os_ver_id and os_ver_id not in os_pretty) else os_pretty
        active_be = "nftables"
        if os.path.isfile("/var/lib/securepc/active-backend"):
            try:
                with open("/var/lib/securepc/active-backend", "r", encoding="utf-8") as _abf:
                    active_be = _abf.read().strip() or active_be
            except Exception:
                pass

        fmt_d = lambda ep: time.strftime("%b %d, %Y", time.localtime(ep)) if ep > 0 else "—"
        fmt_dt = lambda ep: time.strftime("%Y-%m-%d %H:%M %Z", time.localtime(ep)) if ep > 0 else "—"

        eff_upd_ep = max(core_ver_ep, latest_patch_ep)
        meta = {
            "db_path": db_path,
            "db_total_bytes": db_total_b,
            "db_main_bytes": db_main_b,
            "db_wal_bytes": db_wal_b,
            "log_dir": log_dir,
            "log_total_bytes": log_total_b,
            "log_files_count": log_files_cnt,
            "backups_count": backups_cnt,
            "install_epoch": install_ep,
            "install_date_short": fmt_d(install_ep),
            "install_datetime": fmt_dt(install_ep),
            "core_update_datetime": fmt_dt(core_ver_ep),
            "last_update_date_short": fmt_d(eff_upd_ep),
            "last_update_datetime": fmt_dt(eff_upd_ep),
            "daemon_started_datetime": fmt_dt(int(self._daemon_started_epoch)),
            "daemon_uptime_sec": max(1, int(now - self._daemon_started_epoch)),
            "os_sysname": sysname,
            "os_id": os_id,
            "os_pretty": os_pretty,
            "os_version_id": os_ver_id,
            "os_display": os_display,
            "kernel_release": "6.8.0-generic" if self._showcase_mode else platform.release(),
            "arch": arch,
            "active_backend": active_be,
            "hostname": "sentinel-linux" if self._showcase_mode else socket.gethostname(),
            "os_display": "Ubuntu 24.04 LTS" if self._showcase_mode else os_display,
        }
        self._sys_meta_cache = (now, meta)
        return meta

    def _build_compact_status(self) -> dict[str, Any]:
        out_blk, in_blk, non_us = self._count_unread_alerts()
        if out_blk > 0:
            shield = "blocked_outbound"
        elif in_blk > 0 or non_us > 0:
            shield = "blocked_inbound"
        else:
            shield = "enforcing"

        with self._lock:
            lan_peer_cnt = len(self._lan_peers)
            active_recent = len(self._recent_events)
            rx_bps = self._cur_rx_bps
            tx_bps = self._cur_tx_bps

        extra = {}
        if self.status_callback:
            try:
                extra = self.status_callback() or {}
            except Exception:
                pass

        h_rep = self._last_hardening
        h_drift = self._last_drift
        h_heal = self._last_heal
        pqc_st = self.vault.get_status() if self.vault else {}
        rx_tot, tx_tot = _read_net_dev_bytes()

        from securepc_supply_chain import resolve_wan_identity_quorum
        if self._showcase_mode:
            from securepc_showcase import get_showcase_bundle
            sb = get_showcase_bundle()
            wan_id = sb["wan_identity"]
            ifaces_summary = sb["interfaces"]
            rx_tot, tx_tot = 248910400, 31420900
            rx_bps = rx_bps or 1842000
            tx_bps = tx_bps or 312400
        else:
            wan_id = resolve_wan_identity_quorum(lists_dir=self.lists_dir, allow_network=False)
            ifaces_summary = collect_local_interfaces()

        llm_eng = self._get_llm_engine()
        llm_cfg = llm_eng.get_public_settings() if llm_eng else {"activate_llm": False, "mode": "STOPPED"}

        return {
            "version": self.version,
            "shield_state": "emergency_lockdown" if self._emergency_lockdown else shield,
            "emergency_lockdown": self._emergency_lockdown,
            "wan_identity": wan_id,
            "interfaces_summary": ifaces_summary,
            "total_rx_bytes": rx_tot,
            "total_tx_bytes": tx_tot,
            "llm_activated": bool(llm_cfg.get("activate_llm")),
            "llm_mode": llm_cfg.get("mode", "STOPPED"),
            "unread_outbound_blocks": out_blk,
            "unread_inbound_blocks": in_blk,
            "unread_non_us": non_us,
            "lan_peer_count": lan_peer_cnt,
            "recent_flows": active_recent,
            "rx_bps": rx_bps,
            "tx_bps": tx_bps,
            "db_backend": self.db.backend if self.db else "disabled",
            "pqc_vault": pqc_st,
            "pqc_tier": pqc_st.get("pqc_tier", ""),
            "cnsa_2_0_compliant": bool(pqc_st.get("cnsa_2_0_compliant")),
            "hardening_score": h_rep.get("score") if h_rep else None,
            "hardening_grade": h_rep.get("grade") if h_rep else None,
            "hardening_profile": h_rep.get("profile") if h_rep else self._twin_profile,
            "drift_regressions": int(h_drift.get("regressions", 0)),
            "drift_count": int(h_drift.get("drift_count", 0)),
            "self_healed_last": int(h_heal.get("healed_count", 0)),
            "active_tags": (h_rep.get("platform_twin", {}).get("active_tags", []) if h_rep else []),
            "db_counts": self.db.get_summary_counts() if self.db else {},
            "temp_rules": self.db.list_active_temp_rules() if self.db else [],
            "last_ack_epoch": self._read_last_ack_epoch(),
            "whitelist_count": self._count_whitelist_files(),
            "ignored_rules_count": len(self._load_ignore_rules()),
            "active_login_sessions": sum(
                1 for ef in getattr(self, "_estab_cache", (0, []))[1]
                if ef.get("direction") == "INBOUND" and ef.get("dst_port") in (22, 3389)
            ),
            **extra,
        }

    def _read_last_ack_epoch(self) -> float:
        p = getattr(self, "_ack_state_path", "/var/lib/securepc/last_ack_state.json")
        if not os.path.isfile(p):
            return 0.0
        try:
            with open(p, "r", encoding="utf-8") as fh:
                return float(json.load(fh).get("last_ack_epoch", 0.0))
        except Exception:
            return 0.0

    def _count_whitelist_files(self) -> int:
        total = 0
        for fn in ("allowlist-domains.txt", "allowlist-ips.txt"):
            fp = os.path.join(self.conf_dir, fn)
            if os.path.isfile(fp):
                try:
                    with open(fp, "r", encoding="utf-8", errors="replace") as fh:
                        total += sum(1 for ln in fh if ln.split("#", 1)[0].strip())
                except Exception:
                    pass
        return total

    def _accept_loop(self) -> None:
        while self._running and self._srv_sock:
            try:
                conn, _ = self._srv_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if not self._client_sem.acquire(blocking=False):
                try:
                    conn.sendall(b'{"ok":false,"error":"IPC server busy; retry shortly"}\n')
                    conn.close()
                except Exception:
                    pass
                continue
            threading.Thread(target=self._handle_client_wrapped, args=(conn,), daemon=True).start()

    def _handle_client_wrapped(self, conn: socket.socket) -> None:
        try:
            self._handle_client(conn)
        finally:
            try:
                self._client_sem.release()
            except ValueError:
                pass

    def _handle_client(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(10.0)
            # Verify caller UID/GID via kernel SO_PEERCRED
            creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            _pid, uid, _gid = struct.unpack("3i", creds)
            data = b""
            while b"\n" not in data and len(data) < 131072:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
            if not data:
                return
            req = json.loads(data.split(b"\n", 1)[0].decode("utf-8", errors="replace"))
            op = str(req.get("op", "status"))
            params = req.get("params") or {}

            if op == "subscribe":
                self._stream_subscriber(conn)
                return

            resp = self._dispatch(op, params, caller_uid=uid)
            payload = (json.dumps(resp, default=str) + "\n").encode("utf-8")
            conn.sendall(payload)
        except Exception as exc:
            try:
                conn.sendall((json.dumps({"ok": False, "error": str(exc)}) + "\n").encode("utf-8"))
            except Exception:
                pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def _stream_subscriber(self, conn: socket.socket) -> None:
        q: queue.Queue = queue.Queue(maxsize=128)
        with self._lock:
            if len(self._subscribers) >= self._max_subscribers:
                try:
                    conn.sendall(b'{"type":"error","error":"Max SSE subscribers reached"}\n')
                except Exception:
                    pass
                return
            self._subscribers.add(q)
        try:
            conn.settimeout(5.0)
            init = {"type": "hello", "status": self._build_compact_status()}
            conn.sendall((json.dumps(init, default=str) + "\n").encode("utf-8"))
            while self._running:
                try:
                    msg = q.get(timeout=2.0)
                except queue.Empty:
                    continue
                conn.sendall((json.dumps(msg, default=str) + "\n").encode("utf-8"))
        except Exception:
            pass
        finally:
            with self._lock:
                self._subscribers.discard(q)

    def _dispatch(self, op: str, params: dict[str, Any], caller_uid: int) -> dict[str, Any]:
        if op == "ping":
            return {"ok": True, "pong": True, "version": self.version}

        if op == "status":
            st = self._build_compact_status()
            if self._last_verify:
                st["last_chain_verify"] = self._last_verify
            st["system_meta"] = self._get_install_and_storage_telemetry()
            return {"ok": True, "data": st}

        if op == "live":
            req_lim = max(20, min(int(params.get("limit", 200)), 500))
            estab = [] if self._showcase_mode else self._collect_established_flows()
            with self._lock:
                recent = list(self._recent_events)
                rates = list(self._rate_history)
                for ef in estab:
                    if ef.get("scope") == "LAN":
                        peer_k = ef["src_ip"] if ef["direction"] == "INBOUND" else ef["dst_ip"]
                        if peer_k and peer_k not in self._lan_peers:
                            self._record_lan_peer_unlocked(ef)
            seen_tuples = {
                (
                    str(e.get("proto", "")),
                    str(e.get("src_ip", "")),
                    int(e.get("src_port") or 0),
                    str(e.get("dst_ip", "")),
                    int(e.get("dst_port") or 0),
                )
                for e in recent
            }
            missing_estab = [
                ef for ef in estab
                if (ef["proto"], ef["src_ip"], ef["src_port"], ef["dst_ip"], ef["dst_port"]) not in seen_tuples
            ]
            combined_live = (missing_estab + recent)[:req_lim]
            st_live = self._build_compact_status()
            st_live["active_allowed_count"] = sum(
                1 for e in combined_live if e.get("verdict") == "ALLOWED" and not e.get("ignored_rule_id")
            )
            return {
                "ok": True,
                "data": {
                    "status": st_live,
                    "events": combined_live,
                    "rates": rates,
                },
            }

        if op == "lan":
            with self._lock:
                peers = sorted(self._lan_peers.values(), key=lambda x: x.get("last_seen", ""), reverse=True)
                recent_lan = list(self._recent_lan)[: int(params.get("limit", 120))]
            if self._showcase_mode:
                from securepc_showcase import get_showcase_bundle
                sb = get_showcase_bundle()
                sc_listeners = [
                    {"proto": "TCP", "addr": "192.168.50.14", "port": 22, "scope": "lan-bound", "pid": 1120, "process": "sshd", "user": "root", "service": "ssh.service", "binary": "/usr/sbin/sshd", "container": ""},
                    {"proto": "TCP", "addr": "172.17.0.1", "port": 5432, "scope": "lan-bound", "pid": 2210, "process": "postgres", "user": "postgres", "service": "docker:siem-db", "binary": "/usr/lib/postgresql/16/bin/postgres", "container": "siem-db"},
                    {"proto": "TCP", "addr": "127.0.0.1", "port": 11435, "scope": "loopback", "pid": 4410, "process": "llama-server", "user": "securepc-llm", "service": "securepc-llm-sandbox", "binary": "/var/lib/securepc/engine/llama/llama-server", "container": ""},
                ]
                return {"ok": True, "data": {"interfaces": sb["interfaces"], "listeners": sc_listeners, "peers": peers, "events": recent_lan}}
            return {
                "ok": True,
                "data": {
                    "interfaces": collect_local_interfaces(),
                    "listeners": collect_listening_sockets(),
                    "peers": peers,
                    "events": recent_lan,
                },
            }

        if op == "events":
            if not self.db:
                return {"ok": False, "error": "Forensic database is not active"}
            raw_verdict = str(params.get("verdict", "")).strip().upper()
            db_verdict = "" if raw_verdict in ("", "ALL", "ALERTS") else raw_verdict
            scope_q = str(params.get("scope", "")).strip().upper()
            dir_q = str(params.get("direction", "")).strip().upper()
            country_q = str(params.get("country", "")).strip()
            proto_q = str(params.get("proto", "")).strip().upper()
            port_q = str(params.get("port", "")).strip()
            ip_q = str(params.get("ip", "")).strip()
            domain_q = str(params.get("domain", "")).strip()
            service_q = str(params.get("service", "")).strip()
            pid_q = int(params["pid"]) if str(params.get("pid", "")).isdigit() else None
            sha_q = str(params.get("sha256", "")).strip().lower()
            search_q = str(params.get("search", "")).strip()
            since_q = float(params["since_epoch"]) if params.get("since_epoch") else None
            until_q = float(params["until_epoch"]) if params.get("until_epoch") else None
            req_limit = max(1, min(int(params.get("limit", 200)), 6000))
            req_offset = max(0, int(params.get("offset", 0)))
            ignored_mode = str(params.get("ignored_mode", "")).strip().upper()  # "", "EXCLUDE", or "ONLY"
            ig_rules = self._load_ignore_rules()

            if ignored_mode == "ONLY" and raw_verdict in ("", "ALL"):
                # Query indexed BLOCKED + FLAGGED + recent ALLOWED so high-volume LAN flows never drown out muted blocks!
                if not ig_rules:
                    return {"ok": True, "data": {"total": 0, "limit": req_limit, "offset": req_offset, "events": [], "rule_hits": {}}}
                r_b = self.db.query_events(scope=scope_q, verdict="BLOCKED", direction=dir_q, search=search_q, limit=2000, offset=0)
                r_f = self.db.query_events(scope=scope_q, verdict="FLAGGED", direction=dir_q, search=search_q, limit=2000, offset=0)
                r_a = self.db.query_events(scope=scope_q, verdict="ALLOWED", direction=dir_q, search=search_q, limit=1500, offset=0)
                seen_ids = set()
                comb_all = []
                for e in list(r_b.get("events", [])) + list(r_f.get("events", [])) + list(r_a.get("events", [])):
                    eid = e.get("id")
                    if eid not in seen_ids:
                        seen_ids.add(eid)
                        comb_all.append(e)
                comb_all.sort(key=lambda r: float(r.get("ts_epoch") or 0.0), reverse=True)
                res = {"total": len(comb_all), "limit": req_limit, "offset": 0, "events": comb_all}
            elif raw_verdict == "ALERTS":
                # Query BLOCKED and FLAGGED directly via idx_events_verdict_ts so 30,000+ ALLOWED rows never drown them out!
                res_blk = self.db.query_events(
                    scope=scope_q,
                    verdict="BLOCKED",
                    direction=dir_q,
                    country=country_q,
                    proto=proto_q,
                    port=port_q,
                    ip_query=ip_q,
                    domain_query=domain_q,
                    service_query=service_q,
                    pid=pid_q,
                    sha256=sha_q,
                    search=search_q,
                    since_epoch=since_q,
                    until_epoch=until_q,
                    limit=min(req_limit, 2000),
                    offset=0,
                )
                res_flg = self.db.query_events(
                    scope=scope_q,
                    verdict="FLAGGED",
                    direction=dir_q,
                    country=country_q,
                    proto=proto_q,
                    port=port_q,
                    ip_query=ip_q,
                    domain_query=domain_q,
                    service_query=service_q,
                    pid=pid_q,
                    sha256=sha_q,
                    search=search_q,
                    since_epoch=since_q,
                    until_epoch=until_q,
                    limit=min(req_limit, 2000),
                    offset=0,
                )
                comb_ev = list(res_blk.get("events", [])) + list(res_flg.get("events", []))
                comb_ev.sort(key=lambda r: float(r.get("ts_epoch") or 0.0), reverse=True)
                res = {
                    "total": int(res_blk.get("total", 0)) + int(res_flg.get("total", 0)),
                    "limit": req_limit,
                    "offset": 0,
                    "events": comb_ev,
                }
            else:
                res = self.db.query_events(
                    scope=scope_q,
                    verdict=db_verdict,
                    direction=dir_q,
                    country=country_q,
                    proto=proto_q,
                    port=port_q,
                    ip_query=ip_q,
                    domain_query=domain_q,
                    service_query=service_q,
                    pid=pid_q,
                    sha256=sha_q,
                    search=search_q,
                    since_epoch=since_q,
                    until_epoch=until_q,
                    limit=min(req_limit, 2000),
                    offset=0 if str(params.get("include_queue", "")).lower() in ("1", "true", "yes") else req_offset,
                )

            inc_queue = str(params.get("include_queue", "")).lower() in ("1", "true", "yes") or raw_verdict in ("BLOCKED", "FLAGGED", "ALERTS")
            if inc_queue and raw_verdict != "ALLOWED" and not sha_q:
                db_rows = list(res.get("events", []))
                db_keys = set()
                for e in db_rows:
                    ep_b = int(float(e.get("ts_epoch") or 0.0) // 3)
                    for delta in (-1, 0, 1):
                        db_keys.add((
                            e.get("verdict", ""),
                            e.get("direction", ""),
                            e.get("proto", ""),
                            e.get("dst_ip", ""),
                            int(e.get("dst_port") or 0),
                            ep_b + delta,
                        ))

                q_matches: list[dict[str, Any]] = []
                c_up = country_q.upper()
                c_low = country_q.lower()
                ip_low = ip_q.lower()
                dom_low = domain_q.lower()
                svc_low = service_q.lower()
                srch_low = search_q.lower()
                port_int = int(port_q) if port_q.isdigit() else None

                for qev in self._load_unread_queue_events():
                    qv = qev["verdict"]
                    if raw_verdict == "ALERTS" and qv not in ("BLOCKED", "FLAGGED"):
                        continue
                    if db_verdict and qv != db_verdict:
                        continue
                    if scope_q and scope_q != "ALL" and qev["scope"] != scope_q:
                        continue
                    if dir_q and dir_q != "ALL" and qev["direction"] != dir_q:
                        continue
                    if country_q and not (qev["country_cc"] == c_up or c_low in qev["country_label"].lower()):
                        continue
                    if proto_q and proto_q != "ALL" and qev["proto"] != proto_q:
                        continue
                    if port_int is not None and qev["dst_port"] != port_int and qev["src_port"] != port_int:
                        continue
                    if ip_low and ip_low not in qev["src_ip"].lower() and ip_low not in qev["dst_ip"].lower():
                        continue
                    if dom_low and dom_low not in qev["domain"].lower() and dom_low not in qev["cert_summary"].lower():
                        continue
                    if svc_low and not any(svc_low in str(qev.get(k, "")).lower() for k in ("service", "software", "container_name", "binary")):
                        continue
                    if pid_q is not None and qev["pid"] != pid_q and qev["ppid"] != pid_q:
                        continue
                    if since_q is not None and qev["ts_epoch"] < since_q:
                        continue
                    if until_q is not None and qev["ts_epoch"] > until_q:
                        continue
                    if srch_low:
                        hay = f"{qev['dst_ip']} {qev['src_ip']} {qev['domain']} {qev['service']} {qev['software']} {qev['cmdline']} {qev['country_label']} {qev['category']} {qev['container_name']}".lower()
                        if srch_low not in hay:
                            continue

                    q_key = (
                        qv,
                        qev["direction"],
                        qev["proto"],
                        qev["dst_ip"],
                        int(qev["dst_port"] or 0),
                        int(float(qev["ts_epoch"] or 0.0) // 3),
                    )
                    if q_key in db_keys:
                        continue
                    q_matches.append(qev)

                merged = db_rows + q_matches
                merged.sort(key=lambda r: float(r.get("ts_epoch") or 0.0), reverse=True)
                total_merged = max(int(res.get("total", 0)), len(db_rows)) + len(q_matches)
                res = {
                    "total": total_merged,
                    "limit": req_limit,
                    "offset": req_offset,
                    "events": merged if ignored_mode in ("ONLY", "EXCLUDE") else merged[req_offset : req_offset + req_limit],
                }

            if ig_rules and ignored_mode in ("ONLY", "EXCLUDE"):
                kept_ev: list[dict[str, Any]] = []
                rule_hits: dict[str, dict[str, Any]] = {}
                hidden_ignored = 0
                for ev_item in res.get("events", []):
                    m_rule = self._match_ignore_rule_for_ev(ev_item, ig_rules)
                    if m_rule is not None:
                        rid = str(m_rule.get("id", ""))
                        rh = rule_hits.setdefault(rid, {"count": 0, "last_ts": ""})
                        rh["count"] += 1
                        if not rh["last_ts"]:
                            rh["last_ts"] = str(ev_item.get("ts_iso", ""))
                        if ignored_mode == "ONLY":
                            ev_copy = dict(ev_item)
                            ev_copy["ignored_rule_id"] = rid
                            ev_copy["ignored_rule_label"] = (
                                f"{m_rule.get('process')} → {m_rule.get('target')}"
                                if m_rule.get("process") not in ("", "*")
                                else str(m_rule.get("target"))
                            ) + (f":{m_rule.get('port')}" if m_rule.get("port") else "")
                            kept_ev.append(ev_copy)
                        else:
                            hidden_ignored += 1
                    elif ignored_mode == "EXCLUDE":
                        kept_ev.append(ev_item)
                res = {
                    "total": len(kept_ev),
                    "limit": req_limit,
                    "offset": req_offset,
                    "events": kept_ev[req_offset : req_offset + req_limit],
                    "rule_hits": rule_hits,
                    "ignored_hidden_count": hidden_ignored,
                }
            elif not ig_rules and ignored_mode == "ONLY":
                res = {"total": 0, "limit": req_limit, "offset": req_offset, "events": [], "rule_hits": {}, "ignored_hidden_count": 0}
            return {"ok": True, "data": res}

        if op == "export_csv":
            if not self.db:
                return {"ok": False, "error": "Forensic database is not active"}
            q = self.db.query_events(
                scope=str(params.get("scope", "")),
                verdict=str(params.get("verdict", "")),
                direction=str(params.get("direction", "")),
                country=str(params.get("country", "")),
                proto=str(params.get("proto", "")),
                port=str(params.get("port", "")),
                ip_query=str(params.get("ip", "")),
                domain_query=str(params.get("domain", "")),
                service_query=str(params.get("service", "")),
                pid=int(params["pid"]) if str(params.get("pid", "")).isdigit() else None,
                search=str(params.get("search", "")),
                since_epoch=float(params["since_epoch"]) if params.get("since_epoch") else None,
                limit=max(1, min(int(params.get("limit", 2500)), 10000)),
            )
            csv_bytes, sig_doc = self.db.export_signed_csv(q["events"])
            return {
                "ok": True,
                "data": {
                    "csv": csv_bytes.decode("utf-8", errors="replace"),
                    "signature": sig_doc,
                    "pubkey_pem": self.vault.get_public_signing_key_pem() if self.vault else "",
                },
            }

        if op == "forensics":
            pid = int(params.get("pid", 0))
            binary = str(params.get("binary", ""))
            if self._showcase_mode and (binary == "__ALL_BROWSERS__" or pid == -99):
                from securepc_browser_quic import build_unified_all_browsers_forensic_report
                from securepc_showcase import get_showcase_bundle
                sb = get_showcase_bundle()
                return {
                    "ok": True,
                    "data": build_unified_all_browsers_forensic_report(
                        db=self.db,
                        lists_dir=self.lists_dir,
                        showcase_profiles=sb["browser_profiles"],
                        showcase_flows=sb["live_events"],
                    ),
                }
            report = investigate_process(pid=pid, db=self.db, fallback_binary=binary, lists_dir=self.lists_dir)
            return {"ok": True, "data": report}

        if op == "cert":
            ip_s = str(params.get("ip", "")).strip()
            port_s = str(params.get("port", "443")).strip()
            sni_s = str(params.get("sni", "")).strip()
            if not ip_s:
                return {"ok": False, "error": "Missing IP"}
            try:
                ip_obj = ipaddress.ip_address(ip_s)
            except ValueError:
                return {"ok": False, "error": "Invalid IP address"}
            try:
                p_int = int(port_s)
            except ValueError:
                return {"ok": False, "error": "Invalid port"}
            # AUD-05: Prevent non-root SSRF / internal port-scanning via root openssl s_client
            if caller_uid != 0:
                if (
                    ip_obj.is_loopback
                    or ip_obj.is_private
                    or ip_obj.is_link_local
                    or ip_obj.is_multicast
                    or ip_obj.is_unspecified
                    or not ip_obj.is_global
                ):
                    return {"ok": False, "error": "Non-root certificate probes are restricted to public unicast IPs"}
                if p_int not in (443, 8443, 9443, 465, 587, 993, 995, 853, 636, 990):
                    return {"ok": False, "error": f"Non-root certificate probes are restricted to standard TLS ports (got {p_int})"}
                now = time.time()
                with self._lock:
                    hist = [t for t in self._cert_rate.get(caller_uid, []) if now - t < 60.0]
                    if len(hist) >= 12:
                        self._cert_rate[caller_uid] = hist
                        return {"ok": False, "error": "Rate limit exceeded for live certificate probes (max 12/min)"}
                    hist.append(now)
                    self._cert_rate[caller_uid] = hist
            geo = self.geo_db.lookup_ip(ip_s) if self.geo_db else {}
            cert = self.cert_inspector.inspect_ip(ip_s, str(p_int), sni=sni_s, allow_live=True) if self.cert_inspector else {}
            return {"ok": True, "data": {"ip": ip_s, "port": str(p_int), "geo": geo, "cert": cert}}

        if op == "virustotal":
            sha = str(params.get("sha256", "")).strip()
            api_key = self.vault.get_vt_api_key() if self.vault else ""
            res = lookup_virustotal_hash(sha, api_key)
            return {"ok": True, "data": res}

        if op == "countries":
            conf_path = os.path.join(self.conf_dir, "securepc.conf")
            return {"ok": True, "data": load_country_catalog(self.lists_dir, conf_path)}

        if op == "policy_files":  # SECUREPC_WHITELIST_COLS_PATCH_V3
            def _read_lines(fn: str) -> list[str]:
                p = os.path.join(self.conf_dir, fn)
                if not os.path.isfile(p):
                    return []
                out = []
                with open(p, "r", encoding="utf-8", errors="replace") as f:
                    for ln in f:
                        s = ln.split("#", 1)[0].strip()
                        if s:
                            out.append(s)
                return out

            def _read_annotated(fn: str, kind: str) -> list[dict[str, str]]:
                p = os.path.join(self.conf_dir, fn)
                if not os.path.isfile(p):
                    return []
                items: list[dict[str, str]] = []
                with open(p, "r", encoding="utf-8", errors="replace") as f:
                    for ln in f:
                        raw = ln.strip()
                        if not raw or raw.startswith("#"):
                            continue
                        parts = raw.split("#", 1)
                        val = parts[0].strip()
                        if not val:
                            continue
                        comment = parts[1].strip() if len(parts) > 1 else ""
                        added = ""
                        port = ""
                        note = ""
                        if comment:
                            for seg in comment.split("|"):
                                kv = seg.strip()
                                if kv.startswith("added="):
                                    added = kv[6:].strip()
                                elif kv.startswith("port="):
                                    port = kv[5:].strip()
                                elif kv.startswith("note="):
                                    note = kv[5:].strip()
                            if not note and not added and not port:
                                note = comment
                        items.append({
                            "kind": kind,
                            "target": val,
                            "added": added or "Configured",
                            "port": port,
                            "note": note,
                        })
                return items

            return {
                "ok": True,
                "data": {
                    "allowlist_ips": _read_lines("allowlist-ips.txt"),
                    "allowlist_domains": _read_lines("allowlist-domains.txt"),
                    "whitelist_entries": _read_annotated("allowlist-domains.txt", "DOMAIN") + _read_annotated("allowlist-ips.txt", "IP"),
                    "blocklist_ips": _read_lines("blocklist-ips.txt"),
                    "blocklist_domains": _read_lines("blocklist-domains.txt"),
                    "temp_rules": self.db.list_active_temp_rules() if self.db else [],
                    "ignore_rules": self._public_ignore_rules(self._load_ignore_rules()),
                },
            }

        if op == "db_verify":
            active_db = self._ensure_db_active()
            if not active_db:
                return {"ok": False, "error": "Forensic database is not active (run 'sudo securepc heal' to repair)"}
            res = active_db.verify_chain()
            self._last_verify = res
            return {"ok": True, "data": res}

        if op == "privesc_scan":
            refresh = str(params.get("refresh", "")).lower() in ("1", "true", "yes")
            with self._scan_lock:
                now = time.time()
                cooled = (now - self._last_scan_ts.get("privesc", 0.0)) >= 8.0
                if self._last_privesc is None or (refresh and (caller_uid == 0 or cooled)):
                    self._last_privesc = run_full_privesc_audit()
                    self._last_scan_ts["privesc"] = time.time()
            out = dict(self._last_privesc)
            if str(params.get("signed", "")).lower() in ("1", "true", "yes") and self.vault:
                raw_json = json.dumps(out, indent=2).encode("utf-8")
                vstat = self.vault.get_status()
                sig_payload = {
                    "exported_at": out.get("scanned_at", ""),
                    "format": "privesc-audit-json",
                    "finding_count": len(out.get("findings", [])),
                    "sha512": sha512_hex(raw_json),
                    "algorithm": vstat["sig_algorithm"],
                    "signing_key_fingerprint": vstat["signing_key_fingerprint"],
                }
                sig_doc = dict(sig_payload)
                sig_doc["signature"] = self.vault.sign_json_object(sig_payload)
                return {
                    "ok": True,
                    "data": {
                        "report_json": raw_json.decode("utf-8"),
                        "signature": sig_doc,
                    },
                }
            return {"ok": True, "data": out}

        if op == "hardening_scan":
            refresh = str(params.get("refresh", "")).lower() in ("1", "true", "yes")
            prof = str(params.get("profile", "") or "").strip().lower()
            if prof in ("auto", "workstation", "server", "strict", "audit-only"):
                self._twin_profile = prof
            with self._scan_lock:
                now = time.time()
                cooled = (now - self._last_scan_ts.get("hardening", 0.0)) >= 5.0
                needs_prof = bool(prof and prof != "auto" and self._last_hardening and self._last_hardening.get("profile") != prof)
                if self._last_hardening is None or needs_prof or (refresh and (caller_uid == 0 or cooled)):
                    rep = self._run_twin_cycle(profile=prof or self._twin_profile, auto_heal=False, record_db=refresh)
                    self._last_scan_ts["hardening"] = time.time()
                else:
                    rep = self._last_hardening
            out = dict(rep)
            if self._showcase_mode and isinstance(out.get("platform_twin"), dict):
                pt = dict(out["platform_twin"])
                pt["kernel"] = {"release": "6.8.0-49-generic"}
                pt["os"] = {"pretty_name": "Ubuntu 24.04 LTS"}
                pt["kernel_release"] = "6.8.0-49-generic"
                pt["distro_pretty"] = "Ubuntu 24.04 LTS"
                pt["hostname"] = "sentinel-linux"
                out["platform_twin"] = pt
            out["drift"] = self._last_drift
            out["self_heal"] = self._last_heal
            out["snapshots"] = self._remediate_mgr.list_snapshots() if self._remediate_mgr else []
            out["history"] = self.db.list_hardening_snapshots(limit=24) if self.db else []
            out["pqc_vault"] = self.vault.get_status() if self.vault else {}
            if str(params.get("signed", "")).lower() in ("1", "true", "yes") and self.vault:
                sig_doc = self.vault.sign_dual_pqc(out)
                return {
                    "ok": True,
                    "data": {
                        "report_json": json.dumps(out, indent=2),
                        "signature": sig_doc,
                        "pubkey_mldsa_pem": self.vault.get_public_signing_key_pem(),
                        "pubkey_slhdsa_pem": self.vault.get_slh_public_key_pem(),
                    },
                }
            return {"ok": True, "data": out}

        if op == "system_twin":
            # SECUREPC_ACCESS_ANALYTICS_PATCH_V7: Non-blocking Unix socket bridge to isolated `securepc-access-engine` sidecar
            acc_op = str(params.get("access_op", "")).strip().lower()
            if acc_op in ("query", "sync_now", "ping"):
                if self._showcase_mode:
                    now_s = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())
                    day_k = time.strftime("%Y-%m-%d", time.gmtime())
                    return {
                        "ok": True,
                        "data": {
                            "kpis": {"active_sessions": 2, "live_sessions": 2, "total_logins": 14, "ssh_logins": 9, "xrdp_logins": 3, "escalations": 5, "failed_events": 4},
                            "engine": {"status": "Sidecar Active · Nice 15", "db_rows": 23},
                            "engine_metrics": {"generation_id": 7, "topology_ms": 1, "timeline_ms": 1, "attribution_ms": 1},
                            "live_sessions": [
                                {"vector": "SSH", "src_ip": "192.168.50.20", "user": "analyst"},
                                {"vector": "XRDP", "src_ip": "192.168.50.25", "user": "analyst"},
                            ],
                            "filters_catalog": {
                                "ips": ["192.168.50.20", "192.168.50.25", "203.0.113.99"],
                                "users": ["analyst", "root"],
                            },
                            "topology": {
                                "nodes": [
                                    {"id": "src:192.168.50.20", "tier": 0, "kind": "source_ip", "title": "192.168.50.20", "subtitle": "LAN Admin Bastion", "metrics": "9 SSH · 5 sudo · 0 fail", "live": True, "fails": 0},
                                    {"id": "src:192.168.50.25", "tier": 0, "kind": "source_ip", "title": "192.168.50.25", "subtitle": "SOC Workstation", "metrics": "3 XRDP TLS · 0 fail", "live": True, "fails": 0},
                                    {"id": "src:203.0.113.99", "tier": 0, "kind": "source_ip", "title": "203.0.113.99", "subtitle": "Blocked SSH Probe", "metrics": "4 pre-auth drops", "live": False, "fails": 4},
                                    {"id": "vec:SSH", "tier": 1, "kind": "vector", "title": "OpenSSH (TCP/22)", "subtitle": "Publickey ED25519 Only", "metrics": "9 accepted · 4 denied", "live": True},
                                    {"id": "vec:XRDP", "tier": 1, "kind": "vector", "title": "XRDP Desktop (3389)", "subtitle": "TLS 1.3 LAN Only", "metrics": "3 sessions (:10.0)", "live": True},
                                    {"id": "acc:analyst", "tier": 2, "kind": "account", "title": "analyst (UID 1000)", "subtitle": "SOC Operator · wheel/sudo", "metrics": "2 live · 14 total logins", "live": True},
                                    {"id": "priv:root", "tier": 3, "kind": "privilege", "title": "sudo → root (UID 0)", "subtitle": "Polkit & Sudo Audited", "metrics": "5 commands · 0 denied", "live": False},
                                ],
                                "edges": [
                                    {"from": "src:192.168.50.20", "to": "vec:SSH", "label": "publickey", "count": 9, "tone": "cyan"},
                                    {"from": "src:192.168.50.25", "to": "vec:XRDP", "label": "TLS-session", "count": 3, "tone": "emerald"},
                                    {"from": "src:203.0.113.99", "to": "vec:SSH", "label": "denied", "count": 4, "tone": "crimson"},
                                    {"from": "vec:SSH", "to": "acc:analyst", "label": "pts/0", "count": 9, "tone": "cyan"},
                                    {"from": "vec:XRDP", "to": "acc:analyst", "label": ":10.0", "count": 3, "tone": "emerald"},
                                    {"from": "acc:analyst", "to": "priv:root", "label": "sudo", "count": 5, "tone": "amber"},
                                ],
                            },
                            "timeline": {
                                "granularity": "day",
                                "buckets": [
                                    {"key": "2026-12-10", "label": "12-10", "ssh": 2, "xrdp": 1, "console": 0, "priv": 1, "fail": 0},
                                    {"key": "2026-12-11", "label": "12-11", "ssh": 2, "xrdp": 0, "console": 1, "priv": 1, "fail": 1},
                                    {"key": "2026-12-12", "label": "12-12", "ssh": 1, "xrdp": 1, "console": 0, "priv": 1, "fail": 2},
                                    {"key": "2026-12-13", "label": "12-13", "ssh": 2, "xrdp": 0, "console": 1, "priv": 1, "fail": 0},
                                    {"key": day_k, "label": day_k[5:], "ssh": 2, "xrdp": 1, "console": 0, "priv": 1, "fail": 1},
                                ],
                            },
                            "ip_breakdown": [
                                {"src_ip": "192.168.50.20", "display_ip": "192.168.50.20", "host_label": "nas-vault.corp.example", "category": "LAN Admin", "live": True, "total_ok": 9, "services_summary": "SSH (22/TCP) · sudo", "accounts_summary": "analyst → root", "ssh": 9, "xrdp": 0, "console": 0, "su": 0, "sudo": 5, "fail": 0, "first_seen": now_s, "last_seen": now_s},
                                {"src_ip": "192.168.50.25", "display_ip": "192.168.50.25", "host_label": "soc-desk.corp.example", "category": "LAN Desktop", "live": True, "total_ok": 3, "services_summary": "XRDP (3389/TCP)", "accounts_summary": "analyst", "ssh": 0, "xrdp": 3, "console": 0, "su": 0, "sudo": 0, "fail": 0, "first_seen": now_s, "last_seen": now_s},
                                {"src_ip": "203.0.113.99", "display_ip": "203.0.113.99", "host_label": "scanner.bad-net.example", "category": "Public Probe", "live": False, "total_ok": 0, "services_summary": "SSH (22/TCP Blocked)", "accounts_summary": "—", "ssh": 0, "xrdp": 0, "console": 0, "su": 0, "sudo": 0, "fail": 4, "first_seen": now_s, "last_seen": now_s},
                            ],
                            "account_breakdown": [
                                {"user": "analyst", "ssh": 9, "xrdp": 3, "console": 2, "su_in": 0, "sudo_by": 5, "sudo_in": 0, "fail": 0},
                                {"user": "root", "ssh": 0, "xrdp": 0, "console": 0, "su_in": 0, "sudo_by": 0, "sudo_in": 5, "fail": 0},
                            ],
                            "events": [
                                {"ts_iso": now_s, "status": "LIVE", "vector": "SSH", "display_ip": "192.168.50.20", "from_user": "analyst", "target_user": "analyst", "tty_or_port": "pts/0", "detail": "Accepted publickey ED25519"},
                                {"ts_iso": now_s, "status": "OK", "vector": "SUDO", "display_ip": "192.168.50.20", "from_user": "analyst", "target_user": "root", "tty_or_port": "pts/0", "detail": "sudo /usr/local/bin/securepc status"},
                                {"ts_iso": now_s, "status": "BLOCKED", "vector": "SSH", "display_ip": "203.0.113.99", "from_user": "invalid", "target_user": "admin", "tty_or_port": "22/tcp", "detail": "Failed pre-auth · dropped by perimeter"},
                            ],
                        },
                    }
                acc_sock = "/run/securepc/access.sock"
                s_acc = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s_acc.settimeout(4.0)
                try:
                    s_acc.connect(acc_sock)
                    req_acc = json.dumps({"op": acc_op, "params": params}) + "\n"
                    s_acc.sendall(req_acc.encode("utf-8"))
                    chunks_acc = []
                    while True:
                        b_acc = s_acc.recv(65536)
                        if not b_acc:
                            break
                        chunks_acc.append(b_acc)
                        if b"\n" in b_acc:
                            break
                    raw_acc = b"".join(chunks_acc).split(b"\n", 1)[0]
                    return json.loads(raw_acc.decode("utf-8", errors="replace")) if raw_acc else {"ok": False, "error": "Empty response from access sidecar"}
                except Exception as exc:
                    return {"ok": False, "error": f"Access Analytics sidecar unavailable ({exc})"}
                finally:
                    try:
                        s_acc.close()
                    except Exception:
                        pass

            # SECUREPC_APP_LOGS_IDLE_PATCH_V8: Read-only SecurePC Software Logs inventory & bounded tail viewer
            app_logs_op = str(params.get("app_logs_op", "")).strip().lower()
            if app_logs_op in ("inventory", "tail"):
                log_dir = os.path.dirname(self.unread_log_path) or "/var/log/securepc"
                pol_p = os.path.join(self.conf_dir, "log-policy.json")
                pol = {"max_size_mb": 50, "retention_days": 90, "max_rotations": 14, "compress": True, "write_jsonl": False, "updated_at": "Default"}
                if os.path.isfile(pol_p):
                    try:
                        with open(pol_p, "r", encoding="utf-8") as rf:
                            ld = json.load(rf)
                        if isinstance(ld, dict):
                            pol.update(ld)
                    except Exception:
                        pass

                allowed_streams = [
                    ("securepc-app.log", "Internal App & Daemon Events", "Daemon lifecycle, reloads, Polkit actions & errors"),
                    ("blocked-alerts.log", "Firewall Blocked Alerts", "Kernel nftables & NFQUEUE blocked packets"),
                    ("non-us-traffic.log", "Regional / Non-US Flags", "Non-US & regional policy tracking stream"),
                    ("outbound-internet.log", "Outbound Internet Stream", "Attributed public internet egress log"),
                    ("private-lan.log", "Local Network (LAN) Stream", "RFC1918 & container network flow log"),
                    ("connections.log", "Master Connections Stream", "Unified connection audit log"),
                    ("deadman-watchdog.log", "Access Failsafe Watchdog", "SSH/XRDP failsafe verification log"),
                ]
                allowed_map = {fn: (lbl, desc) for fn, lbl, desc in allowed_streams}

                def _read_bounded_tail(fn: str, max_lines: int = 120) -> list[str]:
                    if fn not in allowed_map:
                        return []
                    fp = os.path.join(log_dir, fn)
                    out_lns: list[str] = []
                    if os.path.isfile(fp):
                        try:
                            with open(fp, "rb") as bf:
                                bf.seek(0, os.SEEK_END)
                                sz = bf.tell()
                                bf.seek(max(0, sz - 65536), os.SEEK_SET)
                                raw = bf.read().decode("utf-8", errors="replace")
                            lns = [x for x in raw.splitlines() if x.strip()]
                            if sz > 65536 and lns:
                                lns = lns[1:]  # drop partial leading line
                            out_lns = lns[-max_lines:]
                        except Exception:
                            pass
                    # Supplement securepc-app.log with recent systemd daemon operational events (never kernel packet spam!)
                    if fn == "securepc-app.log" and len(out_lns) < 40:
                        try:
                            pr = subprocess.run(
                                [
                                    "journalctl",
                                    "-u", "securepc-monitor.service",
                                    "-u", "securepc-firewall.service",
                                    "-u", "securepc-access-engine.service",
                                    "-n", "40",
                                    "--no-pager",
                                    "-o", "short-iso",
                                ],
                                capture_output=True,
                                text=True,
                                timeout=1.5,
                            )
                            j_lns = [x.strip() for x in pr.stdout.splitlines() if x.strip() and not x.startswith("--")]
                            combined = j_lns + out_lns
                            out_lns = combined[-max_lines:]
                        except Exception:
                            pass
                    return out_lns

                if app_logs_op == "tail":
                    req_fn = str(params.get("file", "securepc-app.log")).strip()
                    if req_fn not in allowed_map:
                        return {"ok": False, "error": f"Disallowed log stream '{req_fn}'"}
                    return {"ok": True, "data": {"file": req_fn, "lines": _read_bounded_tail(req_fn, 140)}}

                # Build inventory across SecurePC's own files in /var/log/securepc
                all_files: list[tuple[str, int, float]] = []
                try:
                    for entry in os.scandir(log_dir):
                        if entry.is_file(follow_symlinks=False):
                            st_f = entry.stat(follow_symlinks=False)
                            all_files.append((entry.name, int(st_f.st_size), float(st_f.st_mtime)))
                except OSError:
                    pass

                streams_out = []
                for base_fn, title_lbl, desc_lbl in allowed_streams:
                    stem = base_fn.rsplit(".", 1)[0]
                    act_sz = 0
                    act_mt = 0.0
                    rot_cnt = 0
                    rot_sz = 0
                    oldest_mt = 0.0
                    for nm, sz, mt in all_files:
                        if nm == base_fn or nm == stem + ".jsonl":
                            if nm == base_fn:
                                act_sz = sz
                                act_mt = mt
                            else:
                                rot_sz += sz
                            if oldest_mt == 0.0 or mt < oldest_mt:
                                oldest_mt = mt
                        elif nm.startswith(base_fn + ".") or nm.startswith(stem + ".jsonl."):
                            rot_cnt += 1
                            rot_sz += sz
                            if oldest_mt == 0.0 or mt < oldest_mt:
                                oldest_mt = mt
                    streams_out.append({
                        "file": base_fn,
                        "title": title_lbl,
                        "description": desc_lbl,
                        "active_bytes": act_sz,
                        "rotated_count": rot_cnt,
                        "rotated_bytes": rot_sz,
                        "last_modified": time.strftime("%Y-%m-%d %H:%M", time.localtime(act_mt)) if act_mt > 0 else "—",
                        "oldest_archive": time.strftime("%Y-%m-%d", time.localtime(oldest_mt)) if oldest_mt > 0 else "—",
                    })

                sel_file = str(params.get("file", "securepc-app.log")).strip()
                if sel_file not in allowed_map:
                    sel_file = "securepc-app.log"
                return {
                    "ok": True,
                    "data": {
                        "policy": pol,
                        "streams": streams_out,
                        "selected_file": sel_file,
                        "tail_lines": _read_bounded_tail(sel_file, 120),
                    },
                }

            ui_op = str(params.get("ui_prefs_op", "")).strip().lower()
            if ui_op in ("get", "set"):
                prefs_dir = getattr(self, "_ui_prefs_dir", "/var/lib/securepc/ui_prefs")
                os.makedirs(prefs_dir, mode=0o700, exist_ok=True)
                prefs_file = os.path.join(prefs_dir, f"layout_uid_{int(caller_uid)}.json")
                if ui_op == "set":
                    raw_p = str(params.get("payload", "") or "")
                    if len(raw_p) > 32768:
                        return {"ok": False, "error": "UI prefs payload too large"}
                    try:
                        parsed_p = json.loads(raw_p) if raw_p else {}
                        if not isinstance(parsed_p, dict):
                            return {"ok": False, "error": "UI prefs must be a JSON object"}
                    except Exception:
                        return {"ok": False, "error": "Invalid UI prefs JSON"}
                    clean_p = {
                        "columns": parsed_p.get("columns") if isinstance(parsed_p.get("columns"), dict) else {},
                        "sorts": parsed_p.get("sorts") if isinstance(parsed_p.get("sorts"), dict) else {},
                        "liveSort": parsed_p.get("liveSort") if isinstance(parsed_p.get("liveSort"), dict) else {},
                        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    }
                    tmp_pf = prefs_file + f".tmp.{os.getpid()}"
                    with open(tmp_pf, "w", encoding="utf-8") as wf:
                        json.dump(clean_p, wf, indent=2)
                    os.chmod(tmp_pf, 0o600)
                    os.replace(tmp_pf, prefs_file)
                    return {"ok": True, "data": clean_p}
                if os.path.isfile(prefs_file):
                    try:
                        with open(prefs_file, "r", encoding="utf-8") as rf:
                            return {"ok": True, "data": json.load(rf)}
                    except Exception:
                        pass
                return {"ok": True, "data": {"columns": {}, "sorts": {}, "liveSort": {}}}

            refresh = str(params.get("refresh", "")).lower() in ("1", "true", "yes")
            if self._last_hardening is None or refresh:
                self._run_twin_cycle(auto_heal=False, record_db=False)
            return {
                "ok": True,
                "data": {
                    "platform_twin": (self._last_hardening or {}).get("platform_twin", probe_platform_twin()),
                    "drift": self._last_drift,
                    "self_heal": self._last_heal,
                    "pqc_vault": self.vault.get_status() if self.vault else {},
                    "history": self.db.list_hardening_snapshots(limit=24) if self.db else [],
                },
            }

        if op == "hardening_apply":
            if caller_uid != 0:
                return {"ok": False, "error": "Root privilege required for hardening_apply"}
            if not self._remediate_mgr:
                return {"ok": False, "error": "Remediation manager unavailable"}
            ids = params.get("check_ids") or []
            if isinstance(ids, str):
                ids = [x.strip() for x in ids.split(",") if x.strip()]
            prof = str(params.get("profile", self._twin_profile) or "auto")
            res = self._remediate_mgr.apply_remediations(ids, profile=prof)
            self._run_twin_cycle(profile=prof, auto_heal=False, record_db=True)
            return {"ok": bool(res.get("ok")), "data": res, "error": res.get("error", "")}

        if op == "hardening_rollback":
            if caller_uid != 0:
                return {"ok": False, "error": "Root privilege required for hardening_rollback"}
            if not self._remediate_mgr:
                return {"ok": False, "error": "Remediation manager unavailable"}
            target = str(params.get("target", "last") or "last").strip()
            res = self._remediate_mgr.rollback_transaction(target)
            self._run_twin_cycle(auto_heal=False, record_db=True)
            return {"ok": bool(res.get("ok")), "data": res, "error": res.get("error", "")}

        if op == "hardening_heal":
            if caller_uid != 0:
                return {"ok": False, "error": "Root privilege required for hardening_heal"}
            if not self._remediate_mgr:
                return {"ok": False, "error": "Remediation manager unavailable"}
            res = self._remediate_mgr.run_self_heal(
                check_firewall=True,
                db=self._ensure_db_active(),
                db_recover_cb=self._ensure_db_active,
                heal_audit_chain=True,
            )
            if self.db:
                try:
                    self._last_verify = self.db.verify_chain()
                except Exception:
                    pass
            self._last_heal = res
            self._run_twin_cycle(auto_heal=False, record_db=True)
            return {"ok": bool(res.get("ok")), "data": res}

        if op == "hardening_baseline":
            if caller_uid != 0:
                return {"ok": False, "error": "Root privilege required for hardening_baseline"}
            if not self._remediate_mgr:
                return {"ok": False, "error": "Remediation manager unavailable"}
            rep = self._run_twin_cycle(auto_heal=False, record_db=False)
            res = self._remediate_mgr.update_twin_baseline(rep)
            self._last_drift = {"drift_detected": False, "drift_count": 0, "regressions": 0, "events": [], "baseline_recorded_at": res.get("recorded_at", "")}
            return {"ok": True, "data": res}

        if op == "db_compact":
            if caller_uid != 0:
                return {"ok": False, "error": "Root privilege required for db_compact"}
            active_db = self._ensure_db_active()
            if not active_db:
                return {"ok": False, "error": "Forensic database is not active"}
            return {"ok": True, "data": active_db.compact()}

        if op == "db_rekey":
            if caller_uid != 0:
                return {"ok": False, "error": "Root privilege required for db_rekey"}
            active_db = self._ensure_db_active()
            if not active_db:
                return {"ok": False, "error": "Forensic database is not active (run 'sudo securepc heal' to repair)"}
            return {"ok": True, "data": active_db.rekey()}

        if op == "record_temp_rule":
            if caller_uid != 0:
                return {"ok": False, "error": "Root privilege required"}
            if not self.db:
                return {"ok": False, "error": "DB not active"}
            rec = self.db.record_temp_rule(
                str(params.get("rule_type", "allow")),
                str(params.get("target", "")),
                int(params.get("minutes", 15)),
                str(params.get("reason", "")),
            )
            return {"ok": True, "data": rec}

        return self._dispatch_v3_ops(op, params, caller_uid)

    def _append_app_log(self, ok: bool, tag: str, message: str) -> None:
        log_dir = os.path.dirname(self.unread_log_path) or "/var/log/securepc"
        try:
            os.makedirs(log_dir, mode=0o750, exist_ok=True)
            lp = os.path.join(log_dir, "securepc-app.log")
            lvl = "INFO" if ok else "ERROR"
            ts_s = time.strftime("%Y-%m-%d %H:%M:%S %Z")
            with open(lp, "a", encoding="utf-8") as af:
                af.write(f"[{ts_s}] [{lvl}] [{tag}] {(message or '').replace(chr(10), ' ').strip()}\n")
        except Exception:
            pass

    def _get_llama_mgr(self):
        if self._llama_mgr is None:
            from securepc_llama_sandbox import EmbeddedLlamaSandboxManager
            self._llama_mgr = EmbeddedLlamaSandboxManager(base_dir=self._state_root)
        return self._llama_mgr

    def _execute_llm_containment(self, verb: str, target: str, reason: str) -> dict[str, Any]:
        """Safety-gated root containment executor for LLM & operator Allow/Block overrides."""
        from securepc_input_guard import reject_cli_option_injection, sanitize_text, validate_safe_domain
        from securepc_llm_engine import LlmActionSafetyGate, PROTECTED_LINUX_SERVICES
        v = (verb or "").strip().upper()
        t = sanitize_text(target or "", max_len=256)
        clean_reason = sanitize_text(reason or "", max_len=120).replace("\n", " ").replace("\r", " ")
        if self._showcase_mode:
            return {"ok": True, "action": v, "target": t, "showcase": True}

        def _reload_fw_best_effort() -> None:
            fw_sh = os.path.join(os.path.dirname(os.path.abspath(__file__)), "enable-securepc-firewall.sh")
            if os.geteuid() == 0 and os.path.isfile(fw_sh) and self.conf_dir == "/etc/securepc":
                subprocess.run([fw_sh, "--quiet"], capture_output=True, timeout=45, check=False)

        if v == "ALLOW_TARGET":
            try:
                reject_cli_option_injection(t)
            except ValueError as exc:
                return {"ok": False, "error": str(exc)}
            fn = ""
            norm_allow = ""
            try:
                net_a = ipaddress.ip_network(t, strict=False)
                min_pfx = 48 if net_a.version == 6 else 16
                if net_a.is_unspecified or net_a.prefixlen < min_pfx:
                    return {"ok": False, "error": f"Refusing overly broad allowlist CIDR {net_a} (min /{min_pfx})."}
                fn = "allowlist-ips.txt"
                norm_allow = str(net_a)
            except ValueError:
                ok_d, dom_or_err = validate_safe_domain(t)
                if not ok_d:
                    return {"ok": False, "error": f"Cannot allowlist non-network target '{t}': {dom_or_err}"}
                fn = "allowlist-domains.txt"
                norm_allow = dom_or_err
            p = os.path.join(self.conf_dir, fn)
            os.makedirs(self.conf_dir, mode=0o755, exist_ok=True)
            ts_s = time.strftime("%Y-%m-%d %H:%M:%S")
            with open(p, "a", encoding="utf-8") as af:
                af.write(f"{norm_allow} # added={ts_s} | note={clean_reason}\n")
            _reload_fw_best_effort()
            self._append_app_log(True, "llm:override_allow", f"Allowlisted {norm_allow} ({clean_reason})")
            return {"ok": True, "action": v, "target": norm_allow}

        ok_g, err_g, act_d = LlmActionSafetyGate.validate_recommendation({"verb": v, "target": t, "reason": clean_reason})
        if not ok_g:
            self._append_app_log(False, "llm:safety_gate", err_g)
            return {"ok": False, "error": err_g}
        v = act_d.get("verb", v)
        norm_t = act_d.get("target", t)

        ts_s = time.strftime("%Y-%m-%d %H:%M:%S")
        if v == "BLOCK_IP":
            os.makedirs(self.conf_dir, mode=0o755, exist_ok=True)
            with open(os.path.join(self.conf_dir, "blocklist-ips.txt"), "a", encoding="utf-8") as af:
                af.write(f"{norm_t} # added={ts_s} | note={clean_reason}\n")
            nft_bin = shutil.which("nft")
            if nft_bin and os.geteuid() == 0:
                set_n = "dyn_blk_v6" if ":" in norm_t else "dyn_blk_v4"
                subprocess.run([nft_bin, "add", "element", "inet", "securepc", set_n, f"{{ {norm_t} }}"], capture_output=True, timeout=4)
            self._append_app_log(True, "llm:block_ip", f"Blocked public IP {norm_t}: {clean_reason}")
            return {"ok": True, "action": v, "target": norm_t}

        if v == "BLOCK_DOMAIN":
            os.makedirs(self.conf_dir, mode=0o755, exist_ok=True)
            with open(os.path.join(self.conf_dir, "blocklist-domains.txt"), "a", encoding="utf-8") as af:
                af.write(f"{norm_t} # added={ts_s} | note={clean_reason}\n")
            if os.geteuid() == 0 and self.conf_dir == "/etc/securepc":
                try:
                    import signal
                    os.kill(os.getpid(), signal.SIGHUP)
                except Exception:
                    pass
            self._append_app_log(True, "llm:block_domain", f"Blocked domain {norm_t}: {clean_reason}")
            return {"ok": True, "action": v, "target": norm_t}

        if v in ("KILL_PID", "KILL_PROCESS") and os.geteuid() == 0:
            import signal
            pid_i = int(norm_t)
            if pid_i <= 2 or pid_i == os.getpid():
                return {"ok": False, "error": f"Protected system PID {pid_i}"}
            try:
                with open(f"/proc/{pid_i}/cmdline", "rb") as pf:
                    raw_cmd = pf.read(1024)
                if not raw_cmd or not raw_cmd.strip(b"\x00"):
                    return {"ok": False, "error": f"Refusing to signal kernel thread PID {pid_i}"}
                cmd_s = raw_cmd.decode("utf-8", errors="replace").lower()
                argv0 = os.path.basename(cmd_s.split("\x00")[0])
                protected_pfx = ("systemd", "dbus", "polkitd", "networkmanager", "wpa_supplicant", "udevd", "sshd", "xrdp", "tailscaled", "wireguard", "nft", "rsyslogd", "lightdm", "gdm", "sddm", "xorg", "xwayland", "init", "securepc")
                if any(argv0.startswith(p) for p in protected_pfx) or any(s in cmd_s for s in ("securepc-monitor.py", "securepc-console.py", "securepc-tray.py", "securepc-access-engine.py")):
                    return {"ok": False, "error": f"Refusing to kill protected daemon PID {pid_i} ({argv0})"}
                os.kill(pid_i, signal.SIGTERM)
                self._append_app_log(True, "llm:kill_pid", f"Sent SIGTERM to PID {pid_i}: {clean_reason}")
                return {"ok": True, "action": v, "target": norm_t}
            except Exception as exc:
                return {"ok": False, "error": str(exc)}

        if v == "STOP_SERVICE" and os.geteuid() == 0 and shutil.which("systemctl"):
            if norm_t.startswith("-") or norm_t in PROTECTED_LINUX_SERVICES or norm_t.startswith(("systemd-", "securepc", "xrdp", "dbus", "ssh")):
                return {"ok": False, "error": f"Protected service {norm_t}"}
            cp = subprocess.run(["systemctl", "stop", "--", norm_t], capture_output=True, text=True, timeout=12)
            ok_s = cp.returncode == 0
            self._append_app_log(ok_s, "llm:stop_service", f"Stopped unit {norm_t} ({clean_reason})")
            return {"ok": ok_s, "action": v, "target": norm_t, "error": (cp.stderr or "").strip()}

        return {"ok": True, "action": v, "target": norm_t}

    def notify_kernel_tripwire_block(self, dst_ip: str, dst_port: str, proto: str, proc_name: str = "") -> None:
        """Rate-limited hook invoked by securepc-monitor.py on live [SECUREPC-BLK:TRIPWIRE] drops."""
        if self._showcase_mode:
            return
        try:
            p_num = int(dst_port or 0)
        except ValueError:
            return
        key = f"{dst_ip}:{p_num}"
        now = time.time()
        with self._lock:
            cd = getattr(self, "_tripwire_cooldown", None)
            if cd is None:
                cd = {}
                self._tripwire_cooldown = cd
            if now - cd.get(key, 0.0) < 60.0:
                return
            cd[key] = now
            if len(cd) > 512:
                cd.clear()

        def _bg() -> None:
            try:
                from securepc_comms_alerts import DEFAULT_TRIPWIRE_PORTS, evaluate_public_port_tripwire
                comms = self._get_comms_engine()
                if not comms.config.get("tripwire_enabled", True):
                    return
                tw_ports = tuple(int(x) for x in (comms.config.get("tripwire_ports") or DEFAULT_TRIPWIRE_PORTS) if str(x).isdigit())
                ev = evaluate_public_port_tripwire("OUTBOUND", dst_ip, p_num, tripwire_ports=tw_ports or DEFAULT_TRIPWIRE_PORTS)
                if ev.get("block") and ev.get("triggered"):
                    ev["reason"] = f"{ev.get('reason', '')} (proto={proto}, process={proc_name or 'kernel'})"
                    comms.trigger_emergency_tripwire_alert(ev)
            except Exception:
                pass

        threading.Thread(target=_bg, daemon=True, name="spc-tripwire-alert").start()

    def _get_llm_engine(self):
        if self._llm_engine is None:
            from securepc_llm_engine import SecurePCLlmDefenseEngine
            self._llm_engine = SecurePCLlmDefenseEngine(
                state_dir=os.path.join(self._state_root, "llm"),
                vault=self.vault,
                app_logger=self._append_app_log,
                containment_executor=self._execute_llm_containment,
            )
        return self._llm_engine

    def _generate_discord_report_bytes(self) -> Optional[tuple[str, bytes]]:
        try:
            rep = self._dispatch_v3_ops("report_export", {}, caller_uid=0)
            if rep.get("ok") and isinstance(rep.get("data"), dict):
                dp = str(rep["data"].get("docx_path") or "")
                if dp and os.path.isfile(dp):
                    with open(dp, "rb") as f:
                        return (os.path.basename(dp), f.read())
        except Exception:
            pass
        return None

    def _generate_discord_status_png(self, kind: str) -> Optional[bytes]:
        try:
            import struct
            import zlib
            # Generate a crisp offline PNG summary card (IHDR+IDAT+IEND, zero external dependencies)
            from PIL import Image, ImageDraw
            st = self._build_compact_status()
            dbc = st.get("db_counts") or {}
            im = Image.new("RGB", (760, 260), (11, 17, 27))
            dr = ImageDraw.Draw(im)
            dr.rectangle([10, 10, 750, 250], outline=(0, 224, 112), width=2)
            lines = [
                f"SECUREPC v{self.version} — {kind.upper()} SNAPSHOT",
                f"Shield State : {st.get('shield_state', 'enforcing').upper()}   |   PQC Tier : {st.get('pqc_tier', 'CNSA-2.0')}",
                f"Events Sealed: {dbc.get('total_events', 0)}   |   Public: {dbc.get('public_events', 0)}   |   LAN: {dbc.get('lan_events', 0)}",
                f"Blocked Out  : {dbc.get('blocked_outbound', 0)}   |   Blocked In: {dbc.get('blocked_inbound', 0)}   |   Non-FVEY: {dbc.get('flagged_non_us', 0)}",
                f"Throughput   : RX {st.get('rx_bps', 0)} B/s   |   TX {st.get('tx_bps', 0)} B/s",
                f"Generated UTC: {time.strftime('%Y-%m-%d %H:%M:%SZ', time.gmtime())}",
            ]
            y = 28
            for ln in lines:
                dr.text((28, y), ln, fill=(218, 225, 234))
                y += 34
            import io
            buf = io.BytesIO()
            im.save(buf, format="PNG")
            return buf.getvalue()
        except Exception:
            return None

    def _get_comms_engine(self):
        if self._comms_engine is None:
            from securepc_comms_alerts import SecurePCCommsAndDiscordEngine
            llm = self._get_llm_engine()
            self._comms_engine = SecurePCCommsAndDiscordEngine(
                state_dir=os.path.join(self._state_root, "comms"),
                vault=self.vault,
                app_logger=self._append_app_log,
                status_provider=self._build_compact_status,
                llm_chat_handler=(
                    lambda q: llm.query_llm_chat(
                        "You are SecurePC's Defensive Linux Blue-Team Assistant replying over the operator's private Discord channel. Keep answers brief, accurate, and plain English.",
                        q,
                    )
                    if llm.get_public_settings().get("activate_llm")
                    else (False, "")
                ),
                screenshot_provider=self._generate_discord_status_png,
                report_provider=self._generate_discord_report_bytes,
            )
        return self._comms_engine

    def _get_telemetry_db(self):
        if self._telemetry_db is None and self.vault is not None:
            from securepc_telemetry_db import HolisticLinuxTelemetryDB
            self._telemetry_db = HolisticLinuxTelemetryDB(
                storage_dir=os.path.join(self._state_root, "os_telemetry"),
                vault=self.vault,
            )
        return self._telemetry_db

    def _dispatch_v3_ops(self, op: str, params: dict[str, Any], caller_uid: int) -> dict[str, Any]:
        root_only_v3_ops = {
            "llm_settings_save", "llm_set_mode", "llm_sweep", "llm_decision_override",
            "gguf_cdr", "llama_install", "llama_start", "llama_stop",
            "comms_save", "comms_test_email", "comms_test_sms", "comms_test_discord",
            "telemetry_ingest", "report_export", "emergency_lockdown",
        }
        if op in root_only_v3_ops and caller_uid != 0 and not self._showcase_mode:
            return {"ok": False, "error": f"Root privilege required for '{op}' (authenticate via Polkit)"}

        if op == "wan_probe":
            from securepc_supply_chain import resolve_wan_identity_quorum
            if self._showcase_mode:
                from securepc_showcase import get_showcase_bundle
                return {"ok": True, "data": get_showcase_bundle()["wan_identity"]}
            return {"ok": True, "data": resolve_wan_identity_quorum(lists_dir=self.lists_dir, allow_network=True)}

        if op == "atlas_countries":
            from securepc_world_atlas import get_world_atlas
            return {"ok": True, "data": get_world_atlas(self.lists_dir).to_countries_wire_payload()}

        if op == "atlas_country_detail":
            from securepc_world_atlas import get_world_atlas
            iso = str(params.get("iso", "US")).strip().upper()
            return {"ok": True, "data": get_world_atlas(self.lists_dir).to_country_detail_payload(iso)}

        if op == "data_tracker":
            from securepc_transfers import build_data_tracker_snapshot
            sc_rows = None
            if self._showcase_mode:
                from securepc_showcase import get_showcase_bundle
                sc_rows = get_showcase_bundle()["tracker_rows"]
            data = build_data_tracker_snapshot(
                db=self.db,
                lists_dir=self.lists_dir,
                since_epoch=float(params.get("since_epoch") or 0.0),
                until_epoch=float(params.get("until_epoch") or 0.0),
                limit=max(20, min(int(params.get("limit") or 250), 1000)),
                showcase_rows=sc_rows,
            )
            return {"ok": True, "data": data}

        if op == "heatmaps":
            from securepc_heatmaps import compute_forensic_heatmaps
            sc_rows = None
            if self._showcase_mode:
                from securepc_showcase import get_showcase_bundle
                sc_rows = get_showcase_bundle()["tracker_rows"]
            data = compute_forensic_heatmaps(
                db=self.db,
                lists_dir=self.lists_dir,
                since_epoch=float(params.get("since_epoch") or 0.0),
                until_epoch=float(params.get("until_epoch") or 0.0),
                actor_filter=str(params.get("actor_filter") or ""),
                selected_day=str(params.get("selected_day") or ""),
                include_services=str(params.get("include_services", "1")).lower() not in ("0", "false"),
                include_processes=str(params.get("include_processes", "1")).lower() not in ("0", "false"),
                use_utc=str(params.get("use_utc", "1")).lower() not in ("0", "false"),
                showcase_rows=sc_rows,
            )
            return {"ok": True, "data": data}

        if op == "llm_workspace":
            eng = self._get_llm_engine()
            snap = eng.get_workspace_snapshot()
            rt_st = dict(self._get_llama_mgr().status())
            if self._showcase_mode:
                rt_st["installed"] = True
                rt_st["sandbox_user"] = "securepc-llm"
                rt_st["release_tag"] = rt_st.get("release_tag") or "b13267"
                rt_st["badge"] = f"✓ NON-ROOT SANDBOX (securepc-llm) · {rt_st['release_tag']}"
            snap["llama_runtime"] = rt_st
            return {"ok": True, "data": snap}

        if op == "llm_settings_save":
            return self._get_llm_engine().save_settings(params)

        if op == "llm_set_mode":
            eng = self._get_llm_engine()
            mode = str(params.get("mode", "STOPPED"))
            res = eng.set_mode(mode, sweep_trigger=lambda: self._dispatch_v3_ops("llm_sweep", {}, caller_uid))
            if mode.upper() == "RUNNING":
                return self._dispatch_v3_ops("llm_sweep", params, caller_uid)
            return res

        if op == "llm_sweep":
            eng = self._get_llm_engine()
            with self._lock:
                live_evs = list(self._recent_events)[:40]
                lan_evs = list(self._recent_lan)[:30]
            telemetry = {
                "live_events": live_evs,
                "lan_events": lan_evs,
                "listeners": collect_listening_sockets()[:25] if not self._showcase_mode else [],
            }
            res = eng.run_defensive_sweep(
                telemetry,
                target_focus=str(params.get("target") or ""),
                question=str(params.get("question") or ""),
            )
            return {"ok": True, "data": res}

        if op == "llm_decision_override":
            return self._get_llm_engine().apply_operator_override(
                str(params.get("id") or ""),
                str(params.get("action") or ""),
            )

        if op == "gguf_scan":
            from securepc_gguf_recon import scan_gguf_file
            return {"ok": True, "data": scan_gguf_file(str(params.get("path") or ""))}

        if op == "gguf_cdr":
            from securepc_gguf_recon import reconstruct_clean_gguf
            res = reconstruct_clean_gguf(str(params.get("path") or ""), str(params.get("dst_path") or ""))
            return {"ok": bool(res.get("ok")), "data": res, "error": res.get("error", "")}

        if op == "llama_status":
            return {"ok": True, "data": self._get_llama_mgr().status()}

        if op == "llama_install":
            from securepc_llama_sandbox import auto_install_official_llama_cpp
            res = auto_install_official_llama_cpp(self._get_llama_mgr().engine_dir)
            self._append_app_log(bool(res.get("ok")), "llama:install", res.get("badge") or res.get("error", ""))
            return {"ok": bool(res.get("ok")), "data": res, "error": res.get("error", "")}

        if op == "llama_start":
            cfg = self._get_llm_engine().get_public_settings()
            res = self._get_llama_mgr().start_model(
                gguf_path=str(params.get("path") or cfg.get("gguf_path") or ""),
                port=int(params.get("port") or cfg.get("gguf_port") or 11435),
                gpu_layers=int(params.get("gpu_layers") or cfg.get("gguf_gpu_layers") or 99),
                ctx_size=int(params.get("ctx_size") or cfg.get("gguf_ctx_size") or 4096),
            )
            self._append_app_log(bool(res.get("ok")), "llama:start", res.get("error") or "Started non-root llama-server")
            return res

        if op == "llama_stop":
            return self._get_llama_mgr().stop()

        if op == "comms_get":
            return {"ok": True, "data": self._get_comms_engine().get_public_snapshot()}

        if op == "comms_save":
            return self._get_comms_engine().save_settings(params)

        if op == "comms_test_email":
            return self._get_comms_engine().send_encrypted_email(
                f"[SecurePC v{self.version}] Encrypted TLS Alert Channel Verification",
                f"This is an encrypted TLS verification message from SecurePC v{self.version} (Linux).",
            )

        if op == "comms_test_sms":
            return self._get_comms_engine().send_sms_and_automated_voice_calls(
                f"SecurePC v{self.version} verification: emergency SMS and automated voice call channel active."
            )

        if op == "comms_test_discord":
            return self._get_comms_engine().send_discord_message(
                f"🛡 **SecurePC v{self.version} Private Discord Bridge Verified** — Type `help`, `status`, `connections`, `blocks`, `dashboard`, `worldmap`, or `report`."
            )

        if op == "telemetry_status":
            tdb = self._get_telemetry_db()
            if not tdb:
                return {"ok": True, "data": {"total_records": 0, "segment_count": 0, "channels": {}}}
            st = tdb.get_status()
            st["recent"] = tdb.read_recent_records(limit=int(params.get("limit") or 40), channel_filter=str(params.get("channel") or ""))
            return {"ok": True, "data": st}

        if op == "telemetry_ingest":
            tdb = self._get_telemetry_db()
            if not tdb:
                return {"ok": False, "error": "PQC Vault unavailable for OS telemetry sealing"}
            st = tdb.ingest_host_linux_logs_once()
            st["integrity"] = tdb.verify_integrity()
            return {"ok": True, "data": st}

        if op == "report_export":
            from securepc_report_gen import write_forensic_report_bundle
            from securepc_transfers import build_data_tracker_snapshot
            default_rep_dir = os.path.join(self._state_root, "reports")
            req_out = str(params.get("out_dir") or "").strip()
            if req_out:
                real_out = os.path.realpath(os.path.abspath(req_out))
                forbidden_trees = ("/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/proc", "/sys", "/dev", "/run")
                if any(real_out == ft or real_out.startswith(ft + "/") for ft in forbidden_trees) or "/." in real_out:
                    return {"ok": False, "error": f"Disallowed report output directory '{req_out}'"}
                out_dir = real_out
            else:
                out_dir = default_rep_dir
            sc_rows = None
            if self._showcase_mode:
                from securepc_showcase import get_showcase_bundle
                sc_rows = get_showcase_bundle()["tracker_rows"]
            tr = build_data_tracker_snapshot(db=self.db, lists_dir=self.lists_dir, limit=25, showcase_rows=sc_rows)
            llm = self._get_llm_engine()
            st = self._build_compact_status()
            rep_data = {
                "title": f"SecurePC v{self.version} — Linux Blue-Team Forensic & CNSA 2.0 Audit Report",
                "executive_summary": llm.director_briefing,
                "kpis": {
                    "SecurePC Version": f"v{self.version}",
                    "PQC Security Tier": st.get("pqc_tier") or "CNSA-2.0",
                    "Tracked Metered Flows": tr.get("count", 0),
                    "Outbound Blocks": st.get("unread_outbound_blocks", 0),
                    "OS Telemetry Records (AES-256-GCM)": (self._get_telemetry_db().get_status().get("total_records", 0) if self._get_telemetry_db() else 0),
                },
                "top_flows": tr.get("rows", []),
                "llm_decisions": llm.decisions[:15],
            }
            shots = []
            shot_png = self._generate_discord_status_png("dashboard")
            if shot_png:
                shots.append(("SecurePC Live Posture Snapshot", shot_png))
            try:
                res = write_forensic_report_bundle(out_dir, rep_data, screenshots=shots)
            except OSError:
                # Under systemd ProtectHome=read-only, fall back to /var/lib/securepc/reports (0750 root:securepc)
                out_dir = default_rep_dir
                res = write_forensic_report_bundle(out_dir, rep_data, screenshots=shots)
            try:
                gid_spc = grp.getgrnam("securepc").gr_gid
                os.chmod(out_dir, 0o750)
                if os.geteuid() == 0:
                    os.chown(out_dir, 0, gid_spc)
                for kp in ("docx_path", "html_path"):
                    rp = str(res.get(kp) or "")
                    if rp and os.path.isfile(rp) and not os.path.islink(rp):
                        os.chmod(rp, 0o640)
                        if os.geteuid() == 0:
                            os.chown(rp, 0, gid_spc)
            except Exception:
                pass
            return {"ok": True, "data": res}

        if op == "emergency_lockdown":
            # Only synchronize daemon lockdown state when explicitly invoked by root securepc-admin-helper after kernel enforcement succeeds
            if str(params.get("kernel_verified", "")) != "1" and not self._showcase_mode:
                return {"ok": False, "error": "Emergency lockdown must be applied via kernel firewall helper (emergency-lockdown)"}
            enable = str(params.get("enable", "")).lower() in ("1", "true", "yes")
            self._emergency_lockdown = enable
            self._append_app_log(True, "firewall:lockdown", f"Emergency traffic lockdown set to {enable}")
            return {"ok": True, "data": {"emergency_lockdown": self._emergency_lockdown}}

        return {"ok": False, "error": f"Unknown IPC op: {op}"}
