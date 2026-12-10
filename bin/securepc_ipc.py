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

import collections
import grp
import ipaddress
import json
import os
import queue
import re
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
        version: str = "2.2.0",
        status_callback: Optional[Callable[[], dict[str, Any]]] = None,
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
        self._remediate_mgr = HardeningRemediationManager(vault=vault) if vault else None
        self._enable_twin_loop: bool = os.geteuid() == 0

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

        threading.Thread(target=self._accept_loop, daemon=True, name="spc-ipc-accept").start()
        threading.Thread(target=self._rate_sampler_loop, daemon=True, name="spc-rate-sampler").start()
        if self._enable_twin_loop:
            threading.Thread(target=self._system_twin_loop, daemon=True, name="spc-system-twin").start()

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
        pqc_st = self.vault.get_status() if self.vault else {}
        twin = probe_platform_twin()
        heal_res = self._last_heal
        if auto_heal and self._remediate_mgr and os.geteuid() == 0:
            try:
                heal_res = self._remediate_mgr.run_self_heal(twin=twin, check_firewall=True)
            except Exception as exc:
                heal_res = {"ok": False, "healed_count": 0, "actions": [], "error": str(exc)}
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
        # Delay slightly after startup so firewall & sockets finish initializing first
        for _ in range(5):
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

    def _count_unread_alerts(self) -> tuple[int, int, int]:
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

        return {
            "version": self.version,
            "shield_state": shield,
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
            **extra,
        }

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
            while b"\n" not in data and len(data) < 65536:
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
            return {"ok": True, "data": st}

        if op == "live":
            with self._lock:
                events = list(self._recent_events)[: int(params.get("limit", 120))]
                rates = list(self._rate_history)
            return {
                "ok": True,
                "data": {
                    "status": self._build_compact_status(),
                    "events": events,
                    "rates": rates,
                },
            }

        if op == "lan":
            with self._lock:
                peers = sorted(self._lan_peers.values(), key=lambda x: x.get("last_seen", ""), reverse=True)
                recent_lan = list(self._recent_lan)[: int(params.get("limit", 120))]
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
            res = self.db.query_events(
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
                sha256=str(params.get("sha256", "")),
                search=str(params.get("search", "")),
                since_epoch=float(params["since_epoch"]) if params.get("since_epoch") else None,
                until_epoch=float(params["until_epoch"]) if params.get("until_epoch") else None,
                limit=int(params.get("limit", 200)),
                offset=int(params.get("offset", 0)),
            )
            return {"ok": True, "data": res}

        if op == "export_csv":
            if not self.db:
                return {"ok": False, "error": "Forensic database is not active"}
            q = self.db.query_events(
                scope=str(params.get("scope", "")),
                verdict=str(params.get("verdict", "")),
                country=str(params.get("country", "")),
                search=str(params.get("search", "")),
                limit=int(params.get("limit", 2000)),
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
            report = investigate_process(pid=pid, db=self.db, fallback_binary=binary)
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

        if op == "policy_files":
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

            return {
                "ok": True,
                "data": {
                    "allowlist_ips": _read_lines("allowlist-ips.txt"),
                    "blocklist_ips": _read_lines("blocklist-ips.txt"),
                    "blocklist_domains": _read_lines("blocklist-domains.txt"),
                    "temp_rules": self.db.list_active_temp_rules() if self.db else [],
                },
            }

        if op == "db_verify":
            if not self.db:
                return {"ok": False, "error": "Forensic database is not active"}
            res = self.db.verify_chain()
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
            res = self._remediate_mgr.run_self_heal(check_firewall=True)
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

        if op == "db_rekey":
            if caller_uid != 0:
                return {"ok": False, "error": "Root privilege required for db_rekey"}
            if not self.db:
                return {"ok": False, "error": "Forensic database is not active"}
            return {"ok": True, "data": self.db.rekey()}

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

        return {"ok": False, "error": f"Unknown IPC op: {op}"}
