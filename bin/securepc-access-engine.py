#!/usr/bin/env python3
"""
SecurePC — Isolated Multi-Engine Access Analytics & Privilege Topology Sidecar
==============================================================================
Runs as a low-priority, zero-network sidecar (`securepc-access-engine.service`:
Nice=15, CPUQuota=15%, MemoryMax=128M, RestrictAddressFamilies=AF_UNIX AF_NETLINK)
so packet inspection (`securepc-monitor.py`) and GPU/LLM workloads experience zero
CPU, memory, or network contention.

Architecture — 5 Decoupled Micro-Engines:
  0. IncrementalIngestEngine  : One-time 90d backfill + byte-offset delta tailing of
                                /var/log/auth.log*, /var/log/xrdp-sesman.log*, and wtmp.
                                Does 0 work when file mtime/size are unchanged.
  1. LiveSessionProbeEngine   : Lightweight local probe (ss AF_NETLINK + wtmp/who + /proc)
                                identifying currently open SSH, XRDP, TTY & su sessions.
  2. TopologyFlowGraphEngine  : Computes the 4-tier directed graph:
                                [Source IPs & BMC Console] -> [Entry Vectors] ->
                                [Logged-In Accounts] -> [Privilege Escalations (su/sudo)]
  3. TimelineActivityEngine   : Computes Hourly (<=48h) or Daily (>48h) stacked time-series
                                buckets from indexed SQLite rollups in < 2 ms.
  4. AttributionMatrixEngine  : Computes Source IP attribution, Account privilege breakdowns,
                                Per-IP Master Summary rows, and paginated Chronological Ledger.
"""
from __future__ import annotations

import collections
import datetime as dt
import glob
import grp
import gzip
import hashlib
import ipaddress
import json
import os
import pwd
import re
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from typing import Any, Optional

DEFAULT_DB_PATH = "/var/lib/securepc/access_analytics.db"
DEFAULT_SOCK_PATH = "/run/securepc/access.sock"
HOST_LABELS_PATH = "/etc/securepc/host-labels.json"
AUTH_LOG_GLOB = "/var/log/auth.log*"
XRDP_LOG_GLOB = "/var/log/xrdp-sesman.log*"
RETENTION_SECONDS = 95 * 86400  # 95 days


def _norm_ip(raw_ip: str) -> str:
    s = (raw_ip or "").strip().strip("[]")
    if s.lower().startswith("::ffff:"):
        s = s[7:]
    if "%" in s:
        s = s.split("%", 1)[0]
    if not s or s in ("UNKNOWN", "-", "AF_UNIX", ":0", ":10", "tty1", "tty7"):
        return ""
    try:
        ip_o = ipaddress.ip_address(s)
        if ip_o.is_loopback:
            return "127.0.0.1"
        return str(ip_o)
    except ValueError:
        return ""


def _parse_iso_to_epoch(ts_str: str) -> tuple[float, str]:
    s = ts_str.strip().strip("[]")
    # Handle xrdp-sesman `[2026-11-18T14:09:19.871-0500]` or auth.log `2026-12-07T17:03:53.614615-05:00`
    try:
        d_obj = dt.datetime.fromisoformat(s)
        ep = d_obj.timestamp()
        local_dt = d_obj.astimezone()
        return ep, local_dt.strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        pass
    # Fallback for `-0500` without colon in older Python formats
    m = re.match(r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:\.\d+)?([+-]\d{2}):?(\d{2})$", s)
    if m:
        iso_fixed = f"{m.group(1)}T{m.group(2)}{m.group(3)}:{m.group(4)}"
        try:
            d_obj = dt.datetime.fromisoformat(iso_fixed)
            return d_obj.timestamp(), d_obj.astimezone().strftime("%Y-%m-%d %H:%M:%S")
        except Exception:
            pass
    return 0.0, ""


class LocalHostResolver:
    """100% offline hostname/role resolver (0 DNS packets ever sent)."""

    def __init__(self) -> None:
        self._uid_cache: dict[str, int] = {}
        self._local_ips: set[str] = {"127.0.0.1"}
        self._host_map: dict[str, str] = {}
        self._last_refresh = 0.0
        self.hostname = socket.gethostname()

    def refresh_if_needed(self) -> None:
        now = time.time()
        if now - self._last_refresh < 60.0:
            return
        self._last_refresh = now

        local_ips = {"127.0.0.1"}
        try:
            pr = subprocess.run(["ip", "-o", "addr", "show"], capture_output=True, text=True, timeout=1.5)
            for ln in pr.stdout.splitlines():
                parts = ln.split()
                if len(parts) >= 4 and parts[2] in ("inet", "inet6"):
                    ip_s = _norm_ip(parts[3].split("/", 1)[0])
                    if ip_s:
                        local_ips.add(ip_s)
        except Exception:
            pass
        self._local_ips = local_ips

        hmap: dict[str, str] = {}
        if os.path.isfile("/etc/hosts"):
            try:
                with open("/etc/hosts", "r", encoding="utf-8", errors="replace") as f:
                    for ln in f:
                        s = ln.split("#", 1)[0].strip()
                        if not s:
                            continue
                        cols = s.split()
                        ip_s = _norm_ip(cols[0])
                        if ip_s and len(cols) >= 2 and ip_s != "127.0.0.1":
                            hmap[ip_s] = cols[1]
            except Exception:
                pass

        if os.path.isfile(HOST_LABELS_PATH):
            try:
                with open(HOST_LABELS_PATH, "r", encoding="utf-8", errors="replace") as f:
                    custom = json.load(f)
                if isinstance(custom, dict):
                    for k, v in custom.items():
                        hmap[str(k).strip()] = str(v).strip()
            except Exception:
                pass
        self._host_map = hmap

    def get_uid(self, username: str) -> int:
        u = (username or "").strip()
        if not u:
            return -1
        if u in self._uid_cache:
            return self._uid_cache[u]
        try:
            uid = int(pwd.getpwnam(u).pw_uid)
        except KeyError:
            uid = -1
        self._uid_cache[u] = uid
        return uid

    def describe_source(self, src_ip: str) -> tuple[str, str]:
        """Return (display_label, category_label) for a normalized src_ip."""
        self.refresh_if_needed()
        if src_ip == "LOCAL_CONSOLE":
            return "Physical / BMC KVM", "Local TTY & Greeter (:0)"
        if src_ip in self._local_ips or src_ip == "127.0.0.1":
            return f"Self ({self.hostname})", "Localhost / Self Interface"
        custom = self._host_map.get(src_ip, "")
        try:
            ip_o = ipaddress.ip_address(src_ip)
            if ip_o.is_private:
                return (custom or "LAN Workstation"), "Authenticated LAN Host"
        except ValueError:
            pass
        return (custom or "External Host"), "Remote Public Source"


# ---------------------------------------------------------------------------
# ENGINE 0: Incremental Log & Journal Ingest Engine (Byte-Offset Delta Tailing)
# ---------------------------------------------------------------------------
class IncrementalIngestEngine:
    RE_AUTH_LINE = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}T\S+)\s+\S+\s+(?P<prog>[A-Za-z0-9_.-]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$")
    RE_XRDP_LINE = re.compile(r"^\[(?P<ts>\d{4}-\d{2}-\d{2}T[^\]]+)\]\s+\[(?P<lvl>[A-Z ]+)\]\s+(?P<msg>.*)$")

    RE_SSH_ACCEPT = re.compile(r"^Accepted\s+(?P<meth>\S+)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)")
    RE_SSH_FAIL = re.compile(r"^Failed\s+(?P<meth>\S+)\s+for\s+(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)")
    RE_SSH_INV = re.compile(r"^Invalid user\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)")
    RE_SSH_PREAUTH = re.compile(r"^Connection (?:reset|closed) by (?:authenticating user (?P<u1>\S+)\s+)?(?P<ip>\S+)\s+port\s+(?P<port>\d+)\s+\[preauth\]")

    RE_XRDP_REQ = re.compile(r"Received system login request from xrdp for user:\s*(?P<user>\S+)\s+IP:\s*(?P<ip>\S+)")
    RE_XRDP_STATUS = re.compile(r"Received sys login status for\s+(?P<user>\S+)\s*:\s*(?P<st>.+)$")
    RE_XRDP_PAM_FAIL = re.compile(r"pam_unix\(xrdp-sesman:auth\): authentication failure;.*rhost=(?P<ip>\S*)(?:\s+user=(?P<user>\S+))?")

    RE_SU_OK = re.compile(r"^\(to (?P<target>[^)]+)\)\s+(?P<from>\S+)\s+on\s+(?P<tty>\S+)")
    RE_SU_PAM_OK = re.compile(r"pam_unix\(su(?:-l)?:session\): session opened for user (?P<target>[A-Za-z0-9_.-]+)\(uid=\d+\) by (?P<from>[A-Za-z0-9_.-]*)\(uid=(?P<fuid>\d+)\)")
    RE_SU_FAIL = re.compile(r"^FAILED SU \(to (?P<target>[^)]+)\)\s+(?P<from>\S+)\s+on\s+(?P<tty>\S+)")

    RE_SUDO_CMD = re.compile(r"^\s*(?P<from>[A-Za-z0-9_.-]+)\s*:\s*(?:TTY=(?P<tty>[^;]+?)\s*;\s*)?PWD=[^;]+;\s*USER=(?P<target>[^;]+?)\s*;\s*COMMAND=(?P<cmd>.+)$")
    RE_SUDO_NEED_PW = re.compile(r"^\s*(?P<from>[A-Za-z0-9_.-]+)\s*:\s*a password is required\s*;\s*TTY=(?P<tty>[^;]+?)\s*;")
    RE_SUDO_AUTH_FAIL = re.compile(r"pam_unix\(sudo:auth\): authentication failure;.*?(?:ruser=(?P<ruser>\S+))?\s*rhost=\S*\s*(?:user=(?P<user>\S+))?")

    RE_TTY_LOGIN = re.compile(r"pam_unix\(login:session\): session opened for user (?P<user>[A-Za-z0-9_.-]+)\(uid=\d+\)")
    RE_TTY_LOGIN2 = re.compile(r"^LOGIN ON (?P<tty>\S+) BY (?P<user>\S+)")
    RE_LIGHTDM_OPEN = re.compile(r"pam_unix\(lightdm(?:-greeter)?:session\): session opened for user (?P<user>[A-Za-z0-9_.-]+)\(uid=\d+\)")

    def __init__(self, db_path: str, resolver: LocalHostResolver) -> None:
        self.db_path = db_path
        self.resolver = resolver
        self._lock = threading.Lock()
        self.generation_id = 1
        self.last_ingest_ms = 0.0
        self._pending_xrdp: dict[str, tuple[float, str]] = {}  # user -> (ep, ip)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA temp_store=MEMORY;")
        return conn

    def _init_db(self) -> None:
        os.makedirs(os.path.dirname(self.db_path), mode=0o755, exist_ok=True)
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS access_events (
                    event_hash TEXT PRIMARY KEY,
                    ts_epoch REAL NOT NULL,
                    ts_iso TEXT NOT NULL,
                    day_key TEXT NOT NULL,
                    hour_key TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    vector TEXT NOT NULL,
                    status TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    from_user TEXT NOT NULL,
                    target_user TEXT NOT NULL,
                    target_uid INTEGER NOT NULL,
                    tty_or_port TEXT NOT NULL,
                    detail TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_acc_ts ON access_events(ts_epoch DESC);
                CREATE INDEX IF NOT EXISTS idx_acc_day ON access_events(day_key);
                CREATE INDEX IF NOT EXISTS idx_acc_ip ON access_events(src_ip);
                CREATE INDEX IF NOT EXISTS idx_acc_user ON access_events(target_user);
                CREATE INDEX IF NOT EXISTS idx_acc_vec ON access_events(vector);

                CREATE TABLE IF NOT EXISTS ingest_cursors (
                    source_key TEXT PRIMARY KEY,
                    inode INTEGER NOT NULL,
                    byte_offset INTEGER NOT NULL,
                    mtime_ns INTEGER NOT NULL
                );
                """
            )
        try:
            gid = grp.getgrnam("securepc").gr_gid
            for suffix in ("", "-wal", "-shm"):
                p = self.db_path + suffix
                if os.path.exists(p):
                    os.chown(p, 0, gid)
                    os.chmod(p, 0o640)
        except Exception:
            pass

    @staticmethod
    def _make_hash(ep: float, kind: str, vector: str, status: str, src_ip: str, from_u: str, to_u: str, detail_key: str) -> str:
        # 2-second bucket deduplicates paired PAM + daemon log lines cleanly
        bkt = int(ep // 2)
        raw = f"{bkt}|{kind}|{vector}|{status}|{src_ip}|{from_u}|{to_u}|{detail_key}"
        return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:28]

    def _build_record(
        self,
        ep: float,
        ts_iso: str,
        kind: str,
        vector: str,
        status: str,
        src_ip: str,
        from_user: str,
        target_user: str,
        tty_or_port: str,
        detail: str,
        dedup_tag: str = "",
    ) -> tuple:
        day_k = ts_iso[:10]
        hour_k = ts_iso[:13] + ":00"
        uid = self.resolver.get_uid(target_user)
        eh = self._make_hash(ep, kind, vector, status, src_ip, from_user, target_user, dedup_tag or tty_or_port)
        return (
            eh,
            ep,
            ts_iso,
            day_k,
            hour_k,
            kind,
            vector,
            status,
            src_ip,
            from_user,
            target_user,
            uid,
            tty_or_port,
            detail[:220],
        )

    def _parse_auth_line(self, line: str) -> Optional[tuple]:
        m = self.RE_AUTH_LINE.match(line)
        if not m:
            return None
        prog = m.group("prog")
        if prog in ("CRON", "cron", "systemd-logind", "(systemd)", "systemd", "polkitd"):
            return None
        msg = m.group("msg").strip()
        if "gkr-pam" in msg or "keyring" in msg or "session closed" in msg:
            return None

        ep, ts_iso = _parse_iso_to_epoch(m.group("ts"))
        if ep <= 0:
            return None

        # 1. OpenSSH (`sshd` or `sshd-session`)
        if prog.startswith("sshd"):
            ma = self.RE_SSH_ACCEPT.match(msg)
            if ma:
                ip = _norm_ip(ma.group("ip")) or "127.0.0.1"
                usr = ma.group("user")
                prt = ma.group("port")
                return self._build_record(ep, ts_iso, "LOGIN", "SSH", "SUCCESS", ip, "", usr, f"tcp:{prt}", f"SSH {ma.group('meth')} accepted from {ip}:{prt}", prt)
            mf = self.RE_SSH_FAIL.match(msg)
            if mf:
                ip = _norm_ip(mf.group("ip")) or "127.0.0.1"
                usr = mf.group("user")
                prt = mf.group("port")
                return self._build_record(ep, ts_iso, "AUTH_FAIL", "SSH", "FAILED", ip, "", usr, f"tcp:{prt}", f"SSH failed {mf.group('meth')} for {usr} from {ip}:{prt}", prt)
            mi = self.RE_SSH_INV.match(msg)
            if mi:
                ip = _norm_ip(mi.group("ip")) or "127.0.0.1"
                usr = mi.group("user")
                prt = mi.group("port")
                return self._build_record(ep, ts_iso, "AUTH_FAIL", "SSH", "FAILED", ip, "", usr, f"tcp:{prt}", f"SSH invalid user '{usr}' from {ip}:{prt}", prt)
            mp = self.RE_SSH_PREAUTH.match(msg)
            if mp:
                raw_ip = mp.group("ip")
                ip = _norm_ip(raw_ip) or "127.0.0.1"
                usr = mp.group("u1") or "preauth"
                prt = mp.group("port")
                return self._build_record(ep, ts_iso, "PREAUTH", "SSH", "RESET", ip, "", usr, f"tcp:{prt}", f"SSH pre-auth connection reset ({raw_ip}:{prt})", prt)
            return None

        # 2. XRDP (`xrdp-sesman` / `xrdp-sesexec` in auth.log)
        if prog.startswith("xrdp"):
            mxr = self.RE_XRDP_REQ.search(msg)
            if mxr:
                ip = _norm_ip(mxr.group("ip")) or "LOCAL_CONSOLE"
                self._pending_xrdp[mxr.group("user")] = (ep, ip)
                return None
            mxs = self.RE_XRDP_STATUS.search(msg)
            if mxs:
                usr = mxs.group("user")
                st_txt = mxs.group("st").strip().lower()
                pend = self._pending_xrdp.get(usr)
                ip = pend[1] if (pend and abs(ep - pend[0]) <= 15.0) else "LOCAL_CONSOLE"
                if "logged in" in st_txt:
                    return self._build_record(ep, ts_iso, "LOGIN", "XRDP", "SUCCESS", ip, "", usr, "tcp:3389", f"XRDP desktop session authenticated from {ip}", "xrdp-ok")
                return self._build_record(ep, ts_iso, "AUTH_FAIL", "XRDP", "FAILED", ip, "", usr, "tcp:3389", f"XRDP login failed ({st_txt}) from {ip}", "xrdp-fail")
            mpf = self.RE_XRDP_PAM_FAIL.search(msg)
            if mpf:
                ip = _norm_ip(mpf.group("ip") or "") or "LOCAL_CONSOLE"
                usr = (mpf.group("user") or "unknown").strip()
                return self._build_record(ep, ts_iso, "AUTH_FAIL", "XRDP", "FAILED", ip, "", usr, "tcp:3389", f"XRDP PAM authentication failure (user={usr}) from {ip}", "xrdp-pam")
            return None

        # 3. `su` lateral / privilege switch
        if prog == "su":
            msf = self.RE_SU_FAIL.match(msg)
            if msf:
                fu, tu, tty = msf.group("from"), msf.group("target").strip(), msf.group("tty")
                return self._build_record(ep, ts_iso, "AUTH_FAIL", "SU", "FAILED", "LOCAL_CONSOLE", fu, tu, tty, f"Failed su from {fu} to {tu} on {tty}", f"{fu}->{tu}:{tty}")
            mso = self.RE_SU_OK.match(msg)
            if mso:
                fu, tu, tty = mso.group("from"), mso.group("target").strip(), mso.group("tty")
                return self._build_record(ep, ts_iso, "ESCALATION", "SU", "SUCCESS", "LOCAL_CONSOLE", fu, tu, tty, f"su session: {fu} → {tu} on {tty}", f"su:{fu}->{tu}")
            msp = self.RE_SU_PAM_OK.search(msg)
            if msp:
                tu = msp.group("target").strip()
                fu = msp.group("from").strip() or ("root" if msp.group("fuid") == "0" else "local")
                return self._build_record(ep, ts_iso, "ESCALATION", "SU", "SUCCESS", "LOCAL_CONSOLE", fu, tu, "pts", f"su session: {fu} → {tu}", f"su:{fu}->{tu}")
            return None

        # 4. `sudo` privilege escalation
        if prog == "sudo":
            if self.RE_SUDO_NEED_PW.match(msg):
                # Non-interactive sudo -n check (not a password typo or execution)
                return None
            msd = self.RE_SUDO_CMD.match(msg)
            if msd:
                fu = msd.group("from").strip()
                tu = msd.group("target").strip()
                tty = (msd.group("tty") or "pts").strip()
                cmd_short = msd.group("cmd").strip()
                if len(cmd_short) > 110:
                    cmd_short = cmd_short[:107] + "…"
                return self._build_record(ep, ts_iso, "ESCALATION", "SUDO", "SUCCESS", "LOCAL_CONSOLE", fu, tu, tty, f"sudo {fu} → {tu}: {cmd_short}", f"sudo:{fu}->{tu}:{cmd_short[:36]}")
            maf = self.RE_SUDO_AUTH_FAIL.search(msg)
            if maf:
                fu = (maf.group("ruser") or maf.group("user") or "unknown").strip()
                return self._build_record(ep, ts_iso, "AUTH_FAIL", "SUDO", "FAILED", "LOCAL_CONSOLE", fu, "root", "pts", f"sudo password authentication failure by {fu}", f"sudofail:{fu}")
            return None

        # 5. Physical Console / BMC KVM (`login` & `lightdm`)
        if prog == "login":
            ml2 = self.RE_TTY_LOGIN2.match(msg)
            if ml2:
                usr, tty = ml2.group("user"), ml2.group("tty")
                return self._build_record(ep, ts_iso, "LOGIN", "CONSOLE", "SUCCESS", "LOCAL_CONSOLE", "", usr, tty, f"Physical / BMC console login on {tty} by {usr}", f"tty:{usr}")
            ml1 = self.RE_TTY_LOGIN.search(msg)
            if ml1:
                usr = ml1.group("user")
                return self._build_record(ep, ts_iso, "LOGIN", "CONSOLE", "SUCCESS", "LOCAL_CONSOLE", "", usr, "tty1", f"Physical / BMC console login by {usr}", f"tty:{usr}")
            return None

        if prog == "lightdm":
            mld = self.RE_LIGHTDM_OPEN.search(msg)
            if mld:
                usr = mld.group("user")
                # Collapse back-to-back greeter pam lines within 4s via 4s dedup tag
                b4 = int(ep // 4)
                rec = self._build_record(ep, ts_iso, "LOGIN", "CONSOLE", "SUCCESS", "LOCAL_CONSOLE", "", usr, ":0", f"Local X11 / BMC display session (:0) opened for {usr}", f"ldm:{usr}:{b4}")
                return rec
        return None

    def _parse_xrdp_file_line(self, line: str) -> Optional[tuple]:
        m = self.RE_XRDP_LINE.match(line)
        if not m:
            return None
        ep, ts_iso = _parse_iso_to_epoch(m.group("ts"))
        if ep <= 0:
            return None
        msg = m.group("msg").strip()
        mxr = self.RE_XRDP_REQ.search(msg)
        if mxr:
            ip = _norm_ip(mxr.group("ip")) or "LOCAL_CONSOLE"
            self._pending_xrdp[mxr.group("user")] = (ep, ip)
            return None
        mxs = self.RE_XRDP_STATUS.search(msg)
        if mxs:
            usr = mxs.group("user")
            st_txt = mxs.group("st").strip().lower()
            pend = self._pending_xrdp.get(usr)
            ip = pend[1] if (pend and abs(ep - pend[0]) <= 15.0) else "LOCAL_CONSOLE"
            if "logged in" in st_txt:
                return self._build_record(ep, ts_iso, "LOGIN", "XRDP", "SUCCESS", ip, "", usr, "tcp:3389", f"XRDP desktop session authenticated from {ip}", "xrdp-ok")
            return self._build_record(ep, ts_iso, "AUTH_FAIL", "XRDP", "FAILED", ip, "", usr, "tcp:3389", f"XRDP login failed ({st_txt}) from {ip}", "xrdp-fail")
        return None

    def run_incremental_sync(self) -> int:
        """Scan only new or rotated bytes across auth.log* and xrdp-sesman.log*."""
        t0 = time.perf_counter()
        inserted = 0
        cutoff_ep = time.time() - RETENTION_SECONDS

        with self._lock, self._connect() as conn:
            cursors = {
                row["source_key"]: (int(row["inode"]), int(row["byte_offset"]), int(row["mtime_ns"]))
                for row in conn.execute("SELECT source_key, inode, byte_offset, mtime_ns FROM ingest_cursors")
            }

            log_candidates: list[tuple[str, bool]] = []  # SECUREPC_FULL_AUDIT_PATCH_V13
            a_glob = getattr(self, "auth_log_glob", AUTH_LOG_GLOB)
            x_glob = getattr(self, "xrdp_log_glob", XRDP_LOG_GLOB)
            auth_globs = [a_glob] if a_glob else []
            # Cross-distro RHEL/Rocky/Alma/Fedora/SLES /var/log/secure* support when using default AUTH_LOG_GLOB
            if a_glob == AUTH_LOG_GLOB:
                auth_globs.append("/var/log/secure*")
            for ag in auth_globs:
                for p in sorted(glob.glob(ag), reverse=True):
                    log_candidates.append((p, False))
            if x_glob:
                for p in sorted(glob.glob(x_glob), reverse=True):
                    log_candidates.append((p, True))

            batch: list[tuple] = []
            updated_cursors: list[tuple[str, int, int, int]] = []

            for path, is_xrdp in log_candidates:
                if not os.path.isfile(path):
                    continue
                try:
                    st = os.stat(path)
                except OSError:
                    continue
                inode = int(st.st_ino)
                size = int(st.st_size)
                mtime_ns = int(st.st_mtime_ns)
                is_gz = path.endswith(".gz")
                s_key = f"inode:{inode}" if is_gz else path

                prev = cursors.get(s_key)
                if prev is not None:
                    p_ino, p_off, p_mt = prev
                    if is_gz and p_ino == inode and p_off > 0:
                        continue
                    if not is_gz and p_ino == inode and p_mt == mtime_ns and p_off == size:
                        continue
                    start_off = p_off if (not is_gz and p_ino == inode and size >= p_off) else 0
                else:
                    start_off = 0

                try:
                    if is_gz:
                        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as gf:
                            for ln in gf:
                                rec = self._parse_xrdp_file_line(ln) if is_xrdp else self._parse_auth_line(ln)
                                if rec and rec[1] >= cutoff_ep:
                                    batch.append(rec)
                        updated_cursors.append((s_key, inode, size, mtime_ns))
                    else:
                        with open(path, "rb") as bf:
                            bf.seek(start_off)
                            raw_bytes = bf.read()
                            end_off = bf.tell()
                        for ln in raw_bytes.decode("utf-8", errors="replace").splitlines():
                            rec = self._parse_xrdp_file_line(ln) if is_xrdp else self._parse_auth_line(ln)
                            if rec and rec[1] >= cutoff_ep:
                                batch.append(rec)
                        updated_cursors.append((s_key, inode, end_off, mtime_ns))
                except Exception:
                    continue

            # Cross-distro incremental journald cursor sync (covers Fedora/Arch/openSUSE/Debian 12+ without rsyslog)
            has_flat_auth = any(not is_x for _, is_x in log_candidates)
            need_jctl = getattr(self, "enable_journal_backfill", True) and (
                ("journal_backfill_v1" not in cursors) or (not has_flat_auth)
            )
            if need_jctl and shutil.which("journalctl"):
                try:
                    j_cur_rows = conn.execute(
                        "SELECT source_key FROM ingest_cursors WHERE source_key LIKE 'jcur:%' LIMIT 1"
                    ).fetchall()
                    prev_jcur = str(j_cur_rows[0]["source_key"])[5:] if j_cur_rows else ""
                    j_cmd = ["journalctl", "--no-pager", "-o", "short-iso", "--show-cursor"]
                    if prev_jcur:
                        j_cmd.extend(["--after-cursor", prev_jcur])
                    else:
                        j_cmd.extend(["--since", "90 days ago"])
                    for _idx_c, _comm in enumerate(("sshd", "sshd-session", "xrdp-sesman", "xrdp-sesexec", "su", "sudo", "login", "lightdm", "gdm-password", "sddm-helper")):
                        if _idx_c > 0:
                            j_cmd.append("+")
                        j_cmd.append(f"_COMM={_comm}")
                    pr = subprocess.run(j_cmd, capture_output=True, text=True, timeout=8.0)
                    new_jcur = ""
                    for ln in pr.stdout.splitlines():
                        if ln.startswith("-- cursor: "):
                            new_jcur = ln[len("-- cursor: "):].strip()
                            continue
                        rec = self._parse_auth_line(ln)
                        if rec and rec[1] >= cutoff_ep:
                            batch.append(rec)
                    if new_jcur:
                        conn.execute("DELETE FROM ingest_cursors WHERE source_key LIKE 'jcur:%'")
                        updated_cursors.append((f"jcur:{new_jcur}", 1, 1, int(time.time_ns())))
                    updated_cursors.append(("journal_backfill_v1", 1, 1, int(time.time_ns())))
                except Exception:
                    pass

            if batch:
                before_chg = conn.total_changes
                conn.executemany(
                    """
                    INSERT OR IGNORE INTO access_events (
                        event_hash, ts_epoch, ts_iso, day_key, hour_key,
                        kind, vector, status, src_ip, from_user,
                        target_user, target_uid, tty_or_port, detail
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    batch,
                )
                inserted = conn.total_changes - before_chg

            if updated_cursors:
                conn.executemany(
                    """
                    INSERT OR REPLACE INTO ingest_cursors (source_key, inode, byte_offset, mtime_ns)
                    VALUES (?, ?, ?, ?)
                    """,
                    updated_cursors,
                )

            # Periodic retention trim
            if inserted > 0:
                conn.execute("DELETE FROM access_events WHERE ts_epoch < ?", (cutoff_ep,))
                self.generation_id += 1

        self.last_ingest_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return inserted


# ---------------------------------------------------------------------------
# ENGINE 1: Live Active Session Probe Engine (AF_NETLINK ss + wtmp/utmp)
# ---------------------------------------------------------------------------
class LiveSessionProbeEngine:
    def __init__(self, resolver: LocalHostResolver) -> None:
        self.resolver = resolver
        self._cache: tuple[float, list[dict[str, Any]]] = (0.0, [])
        self.last_ms = 0.0

    def get_active_sessions(self) -> list[dict[str, Any]]:
        now = time.time()
        if (now - self._cache[0]) < 2.5:
            return self._cache[1]
        t0 = time.perf_counter()
        sessions: list[dict[str, Any]] = []
        seen_keys: set[str] = set()

        # 1. Live established TCP/22 (SSH) and TCP/3389 (XRDP) sockets
        try:
            pr = subprocess.run(["ss", "-tnp", "state", "established"], capture_output=True, text=True, timeout=1.2)
            for ln in pr.stdout.splitlines()[1:]:
                cols = ln.split()
                if len(cols) < 4:
                    continue
                loc, rem = cols[2], cols[3]
                if ":" not in loc or ":" not in rem:
                    continue
                l_ip_raw, l_prt = loc.rsplit(":", 1)
                r_ip_raw, r_prt = rem.rsplit(":", 1)
                if l_prt not in ("22", "3389"):
                    continue
                src_ip = _norm_ip(r_ip_raw) or "127.0.0.1"
                vec = "SSH" if l_prt == "22" else "XRDP"
                k = f"{vec}|{src_ip}|{r_prt}"
                if k in seen_keys:
                    continue
                seen_keys.add(k)
                sessions.append({
                    "vector": vec,
                    "src_ip": src_ip,
                    "user": "active",
                    "tty_or_port": f"tcp:{l_prt}←{r_prt}",
                    "started": "LIVE SOCKET",
                })
        except Exception:
            pass

        # 2. Live logged-in OS accounts from `last -Fn 25` ("still logged in")
        try:
            pr_l = subprocess.run(["last", "-Fn", "25"], capture_output=True, text=True, timeout=1.2)
            for ln in pr_l.stdout.splitlines():
                if "still logged in" not in ln:
                    continue
                parts = ln.split()
                if len(parts) < 6:
                    continue
                usr = parts[0]
                if usr in ("reboot", "wtmp", "wtmpdb"):
                    continue
                tty = parts[1] if not parts[1].startswith(("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")) else "session"
                maybe_ip = _norm_ip(parts[2])
                # Note: `last` truncates IPv4-mapped IPv6 `::ffff:x.y.z.w` — correlate prefix with open XRDP socket
                if not maybe_ip and parts[2].startswith("::ffff:"):
                    trunc_pfx = parts[2][7:]
                    for s_open in sessions:
                        if s_open["vector"] == "XRDP" and (not trunc_pfx or s_open["src_ip"].startswith(trunc_pfx)):
                            maybe_ip = s_open["src_ip"]
                            break
                if tty.startswith(":1"):
                    vec = "XRDP"
                    src_ip = maybe_ip or "LOCAL_CONSOLE"
                elif tty in ("tty7", ":0", "tty1", "seat0"):
                    vec = "CONSOLE"
                    src_ip = "LOCAL_CONSOLE"
                elif maybe_ip:
                    vec = "SSH"
                    src_ip = maybe_ip
                else:
                    vec = "SU"
                    src_ip = "LOCAL_CONSOLE"

                # Upgrade generic socket entry with exact username if matched
                upgraded = False
                for s_open in sessions:
                    if s_open["vector"] == vec and s_open["src_ip"] == src_ip and s_open["user"] in ("active", usr):
                        s_open["user"] = usr
                        upgraded = True
                if not upgraded:
                    k2 = f"{vec}|{src_ip}|{usr}|{tty}"
                    if k2 not in seen_keys:
                        seen_keys.add(k2)
                        sessions.append({
                            "vector": vec,
                            "src_ip": src_ip,
                            "user": usr,
                            "tty_or_port": tty,
                            "started": "ACTIVE SESSION",
                        })
        except Exception:
            pass

        self.last_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        self._cache = (now, sessions)
        return sessions


# ---------------------------------------------------------------------------
# ENGINE 2: 4-Tier Access Topology & Privilege Flow Graph Engine
# ---------------------------------------------------------------------------
class TopologyFlowGraphEngine:
    def __init__(self, resolver: LocalHostResolver) -> None:
        self.resolver = resolver
        self.last_ms = 0.0

    def compute(self, rows: list[sqlite3.Row], live_sessions: list[dict[str, Any]]) -> dict[str, Any]:
        t0 = time.perf_counter()

        live_ips = {s["src_ip"] for s in live_sessions}
        live_vecs = {s["vector"] for s in live_sessions}
        live_users = {s["user"] for s in live_sessions}

        # Aggregators
        src_stats: dict[str, dict[str, Any]] = {}
        vec_stats: dict[str, dict[str, Any]] = {}
        acc_stats: dict[str, dict[str, Any]] = {}
        esc_stats: dict[str, dict[str, Any]] = {}

        edge_src_vec: dict[tuple[str, str], collections.Counter] = collections.defaultdict(collections.Counter)
        edge_vec_acc: dict[tuple[str, str], int] = collections.Counter()
        edge_acc_esc: dict[tuple[str, str, str], int] = collections.Counter()  # (from_user, esc_node_id, vec)

        for r in rows:
            kind = r["kind"]
            vec = r["vector"]
            st = r["status"]
            ip = r["src_ip"]
            fu = r["from_user"]
            tu = r["target_user"]
            uid = r["target_uid"]

            if vec in ("SSH", "XRDP", "CONSOLE"):
                ss = src_stats.setdefault(ip, {"ssh": 0, "xrdp": 0, "console": 0, "fail": 0, "users": set()})
                if kind == "LOGIN" and st == "SUCCESS":
                    if vec == "SSH":
                        ss["ssh"] += 1
                    elif vec == "XRDP":
                        ss["xrdp"] += 1
                    else:
                        ss["console"] += 1
                    ss["users"].add(tu)

                    vs = vec_stats.setdefault(vec, {"ok": 0, "fail": 0})
                    vs["ok"] += 1

                    acs = acc_stats.setdefault(tu, {"uid": uid, "direct_sessions": 0, "su_in": 0, "fail": 0})
                    acs["direct_sessions"] += 1

                    edge_src_vec[(ip, vec)][tu] += 1
                    edge_vec_acc[(vec, tu)] += 1
                else:
                    ss["fail"] += 1
                    vs = vec_stats.setdefault(vec, {"ok": 0, "fail": 0})
                    vs["fail"] += 1
                    if tu and tu != "preauth":
                        acs = acc_stats.setdefault(tu, {"uid": uid, "direct_sessions": 0, "su_in": 0, "fail": 0})
                        acs["fail"] += 1

            elif vec in ("SU", "SUDO"):
                if kind == "ESCALATION" and st == "SUCCESS":
                    origin_u = fu or "local"
                    if origin_u not in acc_stats:
                        acc_stats[origin_u] = {
                            "uid": self.resolver.get_uid(origin_u),
                            "direct_sessions": 0,
                            "su_in": 0,
                            "fail": 0,
                        }
                    esc_id = f"esc:{tu}:{vec}"
                    es = esc_stats.setdefault(esc_id, {"user": tu, "uid": uid, "method": vec, "count": 0, "fail": 0})
                    es["count"] += 1
                    edge_acc_esc[(origin_u, esc_id, vec)] += 1
                else:
                    origin_u = fu or tu or "local"
                    esc_id = f"esc:{tu or 'root'}:{vec}"
                    es = esc_stats.setdefault(esc_id, {"user": tu or "root", "uid": uid, "method": vec, "count": 0, "fail": 0})
                    es["fail"] += 1

        # Build clean 4-column node list
        nodes: list[dict[str, Any]] = []
        edges: list[dict[str, Any]] = []

        # Tier 0: Sources (sorted by total authenticated logins desc, then failures)
        for ip, ss in sorted(src_stats.items(), key=lambda kv: (kv[1]["ssh"] + kv[1]["xrdp"] + kv[1]["console"], kv[1]["fail"]), reverse=True):
            lbl_role, _cat = self.resolver.describe_source(ip)
            parts = []
            if ss["ssh"]:
                parts.append(f"{ss['ssh']} SSH")
            if ss["xrdp"]:
                parts.append(f"{ss['xrdp']} XRDP")
            if ss["console"]:
                parts.append(f"{ss['console']} Console")
            if ss["fail"]:
                parts.append(f"{ss['fail']} Fail/Reset")
            nid = f"src:{ip}"
            nodes.append({
                "id": nid,
                "tier": 0,
                "filter_type": "ip",
                "filter_value": ip,
                "title": "Physical / AMI BMC KVM" if ip == "LOCAL_CONSOLE" else ip,
                "subtitle": lbl_role,
                "metrics": " · ".join(parts) or "0 logins",
                "total": ss["ssh"] + ss["xrdp"] + ss["console"],
                "fails": ss["fail"],
                "live": ip in live_ips,
            })

        # Tier 1: Entry Vectors
        vec_meta = {
            "SSH": ("OpenSSH Server", "TCP/22"),
            "XRDP": ("xrdp / xrdp-sesman", "TCP/3389"),
            "CONSOLE": ("Local TTY / Greeter", "tty1 & Display :0"),
        }
        for vec in ("SSH", "XRDP", "CONSOLE"):
            if vec not in vec_stats:
                continue
            vs = vec_stats[vec]
            v_title, v_port = vec_meta[vec]
            m_txt = f"{vs['ok']} Logins" + (f" · {vs['fail']} Failed/Reset" if vs["fail"] else "")
            nodes.append({
                "id": f"vec:{vec}",
                "tier": 1,
                "filter_type": "vector",
                "filter_value": vec,
                "title": v_title,
                "subtitle": v_port,
                "metrics": m_txt,
                "total": vs["ok"],
                "fails": vs["fail"],
                "live": vec in live_vecs,
            })

        # Tier 2: Logged-In OS Accounts (exclude 0-session invalid/failed usernames unless explicitly filtering failed auth)
        has_out_esc = {fu for (fu, _eid, _m) in edge_acc_esc.keys()}
        for usr, acs in sorted(acc_stats.items(), key=lambda kv: (kv[1]["direct_sessions"], kv[1]["fail"]), reverse=True):
            if acs["direct_sessions"] == 0 and usr not in has_out_esc and len(acc_stats) > 2:
                continue
            uid_s = f"uid={acs['uid']}" if acs["uid"] >= 0 else "account"
            sub_lbl = (
                "Root (via sudo · 0 direct logins)" if (acs["uid"] == 0 and acs["direct_sessions"] == 0)
                else ("Root Account" if acs["uid"] == 0 else ("Display Greeter" if usr == "lightdm" else "Interactive OS User"))
            )
            nodes.append({
                "id": f"acc:{usr}",
                "tier": 2,
                "filter_type": "user",
                "filter_value": usr,
                "title": f"{usr} ({uid_s})",
                "subtitle": sub_lbl,
                "metrics": f"{acs['direct_sessions']} Direct Session(s)" + (f" · {acs['fail']} Fail" if acs["fail"] else ""),
                "total": acs["direct_sessions"],
                "fails": acs["fail"],
                "live": usr in live_users,
            })

        # Tier 3: Privilege Escalations & Switched Accounts (`su` / `sudo`)
        esc_user_by_id = {eid: es["user"] for eid, es in esc_stats.items()}
        for esc_id, es in sorted(esc_stats.items(), key=lambda kv: (kv[1]["count"], kv[1]["fail"]), reverse=True):
            usr = es["user"]
            meth = es["method"].lower()
            uid_s = f"uid={es['uid']}" if es["uid"] >= 0 else meth
            nodes.append({
                "id": esc_id,
                "tier": 3,
                "filter_type": "user",
                "filter_value": usr,
                "title": f"{usr} ({uid_s})",
                "subtitle": f"via {meth} privilege switch",
                "metrics": f"{es['count']} {meth} exec/sessions" + (f" · {es['fail']} Fail" if es["fail"] else ""),
                "total": es["count"],
                "fails": es["fail"],
                "live": (usr in live_users and meth == "su"),
            })

        # Directed Edges
        for (ip, vec), u_counter in edge_src_vec.items():
            tot = sum(u_counter.values())
            top_u = " / ".join(f"{cnt} {u}" for u, cnt in u_counter.most_common(3))
            edges.append({
                "from": f"src:{ip}",
                "to": f"vec:{vec}",
                "weight": tot,
                "label": top_u,
                "kind": vec.lower(),
                "live": (ip in live_ips and vec in live_vecs),
            })

        for (vec, usr), cnt in edge_vec_acc.items():
            edges.append({
                "from": f"vec:{vec}",
                "to": f"acc:{usr}",
                "weight": cnt,
                "label": f"{cnt} session{'s' if cnt != 1 else ''}",
                "kind": vec.lower(),
                "live": (vec in live_vecs and usr in live_users),
            })

        for (fu, esc_id, meth), cnt in edge_acc_esc.items():
            lbl = f"{cnt} su" if meth == "SU" else f"{cnt} sudo"
            tu_esc = esc_user_by_id.get(esc_id, "")
            edges.append({
                "from": f"acc:{fu}",
                "to": esc_id,
                "weight": cnt,
                "label": lbl,
                "kind": meth.lower(),
                "live": (meth == "SU" and fu in live_users and tu_esc in live_users),
            })

        self.last_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {"nodes": nodes, "edges": edges}


# ---------------------------------------------------------------------------
# ENGINE 3: Time-Series Activity Engine (Auto Hourly <=48h / Daily >48h)
# ---------------------------------------------------------------------------
class TimelineActivityEngine:
    def __init__(self) -> None:
        self.last_ms = 0.0

    def compute(self, rows: list[sqlite3.Row], since_ep: float, until_ep: float) -> dict[str, Any]:
        t0 = time.perf_counter()
        span = max(3600.0, until_ep - since_ep)
        granularity = "hour" if span <= 172800.0 else "day"

        buckets: dict[str, dict[str, Any]] = {}
        # Pre-seed contiguous buckets when span <= 45 days so zero-activity days/hours render cleanly
        if granularity == "hour" and span <= 172800.0:
            cur = dt.datetime.fromtimestamp(since_ep).replace(minute=0, second=0, microsecond=0)
            end_dt = dt.datetime.fromtimestamp(until_ep)
            while cur <= end_dt and len(buckets) < 60:
                k = cur.strftime("%Y-%m-%d %H:00")
                buckets[k] = {"key": k, "label": cur.strftime("%m/%d %H:%M"), "ssh": 0, "xrdp": 0, "console": 0, "priv": 0, "fail": 0}
                cur += dt.timedelta(hours=1)
        elif granularity == "day" and span <= 45 * 86400.0:
            cur = dt.datetime.fromtimestamp(since_ep).replace(hour=0, minute=0, second=0, microsecond=0)
            end_dt = dt.datetime.fromtimestamp(until_ep)
            while cur <= end_dt and len(buckets) < 50:
                k = cur.strftime("%Y-%m-%d")
                buckets[k] = {"key": k, "label": cur.strftime("%b %d"), "ssh": 0, "xrdp": 0, "console": 0, "priv": 0, "fail": 0}
                cur += dt.timedelta(days=1)

        for r in rows:
            bk = r["hour_key"] if granularity == "hour" else r["day_key"]
            b = buckets.get(bk)
            if b is None:
                lbl = bk[5:] if granularity == "hour" else bk[5:]
                b = {"key": bk, "label": lbl, "ssh": 0, "xrdp": 0, "console": 0, "priv": 0, "fail": 0}
                buckets[bk] = b
            if r["status"] != "SUCCESS":
                b["fail"] += 1
            elif r["vector"] == "SSH":
                b["ssh"] += 1
            elif r["vector"] == "XRDP":
                b["xrdp"] += 1
            elif r["vector"] == "CONSOLE":
                b["console"] += 1
            else:
                b["priv"] += 1

        series = [buckets[k] for k in sorted(buckets.keys())]
        self.last_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {"granularity": granularity, "buckets": series}


# ---------------------------------------------------------------------------
# ENGINE 4: Source IP & Account Attribution + Master Summary Ledger Engine
# ---------------------------------------------------------------------------
class AttributionMatrixEngine:
    def __init__(self, resolver: LocalHostResolver) -> None:
        self.resolver = resolver
        self.last_ms = 0.0

    def compute(self, rows: list[sqlite3.Row], live_sessions: list[dict[str, Any]], event_limit: int = 250) -> dict[str, Any]:
        t0 = time.perf_counter()
        live_ips = {s["src_ip"] for s in live_sessions}
        live_users = {s["user"] for s in live_sessions}

        by_ip: dict[str, dict[str, Any]] = {}
        by_user: dict[str, dict[str, Any]] = {}

        tot_ssh = tot_xrdp = tot_con = tot_priv = tot_fail = 0

        for r in rows:
            vec = r["vector"]
            st = r["status"]
            ip = r["src_ip"]
            tu = r["target_user"]
            fu = r["from_user"]
            ts_iso = r["ts_iso"]

            if st != "SUCCESS":
                tot_fail += 1
            elif vec == "SSH":
                tot_ssh += 1
            elif vec == "XRDP":
                tot_xrdp += 1
            elif vec == "CONSOLE":
                tot_con += 1
            else:
                tot_priv += 1

            # Per-Source IP attribution
            ip_rec = by_ip.get(ip)
            if ip_rec is None:
                role_lbl, cat_lbl = self.resolver.describe_source(ip)
                ip_rec = {
                    "src_ip": ip,
                    "display_ip": "Local Console / BMC" if ip == "LOCAL_CONSOLE" else ip,
                    "host_label": role_lbl,
                    "category": cat_lbl,
                    "ssh": 0,
                    "xrdp": 0,
                    "console": 0,
                    "su": 0,
                    "sudo": 0,
                    "fail": 0,
                    "accounts": collections.Counter(),
                    "first_seen": ts_iso,
                    "last_seen": ts_iso,
                    "live": ip in live_ips,
                }
                by_ip[ip] = ip_rec
            if ts_iso < ip_rec["first_seen"]:
                ip_rec["first_seen"] = ts_iso
            if ts_iso > ip_rec["last_seen"]:
                ip_rec["last_seen"] = ts_iso

            if st == "SUCCESS":
                ip_rec[vec.lower()] += 1
                if tu:
                    ip_rec["accounts"][tu] += 1
            else:
                ip_rec["fail"] += 1

            # Per-Account attribution
            if tu and tu != "preauth":
                u_rec = by_user.setdefault(
                    tu,
                    {
                        "user": tu,
                        "uid": r["target_uid"],
                        "ssh": 0,
                        "xrdp": 0,
                        "console": 0,
                        "su_in": 0,
                        "sudo_in": 0,
                        "sudo_by": 0,
                        "fail": 0,
                        "last_seen": ts_iso,
                        "live": tu in live_users,
                    },
                )
                if ts_iso > u_rec["last_seen"]:
                    u_rec["last_seen"] = ts_iso
                if st != "SUCCESS":
                    u_rec["fail"] += 1
                elif vec in ("SSH", "XRDP", "CONSOLE"):
                    u_rec[vec.lower()] += 1
                elif vec == "SU":
                    u_rec["su_in"] += 1
                elif vec == "SUDO":
                    u_rec["sudo_in"] += 1

            if fu and vec == "SUDO" and st == "SUCCESS":
                fu_rec = by_user.setdefault(
                    fu,
                    {
                        "user": fu,
                        "uid": self.resolver.get_uid(fu),
                        "ssh": 0,
                        "xrdp": 0,
                        "console": 0,
                        "su_in": 0,
                        "sudo_in": 0,
                        "sudo_by": 0,
                        "fail": 0,
                        "last_seen": ts_iso,
                        "live": fu in live_users,
                    },
                )
                fu_rec["sudo_by"] += 1

        ip_summary_list = []
        for ip_rec in sorted(
            by_ip.values(),
            key=lambda x: (x["ssh"] + x["xrdp"] + x["console"], x["su"] + x["sudo"], x["fail"]),
            reverse=True,
        ):
            svcs = []
            if ip_rec["ssh"]:
                svcs.append(f"SSH (22): {ip_rec['ssh']}")
            if ip_rec["xrdp"]:
                svcs.append(f"XRDP (3389): {ip_rec['xrdp']}")
            if ip_rec["console"]:
                svcs.append(f"Console/TTY: {ip_rec['console']}")
            if ip_rec["su"]:
                svcs.append(f"su: {ip_rec['su']}")
            if ip_rec["sudo"]:
                svcs.append(f"sudo: {ip_rec['sudo']}")
            accs = [f"{u} ({c})" for u, c in ip_rec["accounts"].most_common(6)]
            out_ip = dict(ip_rec)
            out_ip["services_summary"] = " · ".join(svcs) or "Pre-Auth / Failed Only"
            out_ip["accounts_summary"] = ", ".join(accs) or "—"
            out_ip["accounts"] = dict(ip_rec["accounts"])
            out_ip["total_ok"] = ip_rec["ssh"] + ip_rec["xrdp"] + ip_rec["console"]
            ip_summary_list.append(out_ip)

        user_summary_list = sorted(
            by_user.values(),
            key=lambda u: (u["ssh"] + u["xrdp"] + u["console"] + u["su_in"], u["sudo_by"] + u["sudo_in"], u["fail"]),
            reverse=True,
        )

        recent_events = [
            {
                "ts_epoch": r["ts_epoch"],
                "ts_iso": r["ts_iso"],
                "kind": r["kind"],
                "vector": r["vector"],
                "status": r["status"],
                "src_ip": r["src_ip"],
                "display_ip": "Local Console / BMC" if r["src_ip"] == "LOCAL_CONSOLE" else r["src_ip"],
                "from_user": r["from_user"],
                "target_user": r["target_user"],
                "target_uid": r["target_uid"],
                "tty_or_port": r["tty_or_port"],
                "detail": r["detail"],
            }
            for r in rows[:event_limit]
        ]

        self.last_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "kpis": {
                "active_sessions": len(live_sessions),
                "total_logins": tot_ssh + tot_xrdp + tot_con,
                "ssh_logins": tot_ssh,
                "xrdp_logins": tot_xrdp,
                "console_logins": tot_con,
                "escalations": tot_priv,
                "failed_events": tot_fail,
                "total_matched_rows": len(rows),
            },
            "ip_breakdown": ip_summary_list,
            "account_breakdown": user_summary_list,
            "events": recent_events,
        }


# ---------------------------------------------------------------------------
# COORDINATOR & UNIX DOMAIN SOCKET SERVER (`/run/securepc/access.sock`)
# ---------------------------------------------------------------------------
class AccessAnalyticsCoordinator:
    def __init__(self, db_path: str = DEFAULT_DB_PATH, sock_path: str = DEFAULT_SOCK_PATH) -> None:
        self.db_path = db_path
        self.sock_path = sock_path
        self.resolver = LocalHostResolver()
        self.ingest = IncrementalIngestEngine(db_path=db_path, resolver=self.resolver)
        self.live_probe = LiveSessionProbeEngine(resolver=self.resolver)
        self.topo_engine = TopologyFlowGraphEngine(resolver=self.resolver)
        self.time_engine = TimelineActivityEngine()
        self.attr_engine = AttributionMatrixEngine(resolver=self.resolver)

        self._query_cache: collections.OrderedDict[tuple, tuple[float, dict[str, Any]]] = collections.OrderedDict()
        self._cache_lock = threading.Lock()
        self._running = False
        self._srv_sock: Optional[socket.socket] = None

    def query_analytics(self, params: dict[str, Any]) -> dict[str, Any]:
        now = time.time()
        until_ep = float(params["until_epoch"]) if params.get("until_epoch") else now
        since_ep = float(params["since_epoch"]) if params.get("since_epoch") else (until_ep - 30 * 86400.0)
        if since_ep > until_ep:
            since_ep, until_ep = until_ep - 3600.0, until_ep

        ip_f = str(params.get("ip", "")).strip()
        user_f = str(params.get("user", "")).strip()
        vec_f = str(params.get("vector", "")).strip().upper()
        ev_lim = max(50, min(int(params.get("limit", 250)), 1000))

        # Round cache key timestamps to 10-second buckets so live tab polls hit LRU cache when no new auth event occurred!
        cache_key = (
            self.ingest.generation_id,
            int(since_ep // 10),
            int(until_ep // 10),
            ip_f,
            user_f,
            vec_f,
            ev_lim,
        )
        live_sessions = self.live_probe.get_active_sessions()

        with self._cache_lock:
            hit = self._query_cache.get(cache_key)
            if hit and (now - hit[0]) < 8.0:
                cached_out = dict(hit[1])
                cached_out["live_sessions"] = live_sessions
                cached_out["kpis"] = dict(cached_out["kpis"], active_sessions=len(live_sessions))
                cached_out["engine_metrics"] = dict(cached_out["engine_metrics"], cache_hit=True)
                return cached_out

        clauses = ["ts_epoch >= ?", "ts_epoch <= ?"]
        sql_args: list[Any] = [since_ep, until_ep]
        if ip_f and ip_f != "ALL":
            clauses.append("src_ip = ?")
            sql_args.append(ip_f)
        if user_f and user_f != "ALL":
            clauses.append("(target_user = ? OR from_user = ?)")
            sql_args.extend([user_f, user_f])
        if vec_f and vec_f != "ALL":
            if vec_f == "FAILED":
                clauses.append("status != 'SUCCESS'")
            elif vec_f == "PRIV":
                clauses.append("vector IN ('SU', 'SUDO')")
            else:
                clauses.append("vector = ?")
                sql_args.append(vec_f)

        where_sql = " AND ".join(clauses)
        conn = sqlite3.connect(f"file:{self.db_path}?mode=ro", uri=True, timeout=5.0)
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute(
                f"SELECT * FROM access_events WHERE {where_sql} ORDER BY ts_epoch DESC LIMIT 25000",
                sql_args,
            ).fetchall()
            topo_rows = rows
            if ip_f and ip_f not in ("ALL", "LOCAL_CONSOLE") and vec_f in ("", "ALL"):
                authed_users = sorted({r["target_user"] for r in rows if r["kind"] == "LOGIN" and r["status"] == "SUCCESS" and r["target_user"]})
                if authed_users:
                    ph = ",".join("?" for _ in authed_users)
                    esc_rows = conn.execute(
                        f"SELECT * FROM access_events WHERE ts_epoch >= ? AND ts_epoch <= ? AND vector IN ('SU','SUDO') AND from_user IN ({ph}) ORDER BY ts_epoch DESC LIMIT 5000",
                        [since_ep, until_ep, *authed_users],
                    ).fetchall()
                    topo_rows = list(rows) + list(esc_rows)
            all_ips = [r[0] for r in conn.execute("SELECT DISTINCT src_ip FROM access_events ORDER BY src_ip").fetchall()]
            all_users = [
                r[0]
                for r in conn.execute(
                    "SELECT DISTINCT target_user FROM access_events WHERE target_user != 'preauth' ORDER BY target_user"
                ).fetchall()
            ]
        finally:
            conn.close()

        # Run the 3 dedicated chart/graph micro-engines on the filtered slice
        topo = self.topo_engine.compute(topo_rows, live_sessions)
        timeline = self.time_engine.compute(rows, since_ep, until_ep)
        attr = self.attr_engine.compute(rows, live_sessions, event_limit=ev_lim)

        result = {
            "window": {"since_epoch": since_ep, "until_epoch": until_ep},
            "filters_catalog": {"ips": all_ips, "users": all_users},
            "live_sessions": live_sessions,
            "kpis": attr["kpis"],
            "topology": topo,
            "timeline": timeline,
            "ip_breakdown": attr["ip_breakdown"],
            "account_breakdown": attr["account_breakdown"],
            "events": attr["events"],
            "engine_metrics": {
                "generation_id": self.ingest.generation_id,
                "ingest_ms": self.ingest.last_ingest_ms,
                "live_probe_ms": self.live_probe.last_ms,
                "topology_ms": self.topo_engine.last_ms,
                "timeline_ms": self.time_engine.last_ms,
                "attribution_ms": self.attr_engine.last_ms,
                "cache_hit": False,
                "network_bytes": 0,
            },
        }

        with self._cache_lock:
            self._query_cache[cache_key] = (now, result)
            while len(self._query_cache) > 24:
                self._query_cache.popitem(last=False)
        return result

    def _ingest_loop(self) -> None:
        while self._running:
            try:
                self.ingest.run_incremental_sync()
            except Exception:
                pass
            for _ in range(10):  # 5-second low-frequency delta check
                if not self._running:
                    return
                time.sleep(0.5)

    def _handle_client(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(4.0)
            buf = b""
            while b"\n" not in buf and len(buf) < 16384:
                c = conn.recv(4096)
                if not c:
                    break
                buf += c
            if not buf:
                return
            req = json.loads(buf.split(b"\n", 1)[0].decode("utf-8", errors="replace"))
            op = str(req.get("op", "query"))
            params = req.get("params") or {}
            if op == "ping":
                resp = {"ok": True, "generation_id": self.ingest.generation_id}
            elif op == "sync_now":
                added = self.ingest.run_incremental_sync()
                resp = {"ok": True, "inserted": added, "data": self.query_analytics(params)}
            else:
                resp = {"ok": True, "data": self.query_analytics(params)}
            conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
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

    def serve_forever(self) -> None:
        # Lower our own scheduling priority voluntarily as an extra safeguard
        try:
            os.nice(10)
        except Exception:
            pass

        self.ingest.run_incremental_sync()
        self._running = True

        parent = os.path.dirname(self.sock_path)  # SECUREPC_UPDATER_IPC_PATCH_V12
        os.makedirs(parent, mode=0o750, exist_ok=True)
        try:
            gid_dir = grp.getgrnam("securepc").gr_gid
            os.chown(parent, 0, gid_dir)
            os.chmod(parent, 0o750)
        except Exception:
            pass
        if os.path.exists(self.sock_path):
            try:
                os.unlink(self.sock_path)
            except OSError:
                pass

        self._srv_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._srv_sock.bind(self.sock_path)
        try:
            gid = grp.getgrnam("securepc").gr_gid
            os.chown(self.sock_path, 0, gid)
            os.chmod(self.sock_path, 0o660)
        except Exception:
            os.chmod(self.sock_path, 0o660)
        self._srv_sock.listen(16)
        self._srv_sock.settimeout(1.0)

        threading.Thread(target=self._ingest_loop, daemon=True, name="spc-access-ingest").start()

        def _stop_handler(_signum, _frame):
            self._running = False

        if threading.current_thread() is threading.main_thread():
            signal.signal(signal.SIGTERM, _stop_handler)
            signal.signal(signal.SIGINT, _stop_handler)

        try:
            while self._running:
                try:
                    client, _ = self._srv_sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(target=self._handle_client, args=(client,), daemon=True).start()
        finally:
            if self._srv_sock:
                try:
                    self._srv_sock.close()
                except Exception:
                    pass
            if os.path.exists(self.sock_path):
                try:
                    os.unlink(self.sock_path)
                except Exception:
                    pass


if __name__ == "__main__":
    if "--oneshot-test" in sys.argv:
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            coord = AccessAnalyticsCoordinator(db_path=os.path.join(td, "test_access.db"), sock_path=os.path.join(td, "test.sock"))
            ins = coord.ingest.run_incremental_sync()
            res = coord.query_analytics({})
            print(json.dumps({"inserted": ins, "kpis": res["kpis"], "engine_metrics": res["engine_metrics"], "nodes": len(res["topology"]["nodes"]), "edges": len(res["topology"]["edges"])}, indent=2))
        sys.exit(0)
    AccessAnalyticsCoordinator().serve_forever()
