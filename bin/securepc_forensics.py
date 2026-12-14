#!/usr/bin/env python3
"""
SecurePC — Deep Linux Endpoint Process Forensics & Execution Flow Graph Engine
Author:  CROW Innovations (https://crowinnovations.com)
License: GNU General Public License v3.0 (GPL-3.0)
GitHub:  https://github.com/CROWInnovations/SecurePC

Performs 100% local, offline forensic triage on any Linux PID or binary:
  - Full PID/PPID ancestry chain & live child tree
  - Executable SHA-256 + OS package ownership & checksum verification (dpkg/rpm)
  - Fileless execution (memfd:/deleted), reverse-shell stdio socket FD detection,
    LD_PRELOAD / /tmp/.so library injection, elevated Linux capabilities & TracerPid
  - Systemd unit, cron/autostart persistence & Docker/Podman container attribution
  - Browser History SQLite (Firefox/Chromium/Chrome/Brave) originating tab correlation
  - Collapsible Flow Graph (nodes + edges) & strictly on-demand VirusTotal v3 lookup
"""

from __future__ import annotations

import datetime
import glob
import hashlib
import json
import os
import pwd
import re
import shutil
import sqlite3
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Optional


_sha256_cache: dict[tuple[int, int, int], str] = {}
_pkg_cache: dict[str, dict[str, Any]] = {}
_docker_cache: dict[str, tuple[float, dict[str, str]]] = {}
_cache_lock = threading.RLock()

SHELL_INTERPRETERS = {
    "sh", "dash", "bash", "zsh", "ksh", "fish", "ash", "csh", "tcsh",
    "nc", "ncat", "netcat", "socat", "python", "python3", "perl", "ruby", "php",
}

BROWSER_NAMES = {
    "firefox", "firefox-esr", "firefox-bin", "chrome", "chromium", "chromium-browser",
    "google-chrome", "brave", "brave-browser", "msedge", "microsoft-edge", "vivaldi-bin", "opera",
}

CAP_NAMES = {
    0: "CAP_CHOWN", 1: "CAP_DAC_OVERRIDE", 2: "CAP_DAC_READ_SEARCH", 3: "CAP_FOWNER",
    4: "CAP_FSETID", 5: "CAP_KILL", 6: "CAP_SETGID", 7: "CAP_SETUID", 8: "CAP_SETPCAP",
    10: "CAP_NET_BIND_SERVICE", 12: "CAP_NET_ADMIN", 13: "CAP_NET_RAW",
    16: "CAP_SYS_MODULE", 17: "CAP_SYS_RAWIO", 18: "CAP_SYS_CHROOT",
    19: "CAP_SYS_PTRACE", 21: "CAP_SYS_ADMIN", 22: "CAP_SYS_BOOT",
    25: "CAP_SYS_TIME", 38: "CAP_PERFMON", 39: "CAP_BPF",
}


def compute_file_sha256(path: str) -> str:
    if not path or not os.path.isfile(path):
        return ""
    try:
        st = os.stat(path)
        key = (st.st_ino, int(st.st_mtime), st.st_size)
        with _cache_lock:
            cached = _sha256_cache.get(key)
            if cached:
                return cached
        if st.st_size > 256 * 1024 * 1024:
            return ""
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        digest = h.hexdigest()
        with _cache_lock:
            if len(_sha256_cache) > 2048:
                _sha256_cache.clear()
            _sha256_cache[key] = digest
        return digest
    except Exception:
        return ""


def _read_text(path: str, max_bytes: int = 16384) -> str:
    try:
        with open(path, "rb") as f:
            return f.read(max_bytes).decode("utf-8", errors="replace")
    except Exception:
        return ""


def _decode_caps(cap_hex: str) -> list[str]:
    try:
        mask = int(cap_hex.strip(), 16)
    except Exception:
        return []
    if mask == 0:
        return []
    out = []
    for bit, name in sorted(CAP_NAMES.items()):
        if mask & (1 << bit):
            out.append(name)
    if not out and mask != 0:
        out.append(f"0x{cap_hex.strip()}")
    return out


def verify_binary_package(binary_path: str) -> dict[str, Any]:
    """Check OS package ownership (dpkg/rpm) and on-disk integrity for a binary."""
    if not binary_path or not binary_path.startswith("/"):
        return {"status": "unknown", "package": "", "detail": "Non-filesystem executable"}
    clean_path = binary_path.replace(" (deleted)", "")
    with _cache_lock:
        if clean_path in _pkg_cache:
            return dict(_pkg_cache[clean_path])

    res = {"status": "unpackaged", "package": "", "detail": "Not owned by any OS package"}
    real_path = os.path.realpath(clean_path) if os.path.exists(clean_path) else clean_path
    try:
        if shutil.which("dpkg"):
            for candidate in dict.fromkeys((clean_path, real_path, clean_path.replace("/usr/", "/", 1))):
                p = subprocess.run(["dpkg", "-S", candidate], capture_output=True, text=True, timeout=4.0)
                if p.returncode == 0 and ":" in p.stdout:
                    pkg_raw = p.stdout.splitlines()[0].split(":", 1)[0].strip()
                    pkg = pkg_raw.split(",")[0].strip()
                    res["package"] = pkg
                    res["status"] = "packaged"
                    res["detail"] = f"Owned by Debian/Kali package '{pkg}'"
                    # Check MD5 integrity from /var/lib/dpkg/info/<pkg>.md5sums if available
                    rel = candidate.lstrip("/")
                    for md5_file in (
                        f"/var/lib/dpkg/info/{pkg}.md5sums",
                        f"/var/lib/dpkg/info/{pkg}:amd64.md5sums",
                        f"/var/lib/dpkg/info/{pkg}:arm64.md5sums",
                    ):
                        if os.path.isfile(md5_file) and os.path.isfile(candidate):
                            with open(md5_file, "r", encoding="utf-8", errors="replace") as mf:
                                for line in mf:
                                    parts = line.strip().split(None, 1)
                                    if len(parts) == 2 and parts[1].lstrip("/") == rel:
                                        mh = hashlib.md5(usedforsecurity=False)  # SECUREPC_FULL_AUDIT_PATCH_V13: FIPS-140-3 safe
                                        with open(candidate, "rb") as bf:
                                            for chunk in iter(lambda: bf.read(65536), b""):
                                                mh.update(chunk)
                                        if mh.hexdigest() == parts[0].lower():
                                            res["status"] = "verified"
                                            res["detail"] = f"Verified against dpkg manifest ({pkg})"
                                        else:
                                            res["status"] = "modified"
                                            res["detail"] = f"ALERT: On-disk binary differs from dpkg manifest ({pkg})"
                                        break
                            break
                    break
        elif shutil.which("rpm"):
            p = subprocess.run(["rpm", "-qf", real_path], capture_output=True, text=True, timeout=3)
            if p.returncode == 0 and p.stdout.strip():
                pkg = p.stdout.strip().splitlines()[0]
                res["package"] = pkg
                pv = subprocess.run(["rpm", "-Vf", real_path], capture_output=True, text=True, timeout=4)
                if pv.returncode == 0:
                    res["status"] = "verified"
                    res["detail"] = f"Verified against RPM manifest ({pkg})"
                else:
                    res["status"] = "modified"
                    res["detail"] = f"ALERT: On-disk binary differs from RPM manifest ({pkg})"
        elif shutil.which("pacman"):
            p = subprocess.run(["pacman", "-Qoq", real_path], capture_output=True, text=True, timeout=3)
            if p.returncode == 0 and p.stdout.strip():
                pkg = p.stdout.strip().splitlines()[0]
                res["package"] = pkg
                pv = subprocess.run(["pacman", "-Qkk", pkg], capture_output=True, text=True, timeout=4)
                if pv.returncode == 0 and "0 altered files" in pv.stdout:
                    res["status"] = "verified"
                    res["detail"] = f"Verified against Pacman manifest ({pkg})"
                else:
                    res["status"] = "packaged"
                    res["detail"] = f"Owned by Arch/Pacman package '{pkg}'"
    except Exception:
        pass

    with _cache_lock:
        if len(_pkg_cache) > 1024:
            _pkg_cache.clear()
        _pkg_cache[clean_path] = dict(res)
    return res


def resolve_container_info(cgroup_text: str) -> dict[str, str]:
    """Extract Docker/Podman/containerd container metadata from /proc/<pid>/cgroup."""
    if not cgroup_text:
        return {}
    m = re.search(r"(?:docker[-/]|cri-containerd[-/]|libpod[-/]|containerd[-/])([0-9a-f]{12,64})", cgroup_text)
    if not m:
        return {}
    cid = m.group(1)
    short_id = cid[:12]
    now = time.time()
    with _cache_lock:
        cached = _docker_cache.get(short_id)
        if cached and (now - cached[0]) < 60.0:
            return dict(cached[1])

    info = {"id": short_id, "name": f"container:{short_id}", "image": "", "runtime": "docker"}
    if shutil.which("docker"):
        try:
            p = subprocess.run(
                ["docker", "inspect", "--format", "{{.Name}}|{{.Config.Image}}", cid],
                capture_output=True,
                text=True,
                timeout=1.5,
            )
            if p.returncode == 0 and "|" in p.stdout:
                name, image = p.stdout.strip().split("|", 1)
                info["name"] = name.lstrip("/") or info["name"]
                info["image"] = image.strip()
        except Exception:
            pass
    with _cache_lock:
        _docker_cache[short_id] = (now, dict(info))
    return info


def read_proc_snapshot(pid: int, deep: bool = True) -> Optional[dict[str, Any]]:
    """Read comprehensive live forensic fields for a single PID from /proc."""
    proc_dir = f"/proc/{pid}"
    if pid <= 0 or not os.path.isdir(proc_dir):
        return None

    status_txt = _read_text(f"{proc_dir}/status")
    stat_txt = _read_text(f"{proc_dir}/stat")
    cmdline_raw = b""
    try:
        with open(f"{proc_dir}/cmdline", "rb") as f:
            cmdline_raw = f.read(4096)
    except Exception:
        pass
    cmdline = " ".join(p.decode("utf-8", errors="replace") for p in cmdline_raw.split(b"\x00") if p).strip()

    comm = _read_text(f"{proc_dir}/comm").strip()
    ppid = 0
    uid = -1
    state = ""
    tracer_pid = 0
    cap_eff_hex = "0"
    no_new_privs = False
    threads = 1

    for line in status_txt.splitlines():
        if line.startswith("PPid:"):
            ppid = int(line.split()[1]) if len(line.split()) > 1 else 0
        elif line.startswith("Uid:"):
            uid = int(line.split()[1]) if len(line.split()) > 1 else -1
        elif line.startswith("State:"):
            state = line.split(":", 1)[1].strip()
        elif line.startswith("TracerPid:"):
            tracer_pid = int(line.split()[1]) if len(line.split()) > 1 else 0
        elif line.startswith("CapEff:"):
            cap_eff_hex = line.split(":", 1)[1].strip()
        elif line.startswith("NoNewPrivs:"):
            no_new_privs = line.split(":", 1)[1].strip() == "1"
        elif line.startswith("Threads:"):
            threads = int(line.split()[1]) if len(line.split()) > 1 else 1

    try:
        user = pwd.getpwuid(uid).pw_name if uid >= 0 else "unknown"
    except Exception:
        user = str(uid)

    exe = ""
    exe_deleted = False
    exe_memfd = False
    try:
        exe = os.readlink(f"{proc_dir}/exe")
        if exe.endswith(" (deleted)"):
            exe_deleted = True
        if "memfd:" in exe or exe.startswith("/memfd:"):
            exe_memfd = True
    except Exception:
        exe = ""

    cwd = ""
    try:
        cwd = os.readlink(f"{proc_dir}/cwd")
    except Exception:
        pass

    cgroup_txt = _read_text(f"{proc_dir}/cgroup")
    service = "unknown"
    m_unit = re.search(r"([A-Za-z0-9@._-]+\.(?:service|scope|slice))", cgroup_txt)
    if m_unit:
        service = m_unit.group(1)
    container = resolve_container_info(cgroup_txt)
    if container:
        service = f"docker:{container['name']}"

    # Inspect FDs for open sockets & reverse-shell stdio redirection
    socket_inodes: list[str] = []
    stdio_sockets: list[str] = []
    open_files_sample: list[str] = []
    fd_dir = f"{proc_dir}/fd"
    try:
        for fd_name in os.listdir(fd_dir)[:128]:
            try:
                target = os.readlink(os.path.join(fd_dir, fd_name))
            except Exception:
                continue
            if target.startswith("socket:["):
                socket_inodes.append(target)
                if fd_name in ("0", "1", "2"):
                    stdio_sockets.append(f"fd{fd_name}->{target}")
            elif target.startswith("/") and not target.startswith(("/dev/null", "/dev/pts", "/usr/share")):
                if len(open_files_sample) < 12:
                    open_files_sample.append(target)
    except Exception:
        pass

    # Inspect environ for LD_PRELOAD injection
    ld_preload = ""
    try:
        with open(f"{proc_dir}/environ", "rb") as f:
            env_raw = f.read(16384)
        for item in env_raw.split(b"\x00"):
            if item.startswith(b"LD_PRELOAD="):
                ld_preload = item.decode("utf-8", errors="replace").split("=", 1)[1]
                break
    except Exception:
        pass

    # Inspect maps for suspicious /tmp or /dev/shm libraries or RWX anonymous pages
    suspicious_maps: list[str] = []
    maps_txt = _read_text(f"{proc_dir}/maps", max_bytes=65536)
    for ml in maps_txt.splitlines():
        parts = ml.split()
        if len(parts) >= 2:
            perms = parts[1]
            path_part = parts[5] if len(parts) >= 6 else ""
            if path_part and any(path_part.startswith(p) for p in ("/tmp/", "/dev/shm/", "/var/tmp/")):
                if path_part not in suspicious_maps and len(suspicious_maps) < 8:
                    suspicious_maps.append(f"temp-mapped: {path_part}")
            elif "rwx" in perms and not path_part and len(suspicious_maps) < 8:
                suspicious_maps.append(f"anon-rwx: {parts[0]}")

    # Compute start time roughly from stat field 22 if available
    start_iso = ""
    try:
        rp = stat_txt.rfind(")")
        if rp != -1:
            fields = stat_txt[rp + 2 :].split()
            ticks = int(fields[19])
            clk = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
            with open("/proc/stat", "r", encoding="utf-8") as sf:
                for sl in sf:
                    if sl.startswith("btime "):
                        btime = int(sl.split()[1])
                        start_iso = datetime.datetime.fromtimestamp(btime + ticks / clk).astimezone().isoformat(timespec="seconds")
                        break
    except Exception:
        pass

    sha256 = compute_file_sha256(exe) if (deep and exe and not exe_deleted and not exe_memfd) else ""
    pkg_info = verify_binary_package(exe) if (deep and exe) else {"status": "skipped", "package": "", "detail": ""}
    caps = _decode_caps(cap_eff_hex)

    # Threat heuristics & risk score
    risk_flags: list[dict[str, str]] = []
    base_name = os.path.basename(exe.replace(" (deleted)", "")) or comm
    if exe_memfd:
        risk_flags.append({"severity": "critical", "code": "FILELESS_MEMFD", "message": f"Fileless execution from memory ({exe})"})
    if exe_deleted:
        risk_flags.append({"severity": "high", "code": "DELETED_BINARY", "message": f"Running binary was deleted from disk ({exe})"})
    if stdio_sockets and base_name.lower() in SHELL_INTERPRETERS:
        risk_flags.append({
            "severity": "critical",
            "code": "REVERSE_SHELL_FD",
            "message": f"Shell/interpreter '{base_name}' has stdio bound to network socket ({', '.join(stdio_sockets)})",
        })
    if ld_preload:
        risk_flags.append({"severity": "high", "code": "LD_PRELOAD", "message": f"LD_PRELOAD injection active: {ld_preload}"})
    if pkg_info.get("status") == "modified":
        risk_flags.append({"severity": "critical", "code": "MODIFIED_PACKAGE_BIN", "message": pkg_info.get("detail", "")})
    elif pkg_info.get("status") == "unpackaged" and exe.startswith(("/tmp/", "/dev/shm/", "/var/tmp/")):
        risk_flags.append({"severity": "high", "code": "TEMP_PATH_EXEC", "message": f"Executing unpackaged binary from temp path: {exe}"})
    if tracer_pid > 0:
        risk_flags.append({"severity": "medium", "code": "TRACED_PTRACE", "message": f"Process is being traced/attached by PID {tracer_pid}"})
    if any(c in caps for c in ("CAP_SYS_MODULE", "CAP_SYS_PTRACE", "CAP_BPF")) and uid != 0:
        risk_flags.append({"severity": "high", "code": "ELEVATED_NONROOT_CAPS", "message": f"Non-root process holds sensitive capabilities: {', '.join(caps)}"})
    if any(s.startswith("temp-mapped:") for s in suspicious_maps):
        risk_flags.append({"severity": "high", "code": "TEMP_SHARED_LIB", "message": suspicious_maps[0]})

    return {
        "pid": pid,
        "ppid": ppid,
        "uid": uid,
        "user": user,
        "comm": comm or base_name or "unknown",
        "exe": exe or "unknown",
        "cmdline": cmdline or comm or "unknown",
        "cwd": cwd,
        "state": state,
        "threads": threads,
        "started_at": start_iso,
        "service": service,
        "container": container,
        "sha256": sha256,
        "package": pkg_info,
        "capabilities": caps,
        "no_new_privs": no_new_privs,
        "tracer_pid": tracer_pid,
        "ld_preload": ld_preload,
        "socket_count": len(socket_inodes),
        "stdio_sockets": stdio_sockets,
        "open_files_sample": open_files_sample,
        "suspicious_maps": suspicious_maps,
        "risk_flags": risk_flags,
        "is_frozen": state.startswith("T"),
    }


def _find_child_pids(target_pid: int) -> list[int]:
    children: list[int] = []
    try:
        for name in os.listdir("/proc"):
            if not name.isdigit():
                continue
            p = int(name)
            if p == target_pid:
                continue
            st = _read_text(f"/proc/{p}/status", max_bytes=1024)
            for line in st.splitlines():
                if line.startswith("PPid:"):
                    if int(line.split()[1]) == target_pid:
                        children.append(p)
                    break
    except Exception:
        pass
    return children[:32]


def _read_browser_recent_visits(user: str, limit: int = 12) -> list[dict[str, str]]:
    """Read-only snapshot of recent browser tabs (Firefox places.sqlite / Chromium History) for attribution."""
    visits: list[dict[str, str]] = []
    if not user or user in ("root", "unknown"):
        return visits
    try:
        home_dir = pwd.getpwnam(user).pw_dir
    except Exception:
        return visits
    if not home_dir or not os.path.isdir(home_dir):
        return visits

    candidates: list[tuple[str, str]] = []
    for p in glob.glob(os.path.join(home_dir, ".mozilla/firefox/*/places.sqlite")):
        candidates.append(("firefox", p))
    for sub in (
        ".config/google-chrome/*/History",
        ".config/chromium/*/History",
        ".config/BraveSoftware/Brave-Browser/*/History",
    ):
        for p in glob.glob(os.path.join(home_dir, sub)):
            candidates.append(("chromium", p))

    for kind, db_file in candidates[:4]:
        if not os.path.isfile(db_file) or os.path.islink(db_file):
            continue
        try:
            if os.path.getsize(db_file) > 120 * 1024 * 1024:
                continue
        except OSError:
            continue
        with tempfile.TemporaryDirectory(prefix="spc_hist_") as td:
            os.chmod(td, 0o700)
            tmp_copy = os.path.join(td, "hist.sqlite")
            try:
                shutil.copy2(db_file, tmp_copy)
                for sfx in ("-wal", "-shm", "-journal"):
                    side = db_file + sfx
                    if os.path.isfile(side) and not os.path.islink(side):
                        shutil.copy2(side, tmp_copy + sfx)
                conn = sqlite3.connect(f"file:{tmp_copy}?mode=ro", uri=True, timeout=1.0)
                cur = conn.cursor()
                if kind == "firefox":
                    cur.execute(
                        "SELECT url, COALESCE(title, ''), last_visit_date "
                        "FROM moz_places WHERE last_visit_date IS NOT NULL "
                        "ORDER BY last_visit_date DESC LIMIT ?",
                        (limit,),
                    )
                    for url, title, ts_us in cur.fetchall():
                        ts_s = (ts_us or 0) / 1_000_000.0
                        ts_str = datetime.datetime.fromtimestamp(ts_s).astimezone().strftime("%H:%M:%S") if ts_s > 0 else ""
                        visits.append({"browser": "Firefox", "url": str(url)[:180], "title": str(title)[:90], "visited_at": ts_str})
                else:
                    cur.execute(
                        "SELECT url, COALESCE(title, ''), last_visit_time "
                        "FROM urls WHERE last_visit_time > 0 "
                        "ORDER BY last_visit_time DESC LIMIT ?",
                        (limit,),
                    )
                    for url, title, ts_wk in cur.fetchall():
                        # Chromium epoch: microseconds since 1601-01-01
                        ts_s = ((ts_wk or 0) / 1_000_000.0) - 11644473600.0
                        ts_str = datetime.datetime.fromtimestamp(ts_s).astimezone().strftime("%H:%M:%S") if ts_s > 0 else ""
                        visits.append({"browser": "Chromium", "url": str(url)[:180], "title": str(title)[:90], "visited_at": ts_str})
                conn.close()
            except Exception:
                pass
    return visits[:limit]


def _collect_live_sockets_for_pid(pid: int) -> list[dict[str, Any]]:
    sockets: list[dict[str, Any]] = []
    try:
        res = subprocess.run(["ss", "-tupna"], capture_output=True, text=True, timeout=2.5)
        needle = f"pid={pid},"
        for line in res.stdout.splitlines()[1:]:
            if needle not in line:
                continue
            parts = line.split()
            if len(parts) < 6:
                continue
            sockets.append({
                "proto": parts[0].upper(),
                "state": parts[1],
                "local": parts[4],
                "remote": parts[5],
            })
    except Exception:
        pass
    return sockets[:64]


def investigate_process(
    pid: int,
    db=None,
    fallback_binary: str = "",
    lists_dir: Optional[str] = None,
) -> dict[str, Any]:
    """Build a complete forensic dossier + collapsible execution/network flow graph for a PID."""
    if fallback_binary == "__ALL_BROWSERS__" or pid == -99:
        from securepc_browser_quic import build_unified_all_browsers_forensic_report
        return build_unified_all_browsers_forensic_report(db=db, lists_dir=lists_dir)

    target = read_proc_snapshot(pid) if pid > 0 else None
    alive = target is not None

    if not target:
        sha256 = compute_file_sha256(fallback_binary) if fallback_binary else ""
        pkg = verify_binary_package(fallback_binary) if fallback_binary else {"status": "unknown", "package": "", "detail": ""}
        target = {
            "pid": pid,
            "ppid": 0,
            "uid": -1,
            "user": "unknown",
            "comm": os.path.basename(fallback_binary) if fallback_binary else "exited",
            "exe": fallback_binary or "unknown",
            "cmdline": fallback_binary or "Process has exited; showing historical DB telemetry",
            "cwd": "",
            "state": "EXITED",
            "threads": 0,
            "started_at": "",
            "service": "historical",
            "container": {},
            "sha256": sha256,
            "package": pkg,
            "capabilities": [],
            "no_new_privs": False,
            "tracer_pid": 0,
            "ld_preload": "",
            "socket_count": 0,
            "stdio_sockets": [],
            "open_files_sample": [],
            "suspicious_maps": [],
            "risk_flags": [],
            "is_frozen": False,
        }

    # Walk parent ancestry chain up to PID 1
    ancestry: list[dict[str, Any]] = []
    cur_ppid = target.get("ppid", 0)
    visited = {pid}
    while cur_ppid > 0 and cur_ppid not in visited and len(ancestry) < 10:
        visited.add(cur_ppid)
        p_snap = read_proc_snapshot(cur_ppid, deep=False)
        if not p_snap:
            break
        ancestry.append({
            "pid": p_snap["pid"],
            "ppid": p_snap["ppid"],
            "comm": p_snap["comm"],
            "exe": p_snap["exe"],
            "user": p_snap["user"],
            "service": p_snap["service"],
            "cmdline": p_snap["cmdline"][:160],
        })
        cur_ppid = p_snap.get("ppid", 0)
    ancestry.reverse()

    # Collect live child processes
    children: list[dict[str, Any]] = []
    if alive:
        for cpid in _find_child_pids(pid):
            cs = read_proc_snapshot(cpid, deep=False)
            if cs:
                children.append({
                    "pid": cs["pid"],
                    "comm": cs["comm"],
                    "exe": cs["exe"],
                    "user": cs["user"],
                    "cmdline": cs["cmdline"][:140],
                    "risk_count": len(cs["risk_flags"]),
                })

    live_sockets = _collect_live_sockets_for_pid(pid) if alive else []
    recent_events: list[dict[str, Any]] = []
    if db is not None and pid > 0:
        try:
            q = db.query_events(pid=pid, limit=40)
            recent_events = q.get("events", [])
        except Exception:
            pass

    # Browser tab attribution if target is a browser
    browser_visits: list[dict[str, str]] = []
    base_exe = os.path.basename(target.get("exe", "").replace(" (deleted)", "")).lower()
    if base_exe in BROWSER_NAMES or target.get("comm", "").lower() in BROWSER_NAMES:
        browser_visits = _read_browser_recent_visits(target.get("user", ""), limit=10)

    # Assemble structured collapsible Flow Graph (nodes + edges)
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, str]] = []

    prev_id = ""
    for anc in ancestry:
        nid = f"anc-{anc['pid']}"
        nodes.append({
            "id": nid,
            "leg": "ancestry",
            "label": f"{anc['comm']} (PID {anc['pid']})",
            "sub": anc["service"] or anc["user"],
            "severity": "neutral",
            "details": anc,
        })
        if prev_id:
            edges.append({"from": prev_id, "to": nid, "label": "spawned"})
        prev_id = nid

    target_id = f"target-{pid}"
    sev = "safe"
    if any(f["severity"] == "critical" for f in target["risk_flags"]):
        sev = "critical"
    elif any(f["severity"] == "high" for f in target["risk_flags"]):
        sev = "warning"
    elif target["is_frozen"]:
        sev = "cyan"

    inst_ts = "—"
    clean_bin_p = (target.get("exe") or "").replace(" (deleted)", "")
    if clean_bin_p and os.path.exists(clean_bin_p):
        try:
            st_b = os.stat(clean_bin_p)
            inst_ts = datetime.datetime.fromtimestamp(st_b.st_ctime, tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
        except Exception:
            pass
    target["installed_at"] = inst_ts

    nodes.append({
        "id": target_id,
        "leg": "target",
        "label": f"{target['comm']} (PID {pid})",
        "sub": f"{target['user']} · {target['service']} · {target['package'].get('status', 'unknown').upper()} · Installed: {inst_ts}",
        "severity": sev,
        "details": target,
    })
    if prev_id:
        edges.append({"from": prev_id, "to": target_id, "label": "execve"})

    for ch in children[:12]:
        cid = f"child-{ch['pid']}"
        nodes.append({
            "id": cid,
            "leg": "children",
            "label": f"{ch['comm']} (PID {ch['pid']})",
            "sub": ch["cmdline"][:60],
            "severity": "warning" if ch["risk_count"] > 0 else "neutral",
            "details": ch,
        })
        edges.append({"from": target_id, "to": cid, "label": "child"})

    seen_endpoints: set[tuple[str, int, str]] = set()
    for ev in recent_events:
        ep_ip = ev["src_ip"] if ev.get("direction") == "INBOUND" else ev["dst_ip"]
        ep_port = int(ev.get("dst_port") or 0)
        ep_key = (ep_ip, ep_port, ev.get("verdict", ""))
        if ep_key in seen_endpoints or len(seen_endpoints) >= 16:
            continue
        seen_endpoints.add(ep_key)
        eid = f"net-{len(seen_endpoints)}"
        v = ev.get("verdict", "ALLOWED")
        n_sev = "critical" if v == "BLOCKED" else ("warning" if v == "FLAGGED" else ("cyan" if ev.get("scope") == "LAN" else "safe"))
        nodes.append({
            "id": eid,
            "leg": "network",
            "label": f"{ev.get('domain') or ep_ip}:{ep_port}",
            "sub": f"{v} · {ev.get('country_label', '')} · {ev.get('proto', '')}",
            "severity": n_sev,
            "details": ev,
        })
        edges.append({"from": target_id, "to": eid, "label": ev.get("direction", "OUT").lower()})

    for idx, vis in enumerate(browser_visits[:6]):
        bid = f"browser-{idx}"
        nodes.append({
            "id": bid,
            "leg": "browser",
            "label": vis["title"] or vis["url"][:48],
            "sub": f"{vis['browser']} @ {vis['visited_at']}",
            "severity": "cyan",
            "details": vis,
        })
        edges.append({"from": bid, "to": target_id, "label": "origin-tab"})

    return {
        "generated_at": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        "alive": alive,
        "target": target,
        "ancestry": ancestry,
        "children": children,
        "live_sockets": live_sockets,
        "recent_events": recent_events[:30],
        "browser_visits": browser_visits,
        "flow_graph": {"nodes": nodes, "edges": edges},
    }


def lookup_virustotal_hash(sha256: str, api_key: str) -> dict[str, Any]:
    """Strictly on-demand VirusTotal v3 file hash lookup over verified TLS 1.2+."""
    cleaned = (sha256 or "").strip().lower()
    if not re.match(r"^[0-9a-f]{64}$", cleaned):
        return {"ok": False, "error": "Invalid SHA-256 hash"}
    if not api_key:
        return {
            "ok": False,
            "configured": False,
            "error": "VirusTotal API key not configured. Add it in Policy & PQC Vault tab (stored PQC-encrypted).",
            "web_url": f"https://www.virustotal.com/gui/file/{cleaned}",
        }
    url = f"https://www.virustotal.com/api/v3/files/{cleaned}"
    req = urllib.request.Request(
        url,
        headers={"x-apikey": api_key, "Accept": "application/json", "User-Agent": "SecurePC-Forensics/2.0"},
    )
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        results = attrs.get("last_analysis_results", {})
        flagged_vendors = [
            {"engine": k, "category": v.get("category", ""), "result": v.get("result", "")}
            for k, v in results.items()
            if v.get("category") in ("malicious", "suspicious")
        ][:20]
        return {
            "ok": True,
            "configured": True,
            "sha256": cleaned,
            "malicious": int(stats.get("malicious", 0)),
            "suspicious": int(stats.get("suspicious", 0)),
            "undetected": int(stats.get("undetected", 0)),
            "harmless": int(stats.get("harmless", 0)),
            "meaningful_name": attrs.get("meaningful_name", ""),
            "reputation": attrs.get("reputation", 0),
            "flagged_vendors": flagged_vendors,
            "web_url": f"https://www.virustotal.com/gui/file/{cleaned}",
        }
    except urllib.error.HTTPError as he:
        if he.code == 404:
            return {
                "ok": True,
                "configured": True,
                "not_found": True,
                "sha256": cleaned,
                "message": "Hash not seen in VirusTotal database (no file was uploaded).",
                "web_url": f"https://www.virustotal.com/gui/file/{cleaned}",
            }
        return {"ok": False, "configured": True, "error": f"VirusTotal HTTP {he.code}: {he.reason}"}
    except Exception as exc:
        return {"ok": False, "configured": True, "error": str(exc)}
