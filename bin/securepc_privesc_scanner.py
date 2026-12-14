#!/usr/bin/env python3
"""
SecurePC — SUID/SGID, Capabilities, Sudoers & Userspace Root Privilege Escalation Scanner
Author:  CROW Innovations (https://crowinnovations.com)
License: GNU General Public License v3.0 (GPL-3.0)
GitHub:  https://github.com/CROWInnovations/SecurePC

Audits Linux endpoints for local privilege escalation (LPE) exposure:
  1. SUID (04000) & SGID (02000) binaries across system & userspace trees,
     classified against GTFOBins shell/exec escape lists, OS package manifests
     (dpkg/rpm), writability, and unexpected paths.
  2. Linux File Capabilities (cap_setuid, cap_sys_admin, cap_dac_override, etc.)
     via getcap that grant root-equivalent privileges without SUID bits.
  3. Root-owned executables/scripts inside user space (/home/*, /tmp, /var/tmp,
     /dev/shm, /opt, /usr/local/bin) and user-writable files referenced by root
     systemd services, cron jobs, or /etc/ld.so.preload.
  4. /etc/sudoers & /etc/sudoers.d/* audit for NOPASSWD rules, GTFOBins sudo
     escapes, user-space targets, wildcards, and LD_PRELOAD/SETENV exposure.
"""

from __future__ import annotations

import datetime
import grp
import os
import pwd
import re
import shutil
import stat
import subprocess
import time
from typing import Any

from securepc_forensics import compute_file_sha256, verify_binary_package


# Binaries that can spawn a root shell, execute arbitrary commands, or read/write root files when SUID/sudo
GTFOBINS_HIGH_RISK = {
    "ash", "awk", "base32", "base64", "bash", "busybox", "cat", "chmod", "chown",
    "chroot", "cp", "crontab", "csh", "curl", "cut", "dash", "dd", "diff", "docker",
    "ed", "emacs", "env", "expect", "find", "fish", "flock", "ftp", "gawk", "gcc",
    "gdb", "git", "grep", "head", "ionice", "journalctl", "ksh", "ld.so", "less",
    "ltrace", "lua", "lxc", "make", "mawk", "more", "mv", "mysql", "nano", "nawk",
    "nc", "ncat", "netcat", "nice", "nmap", "node", "nodejs", "nohup", "od",
    "openssl", "perl", "php", "pip", "pip3", "podman", "psql", "python", "python2",
    "python3", "rsync", "ruby", "scp", "sed", "setarch", "sh", "socat", "sort",
    "sqlite3", "ssh", "stdbuf", "strace", "strings", "systemctl", "tail", "tar",
    "taskset", "tclsh", "tcsh", "tee", "tftp", "time", "timeout", "uniq", "unshare",
    "unzip", "vi", "vim", "watch", "wget", "xargs", "xxd", "zip", "zsh",
}

# Expected baseline OS-packaged SUID/SGID utilities on Debian/Kali/Ubuntu/RHEL
EXPECTED_BASELINE_SUID = {
    "sudo", "su", "passwd", "chsh", "chfn", "gpasswd", "newgrp", "mount", "umount",
    "fusermount", "fusermount3", "pkexec", "unix_chkpwd", "ssh-keysign", "crontab",
    "dbus-daemon-launch-helper", "polkit-agent-helper-1", "chrome-sandbox",
    "bwrap", "newuidmap", "newgidmap", "chage", "expiry", "wall", "write",
    "bsd-write", "at", "kismet_cap_linux_wifi", "dumpcap", "ntfs-3g", "pppd",
    "Xorg.wrap", "ssh-agent", "pam_extrausers_chkpwd", "utempter",
}

DANGEROUS_CAPS = {
    "cap_setuid": ("critical", "Can call setuid(0) to obtain immediate root shell"),
    "cap_setgid": ("high", "Can switch to privileged group IDs (root/shadow/docker)"),
    "cap_sys_admin": ("critical", "Near-root privilege (mount, namespace, cgroup escape)"),
    "cap_dac_override": ("critical", "Bypasses all file read/write/execute permission checks"),
    "cap_dac_read_search": ("high", "Can read any file on disk including /etc/shadow & PQC keys"),
    "cap_sys_ptrace": ("critical", "Can inject code into any running root process"),
    "cap_sys_module": ("critical", "Can load arbitrary kernel modules"),
    "cap_chown": ("high", "Can chown /etc/shadow or binaries to attacker"),
    "cap_fowner": ("high", "Can chmod arbitrary root-owned files"),
    "cap_bpf": ("high", "Can attach privileged eBPF programs"),
    "cap_net_admin": ("medium", "Can modify firewall rules, routes, and network interfaces"),
    "cap_net_raw": ("medium", "Can sniff raw packets and forge network traffic"),
}

USERSPACE_PREFIXES = ("/home/", "/tmp/", "/var/tmp/", "/dev/shm/", "/usr/local/", "/opt/")


def _owner_names(st: os.stat_result) -> tuple[str, str]:
    try:
        u = pwd.getpwuid(st.st_uid).pw_name
    except Exception:
        u = str(st.st_uid)
    try:
        g = grp.getgrgid(st.st_gid).gr_name
    except Exception:
        g = str(st.st_gid)
    return u, g


def _is_nonroot_writable(path: str, st: os.stat_result | None = None) -> tuple[bool, str]:
    try:
        st = st or os.stat(path)
    except OSError:
        return False, ""
    mode = st.st_mode
    reasons = []
    if mode & stat.S_IWOTH:
        reasons.append("world-writable (o+w)")
    if (mode & stat.S_IWGRP) and st.st_gid != 0:
        reasons.append(f"non-root group-writable (gid={st.st_gid})")
    if st.st_uid != 0 and (mode & stat.S_IWUSR):
        reasons.append(f"owned & writable by non-root uid={st.st_uid}")
    # Also check parent directory writability for swap/rename attacks
    parent = os.path.dirname(os.path.abspath(path))
    try:
        pst = os.stat(parent)
        if pst.st_uid != 0 and (pst.st_mode & stat.S_IWUSR):
            reasons.append(f"parent dir owned by non-root uid={pst.st_uid}")
        elif (pst.st_mode & stat.S_IWOTH) and not (pst.st_mode & stat.S_ISVTX):
            reasons.append("parent dir world-writable without sticky bit")
    except OSError:
        pass
    return (len(reasons) > 0), "; ".join(reasons)


def _match_gtfobin(base_name: str) -> bool:
    low = base_name.lower()
    if low in GTFOBINS_HIGH_RISK:
        return True
    # Strip trailing version suffix (e.g. python3.14, perl5.38, gcc-14)
    stripped = re.sub(r"[\d.-]+$", "", low)
    return stripped in GTFOBINS_HIGH_RISK


def _batch_dpkg_lookup(paths: list[str]) -> dict[str, dict[str, Any]]:
    """Resolve OS package ownership AND verify on-disk manifest digest across dpkg/rpm/pacman."""
    out: dict[str, dict[str, Any]] = {}
    if not paths:
        return out
    if not shutil.which("dpkg"):
        for p in paths:
            if p and p.startswith("/"):
                out[p] = verify_binary_package(p)
        return out
    import hashlib
    query_list: list[str] = []
    alias_to_orig: dict[str, str] = {}
    for p in paths:
        if not p or not p.startswith("/"):
            continue
        out[p] = {"status": "unpackaged", "package": "", "detail": "Not owned by any OS package"}
        for cand in dict.fromkeys((p, p.replace("/usr/", "/", 1))):
            query_list.append(cand)
            alias_to_orig[cand] = p
    if not query_list:
        return out
    try:
        res = subprocess.run(["dpkg", "-S"] + query_list, capture_output=True, text=True, timeout=6.0)
        for line in (res.stdout or "").splitlines():
            if ": " not in line:
                continue
            pkg_raw, fpath = line.split(": ", 1)
            fpath = fpath.strip()
            orig = alias_to_orig.get(fpath)
            if orig:
                pkg = pkg_raw.split(",")[0].split(":")[0].strip()
                arch_raw = pkg_raw.split(",")[0].strip()
                entry = {"status": "packaged", "package": pkg, "detail": f"Owned by OS package '{pkg}'"}
                rel = fpath.lstrip("/")
                for md5_file in dict.fromkeys((
                    f"/var/lib/dpkg/info/{arch_raw}.md5sums",
                    f"/var/lib/dpkg/info/{pkg}.md5sums",
                    f"/var/lib/dpkg/info/{pkg}:amd64.md5sums",
                    f"/var/lib/dpkg/info/{pkg}:arm64.md5sums",
                )):
                    if os.path.isfile(md5_file) and os.path.isfile(orig):
                        matched_rel = False
                        with open(md5_file, "r", encoding="utf-8", errors="replace") as mf:
                            for ml in mf:
                                parts = ml.strip().split(None, 1)
                                if len(parts) == 2 and parts[1].lstrip("/") in (rel, orig.lstrip("/")):
                                    matched_rel = True
                                    mh = hashlib.md5(usedforsecurity=False)
                                    with open(orig, "rb") as bf:
                                        for chunk in iter(lambda: bf.read(65536), b""):
                                            mh.update(chunk)
                                    if mh.hexdigest() == parts[0].lower():
                                        entry = {"status": "verified", "package": pkg, "detail": f"Verified against dpkg manifest ({pkg})"}
                                    else:
                                        entry = {"status": "modified", "package": pkg, "detail": f"ALERT: On-disk SUID/SGID binary differs from dpkg manifest ({pkg})"}
                                    break
                        if matched_rel:
                            break
                out[orig] = entry
    except Exception:
        pass
    return out


def scan_suid_sgid(max_files: int = 80000) -> list[dict[str, Any]]:
    """Scan system & userspace directories for SUID/SGID binaries and classify risk."""
    roots = [
        "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/libexec",
        "/usr/local", "/opt", "/home", "/tmp", "/var/tmp", "/dev/shm",
    ]
    raw_hits: list[tuple[str, str, os.stat_result, bool, bool, bool]] = []
    seen_real: set[str] = set()
    visited_dirs: set[tuple[int, int]] = set()
    scanned = 0

    for root in roots:
        if not os.path.isdir(root):
            continue
        is_userspace_root = root in ("/home", "/tmp", "/var/tmp", "/dev/shm", "/usr/local", "/opt")
        max_depth = 3 if root == "/home" else 5
        base_depth = root.rstrip("/").count("/")

        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            depth = dirpath.rstrip("/").count("/") - base_depth
            if depth >= max_depth:
                dirnames[:] = []
            if root == "/home":
                dirnames[:] = [
                    d for d in dirnames
                    if d not in (".git", "node_modules", ".cache", "__pycache__", ".npm", ".cargo", ".rustup", ".venv", "venv")
                ]
            try:
                dst = os.stat(dirpath)
                dkey = (dst.st_dev, dst.st_ino)
                if dkey in visited_dirs:
                    dirnames[:] = []
                    continue
                visited_dirs.add(dkey)
            except OSError:
                dirnames[:] = []
                continue

            for fn in filenames:
                scanned += 1
                if scanned > max_files:
                    break
                full = os.path.join(dirpath, fn)
                try:
                    st = os.lstat(full)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue
                is_suid = bool(st.st_mode & stat.S_ISUID)
                is_sgid = bool(st.st_mode & stat.S_ISGID)
                if not (is_suid or is_sgid):
                    continue
                real = os.path.realpath(full)
                if real in seen_real:
                    continue
                seen_real.add(real)
                raw_hits.append((full, real, st, is_suid, is_sgid, is_userspace_root))

    pkg_map = _batch_dpkg_lookup([r[1] for r in raw_hits])
    findings: list[dict[str, Any]] = []

    for full, real, st, is_suid, is_sgid, is_userspace_root in raw_hits:
        owner, group = _owner_names(st)
        perm_oct = oct(stat.S_IMODE(st.st_mode))
        base = os.path.basename(real)
        in_userspace = any(real.startswith(p) or full.startswith(p) for p in USERSPACE_PREFIXES)
        writable, write_reason = _is_nonroot_writable(full, st)
        is_gtfo = _match_gtfobin(base)
        pkg = pkg_map.get(real) or {"status": "unknown", "package": "", "detail": ""}
        sha = compute_file_sha256(real)

        reasons: list[str] = []
        sev = "info"

        if writable:
            sev = "critical"
            reasons.append(f"SUID/SGID file is writable by non-root ({write_reason})")
        if in_userspace and not (base == "chrome-sandbox" and pkg.get("status") == "verified" and not writable):
            sev = "critical"
            reasons.append("SUID/SGID binary located inside user-space directory")
        if is_suid and st.st_uid == 0 and is_gtfo and base not in ("crontab", "at"):
            sev = "critical"
            reasons.append(f"GTFOBins root shell/command escape binary ({base}) has SUID root bit")
        if pkg.get("status") == "modified":
            sev = "critical"
            reasons.append(pkg.get("detail", "Binary modified vs OS package manifest"))
        elif pkg.get("status") == "unpackaged" and is_suid and st.st_uid == 0:
            sev = "high" if sev != "critical" else "critical"
            reasons.append("SUID root binary is not owned by any OS package")
        elif is_suid and st.st_uid == 0 and base not in EXPECTED_BASELINE_SUID:
            sev = "medium" if sev == "info" else sev
            reasons.append("Non-standard SUID root binary outside standard distro baseline")

        if not reasons:
            reasons.append("Expected OS-packaged baseline SUID/SGID utility")

        findings.append({
            "category": "SUID/SGID",
            "severity": sev,
            "path": full,
            "real_path": real,
            "binary": base,
            "bits": ("SUID+SGID" if (is_suid and is_sgid) else ("SUID" if is_suid else "SGID")),
            "mode": perm_oct,
            "owner": f"{owner}:{group}",
            "uid": st.st_uid,
            "in_userspace": in_userspace or is_userspace_root,
            "gtfobin": is_gtfo,
            "package_status": pkg.get("status", "unknown"),
            "package": pkg.get("package", ""),
            "sha256": sha,
            "reason": "; ".join(reasons),
        })

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "info": 3}
    findings.sort(key=lambda x: (sev_rank.get(x["severity"], 9), x["path"]))
    return findings


def scan_file_capabilities() -> list[dict[str, Any]]:
    """Scan system and local binary trees for Linux file capabilities (getcap)."""
    findings: list[dict[str, Any]] = []
    getcap = shutil.which("getcap") or ("/usr/sbin/getcap" if os.path.isfile("/usr/sbin/getcap") else "")
    if not getcap:
        return findings

    scan_dirs = [d for d in ("/usr/bin", "/usr/sbin", "/usr/local", "/opt") if os.path.isdir(d)]
    raw_caps: list[tuple[str, str]] = []
    for d in scan_dirs:
        try:
            res = subprocess.run([getcap, "-r", d], capture_output=True, text=True, timeout=5.0)
        except Exception:
            continue
        for line in res.stdout.splitlines():
            line = line.strip()
            if not line or " " not in line:
                continue
            parts = line.rsplit(None, 1)
            if len(parts) == 2:
                raw_caps.append((parts[0].strip(), parts[1].strip()))

    pkg_map = _batch_dpkg_lookup([p for p, _ in raw_caps])
    for fpath, caps_str in raw_caps:
        caps_low = caps_str.lower()
        sev = "info"
        reasons = []
        for cname, (csev, cdesc) in DANGEROUS_CAPS.items():
            if cname in caps_low:
                reasons.append(f"{cname}: {cdesc}")
                if csev == "critical" or (csev == "high" and sev != "critical") or (csev == "medium" and sev == "info"):
                    sev = csev
        if any(fpath.startswith(p) for p in USERSPACE_PREFIXES):
            sev = "critical"
            reasons.append("Privileged capability set on user-space binary")
        base = os.path.basename(fpath)
        if _match_gtfobin(base) and sev in ("high", "critical"):
            sev = "critical"
            reasons.append(f"GTFOBins interpreter/tool '{base}' carries elevated file capabilities")
        findings.append({
            "category": "CAPABILITY",
            "severity": sev,
            "path": fpath,
            "binary": base,
            "bits": caps_str,
            "mode": "xattr",
            "owner": "root:root",
            "in_userspace": any(fpath.startswith(p) for p in USERSPACE_PREFIXES),
            "gtfobin": _match_gtfobin(base),
            "package_status": (pkg_map.get(fpath) or {}).get("status", "unknown"),
            "sha256": compute_file_sha256(fpath),
            "reason": "; ".join(reasons) or f"File capabilities assigned: {caps_str}",
        })
    return findings


def scan_userspace_root_files() -> list[dict[str, Any]]:
    """Find root-owned executables/scripts inside user space and user-writable targets used by root services/cron."""
    findings: list[dict[str, Any]] = []
    seen: set[str] = set()

    # 1. Root-owned executable files inside /home/*, /tmp, /var/tmp, /dev/shm
    user_roots = ["/home", "/tmp", "/var/tmp", "/dev/shm"]
    for root in user_roots:
        if not os.path.isdir(root):
            continue
        base_depth = root.rstrip("/").count("/")
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            depth = dirpath.rstrip("/").count("/") - base_depth
            if depth >= 4:
                dirnames[:] = []
            if root == "/home":
                dirnames[:] = [
                    d for d in dirnames
                    if d not in (".git", "node_modules", ".cache", "__pycache__", ".npm", ".cargo", ".rustup")
                ]
            for fn in filenames:
                full = os.path.join(dirpath, fn)
                try:
                    st = os.lstat(full)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue
                is_exec = bool(st.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))
                if st.st_uid == 0 and is_exec:
                    if full in seen:
                        continue
                    seen.add(full)
                    writable, w_reason = _is_nonroot_writable(full, st)
                    is_suid = bool(st.st_mode & (stat.S_ISUID | stat.S_ISGID))
                    base = os.path.basename(full)
                    sev = "critical" if (is_suid or writable) else "high"
                    reason = "Root-owned executable inside user space"
                    if writable:
                        reason += f" — WRITABLE/SWAPPABLE by non-root ({w_reason})"
                    if _match_gtfobin(base):
                        reason += f" (GTFOBins tool: {base})"
                    findings.append({
                        "category": "USERSPACE-ROOT",
                        "severity": sev,
                        "path": full,
                        "binary": base,
                        "bits": "ROOT+EXEC" + ("+SUID" if is_suid else ""),
                        "mode": oct(stat.S_IMODE(st.st_mode)),
                        "owner": "root",
                        "in_userspace": True,
                        "gtfobin": _match_gtfobin(base),
                        "package_status": "userspace",
                        "sha256": compute_file_sha256(full),
                        "reason": reason,
                    })

    # 2. Check /usr/local/bin & /usr/local/sbin & /opt for root-owned or world-writable executables modifiable by non-root
    for extra_dir in ("/usr/local/bin", "/usr/local/sbin", "/opt"):
        if not os.path.isdir(extra_dir):
            continue
        for dirpath, dirnames, filenames in os.walk(extra_dir, followlinks=False):
            if dirpath.count("/") - extra_dir.count("/") >= 3:
                dirnames[:] = []
            for fn in filenames:
                full = os.path.join(dirpath, fn)
                try:
                    st = os.stat(full)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode) or not (st.st_mode & 0o111):
                    continue
                is_world_w = bool(st.st_mode & stat.S_IWOTH)
                writable, w_reason = _is_nonroot_writable(full, st)
                if ((st.st_uid == 0 and writable) or is_world_w) and full not in seen:
                    seen.add(full)
                    findings.append({
                        "category": "WRITABLE-PATH-EXEC",
                        "severity": "critical" if st.st_uid == 0 else "high",
                        "path": full,
                        "binary": os.path.basename(full),
                        "bits": "ROOT+WRITABLE" if st.st_uid == 0 else "WORLD-WRITABLE",
                        "mode": oct(stat.S_IMODE(st.st_mode)),
                        "owner": _owner_names(st)[0],
                        "in_userspace": True,
                        "gtfobin": _match_gtfobin(os.path.basename(full)),
                        "package_status": "local",
                        "sha256": compute_file_sha256(full),
                        "reason": f"Executable in privileged path ({extra_dir}) can be modified/hijacked by non-root ({w_reason})",
                    })

    # 3. Check root systemd services & cron jobs pointing to user-space or non-root-writable binaries
    service_files = []
    if os.path.isdir("/etc/systemd/system"):
        for fn in os.listdir("/etc/systemd/system"):
            if fn.endswith(".service"):
                service_files.append(os.path.join("/etc/systemd/system", fn))
    for sf in service_files:
        try:
            with open(sf, "r", encoding="utf-8", errors="replace") as fh:
                txt = fh.read()
        except OSError:
            continue
        runs_as_root = True
        for ln in txt.splitlines():
            s = ln.strip()
            if s.startswith("User=") and s.split("=", 1)[1].strip() not in ("root", "0", ""):
                runs_as_root = False
        if not runs_as_root:
            continue
        for ln in txt.splitlines():
            s = ln.strip()
            if not s.startswith(("ExecStart=", "ExecStartPre=", "ExecStartPost=", "ExecReload=")):
                continue
            val = s.split("=", 1)[1].strip().lstrip("-+@!:")
            exe = val.split()[0] if val.split() else ""
            if not exe.startswith("/"):
                continue
            writable, w_reason = _is_nonroot_writable(exe)
            in_user = exe.startswith(("/home/", "/tmp/", "/var/tmp/", "/dev/shm/"))
            if in_user or writable:
                findings.append({
                    "category": "ROOT-SERVICE-TARGET",
                    "severity": "critical",
                    "path": exe,
                    "binary": os.path.basename(exe),
                    "bits": "SYSTEMD-ROOT",
                    "mode": os.path.basename(sf),
                    "owner": "root",
                    "in_userspace": in_user,
                    "gtfobin": _match_gtfobin(os.path.basename(exe)),
                    "package_status": "systemd-unit",
                    "sha256": compute_file_sha256(exe),
                    "reason": f"Root systemd unit '{os.path.basename(sf)}' executes user-space or writable target ({w_reason or 'located in user space'})",
                })

    # 4. Check /etc/ld.so.preload
    if os.path.isfile("/etc/ld.so.preload"):
        try:
            with open("/etc/ld.so.preload", "r", encoding="utf-8", errors="replace") as fh:
                preload_txt = fh.read().strip()
            if preload_txt:
                findings.append({
                    "category": "LD-PRELOAD",
                    "severity": "critical",
                    "path": "/etc/ld.so.preload",
                    "binary": "ld.so.preload",
                    "bits": "GLOBAL-HOOK",
                    "mode": "0644",
                    "owner": "root",
                    "in_userspace": False,
                    "gtfobin": False,
                    "package_status": "config",
                    "sha256": compute_file_sha256("/etc/ld.so.preload"),
                    "reason": f"Global /etc/ld.so.preload active (injects into every binary): {preload_txt[:120]}",
                })
        except OSError:
            pass

    return findings


def scan_sudoers() -> list[dict[str, Any]]:
    """Audit /etc/sudoers and /etc/sudoers.d/* for NOPASSWD, GTFOBins escapes, and user-space targets."""
    findings: list[dict[str, Any]] = []
    files = []
    if os.path.isfile("/etc/sudoers"):
        files.append("/etc/sudoers")
    if os.path.isdir("/etc/sudoers.d"):
        for fn in sorted(os.listdir("/etc/sudoers.d")):
            if fn.endswith("~") or "." in fn and fn.startswith("."):
                continue
            full = os.path.join("/etc/sudoers.d", fn)
            if os.path.isfile(full):
                files.append(full)

    for sfile in files:
        try:
            with open(sfile, "r", encoding="utf-8", errors="replace") as f:
                raw_lines = f.readlines()
        except OSError:
            continue

        for lineno, raw in enumerate(raw_lines, start=1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue

            if line.startswith("Defaults"):
                if "LD_PRELOAD" in line or "LD_LIBRARY_PATH" in line:
                    findings.append({
                        "category": "SUDOERS",
                        "severity": "critical",
                        "path": f"{sfile}:{lineno}",
                        "binary": "sudoers",
                        "bits": "ENV-KEEP",
                        "mode": "sudoers",
                        "owner": "root",
                        "in_userspace": False,
                        "gtfobin": False,
                        "package_status": "sudoers",
                        "sha256": "",
                        "reason": f"Dangerous sudo env_keep allows library injection: {line[:140]}",
                    })
                continue

            if "=" not in line:
                continue

            principal = line.split()[0]
            if principal in ("root", "%root"):
                continue

            has_nopasswd = "NOPASSWD:" in line
            has_setenv = "SETENV:" in line
            rhs = line.split("=", 1)[1].strip()
            has_all = bool(re.search(r"(?:^|[:,\s])ALL(?:\s|,|$)", rhs))

            # Extract explicit command paths from sudo rule
            cmd_paths = re.findall(r"(/[A-Za-z0-9_./+-]+)", rhs)
            gtfo_hits = [os.path.basename(p) for p in cmd_paths if _match_gtfobin(os.path.basename(p))]
            userspace_hits = [p for p in cmd_paths if any(p.startswith(up) for up in USERSPACE_PREFIXES)]
            writable_hits = [p for p in cmd_paths if os.path.exists(p) and _is_nonroot_writable(p)[0]]
            has_wildcard = "*" in rhs

            sev = "info"
            reasons: list[str] = []

            if has_nopasswd and has_all:
                sev = "critical"
                reasons.append(f"Passwordless full root (NOPASSWD: ALL) granted to '{principal}'")
            if writable_hits:
                sev = "critical"
                reasons.append(f"Sudo rule executes non-root writable target: {', '.join(writable_hits[:3])}")
            if userspace_hits:
                sev = "critical" if has_nopasswd else ("high" if sev != "critical" else "critical")
                reasons.append(f"Sudo rule executes user-space path: {', '.join(userspace_hits[:3])}")
            if gtfo_hits:
                sev = "critical" if has_nopasswd else ("high" if sev != "critical" else "critical")
                reasons.append(f"Sudo rule allows GTFOBins shell/exec escape tool(s): {', '.join(sorted(set(gtfo_hits))[:5])}")
            if has_setenv:
                sev = "high" if sev not in ("critical",) else "critical"
                reasons.append("SETENV permitted (may allow LD_PRELOAD/PYTHONPATH abuse)")
            if has_nopasswd and not reasons:
                sev = "high"
                reasons.append(f"NOPASSWD sudo rule granted to '{principal}'")
            if has_wildcard and cmd_paths:
                sev = "medium" if sev == "info" else sev
                reasons.append("Wildcard (*) in sudo command arguments (check for flag/path injection)")

            if reasons:
                findings.append({
                    "category": "SUDOERS",
                    "severity": sev,
                    "path": f"{sfile}:{lineno}",
                    "binary": principal,
                    "bits": "NOPASSWD" if has_nopasswd else "SUDO",
                    "mode": "sudoers",
                    "owner": principal,
                    "in_userspace": bool(userspace_hits),
                    "gtfobin": bool(gtfo_hits),
                    "package_status": "sudoers",
                    "sha256": "",
                    "reason": "; ".join(reasons) + f" | Rule: {line[:140]}",
                })

    return findings


def run_full_privesc_audit() -> dict[str, Any]:
    """Run complete SUID/SGID, File Capabilities, Userspace Root, and Sudoers LPE audit."""
    t0 = time.time()
    suid_items = scan_suid_sgid()
    cap_items = scan_file_capabilities()
    user_root_items = scan_userspace_root_files()
    sudo_items = scan_sudoers()

    all_findings = suid_items + cap_items + user_root_items + sudo_items
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "info": 3}
    all_findings.sort(key=lambda x: (sev_rank.get(x["severity"], 9), x["category"], x["path"]))

    counts = {
        "total": len(all_findings),
        "critical": sum(1 for f in all_findings if f["severity"] == "critical"),
        "high": sum(1 for f in all_findings if f["severity"] == "high"),
        "medium": sum(1 for f in all_findings if f["severity"] == "medium"),
        "info": sum(1 for f in all_findings if f["severity"] == "info"),
        "suid_sgid": len(suid_items),
        "capabilities": len(cap_items),
        "userspace_root": len(user_root_items),
        "sudoers": len(sudo_items),
    }

    return {
        "scanned_at": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        "duration_s": round(time.time() - t0, 2),
        "running_as_root": os.geteuid() == 0,
        "counts": counts,
        "findings": all_findings,
    }


if __name__ == "__main__":
    import json
    print(json.dumps(run_full_privesc_audit(), indent=2))
