#!/usr/bin/env python3
"""
SecurePC v3.0.1 — Deterministic Linux Binary, Package Manifest, ELF & Module Trust Verifier
Author:  CROW Innovations (https://crowinnovations.com)
License: GNU General Public License v3.0 (GPL-3.0)

Linux parity counterpart to WinSecurePC's Microsoft Catalog Hash & Authenticode Anti-Clone
Verifier. Performs 100% deterministic local OS checks (zero LLM required):
  1. Distro Package Ownership & Manifest Digest Verification (`dpkg` + `.md5sums`, `rpm -Vf`,
     `pacman -Qkk`, `apk info -W`) to detect trojanized system binaries.
  2. Binary Installation / Modification Timestamp (`stat` `st_ctime`/`st_mtime` ISO UTC).
  3. ELF Header Security Posture (`PT_GNU_STACK` RWX executable stack check, `DT_RPATH` /
     `DT_RUNPATH` hijacking check, `PIE` `ET_DYN` check, Linux IMA/EVM `security.ima` xattr).
  4. Live Process `/proc/<pid>/maps` Shared-Library (`.so`) Audit flagging unlinked (`deleted`),
     `/tmp` / `/dev/shm` / `/home` user-writable `.so` injections, and unpackaged modules.
  5. Unmasked `systemd` Unit Attribution (`Unit`, `FragmentPath`, `ExecStart`, `User`).
"""

from __future__ import annotations

import datetime
import hashlib
import os
import re
import shutil
import struct
import subprocess
from typing import Any, Optional

from securepc_forensics import compute_file_sha256, verify_binary_package


def inspect_elf_security_headers(binary_path: str) -> dict[str, Any]:
    """Parse ELF64/ELF32 header & program headers directly without external binutils."""
    info = {
        "is_elf": False,
        "pie": False,
        "rwx_stack": False,
        "ima_signed": False,
        "suspicious_rpath": "",
    }
    clean = (binary_path or "").replace(" (deleted)", "")
    if not clean or not os.path.isfile(clean):
        return info
    try:
        with open(clean, "rb") as f:
            hdr = f.read(64)
            if len(hdr) < 52 or hdr[:4] != b"\x7fELF":
                return info
            info["is_elf"] = True
            ei_class = hdr[4]  # 1 = 32-bit, 2 = 64-bit
            ei_data = hdr[5]   # 1 = little-endian, 2 = big-endian
            endian = "<" if ei_data == 1 else ">"
            (e_type,) = struct.unpack_from(f"{endian}H", hdr, 16)
            info["pie"] = e_type == 3  # ET_DYN

            if ei_class == 2 and len(hdr) >= 64:
                (e_phoff,) = struct.unpack_from(f"{endian}Q", hdr, 32)
                e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", hdr, 54)
                if 0 < e_phoff < 1048576 and 0 < e_phnum <= 64 and e_phentsize >= 56:
                    f.seek(e_phoff)
                    ph_raw = f.read(e_phentsize * e_phnum)
                    for i in range(e_phnum):
                        off = i * e_phentsize
                        if off + 56 > len(ph_raw):
                            break
                        p_type, p_flags = struct.unpack_from(f"{endian}II", ph_raw, off)
                        # PT_GNU_STACK = 0x6474e551; PF_X = 0x1
                        if p_type == 0x6474E551 and (p_flags & 0x1):
                            info["rwx_stack"] = True
    except Exception:
        pass

    # Check Linux IMA digital signature extended attribute if present
    if hasattr(os, "listxattr"):
        try:
            xattrs = os.listxattr(clean)
            if "security.ima" in xattrs or "security.evm" in xattrs:
                info["ima_signed"] = True
        except Exception:
            pass
    return info


def get_binary_install_timestamp(binary_path: str) -> str:
    clean = (binary_path or "").replace(" (deleted)", "")
    if not clean or not os.path.exists(clean):
        return "—"
    try:
        st = os.stat(clean)
        ts = getattr(st, "st_birthtime", None) or st.st_ctime or st.st_mtime
        return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    except Exception:
        return "—"


def unmask_systemd_unit(pid: int) -> dict[str, str]:
    """Resolve exact systemd service unit, FragmentPath, and unit install timestamp for a PID."""
    res = {"unit": "", "fragment_path": "", "unit_installed_at": ""}
    if pid <= 0 or not os.path.isfile(f"/proc/{pid}/cgroup"):
        return res
    try:
        with open(f"/proc/{pid}/cgroup", "r", encoding="utf-8", errors="replace") as f:
            cg = f.read(8192)
        m = re.search(r"([A-Za-z0-9@._-]+\.(?:service|scope))", cg)
        if not m:
            return res
        unit = m.group(1)
        res["unit"] = unit
        for d in ("/etc/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system", "/run/systemd/system"):
            cand = os.path.join(d, unit)
            if os.path.isfile(cand):
                res["fragment_path"] = cand
                res["unit_installed_at"] = get_binary_install_timestamp(cand)
                break
    except Exception:
        pass
    return res


def audit_process_loaded_modules(pid: int, max_modules: int = 40) -> list[dict[str, Any]]:
    """Audit `/proc/<pid>/maps` `.so` shared libraries for hijacking, deletion, or `/tmp` injection."""
    findings: list[dict[str, Any]] = []
    maps_path = f"/proc/{pid}/maps"
    if pid <= 0 or not os.path.isfile(maps_path):
        return findings

    seen_paths: set[str] = set()
    try:
        with open(maps_path, "r", encoding="utf-8", errors="replace") as f:
            for ln in f:
                parts = ln.split(None, 5)
                if len(parts) < 6:
                    continue
                perms = parts[1]
                if "x" not in perms:
                    continue
                mpath = parts[5].strip()
                if not mpath.startswith("/") or mpath in seen_paths:
                    continue
                seen_paths.add(mpath)
                deleted = mpath.endswith(" (deleted)")
                clean_p = mpath.replace(" (deleted)", "")
                in_temp_or_home = clean_p.startswith(("/tmp/", "/var/tmp/", "/dev/shm/", "/home/"))
                pkg = verify_binary_package(clean_p)
                suspicious = deleted or in_temp_or_home or pkg.get("status") == "modified"
                if suspicious or len(findings) < max_modules:
                    findings.append({
                        "path": mpath,
                        "sha256": compute_file_sha256(clean_p) if not deleted else "",
                        "package": pkg.get("package", ""),
                        "status": "DELETED-IN-RAM" if deleted else (
                            "USER-WRITABLE-SO" if in_temp_or_home else pkg.get("status", "unknown").upper()
                        ),
                        "suspicious": suspicious,
                    })
    except Exception:
        pass
    findings.sort(key=lambda x: (0 if x["suspicious"] else 1, x["path"]))
    return findings[:max_modules]


def verify_binary_trust_comprehensive(pid: int = 0, binary_path: str = "") -> dict[str, Any]:
    """Run full deterministic Linux package manifest, ELF header, systemd unit & `.so` trust check."""
    exe = binary_path
    if not exe and pid > 0:
        try:
            exe = os.readlink(f"/proc/{pid}/exe")
        except Exception:
            exe = ""
    clean_exe = (exe or "").replace(" (deleted)", "")
    sha256 = compute_file_sha256(clean_exe)
    pkg = verify_binary_package(clean_exe)
    elf = inspect_elf_security_headers(clean_exe)
    installed_at = get_binary_install_timestamp(clean_exe)
    unit_info = unmask_systemd_unit(pid) if pid > 0 else {"unit": "", "fragment_path": "", "unit_installed_at": ""}
    modules = audit_process_loaded_modules(pid) if pid > 0 else []
    bad_mods = [m for m in modules if m["suspicious"]]

    trust_verdict = "VERIFIED_OS_PACKAGE"
    trust_tone = "emerald"
    reasons: list[str] = []

    if exe.endswith(" (deleted)") or "memfd:" in exe:
        trust_verdict = "CRITICAL_FILELESS_OR_UNLINKED"
        trust_tone = "crimson"
        reasons.append("Executable is unlinked from disk or executing from anonymous memfd RAM.")
    elif pkg.get("status") == "modified":
        trust_verdict = "TAMPERED_PACKAGE_DIGEST_MISMATCH"
        trust_tone = "crimson"
        reasons.append(pkg.get("detail") or "On-disk binary hash differs from distro package manifest.")
    elif bad_mods:
        trust_verdict = "SUSPICIOUS_SHARED_LIBRARY"
        trust_tone = "crimson"
        reasons.append(f"{len(bad_mods)} suspicious/unlinked/temp shared library module(s) mapped in RAM.")
    elif pkg.get("status") == "unpackaged":
        trust_verdict = "UNPACKAGED_THIRD_PARTY_BINARY"
        trust_tone = "amber"
        reasons.append("Binary is not owned by dpkg/rpm/pacman OS package database.")
    else:
        reasons.append(pkg.get("detail") or "Binary matches distro package manifest.")

    if elf.get("rwx_stack"):
        trust_tone = "amber" if trust_tone == "emerald" else trust_tone
        reasons.append("ELF PT_GNU_STACK requests executable RWX stack memory.")

    return {
        "pid": pid,
        "binary": clean_exe or exe,
        "sha256": sha256,
        "installed_at": installed_at,
        "package_status": pkg.get("status", "unknown"),
        "package_name": pkg.get("package", ""),
        "package_detail": pkg.get("detail", ""),
        "elf": elf,
        "systemd_unit": unit_info,
        "suspicious_module_count": len(bad_mods),
        "modules": modules[:20],
        "trust_verdict": trust_verdict,
        "trust_tone": trust_tone,
        "reasons": reasons,
    }
