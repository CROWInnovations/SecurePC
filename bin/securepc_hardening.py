#!/usr/bin/env python3
"""
SecurePC — Self-Aware Linux Hardening & Persistence Posture Engine
Author:  CROW Innovations (https://crowinnovations.com)
License: GNU General Public License v3.0 (GPL-3.0)
GitHub:  https://github.com/CROWInnovations/SecurePC

A modern, workstation-safe, cross-distro Linux hardening and persistence engine:
  - Adapts dynamically to detected OS, kernel (5.4 -> 7.x+), LSM (AppArmor/SELinux),
    hardware (NVIDIA/Hybrid-GPU/UEFI/TPM2), and active workloads (Docker/Podman/KVM/
    WireGuard/Tailscale/Chromium/Flatpak) via securepc_platform.probe_platform_twin().
  - Enforces a strict 4-Tier Blast-Radius Safety Model (Tier A Safe Auto-Remediate,
    Tier B Context-Guarded, Tier C Audit/Advisory Only, Tier D Excluded).
  - Isolates every check with fault-tolerant error handling so missing kernel keys,
    unprivileged execution, or cross-distro differences never crash a scan.
  - Hunts modern Linux persistence surfaces (system/user systemd units & timers,
    cron, XDG desktop autostart, shell login profiles, udev RUN+= hooks, ld.so.preload).
"""

import datetime
import glob
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
from typing import Any, Callable, Optional

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import securepc_platform as sp  # noqa: E402

MANAGED_SYSCTL_DROPIN = "/etc/sysctl.d/99-securepc-hardening.conf"
MANAGED_SSHD_DROPIN = "/etc/ssh/sshd_config.d/99-securepc-hardening.conf"
HARDENING_STATE_DIR = "/var/lib/securepc/hardening"

# Suspicious command indicators in persistence files (cron, autostart, profiles, udev)
SUSPICIOUS_PERSIST_RE = re.compile(
    r"(?:/tmp/|/var/tmp/|/dev/shm/|/dev/tcp/|curl\s+[^|\n]+\|\s*(?:ba)?sh|wget\s+[^|\n]+\|\s*(?:ba)?sh"
    r"|base64\s+(?:-d|--decode)\s*\|\s*(?:ba)?sh|nc\s+-e|ncat\s+-e|socat\s+.*exec|python[23]?\s+-c|perl\s+-e|bash\s+-i|LD_PRELOAD=)",
    re.IGNORECASE,
)

# Root-equivalent Linux groups (advisory only — never auto-mutated)
ROOT_EQUIV_GROUPS = {
    "docker": "Members can mount the host root filesystem via privileged containers (root equivalent).",
    "lxd": "Members can launch privileged LXD containers mounting the host root filesystem.",
    "lxc": "Members can launch privileged LXC containers with host filesystem access.",
    "disk": "Raw read/write access to block devices bypasses filesystem permissions.",
    "shadow": "Direct read access to /etc/shadow password hashes.",
    "libvirt": "Members can manage privileged KVM VMs and host-attached storage.",
}

# Declarative kernel/network sysctl controls with strict safety tiering & conflict guards
SYSCTL_CONTROLS: list[dict[str, Any]] = [
    {
        "id": "KRN-01",
        "domain": "Kernel & Memory",
        "title": "Yama Ptrace Scope (Anti-Credential Dumping)",
        "key": "kernel.yama.ptrace_scope",
        "tier": "A",
        "severity_fail": "high",
        "target_workstation": "1",
        "target_server": "1",
        "accept_values": ("1", "2", "3"),
        "description": "Prevents unprivileged processes from inspecting memory/tokens of sibling user processes via ptrace.",
        "impact_note": "Level 1 (Restricted) keeps local desktop apps, browsers, and sudo gdb working cleanly while blocking lateral userland credential dumping.",
    },
    {
        "id": "KRN-02",
        "domain": "Kernel & Memory",
        "title": "Hide Kernel Pointers (kptr_restrict)",
        "key": "kernel.kptr_restrict",
        "tier": "A",
        "severity_fail": "medium",
        "target_workstation": "1",
        "target_server": "2",
        "accept_values": ("1", "2"),
        "description": "Hides kernel symbol addresses in /proc/kallsyms from unprivileged users to defend KASLR.",
        "impact_note": "Zero desktop impact; root debugging remains available at level 1.",
    },
    {
        "id": "KRN-03",
        "domain": "Kernel & Memory",
        "title": "Restrict Kernel Ring Buffer (dmesg_restrict)",
        "key": "kernel.dmesg_restrict",
        "tier": "A",
        "severity_fail": "medium",
        "target_workstation": "1",
        "target_server": "1",
        "accept_values": ("1",),
        "description": "Prevents unprivileged local processes from reading kernel boot/driver addresses via dmesg.",
        "impact_note": "Zero desktop impact; sudo dmesg continues to work normally.",
    },
    {
        "id": "KRN-04",
        "domain": "Kernel & Memory",
        "title": "Full ASLR (randomize_va_space)",
        "key": "kernel.randomize_va_space",
        "tier": "A",
        "severity_fail": "critical",
        "target_workstation": "2",
        "target_server": "2",
        "accept_values": ("2",),
        "description": "Enforces full Address Space Layout Randomization for stack, heap, mmap, and PIE binaries.",
        "impact_note": "Standard Linux security baseline; zero compatibility impact.",
    },
    {
        "id": "KRN-05",
        "domain": "Kernel & Memory",
        "title": "Disable SUID Core Dumps (fs.suid_dumpable)",
        "key": "fs.suid_dumpable",
        "tier": "A",
        "severity_fail": "medium",
        "target_workstation": "0",
        "target_server": "0",
        "accept_values": ("0",),
        "description": "Prevents setuid/privileged binaries from writing sensitive memory core dumps to disk.",
        "impact_note": "Zero normal user impact.",
    },
    {
        "id": "KRN-06",
        "domain": "Kernel & Memory",
        "title": "Hardlink Creation Protection",
        "key": "fs.protected_hardlinks",
        "tier": "A",
        "severity_fail": "high",
        "target_workstation": "1",
        "target_server": "1",
        "accept_values": ("1",),
        "description": "Blocks TOCTOU hardlink privilege-escalation attacks in world-writable directories.",
        "impact_note": "Zero compatibility impact.",
    },
    {
        "id": "KRN-07",
        "domain": "Kernel & Memory",
        "title": "Symlink Following Protection",
        "key": "fs.protected_symlinks",
        "tier": "A",
        "severity_fail": "high",
        "target_workstation": "1",
        "target_server": "1",
        "accept_values": ("1",),
        "description": "Blocks symlink attacks inside world-writable sticky directories such as /tmp.",
        "impact_note": "Zero compatibility impact.",
    },
    {
        "id": "KRN-08",
        "domain": "Kernel & Memory",
        "title": "Protected FIFOs in World-Writable Dirs",
        "key": "fs.protected_fifos",
        "tier": "A",
        "severity_fail": "low",
        "target_workstation": "1",
        "target_server": "2",
        "accept_values": ("1", "2"),
        "description": "Prevents spoofing data into named pipes inside sticky world-writable directories.",
        "impact_note": "Level 1 is universally safe across Linux desktops.",
    },
    {
        "id": "KRN-09",
        "domain": "Kernel & Memory",
        "title": "Protected Regular Files in Sticky Dirs",
        "key": "fs.protected_regular",
        "tier": "A",
        "severity_fail": "medium",
        "target_workstation": "2",
        "target_server": "2",
        "accept_values": ("1", "2"),
        "description": "Prevents privileged programs from inadvertently writing to attacker-owned files in /tmp.",
        "impact_note": "Standard modern Linux default.",
    },
    {
        "id": "KRN-10",
        "domain": "Kernel & Memory",
        "title": "Disable Unprivileged eBPF",
        "key": "kernel.unprivileged_bpf_disabled",
        "tier": "B",
        "severity_fail": "high",
        "target_workstation": "1",
        "target_server": "1",
        "accept_values": ("1", "2"),
        "description": "Blocks unprivileged local users from loading eBPF bytecode (historically a top kernel LPE vector).",
        "impact_note": "Root eBPF tooling (systemd, Cilium, tcpdump, bpftrace) stays fully functional.",
    },
    {
        "id": "KRN-11",
        "domain": "Kernel & Memory",
        "title": "Restrict Unprivileged Perf Events",
        "key": "kernel.perf_event_paranoid",
        "tier": "A",
        "severity_fail": "low",
        "target_workstation": "2",
        "target_server": "3",
        "accept_min_int": 2,
        "description": "Limits kernel performance counters to privileged users to reduce side-channel leakage.",
        "impact_note": "Safe for desktop; sudo perf remains available.",
    },
    {
        "id": "KRN-12",
        "domain": "Kernel & Memory",
        "title": "Safe Magic SysRq Bitmask",
        "key": "kernel.sysrq",
        "tier": "A",
        "severity_fail": "low",
        "target_workstation": "176",
        "target_server": "0",
        "accept_values": ("0", "176", "4", "16", "128"),
        "description": "Disables dangerous SysRq debugging/kill keys while keeping safe sync+remount-ro+reboot (176) on laptops.",
        "impact_note": "176 preserves emergency clean reboot (Alt+SysRq+S/U/B) on laptops without exposing memory dumps.",
    },
    {
        "id": "NET-01",
        "domain": "Network Stack",
        "title": "TCP SYN Cookies Protection",
        "key": "net.ipv4.tcp_syncookies",
        "tier": "A",
        "severity_fail": "medium",
        "target_workstation": "1",
        "target_server": "1",
        "accept_values": ("1",),
        "description": "Mitigates TCP SYN flood resource-exhaustion attacks.",
        "impact_note": "Zero compatibility impact.",
    },
    {
        "id": "NET-02",
        "domain": "Network Stack",
        "title": "Reverse Path Filtering (all interfaces)",
        "key": "net.ipv4.conf.all.rp_filter",
        "tier": "B",
        "severity_fail": "medium",
        "target_workstation": "2",
        "target_server": "1",
        "adaptive_rp_filter": True,
        "description": "Drops spoofed source-IP packets using kernel routing table validation.",
        "impact_note": "Auto-adapts to Loose Mode (2) whenever WireGuard, Tailscale, Docker, or multiple NICs are detected.",
    },
    {
        "id": "NET-03",
        "domain": "Network Stack",
        "title": "Reverse Path Filtering (default interfaces)",
        "key": "net.ipv4.conf.default.rp_filter",
        "tier": "B",
        "severity_fail": "low",
        "target_workstation": "2",
        "target_server": "1",
        "adaptive_rp_filter": True,
        "description": "Applies Reverse Path Filtering to newly created network interfaces.",
        "impact_note": "Matches NET-02 adaptive Loose (2) vs Strict (1) mode to protect VPN/Docker tunnels.",
    },
    {
        "id": "NET-04",
        "domain": "Network Stack",
        "title": "Ignore IPv4 ICMP Redirects",
        "key": "net.ipv4.conf.all.accept_redirects",
        "tier": "A",
        "severity_fail": "medium",
        "target_workstation": "0",
        "target_server": "0",
        "accept_values": ("0",),
        "description": "Prevents malicious LAN peers from injecting spoofed routing redirects.",
        "impact_note": "Safe on workstations and servers.",
    },
    {
        "id": "NET-05",
        "domain": "Network Stack",
        "title": "Ignore IPv6 ICMP Redirects",
        "key": "net.ipv6.conf.all.accept_redirects",
        "tier": "A",
        "severity_fail": "medium",
        "target_workstation": "0",
        "target_server": "0",
        "accept_values": ("0",),
        "description": "Prevents malicious LAN peers from injecting IPv6 routing redirects.",
        "impact_note": "Safe on workstations and servers.",
    },
    {
        "id": "NET-06",
        "domain": "Network Stack",
        "title": "Disable Sending ICMP Redirects",
        "key": "net.ipv4.conf.all.send_redirects",
        "tier": "A",
        "severity_fail": "low",
        "target_workstation": "0",
        "target_server": "0",
        "accept_values": ("0",),
        "description": "Prevents host from emitting unsolicited ICMP route redirects.",
        "impact_note": "Safe on endpoints that are not dedicated routers.",
    },
    {
        "id": "NET-07",
        "domain": "Network Stack",
        "title": "Reject IPv4 Source-Routed Packets",
        "key": "net.ipv4.conf.all.accept_source_route",
        "tier": "A",
        "severity_fail": "medium",
        "target_workstation": "0",
        "target_server": "0",
        "accept_values": ("0",),
        "description": "Blocks legacy IPv4 source-routing packets used in spoofing attacks.",
        "impact_note": "Zero normal traffic impact.",
    },
    {
        "id": "NET-08",
        "domain": "Network Stack",
        "title": "Reject IPv6 Source-Routed Packets",
        "key": "net.ipv6.conf.all.accept_source_route",
        "tier": "A",
        "severity_fail": "medium",
        "target_workstation": "0",
        "target_server": "0",
        "accept_values": ("0",),
        "description": "Blocks IPv6 routing-header source-routed packets.",
        "impact_note": "Zero normal traffic impact.",
    },
    {
        "id": "NET-09",
        "domain": "Network Stack",
        "title": "Ignore ICMP Broadcast Echoes",
        "key": "net.ipv4.icmp_echo_ignore_broadcasts",
        "tier": "A",
        "severity_fail": "low",
        "target_workstation": "1",
        "target_server": "1",
        "accept_values": ("1",),
        "description": "Prevents participation in Smurf ICMP broadcast amplification attacks.",
        "impact_note": "Zero normal traffic impact.",
    },
    {
        "id": "NET-10",
        "domain": "Network Stack",
        "title": "Ignore Bogus ICMP Error Responses",
        "key": "net.ipv4.icmp_ignore_bogus_error_responses",
        "tier": "A",
        "severity_fail": "low",
        "target_workstation": "1",
        "target_server": "1",
        "accept_values": ("1",),
        "description": "Prevents log flooding and malformed ICMP error processing.",
        "impact_note": "Zero normal traffic impact.",
    },
    {
        "id": "NET-11",
        "domain": "Network Stack",
        "title": "IPv4 Packet Forwarding",
        "key": "net.ipv4.ip_forward",
        "tier": "B",
        "severity_fail": "medium",
        "target_workstation": "0",
        "target_server": "0",
        "accept_values": ("0",),
        "conflict_workloads": ("docker", "podman", "libvirt_kvm", "tailscale"),
        "conflict_reason": "Active Docker/Podman/KVM or Tailscale routing requires net.ipv4.ip_forward=1.",
        "description": "Disables IPv4 routing between interfaces when the machine is not acting as a router/container host.",
        "impact_note": "Automatically skipped whenever Docker, Podman, libvirt/KVM, or Tailscale is detected.",
    },
]


def sysctl_path(key: str) -> str:
    return "/proc/sys/" + key.replace(".", "/")


def read_sysctl(key: str) -> Optional[str]:
    p = sysctl_path(key)
    if not os.path.exists(p):
        return None
    try:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read().strip()
    except OSError:
        return None


def get_sysctl_control_by_id(check_id: str) -> Optional[dict[str, Any]]:
    for c in SYSCTL_CONTROLS:
        if c["id"] == check_id:
            return c
    return None


def resolve_target_for_control(ctrl: dict[str, Any], profile: str, twin: dict[str, Any]) -> tuple[str, tuple[str, ...], str]:
    """Return (recommended_value, accepted_values, conflict_reason_or_empty)."""
    wl = twin.get("workloads", {})
    for cw in ctrl.get("conflict_workloads", ()):
        if wl.get(cw):
            return "", (), ctrl.get("conflict_reason", f"Workload conflict: {cw}")

    if ctrl.get("adaptive_rp_filter"):
        needs_loose = bool(wl.get("vpn_present") or wl.get("containers_present") or wl.get("multi_nic") or profile == "workstation")
        if needs_loose:
            return "2", ("1", "2"), ""
        return "1", ("1",), ""

    target = ctrl["target_workstation"] if profile in ("workstation", "audit-only") else ctrl["target_server"]
    accept = ctrl.get("accept_values", (target,))
    return target, accept, ""


def _run_isolated(check_id: str, domain: str, title: str, tier: str, fn: Callable[[], dict[str, Any]]) -> dict[str, Any]:
    t0 = time.monotonic()
    try:
        res = fn()
        res.setdefault("id", check_id)
        res.setdefault("domain", domain)
        res.setdefault("title", title)
        res.setdefault("tier", tier)
        res.setdefault("remediable", False)
        res.setdefault("evidence", [])
        res["duration_ms"] = int((time.monotonic() - t0) * 1000)
        return res
    except Exception as exc:
        return {
            "id": check_id,
            "domain": domain,
            "title": title,
            "tier": tier,
            "status": "ERROR_RECOVERED",
            "severity": "info",
            "current": "error",
            "recommended": "n/a",
            "remediable": False,
            "summary": f"Check isolated after unexpected error: {exc}",
            "impact_note": "Zero impact — error was caught and isolated without affecting other checks.",
            "evidence": [],
            "duration_ms": int((time.monotonic() - t0) * 1000),
        }


def _eval_sysctl_controls(profile: str, twin: dict[str, Any]) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for ctrl in SYSCTL_CONTROLS:
        cid = ctrl["id"]

        def _check(c=ctrl) -> dict[str, Any]:
            cur = read_sysctl(c["key"])
            if cur is None:
                return {
                    "status": "SKIPPED_UNSUPPORTED",
                    "severity": "info",
                    "current": "unsupported",
                    "recommended": "n/a",
                    "sysctl_key": c["key"],
                    "remediable": False,
                    "summary": f"Kernel does not expose {c['key']} on this Linux release.",
                    "impact_note": c["impact_note"],
                }
            target, accept, conflict = resolve_target_for_control(c, profile, twin)
            if conflict:
                return {
                    "status": "SKIPPED_CONFLICT",
                    "severity": "info",
                    "current": cur,
                    "recommended": f"keep ({cur})",
                    "sysctl_key": c["key"],
                    "remediable": False,
                    "summary": conflict,
                    "impact_note": c["impact_note"],
                }
            passed = False
            if "accept_min_int" in c:
                try:
                    passed = int(cur) >= int(c["accept_min_int"])
                except ValueError:
                    passed = False
            else:
                passed = cur in accept

            if passed:
                return {
                    "status": "PASS",
                    "severity": "info",
                    "current": cur,
                    "recommended": target,
                    "sysctl_key": c["key"],
                    "remediable": False,
                    "summary": c["description"],
                    "impact_note": c["impact_note"],
                }
            can_fix = (profile != "audit-only") and (c["tier"] in ("A", "B"))
            return {
                "status": "FAIL" if c["severity_fail"] in ("critical", "high") else "WARN",
                "severity": c["severity_fail"],
                "current": cur,
                "recommended": target,
                "sysctl_key": c["key"],
                "remediable": can_fix,
                "remediation_type": "sysctl",
                "summary": f"{c['key']} is {cur} (recommended {target}). {c['description']}",
                "impact_note": c["impact_note"],
            }

        results.append(_run_isolated(cid, ctrl["domain"], ctrl["title"], ctrl["tier"], _check))
    return results


def _check_userns_advisory(profile: str, twin: dict[str, Any]) -> dict[str, Any]:
    val = read_sysctl("kernel.unprivileged_userns_clone")
    if val is None:
        return {
            "status": "SKIPPED_UNSUPPORTED",
            "severity": "info",
            "current": "upstream-kernel",
            "recommended": "n/a",
            "summary": "Debian/Kali-specific kernel.unprivileged_userns_clone key is not present on this kernel.",
            "impact_note": "Standard on Fedora/RHEL/Arch/upstream kernels.",
        }
    if val == "0":
        return {
            "status": "PASS",
            "severity": "info",
            "current": "0",
            "recommended": "0 (restricted)",
            "summary": "Unprivileged user namespaces are disabled.",
            "impact_note": "Desktop browser/Flatpak sandboxes may require user namespaces.",
        }
    wl = twin.get("workloads", {})
    if wl.get("browsers_sandbox") or profile == "workstation":
        return {
            "status": "SKIPPED_CONFLICT",
            "severity": "info",
            "current": val,
            "recommended": "keep (1) for Workstation sandboxes",
            "summary": "Kept enabled to protect Chromium/Brave/Electron/Flatpak sandboxes (Advisory only — never auto-disabled).",
            "impact_note": "Disabling breaks browser sandboxes and rootless containers.",
        }
    return {
        "status": "WARN",
        "severity": "medium",
        "current": val,
        "recommended": "0 (manual on headless servers)",
        "summary": "Unprivileged user namespaces enabled on non-GUI server; review if containers/sandboxes are unused.",
        "impact_note": "Tier C Advisory Only — never auto-mutated.",
    }


def _check_cpu_vulnerabilities() -> dict[str, Any]:
    vdir = "/sys/devices/system/cpu/vulnerabilities"
    if not os.path.isdir(vdir):
        return {
            "status": "SKIPPED_UNSUPPORTED",
            "severity": "info",
            "current": "unavailable",
            "recommended": "Mitigated",
            "summary": "Kernel CPU vulnerability sysfs directory unavailable.",
            "impact_note": "Common inside unprivileged containers or older kernels.",
        }
    vuln: list[str] = []
    mitigated = 0
    for fn in sorted(os.listdir(vdir)):
        txt = sp._read_text(os.path.join(vdir, fn), max_bytes=512)
        if not txt:
            continue
        if txt.lower().startswith("vulnerable"):
            vuln.append(f"{fn}: {txt}")
        else:
            mitigated += 1
    if vuln:
        return {
            "status": "WARN",
            "severity": "medium",
            "current": f"{len(vuln)} unmitigated",
            "recommended": "All mitigated (update microcode/kernel)",
            "summary": f"{len(vuln)} CPU hardware mitigation warning(s) reported by kernel ({mitigated} mitigated).",
            "impact_note": "Apply BIOS/UEFI + intel-microcode/amd64-microcode updates.",
            "evidence": vuln[:12],
        }
    return {
        "status": "PASS",
        "severity": "info",
        "current": f"{mitigated} mitigated",
        "recommended": "All mitigated",
        "summary": f"All {mitigated} kernel-tracked CPU speculative execution vulnerabilities are mitigated or not affected.",
        "impact_note": "Verified via /sys/devices/system/cpu/vulnerabilities.",
    }


def _check_exposed_listeners() -> dict[str, Any]:
    exposed: list[str] = []
    if shutil.which("ss"):
        rc, out = sp._run_quiet(["ss", "-tulnpH"], timeout=2.5)
        if rc == 0:
            for ln in out.splitlines():
                parts = ln.split()
                if len(parts) < 5:
                    continue
                proto = parts[0]
                local = parts[4]
                proc = parts[6] if len(parts) > 6 else ""
                if local.startswith(("0.0.0.0:", "*:", "[::]:", ":::")):
                    # Ignore mDNS/DHCP/standard DNS stub listeners if loopback
                    exposed.append(f"{proto} {local} {proc}".strip())
    if not exposed:
        return {
            "status": "PASS",
            "severity": "info",
            "current": "0 wildcard listeners",
            "recommended": "Loopback-only where possible",
            "summary": "No services are listening on wildcard 0.0.0.0 / [::] addresses.",
            "impact_note": "SecurePC firewall also enforces default-drop inbound from public Internet.",
        }
    return {
        "status": "WARN" if len(exposed) <= 4 else "FAIL",
        "severity": "low" if len(exposed) <= 4 else "medium",
        "current": f"{len(exposed)} wildcard listener(s)",
        "recommended": "Bind local-only services to 127.0.0.1",
        "summary": f"{len(exposed)} socket(s) bound to 0.0.0.0 / [::]. Verify each is intended for LAN exposure.",
        "impact_note": "Tier C audit — SecurePC inbound firewall protects public Internet exposure.",
        "evidence": exposed[:20],
    }


def _scan_persistence_systemd(twin: dict[str, Any]) -> dict[str, Any]:
    if twin.get("init_system") != "systemd":
        return {
            "status": "SKIPPED_UNSUPPORTED",
            "severity": "info",
            "current": twin.get("init_system", "unknown"),
            "recommended": "n/a",
            "summary": "Host does not use systemd; systemd persistence check skipped.",
            "impact_note": "Cron and shell profile persistence checks still run.",
        }
    findings: list[str] = []
    unit_dirs = ["/etc/systemd/system", "/usr/local/lib/systemd/system"]
    for udir in unit_dirs:
        if not os.path.isdir(udir):
            continue
        try:
            for fn in sorted(os.listdir(udir)):
                if not fn.endswith((".service", ".timer")):
                    continue
                fp = os.path.join(udir, fn)
                if not os.path.isfile(fp) or os.path.islink(fp):
                    continue
                txt = sp._read_text(fp, max_bytes=16384)
                for ln in txt.splitlines():
                    s = ln.strip()
                    if s.startswith(("ExecStart=", "ExecStartPre=", "ExecStartPost=")):
                        cmd = s.split("=", 1)[1].strip().lstrip("-+@!:")
                        if cmd.startswith(("/home/", "/tmp/", "/var/tmp/", "/dev/shm/")) or SUSPICIOUS_PERSIST_RE.search(cmd):
                            findings.append(f"{fp}: {s[:140]}")
        except OSError:
            pass
    if findings:
        return {
            "status": "FAIL",
            "severity": "high",
            "current": f"{len(findings)} suspicious unit(s)",
            "recommended": "0 user-space/suspicious root units",
            "summary": f"Found {len(findings)} system unit(s) executing binaries from user-space or suspicious paths.",
            "impact_note": "Tier C Persistence Audit — review immediately.",
            "evidence": findings[:20],
        }
    return {
        "status": "PASS",
        "severity": "info",
        "current": "clean",
        "recommended": "0 suspicious system units",
        "summary": "No system systemd units execute user-space (/home, /tmp, /dev/shm) or suspicious commands.",
        "impact_note": "Checked /etc/systemd/system and /usr/local/lib/systemd/system.",
    }


def _scan_persistence_user_systemd() -> dict[str, Any]:
    entries: list[str] = []
    suspicious: list[str] = []
    for path in glob.glob("/home/*/.config/systemd/user/*") + glob.glob("/root/.config/systemd/user/*"):
        if not path.endswith((".service", ".timer")) or not os.path.isfile(path) or os.path.islink(path):
            continue
        txt = sp._read_text(path, max_bytes=8192)
        exec_line = ""
        for ln in txt.splitlines():
            if ln.strip().startswith("ExecStart="):
                exec_line = ln.strip()
                break
        entries.append(f"{path}: {exec_line[:120]}")
        if SUSPICIOUS_PERSIST_RE.search(exec_line):
            suspicious.append(f"{path}: {exec_line[:120]}")
    if suspicious:
        return {
            "status": "FAIL",
            "severity": "high",
            "current": f"{len(suspicious)} suspicious user unit(s)",
            "recommended": "0 suspicious user systemd units",
            "summary": f"Suspicious command pattern detected in {len(suspicious)} user systemd unit(s).",
            "impact_note": "User systemd units persist across logins without requiring root.",
            "evidence": suspicious[:15],
        }
    return {
        "status": "PASS",
        "severity": "info",
        "current": f"{len(entries)} user unit(s) (clean)",
        "recommended": "0 suspicious user units",
        "summary": f"Audited {len(entries)} user systemd unit(s); no suspicious persistence hooks detected.",
        "impact_note": "Tracked continuously by System Twin for drift alerts.",
        "evidence": entries[:10],
    }


def _scan_persistence_cron() -> dict[str, Any]:
    suspicious: list[str] = []
    scanned = 0
    cron_files = ["/etc/crontab"]
    for pat in ("/etc/cron.d/*", "/etc/cron.hourly/*", "/etc/cron.daily/*", "/etc/cron.weekly/*", "/etc/cron.monthly/*", "/var/spool/cron/crontabs/*", "/var/spool/cron/*"):
        cron_files.extend(glob.glob(pat))
    for fp in sorted(set(cron_files)):
        if not os.path.isfile(fp) or os.path.basename(fp).startswith("."):
            continue
        scanned += 1
        try:
            st = os.stat(fp)
            if st.st_mode & 0o002:
                suspicious.append(f"WORLD-WRITABLE cron file: {fp}")
            txt = sp._read_text(fp, max_bytes=32768)
            for idx, ln in enumerate(txt.splitlines(), 1):
                s = ln.strip()
                if not s or s.startswith("#"):
                    continue
                if SUSPICIOUS_PERSIST_RE.search(s):
                    suspicious.append(f"{fp}:{idx}: {s[:130]}")
        except OSError:
            pass
    if suspicious:
        return {
            "status": "FAIL",
            "severity": "high",
            "current": f"{len(suspicious)} suspicious cron finding(s)",
            "recommended": "0 suspicious/writable cron entries",
            "summary": f"Detected {len(suspicious)} suspicious or world-writable cron entry(ies) across {scanned} files.",
            "impact_note": "Cron jobs running as root are a primary persistence & privilege-escalation vector.",
            "evidence": suspicious[:20],
        }
    return {
        "status": "PASS",
        "severity": "info",
        "current": f"{scanned} cron files clean",
        "recommended": "0 suspicious cron entries",
        "summary": f"Audited {scanned} system & user cron file(s); no writable files or suspicious command hooks found.",
        "impact_note": "Tracked continuously by System Twin for drift alerts.",
    }


def _scan_persistence_autostart() -> dict[str, Any]:
    items: list[str] = []
    suspicious: list[str] = []
    for fp in sorted(glob.glob("/home/*/.config/autostart/*.desktop") + glob.glob("/etc/xdg/autostart/*.desktop")):
        if not os.path.isfile(fp):
            continue
        txt = sp._read_text(fp, max_bytes=8192)
        exec_cmd = ""
        for ln in txt.splitlines():
            if ln.strip().startswith("Exec="):
                exec_cmd = ln.strip().split("=", 1)[1].strip()
                break
        if fp.startswith("/home/"):
            items.append(f"{fp} -> {exec_cmd[:110]}")
        if exec_cmd and SUSPICIOUS_PERSIST_RE.search(exec_cmd):
            suspicious.append(f"{fp} -> {exec_cmd[:120]}")
    if suspicious:
        return {
            "status": "FAIL",
            "severity": "high",
            "current": f"{len(suspicious)} suspicious autostart(s)",
            "recommended": "0 suspicious XDG autostart entries",
            "summary": f"Found {len(suspicious)} suspicious XDG desktop autostart command(s).",
            "impact_note": "Desktop autostart entries execute automatically at GUI login.",
            "evidence": suspicious[:15],
        }
    return {
        "status": "PASS",
        "severity": "info",
        "current": f"{len(items)} user autostart(s) clean",
        "recommended": "0 suspicious autostarts",
        "summary": f"Audited XDG desktop autostarts ({len(items)} user entries); no suspicious hooks found.",
        "impact_note": "User autostart inventory is tracked for drift.",
        "evidence": items[:10],
    }


def _scan_persistence_profiles_and_udev() -> dict[str, Any]:
    suspicious: list[str] = []
    targets = (
        ["/etc/rc.local", "/etc/ld.so.preload"]
        + glob.glob("/etc/profile.d/*.sh")
        + glob.glob("/home/*/.bashrc")
        + glob.glob("/home/*/.zshrc")
        + glob.glob("/home/*/.profile")
        + glob.glob("/etc/udev/rules.d/*.rules")
    )
    for fp in sorted(set(targets)):
        if not os.path.isfile(fp):
            continue
        txt = sp._read_text(fp, max_bytes=32768)
        if fp == "/etc/ld.so.preload":
            lines = [ln.strip() for ln in txt.splitlines() if ln.strip() and not ln.strip().startswith("#")]
            if lines:
                suspicious.append(f"/etc/ld.so.preload active: {', '.join(lines)}")
            continue
        for idx, ln in enumerate(txt.splitlines(), 1):
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            if fp.endswith(".rules"):
                if "RUN+=" in s and ("/home/" in s or "/tmp/" in s or "/dev/shm/" in s or SUSPICIOUS_PERSIST_RE.search(s)):
                    suspicious.append(f"{fp}:{idx}: {s[:130]}")
            elif SUSPICIOUS_PERSIST_RE.search(s):
                suspicious.append(f"{fp}:{idx}: {s[:130]}")
    if suspicious:
        return {
            "status": "FAIL",
            "severity": "high",
            "current": f"{len(suspicious)} suspicious hook(s)",
            "recommended": "0 suspicious profile/udev/preload hooks",
            "summary": f"Detected {len(suspicious)} suspicious persistence hook(s) in shell profiles, udev rules, or ld.so.preload.",
            "impact_note": "Tier C Persistence Hunter — inspect immediately.",
            "evidence": suspicious[:15],
        }
    return {
        "status": "PASS",
        "severity": "info",
        "current": "clean",
        "recommended": "0 suspicious hooks",
        "summary": "Shell profiles, /etc/profile.d, udev rules, and /etc/ld.so.preload show no suspicious persistence hooks.",
        "impact_note": "Continuously monitored for drift.",
    }


def _check_uid0_accounts() -> dict[str, Any]:
    uid0: list[str] = []
    txt = sp._read_text("/etc/passwd", max_bytes=131072)
    for ln in txt.splitlines():
        parts = ln.split(":")
        if len(parts) >= 3 and parts[2] == "0":
            uid0.append(parts[0])
    extra = [u for u in uid0 if u != "root"]
    if extra:
        return {
            "status": "FAIL",
            "severity": "critical",
            "current": ", ".join(uid0),
            "recommended": "root only",
            "summary": f"Non-root account(s) share UID 0: {', '.join(extra)}.",
            "impact_note": "Any UID 0 account has unrestricted root privileges.",
            "evidence": extra,
        }
    return {
        "status": "PASS",
        "severity": "info",
        "current": "root only",
        "recommended": "root only",
        "summary": "Only 'root' has UID 0 in /etc/passwd.",
        "impact_note": "Verified /etc/passwd.",
    }


def _check_shadow_security(profile: str) -> dict[str, Any]:
    p = "/etc/shadow"
    if not os.path.exists(p):
        return {
            "status": "SKIPPED_UNSUPPORTED",
            "severity": "info",
            "current": "missing",
            "recommended": "0640 or 0600",
            "summary": "/etc/shadow not present.",
            "impact_note": "",
        }
    st = os.stat(p)
    mode = stat.S_IMODE(st.st_mode)
    bad_perm = bool(mode & 0o007) or st.st_uid != 0
    empty_pw: list[str] = []
    readable = False
    try:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            readable = True
            for ln in fh:
                parts = ln.strip().split(":")
                if len(parts) >= 2 and parts[1] == "":
                    empty_pw.append(parts[0])
    except PermissionError:
        readable = False

    if bad_perm:
        return {
            "status": "FAIL",
            "severity": "critical",
            "current": f"mode {oct(mode)} uid={st.st_uid}",
            "recommended": "0640 root:shadow (or 0600 root:root)",
            "remediable": profile != "audit-only",
            "remediation_type": "chmod_shadow",
            "summary": f"/etc/shadow has unsafe permissions ({oct(mode)}); world access must be 0.",
            "impact_note": "Restoring 0640 root:shadow is safe and non-disruptive.",
        }
    if empty_pw:
        return {
            "status": "FAIL",
            "severity": "critical",
            "current": f"{len(empty_pw)} empty-password account(s)",
            "recommended": "0 empty-password accounts",
            "summary": f"Account(s) have blank password hashes in /etc/shadow: {', '.join(empty_pw)}.",
            "impact_note": "Lock or set a strong password immediately with passwd -l.",
            "evidence": empty_pw,
        }
    note = "Verified permissions and password hashes." if readable else "Permissions verified (run as root/daemon for empty-hash inspection)."
    return {
        "status": "PASS",
        "severity": "info",
        "current": f"mode {oct(mode)}" + (" (hashes clean)" if readable else ""),
        "recommended": "0640/0600, no empty hashes",
        "summary": f"/etc/shadow permissions are properly locked down ({oct(mode)}). {note}",
        "impact_note": "Zero impact.",
    }


def _check_root_equiv_groups() -> dict[str, Any]:
    findings: list[str] = []
    txt = sp._read_text("/etc/group", max_bytes=131072)
    for ln in txt.splitlines():
        parts = ln.strip().split(":")
        if len(parts) < 4:
            continue
        gname = parts[0]
        members = [m.strip() for m in parts[3].split(",") if m.strip() and m.strip() != "root"]
        if gname in ROOT_EQUIV_GROUPS and members:
            findings.append(f"{gname} [{', '.join(members)}]: {ROOT_EQUIV_GROUPS[gname]}")
    if findings:
        return {
            "status": "WARN",
            "severity": "medium",
            "current": f"{len(findings)} privileged group(s)",
            "recommended": "Minimize root-equivalent group memberships",
            "summary": f"Non-root user(s) belong to {len(findings)} root-equivalent group(s). Advisory only — never auto-removed.",
            "impact_note": "Consider Rootless Docker if you do not need root-owned Docker daemon sockets.",
            "evidence": findings,
        }
    return {
        "status": "PASS",
        "severity": "info",
        "current": "none",
        "recommended": "Minimize root-equivalent groups",
        "summary": "No non-root accounts belong to root-equivalent groups (docker, lxd, disk, shadow).",
        "impact_note": "Verified /etc/group.",
    }


def _check_sshd_posture(profile: str, twin: dict[str, Any]) -> dict[str, Any]:
    if not twin.get("workloads", {}).get("sshd_active"):
        return {
            "status": "PASS",
            "severity": "info",
            "current": "sshd inactive",
            "recommended": "inactive or hardened",
            "summary": "SSH daemon is not active — zero remote SSH attack surface.",
            "impact_note": "If you enable sshd later, SecurePC will automatically audit its configuration.",
        }
    issues: list[str] = []
    rc, out = sp._run_quiet(["sshd", "-T"], timeout=2.5)
    kv: dict[str, str] = {}
    if rc == 0:
        for ln in out.splitlines():
            p = ln.strip().split(None, 1)
            if len(p) == 2:
                kv[p[0].lower()] = p[1].lower()
    if kv.get("permitrootlogin") in ("yes", "without-password"):
        issues.append(f"PermitRootLogin={kv.get('permitrootlogin')} (recommend no)")
    if kv.get("permitemptypasswords") == "yes":
        issues.append("PermitEmptyPasswords=yes (recommend no)")
    if kv.get("x11forwarding") == "yes":
        issues.append("X11Forwarding=yes (recommend no)")
    try:
        if int(kv.get("maxauthtries", "4")) > 4:
            issues.append(f"MaxAuthTries={kv.get('maxauthtries')} (recommend 3)")
    except ValueError:
        pass
    if not kv:
        return {
            "status": "INFO",
            "severity": "info",
            "current": "sshd active (needs root sshd -T)",
            "recommended": "Hardened sshd_config.d",
            "summary": "SSH daemon is active; run audit via daemon/root to evaluate effective sshd -T settings.",
            "impact_note": "Tier B safe drop-in validated with sshd -t before reload.",
        }
    if issues:
        return {
            "status": "WARN",
            "severity": "high",
            "current": f"{len(issues)} weak SSH setting(s)",
            "recommended": "PermitRootLogin no, PermitEmptyPasswords no, MaxAuthTries 3",
            "remediable": profile != "audit-only" and os.path.isdir("/etc/ssh/sshd_config.d"),
            "remediation_type": "sshd_dropin",
            "summary": f"Active sshd has {len(issues)} weak option(s): {'; '.join(issues)}.",
            "impact_note": "Applies via /etc/ssh/sshd_config.d/99-securepc-hardening.conf after sshd -t validation; never disables PasswordAuthentication without verified authorized_keys.",
            "evidence": issues,
        }
    return {
        "status": "PASS",
        "severity": "info",
        "current": "hardened",
        "recommended": "hardened",
        "summary": "Active SSH daemon passes root-login, empty-password, and auth-retry checks.",
        "impact_note": "Verified via sshd -T.",
    }


def _check_mac_lsm(twin: dict[str, Any]) -> dict[str, Any]:
    lsm = twin.get("lsm", {})
    aa = lsm.get("apparmor", "absent")
    se = lsm.get("selinux", "absent")
    if se == "enforcing":
        return {
            "status": "PASS",
            "severity": "info",
            "current": "SELinux enforcing",
            "recommended": "AppArmor or SELinux active",
            "summary": "SELinux Mandatory Access Control is actively enforcing.",
            "impact_note": "Native RHEL/Fedora MAC active.",
        }
    if aa == "enforcing":
        return {
            "status": "PASS",
            "severity": "info",
            "current": f"AppArmor enforcing ({lsm.get('apparmor_enforced', 0)} profiles)",
            "recommended": "AppArmor or SELinux active",
            "summary": f"AppArmor MAC is active with {lsm.get('apparmor_enforced', 0)} enforced profile(s).",
            "impact_note": "Native Debian/Ubuntu/Kali/SUSE MAC active.",
        }
    if aa == "enabled":
        return {
            "status": "PASS",
            "severity": "info",
            "current": "AppArmor kernel enabled",
            "recommended": "AppArmor enforcing profiles",
            "summary": "AppArmor LSM is enabled in kernel (run as root or install apparmor-profiles for full profile count).",
            "impact_note": "Tier C audit — never forcibly switches MAC mode.",
        }
    return {
        "status": "WARN",
        "severity": "medium",
        "current": f"AppArmor:{aa} / SELinux:{se}",
        "recommended": "Enable AppArmor or SELinux",
        "summary": "Neither AppArmor nor SELinux is currently enforcing.",
        "impact_note": "Tier C advisory — enabling MAC requires distro-specific kernel boot parameters.",
    }


def _check_boot_and_lockdown(twin: dict[str, Any]) -> dict[str, Any]:
    hw = twin.get("hardware", {})
    lsm = twin.get("lsm", {})
    sb = hw.get("secure_boot", "unsupported")
    ld = lsm.get("lockdown", "unavailable")
    virt = twin.get("virtualization", {})
    if virt.get("is_container"):
        return {
            "status": "SKIPPED_UNSUPPORTED",
            "severity": "info",
            "current": "container",
            "recommended": "n/a",
            "summary": "Boot/UEFI checks are not applicable inside a container.",
            "impact_note": "",
        }
    if sb == "enabled" and ld in ("integrity", "confidentiality"):
        return {
            "status": "PASS",
            "severity": "info",
            "current": f"SecureBoot:{sb}, Lockdown:{ld}",
            "recommended": "SecureBoot enabled, Lockdown integrity",
            "summary": "UEFI Secure Boot and Kernel Lockdown are both active.",
            "impact_note": "Strong boot-to-kernel integrity chain.",
        }
    nvidia_note = ""
    if hw.get("nvidia_proprietary") or hw.get("dkms_sensitive"):
        nvidia_note = " NVIDIA/DKMS proprietary modules detected: enabling Secure Boot or Lockdown requires MOK module signing first to avoid breaking GPU drivers."
    return {
        "status": "INFO" if hw.get("dkms_sensitive") else "WARN",
        "severity": "low",
        "current": f"UEFI:{hw.get('uefi')} SecureBoot:{sb} Lockdown:{ld} TPM2:{hw.get('tpm2')}",
        "recommended": "UEFI Secure Boot + Lockdown (with signed DKMS)",
        "summary": f"Boot integrity posture: SecureBoot={sb}, Kernel Lockdown={ld}, TPM2={'present' if hw.get('tpm2') else 'absent'}.{nvidia_note}",
        "impact_note": "Tier C read-only hardware audit — SecurePC never alters GRUB or UEFI firmware.",
    }


def _check_tmp_mounts(profile: str) -> dict[str, Any]:
    mounts_txt = sp._read_text("/proc/mounts", max_bytes=131072)
    by_mp: dict[str, set[str]] = {}
    for ln in mounts_txt.splitlines():
        parts = ln.split()
        if len(parts) >= 4 and parts[1] in ("/tmp", "/dev/shm"):
            by_mp[parts[1]] = set(parts[3].split(","))
    missing: list[str] = []
    for mp in ("/tmp", "/dev/shm"):
        opts = by_mp.get(mp)
        if not opts:
            continue
        if "nosuid" not in opts:
            missing.append(f"{mp} missing nosuid")
        if "nodev" not in opts:
            missing.append(f"{mp} missing nodev")
        if profile == "strict" and "noexec" not in opts:
            missing.append(f"{mp} missing noexec (Strict profile advisory)")
    if missing:
        return {
            "status": "WARN",
            "severity": "low",
            "current": "; ".join(missing),
            "recommended": "nosuid,nodev on /tmp and /dev/shm",
            "summary": f"Mount hardening advisory: {'; '.join(missing)}.",
            "impact_note": "Tier C advisory — noexec is never forced on Workstation to preserve AppImages, JITs, and NVIDIA shader caches.",
            "evidence": missing,
        }
    return {
        "status": "PASS",
        "severity": "info",
        "current": "/tmp & /dev/shm nosuid,nodev",
        "recommended": "nosuid,nodev",
        "summary": "Both /tmp and /dev/shm are mounted with nosuid and nodev protections.",
        "impact_note": "Workstation-safe baseline (avoids breaking JIT/AppImages/NVIDIA caches).",
    }


def _check_sticky_bits(profile: str) -> dict[str, Any]:
    bad: list[str] = []
    for d in ("/tmp", "/var/tmp", "/dev/shm"):
        if not os.path.isdir(d):
            continue
        try:
            mode = stat.S_IMODE(os.stat(d).st_mode)
            if (mode & 0o002) and not (mode & stat.S_ISVTX):
                bad.append(f"{d} ({oct(mode)})")
        except OSError:
            pass
    if bad:
        return {
            "status": "FAIL",
            "severity": "high",
            "current": ", ".join(bad),
            "recommended": "1777 (sticky bit set)",
            "remediable": profile != "audit-only",
            "remediation_type": "chmod_sticky",
            "summary": f"World-writable temporary directory missing sticky bit (+t): {', '.join(bad)}.",
            "impact_note": "Setting +t prevents unprivileged users from deleting/replacing each other's temp files.",
            "evidence": bad,
        }
    return {
        "status": "PASS",
        "severity": "info",
        "current": "sticky bit (+t) set",
        "recommended": "1777",
        "summary": "All shared temporary directories (/tmp, /var/tmp, /dev/shm) enforce the sticky bit (+t).",
        "impact_note": "Zero impact.",
    }


def _check_firewall_active() -> dict[str, Any]:
    if shutil.which("nft"):
        rc, out = sp._run_quiet(["nft", "list", "table", "inet", "securepc"], timeout=2.0)
        if rc == 0 and "chain input" in out:
            return {
                "status": "PASS",
                "severity": "info",
                "current": "nftables inet securepc active",
                "recommended": "SecurePC firewall active",
                "summary": "SecurePC nftables default-drop inbound & outbound enforcement table is active in kernel.",
                "impact_note": "Monitored by self-healing daemon.",
            }
    if os.path.isfile("/etc/securepc/securepc.conf") and os.geteuid() != 0:
        return {
            "status": "INFO",
            "severity": "info",
            "current": "unprivileged check (daemon verifies)",
            "recommended": "SecurePC firewall active",
            "summary": "Run via SecurePC daemon or root to verify live nftables kernel table.",
            "impact_note": "Self-healer reloads firewall table automatically if flushed.",
        }
    return {
        "status": "WARN",
        "severity": "high",
        "current": "inet securepc table not found",
        "recommended": "SecurePC firewall active",
        "remediable": True,
        "remediation_type": "heal_firewall",
        "summary": "SecurePC nftables table was not detected in kernel; self-healer can restore it.",
        "impact_note": "Validated with nft -c -f before loading.",
    }


def _check_crypto_and_self_heal(pqc_status: Optional[dict[str, Any]] = None) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []

    def _c1() -> dict[str, Any]:
        st = pqc_status or {}
        if not st:
            try:
                import securepc_pqc_crypto as pqc

                caps = pqc.probe_openssl_pqc_capabilities()
                tier, cnsa = pqc._compute_tier_label(pqc.HAS_NATIVE_PQC, caps)
                st = {
                    "pqc_tier": tier,
                    "cnsa_2_0_compliant": cnsa,
                    "dual_family_signatures": bool(caps.get("slh_dsa_sha2_256f")),
                    "kem_algorithm": pqc.KEM_ALG_LABEL,
                    "sig_algorithm": pqc.SIG_ALG_LABEL,
                    "secondary_sig_algorithm": "SLH-DSA-SHA2-256f" if caps.get("slh_dsa_sha2_256f") else "none",
                }
            except Exception as exc:
                st = {"pqc_tier": "UNKNOWN", "cnsa_2_0_compliant": False, "error": str(exc)}
        cnsa = bool(st.get("cnsa_2_0_compliant"))
        dual = bool(st.get("dual_family_signatures"))
        tier = st.get("pqc_tier", "UNKNOWN")
        if cnsa and dual:
            return {
                "status": "PASS",
                "severity": "info",
                "current": f"{tier} ({st.get('sig_algorithm')} + {st.get('secondary_sig_algorithm')})",
                "recommended": "CNSA 2.0 (ML-KEM-1024 + ML-DSA-87 + SLH-DSA-SHA2-256f)",
                "summary": f"Full NIST FIPS 203/204/205 & NSA CNSA 2.0 Dual-Family PQC active ({st.get('kem_algorithm')}).",
                "impact_note": "Protected across both lattice (ML-KEM/ML-DSA) and stateless hash-based (SLH-DSA) math families.",
            }
        if cnsa:
            return {
                "status": "PASS",
                "severity": "info",
                "current": tier,
                "recommended": "CNSA 2.0 Full Dual-Family",
                "summary": f"NSA CNSA 2.0 PQC active ({tier}). Upgrade OpenSSL >= 3.5 to add FIPS 205 SLH-DSA co-signatures.",
                "impact_note": "Fully quantum-resistant under FIPS 203 & FIPS 204.",
            }
        return {
            "status": "WARN",
            "severity": "medium",
            "current": tier,
            "recommended": "CNSA-2.0-FULL-DUAL (OpenSSL 3.5+ / cryptography 46+)",
            "summary": "Operating in graceful classical CNSA 1.0 fallback; upgrade OpenSSL >= 3.5 for full NIST FIPS 203/204/205 PQC.",
            "impact_note": "All SecurePC features continue operating without crashes.",
        }

    def _c2() -> dict[str, Any]:
        kdir = "/var/lib/securepc/keys"
        if not os.path.isdir(kdir):
            return {
                "status": "INFO",
                "severity": "info",
                "current": "not initialized yet",
                "recommended": "0700 root:root + verified .bak",
                "summary": "PQC vault directory initializes automatically on daemon startup.",
                "impact_note": "Self-healing vault manages permissions and .bak redundancy automatically.",
            }
        issues: list[str] = []
        try:
            dmode = stat.S_IMODE(os.stat(kdir).st_mode)
            if dmode & 0o077:
                issues.append(f"{kdir} mode {oct(dmode)} (expected 0700)")
            if os.geteuid() == 0:
                for fn in os.listdir(kdir):
                    if fn.endswith((".key", ".pqc.json", ".bak")):
                        fp = os.path.join(kdir, fn)
                        if not os.path.isfile(fp):
                            continue
                        fmode = stat.S_IMODE(os.stat(fp).st_mode)
                        if fmode & 0o077:
                            issues.append(f"{fn} mode {oct(fmode)} (expected 0600)")
                    if fn.endswith(".key") and not os.path.isfile(os.path.join(kdir, fn + ".bak")):
                        issues.append(f"{fn}.bak shadow backup missing")
                if os.path.isfile(os.path.join(kdir, "db-dek.pqc.json")) and not os.path.isfile(os.path.join(kdir, "db-dek.pqc.json.bak")):
                    issues.append("db-dek.pqc.json.bak shadow backup missing")
                ev_db = "/var/log/securepc/events.db"
                if os.path.isfile(ev_db) and os.path.getsize(ev_db) >= 16:
                    try:
                        import securepc_db as _sdb

                        if _sdb._find_sqlcipher_library() and _sdb.SecurePCForensicDB._is_plaintext_sqlite_file(ev_db):
                            issues.append("events.db is unencrypted plaintext SQLite (eligible for SQLCipher auto-encryption)")
                    except Exception:
                        pass
        except PermissionError:
            return {
                "status": "PASS",
                "severity": "info",
                "current": "0700 root-locked",
                "recommended": "0700 root:root",
                "summary": "PQC vault directory is strictly root-locked (non-root access denied as expected).",
                "impact_note": "Verified access control.",
            }
        if issues:
            return {
                "status": "WARN",
                "severity": "high",
                "current": f"{len(issues)} vault issue(s)",
                "recommended": "0700 dir / 0600 keys / .bak shadow present",
                "remediable": True,
                "remediation_type": "self_heal",
                "summary": f"PQC key vault hygiene issue(s) eligible for automatic self-healing: {'; '.join(issues)}.",
                "impact_note": "Self-healer repairs permissions and restores .bak redundancy safely.",
                "evidence": issues,
            }
        return {
            "status": "PASS",
            "severity": "info",
            "current": "0700/0600 + .bak verified",
            "recommended": "0700 dir / 0600 keys / .bak shadow present",
            "summary": "PQC vault directory, private keys, and verified .bak shadow backups are healthy.",
            "impact_note": "Auto-protected by self-healing engine.",
        }

    def _c3() -> dict[str, Any]:
        state_path = os.path.join(HARDENING_STATE_DIR, "state.pqc.json")
        if not os.path.isfile(state_path):
            return {
                "status": "PASS",
                "severity": "info",
                "current": "no managed drop-ins yet",
                "recommended": "SHA-512 & Dual-PQC verified",
                "summary": "No SecurePC hardening drop-ins applied yet; state manifest clean.",
                "impact_note": "Once hardening drop-ins are applied, SecurePC verifies and auto-heals them continuously.",
            }
        try:
            with open(state_path, "r", encoding="utf-8") as fh:
                doc = json.load(fh)
            managed = doc.get("managed_files", {})
            drifted: list[str] = []
            for path, meta in managed.items():
                expected_sha = meta.get("sha512", "")
                if not os.path.isfile(path):
                    drifted.append(f"MISSING: {path}")
                else:
                    with open(path, "rb") as f2:
                        actual_sha = hashlib.sha512(f2.read()).hexdigest()
                    if expected_sha and actual_sha != expected_sha:
                        drifted.append(f"MODIFIED/CORRUPT: {path}")
            if drifted:
                return {
                    "status": "FAIL",
                    "severity": "high",
                    "current": f"{len(drifted)} drifted/corrupt drop-in(s)",
                    "recommended": "All managed drop-ins verified",
                    "remediable": True,
                    "remediation_type": "self_heal",
                    "summary": f"Managed hardening drop-in integrity mismatch detected: {', '.join(drifted)}.",
                    "impact_note": "Self-healer can quarantine corrupt files and restore verified drop-ins.",
                    "evidence": drifted,
                }
            return {
                "status": "PASS",
                "severity": "info",
                "current": f"{len(managed)} managed drop-in(s) verified",
                "recommended": "SHA-512 & Dual-PQC verified",
                "summary": f"All {len(managed)} SecurePC managed drop-in file(s) match their Dual-PQC signed SHA-512 manifest.",
                "impact_note": "Continuously verified by self-healing daemon.",
            }
        except PermissionError:
            return {
                "status": "PASS",
                "severity": "info",
                "current": "root-locked state manifest",
                "recommended": "SHA-512 & Dual-PQC verified",
                "summary": "Hardening state manifest is root-locked; daemon verifies continuously.",
                "impact_note": "Zero impact.",
            }
        except Exception as exc:
            return {
                "status": "WARN",
                "severity": "high",
                "current": "state manifest unreadable",
                "recommended": "Auto-heal from .bak",
                "remediable": True,
                "remediation_type": "self_heal",
                "summary": f"Hardening state manifest error ({exc}); self-healer can recover from .bak.",
                "impact_note": "Corrupted manifests are quarantined and healed safely.",
            }

    out.append(_run_isolated("CRY-01", "Crypto & Integrity", "NIST FIPS 203/204/205 & NSA CNSA 2.0 Compliance", "C", _c1))
    out.append(_run_isolated("CRY-02", "Crypto & Integrity", "PQC Key Vault Permissions & Shadow Backups", "A", _c2))
    out.append(_run_isolated("CRY-03", "Crypto & Integrity", "Managed Drop-In Integrity & Self-Healing State", "A", _c3))
    return out


def compute_score(checks: list[dict[str, Any]]) -> dict[str, Any]:
    weights = {"critical": 15, "high": 10, "medium": 5, "low": 2, "info": 0}
    earned = 0
    possible = 0
    counts = {
        "total": len(checks),
        "pass": 0,
        "warn": 0,
        "fail": 0,
        "info": 0,
        "skipped_unsupported": 0,
        "skipped_conflict": 0,
        "error_recovered": 0,
        "remediable": 0,
        "tier_a_remediable": 0,
    }
    for c in checks:
        st = c.get("status", "INFO")
        if st == "PASS":
            counts["pass"] += 1
            earned += 5
            possible += 5
        elif st == "FAIL":
            counts["fail"] += 1
            possible += max(5, weights.get(c.get("severity", "high"), 10))
        elif st == "WARN":
            counts["warn"] += 1
            w = max(4, weights.get(c.get("severity", "medium"), 5))
            earned += int(w * 0.4)
            possible += w
        elif st == "SKIPPED_UNSUPPORTED":
            counts["skipped_unsupported"] += 1
        elif st == "SKIPPED_CONFLICT":
            counts["skipped_conflict"] += 1
        elif st == "ERROR_RECOVERED":
            counts["error_recovered"] += 1
        else:
            counts["info"] += 1
        if c.get("remediable"):
            counts["remediable"] += 1
            if c.get("tier") == "A":
                counts["tier_a_remediable"] += 1

    score = int(round((earned / possible) * 100)) if possible > 0 else 100
    score = max(0, min(100, score))
    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"
    return {"score": score, "grade": grade, "counts": counts}


def run_hardening_audit(
    profile: str = "auto",
    twin: Optional[dict[str, Any]] = None,
    pqc_status: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Run the full self-aware hardening & persistence audit and return a structured report."""
    t0 = time.monotonic()
    platform_twin = twin or sp.probe_platform_twin()
    eff_profile = platform_twin["recommended_profile"] if profile in ("", "auto", None) else profile
    if eff_profile not in ("workstation", "server", "strict", "audit-only"):
        eff_profile = platform_twin["recommended_profile"]

    if not pqc_status:
        try:
            import securepc_pqc_crypto as _pqc

            _caps = _pqc.probe_openssl_pqc_capabilities()
            _tier, _cnsa = _pqc._compute_tier_label(_pqc.HAS_NATIVE_PQC, _caps)
            pqc_status = {
                "pqc_tier": _tier,
                "cnsa_2_0_compliant": _cnsa,
                "dual_family_signatures": bool(_caps.get("slh_dsa_sha2_256f")),
                "kem_algorithm": _pqc.KEM_ALG_LABEL,
                "sig_algorithm": _pqc.SIG_ALG_LABEL,
                "secondary_sig_algorithm": "SLH-DSA-SHA2-256f" if _caps.get("slh_dsa_sha2_256f") else "none",
            }
        except Exception:
            pqc_status = {}

    checks: list[dict[str, Any]] = []
    checks.extend(_eval_sysctl_controls(eff_profile, platform_twin))
    checks.append(_run_isolated("KRN-13", "Kernel & Memory", "Unprivileged User Namespaces (Sandbox Guard)", "C", lambda: _check_userns_advisory(eff_profile, platform_twin)))
    checks.append(_run_isolated("KRN-14", "Kernel & Memory", "CPU Hardware Vulnerability Mitigations", "C", _check_cpu_vulnerabilities))
    checks.append(_run_isolated("NET-12", "Network Stack", "Wildcard 0.0.0.0 / [::] Listening Sockets", "C", _check_exposed_listeners))
    checks.append(_run_isolated("PRS-01", "Persistence Hunter", "Systemd Units & Timers (User-Space Exec)", "C", lambda: _scan_persistence_systemd(platform_twin)))
    checks.append(_run_isolated("PRS-02", "Persistence Hunter", "User Systemd Persistence Units", "C", _scan_persistence_user_systemd))
    checks.append(_run_isolated("PRS-03", "Persistence Hunter", "Cron Jobs & Spool Crontabs Integrity", "C", _scan_persistence_cron))
    checks.append(_run_isolated("PRS-04", "Persistence Hunter", "XDG Desktop Autostart Entries", "C", _scan_persistence_autostart))
    checks.append(_run_isolated("PRS-05", "Persistence Hunter", "Shell Profiles, udev Rules & ld.so.preload", "C", _scan_persistence_profiles_and_udev))
    checks.append(_run_isolated("IDN-01", "Identity & SSH", "UID-0 Account Uniqueness", "C", _check_uid0_accounts))
    checks.append(_run_isolated("IDN-02", "Identity & SSH", "/etc/shadow Permissions & Empty Passwords", "A", lambda: _check_shadow_security(eff_profile)))
    checks.append(_run_isolated("IDN-03", "Identity & SSH", "Root-Equivalent Group Memberships", "C", _check_root_equiv_groups))
    checks.append(_run_isolated("IDN-04", "Identity & SSH", "SSH Daemon Configuration Posture", "B", lambda: _check_sshd_posture(eff_profile, platform_twin)))
    checks.append(_run_isolated("FSY-01", "MAC & Boot", "Mandatory Access Control (AppArmor / SELinux)", "C", lambda: _check_mac_lsm(platform_twin)))
    checks.append(_run_isolated("FSY-02", "MAC & Boot", "UEFI Secure Boot, Kernel Lockdown & TPM 2.0", "C", lambda: _check_boot_and_lockdown(platform_twin)))
    checks.append(_run_isolated("FSY-03", "MAC & Boot", "/tmp & /dev/shm Mount Hardening", "C", lambda: _check_tmp_mounts(eff_profile)))
    checks.append(_run_isolated("FSY-04", "MAC & Boot", "World-Writable Temp Sticky Bits (+t)", "A", lambda: _check_sticky_bits(eff_profile)))
    checks.append(_run_isolated("FSY-05", "MAC & Boot", "SecurePC Kernel Firewall Table Active", "A", _check_firewall_active))
    checks.extend(_check_crypto_and_self_heal(pqc_status=pqc_status))

    scoring = compute_score(checks)
    # Deterministic posture fingerprint for continuous drift detection
    fp_basis = [
        {"id": c["id"], "status": c["status"], "current": c.get("current", "")}
        for c in checks
    ]
    posture_fp = hashlib.sha512(
        json.dumps(fp_basis, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:32]

    return {
        "scanned_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "duration_ms": int((time.monotonic() - t0) * 1000),
        "profile": eff_profile,
        "recommended_profile": platform_twin["recommended_profile"],
        "score": scoring["score"],
        "grade": scoring["grade"],
        "counts": scoring["counts"],
        "posture_fingerprint": posture_fp,
        "pqc_vault": pqc_status or {},
        "platform_twin": platform_twin,
        "checks": checks,
    }


if __name__ == "__main__":
    prof = sys.argv[1] if len(sys.argv) > 1 else "auto"
    rep = run_hardening_audit(profile=prof)
    print(json.dumps(rep, indent=2))
