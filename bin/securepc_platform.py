#!/usr/bin/env python3
"""
SecurePC — Cross-Distro Platform, Hardware & Workload Self-Awareness Engine
Author:  CROW Innovations (https://crowinnovations.com)
License: GNU General Public License v3.0 (GPL-3.0)
GitHub:  https://github.com/CROWInnovations/SecurePC

Probes OS distribution, kernel version/capabilities, CPU architecture, boot/TPM/GPU
hardware, LSMs (AppArmor/SELinux/Lockdown/Yama), init system, package manager, and
active workloads (Docker, Podman, KVM, WireGuard, Tailscale, NVIDIA, GUI/Browsers,
SSH) with zero external dependencies and full cross-distro error tolerance.

Used by the Continuous System Twin and Hardening Engine to adapt rules dynamically
and prevent breaking workloads or hardware across Linux distributions.
"""

import glob
import hashlib
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import time
from typing import Any, Optional


def _read_text(path: str, max_bytes: int = 65536) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(max_bytes).strip()
    except OSError:
        return ""


def _run_quiet(cmd: list[str], timeout: float = 2.0) -> tuple[int, str]:
    try:
        cp = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return cp.returncode, (cp.stdout or "").strip()
    except Exception:
        return -1, ""


def parse_kernel_version(rel: str) -> tuple[int, int, int]:
    m = re.match(r"(\d+)\.(\d+)(?:\.(\d+))?", (rel or "").strip())
    if not m:
        return (0, 0, 0)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


def detect_os_release(os_release_path: str = "/etc/os-release") -> dict[str, Any]:
    raw = _read_text(os_release_path)
    kv: dict[str, str] = {}
    for ln in raw.splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#") or "=" not in ln:
            continue
        k, v = ln.split("=", 1)
        kv[k.strip()] = v.strip().strip('"').strip("'")
    oid = kv.get("ID", "linux").lower()
    id_like = kv.get("ID_LIKE", "").lower()
    tokens = set([oid] + id_like.split())

    if tokens & {"debian", "ubuntu", "kali", "raspbian", "linuxmint", "pop", "parrot"}:
        family = "debian"
    elif tokens & {"rhel", "fedora", "centos", "rocky", "almalinux", "ol"}:
        family = "rhel"
    elif tokens & {"arch", "manjaro", "endeavouros", "garuda"}:
        family = "arch"
    elif tokens & {"suse", "opensuse", "sles", "opensuse-tumbleweed", "opensuse-leap"}:
        family = "suse"
    elif "alpine" in tokens:
        family = "alpine"
    else:
        family = "generic"

    return {
        "id": oid,
        "id_like": id_like,
        "family": family,
        "name": kv.get("NAME", "Linux"),
        "pretty_name": kv.get("PRETTY_NAME", f"Linux ({oid})"),
        "version_id": kv.get("VERSION_ID", ""),
        "codename": kv.get("VERSION_CODENAME", ""),
    }


def detect_init_system() -> str:
    if os.path.isdir("/run/systemd/system"):
        return "systemd"
    if os.path.isdir("/run/openrc") or shutil.which("rc-service"):
        return "openrc"
    if os.path.isdir("/etc/runit") or shutil.which("sv"):
        return "runit"
    if os.path.isdir("/etc/init.d"):
        return "sysvinit"
    return "unknown"


def detect_package_manager() -> dict[str, Any]:
    for mgr, query_tool in (
        ("apt", "dpkg"),
        ("dnf", "rpm"),
        ("yum", "rpm"),
        ("pacman", "pacman"),
        ("zypper", "rpm"),
        ("apk", "apk"),
    ):
        if shutil.which(mgr) or (query_tool != mgr and shutil.which(query_tool)):
            return {
                "manager": mgr if shutil.which(mgr) else query_tool,
                "query_tool": query_tool if shutil.which(query_tool) else mgr,
            }
    return {"manager": "none", "query_tool": "none"}


def detect_virtualization() -> dict[str, Any]:
    if os.path.exists("/.dockerenv") or os.path.exists("/run/.containerenv"):
        return {"is_vm": False, "is_container": True, "type": "container"}
    rc, out = _run_quiet(["systemd-detect-virt"], timeout=1.5)
    if rc == 0 and out and out != "none":
        is_c = out in ("docker", "podman", "lxc", "lxc-libvirt", "systemd-nspawn", "openvz", "wsl")
        return {"is_vm": not is_c, "is_container": is_c, "type": out}
    dmi = " ".join(
        _read_text(p).lower()
        for p in (
            "/sys/class/dmi/id/product_name",
            "/sys/class/dmi/id/sys_vendor",
            "/sys/class/dmi/id/bios_vendor",
        )
    )
    for marker, vtype in (
        ("kvm", "kvm"),
        ("qemu", "qemu"),
        ("virtualbox", "virtualbox"),
        ("vmware", "vmware"),
        ("microsoft corporation", "hyperv"),
        ("xen", "xen"),
        ("amazon ec2", "ec2"),
        ("google compute", "gce"),
    ):
        if marker in dmi:
            return {"is_vm": True, "is_container": False, "type": vtype}
    if "microsoft" in platform.release().lower():
        return {"is_vm": True, "is_container": False, "type": "wsl"}
    return {"is_vm": False, "is_container": False, "type": "bare-metal"}


def detect_hardware() -> dict[str, Any]:
    mem_gb = 0.0
    meminfo = _read_text("/proc/meminfo")
    m = re.search(r"MemTotal:\s+(\d+)\s+kB", meminfo)
    if m:
        mem_gb = round(int(m.group(1)) / (1024 * 1024), 1)

    uefi = os.path.isdir("/sys/firmware/efi")
    secure_boot = "unsupported"
    if uefi:
        sb_files = glob.glob("/sys/firmware/efi/efivars/SecureBoot-*")
        if sb_files:
            try:
                with open(sb_files[0], "rb") as fh:
                    raw = fh.read(16)
                if len(raw) >= 5:
                    secure_boot = "enabled" if raw[4] == 1 else "disabled"
                else:
                    secure_boot = "unknown"
            except OSError:
                secure_boot = "unknown"
        else:
            secure_boot = "unknown"

    tpm2 = os.path.exists("/dev/tpmrm0") or os.path.exists("/dev/tpm0")
    is_laptop = bool(glob.glob("/sys/class/power_supply/BAT*"))
    chassis = _read_text("/sys/class/dmi/id/chassis_type")
    if chassis in ("8", "9", "10", "14", "30", "31", "32"):
        is_laptop = True

    loaded_mods: set[str] = set()
    mods_txt = _read_text("/proc/modules", max_bytes=262144)
    for ln in mods_txt.splitlines():
        parts = ln.split()
        if parts:
            loaded_mods.add(parts[0].lower())

    gpus: list[str] = []
    if shutil.which("lspci"):
        rc, out = _run_quiet(["lspci"], timeout=2.0)
        if rc == 0:
            for ln in out.splitlines():
                if any(k in ln for k in ("VGA compatible", "3D controller", "Display controller")):
                    gpus.append(ln.split(": ", 1)[-1].strip()[:96])

    nvidia_prop = bool(loaded_mods & {"nvidia", "nvidia_drm", "nvidia_modeset"})
    dkms_sensitive = nvidia_prop or bool(loaded_mods & {"vboxdrv", "zfs", "vmmon"})

    return {
        "arch": platform.machine() or "unknown",
        "cpu_count": os.cpu_count() or 1,
        "ram_gb": mem_gb,
        "uefi": uefi,
        "secure_boot": secure_boot,
        "tpm2": tpm2,
        "is_laptop": is_laptop,
        "gpus": gpus,
        "hybrid_gpu": len(gpus) >= 2,
        "nvidia_proprietary": nvidia_prop,
        "dkms_sensitive": dkms_sensitive,
        "product_name": _read_text("/sys/class/dmi/id/product_name")[:80],
    }


def detect_lsm() -> dict[str, Any]:
    lsm_raw = _read_text("/sys/kernel/security/lsm")
    lsms = [x.strip() for x in lsm_raw.split(",") if x.strip()]

    lockdown_raw = _read_text("/sys/kernel/security/lockdown")
    lockdown = "unavailable"
    m = re.search(r"\[([^\]]+)\]", lockdown_raw)
    if m:
        lockdown = m.group(1).strip()

    apparmor_status = "absent"
    apparmor_enforced = 0
    apparmor_complain = 0
    if "apparmor" in lsms or os.path.isdir("/sys/kernel/security/apparmor"):
        aa_enabled = _read_text("/sys/module/apparmor/parameters/enabled")
        apparmor_status = "enabled" if aa_enabled.upper().startswith("Y") else "loaded"
        profiles_txt = _read_text("/sys/kernel/security/apparmor/profiles", max_bytes=262144)
        if profiles_txt:
            for ln in profiles_txt.splitlines():
                if "(enforce)" in ln:
                    apparmor_enforced += 1
                elif "(complain)" in ln:
                    apparmor_complain += 1
            if apparmor_enforced > 0:
                apparmor_status = "enforcing"

    selinux_status = "absent"
    if "selinux" in lsms or os.path.isdir("/sys/fs/selinux"):
        enf = _read_text("/sys/fs/selinux/enforce")
        if enf == "1":
            selinux_status = "enforcing"
        elif enf == "0":
            selinux_status = "permissive"
        else:
            rc, out = _run_quiet(["getenforce"], timeout=1.5)
            selinux_status = out.lower() if rc == 0 and out else "loaded"

    return {
        "active": lsms,
        "lockdown": lockdown,
        "yama": "yama" in lsms or os.path.exists("/proc/sys/kernel/yama/ptrace_scope"),
        "landlock": "landlock" in lsms,
        "apparmor": apparmor_status,
        "apparmor_enforced": apparmor_enforced,
        "apparmor_complain": apparmor_complain,
        "selinux": selinux_status,
    }


def detect_network_interfaces() -> dict[str, Any]:
    up_ifaces: list[str] = []
    vpn_ifaces: list[str] = []
    bridge_ifaces: list[str] = []
    net_dir = "/sys/class/net"
    try:
        for name in sorted(os.listdir(net_dir)):
            if name == "lo":
                continue
            oper = _read_text(os.path.join(net_dir, name, "operstate")).lower()
            is_up = oper in ("up", "unknown")
            if is_up:
                up_ifaces.append(name)
            if name.startswith(("wg", "tailscale", "tun", "tap", "zt", "nordlynx", "proton")):
                vpn_ifaces.append(name)
            if name.startswith(("docker", "br-", "virbr", "cni", "podman", "veth", "lxcbr")):
                bridge_ifaces.append(name)
    except OSError:
        pass
    return {
        "up_interfaces": up_ifaces,
        "vpn_interfaces": vpn_ifaces,
        "bridge_interfaces": bridge_ifaces,
        "multi_nic": len([i for i in up_ifaces if not i.startswith(("veth", "br-", "docker"))]) > 1
        or bool(vpn_ifaces)
        or bool(bridge_ifaces),
    }


def detect_workloads(hardware: Optional[dict[str, Any]] = None, net: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    hw = hardware or {}
    net_info = net or detect_network_interfaces()

    # Check active processes quickly from /proc/*/comm
    comms: set[str] = set()
    try:
        for ent in os.listdir("/proc"):
            if not ent.isdigit():
                continue
            c = _read_text(f"/proc/{ent}/comm", max_bytes=128).lower()
            if c:
                comms.add(c)
    except OSError:
        pass

    gui_desktop = bool(
        comms & {"xorg", "xwayland", "kwin_wayland", "gnome-shell", "xfwm4", "xfce4-session", "lightdm", "gdm3", "sddm", "sway", "hyprland"}
        or os.path.isdir("/usr/share/xsessions")
        or os.path.isdir("/usr/share/wayland-sessions")
    )
    docker = bool(shutil.which("docker") or "dockerd" in comms or any(i.startswith("docker") for i in net_info["bridge_interfaces"]))
    podman = bool(shutil.which("podman") or "podman" in comms)
    libvirt_kvm = bool(shutil.which("virsh") or "libvirtd" in comms or any(i.startswith("virbr") for i in net_info["bridge_interfaces"]))
    virtualbox = bool(shutil.which("VBoxManage") or "vboxsvc" in comms)
    wireguard = bool(shutil.which("wg") or any(i.startswith("wg") for i in net_info["vpn_interfaces"]))
    tailscale = bool(shutil.which("tailscale") or "tailscaled" in comms or any(i.startswith("tailscale") for i in net_info["vpn_interfaces"]))
    openvpn = bool("openvpn" in comms or any(i.startswith("tun") for i in net_info["vpn_interfaces"]))
    browsers_sandbox = bool(
        gui_desktop
        or shutil.which("chromium")
        or shutil.which("google-chrome")
        or shutil.which("brave-browser")
        or shutil.which("firefox")
        or shutil.which("flatpak")
        or comms & {"chromium", "chrome", "firefox-esr", "firefox", "electron"}
    )
    sshd_active = "sshd" in comms
    if not sshd_active and os.path.isdir("/run/systemd/system"):
        rc1, out1 = _run_quiet(["systemctl", "is-active", "ssh"], timeout=1.0)
        rc2, out2 = _run_quiet(["systemctl", "is-active", "sshd"], timeout=1.0)
        sshd_active = (rc1 == 0 and out1 == "active") or (rc2 == 0 and out2 == "active")

    workloads = {
        "gui_desktop": gui_desktop,
        "docker": docker,
        "podman": podman,
        "libvirt_kvm": libvirt_kvm,
        "virtualbox": virtualbox,
        "wireguard": wireguard,
        "tailscale": tailscale,
        "openvpn": openvpn,
        "vpn_present": wireguard or tailscale or openvpn or bool(net_info["vpn_interfaces"]),
        "containers_present": docker or podman or libvirt_kvm,
        "browsers_sandbox": browsers_sandbox,
        "sshd_active": sshd_active,
        "nvidia_proprietary": bool(hw.get("nvidia_proprietary")),
        "dkms_sensitive": bool(hw.get("dkms_sensitive")),
        "multi_nic": bool(net_info.get("multi_nic")),
    }

    # Build human-readable adaptive safety guardrails explaining how SecurePC protects this host
    guardrails: list[dict[str, str]] = []
    if workloads["vpn_present"] or workloads["containers_present"] or workloads["multi_nic"]:
        guardrails.append({
            "control": "net.ipv4.conf.all.rp_filter",
            "adaptation": "Use Loose Mode (2) instead of Strict (1)",
            "reason": "Protects WireGuard, Tailscale, Docker, and multi-NIC asymmetric routing from silent packet drops.",
        })
    if workloads["containers_present"] or workloads["tailscale"]:
        guardrails.append({
            "control": "net.ipv4.ip_forward",
            "adaptation": "Auto-remediation disabled (SKIPPED_CONFLICT)",
            "reason": "IP forwarding is required by Docker/Podman/KVM bridges and Tailscale subnet routing.",
        })
    if workloads["browsers_sandbox"]:
        guardrails.append({
            "control": "kernel.unprivileged_userns_clone",
            "adaptation": "Kept enabled (Advisory only)",
            "reason": "Required by Chromium/Brave/Electron sandboxes, Flatpak, and rootless containers.",
        })
    if workloads["nvidia_proprietary"] or workloads["dkms_sensitive"]:
        guardrails.append({
            "control": "kernel.lockdown / module signing",
            "adaptation": "Read-only audit only (never auto-mutated)",
            "reason": "Proprietary NVIDIA / DKMS kernel modules detected; enforcing strict lockdown can break display/GPU drivers.",
        })
    if workloads["gui_desktop"]:
        guardrails.append({
            "control": "kernel.yama.ptrace_scope",
            "adaptation": "Capped at Restricted (1), never 2 or 3",
            "reason": "Blocks lateral userland credential dumping while keeping local desktop apps and sudo debuggers operational.",
        })
    if not workloads["sshd_active"]:
        guardrails.append({
            "control": "sshd_config.d hardening",
            "adaptation": "Marked PASS / Inactive",
            "reason": "No active SSH daemon detected; zero remote SSH attack surface.",
        })

    return {"flags": workloads, "guardrails": guardrails}


def probe_platform_twin() -> dict[str, Any]:
    """Build a complete self-aware snapshot of the host OS, hardware, LSMs, network, and workloads."""
    t0 = time.monotonic()
    os_info = detect_os_release()
    rel = platform.release()
    kver = parse_kernel_version(rel)
    init_sys = detect_init_system()
    pkg = detect_package_manager()
    virt = detect_virtualization()
    hw = detect_hardware()
    lsm = detect_lsm()
    net = detect_network_interfaces()
    wl = detect_workloads(hardware=hw, net=net)

    recommended_profile = "workstation" if (wl["flags"]["gui_desktop"] or hw["is_laptop"]) else "server"

    active_tags: list[str] = []
    if hw["nvidia_proprietary"]:
        active_tags.append("NVIDIA")
    if hw["hybrid_gpu"]:
        active_tags.append("Hybrid-GPU")
    if hw["tpm2"]:
        active_tags.append("TPM2")
    if hw["uefi"]:
        active_tags.append("UEFI" + (":SecureBoot" if hw["secure_boot"] == "enabled" else ""))
    if wl["flags"]["docker"]:
        active_tags.append("Docker")
    if wl["flags"]["podman"]:
        active_tags.append("Podman")
    if wl["flags"]["libvirt_kvm"]:
        active_tags.append("KVM")
    if wl["flags"]["wireguard"]:
        active_tags.append("WireGuard")
    if wl["flags"]["tailscale"]:
        active_tags.append("Tailscale")
    if wl["flags"]["gui_desktop"]:
        active_tags.append("Desktop-GUI")
    if wl["flags"]["sshd_active"]:
        active_tags.append("SSH-Active")
    if lsm["apparmor"] != "absent":
        active_tags.append(f"AppArmor:{lsm['apparmor']}")
    if lsm["selinux"] != "absent":
        active_tags.append(f"SELinux:{lsm['selinux']}")

    twin = {
        "hostname": socket.gethostname(),
        "os": os_info,
        "kernel": {
            "release": rel,
            "version_tuple": list(kver),
            "major": kver[0],
            "minor": kver[1],
            "patch": kver[2],
        },
        "init_system": init_sys,
        "package_manager": pkg,
        "virtualization": virt,
        "hardware": hw,
        "lsm": lsm,
        "network": net,
        "workloads": wl["flags"],
        "guardrails": wl["guardrails"],
        "active_tags": active_tags,
        "recommended_profile": recommended_profile,
        "probe_duration_ms": int((time.monotonic() - t0) * 1000),
    }

    # Deterministic topology fingerprint (excludes volatile timings)
    fp_basis = {
        "os": os_info["id"],
        "kernel": rel,
        "arch": hw["arch"],
        "lsm": lsm["active"],
        "apparmor": lsm["apparmor"],
        "selinux": lsm["selinux"],
        "lockdown": lsm["lockdown"],
        "secure_boot": hw["secure_boot"],
        "workloads": wl["flags"],
    }
    twin["topology_fingerprint"] = hashlib.sha512(
        json.dumps(fp_basis, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:32]
    return twin


if __name__ == "__main__":
    print(json.dumps(probe_platform_twin(), indent=2))
