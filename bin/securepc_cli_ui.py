#!/usr/bin/env python3
"""
SecurePC — Executive CLI Output Formatter
Author:  CROW Innovations (https://crowinnovations.com)
License: GNU General Public License v3.0 (GPL-3.0)
GitHub:  https://github.com/CROWInnovations/SecurePC

Renders clean, aligned, color-coded terminal reports for hardening audits,
transactional remediations, rollbacks, self-healing verification, System Twin
self-awareness, PrivEsc/SUID audits, and PQC database verification.
"""

import json
import os
import sys
from typing import Any

USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")

RESET = "\033[0m" if USE_COLOR else ""
BOLD = "\033[1m" if USE_COLOR else ""
DIM = "\033[2m" if USE_COLOR else ""
GREEN = "\033[92m" if USE_COLOR else ""
CYAN = "\033[96m" if USE_COLOR else ""
AMBER = "\033[93m" if USE_COLOR else ""
RED = "\033[91m" if USE_COLOR else ""
WHITE = "\033[97m" if USE_COLOR else ""


def _rule(width: int = 96) -> None:
    print(f"{DIM}{'─' * width}{RESET}")


def _hdr(title: str) -> None:
    print(f"\n{BOLD}{CYAN}{title}{RESET}")
    _rule()


def _badge(status: str) -> str:
    s = (status or "").upper()
    if s in ("PASS", "OK", "COMMITTED", "VERIFIED", "VALID"):
        return f"{GREEN}[{s:^8s}]{RESET}"
    if s in ("HEALED", "GUARDED", "SKIPPED_CONFLICT", "ROLLED_BACK"):
        lbl = "GUARDED" if s == "SKIPPED_CONFLICT" else s[:8]
        return f"{CYAN}[{lbl:^8s}]{RESET}"
    if s in ("WARN", "MEDIUM", "INFO"):
        return f"{AMBER}[{s:^8s}]{RESET}"
    if s in ("FAIL", "ERROR", "CRITICAL", "HIGH", "AUTO_ROLLED_BACK"):
        lbl = "ROLLED" if s == "AUTO_ROLLED_BACK" else s[:8]
        return f"{RED}[{lbl:^8s}]{RESET}"
    return f"{DIM}[{s[:8]:^8s}]{RESET}"


def render_hardening_scan(data: dict[str, Any], show_all: bool = False) -> None:
    t = data.get("platform_twin", {})
    c = data.get("counts", {})
    pqc = data.get("pqc_vault", {})
    dr = data.get("drift", {})
    score = int(data.get("score", 0))
    grade = data.get("grade", "-")
    sc_col = GREEN if score >= 85 else (AMBER if score >= 65 else RED)

    _hdr("SecurePC Self-Aware Hardening & System Twin Audit")
    print(f"  Host          : {BOLD}{t.get('hostname', 'unknown')}{RESET}  ({t.get('os', {}).get('pretty_name', 'Linux')})")
    print(f"  Kernel / Arch : {t.get('kernel', {}).get('release', '?')}  |  {t.get('hardware', {}).get('arch', '?')}  |  Init: {t.get('init_system', '?')}  |  Pkg: {t.get('package_manager', {}).get('manager', '?')}")
    print(f"  Profile       : {BOLD}{data.get('profile', 'auto')}{RESET} (Recommended: {data.get('recommended_profile', 'auto')})  |  Scan Time: {data.get('duration_ms', 0)} ms")
    print(f"  Posture Score : {BOLD}{sc_col}{score}/100 (Grade {grade}){RESET}  |  Pass: {GREEN}{c.get('pass', 0)}{RESET}  Warn: {AMBER}{c.get('warn', 0)}{RESET}  Fail: {RED}{c.get('fail', 0)}{RESET}  Guarded: {CYAN}{c.get('skipped_conflict', 0)}{RESET}")
    cnsa_str = f"{GREEN}COMPLIANT{RESET}" if pqc.get("cnsa_2_0_compliant") else f"{AMBER}FALLBACK{RESET}"
    dual_str = "ML-DSA-87 + SLH-DSA-SHA2-256f" if pqc.get("dual_family_signatures") else pqc.get("sig_algorithm", "ML-DSA-87")
    print(f"  PQC Crypto    : {BOLD}{pqc.get('pqc_tier', 'CNSA-2.0')}{RESET} ({cnsa_str})  |  {dual_str}")
    tags = ", ".join(t.get("active_tags", [])) or "Standard Linux"
    print(f"  Detected Stack: {CYAN}{tags}{RESET}")
    if dr.get("drift_count", 0):
        print(f"  Twin Drift    : {AMBER}{dr.get('drift_count')} change(s){RESET} ({RED}{dr.get('regressions', 0)} regression(s){RESET})")

    checks = data.get("checks", [])
    actionable = [x for x in checks if x.get("status") in ("FAIL", "WARN")]
    guarded = [x for x in checks if x.get("status") == "SKIPPED_CONFLICT"]

    if actionable:
        _hdr(f"Findings Requiring Attention ({len(actionable)} total · {c.get('remediable', 0)} safely auto-remediable)")
        for chk in actionable:
            tier_lbl = f"Tier {chk.get('tier', 'C')}"
            fix_lbl = f"{GREEN}Auto-Fix Available{RESET}" if chk.get("remediable") else f"{DIM}Advisory Only{RESET}"
            print(f"  {_badge(chk['status'])} {BOLD}{chk['id']}{RESET}  {DIM}({tier_lbl}){RESET}  {BOLD}{chk['title']}{RESET}  —  {fix_lbl}")
            print(f"             Current: {chk.get('current', '')}   |   Recommended: {GREEN}{chk.get('recommended', '')}{RESET}")
            print(f"             {DIM}{chk.get('summary', '')}{RESET}")
    else:
        _hdr("Findings Requiring Attention")
        print(f"  {_badge('PASS')} All applicable hardening and persistence checks passed.")

    if guarded:
        _hdr(f"Workload Safety Guardrails Active ({len(guarded)} conflict-protected controls)")
        for chk in guarded:
            print(f"  {_badge('GUARDED')} {BOLD}{chk['id']}{RESET}  {chk['title']}  (kept at {chk.get('current', '')})")
            print(f"             {DIM}{chk.get('summary', '')}{RESET}")

    if show_all:
        passed = [x for x in checks if x.get("status") == "PASS"]
        _hdr(f"Passing Controls ({len(passed)})")
        for chk in passed:
            print(f"  {_badge('PASS')} {chk['id']}  {chk['title']}  ({chk.get('current', '')})")

    _rule()
    if c.get("tier_a_remediable", 0) > 0:
        print(f"  Next Step: {BOLD}sudo securepc harden apply TIER_A_BUNDLE{RESET}   (applies {c.get('tier_a_remediable')} safe Tier-A fixes with Dual-PQC rollback)")
    if c.get("remediable", 0) > c.get("tier_a_remediable", 0):
        tb_ids = [x["id"] for x in actionable if x.get("remediable") and x.get("tier") == "B"]
        if tb_ids:
            print(f"  Optional : {BOLD}sudo securepc harden apply {','.join(tb_ids)}{RESET}   (applies workload-guarded Tier-B fix)")
    print(f"  Rollback : {DIM}sudo securepc harden rollback --last{RESET}   |   Self-Heal: {DIM}sudo securepc heal{RESET}\n")


def render_admin_result(kind: str, payload: dict[str, Any]) -> int:
    ok = bool(payload.get("ok"))
    data = payload.get("data") or {}
    msg = payload.get("message") or payload.get("error") or ""

    if kind == "apply":
        _hdr("SecurePC Transactional Hardening Remediation")
        if ok:
            print(f"  Status      : {_badge('COMMITTED')} {GREEN}{msg}{RESET}")
            print(f"  Transaction : {BOLD}{data.get('tx_id', '-')}{RESET}")
            print(f"  Health Check: {GREEN}{data.get('health_check', 'Passed')}{RESET}")
            applied = data.get("applied_sysctls") or {}
            if applied:
                print("\n  Applied Kernel Settings (persisted in /etc/sysctl.d/99-securepc-hardening.conf):")
                for k, v in sorted(applied.items()):
                    print(f"    {_badge('OK')} {k} = {GREEN}{v}{RESET}")
            for sp_res in data.get("special_results") or []:
                print(f"    {_badge('OK')} {sp_res}")
            print(f"\n  Rollback    : {DIM}sudo securepc harden rollback --last{RESET}\n")
            return 0
        else:
            st = "AUTO_ROLLED_BACK" if data.get("auto_rolled_back") else "FAIL"
            print(f"  Status      : {_badge(st)} {RED}{msg}{RESET}")
            if data.get("tx_id"):
                print(f"  Transaction : {data.get('tx_id')}")
            for rej in data.get("rejected") or []:
                print(f"    {_badge('INFO')} {rej.get('id')}: {rej.get('reason')}")
            print("")
            return 1

    if kind == "rollback":
        _hdr("SecurePC Transactional Rollback")
        if ok:
            print(f"  Status      : {_badge('ROLLED_BACK')} {GREEN}{msg}{RESET}")
            for tx in data.get("rolled_back_transactions") or []:
                print(f"    {_badge('OK')} Reverted transaction {BOLD}{tx}{RESET}")
            for kv in data.get("restored_keys") or []:
                print(f"    {_badge('OK')} Restored {kv}")
            print("")
            return 0
        print(f"  Status      : {_badge('FAIL')} {RED}{msg}{RESET}\n")
        return 1

    if kind == "heal":
        _hdr("SecurePC Self-Healing Verification & Repair Report")
        healed = int(data.get("healed_count", 0))
        st_lbl = "HEALED" if healed > 0 else ("OK" if ok else "ERROR")
        print(f"  Overall     : {_badge(st_lbl)} Verified {len(data.get('checks_verified', []))} subsystem(s)  |  Repaired: {CYAN}{healed}{RESET}")
        print("")
        for chk in data.get("checks_verified") or []:
            print(f"  {_badge(chk.get('status', 'OK'))} {BOLD}{chk.get('subsystem', '')}{RESET}")
            print(f"             {DIM}{chk.get('detail', '')}{RESET}")
        if data.get("actions"):
            print("\n  Repair Actions Taken:")
            for act in data["actions"]:
                print(f"    {_badge('HEALED' if act.get('ok') else 'ERROR')} {act.get('component')}: {act.get('action')} -> {act.get('target', '')}")
                if act.get("detail"):
                    print(f"               {DIM}{act['detail']}{RESET}")
                elif act.get("error"):
                    print(f"               {RED}{act['error']}{RESET}")
        print("")
        return 0 if ok else 1

    if kind == "baseline":
        _hdr("SecurePC System Twin Baseline")
        print(f"  Status      : {_badge('OK' if ok else 'FAIL')} {GREEN if ok else RED}{msg}{RESET}\n")
        return 0 if ok else 1

    if kind == "db_verify":
        _hdr("SecurePC PQC Forensic Database Integrity Check")
        valid = bool(ok and data.get("valid"))
        print(f"  Integrity   : {_badge('VERIFIED' if valid else 'FAIL')}")
        if data.get("db_backend"):
            print(f"  DB Backend  : {data.get('db_backend')}")
        print(f"  Events      : {data.get('events_verified', 0)} verified  |  Checkpoints: {data.get('checkpoints_verified', 0)}")
        print(f"  Algorithm   : {data.get('sig_algorithm', 'PQC')} + SHA-512")
        err_detail = data.get("error") or msg or "; ".join(data.get("errors") or [])
        if err_detail and not valid:
            print(f"  Detail      : {RED}{err_detail}{RESET}")
            print(f"  Remediation : {DIM}sudo securepc heal{RESET}")
        print("")
        return 0 if valid else 1

    # Generic clean message
    print(f"  {_badge('OK' if ok else 'FAIL')} {msg}")
    return 0 if ok else 1


def render_twin(twin: dict[str, Any]) -> None:
    _hdr("SecurePC System Twin — Live Self-Awareness Profile")
    os_i = twin.get("os", {})
    hw = twin.get("hardware", {})
    lsm = twin.get("lsm", {})
    net = twin.get("network", {})
    print(f"  Hostname      : {BOLD}{twin.get('hostname', '')}{RESET}")
    print(f"  Distribution  : {os_i.get('pretty_name', 'Linux')}  (Family: {os_i.get('family', 'generic')})")
    print(f"  Kernel        : {twin.get('kernel', {}).get('release', '')}")
    print(f"  Hardware      : {hw.get('arch', '')}  |  {hw.get('cpu_count', 0)} CPUs  |  {hw.get('ram_gb', 0)} GiB RAM  |  {hw.get('product_name', 'Linux Host')}")
    if hw.get("gpus"):
        print(f"  GPUs          : {' + '.join(hw['gpus'])}")
    print(f"  Boot & Root   : UEFI={'Yes' if hw.get('uefi') else 'No'}  |  SecureBoot={hw.get('secure_boot', 'unknown')}  |  TPM 2.0={'Present' if hw.get('tpm2') else 'Absent'}  |  Lockdown={lsm.get('lockdown', 'none')}")
    print(f"  Security LSMs : AppArmor={lsm.get('apparmor', 'absent')}  |  SELinux={lsm.get('selinux', 'absent')}  |  Yama={'Yes' if lsm.get('yama') else 'No'}  |  Landlock={'Yes' if lsm.get('landlock') else 'No'}")
    print(f"  Network NICs  : UP={', '.join(net.get('up_interfaces', [])) or 'none'}  |  VPN={', '.join(net.get('vpn_interfaces', [])) or 'none'}  |  Bridges={', '.join(net.get('bridge_interfaces', [])) or 'none'}")
    print(f"  Active Tags   : {CYAN}{', '.join(twin.get('active_tags', [])) or 'none'}{RESET}")
    print(f"  Profile       : {BOLD}{twin.get('recommended_profile', 'workstation')}{RESET}  |  Topology FP: {DIM}{twin.get('topology_fingerprint', '')}{RESET}")
    guards = twin.get("guardrails") or []
    if guards:
        _hdr(f"Active Adaptive Safety Guardrails ({len(guards)})")
        for g in guards:
            print(f"  {_badge('GUARDED')} {BOLD}{g.get('control')}{RESET} -> {GREEN}{g.get('adaptation')}{RESET}")
            print(f"             {DIM}{g.get('reason')}{RESET}")
    print("")


def main() -> int:
    if len(sys.argv) < 2:
        return 1
    mode = sys.argv[1]
    as_json = "--json" in sys.argv[2:]
    raw = sys.stdin.read().strip()
    if not raw:
        print(f"  {_badge('FAIL')} No response received.")
        return 1
    try:
        obj = json.loads(raw)
    except Exception:
        try:
            obj = json.loads(raw.splitlines()[-1])
        except Exception:
            print(raw)
            return 0
    if as_json:
        print(json.dumps(obj, indent=2))
        return 0 if obj.get("ok", True) else 1
    if mode == "twin":
        render_twin(obj)
        return 0
    if mode == "scan":
        render_hardening_scan(obj, show_all=("--all" in sys.argv[2:]))
        return 0
    return render_admin_result(mode, obj)


if __name__ == "__main__":
    raise SystemExit(main())
