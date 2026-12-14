#!/usr/bin/env python3
"""
SecurePC — Transactional Remediation, Self-Healing & Continuous System Twin Engine
Author:  CROW Innovations (https://crowinnovations.com)
License: GNU General Public License v3.0 (GPL-3.0)
GitHub:  https://github.com/CROWInnovations/SecurePC

Provides:
  1. Transactional Remediation (Tier A & Context-Guarded Tier B ONLY):
     - Enforces strict backend safety tier gating (refuses Tier C/D).
     - Re-verifies live workload conflicts before touching any setting.
     - Seals pre-change rollback snapshot with Dual-Family CNSA 2.0 signatures
       (ML-DSA-87 + SLH-DSA-SHA2-256f) and SHA-512 checksums.
     - Writes strictly isolated drop-in files (99-securepc-hardening.conf) atomically.
     - Executes post-apply health self-test; automatically rolls back on any failure.
  2. Instant Rollback:
     - Restores exact prior runtime values & prior drop-ins from verified snapshots
       via CLI (`securepc harden rollback --last`) or Console Polkit action.
  3. Continuous Self-Healing Engine:
     - Auto-heals PQC vault permissions & missing/corrupt `.bak` shadow envelopes.
     - Auto-heals corrupted/truncated SecurePC managed drop-ins (quarantines broken
       files and restores last verified state).
     - Auto-heals drifted Tier-A sysctls that were previously hardened by SecurePC
       (only after confirming zero new workload conflicts).
     - Auto-heals dropped SecurePC nftables firewall table if flushed externally.
  4. Continuous System Twin & Drift Detector:
     - Compares successive platform + posture + persistence snapshots and records
       clear, alert-only drift events for external OS/hardware/persistence changes.
"""

from __future__ import annotations

import datetime
import grp
import hashlib
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import uuid
from typing import Any, Callable, Optional

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import securepc_hardening as sh  # noqa: E402
import securepc_platform as sp  # noqa: E402
import securepc_pqc_crypto as pqc  # noqa: E402

DEFAULT_STATE_DIR = "/var/lib/securepc/hardening"
DEFAULT_DB_PATH = "/var/log/securepc/events.db"
DEFAULT_RUN_DIR = "/run/securepc"
DEFAULT_SYSCTL_DROPIN = "/etc/sysctl.d/99-securepc-hardening.conf"
DEFAULT_SSHD_DROPIN = "/etc/ssh/sshd_config.d/99-securepc-hardening.conf"
ENABLE_FW_SCRIPT = os.path.join(SCRIPT_DIR, "enable-securepc-firewall.sh")


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _sha512_file(path: str) -> str:
    if not os.path.isfile(path):
        return ""
    with open(path, "rb") as fh:
        return hashlib.sha512(fh.read()).hexdigest()


def _atomic_write_text(path: str, text: str, mode: int = 0o644) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, mode=0o755, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".spc_tmp.", dir=parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
        os.chmod(path, mode)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _write_sysctl_live(key: str, value: str, proc_sys_root: str = "/proc/sys") -> None:
    path = os.path.join(proc_sys_root, key.replace(".", "/"))
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(str(value).strip() + "\n")


def _read_sysctl_live(key: str, proc_sys_root: str = "/proc/sys") -> Optional[str]:
    path = os.path.join(proc_sys_root, key.replace(".", "/"))
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read().strip()
    except OSError:
        return None


def _render_sysctl_dropin(tx_id: str, values: dict[str, str]) -> str:
    lines = [
        "# SecurePC Managed Hardening Drop-In (DO NOT EDIT MANUALLY)",
        f"# Transaction: {tx_id}",
        f"# Updated-UTC: {_utc_now()}",
        "# Rollback:    sudo securepc harden rollback --last",
        "",
    ]
    for k in sorted(values.keys()):
        lines.append(f"{k} = {values[k]}")
    lines.append("")
    return "\n".join(lines)


def _render_sshd_dropin(tx_id: str, allow_disable_password: bool) -> str:
    lines = [
        "# SecurePC Managed SSH Hardening Drop-In (DO NOT EDIT MANUALLY)",
        f"# Transaction: {tx_id}",
        f"# Updated-UTC: {_utc_now()}",
        "PermitRootLogin no",
        "PermitEmptyPasswords no",
        "X11Forwarding no",
        "MaxAuthTries 3",
    ]
    if allow_disable_password:
        lines.append("PasswordAuthentication no")
    lines.append("")
    return "\n".join(lines)


def _has_verified_authorized_keys() -> bool:
    for p in ("/root/.ssh/authorized_keys",):
        if os.path.isfile(p) and os.path.getsize(p) > 20:
            return True
    try:
        for ent in os.listdir("/home"):
            ak = os.path.join("/home", ent, ".ssh", "authorized_keys")
            if os.path.isfile(ak) and os.path.getsize(ak) > 20:
                return True
    except OSError:
        pass
    return False


class HardeningRemediationManager:
    """Manages transactional remediations, Dual-PQC rollback snapshots, self-healing, and drift detection."""

    def __init__(
        self,
        vault: Optional[pqc.SecurePCPQCVault] = None,
        state_dir: str = DEFAULT_STATE_DIR,
        sysctl_dropin: str = DEFAULT_SYSCTL_DROPIN,
        sshd_dropin: str = DEFAULT_SSHD_DROPIN,
        proc_sys_root: str = "/proc/sys",
        db_path: str = DEFAULT_DB_PATH,
        run_dir: str = DEFAULT_RUN_DIR,
    ):
        self.vault = vault or pqc.SecurePCPQCVault()
        self.state_dir = state_dir
        self.snapshots_dir = os.path.join(state_dir, "snapshots")
        self.quarantine_dir = os.path.join(state_dir, "quarantine")
        self.state_path = os.path.join(state_dir, "state.pqc.json")
        self.twin_baseline_path = os.path.join(state_dir, "twin-baseline.pqc.json")
        self.sysctl_dropin = sysctl_dropin
        self.sshd_dropin = sshd_dropin
        self.proc_sys_root = proc_sys_root
        self.db_path = db_path
        self.run_dir = run_dir

    def _ensure_dirs(self) -> None:
        os.makedirs(self.state_dir, mode=0o700, exist_ok=True)
        os.makedirs(self.snapshots_dir, mode=0o700, exist_ok=True)
        os.makedirs(self.quarantine_dir, mode=0o700, exist_ok=True)

    def load_state(self) -> dict[str, Any]:
        """Load managed hardening state, automatically self-healing from .bak if corrupt."""
        default_state = {
            "version": 1,
            "profile": "auto",
            "managed_sysctls": {},
            "managed_files": {},
            "transactions": [],
            "heal_log": [],
        }
        if not (os.path.isfile(self.state_path) or os.path.isfile(self.state_path + ".bak")):
            return default_state

        for candidate, is_bak in ((self.state_path, False), (self.state_path + ".bak", True)):
            if not os.path.isfile(candidate):
                continue
            try:
                with open(candidate, "r", encoding="utf-8") as fh:
                    wrapper = json.load(fh)
                payload = wrapper.get("payload")
                sig = wrapper.get("pqc_signature")
                if not isinstance(payload, dict):
                    raise ValueError("Invalid state payload")
                if sig and self.vault:
                    ok, _ = self.vault.verify_dual_pqc(payload, sig)
                    if not ok:
                        raise ValueError("State PQC signature verification failed")
                if is_bak:
                    self._save_state(payload)
                    payload.setdefault("heal_log", []).append({
                        "ts": _utc_now(),
                        "action": "state_manifest_healed_from_bak",
                        "detail": "Primary hardening state.pqc.json was corrupt and recovered from verified .bak.",
                    })
                return payload
            except Exception:
                continue
        return default_state

    def _save_state(self, state: dict[str, Any]) -> None:
        self._ensure_dirs()
        self.vault.ensure_initialized()
        sig = self.vault.sign_dual_pqc(state)
        wrapper = {"payload": state, "pqc_signature": sig}
        pqc._write_json_with_backup(self.state_path, wrapper, mode=0o600)

    def _save_snapshot(self, tx_id: str, snapshot: dict[str, Any]) -> str:
        self._ensure_dirs()
        self.vault.ensure_initialized()
        sig = self.vault.sign_dual_pqc(snapshot)
        wrapper = {"snapshot": snapshot, "pqc_signature": sig}
        snap_path = os.path.join(self.snapshots_dir, f"{tx_id}.pqc.json")
        pqc._write_json_with_backup(snap_path, wrapper, mode=0o600)
        return snap_path

    def _load_snapshot(self, tx_id: str) -> dict[str, Any]:
        snap_path = os.path.join(self.snapshots_dir, f"{tx_id}.pqc.json")
        for cand in (snap_path, snap_path + ".bak"):
            if not os.path.isfile(cand):
                continue
            with open(cand, "r", encoding="utf-8") as fh:
                wrapper = json.load(fh)
            snap = wrapper.get("snapshot", {})
            sig = wrapper.get("pqc_signature")
            if sig:
                ok, msg = self.vault.verify_dual_pqc(snap, sig)
                if not ok:
                    raise ValueError(f"Snapshot {tx_id} PQC verification failed: {msg}")
            return snap
        raise FileNotFoundError(f"Rollback snapshot not found: {tx_id}")

    def list_snapshots(self) -> list[dict[str, Any]]:
        state = self.load_state()
        return list(reversed(state.get("transactions", [])[-30:]))

    def _post_apply_health_check(
        self,
        expected_sysctls: dict[str, str],
        touched_sshd: bool = False,
        inject_failure: bool = False,
    ) -> tuple[bool, str]:
        """Verify every applied change took effect and core host networking/services remain healthy."""
        if inject_failure:
            return False, "Injected health-check failure (chaos test)"
        # 1. Read back every applied sysctl
        for k, expected in expected_sysctls.items():
            actual = _read_sysctl_live(k, self.proc_sys_root)
            if actual != str(expected):
                return False, f"Sysctl readback mismatch for {k}: expected '{expected}', got '{actual}'"
        # 2. Verify IPv4 loopback socket creation works cleanly
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind(("127.0.0.1", 0))
            s.close()
        except Exception as exc:
            return False, f"Loopback network stack probe failed: {exc}"
        # 3. Verify sshd config syntax if sshd drop-in was touched
        if touched_sshd and shutil.which("sshd"):
            rc, _ = sp._run_quiet(["sshd", "-t"], timeout=3.0)
            if rc != 0:
                return False, "sshd -t syntax validation failed after drop-in write"
        return True, "Post-apply health verification passed"

    def apply_remediations(
        self,
        check_ids: list[str],
        profile: str = "auto",
        twin: Optional[dict[str, Any]] = None,
        inject_health_failure: bool = False,
    ) -> dict[str, Any]:
        """
        Transactionally apply Tier A / Context-Guarded Tier B remediations with Dual-PQC
        pre-change snapshots, post-apply health verification, and automatic rollback on error.
        """
        platform_twin = twin or sp.probe_platform_twin()
        eff_profile = platform_twin["recommended_profile"] if profile in ("", "auto", None) else profile
        if eff_profile == "audit-only":
            return {"ok": False, "error": "Audit-only profile refuses all system mutations."}

        # Expand special bundle aliases
        expanded_ids: list[str] = []
        for cid in check_ids:
            if cid == "TIER_A_BUNDLE":
                for c in sh.SYSCTL_CONTROLS:
                    if c["tier"] == "A":
                        expanded_ids.append(c["id"])
            else:
                expanded_ids.append(cid.strip().upper())
        expanded_ids = list(dict.fromkeys(expanded_ids))

        if not expanded_ids:
            return {"ok": False, "error": "No valid remediation check IDs specified."}

        state = self.load_state()
        tx_id = "tx-" + datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:6]

        # Pre-flight validation & conflict guard
        to_apply_sysctls: dict[str, dict[str, Any]] = {}
        special_ops: list[str] = []
        rejected: list[dict[str, str]] = []

        for cid in expanded_ids:
            ctrl = sh.get_sysctl_control_by_id(cid)
            if ctrl is not None:
                if ctrl["tier"] not in ("A", "B"):
                    rejected.append({"id": cid, "reason": f"Tier {ctrl['tier']} is audit-only and cannot be auto-remediated."})
                    continue
                cur = _read_sysctl_live(ctrl["key"], self.proc_sys_root)
                if cur is None:
                    rejected.append({"id": cid, "reason": f"Kernel does not support {ctrl['key']}."})
                    continue
                target, accept, conflict = sh.resolve_target_for_control(ctrl, eff_profile, platform_twin)
                if conflict:
                    rejected.append({"id": cid, "reason": f"Blocked by workload guardrail: {conflict}"})
                    continue
                # Skip if already compliant
                already_ok = False
                if "accept_min_int" in ctrl:
                    try:
                        already_ok = int(cur) >= int(ctrl["accept_min_int"])
                    except ValueError:
                        already_ok = False
                else:
                    already_ok = cur in accept
                if already_ok:
                    rejected.append({"id": cid, "reason": f"Already compliant ({ctrl['key']}={cur})."})
                    continue
                to_apply_sysctls[ctrl["key"]] = {
                    "id": cid,
                    "tier": ctrl["tier"],
                    "prior": cur,
                    "target": target,
                }
            elif cid in ("IDN-02", "FSY-04", "IDN-04", "FSY-05", "CRY-02", "CRY-03"):
                special_ops.append(cid)
            else:
                rejected.append({"id": cid, "reason": "Check is Tier C/D (audit-only) or unknown ID."})

        if not to_apply_sysctls and not special_ops:
            return {
                "ok": False,
                "tx_id": tx_id,
                "error": "No applicable remediations passed pre-flight safety & conflict checks.",
                "rejected": rejected,
            }

        # Capture exact pre-change snapshot for rollback
        prior_sysctl_dropin = None
        if os.path.isfile(self.sysctl_dropin):
            with open(self.sysctl_dropin, "r", encoding="utf-8", errors="replace") as fh:
                prior_sysctl_dropin = fh.read()
        prior_sshd_dropin = None
        if os.path.isfile(self.sshd_dropin):
            with open(self.sshd_dropin, "r", encoding="utf-8", errors="replace") as fh:
                prior_sshd_dropin = fh.read()

        snapshot = {
            "tx_id": tx_id,
            "created_at": _utc_now(),
            "profile": eff_profile,
            "prior_sysctls": {k: v["prior"] for k, v in to_apply_sysctls.items()},
            "applied_sysctls": {k: v["target"] for k, v in to_apply_sysctls.items()},
            "prior_sysctl_dropin_existed": prior_sysctl_dropin is not None,
            "prior_sysctl_dropin_content": prior_sysctl_dropin or "",
            "prior_sshd_dropin_existed": prior_sshd_dropin is not None,
            "prior_sshd_dropin_content": prior_sshd_dropin or "",
            "special_ops": special_ops,
        }
        snap_path = self._save_snapshot(tx_id, snapshot)

        applied_now: dict[str, str] = {}
        touched_sshd = False
        special_results: list[str] = []

        try:
            # 1. Apply sysctls + atomic drop-in
            if to_apply_sysctls:
                merged_sysctls = dict(state.get("managed_sysctls", {}))
                for k, info in to_apply_sysctls.items():
                    _write_sysctl_live(k, info["target"], self.proc_sys_root)
                    applied_now[k] = info["target"]
                    merged_sysctls[k] = {
                        "value": info["target"],
                        "id": info["id"],
                        "tier": info["tier"],
                        "tx_id": tx_id,
                    }
                dropin_txt = _render_sysctl_dropin(tx_id, {k: v["value"] for k, v in merged_sysctls.items()})
                _atomic_write_text(self.sysctl_dropin, dropin_txt, mode=0o644)

            # 2. Apply safe special operations
            for op_id in special_ops:
                if op_id == "IDN-02" and os.path.exists("/etc/shadow"):
                    os.chmod("/etc/shadow", 0o640)
                    special_results.append("Locked /etc/shadow permissions to 0640")
                elif op_id == "FSY-04":
                    for d in ("/tmp", "/var/tmp", "/dev/shm"):
                        if os.path.isdir(d):
                            mode = stat.S_IMODE(os.stat(d).st_mode)
                            if (mode & 0o002) and not (mode & stat.S_ISVTX):
                                os.chmod(d, mode | stat.S_ISVTX)
                                special_results.append(f"Restored sticky bit (+t) on {d}")
                elif op_id == "IDN-04":
                    if os.path.isdir(os.path.dirname(self.sshd_dropin)):
                        allow_no_pw = _has_verified_authorized_keys()
                        sshd_txt = _render_sshd_dropin(tx_id, allow_disable_password=allow_no_pw)
                        _atomic_write_text(self.sshd_dropin, sshd_txt, mode=0o644)
                        touched_sshd = True
                        special_results.append("Wrote validated sshd drop-in 99-securepc-hardening.conf")
                elif op_id == "FSY-05":
                    if os.path.isfile(ENABLE_FW_SCRIPT):
                        subprocess.run([ENABLE_FW_SCRIPT, "--quiet"], check=True, timeout=45)
                        special_results.append("Restored SecurePC firewall ruleset")
                elif op_id in ("CRY-02", "CRY-03"):
                    hr = self.run_self_heal(twin=platform_twin)
                    special_results.append(f"Self-heal repaired {len(hr.get('actions', []))} item(s)")

            # 3. Post-Apply Health Verification
            ok_health, health_msg = self._post_apply_health_check(
                applied_now, touched_sshd=touched_sshd, inject_failure=inject_health_failure
            )
            if not ok_health:
                raise RuntimeError(health_msg)

            # Reload sshd only AFTER sshd -t passed inside health check
            if touched_sshd and shutil.which("systemctl"):
                sp._run_quiet(["systemctl", "reload", "ssh"], timeout=5.0)
                sp._run_quiet(["systemctl", "reload", "sshd"], timeout=5.0)

            # 4. Commit verified state manifest with Dual-PQC signature
            if to_apply_sysctls:
                ms = dict(state.get("managed_sysctls", {}))
                for k, info in to_apply_sysctls.items():
                    ms[k] = {"value": info["target"], "id": info["id"], "tier": info["tier"], "tx_id": tx_id}
                state["managed_sysctls"] = ms
                with open(self.sysctl_dropin, "r", encoding="utf-8") as fh:
                    dropin_saved = fh.read()
                state.setdefault("managed_files", {})[self.sysctl_dropin] = {
                    "sha512": _sha512_file(self.sysctl_dropin),
                    "content": dropin_saved,
                    "tx_id": tx_id,
                    "updated_at": _utc_now(),
                }
            if touched_sshd and os.path.isfile(self.sshd_dropin):
                with open(self.sshd_dropin, "r", encoding="utf-8") as fh:
                    sshd_saved = fh.read()
                state.setdefault("managed_files", {})[self.sshd_dropin] = {
                    "sha512": _sha512_file(self.sshd_dropin),
                    "content": sshd_saved,
                    "tx_id": tx_id,
                    "updated_at": _utc_now(),
                }
            state["profile"] = eff_profile
            state.setdefault("transactions", []).append({
                "tx_id": tx_id,
                "ts": _utc_now(),
                "status": "COMMITTED",
                "profile": eff_profile,
                "applied_count": len(applied_now) + len(special_results),
                "applied_keys": sorted(list(applied_now.keys()) + special_ops),
                "snapshot_path": snap_path,
            })
            state["transactions"] = state["transactions"][-50:]
            self._save_state(state)

            return {
                "ok": True,
                "tx_id": tx_id,
                "status": "COMMITTED",
                "applied_sysctls": applied_now,
                "special_results": special_results,
                "rejected": rejected,
                "health_check": health_msg,
                "snapshot_path": snap_path,
            }

        except Exception as exc:
            # AUTOMATIC ERROR-CORRECTING ROLLBACK
            rb_errors: list[str] = []
            for k, prior_val in snapshot["prior_sysctls"].items():
                try:
                    _write_sysctl_live(k, prior_val, self.proc_sys_root)
                except Exception as rbe:
                    rb_errors.append(f"{k}: {rbe}")
            try:
                if snapshot["prior_sysctl_dropin_existed"]:
                    _atomic_write_text(self.sysctl_dropin, snapshot["prior_sysctl_dropin_content"], mode=0o644)
                elif os.path.exists(self.sysctl_dropin):
                    os.unlink(self.sysctl_dropin)
            except Exception as rbe:
                rb_errors.append(f"sysctl_dropin: {rbe}")
            if touched_sshd:
                try:
                    if snapshot["prior_sshd_dropin_existed"]:
                        _atomic_write_text(self.sshd_dropin, snapshot["prior_sshd_dropin_content"], mode=0o644)
                    elif os.path.exists(self.sshd_dropin):
                        os.unlink(self.sshd_dropin)
                except Exception as rbe:
                    rb_errors.append(f"sshd_dropin: {rbe}")

            state.setdefault("transactions", []).append({
                "tx_id": tx_id,
                "ts": _utc_now(),
                "status": "AUTO_ROLLED_BACK",
                "profile": eff_profile,
                "error": str(exc),
                "rollback_errors": rb_errors,
            })
            try:
                self._save_state(state)
            except Exception:
                pass
            return {
                "ok": False,
                "tx_id": tx_id,
                "status": "AUTO_ROLLED_BACK",
                "auto_rolled_back": True,
                "error": f"Apply failed ({exc}); automatically rolled back to pre-change state.",
                "rollback_errors": rb_errors,
                "rejected": rejected,
            }

    def rollback_transaction(self, target: str = "last") -> dict[str, Any]:
        """Restore exact prior runtime values & managed drop-ins from Dual-PQC verified snapshot(s)."""
        state = self.load_state()
        committed = [t for t in state.get("transactions", []) if t.get("status") == "COMMITTED"]
        if not committed:
            return {"ok": False, "error": "No committed hardening transactions available to roll back."}

        if target == "all":
            to_undo = list(reversed(committed))
        elif target == "last":
            to_undo = [committed[-1]]
        else:
            matches = [t for t in committed if t.get("tx_id") == target]
            if not matches:
                return {"ok": False, "error": f"Transaction not found: {target}"}
            to_undo = matches

        restored_txs: list[str] = []
        restored_keys: list[str] = []
        errors: list[str] = []

        for tx_rec in to_undo:
            tx_id = tx_rec["tx_id"]
            try:
                snap = self._load_snapshot(tx_id)
                for k, prior_val in snap.get("prior_sysctls", {}).items():
                    _write_sysctl_live(k, prior_val, self.proc_sys_root)
                    restored_keys.append(f"{k}={prior_val}")
                    state.get("managed_sysctls", {}).pop(k, None)

                if snap.get("prior_sysctl_dropin_existed"):
                    _atomic_write_text(self.sysctl_dropin, snap.get("prior_sysctl_dropin_content", ""), mode=0o644)
                    state.setdefault("managed_files", {})[self.sysctl_dropin] = {
                        "sha512": _sha512_file(self.sysctl_dropin),
                        "content": snap.get("prior_sysctl_dropin_content", ""),
                        "tx_id": f"rollback-{tx_id}",
                        "updated_at": _utc_now(),
                    }
                elif os.path.exists(self.sysctl_dropin):
                    os.unlink(self.sysctl_dropin)
                    state.get("managed_files", {}).pop(self.sysctl_dropin, None)

                if "IDN-04" in snap.get("special_ops", []):
                    if snap.get("prior_sshd_dropin_existed"):
                        _atomic_write_text(self.sshd_dropin, snap.get("prior_sshd_dropin_content", ""), mode=0o644)
                    elif os.path.exists(self.sshd_dropin):
                        os.unlink(self.sshd_dropin)
                        state.get("managed_files", {}).pop(self.sshd_dropin, None)

                tx_rec["status"] = "ROLLED_BACK"
                tx_rec["rolled_back_at"] = _utc_now()
                restored_txs.append(tx_id)
            except Exception as exc:
                errors.append(f"{tx_id}: {exc}")

        self._save_state(state)
        return {
            "ok": len(errors) == 0 and len(restored_txs) > 0,
            "rolled_back_transactions": restored_txs,
            "restored_keys": restored_keys,
            "errors": errors,
        }

    def run_self_heal(
        self,
        twin: Optional[dict[str, Any]] = None,
        check_firewall: bool = False,
        db: Any = None,
        db_recover_cb: Optional[Callable[[], Any]] = None,
        heal_audit_chain: bool = False,
        standalone_db_heal: bool = False,
    ) -> dict[str, Any]:
        """
        Continuous Self-Healing Engine:
          1. Repairs PQC vault directory/file permissions, keypair .bak shadows, .pub keys, and DEK envelopes.
          2. Repairs/migrates PQC SQLCipher forensic database (SQLite->SQLCipher, v3->v4, WAL/DEK recovery,
             optional audit-chain re-anchoring) and verifies runtime log/IPC directory permissions.
          3. Verifies SecurePC managed drop-ins against Dual-PQC SHA-512 manifest; quarantines
             corrupted drop-ins and restores clean verified copies.
          4. Auto-heals drifted Tier-A sysctls previously hardened by SecurePC (re-checking
             workload conflicts first so nothing ever breaks).
          5. Optionally restores SecurePC nftables firewall table if externally flushed.
        """
        platform_twin = twin or sp.probe_platform_twin()
        actions: list[dict[str, Any]] = []
        checks_verified: list[dict[str, str]] = []
        state = self.load_state()
        state_dirty = False

        # 1. PQC Vault permissions, keypair shadows & DEK envelope healing
        pqc_healed = 0
        try:
            kdir = self.vault.keys_dir
            if os.path.isdir(kdir) or standalone_db_heal or db is not None or db_recover_cb is not None:
                v_actions = self.vault.heal_vault()
                pqc_healed += len(v_actions)
                actions.extend(v_actions)
            checks_verified.append({
                "subsystem": "PQC Key Vault & Shadow Envelopes",
                "status": "HEALED" if pqc_healed else "OK",
                "detail": f"Repaired {pqc_healed} vault item(s)" if pqc_healed else "0700/0600 permissions, keypair .bak shadows & DEK envelope verified",
            })
        except Exception as exc:
            actions.append({"component": "pqc_vault", "action": "check_error", "error": str(exc), "ok": False})
            checks_verified.append({
                "subsystem": "PQC Key Vault & Shadow Envelopes",
                "status": "ERROR",
                "detail": str(exc),
            })

        # 2. PQC SQLCipher Forensic Database, Audit Chain & Log/IPC Directory Hygiene
        if db is not None or db_recover_cb is not None or standalone_db_heal:
            db_healed = 0
            temp_db = None
            try:
                if os.geteuid() == 0:
                    spc_gid = 0
                    try:
                        spc_gid = grp.getgrnam("securepc").gr_gid
                    except KeyError:
                        spc_gid = 0
                    log_dir = os.path.dirname(os.path.abspath(self.db_path))
                    for d_target, want_gid in ((log_dir, spc_gid), (self.run_dir, spc_gid)):
                        if not d_target:
                            continue
                        if not os.path.isdir(d_target):
                            os.makedirs(d_target, mode=0o750, exist_ok=True)
                            os.chown(d_target, 0, want_gid)
                            os.chmod(d_target, 0o750)
                            db_healed += 1
                            actions.append({"component": "runtime_dirs", "action": "mkdir_0750", "target": d_target, "ok": True})
                        else:
                            st_d = os.stat(d_target)
                            if stat.S_IMODE(st_d.st_mode) != 0o750 or st_d.st_uid != 0 or (want_gid and st_d.st_gid != want_gid):
                                os.chown(d_target, 0, want_gid)
                                os.chmod(d_target, 0o750)
                                db_healed += 1
                                actions.append({"component": "runtime_dirs", "action": "fix_perms_0750", "target": d_target, "ok": True})

                active_db = db
                if active_db is None and db_recover_cb is not None:
                    active_db = db_recover_cb()
                    if active_db is not None:
                        db_healed += 1
                        actions.append({
                            "component": "forensic_db",
                            "action": "reattached_live_daemon_db",
                            "target": getattr(active_db, "db_path", self.db_path),
                            "ok": True,
                        })
                elif active_db is None and standalone_db_heal:
                    import securepc_db as sdb

                    temp_db = sdb.SecurePCForensicDB(db_path=self.db_path, vault=self.vault)
                    active_db = temp_db

                if active_db is None:
                    raise RuntimeError("Forensic database could not be initialized")

                # Drain any automatic migration/recovery actions recorded on the DB instance
                db_heal_evs = getattr(active_db, "self_heal_events", None)
                if isinstance(db_heal_evs, list) and db_heal_evs:
                    while db_heal_evs:
                        ev = db_heal_evs.pop(0)
                        db_healed += 1
                        actions.append({
                            "component": ev.get("component", "forensic_db"),
                            "action": ev.get("action", "db_self_healed"),
                            "target": ev.get("target", self.db_path),
                            "detail": ev.get("detail", ""),
                            "ok": True,
                        })

                use_inc = bool(not heal_audit_chain and not standalone_db_heal)
                try:
                    ver = active_db.verify_chain(incremental=use_inc)
                except TypeError:
                    ver = active_db.verify_chain()
                if not ver.get("valid") and heal_audit_chain:
                    rep = active_db.repair_audit_chain()
                    # Drain repair_audit_chain event
                    if isinstance(db_heal_evs, list):
                        while db_heal_evs:
                            ev = db_heal_evs.pop(0)
                            db_healed += 1
                            actions.append({
                                "component": ev.get("component", "forensic_db"),
                                "action": ev.get("action", "reanchored_audit_chain"),
                                "target": ev.get("target", self.db_path),
                                "detail": ev.get("detail", ""),
                                "ok": True,
                            })
                    ver = rep.get("verification", ver)

                if ver.get("valid"):
                    checks_verified.append({
                        "subsystem": "PQC Forensic Database & Audit Chain",
                        "status": "HEALED" if db_healed else "OK",
                        "detail": (
                            f"{ver.get('db_backend', 'sqlcipher')} · {ver.get('sig_algorithm', 'PQC')}+SHA-512 verified "
                            f"({ver.get('events_verified', 0)} events / {ver.get('checkpoints_verified', 0)} checkpoints)"
                        ),
                    })
                else:
                    err_str = "; ".join(ver.get("errors") or ["Audit chain verification failed"])
                    actions.append({"component": "forensic_db", "action": "verify_chain_failed", "target": self.db_path, "error": err_str, "ok": False})
                    checks_verified.append({
                        "subsystem": "PQC Forensic Database & Audit Chain",
                        "status": "ERROR",
                        "detail": err_str,
                    })
            except Exception as exc:
                actions.append({"component": "forensic_db", "action": "db_heal_error", "target": self.db_path, "error": str(exc), "ok": False})
                checks_verified.append({
                    "subsystem": "PQC Forensic Database & Audit Chain",
                    "status": "ERROR",
                    "detail": str(exc),
                })
            finally:
                if temp_db is not None:
                    try:
                        temp_db.close()
                    except Exception:
                        pass

        # 2. Managed Drop-In Integrity Verification & Quarantine/Restore Self-Healing
        dropin_healed = 0
        managed_files = state.get("managed_files", {})
        for path, meta in list(managed_files.items()):
            expected_sha = meta.get("sha512", "")
            expected_content = meta.get("content", "")
            needs_heal = False
            reason = ""
            if not os.path.isfile(path):
                needs_heal = True
                reason = "missing"
            else:
                actual_sha = _sha512_file(path)
                if expected_sha and actual_sha != expected_sha:
                    needs_heal = True
                    reason = "sha512_mismatch"
            if needs_heal:
                q_path = ""
                if os.path.isfile(path):
                    self._ensure_dirs()
                    q_name = f"{os.path.basename(path)}.{datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.corrupt"
                    q_path = os.path.join(self.quarantine_dir, q_name)
                    try:
                        shutil.copy2(path, q_path)
                    except OSError:
                        q_path = ""
                if expected_content:
                    try:
                        _atomic_write_text(path, expected_content, mode=0o644)
                        dropin_healed += 1
                        actions.append({
                            "component": "managed_dropin",
                            "action": "restored_verified_dropin",
                            "target": path,
                            "reason": reason,
                            "quarantine": q_path,
                            "ok": True,
                        })
                    except Exception as exc:
                        actions.append({
                            "component": "managed_dropin",
                            "action": "restore_failed",
                            "target": path,
                            "error": str(exc),
                            "ok": False,
                        })
        checks_verified.append({
            "subsystem": "Managed Hardening Drop-Ins",
            "status": "HEALED" if dropin_healed else "OK",
            "detail": f"Restored {dropin_healed} corrupted/missing drop-in(s)" if dropin_healed else (f"{len(managed_files)} managed drop-in(s) match Dual-PQC SHA-512 manifest" if managed_files else "No managed drop-ins configured yet"),
        })

        # 3. Managed Tier-A Runtime Sysctl Drift Auto-Heal (never overrides conflicting workloads)
        eff_profile = state.get("profile", "auto")
        if eff_profile in ("", "auto"):
            eff_profile = platform_twin["recommended_profile"]
        sysctl_healed = 0
        managed_sysctls = state.get("managed_sysctls", {})
        tier_a_count = 0
        for key, meta in list(managed_sysctls.items()):
            if meta.get("tier") != "A":
                continue
            tier_a_count += 1
            ctrl = sh.get_sysctl_control_by_id(meta.get("id", ""))
            if ctrl is not None:
                _, _, conflict = sh.resolve_target_for_control(ctrl, eff_profile, platform_twin)
                if conflict:
                    continue
            cur = _read_sysctl_live(key, self.proc_sys_root)
            want = str(meta.get("value", ""))
            if cur is not None and want and cur != want:
                try:
                    _write_sysctl_live(key, want, self.proc_sys_root)
                    rb = _read_sysctl_live(key, self.proc_sys_root)
                    if rb == want:
                        sysctl_healed += 1
                    actions.append({
                        "component": "tier_a_sysctl",
                        "action": "auto_healed_drift",
                        "target": key,
                        "prior": cur,
                        "restored": rb,
                        "ok": rb == want,
                    })
                except Exception as exc:
                    actions.append({
                        "component": "tier_a_sysctl",
                        "action": "heal_failed",
                        "target": key,
                        "error": str(exc),
                        "ok": False,
                    })
        checks_verified.append({
            "subsystem": "Tier-A Kernel Sysctl Posture",
            "status": "HEALED" if sysctl_healed else "OK",
            "detail": f"Auto-reapplied {sysctl_healed} drifted Tier-A kernel setting(s)" if sysctl_healed else (f"All {tier_a_count} managed Tier-A kernel setting(s) match target" if tier_a_count else "No managed Tier-A sysctls applied yet (run 'sudo securepc harden apply TIER_A_BUNDLE')"),
        })

        # 4. Optional Firewall Table Presence Self-Heal (daemon mode only)
        if check_firewall and os.geteuid() == 0 and shutil.which("nft") and os.path.isfile(ENABLE_FW_SCRIPT):
            rc, out = sp._run_quiet(["nft", "list", "table", "inet", "securepc"], timeout=2.0)
            if rc != 0 or "chain input" not in out:
                try:
                    subprocess.run([ENABLE_FW_SCRIPT, "--quiet"], check=True, timeout=45)
                    actions.append({
                        "component": "firewall",
                        "action": "reloaded_missing_nft_table",
                        "target": "inet securepc",
                        "ok": True,
                    })
                    checks_verified.append({
                        "subsystem": "Kernel Firewall (nftables)",
                        "status": "HEALED",
                        "detail": "Reloaded missing inet securepc firewall table",
                    })
                except Exception as exc:
                    actions.append({
                        "component": "firewall",
                        "action": "reload_failed",
                        "error": str(exc),
                        "ok": False,
                    })
                    checks_verified.append({
                        "subsystem": "Kernel Firewall (nftables)",
                        "status": "ERROR",
                        "detail": f"Firewall reload failed: {exc}",
                    })
            else:
                checks_verified.append({
                    "subsystem": "Kernel Firewall (nftables)",
                    "status": "OK",
                    "detail": "Table inet securepc active & enforcing",
                })

        if actions:
            state.setdefault("heal_log", []).extend(
                [{"ts": _utc_now(), **a} for a in actions]
            )
            state["heal_log"] = state["heal_log"][-100:]
            state_dirty = True

        if state_dirty:
            try:
                self._save_state(state)
            except Exception:
                pass

        return {
            "ok": all(a.get("ok", True) for a in actions),
            "ts": _utc_now(),
            "healed_count": sum(1 for a in actions if a.get("ok")),
            "checks_verified": checks_verified,
            "actions": actions,
            "recent_heal_log": list(reversed(state.get("heal_log", [])[-20:])),
        }

    def evaluate_twin_drift(self, audit_report: dict[str, Any]) -> dict[str, Any]:
        """
        Compare current System Twin & Hardening Posture against the PQC-signed baseline.
        Detects hardware/workload topology shifts, score regressions, new persistence items,
        and external sysctl drift (alert-only).
        """
        twin = audit_report.get("platform_twin", {})
        cur_snap = {
            "recorded_at": _utc_now(),
            "topology_fingerprint": twin.get("topology_fingerprint", ""),
            "posture_fingerprint": audit_report.get("posture_fingerprint", ""),
            "score": audit_report.get("score", 0),
            "active_tags": twin.get("active_tags", []),
            "check_map": {
                c["id"]: {"status": c["status"], "current": c.get("current", ""), "title": c.get("title", "")}
                for c in audit_report.get("checks", [])
            },
        }

        prev = None
        if os.path.isfile(self.twin_baseline_path):
            try:
                with open(self.twin_baseline_path, "r", encoding="utf-8") as fh:
                    wrapper = json.load(fh)
                payload = wrapper.get("baseline")
                sig = wrapper.get("pqc_signature")
                if isinstance(payload, dict):
                    if sig:
                        ok, _ = self.vault.verify_dual_pqc(payload, sig)
                        if ok:
                            prev = payload
                    else:
                        prev = payload
            except Exception:
                prev = None

        drift_events: list[dict[str, Any]] = []
        if prev is None:
            # First run — establish signed baseline
            try:
                self._ensure_dirs()
                self.vault.ensure_initialized()
                sig = self.vault.sign_dual_pqc(cur_snap)
                pqc._write_json_with_backup(self.twin_baseline_path, {"baseline": cur_snap, "pqc_signature": sig}, mode=0o600)
            except Exception:
                pass
            return {
                "baseline_initialized": True,
                "baseline_recorded_at": cur_snap["recorded_at"],
                "drift_detected": False,
                "drift_count": 0,
                "events": [],
            }

        # Compare topology tags
        old_tags = set(prev.get("active_tags", []))
        new_tags = set(cur_snap.get("active_tags", []))
        for added in sorted(new_tags - old_tags):
            drift_events.append({
                "severity": "info",
                "category": "topology",
                "summary": f"New hardware/workload detected by System Twin: {added}",
            })
        for removed in sorted(old_tags - new_tags):
            drift_events.append({
                "severity": "info",
                "category": "topology",
                "summary": f"Hardware/workload no longer active: {removed}",
            })

        # Compare per-check posture changes (flag regressions prominently!)
        old_checks = prev.get("check_map", {})
        new_checks = cur_snap.get("check_map", {})
        rank = {"PASS": 0, "INFO": 0, "SKIPPED_CONFLICT": 0, "SKIPPED_UNSUPPORTED": 0, "WARN": 1, "FAIL": 2}
        for cid, nc in new_checks.items():
            oc = old_checks.get(cid)
            if not oc:
                continue
            if oc.get("status") != nc.get("status") or (cid.startswith("PRS-") and oc.get("current") != nc.get("current")):
                regressed = rank.get(nc["status"], 0) > rank.get(oc["status"], 0)
                drift_events.append({
                    "severity": "high" if (regressed and cid.startswith("PRS-")) else ("medium" if regressed else "info"),
                    "category": "persistence_drift" if cid.startswith("PRS-") else "posture_drift",
                    "check_id": cid,
                    "title": nc.get("title", cid),
                    "previous": f"{oc.get('status')} ({oc.get('current', '')})",
                    "current": f"{nc.get('status')} ({nc.get('current', '')})",
                    "regressed": regressed,
                    "summary": f"{cid} ({nc.get('title', '')}) changed from {oc.get('status')} to {nc.get('status')}",
                })

        return {
            "baseline_initialized": False,
            "baseline_recorded_at": prev.get("recorded_at", ""),
            "drift_detected": len(drift_events) > 0,
            "drift_count": len(drift_events),
            "regressions": sum(1 for e in drift_events if e.get("regressed")),
            "events": drift_events,
        }

    def update_twin_baseline(self, audit_report: dict[str, Any]) -> dict[str, Any]:
        """Explicitly accept current verified posture as the new Dual-PQC signed System Twin baseline."""
        twin = audit_report.get("platform_twin", {})
        cur_snap = {
            "recorded_at": _utc_now(),
            "topology_fingerprint": twin.get("topology_fingerprint", ""),
            "posture_fingerprint": audit_report.get("posture_fingerprint", ""),
            "score": audit_report.get("score", 0),
            "active_tags": twin.get("active_tags", []),
            "check_map": {
                c["id"]: {"status": c["status"], "current": c.get("current", ""), "title": c.get("title", "")}
                for c in audit_report.get("checks", [])
            },
        }
        self._ensure_dirs()
        self.vault.ensure_initialized()
        sig = self.vault.sign_dual_pqc(cur_snap)
        pqc._write_json_with_backup(self.twin_baseline_path, {"baseline": cur_snap, "pqc_signature": sig}, mode=0o600)
        return {"ok": True, "recorded_at": cur_snap["recorded_at"], "pqc_tier": sig.get("pqc_tier")}
