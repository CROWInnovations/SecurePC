#!/usr/bin/env python3
"""
SecurePC v3.0.1 — `mlock()` Memory Pinning & Holistic CNSA 2.0 `AES-256-GCM` Linux OS Event DB
Author:  CROW Innovations (https://crowinnovations.com)
License: GNU General Public License v3.0 (GPL-3.0)

Provides:
  1. `LockedSecretBuffer`: Pins sensitive 256-bit DEKs and tokens in non-swappable RAM via
     POSIX `mlock(2)` (preventing leakage to `/swapfile` or swap partitions) and deterministically
     wipes memory via `ctypes.memset` on close.
  2. `HolisticLinuxTelemetryDB`: Ingests security-relevant Linux OS logs across 7 channels:
       - `systemd-journald` (service lifecycle, crashes, polkit, sshd, kernel warnings)
       - `/var/log/auth.log` & `/var/log/secure` (PAM, SSH, su, sudo, pkexec)
       - `/var/log/audit/audit.log` (`auditd` `EXECVE`, `USER_AUTH`, `ANOM_ABEND`)
       - `nftables` / `ufw` / kernel firewall ring buffer
       - `AppArmor` / `SELinux` (`AVC` / `APPARMOR_DENIED`) MAC denials
     Seals every segment on disk with `AES-256-GCM` (`96-bit` CSPRNG nonce + AAD header),
     chains records with `SHA-512`, wraps the segment DEK with Hybrid `ML-KEM-1024 + X448/X25519`,
     and signs segment manifests with `ML-DSA-87` (+ `SLH-DSA-SHA2-256f` when available).
"""

from __future__ import annotations

import base64
import ctypes
import glob
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import threading
import time
from typing import Any, Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from securepc_input_guard import sanitize_text


class LockedSecretBuffer:
    """POSIX `mlock(2)` non-paged secret byte container with deterministic zeroization."""

    def __init__(self, secret_bytes: bytes):
        if not isinstance(secret_bytes, (bytes, bytearray)):
            raise TypeError("secret_bytes must be bytes")
        self._len = len(secret_bytes)
        self._buf = (ctypes.c_char * max(1, self._len))()
        if self._len > 0:
            ctypes.memmove(self._buf, bytes(secret_bytes), self._len)
        self.mlocked = False
        try:
            libc = ctypes.CDLL("libc.so.6")
            if self._len > 0 and libc.mlock(ctypes.byref(self._buf), ctypes.c_size_t(self._len)) == 0:
                self.mlocked = True
        except Exception:
            self.mlocked = False

    def read_bytes(self) -> bytes:
        if self._buf is None:
            raise RuntimeError("LockedSecretBuffer already wiped")
        return ctypes.string_at(ctypes.byref(self._buf), self._len)

    def wipe(self) -> None:
        if self._buf is not None:
            try:
                if self._len > 0:
                    ctypes.memset(ctypes.byref(self._buf), 0, self._len)
                if self.mlocked:
                    libc = ctypes.CDLL("libc.so.6")
                    libc.munlock(ctypes.byref(self._buf), ctypes.c_size_t(self._len))
            except Exception:
                pass
            self._buf = None
            self.mlocked = False

    def __del__(self):
        self.wipe()


_CHANNEL_CLASSIFIERS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("MAC_LSM", re.compile(r"\b(apparmor|selinux|avc:\s+denied)\b", re.I)),
    ("PRIV_AUTH", re.compile(r"\b(sudo|pkexec|polkitd|su\[|pam_unix)\b", re.I)),
    ("REMOTE_SSH", re.compile(r"\b(sshd|xrdp|dropbear)\b", re.I)),
    ("AUDIT_EXEC", re.compile(r"\b(type=EXECVE|type=USER_AUTH|type=SYSCALL|auditd)\b", re.I)),
    ("FIREWALL", re.compile(r"\b(nft|ufw|securepc|nfqueue|netfilter)\b", re.I)),
    ("SERVICE_DAEMON", re.compile(r"\b(systemd\[|Started |Stopped |Failed to start)\b", re.I)),
)


def _classify_log_line(line: str) -> str:
    for cat, rx in _CHANNEL_CLASSIFIERS:
        if rx.search(line):
            return cat
    return "SYSTEM_OS"


class HolisticLinuxTelemetryDB:
    """
    CNSA 2.0 `AES-256-GCM` + `SHA-512` hash-chained + `ML-DSA-87` signed OS log repository.
    Zero plaintext OS log records touch SecurePC's telemetry directory.
    """

    MAGIC_HEADER = "SPCTEL01"

    def __init__(self, storage_dir: str, vault: Any):
        self.storage_dir = storage_dir
        self.vault = vault
        self._lock = threading.RLock()
        os.makedirs(self.storage_dir, mode=0o700, exist_ok=True)
        self.dek_env_path = os.path.join(self.storage_dir, "telemetry-dek.pqc.json")
        self.index_path = os.path.join(self.storage_dir, "telemetry-manifest.pqc.json")
        self._file_offsets: dict[str, int] = {}
        self._journal_cursor: str = ""
        self._locked_dek: Optional[LockedSecretBuffer] = None
        self._ensure_dek()

    def _ensure_dek(self) -> LockedSecretBuffer:
        with self._lock:
            if self._locked_dek is not None:
                return self._locked_dek
            self.vault.ensure_initialized()
            if os.path.isfile(self.dek_env_path):
                with open(self.dek_env_path, "r", encoding="utf-8") as f:
                    env = json.load(f)
                raw_dek = self.vault.unwrap_secret(env, expected_purpose="os-telemetry-aes256gcm")
            else:
                raw_dek = secrets.token_bytes(32)
                env = self.vault.wrap_secret(raw_dek, purpose="os-telemetry-aes256gcm")
                tmp = self.dek_env_path + ".tmp"
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump(env, f, indent=2)
                os.chmod(tmp, 0o600)
                os.replace(tmp, self.dek_env_path)
            self._locked_dek = LockedSecretBuffer(raw_dek)
            return self._locked_dek

    def _load_manifest_unlocked(self) -> dict[str, Any]:
        if os.path.isfile(self.index_path):
            try:
                with open(self.index_path, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                pass
        return {
            "version": "3.0.1",
            "cipher": "AES-256-GCM",
            "hash": "SHA-512",
            "total_records": 0,
            "last_chain_hash": "0" * 128,
            "channels": {},
            "segments": [],
            "signature": {},
        }

    def _save_manifest_unlocked(self, manifest: dict[str, Any]) -> None:
        signable = {k: v for k, v in manifest.items() if k != "signature"}
        manifest["signature"] = self.vault.sign_dual_pqc(signable)
        tmp = self.index_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.index_path)

    def seal_records(self, records: list[dict[str, Any]]) -> dict[str, Any]:
        """Encrypt a batch of OS log records into an `AES-256-GCM` `.spct` segment & sign manifest."""
        if not records:
            return self.get_status()
        with self._lock:
            dek = self._ensure_dek().read_bytes()
            manifest = self._load_manifest_unlocked()
            prev_hash = manifest.get("last_chain_hash") or ("0" * 128)
            channels = manifest.setdefault("channels", {})

            chained: list[dict[str, Any]] = []
            for r in records:
                ch = sanitize_text(r.get("channel") or "SYSTEM_OS", max_len=32)
                msg = sanitize_text(r.get("message") or "", max_len=1024)
                src = sanitize_text(r.get("source") or "linux", max_len=64)
                ts_iso = sanitize_text(r.get("ts_iso") or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), max_len=40)
                rec_hash = hashlib.sha512(f"{prev_hash}|{ts_iso}|{ch}|{src}|{msg}".encode("utf-8")).hexdigest()
                prev_hash = rec_hash
                channels[ch] = int(channels.get(ch, 0)) + 1
                chained.append({
                    "ts_iso": ts_iso,
                    "channel": ch,
                    "source": src,
                    "message": msg,
                    "row_hash": rec_hash,
                })

            seg_id = f"seg-{int(time.time() * 1000)}-{secrets.token_hex(3)}.spct"
            seg_path = os.path.join(self.storage_dir, seg_id)
            nonce = secrets.token_bytes(12)
            aad_hdr = {
                "magic": self.MAGIC_HEADER,
                "alg": "AES-256-GCM",
                "seg_id": seg_id,
                "count": len(chained),
                "tip_hash": prev_hash,
            }
            aad_bytes = json.dumps(aad_hdr, sort_keys=True, separators=(",", ":")).encode("utf-8")
            plaintext = json.dumps(chained, separators=(",", ":")).encode("utf-8")
            ciphertext = AESGCM(dek).encrypt(nonce, plaintext, aad_bytes)

            envelope = {
                "header": aad_hdr,
                "nonce_b64": base64.b64encode(nonce).decode("ascii"),
                "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
            }
            tmp_seg = seg_path + ".tmp"
            with open(tmp_seg, "w", encoding="utf-8") as sf:
                json.dump(envelope, sf)
            os.chmod(tmp_seg, 0o600)
            os.replace(tmp_seg, seg_path)

            manifest["total_records"] = int(manifest.get("total_records", 0)) + len(chained)
            manifest["last_chain_hash"] = prev_hash
            segs = manifest.setdefault("segments", [])
            segs.append({
                "file": seg_id,
                "count": len(chained),
                "tip_hash": prev_hash,
                "ts_iso": chained[-1]["ts_iso"],
            })
            # Cap segment history at 200 encrypted files (pruning oldest if needed)
            while len(segs) > 200:
                old = segs.pop(0)
                old_p = os.path.join(self.storage_dir, old.get("file", ""))
                if os.path.isfile(old_p):
                    try:
                        os.unlink(old_p)
                    except Exception:
                        pass

            self._save_manifest_unlocked(manifest)
            return self.get_status()

    def read_recent_records(self, limit: int = 100, channel_filter: str = "") -> list[dict[str, Any]]:
        """Decrypt and verify recent `AES-256-GCM` OS log segments in memory."""
        with self._lock:
            dek = self._ensure_dek().read_bytes()
            manifest = self._load_manifest_unlocked()
            out: list[dict[str, Any]] = []
            cf = (channel_filter or "").strip().upper()
            for seg in reversed(manifest.get("segments", [])):
                seg_p = os.path.join(self.storage_dir, seg.get("file", ""))
                if not os.path.isfile(seg_p):
                    continue
                try:
                    with open(seg_p, "r", encoding="utf-8") as sf:
                        env = json.load(sf)
                    aad_bytes = json.dumps(env["header"], sort_keys=True, separators=(",", ":")).encode("utf-8")
                    nonce = base64.b64decode(env["nonce_b64"])
                    ct = base64.b64decode(env["ciphertext_b64"])
                    pt = AESGCM(dek).decrypt(nonce, ct, aad_bytes)
                    rows = json.loads(pt.decode("utf-8"))
                    for r in reversed(rows):
                        if cf and cf != "ALL" and r.get("channel") != cf:
                            continue
                        out.append(r)
                        if len(out) >= limit:
                            return out
                except Exception:
                    continue
            return out

    def verify_integrity(self) -> dict[str, Any]:
        """Verify dual-PQC manifest signature AND every `AES-256-GCM` segment tag + `SHA-512` chain."""
        with self._lock:
            if not os.path.isfile(self.index_path):
                return {"valid": True, "segments_verified": 0, "records_verified": 0}
            manifest = self._load_manifest_unlocked()
            sig = manifest.get("signature") or {}
            signable = {k: v for k, v in manifest.items() if k != "signature"}
            ok_sig, sig_msg = self.vault.verify_dual_pqc(signable, sig)
            if not ok_sig:
                return {"valid": False, "error": f"Manifest PQC signature invalid: {sig_msg}"}

            dek = self._ensure_dek().read_bytes()
            seg_ok = 0
            rec_ok = 0
            prev_hash = "0" * 128
            segs = manifest.get("segments", [])
            for idx, seg in enumerate(segs):
                seg_p = os.path.join(self.storage_dir, seg.get("file", ""))
                if not os.path.isfile(seg_p):
                    return {"valid": False, "error": f"Missing segment {seg.get('file')}"}
                try:
                    with open(seg_p, "r", encoding="utf-8") as sf:
                        env = json.load(sf)
                    aad_bytes = json.dumps(env["header"], sort_keys=True, separators=(",", ":")).encode("utf-8")
                    pt = AESGCM(dek).decrypt(
                        base64.b64decode(env["nonce_b64"]),
                        base64.b64decode(env["ciphertext_b64"]),
                        aad_bytes,
                    )
                    rows = json.loads(pt.decode("utf-8"))
                except Exception as exc:
                    return {"valid": False, "error": f"Segment {seg.get('file')} AEAD tamper failure: {exc}"}

                for r_idx, r in enumerate(rows):
                    if idx == 0 and r_idx == 0 and len(segs) == 200:
                        prev_hash = r["row_hash"]
                        rec_ok += 1
                        continue
                    exp = hashlib.sha512(
                        f"{prev_hash}|{r['ts_iso']}|{r['channel']}|{r['source']}|{r['message']}".encode("utf-8")
                    ).hexdigest()
                    if exp != r.get("row_hash"):
                        return {"valid": False, "error": f"SHA-512 hash-chain mismatch in {seg.get('file')}"}
                    prev_hash = exp
                    rec_ok += 1
                seg_ok += 1

            return {
                "valid": True,
                "cipher": "AES-256-GCM",
                "mlocked_dek": bool(self._locked_dek and self._locked_dek.mlocked),
                "segments_verified": seg_ok,
                "records_verified": rec_ok,
            }

    def ingest_host_linux_logs_once(self, max_lines: int = 180) -> dict[str, Any]:
        """Incrementally harvest Linux OS security logs (`auth.log`, `secure`, `syslog`, `audit.log`, `journalctl`)."""
        collected: list[dict[str, Any]] = []
        now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

        log_files = [
            "/var/log/auth.log",
            "/var/log/secure",
            "/var/log/audit/audit.log",
            "/var/log/ufw.log",
            "/var/log/syslog",
            "/var/log/messages",
        ]
        for lf in log_files:
            if not os.path.isfile(lf) or not os.access(lf, os.R_OK):
                continue
            try:
                sz = os.path.getsize(lf)
                prev = self._file_offsets.get(lf, max(0, sz - 32768))
                if sz < prev:
                    prev = 0
                with open(lf, "r", encoding="utf-8", errors="replace") as f:
                    f.seek(prev)
                    lines = f.readlines()
                    self._file_offsets[lf] = f.tell()
                for ln in lines[-40:]:
                    s = ln.strip()
                    if not s:
                        continue
                    collected.append({
                        "ts_iso": now_iso,
                        "channel": _classify_log_line(s),
                        "source": os.path.basename(lf),
                        "message": s[:600],
                    })
            except Exception:
                continue

        if shutil.which("journalctl") and len(collected) < max_lines:
            cmd = ["journalctl", "--no-pager", "-n", "40", "-o", "short-iso"]
            if self._journal_cursor:
                cmd = ["journalctl", "--no-pager", f"--after-cursor={self._journal_cursor}", "-n", "60", "--show-cursor", "-o", "short-iso"]
            else:
                cmd.append("--show-cursor")
            try:
                cp = subprocess.run(cmd, capture_output=True, text=True, timeout=2.5)
                for ln in (cp.stdout or "").splitlines():
                    s = ln.strip()
                    if not s:
                        continue
                    if s.startswith("-- cursor:"):
                        self._journal_cursor = s.split(":", 1)[1].strip()
                        continue
                    collected.append({
                        "ts_iso": now_iso,
                        "channel": _classify_log_line(s),
                        "source": "systemd-journald",
                        "message": s[:600],
                    })
            except Exception:
                pass

        if collected:
            return self.seal_records(collected[:max_lines])
        return self.get_status()

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            manifest = self._load_manifest_unlocked()
            return {
                "cipher": "AES-256-GCM",
                "hash_chain": "SHA-512",
                "mlocked_dek": bool(self._locked_dek and self._locked_dek.mlocked),
                "total_records": int(manifest.get("total_records", 0)),
                "segment_count": len(manifest.get("segments", [])),
                "channels": dict(manifest.get("channels", {})),
                "last_chain_hash": (manifest.get("last_chain_hash") or "")[:24],
            }

    def close(self) -> None:
        with self._lock:
            if self._locked_dek is not None:
                self._locked_dek.wipe()
                self._locked_dek = None
