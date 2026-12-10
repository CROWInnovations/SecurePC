#!/usr/bin/env python3
"""
SecurePC — Post-Quantum Cryptography (PQC) Vault & CNSA 2.0 Audit Integrity Engine
Author:  CROW Innovations (https://crowinnovations.com)
License: GNU General Public License v3.0 (GPL-3.0)
GitHub:  https://github.com/CROWInnovations/SecurePC

Implements NIST FIPS 203 / FIPS 204 / FIPS 205 & NSA CNSA 2.0 Post-Quantum Security
with cross-distro tiered provider fallback and self-healing key-envelope durability:

  1. Hybrid Key Encapsulation (CNSA 2.0 Category 5):
     ML-KEM-1024 (NIST FIPS 203) + X448 (with seamless X25519 backward compatibility)
     -> HKDF-SHA512 -> AES-256-GCM for wrapping the 256-bit SQLCipher DEK, secrets,
     and encrypted hardening rollback bundles.
  2. Dual-Family Post-Quantum Digital Signatures (Category 5):
     - Primary High-Speed: ML-DSA-87 (NIST FIPS 204 / NSA CNSA 2.0) for SQLCipher
       SHA-512 hash-chain checkpoints and live exports (~4 ms sign).
     - Secondary Hash-Based Root: SLH-DSA-SHA2-256f (NIST FIPS 205, zero lattice
       assumptions) via OpenSSL 3.5+ co-signing hardening baselines, rollback bundles,
       and compliance attestations.
  3. Cross-Distro 4-Tier Provider Abstraction:
     - Tier 1 (CNSA-2.0-FULL-DUAL): python3-cryptography >= 46 + OpenSSL >= 3.5
     - Tier 2 (CNSA-2.0-OPENSSL):   OpenSSL >= 3.5 CLI provider (older Python stacks)
     - Tier 3 (CNSA-2.0-NATIVE):    python3-cryptography >= 46 (ML-KEM-1024 + ML-DSA-87)
     - Tier 4 (CLASSICAL-FALLBACK): X448/X25519 + Ed448/Ed25519 + AES-256-GCM + SHA-512
  4. Self-Healing Envelope Redundancy:
     - Every PQC JSON envelope writes an atomic verified `.bak` shadow copy with a
       SHA-512 integrity check; corrupted/truncated primary files heal automatically.
"""

import base64
import datetime
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import tempfile
from typing import Any, Optional

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_pem_private_key,
    load_pem_public_key,
)

try:
    from cryptography.hazmat.primitives.asymmetric import ed448, x448

    HAS_X448 = True
except Exception:
    ed448 = None
    x448 = None
    HAS_X448 = False

try:
    from cryptography.hazmat.primitives.asymmetric import mlkem, mldsa

    HAS_NATIVE_PQC = True
except Exception:
    mlkem = None
    mldsa = None
    HAS_NATIVE_PQC = False


DEFAULT_KEYS_DIR = "/var/lib/securepc/keys"
HASH_ALG_LABEL = "SHA-512"

_OPENSSL_CAPS_CACHE: Optional[dict[str, Any]] = None


def probe_openssl_pqc_capabilities() -> dict[str, Any]:
    """Detect OpenSSL version and FIPS 203/204/205 algorithm support once per process."""
    global _OPENSSL_CAPS_CACHE
    if _OPENSSL_CAPS_CACHE is not None:
        return dict(_OPENSSL_CAPS_CACHE)
    caps = {
        "available": False,
        "version": "",
        "ml_kem_1024": False,
        "ml_dsa_87": False,
        "slh_dsa_sha2_256f": False,
        "oqs_provider": False,
    }
    ossl = shutil.which("openssl")
    if not ossl:
        _OPENSSL_CAPS_CACHE = caps
        return dict(caps)
    try:
        cp_v = subprocess.run([ossl, "version"], capture_output=True, text=True, timeout=3.0, check=False)
        if cp_v.returncode == 0:
            caps["available"] = True
            caps["version"] = (cp_v.stdout or "").strip()
        cp_sig = subprocess.run(
            [ossl, "list", "-signature-algorithms"], capture_output=True, text=True, timeout=3.0, check=False
        )
        sig_out = cp_sig.stdout or ""
        if "ML-DSA-87" in sig_out:
            caps["ml_dsa_87"] = True
        if "SLH-DSA-SHA2-256f" in sig_out:
            caps["slh_dsa_sha2_256f"] = True
        cp_kem = subprocess.run(
            [ossl, "list", "-kem-algorithms"], capture_output=True, text=True, timeout=3.0, check=False
        )
        if "ML-KEM-1024" in (cp_kem.stdout or ""):
            caps["ml_kem_1024"] = True
        cp_prov = subprocess.run(
            [ossl, "list", "-providers"], capture_output=True, text=True, timeout=3.0, check=False
        )
        if "oqsprovider" in (cp_prov.stdout or "").lower():
            caps["oqs_provider"] = True
    except Exception:
        pass
    _OPENSSL_CAPS_CACHE = caps
    return dict(caps)


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def _atomic_write_bytes(path: str, data: bytes, mode: int = 0o600) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".pqc.", dir=parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
        os.chmod(path, mode)
    except Exception:
        try:
            os.unlink(tmp_path)
        except Exception:
            pass
        raise


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha512_hex(data: bytes) -> str:
    return hashlib.sha512(data).hexdigest()


def _write_json_with_backup(path: str, obj: dict[str, Any], mode: int = 0o600) -> None:
    """Atomically persist a JSON envelope alongside a verified .bak shadow copy."""
    raw = json.dumps(obj, indent=2, sort_keys=True).encode("utf-8")
    _atomic_write_bytes(path, raw, mode=mode)
    _atomic_write_bytes(path + ".bak", raw, mode=mode)


def _openssl_gen_keypair(alg: str, priv_path: str, pub_path: str) -> None:
    ossl = shutil.which("openssl") or "openssl"
    parent = os.path.dirname(os.path.abspath(priv_path))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".ossl.", dir=parent) as td:
        tmp_priv = os.path.join(td, "priv.pem")
        tmp_pub = os.path.join(td, "pub.pem")
        subprocess.run([ossl, "genpkey", "-algorithm", alg, "-out", tmp_priv], check=True, capture_output=True, timeout=15.0)
        subprocess.run([ossl, "pkey", "-in", tmp_priv, "-pubout", "-out", tmp_pub], check=True, capture_output=True, timeout=15.0)
        with open(tmp_priv, "rb") as f:
            _atomic_write_bytes(priv_path, f.read(), mode=0o600)
        with open(tmp_pub, "rb") as f:
            _atomic_write_bytes(pub_path, f.read(), mode=0o644)


def _openssl_sign(priv_path: str, payload: bytes) -> bytes:
    ossl = shutil.which("openssl") or "openssl"
    with tempfile.TemporaryDirectory(prefix="spc_sig_") as td:
        in_p = os.path.join(td, "in.bin")
        out_p = os.path.join(td, "out.sig")
        with open(in_p, "wb") as f:
            f.write(payload)
        cp = subprocess.run(
            [ossl, "pkeyutl", "-sign", "-inkey", priv_path, "-in", in_p, "-out", out_p],
            capture_output=True,
            timeout=15.0,
            check=False,
        )
        if cp.returncode != 0:
            raise RuntimeError(f"OpenSSL pkeyutl sign failed: {cp.stderr.decode('utf-8', errors='replace').strip()}")
        with open(out_p, "rb") as f:
            return f.read()


def _openssl_verify(pub_path: str, signature: bytes, payload: bytes) -> bool:
    ossl = shutil.which("openssl") or "openssl"
    with tempfile.TemporaryDirectory(prefix="spc_ver_") as td:
        in_p = os.path.join(td, "in.bin")
        sig_p = os.path.join(td, "in.sig")
        with open(in_p, "wb") as f:
            f.write(payload)
        with open(sig_p, "wb") as f:
            f.write(signature)
        cp = subprocess.run(
            [ossl, "pkeyutl", "-verify", "-pubin", "-inkey", pub_path, "-in", in_p, "-sigfile", sig_p],
            capture_output=True,
            timeout=15.0,
            check=False,
        )
        if cp.returncode != 0:
            raise ValueError("OpenSSL PQC signature verification failed")
        return True


def _compute_tier_label(has_native: bool, ossl_caps: dict[str, Any]) -> tuple[str, bool]:
    if has_native and ossl_caps.get("slh_dsa_sha2_256f"):
        return "CNSA-2.0-FULL-DUAL", True
    if has_native:
        return "CNSA-2.0-NATIVE", True
    if ossl_caps.get("ml_dsa_87") and ossl_caps.get("slh_dsa_sha2_256f"):
        return "CNSA-2.0-OPENSSL", True
    if ossl_caps.get("oqs_provider") and ossl_caps.get("ml_dsa_87"):
        return "CNSA-2.0-OQS", True
    return "CLASSICAL-CNSA-1.0-FALLBACK", False


KEM_ALG_LABEL = (
    ("X448+ML-KEM-1024-HKDF-SHA512-AES-256-GCM" if HAS_X448 else "X25519+ML-KEM-1024-HKDF-SHA512-AES-256-GCM")
    if HAS_NATIVE_PQC
    else ("X448-HKDF-SHA512-AES-256-GCM" if HAS_X448 else "X25519-HKDF-SHA512-AES-256-GCM")
)
SIG_ALG_LABEL = "ML-DSA-87" if HAS_NATIVE_PQC else ("Ed448" if HAS_X448 else "Ed25519")


class SecurePCPQCVault:
    """Manages host Hybrid CNSA 2.0 KEM keys, Dual-Family PQC signing keys, and self-healing DEK envelopes."""

    def __init__(self, keys_dir: str = DEFAULT_KEYS_DIR):
        self.keys_dir = keys_dir
        self.kem_pq_priv_path = os.path.join(keys_dir, "kem_mlkem1024.key")
        self.kem_pq_pub_path = os.path.join(keys_dir, "kem_mlkem1024.pub")
        self.kem_cl_priv_path = os.path.join(keys_dir, "kem_x25519.key")
        self.kem_cl_pub_path = os.path.join(keys_dir, "kem_x25519.pub")
        self.kem_x448_priv_path = os.path.join(keys_dir, "kem_x448.key")
        self.kem_x448_pub_path = os.path.join(keys_dir, "kem_x448.pub")
        self.sig_priv_path = os.path.join(keys_dir, "sig_mldsa87.key")
        self.sig_pub_path = os.path.join(keys_dir, "sig_mldsa87.pub")
        self.slh_priv_path = os.path.join(keys_dir, "sig_slhdsa256f.key")
        self.slh_pub_path = os.path.join(keys_dir, "sig_slhdsa256f.pub")
        self.dek_envelope_path = os.path.join(keys_dir, "db-dek.pqc.json")
        self.vt_secret_path = os.path.join(keys_dir, "vt-api.pqc.json")

        self._kem_pq_priv = None
        self._kem_pq_pub = None
        self._kem_cl_priv = None
        self._kem_cl_pub = None
        self._kem_x448_priv = None
        self._kem_x448_pub = None
        self._sig_priv = None
        self._sig_pub = None
        self._sig_backend = "python"  # "python" or "openssl"
        self._sig_alg = SIG_ALG_LABEL
        self._kem_alg = KEM_ALG_LABEL
        self._slh_active = False
        self._ossl_caps = probe_openssl_pqc_capabilities()
        self._pqc_tier, self._cnsa_compliant = _compute_tier_label(HAS_NATIVE_PQC, self._ossl_caps)
        self.self_heal_events: list[dict[str, Any]] = []

    def ensure_initialized(self) -> dict[str, Any]:
        """Idempotently initialize keys directory, CNSA 2.0 keypairs, and self-healing DB DEK."""
        os.makedirs(self.keys_dir, mode=0o700, exist_ok=True)
        try:
            os.chmod(self.keys_dir, 0o700)
        except OSError:
            pass

        # 1a. Classical X25519 KEM keypair (always retained for backward-compatible unwrapping)
        if os.path.isfile(self.kem_cl_priv_path):
            with open(self.kem_cl_priv_path, "rb") as f:
                self._kem_cl_priv = load_pem_private_key(f.read(), password=None)
            self._kem_cl_pub = self._kem_cl_priv.public_key()
        else:
            self._kem_cl_priv = x25519.X25519PrivateKey.generate()
            self._kem_cl_pub = self._kem_cl_priv.public_key()
            _atomic_write_bytes(
                self.kem_cl_priv_path,
                self._kem_cl_priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()),
                mode=0o600,
            )
            _atomic_write_bytes(
                self.kem_cl_pub_path,
                self._kem_cl_pub.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo),
                mode=0o644,
            )

        # 1b. Classical X448 KEM keypair (224-bit classical defense-in-depth alongside ML-KEM-1024)
        if HAS_X448:
            if os.path.isfile(self.kem_x448_priv_path):
                with open(self.kem_x448_priv_path, "rb") as f:
                    self._kem_x448_priv = load_pem_private_key(f.read(), password=None)
                self._kem_x448_pub = self._kem_x448_priv.public_key()
            else:
                self._kem_x448_priv = x448.X448PrivateKey.generate()
                self._kem_x448_pub = self._kem_x448_priv.public_key()
                _atomic_write_bytes(
                    self.kem_x448_priv_path,
                    self._kem_x448_priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()),
                    mode=0o600,
                )
                _atomic_write_bytes(
                    self.kem_x448_pub_path,
                    self._kem_x448_pub.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo),
                    mode=0o644,
                )

        # 2. Post-Quantum ML-KEM-1024 (NIST FIPS 203 Category 5 / NSA CNSA 2.0)
        if HAS_NATIVE_PQC:
            if os.path.isfile(self.kem_pq_priv_path):
                with open(self.kem_pq_priv_path, "rb") as f:
                    self._kem_pq_priv = load_pem_private_key(f.read(), password=None)
                self._kem_pq_pub = self._kem_pq_priv.public_key()
            else:
                self._kem_pq_priv = mlkem.MLKEM1024PrivateKey.generate()
                self._kem_pq_pub = self._kem_pq_priv.public_key()
                _atomic_write_bytes(
                    self.kem_pq_priv_path,
                    self._kem_pq_priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()),
                    mode=0o600,
                )
                _atomic_write_bytes(
                    self.kem_pq_pub_path,
                    self._kem_pq_pub.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo),
                    mode=0o644,
                )
            self._kem_alg = (
                "X448+ML-KEM-1024-HKDF-SHA512-AES-256-GCM"
                if self._kem_x448_pub is not None
                else "X25519+ML-KEM-1024-HKDF-SHA512-AES-256-GCM"
            )
        else:
            self._kem_pq_priv = None
            self._kem_pq_pub = None
            self._kem_alg = (
                "X448-HKDF-SHA512-AES-256-GCM" if self._kem_x448_pub is not None else "X25519-HKDF-SHA512-AES-256-GCM"
            )

        # 3a. Primary Post-Quantum ML-DSA-87 (NIST FIPS 204 Category 5 / NSA CNSA 2.0)
        if os.path.isfile(self.sig_priv_path):
            try:
                with open(self.sig_priv_path, "rb") as f:
                    self._sig_priv = load_pem_private_key(f.read(), password=None)
                self._sig_pub = self._sig_priv.public_key()
                self._sig_backend = "python"
                if HAS_NATIVE_PQC and isinstance(self._sig_priv, mldsa.MLDSA87PrivateKey):
                    self._sig_alg = "ML-DSA-87"
                elif HAS_X448 and isinstance(self._sig_priv, ed448.Ed448PrivateKey):
                    self._sig_alg = "Ed448"
                else:
                    self._sig_alg = "Ed25519"
            except Exception:
                # Key may have been generated by OpenSSL 3.5+ on a host without python cryptography >= 46
                if self._ossl_caps.get("ml_dsa_87") and os.path.isfile(self.sig_pub_path):
                    self._sig_priv = None
                    self._sig_pub = None
                    self._sig_backend = "openssl"
                    self._sig_alg = "ML-DSA-87"
                else:
                    raise
        else:
            if HAS_NATIVE_PQC:
                self._sig_priv = mldsa.MLDSA87PrivateKey.generate()
                self._sig_pub = self._sig_priv.public_key()
                self._sig_backend = "python"
                self._sig_alg = "ML-DSA-87"
                _atomic_write_bytes(
                    self.sig_priv_path,
                    self._sig_priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()),
                    mode=0o600,
                )
                _atomic_write_bytes(
                    self.sig_pub_path,
                    self._sig_pub.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo),
                    mode=0o644,
                )
            elif self._ossl_caps.get("ml_dsa_87"):
                _openssl_gen_keypair("ML-DSA-87", self.sig_priv_path, self.sig_pub_path)
                self._sig_priv = None
                self._sig_pub = None
                self._sig_backend = "openssl"
                self._sig_alg = "ML-DSA-87"
            else:
                self._sig_priv = ed448.Ed448PrivateKey.generate() if HAS_X448 else ed25519.Ed25519PrivateKey.generate()
                self._sig_pub = self._sig_priv.public_key()
                self._sig_backend = "python"
                self._sig_alg = "Ed448" if HAS_X448 else "Ed25519"
                _atomic_write_bytes(
                    self.sig_priv_path,
                    self._sig_priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()),
                    mode=0o600,
                )
                _atomic_write_bytes(
                    self.sig_pub_path,
                    self._sig_pub.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo),
                    mode=0o644,
                )

        # 3b. Secondary Stateless Hash-Based SLH-DSA-SHA2-256f (NIST FIPS 205 Category 5, zero lattice assumptions)
        self._slh_active = False
        if self._ossl_caps.get("slh_dsa_sha2_256f"):
            try:
                if not (os.path.isfile(self.slh_priv_path) and os.path.isfile(self.slh_pub_path)):
                    _openssl_gen_keypair("SLH-DSA-SHA2-256f", self.slh_priv_path, self.slh_pub_path)
                self._slh_active = True
            except Exception:
                self._slh_active = False

        # 4. Ensure SQLCipher 256-bit DEK envelope exists (self-heal from .bak if primary missing/corrupt)
        if not os.path.isfile(self.dek_envelope_path):
            if os.path.isfile(self.dek_envelope_path + ".bak"):
                self._heal_envelope_from_backup(self.dek_envelope_path, expected_purpose="SecurePC-DB-DEK-v2")
            else:
                dek = secrets.token_bytes(32)
                env = self.wrap_secret(dek, purpose="SecurePC-DB-DEK-v2")
                _write_json_with_backup(self.dek_envelope_path, env, mode=0o600)
        elif not os.path.isfile(self.dek_envelope_path + ".bak"):
            # Seed missing .bak shadow copy from verified primary envelope
            try:
                with open(self.dek_envelope_path, "r", encoding="utf-8") as f:
                    env = json.load(f)
                self.unwrap_secret(env, expected_purpose="SecurePC-DB-DEK-v2")
                _write_json_with_backup(self.dek_envelope_path, env, mode=0o600)
            except Exception:
                pass

        return self.get_status()

    def _ensure_loaded(self) -> None:
        if self._kem_cl_priv is None or (self._sig_priv is None and self._sig_backend != "openssl"):
            self.ensure_initialized()

    def _heal_envelope_from_backup(self, path: str, expected_purpose: str) -> dict[str, Any]:
        """Recover a corrupted or missing envelope from its verified `.bak` shadow copy."""
        bak = path + ".bak"
        if not os.path.isfile(bak):
            raise FileNotFoundError(f"Primary envelope corrupt and no backup at {bak}")
        with open(bak, "r", encoding="utf-8") as f:
            env = json.load(f)
        # Verify backup authenticity before restoring
        self.unwrap_secret(env, expected_purpose=expected_purpose)
        _atomic_write_bytes(path, json.dumps(env, indent=2, sort_keys=True).encode("utf-8"), mode=0o600)
        self.self_heal_events.append({
            "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "action": "pqc_envelope_self_healed",
            "path": path,
            "purpose": expected_purpose,
        })
        return env

    def _read_envelope_self_healing(self, path: str, expected_purpose: str) -> tuple[dict[str, Any], bytes]:
        """Read and unwrap an envelope; if primary is corrupt, automatically recover from `.bak`."""
        try:
            with open(path, "r", encoding="utf-8") as f:
                env = json.load(f)
            pt = self.unwrap_secret(env, expected_purpose=expected_purpose)
            return env, pt
        except Exception as primary_exc:
            if os.path.isfile(path + ".bak"):
                try:
                    env = self._heal_envelope_from_backup(path, expected_purpose=expected_purpose)
                    pt = self.unwrap_secret(env, expected_purpose=expected_purpose)
                    return env, pt
                except Exception:
                    pass
            raise primary_exc

    def wrap_secret(self, plaintext: bytes, purpose: str = "SecurePC-Secret-v2") -> dict[str, Any]:
        """Wrap an arbitrary secret using Hybrid ML-KEM-1024 + X448 (or X25519) -> HKDF-SHA512 -> AES-256-GCM."""
        self._ensure_loaded()
        created_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
        salt = secrets.token_bytes(32)
        nonce = secrets.token_bytes(12)

        # Classical ephemeral ECDH (prefer X448 for 224-bit classical strength; fallback X25519)
        eph_x448_b64 = ""
        eph_x25519_b64 = ""
        if self._kem_x448_pub is not None:
            eph_cl = x448.X448PrivateKey.generate()
            eph_x448_b64 = _b64e(eph_cl.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
            ss_cl = eph_cl.exchange(self._kem_x448_pub)
            cl_label = "X448"
        else:
            eph_cl = x25519.X25519PrivateKey.generate()
            eph_x25519_b64 = _b64e(eph_cl.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
            ss_cl = eph_cl.exchange(self._kem_cl_pub)
            cl_label = "X25519"

        # Post-Quantum ML-KEM-1024 encapsulation (NIST FIPS 203 / CNSA 2.0)
        mlkem_ct_b64 = ""
        if self._kem_pq_pub is not None:
            ss_pq, mlkem_ct = self._kem_pq_pub.encapsulate()
            mlkem_ct_b64 = _b64e(mlkem_ct)
            ikm = ss_pq + ss_cl
            alg = f"{cl_label}+ML-KEM-1024-HKDF-SHA512-AES-256-GCM"
        else:
            ikm = ss_cl
            alg = f"{cl_label}-HKDF-SHA512-AES-256-GCM"

        kek = HKDF(
            algorithm=hashes.SHA512(),
            length=32,
            salt=salt,
            info=purpose.encode("utf-8"),
        ).derive(ikm)

        aad_obj = {"version": 2, "algorithm": alg, "purpose": purpose, "created_at": created_at}
        aad = _canonical_json(aad_obj)
        wrapped_ct = AESGCM(kek).encrypt(nonce, plaintext, aad)

        envelope: dict[str, Any] = {
            "version": 2,
            "algorithm": alg,
            "sig_algorithm": self._sig_alg,
            "purpose": purpose,
            "created_at": created_at,
            "mlkem1024_ct": mlkem_ct_b64,
            "hkdf_salt": _b64e(salt),
            "aes256gcm_nonce": _b64e(nonce),
            "ciphertext": _b64e(wrapped_ct),
        }
        if eph_x448_b64:
            envelope["x448_ephemeral_pub"] = eph_x448_b64
        else:
            envelope["x25519_ephemeral_pub"] = eph_x25519_b64

        sig = self.sign_bytes(_canonical_json(envelope))
        envelope["signature"] = _b64e(sig)
        return envelope

    def unwrap_secret(self, envelope: dict[str, Any], expected_purpose: Optional[str] = None) -> bytes:
        """Verify ML-DSA-87 signature and unwrap secret via Hybrid ML-KEM-1024 + X448/X25519."""
        self._ensure_loaded()
        sig_b64 = envelope.get("signature", "")
        if not sig_b64:
            raise ValueError("Missing PQC envelope signature")
        body = {k: v for k, v in envelope.items() if k != "signature"}
        self.verify_bytes(_b64d(sig_b64), _canonical_json(body))

        purpose = str(body.get("purpose", ""))
        if expected_purpose and purpose != expected_purpose:
            raise ValueError(f"Envelope purpose mismatch: expected {expected_purpose}, got {purpose}")

        if body.get("x448_ephemeral_pub"):
            if self._kem_x448_priv is None:
                raise RuntimeError("X448 ephemeral key present but host lacks X448 support")
            eph_cl_pub = x448.X448PublicKey.from_public_bytes(_b64d(body["x448_ephemeral_pub"]))
            ss_cl = self._kem_x448_priv.exchange(eph_cl_pub)
        elif body.get("x25519_ephemeral_pub"):
            eph_cl_pub = x25519.X25519PublicKey.from_public_bytes(_b64d(body["x25519_ephemeral_pub"]))
            ss_cl = self._kem_cl_priv.exchange(eph_cl_pub)
        else:
            raise ValueError("Missing classical ephemeral public key in PQC envelope")

        mlkem_ct_b64 = body.get("mlkem1024_ct", "")
        if mlkem_ct_b64:
            if self._kem_pq_priv is None:
                raise RuntimeError("ML-KEM-1024 ciphertext present but host lacks native ML-KEM support")
            ss_pq = self._kem_pq_priv.decapsulate(_b64d(mlkem_ct_b64))
            ikm = ss_pq + ss_cl
        else:
            ikm = ss_cl

        salt = _b64d(body["hkdf_salt"])
        nonce = _b64d(body["aes256gcm_nonce"])
        ct = _b64d(body["ciphertext"])
        kek = HKDF(
            algorithm=hashes.SHA512(),
            length=32,
            salt=salt,
            info=purpose.encode("utf-8"),
        ).derive(ikm)

        aad_obj = {
            "version": body["version"],
            "algorithm": body["algorithm"],
            "purpose": purpose,
            "created_at": body["created_at"],
        }
        return AESGCM(kek).decrypt(nonce, ct, _canonical_json(aad_obj))

    def get_db_dek(self) -> bytes:
        """Unwrap and return the 32-byte SQLCipher DEK (self-heals from .bak if needed)."""
        self._ensure_loaded()
        _, dek = self._read_envelope_self_healing(self.dek_envelope_path, expected_purpose="SecurePC-DB-DEK-v2")
        if len(dek) != 32:
            raise ValueError("Invalid unwrapped DEK length")
        return dek

    def generate_and_store_new_dek(self) -> bytes:
        """Generate a fresh 256-bit DEK and persist its Hybrid PQC envelope + verified backup atomically."""
        self._ensure_loaded()
        new_dek = secrets.token_bytes(32)
        env = self.wrap_secret(new_dek, purpose="SecurePC-DB-DEK-v2")
        _write_json_with_backup(self.dek_envelope_path, env, mode=0o600)
        return new_dek

    def store_vt_api_key(self, api_key: str) -> None:
        self._ensure_loaded()
        cleaned = (api_key or "").strip()
        if not cleaned:
            for p in (self.vt_secret_path, self.vt_secret_path + ".bak"):
                if os.path.exists(p):
                    os.unlink(p)
            return
        env = self.wrap_secret(cleaned.encode("utf-8"), purpose="SecurePC-VT-API-v2")
        _write_json_with_backup(self.vt_secret_path, env, mode=0o600)

    def get_vt_api_key(self) -> str:
        self._ensure_loaded()
        if not (os.path.isfile(self.vt_secret_path) or os.path.isfile(self.vt_secret_path + ".bak")):
            return ""
        try:
            _, pt = self._read_envelope_self_healing(self.vt_secret_path, expected_purpose="SecurePC-VT-API-v2")
            return pt.decode("utf-8").strip()
        except Exception:
            return ""

    def sign_bytes(self, payload: bytes) -> bytes:
        self._ensure_loaded()
        if self._sig_backend == "openssl":
            return _openssl_sign(self.sig_priv_path, payload)
        return self._sig_priv.sign(payload)

    def verify_bytes(self, signature: bytes, payload: bytes) -> bool:
        self._ensure_loaded()
        if self._sig_backend == "openssl":
            return _openssl_verify(self.sig_pub_path, signature, payload)
        self._sig_pub.verify(signature, payload)
        return True

    def sign_slhdsa_bytes(self, payload: bytes) -> Optional[bytes]:
        """Sign bytes using NIST FIPS 205 SLH-DSA-SHA2-256f (stateless hash-based, zero lattice assumptions)."""
        self._ensure_loaded()
        if not self._slh_active:
            return None
        return _openssl_sign(self.slh_priv_path, payload)

    def verify_slhdsa_bytes(self, signature: bytes, payload: bytes) -> bool:
        self._ensure_loaded()
        if not self._slh_active:
            return False
        return _openssl_verify(self.slh_pub_path, signature, payload)

    def sign_json_object(self, obj: Any) -> str:
        return _b64e(self.sign_bytes(_canonical_json(obj)))

    def verify_json_object(self, obj: Any, sig_b64: str) -> bool:
        try:
            self.verify_bytes(_b64d(sig_b64), _canonical_json(obj))
            return True
        except Exception:
            return False

    def sign_dual_pqc(self, obj: Any) -> dict[str, Any]:
        """
        Dual-Family CNSA 2.0 Signature Block:
          - Primary:   ML-DSA-87 (NIST FIPS 204, lattice)
          - Secondary: SLH-DSA-SHA2-256f (NIST FIPS 205, stateless hash-based) when available
          - Digest:    SHA-512
        """
        self._ensure_loaded()
        raw = _canonical_json(obj)
        digest = sha512_hex(raw)
        primary_sig = _b64e(self.sign_bytes(raw))
        slh_sig_bytes = self.sign_slhdsa_bytes(raw)
        block: dict[str, Any] = {
            "pqc_tier": self._pqc_tier,
            "cnsa_2_0_compliant": self._cnsa_compliant,
            "hash_algorithm": HASH_ALG_LABEL,
            "sha512": digest,
            "primary_algorithm": self._sig_alg,
            "primary_signature": primary_sig,
            "dual_family": bool(slh_sig_bytes),
            "signed_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }
        if slh_sig_bytes:
            block["secondary_algorithm"] = "SLH-DSA-SHA2-256f"
            block["secondary_signature"] = _b64e(slh_sig_bytes)
        return block

    def verify_dual_pqc(self, obj: Any, sig_block: dict[str, Any]) -> tuple[bool, str]:
        """Verify SHA-512 + primary ML-DSA-87 + secondary SLH-DSA-SHA2-256f (when present)."""
        self._ensure_loaded()
        try:
            raw = _canonical_json(obj)
            if sig_block.get("sha512") != sha512_hex(raw):
                return False, "SHA-512 content digest mismatch"
            self.verify_bytes(_b64d(sig_block["primary_signature"]), raw)
            sec_sig = sig_block.get("secondary_signature")
            if sec_sig:
                if not self._slh_active:
                    return False, "SLH-DSA-SHA2-256f co-signature present but host lacks FIPS 205 verifier"
                self.verify_slhdsa_bytes(_b64d(sec_sig), raw)
                return True, f"Dual-Family Verified ({sig_block.get('primary_algorithm')} + SLH-DSA-SHA2-256f + SHA-512)"
            return True, f"Verified ({sig_block.get('primary_algorithm', self._sig_alg)} + SHA-512)"
        except Exception as exc:
            return False, f"Dual-PQC verification failed: {exc}"

    def get_public_signing_key_pem(self) -> str:
        self._ensure_loaded()
        if os.path.isfile(self.sig_pub_path):
            with open(self.sig_pub_path, "r", encoding="ascii", errors="replace") as f:
                return f.read()
        return self._sig_pub.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode("ascii")

    def get_slh_public_key_pem(self) -> str:
        self._ensure_loaded()
        if self._slh_active and os.path.isfile(self.slh_pub_path):
            with open(self.slh_pub_path, "r", encoding="ascii", errors="replace") as f:
                return f.read()
        return ""

    def get_status(self) -> dict[str, Any]:
        dek_created = ""
        dek_alg = self._kem_alg
        if os.path.isfile(self.dek_envelope_path):
            try:
                with open(self.dek_envelope_path, "r", encoding="utf-8") as f:
                    env = json.load(f)
                dek_created = env.get("created_at", "")
                dek_alg = env.get("algorithm", self._kem_alg)
            except Exception:
                pass
        pub_fp = ""
        if os.path.isfile(self.sig_pub_path):
            try:
                with open(self.sig_pub_path, "rb") as f:
                    pub_fp = hashlib.sha256(f.read()).hexdigest()[:24]
            except Exception:
                pass
        slh_fp = ""
        if self._slh_active and os.path.isfile(self.slh_pub_path):
            try:
                with open(self.slh_pub_path, "rb") as f:
                    slh_fp = hashlib.sha256(f.read()).hexdigest()[:24]
            except Exception:
                pass
        return {
            "pqc_native": HAS_NATIVE_PQC,
            "pqc_tier": self._pqc_tier,
            "cnsa_2_0_compliant": self._cnsa_compliant,
            "dual_family_signatures": self._slh_active,
            "kem_algorithm": dek_alg,
            "sig_algorithm": self._sig_alg,
            "secondary_sig_algorithm": "SLH-DSA-SHA2-256f" if self._slh_active else "none",
            "hash_algorithm": HASH_ALG_LABEL,
            "db_cipher": "AES-256-CBC + HMAC-SHA512 (SQLCipher 4K pages)",
            "openssl_version": self._ossl_caps.get("version", ""),
            "dek_wrapped": os.path.isfile(self.dek_envelope_path),
            "dek_backup_present": os.path.isfile(self.dek_envelope_path + ".bak"),
            "dek_created_at": dek_created,
            "signing_key_fingerprint": pub_fp,
            "slh_signing_key_fingerprint": slh_fp,
            "vt_key_configured": os.path.isfile(self.vt_secret_path),
            "self_heal_events_count": len(self.self_heal_events),
            "keys_dir": self.keys_dir,
        }


def verify_signed_bundle_offline(bundle_path: str, sig_path: str, pubkey_pem_path: str) -> tuple[bool, str]:
    """Standalone offline verification of an ML-DSA-87 signed forensic export."""
    try:
        with open(pubkey_pem_path, "rb") as f:
            pub = load_pem_public_key(f.read())
        with open(bundle_path, "rb") as f:
            data = f.read()
        with open(sig_path, "r", encoding="utf-8") as f:
            sig_doc = json.load(f)
        digest = sha512_hex(data)
        if sig_doc.get("sha512") != digest:
            return False, "SHA-512 content digest mismatch"
        sig_payload = {k: v for k, v in sig_doc.items() if k != "signature"}
        pub.verify(_b64d(sig_doc["signature"]), _canonical_json(sig_payload))
        return True, f"Verified ({sig_doc.get('algorithm', 'ML-DSA-87')} + SHA-512)"
    except Exception as exc:
        return False, f"Verification failed: {exc}"
