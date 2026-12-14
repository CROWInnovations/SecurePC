#!/usr/bin/env python3
"""
SecurePC — PQC-Secured SQLCipher Forensic Event Database & Audit Chain
Author:  CROW Innovations (https://crowinnovations.com)
License: GNU General Public License v3.0 (GPL-3.0)
GitHub:  https://github.com/CROWInnovations/SecurePC

Encrypts /var/log/securepc/events.db using SQLCipher (AES-256-CBC + HMAC-SHA512
per 4 KiB page) keyed with a 256-bit DEK unwrapped via Hybrid ML-KEM-1024 + X25519.
Maintains a SHA-512 hash chain sealed with NIST FIPS 204 ML-DSA-87 signatures.
Falls back cleanly to AES-256-GCM payload-encrypted sqlite3 if libsqlcipher is absent.
"""

from __future__ import annotations

import base64
import csv
import ctypes
import ctypes.util
import datetime
import grp
import hashlib
import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from securepc_pqc_crypto import SecurePCPQCVault, _canonical_json, _write_json_with_backup, sha512_hex


DEFAULT_DB_PATH = "/var/log/securepc/events.db"

SQLITE_OK = 0
SQLITE_ROW = 100
SQLITE_DONE = 101
SQLITE_INTEGER = 1
SQLITE_FLOAT = 2
SQLITE_TEXT = 3
SQLITE_BLOB = 4
SQLITE_NULL = 5
SQLITE_OPEN_READWRITE = 0x00000002
SQLITE_OPEN_CREATE = 0x00000004
SQLITE_OPEN_FULLMUTEX = 0x00010000
SQLITE_TRANSIENT = ctypes.c_void_p(-1)


_SQLCIPHER_LIB_CACHE: Optional[str] = None
_SQLCIPHER_PROBED: bool = False

CANONICAL_CIPHER_PRAGMAS = (
    "PRAGMA cipher_page_size = 4096;\n"
    "PRAGMA cipher_hmac_algorithm = HMAC_SHA512;\n"
    "PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512;\n"
)

LEGACY_CIPHER_PROFILES: tuple[tuple[str, str], ...] = (
    ("sqlcipher4-default", "PRAGMA cipher_compatibility = 4;\n"),
    ("sqlcipher-lib-default", ""),
    ("sqlcipher3-compat", "PRAGMA cipher_compatibility = 3;\n"),
    (
        "sqlcipher3-1k-sha1",
        "PRAGMA cipher_page_size = 1024;\n"
        "PRAGMA cipher_hmac_algorithm = HMAC_SHA1;\n"
        "PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA1;\n",
    ),
    (
        "sqlcipher-4k-sha256",
        "PRAGMA cipher_page_size = 4096;\n"
        "PRAGMA cipher_hmac_algorithm = HMAC_SHA256;\n"
        "PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA256;\n",
    ),
)


def _probe_valid_sqlcipher_so(candidate: str) -> bool:
    """Verify candidate shared library matches host ELF class/ABI and exports SQLCipher/SQLite C symbols."""
    if not candidate:
        return False
    try:
        lib = ctypes.CDLL(candidate)
        return hasattr(lib, "sqlite3_open_v2") and hasattr(lib, "sqlite3_exec")
    except OSError:
        return False


def _find_sqlcipher_library(refresh: bool = False) -> Optional[str]:  # SECUREPC_FULL_AUDIT_PATCH_V13
    global _SQLCIPHER_LIB_CACHE, _SQLCIPHER_PROBED
    if _SQLCIPHER_PROBED and not refresh:
        return _SQLCIPHER_LIB_CACHE

    import glob as _glob
    import platform

    arch = platform.machine().lower()
    candidates: list[str] = []
    if arch in ("x86_64", "amd64"):
        candidates.extend([
            "/usr/lib/x86_64-linux-gnu/libsqlcipher.so.2",
            "/usr/lib/x86_64-linux-gnu/libsqlcipher.so.1",
            "/usr/lib/x86_64-linux-gnu/libsqlcipher.so.0",
        ])
    elif arch in ("aarch64", "arm64"):
        candidates.extend([
            "/usr/lib/aarch64-linux-gnu/libsqlcipher.so.2",
            "/usr/lib/aarch64-linux-gnu/libsqlcipher.so.1",
            "/usr/lib/aarch64-linux-gnu/libsqlcipher.so.0",
        ])

    for fixed in (
        "/usr/lib64/libsqlcipher.so.2",
        "/usr/lib64/libsqlcipher.so.1",
        "/usr/lib64/libsqlcipher.so.0",
        "/usr/lib64/libsqlcipher.so",
        "/usr/lib/libsqlcipher.so.2",
        "/usr/lib/libsqlcipher.so.1",
        "/usr/lib/libsqlcipher.so.0",
        "/usr/lib/libsqlcipher.so",
        "/lib64/libsqlcipher.so.2",
        "/lib64/libsqlcipher.so.1",
        "/lib64/libsqlcipher.so.0",
        "/lib/libsqlcipher.so.2",
        "/lib/libsqlcipher.so.1",
        "/lib/libsqlcipher.so.0",
    ):
        if fixed not in candidates:
            candidates.append(fixed)

    for pat in (
        "/usr/lib/*-linux-*/libsqlcipher.so*",
        "/lib/*-linux-*/libsqlcipher.so*",
        "/usr/lib64/libsqlcipher.so*",
        "/usr/lib/libsqlcipher.so*",
        "/lib64/libsqlcipher.so*",
        "/lib/libsqlcipher.so*",
        "/usr/local/lib*/libsqlcipher.so*",
    ):
        for hit in sorted(_glob.glob(pat), reverse=True):
            if hit not in candidates:
                candidates.append(hit)

    # Query ldconfig cache for non-FHS distributions (openSUSE, Gentoo, custom /etc/ld.so.conf.d)
    for ldc in (shutil.which("ldconfig"), "/sbin/ldconfig", "/usr/sbin/ldconfig"):
        if ldc and os.path.isfile(ldc):
            try:
                cp = subprocess.run([ldc, "-p"], capture_output=True, text=True, timeout=3.0, check=False)
                for ln in (cp.stdout or "").splitlines():
                    if "libsqlcipher.so" in ln and "=>" in ln:
                        p_ld = ln.split("=>", 1)[1].strip()
                        if p_ld and p_ld not in candidates:
                            candidates.append(p_ld)
                break
            except Exception:
                pass

    found = ctypes.util.find_library("sqlcipher")
    if found and found not in candidates:
        candidates.append(found)
    for soname in ("libsqlcipher.so.2", "libsqlcipher.so.1", "libsqlcipher.so.0", "libsqlcipher.so"):
        if soname not in candidates:
            candidates.append(soname)

    for path in candidates:
        if (os.path.sep in path and not os.path.isfile(path)):
            continue
        if _probe_valid_sqlcipher_so(path):
            _SQLCIPHER_LIB_CACHE = path
            _SQLCIPHER_PROBED = True
            return path

    _SQLCIPHER_LIB_CACHE = None
    _SQLCIPHER_PROBED = True
    return None


class SQLCipherConnection:
    """Minimal, memory-safe ctypes wrapper around libsqlcipher (AES-256 + HMAC-SHA512)."""

    def __init__(
        self,
        lib_path: str,
        db_path: str,
        key_hex: str,
        cipher_pragmas: Optional[str] = None,
        enable_wal: bool = True,
    ):
        self._lib = ctypes.CDLL(lib_path)
        self._setup_prototypes()
        self._db = ctypes.c_void_p()
        self._conn_lock = threading.RLock()
        self._stmt_cache: dict[str, ctypes.c_void_p] = {}
        flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX
        rc = self._lib.sqlite3_open_v2(db_path.encode("utf-8"), ctypes.byref(self._db), flags, None)
        if rc != SQLITE_OK or not self._db:
            err = self._errmsg()
            raise RuntimeError(f"sqlite3_open_v2 failed ({rc}): {err}")
        try:
            self._lib.sqlite3_busy_timeout(self._db, 5000)

            # Raw 256-bit key (64 hex chars) bypasses PBKDF2 passphrase derivation since DEK is already CSPRNG + PQC-wrapped
            key_pragma = f"PRAGMA key = \"x'{key_hex}'\";"
            self.exec_script(key_pragma)
            eff_pragmas = CANONICAL_CIPHER_PRAGMAS if cipher_pragmas is None else cipher_pragmas
            if eff_pragmas:
                self.exec_script(eff_pragmas)
            if enable_wal:
                self.exec_script(
                    "PRAGMA auto_vacuum = INCREMENTAL;\n"
                    "PRAGMA journal_mode = WAL;\n"
                    "PRAGMA synchronous = NORMAL;\n"
                    "PRAGMA temp_store = MEMORY;\n"
                    "PRAGMA cache_size = -8192;\n"
                    "PRAGMA wal_autocheckpoint = 2000;\n"
                )
            # Validate key immediately by reading sqlite_master
            self.query("SELECT count(*) FROM sqlite_master")
        except Exception:
            self.close()
            raise

    def _setup_prototypes(self) -> None:
        L = self._lib
        L.sqlite3_open_v2.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_void_p), ctypes.c_int, ctypes.c_char_p]
        L.sqlite3_open_v2.restype = ctypes.c_int
        L.sqlite3_close_v2.argtypes = [ctypes.c_void_p]
        L.sqlite3_close_v2.restype = ctypes.c_int
        L.sqlite3_busy_timeout.argtypes = [ctypes.c_void_p, ctypes.c_int]
        L.sqlite3_busy_timeout.restype = ctypes.c_int
        L.sqlite3_exec.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_char_p)]
        L.sqlite3_exec.restype = ctypes.c_int
        L.sqlite3_free.argtypes = [ctypes.c_void_p]
        L.sqlite3_free.restype = None
        L.sqlite3_errmsg.argtypes = [ctypes.c_void_p]
        L.sqlite3_errmsg.restype = ctypes.c_char_p
        L.sqlite3_prepare_v2.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_char_p)]
        L.sqlite3_prepare_v2.restype = ctypes.c_int
        L.sqlite3_step.argtypes = [ctypes.c_void_p]
        L.sqlite3_step.restype = ctypes.c_int
        L.sqlite3_finalize.argtypes = [ctypes.c_void_p]
        L.sqlite3_finalize.restype = ctypes.c_int
        L.sqlite3_reset.argtypes = [ctypes.c_void_p]
        L.sqlite3_reset.restype = ctypes.c_int
        L.sqlite3_clear_bindings.argtypes = [ctypes.c_void_p]
        L.sqlite3_clear_bindings.restype = ctypes.c_int
        L.sqlite3_bind_text.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_void_p]
        L.sqlite3_bind_text.restype = ctypes.c_int
        L.sqlite3_bind_int64.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int64]
        L.sqlite3_bind_int64.restype = ctypes.c_int
        L.sqlite3_bind_double.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_double]
        L.sqlite3_bind_double.restype = ctypes.c_int
        L.sqlite3_bind_null.argtypes = [ctypes.c_void_p, ctypes.c_int]
        L.sqlite3_bind_null.restype = ctypes.c_int
        L.sqlite3_bind_blob.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p]
        L.sqlite3_bind_blob.restype = ctypes.c_int
        L.sqlite3_column_count.argtypes = [ctypes.c_void_p]
        L.sqlite3_column_count.restype = ctypes.c_int
        L.sqlite3_column_name.argtypes = [ctypes.c_void_p, ctypes.c_int]
        L.sqlite3_column_name.restype = ctypes.c_char_p
        L.sqlite3_column_type.argtypes = [ctypes.c_void_p, ctypes.c_int]
        L.sqlite3_column_type.restype = ctypes.c_int
        L.sqlite3_column_text.argtypes = [ctypes.c_void_p, ctypes.c_int]
        L.sqlite3_column_text.restype = ctypes.c_void_p  # SECUREPC_UPDATER_IPC_PATCH_V12
        L.sqlite3_column_int64.argtypes = [ctypes.c_void_p, ctypes.c_int]
        L.sqlite3_column_int64.restype = ctypes.c_int64
        L.sqlite3_column_double.argtypes = [ctypes.c_void_p, ctypes.c_int]
        L.sqlite3_column_double.restype = ctypes.c_double
        L.sqlite3_column_blob.argtypes = [ctypes.c_void_p, ctypes.c_int]
        L.sqlite3_column_blob.restype = ctypes.c_void_p
        L.sqlite3_column_bytes.argtypes = [ctypes.c_void_p, ctypes.c_int]
        L.sqlite3_column_bytes.restype = ctypes.c_int
        L.sqlite3_last_insert_rowid.argtypes = [ctypes.c_void_p]
        L.sqlite3_last_insert_rowid.restype = ctypes.c_int64

    def _errmsg(self) -> str:
        if not self._db:
            return "database handle closed"
        raw = self._lib.sqlite3_errmsg(self._db)
        return raw.decode("utf-8", errors="replace") if raw else "unknown error"

    def _finalize_cached_stmts(self) -> None:
        cache = getattr(self, "_stmt_cache", None)
        if not cache:
            return
        for st in list(cache.values()):
            if st:
                try:
                    self._lib.sqlite3_finalize(st)
                except Exception:
                    pass
        cache.clear()

    def exec_script(self, sql: str) -> None:
        lock = getattr(self, "_conn_lock", None)
        if lock is not None:
            lock.acquire()
        try:
            if any(tok in sql.upper() for tok in ("REKEY", "VACUUM", "DETACH", "ATTACH", "DROP")):
                self._finalize_cached_stmts()
            err_ptr = ctypes.c_char_p()
            rc = self._lib.sqlite3_exec(self._db, sql.encode("utf-8"), None, None, ctypes.byref(err_ptr))
            if rc != SQLITE_OK:
                msg = err_ptr.value.decode("utf-8", errors="replace") if err_ptr.value else self._errmsg()
                if err_ptr.value:
                    self._lib.sqlite3_free(ctypes.cast(err_ptr, ctypes.c_void_p))
                raise RuntimeError(f"SQLCipher exec failed ({rc}): {msg}")
        finally:
            if lock is not None:
                lock.release()

    def _bind_params(self, stmt: ctypes.c_void_p, params: tuple[Any, ...]) -> None:
        for idx, val in enumerate(params, start=1):
            if val is None:
                rc = self._lib.sqlite3_bind_null(stmt, idx)
            elif isinstance(val, bool):
                rc = self._lib.sqlite3_bind_int64(stmt, idx, 1 if val else 0)
            elif isinstance(val, int):
                rc = self._lib.sqlite3_bind_int64(stmt, idx, val)
            elif isinstance(val, float):
                rc = self._lib.sqlite3_bind_double(stmt, idx, val)
            elif isinstance(val, (bytes, bytearray)):
                b = bytes(val)
                rc = self._lib.sqlite3_bind_blob(stmt, idx, b, len(b), SQLITE_TRANSIENT)
            else:
                s = str(val).encode("utf-8", errors="replace")
                rc = self._lib.sqlite3_bind_text(stmt, idx, s, len(s), SQLITE_TRANSIENT)
            if rc != SQLITE_OK:
                raise RuntimeError(f"SQLCipher bind failed at {idx}: {self._errmsg()}")

    def execute(self, sql: str, params: tuple[Any, ...] = (), commit: bool = True) -> int:
        lock = getattr(self, "_conn_lock", None)
        if lock is not None:
            lock.acquire()
        try:
            cache = getattr(self, "_stmt_cache", None)
            cached_stmt = cache.get(sql) if cache is not None else None
            if cached_stmt:
                stmt = cached_stmt
                is_cached = True
            else:
                stmt = ctypes.c_void_p()
                sql_b = sql.encode("utf-8")
                rc = self._lib.sqlite3_prepare_v2(self._db, sql_b, len(sql_b), ctypes.byref(stmt), None)
                if rc != SQLITE_OK or not stmt:
                    raise RuntimeError(f"SQLCipher prepare failed ({rc}): {self._errmsg()}")
                is_cached = False
                if cache is not None and len(cache) < 16:
                    cache[sql] = stmt
                    is_cached = True
            try:
                self._bind_params(stmt, params)
                rc = self._lib.sqlite3_step(stmt)
                if rc not in (SQLITE_DONE, SQLITE_ROW):
                    raise RuntimeError(f"SQLCipher step failed ({rc}): {self._errmsg()}")
                return int(self._lib.sqlite3_last_insert_rowid(self._db))
            finally:
                if is_cached:
                    self._lib.sqlite3_reset(stmt)
                    self._lib.sqlite3_clear_bindings(stmt)
                else:
                    self._lib.sqlite3_finalize(stmt)
        finally:
            if lock is not None:
                lock.release()

    def query(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        lock = getattr(self, "_conn_lock", None)
        if lock is not None:
            lock.acquire()
        try:
            stmt = ctypes.c_void_p()
            sql_b = sql.encode("utf-8")
            rc = self._lib.sqlite3_prepare_v2(self._db, sql_b, len(sql_b), ctypes.byref(stmt), None)
            if rc != SQLITE_OK or not stmt:
                raise RuntimeError(f"SQLCipher prepare failed ({rc}): {self._errmsg()}")
            rows: list[dict[str, Any]] = []
            try:
                self._bind_params(stmt, params)
                col_cnt = self._lib.sqlite3_column_count(stmt)
                col_names = [
                    (self._lib.sqlite3_column_name(stmt, i) or f"c{i}".encode()).decode("utf-8", errors="replace")
                    for i in range(col_cnt)
                ]
                while True:
                    rc = self._lib.sqlite3_step(stmt)
                    if rc == SQLITE_ROW:
                        rec = {}
                        for i, name in enumerate(col_names):
                            ctype = self._lib.sqlite3_column_type(stmt, i)
                            if ctype == SQLITE_NULL:
                                rec[name] = None
                            elif ctype == SQLITE_INTEGER:
                                rec[name] = int(self._lib.sqlite3_column_int64(stmt, i))
                            elif ctype == SQLITE_FLOAT:
                                rec[name] = float(self._lib.sqlite3_column_double(stmt, i))
                            elif ctype == SQLITE_BLOB:
                                ptr = self._lib.sqlite3_column_blob(stmt, i)
                                nbytes = self._lib.sqlite3_column_bytes(stmt, i)
                                rec[name] = ctypes.string_at(ptr, nbytes) if ptr and nbytes > 0 else b""
                            else:
                                ptr = self._lib.sqlite3_column_text(stmt, i)
                                nbytes = self._lib.sqlite3_column_bytes(stmt, i)
                                raw = ctypes.string_at(ptr, nbytes) if ptr and nbytes > 0 else b""
                                rec[name] = raw.decode("utf-8", errors="replace")
                        rows.append(rec)
                    elif rc == SQLITE_DONE:
                        break
                    else:
                        raise RuntimeError(f"SQLCipher step failed ({rc}): {self._errmsg()}")
            finally:
                self._lib.sqlite3_finalize(stmt)
            return rows
        finally:
            if lock is not None:
                lock.release()

    def rekey(self, new_key_hex: str) -> None:
        self._finalize_cached_stmts()
        self.exec_script(f"PRAGMA rekey = \"x'{new_key_hex}'\";")

    def close(self) -> None:
        self._finalize_cached_stmts()
        if self._db:
            self._lib.sqlite3_close_v2(self._db)
            self._db = ctypes.c_void_p()


class FallbackSQLiteConnection:
    """Fallback connection if libsqlcipher is absent on minimal systems (still uses PQC-signed audit chain)."""

    def __init__(self, db_path: str):
        self._conn_lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False, timeout=5.0, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(
            "PRAGMA auto_vacuum = INCREMENTAL; PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA cache_size = -8192;"
        )

    def exec_script(self, sql: str) -> None:
        with self._conn_lock:
            s_strip = sql.strip()
            if s_strip.upper() in ("BEGIN;", "BEGIN IMMEDIATE;", "COMMIT;", "ROLLBACK;"):
                self._conn.execute(s_strip.rstrip(";"))
            else:
                self._conn.executescript(sql)

    def execute(self, sql: str, params: tuple[Any, ...] = (), commit: bool = True) -> int:
        with self._conn_lock:
            cur = self._conn.execute(sql, params)
            return int(cur.lastrowid or 0)

    def query(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        with self._conn_lock:
            cur = self._conn.execute(sql, params)
            return [dict(r) for r in cur.fetchall()]

    def rekey(self, _new_key_hex: str) -> None:
        pass

    def close(self) -> None:
        with self._conn_lock:
            self._conn.close()


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_epoch REAL NOT NULL,
    ts_iso TEXT NOT NULL,
    direction TEXT NOT NULL,
    scope TEXT NOT NULL,
    verdict TEXT NOT NULL,
    category TEXT NOT NULL,
    country_cc TEXT NOT NULL,
    country_label TEXT NOT NULL,
    proto TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    src_port INTEGER NOT NULL,
    dst_ip TEXT NOT NULL,
    dst_port INTEGER NOT NULL,
    iface TEXT NOT NULL,
    domain TEXT NOT NULL,
    cert_summary TEXT NOT NULL,
    pid INTEGER NOT NULL,
    ppid INTEGER NOT NULL,
    uid INTEGER NOT NULL,
    user TEXT NOT NULL,
    service TEXT NOT NULL,
    software TEXT NOT NULL,
    binary TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    container_name TEXT NOT NULL,
    cmdline TEXT NOT NULL,
    note TEXT NOT NULL,
    row_hash TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts_epoch DESC);
CREATE INDEX IF NOT EXISTS idx_events_verdict_ts ON events(verdict, ts_epoch DESC);
CREATE INDEX IF NOT EXISTS idx_events_scope_ts ON events(scope, ts_epoch DESC);
CREATE INDEX IF NOT EXISTS idx_events_country ON events(country_cc);
CREATE INDEX IF NOT EXISTS idx_events_dst_ip ON events(dst_ip);
CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events(src_ip);
CREATE INDEX IF NOT EXISTS idx_events_domain ON events(domain);
CREATE INDEX IF NOT EXISTS idx_events_pid ON events(pid);
CREATE INDEX IF NOT EXISTS idx_events_sha256 ON events(sha256);
CREATE INDEX IF NOT EXISTS idx_events_summary ON events(scope, verdict, direction);

CREATE TABLE IF NOT EXISTS audit_checkpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_iso TEXT NOT NULL,
    first_event_id INTEGER NOT NULL,
    last_event_id INTEGER NOT NULL,
    event_count INTEGER NOT NULL,
    batch_merkle_sha512 TEXT NOT NULL,
    prev_chain_hash TEXT NOT NULL,
    chain_hash TEXT NOT NULL,
    sig_algorithm TEXT NOT NULL,
    signature TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS temp_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_type TEXT NOT NULL,
    target TEXT NOT NULL,
    created_epoch REAL NOT NULL,
    expires_epoch REAL NOT NULL,
    reason TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hardening_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_iso TEXT NOT NULL,
    profile TEXT NOT NULL,
    score INTEGER NOT NULL,
    grade TEXT NOT NULL,
    posture_fp TEXT NOT NULL,
    topology_fp TEXT NOT NULL,
    drift_count INTEGER NOT NULL,
    regressions INTEGER NOT NULL,
    healed_count INTEGER NOT NULL,
    summary_json TEXT NOT NULL,
    pqc_sig_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_harden_ts ON hardening_snapshots(id DESC);

CREATE TABLE IF NOT EXISTS db_meta (
    key TEXT PRIMARY KEY,
    val TEXT NOT NULL
);
"""


_JSON_ENC_ASCII = getattr(json.encoder, "encode_basestring_ascii", None)


def _enc_json_str(val: Any) -> str:
    if isinstance(val, str) and _JSON_ENC_ASCII is not None:
        return _JSON_ENC_ASCII(val)
    return json.dumps(val, ensure_ascii=True)


def _compute_row_hash(rec: dict[str, Any]) -> str:
    # Fast ASCII canonical JSON encoder (100% byte-for-byte identical to _canonical_json, >2x faster on 500k+ rows)
    s = (
        '{"binary":' + _enc_json_str(rec["binary"]) +
        ',"category":' + _enc_json_str(rec["category"]) +
        ',"country_cc":' + _enc_json_str(rec["country_cc"]) +
        ',"direction":' + _enc_json_str(rec["direction"]) +
        ',"domain":' + _enc_json_str(rec["domain"]) +
        ',"dst_ip":' + _enc_json_str(rec["dst_ip"]) +
        ',"dst_port":' + str(int(rec["dst_port"])) +
        ',"pid":' + str(int(rec["pid"])) +
        ',"proto":' + _enc_json_str(rec["proto"]) +
        ',"scope":' + _enc_json_str(rec["scope"]) +
        ',"sha256":' + _enc_json_str(rec["sha256"]) +
        ',"src_ip":' + _enc_json_str(rec["src_ip"]) +
        ',"src_port":' + str(int(rec["src_port"])) +
        ',"ts_iso":' + _enc_json_str(rec["ts_iso"]) +
        ',"verdict":' + _enc_json_str(rec["verdict"]) + '}'
    )
    return hashlib.sha512(s.encode("ascii")).hexdigest()


class SecurePCForensicDB:
    """Thread-safe PQC-encrypted forensic event store with ML-DSA-87 audit chain."""

    def __init__(
        self,
        db_path: str = DEFAULT_DB_PATH,
        vault: Optional[SecurePCPQCVault] = None,
        checkpoint_batch_size: int = 100,
        retention_days: int = 30,
        max_events: int = 500000,
    ):
        self.db_path = db_path
        self.vault = vault or SecurePCPQCVault()
        self.checkpoint_batch_size = max(10, int(checkpoint_batch_size))
        self.retention_days = max(1, int(retention_days))
        self.max_events = max(10000, int(max_events))
        self._lock = threading.RLock()
        self._maint_lock = threading.RLock()
        self._closing = False
        self._conn = None
        self.backend = "none"
        self._pending_since_cp = 0
        self._last_cp_time = time.time()
        self._last_prune_time = time.time()
        self._summary_cache: Optional[tuple[float, dict[str, Any]]] = None
        self._verified_watermark: Optional[dict[str, Any]] = None
        self.self_heal_events: list[dict[str, Any]] = []
        self._open()

    def _record_heal(self, action: str, detail: str, target: Optional[str] = None) -> None:
        ev = {
            "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "component": "forensic_db",
            "action": action,
            "target": target or self.db_path,
            "detail": detail,
            "ok": True,
        }
        self.self_heal_events.append(ev)
        sys.stderr.write(f"[SecurePC] Self-Heal ({action}): {detail}\n")

    @staticmethod
    def _is_plaintext_sqlite_file(path: str) -> bool:
        if not os.path.isfile(path):
            return False
        try:
            if os.path.getsize(path) < 16:
                return False
            with open(path, "rb") as fh:
                return fh.read(16) == b"SQLite format 3\x00"
        except OSError:
            return False

    def _quarantine_db_file(self, path: str, tag: str) -> str:
        if not os.path.isfile(path):
            return ""
        parent = os.path.dirname(os.path.abspath(self.db_path))
        qdir = os.path.join(parent, "quarantine")
        os.makedirs(qdir, mode=0o700, exist_ok=True)
        ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        qpath = os.path.join(qdir, f"{os.path.basename(path)}.{ts}.{tag}")
        shutil.move(path, qpath)
        try:
            os.chmod(qpath, 0o600)
        except OSError:
            pass
        return qpath

    def _apply_db_permissions(self) -> None:
        try:
            os.chmod(self.db_path, 0o640)
            if os.geteuid() == 0:
                try:
                    gid = grp.getgrnam("securepc").gr_gid
                    os.chown(self.db_path, 0, gid)
                except KeyError:
                    os.chown(self.db_path, 0, 0)
        except OSError:
            pass

    def _migrate_plaintext_to_sqlcipher(self, sqlcipher_lib: str, key_hex: str) -> int:
        """Atomically encrypt a plaintext SQLite3 forensic DB into canonical 4K HMAC-SHA512 SQLCipher format."""
        parent = os.path.dirname(os.path.abspath(self.db_path))
        # Flush any uncommitted plaintext WAL frames before reading
        src_ev_cnt = 0
        src_cp_cnt = 0
        src_tables: set[str] = set()
        sconn = sqlite3.connect(self.db_path, timeout=10.0)
        try:
            try:
                sconn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            except Exception:
                pass
            src_tables = {
                str(r[0]) for r in sconn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            if "events" in src_tables:
                src_ev_cnt = int(sconn.execute("SELECT count(*) FROM events").fetchone()[0])
            if "audit_checkpoints" in src_tables:
                src_cp_cnt = int(sconn.execute("SELECT count(*) FROM audit_checkpoints").fetchone()[0])
        finally:
            sconn.close()

        tmp_dir = tempfile.mkdtemp(prefix=".spc_sqlcipher_mig_", dir=parent)
        os.chmod(tmp_dir, 0o700)
        tmp_enc = os.path.join(tmp_dir, "events.encrypted.db")
        esc_enc = tmp_enc.replace("'", "''")
        try:
            exported_via_c = False
            try:
                raw_lib = ctypes.CDLL(sqlcipher_lib)
                mig_sc = SQLCipherConnection.__new__(SQLCipherConnection)
                mig_sc._lib = raw_lib
                mig_sc._setup_prototypes()
                mig_sc._db = ctypes.c_void_p()
                flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX
                rc = raw_lib.sqlite3_open_v2(self.db_path.encode("utf-8"), ctypes.byref(mig_sc._db), flags, None)
                if rc != SQLITE_OK or not mig_sc._db:
                    raise RuntimeError(f"sqlite3_open_v2 failed ({rc})")
                try:
                    raw_lib.sqlite3_busy_timeout(mig_sc._db, 10000)
                    mig_sc.exec_script("PRAGMA key = '';")
                    mig_sc.exec_script(f"ATTACH DATABASE '{esc_enc}' AS encrypted KEY \"x'{key_hex}'\";")
                    mig_sc.exec_script(
                        "PRAGMA encrypted.cipher_page_size = 4096;\n"
                        "PRAGMA encrypted.cipher_hmac_algorithm = HMAC_SHA512;\n"
                        "PRAGMA encrypted.cipher_kdf_algorithm = PBKDF2_HMAC_SHA512;\n"
                        "SELECT sqlcipher_export('encrypted');\n"
                        "DETACH DATABASE encrypted;\n"
                    )
                    exported_via_c = True
                finally:
                    mig_sc.close()
            except Exception:
                if os.path.exists(tmp_enc):
                    os.unlink(tmp_enc)
                exported_via_c = False

            if not exported_via_c:
                # Fallback streaming batch migration if distro libsqlcipher disables sqlcipher_export
                dst_sc = SQLCipherConnection(sqlcipher_lib, tmp_enc, key_hex, enable_wal=False)
                src_c = sqlite3.connect(self.db_path, timeout=10.0)
                try:
                    dst_sc.exec_script(SCHEMA_SQL)
                    for tbl in ("events", "audit_checkpoints", "temp_rules", "hardening_snapshots"):
                        if tbl not in src_tables:
                            continue
                        cur = src_c.execute(f"SELECT * FROM {tbl} ORDER BY id ASC")
                        cols = [d[0] for d in cur.description]
                        ph = ",".join(["?"] * len(cols))
                        ins_sql = f"INSERT INTO {tbl} ({','.join(cols)}) VALUES ({ph})"
                        while True:
                            batch = cur.fetchmany(1500)
                            if not batch:
                                break
                            dst_sc.exec_script("BEGIN IMMEDIATE;")
                            try:
                                for row in batch:
                                    dst_sc.execute(ins_sql, tuple(row))
                                dst_sc.exec_script("COMMIT;")
                            except Exception:
                                try:
                                    dst_sc.exec_script("ROLLBACK;")
                                except Exception:
                                    pass
                                raise
                finally:
                    src_c.close()
                    dst_sc.close()

            # Verify newly encrypted DB opens cleanly and row counts match 100% before atomic swap
            ver_sc = SQLCipherConnection(sqlcipher_lib, tmp_enc, key_hex, enable_wal=False)
            try:
                ver_tables = {
                    str(r["name"]) for r in ver_sc.query("SELECT name FROM sqlite_master WHERE type='table'")
                }
                if "events" in src_tables:
                    got_ev = int(ver_sc.query("SELECT count(*) AS c FROM events")[0]["c"]) if "events" in ver_tables else -1
                    if got_ev != src_ev_cnt:
                        raise RuntimeError(f"Migration event count mismatch ({got_ev} != {src_ev_cnt})")
                if "audit_checkpoints" in src_tables:
                    got_cp = int(ver_sc.query("SELECT count(*) AS c FROM audit_checkpoints")[0]["c"]) if "audit_checkpoints" in ver_tables else -1
                    if got_cp != src_cp_cnt:
                        raise RuntimeError(f"Migration checkpoint count mismatch ({got_cp} != {src_cp_cnt})")
            finally:
                ver_sc.close()

            for sidecar in (tmp_enc + "-wal", tmp_enc + "-shm", self.db_path + "-wal", self.db_path + "-shm"):
                if os.path.exists(sidecar):
                    try:
                        os.unlink(sidecar)
                    except OSError:
                        pass
            os.replace(tmp_enc, self.db_path)
            self._apply_db_permissions()
            return src_ev_cnt
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    def _migrate_legacy_sqlcipher_profile(self, sqlcipher_lib: str, key_hex: str, legacy_pragmas: str) -> int:
        """Upgrade a SQLCipher 3 / non-canonical encrypted DB into canonical 4K HMAC-SHA512 format."""
        parent = os.path.dirname(os.path.abspath(self.db_path))
        tmp_dir = tempfile.mkdtemp(prefix=".spc_sqlcipher_upg_", dir=parent)
        os.chmod(tmp_dir, 0o700)
        tmp_enc = os.path.join(tmp_dir, "events.canonical.db")
        esc_enc = tmp_enc.replace("'", "''")
        try:
            src_sc = SQLCipherConnection(sqlcipher_lib, self.db_path, key_hex, cipher_pragmas=legacy_pragmas, enable_wal=False)
            try:
                tables = {str(r["name"]) for r in src_sc.query("SELECT name FROM sqlite_master WHERE type='table'")}
                ev_cnt = int(src_sc.query("SELECT count(*) AS c FROM events")[0]["c"]) if "events" in tables else 0
                src_sc.exec_script(f"ATTACH DATABASE '{esc_enc}' AS encrypted KEY \"x'{key_hex}'\";")
                src_sc.exec_script(
                    "PRAGMA encrypted.cipher_page_size = 4096;\n"
                    "PRAGMA encrypted.cipher_hmac_algorithm = HMAC_SHA512;\n"
                    "PRAGMA encrypted.cipher_kdf_algorithm = PBKDF2_HMAC_SHA512;\n"
                    "SELECT sqlcipher_export('encrypted');\n"
                    "DETACH DATABASE encrypted;\n"
                )
            finally:
                src_sc.close()

            ver_sc = SQLCipherConnection(sqlcipher_lib, tmp_enc, key_hex, enable_wal=False)
            try:
                if ev_cnt > 0:
                    got = int(ver_sc.query("SELECT count(*) AS c FROM events")[0]["c"])
                    if got != ev_cnt:
                        raise RuntimeError(f"Canonical SQLCipher upgrade row mismatch ({got} != {ev_cnt})")
            finally:
                ver_sc.close()

            for sidecar in (tmp_enc + "-wal", tmp_enc + "-shm", self.db_path + "-wal", self.db_path + "-shm"):
                if os.path.exists(sidecar):
                    try:
                        os.unlink(sidecar)
                    except OSError:
                        pass
            os.replace(tmp_enc, self.db_path)
            self._apply_db_permissions()
            return ev_cnt
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    def _try_alternate_dek_recovery(self, sqlcipher_lib: str) -> Optional[SQLCipherConnection]:
        """Check .bak / .prev / .pending DEK envelopes in case power loss interrupted a prior rekey."""
        for suffix in (".bak", ".prev", ".pending"):
            cand_path = self.vault.dek_envelope_path + suffix
            if not os.path.isfile(cand_path):
                continue
            try:
                with open(cand_path, "r", encoding="utf-8") as fh:
                    cand_env = json.load(fh)
                cand_dek = self.vault.unwrap_secret(cand_env, expected_purpose="SecurePC-DB-DEK-v2", verify_signature=False)
                if len(cand_dek) != 32:
                    continue
                conn = SQLCipherConnection(sqlcipher_lib, self.db_path, cand_dek.hex())
                # Candidate DEK unlocked events.db! Promote & re-sign into canonical primary + .bak
                rewrapped = self.vault.wrap_secret(cand_dek, purpose="SecurePC-DB-DEK-v2")
                _write_json_with_backup(self.vault.dek_envelope_path, rewrapped, mode=0o600)
                for cleanup_sfx in (".prev", ".pending"):
                    cp_p = self.vault.dek_envelope_path + cleanup_sfx
                    if os.path.exists(cp_p):
                        try:
                            os.unlink(cp_p)
                        except OSError:
                            pass
                self._record_heal(
                    "recovered_db_dek_from_shadow",
                    f"Recovered matching SQLCipher DEK from {os.path.basename(cand_path)} and restored primary envelope",
                )
                return conn
            except Exception:
                continue
        return None

    def _open(self) -> None:
        self.vault.ensure_initialized()
        dek = self.vault.get_db_dek()
        parent_dir = os.path.dirname(os.path.abspath(self.db_path))
        os.makedirs(parent_dir, mode=0o750, exist_ok=True)
        sqlcipher_lib = _find_sqlcipher_library()

        if sqlcipher_lib:
            # Stage 1: Automatic lossless encryption migration if existing DB is plaintext SQLite3
            if self._is_plaintext_sqlite_file(self.db_path):
                try:
                    migrated_cnt = self._migrate_plaintext_to_sqlcipher(sqlcipher_lib, dek.hex())
                    self._record_heal(
                        "migrated_plaintext_sqlite_to_sqlcipher",
                        f"Losslessly encrypted plaintext SQLite forensic DB to SQLCipher ({migrated_cnt} events preserved)",
                    )
                except Exception as mig_exc:
                    qpath = self._quarantine_db_file(self.db_path, "corrupt_plaintext")
                    for sc_ext in ("-wal", "-shm"):
                        if os.path.isfile(self.db_path + sc_ext):
                            self._quarantine_db_file(self.db_path + sc_ext, f"corrupt_plaintext{sc_ext}")
                    self._record_heal(
                        "quarantined_unmigratable_plaintext_db",
                        f"Plaintext DB migration failed ({mig_exc}); quarantined to {qpath} and initialized fresh SQLCipher DB",
                    )

            # Stage 2: Open with canonical SQLCipher 4K + HMAC-SHA512, with multi-stage self-healing fallbacks
            try:
                self._conn = SQLCipherConnection(sqlcipher_lib, self.db_path, dek.hex())
            except Exception as open_exc:
                recovered_conn: Optional[SQLCipherConnection] = None

                # 2a. Check alternate DEK shadow/transaction files (.bak, .prev, .pending)
                if os.path.isfile(self.db_path):
                    recovered_conn = self._try_alternate_dek_recovery(sqlcipher_lib)

                # 2b. Probe legacy SQLCipher v3/v4 page-size & KDF profiles across Linux distro upgrades
                if recovered_conn is None and os.path.isfile(self.db_path):
                    for prof_name, prof_pragmas in LEGACY_CIPHER_PROFILES:
                        try:
                            probe_c = SQLCipherConnection(
                                sqlcipher_lib, self.db_path, dek.hex(), cipher_pragmas=prof_pragmas, enable_wal=False
                            )
                            probe_c.close()
                            upg_cnt = self._migrate_legacy_sqlcipher_profile(sqlcipher_lib, dek.hex(), prof_pragmas)
                            recovered_conn = SQLCipherConnection(sqlcipher_lib, self.db_path, dek.hex())
                            self._record_heal(
                                "upgraded_legacy_sqlcipher_profile",
                                f"Upgraded {prof_name} database to canonical 4K HMAC-SHA512 SQLCipher ({upg_cnt} events preserved)",
                            )
                            break
                        except Exception:
                            continue

                # 2c. Corrupt -wal / -shm sidecar recovery after unclean shutdown
                if recovered_conn is None and any(os.path.isfile(self.db_path + s) for s in ("-wal", "-shm")):
                    for s in ("-wal", "-shm"):
                        if os.path.isfile(self.db_path + s):
                            self._quarantine_db_file(self.db_path + s, f"corrupt_sidecar{s}")
                    try:
                        cand_c = SQLCipherConnection(sqlcipher_lib, self.db_path, dek.hex())
                        qc = cand_c.query("PRAGMA quick_check")
                        if qc and str(list(qc[0].values())[0]).lower() == "ok":
                            recovered_conn = cand_c
                            self._record_heal(
                                "quarantined_corrupt_wal_sidecar",
                                "Quarantined corrupted WAL/SHM journal sidecars and verified SQLCipher integrity",
                            )
                        else:
                            cand_c.close()
                    except Exception:
                        recovered_conn = None

                # 2d. Irrecoverably corrupt or orphaned-key DB -> quarantine preserving forensic artifact & re-init
                if recovered_conn is None:
                    qpath = self._quarantine_db_file(self.db_path, "unreadable_or_key_mismatch")
                    for s in ("-wal", "-shm"):
                        if os.path.isfile(self.db_path + s):
                            self._quarantine_db_file(self.db_path + s, f"unreadable{s}")
                    recovered_conn = SQLCipherConnection(sqlcipher_lib, self.db_path, dek.hex())
                    self._record_heal(
                        "quarantined_corrupt_sqlcipher_db",
                        f"Quarantined unreadable DB ({open_exc}) to {qpath} and initialized fresh encrypted SQLCipher DB",
                    )

                self._conn = recovered_conn
            self.backend = "sqlcipher-aes256-hmac-sha512"
        else:
            # Fallback mode when libsqlcipher is absent on minimal Linux systems:
            # if events.db is encrypted (from a prior libsqlcipher run) or corrupt, park/quarantine safely first
            need_park = False
            park_tag = "corrupt_sqlite"
            if os.path.isfile(self.db_path) and os.path.getsize(self.db_path) > 0:
                if not self._is_plaintext_sqlite_file(self.db_path):
                    need_park = True
                    park_tag = "encrypted_sqlcipher_parked"
            if need_park:
                qpath = self._quarantine_db_file(self.db_path, park_tag)
                for s in ("-wal", "-shm"):
                    if os.path.isfile(self.db_path + s):
                        self._quarantine_db_file(self.db_path + s, f"{park_tag}{s}")
                self._record_heal(
                    "parked_encrypted_db_without_sqlcipher",
                    f"libsqlcipher not installed; parked encrypted DB at {qpath} and initialized PQC-chained SQLite fallback",
                )
            try:
                self._conn = FallbackSQLiteConnection(self.db_path)
                self._conn.query("SELECT count(*) FROM sqlite_master")
            except Exception as fb_exc:
                qpath = self._quarantine_db_file(self.db_path, "corrupt_sqlite")
                for s in ("-wal", "-shm"):
                    if os.path.isfile(self.db_path + s):
                        self._quarantine_db_file(self.db_path + s, f"corrupt_sqlite{s}")
                self._conn = FallbackSQLiteConnection(self.db_path)
                self._record_heal(
                    "quarantined_corrupt_fallback_db",
                    f"Quarantined corrupted SQLite DB ({fb_exc}) to {qpath} and initialized fresh DB",
                )
            self.backend = "sqlite3-fallback-mldsa-chained"

        self._apply_db_permissions()
        self._conn.exec_script(SCHEMA_SQL)
        self._ensure_retention_floor_meta()

    def _write_retention_floor_meta(self, floor_id: int) -> None:
        payload = {"purpose": "SecurePC-Retention-Floor-v1", "floor_id": max(1, int(floor_id))}
        doc = {"payload": payload, "signature": self.vault.sign_json_object(payload)}
        self._conn.execute(
            "INSERT OR REPLACE INTO db_meta (key, val) VALUES ('retention_floor', ?)",
            (json.dumps(doc, separators=(",", ":")),),
        )

    def _ensure_retention_floor_meta(self) -> None:
        """Seed PQC-signed retention_floor once on first v3.0.3 open (grandfathering existing retention-pruned DBs)."""
        try:
            existing = self._conn.query("SELECT val FROM db_meta WHERE key = 'retention_floor'")
            if existing:
                return
            min_q = self._conn.query("SELECT MIN(id) AS min_id FROM events")
            cur_min = int(min_q[0]["min_id"]) if (min_q and min_q[0].get("min_id") is not None) else 1
            self._write_retention_floor_meta(max(1, cur_min))
        except Exception:
            pass

    def _read_verified_retention_floor(self) -> tuple[bool, int, str]:
        """Return (ok, floor_id, error_msg) for the PQC-signed retention_floor metadata anchor."""
        try:
            rows = self._conn.query("SELECT val FROM db_meta WHERE key = 'retention_floor'")
            if not rows:
                return True, 1, ""
            doc = json.loads(str(rows[0]["val"]))
            payload = doc.get("payload")
            sig = str(doc.get("signature") or "")
            if not isinstance(payload, dict) or payload.get("purpose") != "SecurePC-Retention-Floor-v1":
                return False, 1, "Invalid db_meta retention_floor payload"
            if not self.vault.verify_json_object(payload, sig):
                return False, 1, "Invalid PQC signature on db_meta retention_floor"
            return True, max(1, int(payload.get("floor_id", 1))), ""
        except Exception as exc:
            return False, 1, f"Corrupt db_meta retention_floor ({exc})"

    def _bump_summary_cache_for_records(self, recs: list[dict[str, Any]], added_checkpoints: int = 0) -> None:
        if self._summary_cache is None:
            return
        ts_cached, cur = self._summary_cache
        upd = dict(cur)
        for r in recs:
            upd["total_events"] = int(upd.get("total_events", 0)) + 1
            if r["scope"] == "LAN":
                upd["lan_events"] = int(upd.get("lan_events", 0)) + 1
            elif r["scope"] == "PUBLIC":
                upd["public_events"] = int(upd.get("public_events", 0)) + 1
            if r["verdict"] == "BLOCKED":
                if r["direction"] == "INBOUND":
                    upd["blocked_inbound"] = int(upd.get("blocked_inbound", 0)) + 1
                else:
                    upd["blocked_outbound"] = int(upd.get("blocked_outbound", 0)) + 1
            elif r["verdict"] == "FLAGGED":
                upd["flagged_non_us"] = int(upd.get("flagged_non_us", 0)) + 1
        if added_checkpoints:
            upd["checkpoints"] = int(upd.get("checkpoints", 0)) + int(added_checkpoints)
        self._summary_cache = (ts_cached, upd)

    def close(self) -> None:
        self._closing = True
        with self._maint_lock:
            with self._lock:
                try:
                    self.seal_checkpoint(force=False)
                except Exception:
                    pass
                if self._conn is not None:
                    self._conn.close()
                    self._conn = None

    @staticmethod
    def _normalize_event_record(ev: dict[str, Any]) -> dict[str, Any]:
        rec = {
            "ts_epoch": float(ev.get("ts_epoch") or time.time()),
            "ts_iso": str(ev.get("ts_iso") or datetime.datetime.now().astimezone().isoformat()),
            "direction": str(ev.get("direction") or "OUTBOUND"),
            "scope": str(ev.get("scope") or "PUBLIC"),
            "verdict": str(ev.get("verdict") or "ALLOWED"),
            "category": str(ev.get("category") or ""),
            "country_cc": str(ev.get("country_cc") or "LAN"),
            "country_label": str(ev.get("country_label") or "LAN (Local)"),
            "proto": str(ev.get("proto") or "TCP"),
            "src_ip": str(ev.get("src_ip") or "0.0.0.0"),
            "src_port": int(ev["src_port"]) if str(ev.get("src_port", "0")).isdigit() else 0,
            "dst_ip": str(ev.get("dst_ip") or "0.0.0.0"),
            "dst_port": int(ev["dst_port"]) if str(ev.get("dst_port", "0")).isdigit() else 0,
            "iface": str(ev.get("iface") or ""),
            "domain": str(ev.get("domain") or ""),
            "cert_summary": str(ev.get("cert_summary") or ""),
            "pid": int(ev.get("pid") or 0),
            "ppid": int(ev.get("ppid") or 0),
            "uid": int(ev.get("uid") if ev.get("uid") is not None else -1),
            "user": str(ev.get("user") or "unknown"),
            "service": str(ev.get("service") or "kernel.net"),
            "software": str(ev.get("software") or "unknown"),
            "binary": str(ev.get("binary") or "unknown"),
            "sha256": str(ev.get("sha256") or ""),
            "container_name": str(ev.get("container_name") or ""),
            "cmdline": str(ev.get("cmdline") or "")[:320],
            "note": str(ev.get("note") or "")[:240],
        }
        for _k, _v in list(rec.items()):
            if isinstance(_v, str) and "\x00" in _v:
                rec[_k] = _v.replace("\x00", "")
        rec["row_hash"] = _compute_row_hash(rec)
        return rec

    _INSERT_EVENT_SQL = (
        "INSERT INTO events ("
        "ts_epoch, ts_iso, direction, scope, verdict, category, "
        "country_cc, country_label, proto, src_ip, src_port, dst_ip, dst_port, "
        "iface, domain, cert_summary, pid, ppid, uid, user, service, software, "
        "binary, sha256, container_name, cmdline, note, row_hash"
        ") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
    )

    def insert_event(self, ev: dict[str, Any]) -> int:
        """Insert a normalized event row and periodically seal a signed ML-DSA-87 checkpoint."""
        rec = self._normalize_event_record(ev)
        with self._lock:
            row_id = self._conn.execute(
                self._INSERT_EVENT_SQL,
                (
                    rec["ts_epoch"], rec["ts_iso"], rec["direction"], rec["scope"], rec["verdict"],
                    rec["category"], rec["country_cc"], rec["country_label"], rec["proto"],
                    rec["src_ip"], rec["src_port"], rec["dst_ip"], rec["dst_port"], rec["iface"],
                    rec["domain"], rec["cert_summary"], rec["pid"], rec["ppid"], rec["uid"],
                    rec["user"], rec["service"], rec["software"], rec["binary"], rec["sha256"],
                    rec["container_name"], rec["cmdline"], rec["note"], rec["row_hash"],
                ),
            )
            self._pending_since_cp += 1
            self._bump_summary_cache_for_records([rec])
            now = time.time()
            if self._pending_since_cp >= self.checkpoint_batch_size or (now - self._last_cp_time >= 60.0):
                self.seal_checkpoint(force=False)
            if now - self._last_prune_time >= 3600.0:
                self._prune_old_events()
                self._last_prune_time = now
            return row_id

    def insert_events_batch(self, events: list[dict[str, Any]]) -> list[int]:
        """Batch-insert multiple event rows inside one atomic SQLCipher WAL transaction."""
        if not events:
            return []
        if len(events) == 1:
            rid = self.insert_event(events[0])
            events[0]["id"] = rid
            return [rid]

        prepared = [self._normalize_event_record(ev) for ev in events]
        row_ids: list[int] = []
        with self._lock:
            self._conn.exec_script("BEGIN IMMEDIATE;")
            try:
                for rec in prepared:
                    rid = self._conn.execute(
                        self._INSERT_EVENT_SQL,
                        (
                            rec["ts_epoch"], rec["ts_iso"], rec["direction"], rec["scope"], rec["verdict"],
                            rec["category"], rec["country_cc"], rec["country_label"], rec["proto"],
                            rec["src_ip"], rec["src_port"], rec["dst_ip"], rec["dst_port"], rec["iface"],
                            rec["domain"], rec["cert_summary"], rec["pid"], rec["ppid"], rec["uid"],
                            rec["user"], rec["service"], rec["software"], rec["binary"], rec["sha256"],
                            rec["container_name"], rec["cmdline"], rec["note"], rec["row_hash"],
                        ),
                        commit=False,
                    )
                    row_ids.append(rid)
                self._conn.exec_script("COMMIT;")
            except Exception:
                try:
                    self._conn.exec_script("ROLLBACK;")
                except Exception:
                    pass
                raise

            for ev_orig, rid in zip(events, row_ids):
                ev_orig["id"] = rid
            self._pending_since_cp += len(row_ids)
            self._bump_summary_cache_for_records(prepared)
            now = time.time()
            if self._pending_since_cp >= self.checkpoint_batch_size or (now - self._last_cp_time >= 60.0):
                self.seal_checkpoint(force=False)
            if now - self._last_prune_time >= 3600.0:
                self._prune_old_events()
                self._last_prune_time = now
            return row_ids

    def seal_checkpoint(self, force: bool = True) -> Optional[dict[str, Any]]:
        """Hash unsealed events into SHA-512 batch digest(s) chained and signed with ML-DSA-87."""
        with self._lock:
            if not self._conn:
                return None
            last_cp = self._conn.query(
                "SELECT id, last_event_id, chain_hash FROM audit_checkpoints ORDER BY id DESC LIMIT 1"
            )
            after_id = int(last_cp[0]["last_event_id"]) if last_cp else 0
            prev_hash = str(last_cp[0]["chain_hash"]) if last_cp else ("0" * 128)
            last_signed: Optional[dict[str, Any]] = None
            sig_alg = self.vault.get_status()["sig_algorithm"]
            added_cps = 0

            while True:
                rows = self._conn.query(
                    "SELECT id, row_hash FROM events WHERE id > ? ORDER BY id ASC LIMIT 5000",
                    (after_id,),
                )
                if not rows:
                    break

                first_id = int(rows[0]["id"])
                last_id = int(rows[-1]["id"])
                count = len(rows)
                h = hashlib.sha512()
                for r in rows:
                    h.update(f"{r['id']}:{r['row_hash']}\n".encode("ascii"))
                batch_merkle = h.hexdigest()

                ts_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
                cp_body = {
                    "ts_iso": ts_iso,
                    "first_event_id": first_id,
                    "last_event_id": last_id,
                    "event_count": count,
                    "batch_merkle_sha512": batch_merkle,
                    "prev_chain_hash": prev_hash,
                }
                chain_hash = sha512_hex(_canonical_json(cp_body))
                signed_obj = dict(cp_body)
                signed_obj["chain_hash"] = chain_hash
                sig_b64 = self.vault.sign_json_object(signed_obj)

                cp_id = self._conn.execute(
                    """
                    INSERT INTO audit_checkpoints (
                        ts_iso, first_event_id, last_event_id, event_count,
                        batch_merkle_sha512, prev_chain_hash, chain_hash, sig_algorithm, signature
                    ) VALUES (?,?,?,?,?,?,?,?,?)
                    """,
                    (ts_iso, first_id, last_id, count, batch_merkle, prev_hash, chain_hash, sig_alg, sig_b64),
                )
                after_id = last_id
                prev_hash = chain_hash
                added_cps += 1
                signed_obj["id"] = cp_id
                signed_obj["sig_algorithm"] = sig_alg
                last_signed = signed_obj
                if not force or count < 5000:
                    break

            if added_cps:
                self._bump_summary_cache_for_records([], added_checkpoints=added_cps)
            self._pending_since_cp = 0
            self._last_cp_time = time.time()
            return last_signed

    _VERIFY_EVENTS_RANGE_SQL = (
        "SELECT id, ts_iso, direction, scope, verdict, category, country_cc, proto, "
        "src_ip, src_port, dst_ip, dst_port, domain, pid, binary, sha256, row_hash "
        "FROM events WHERE id >= ? AND id <= ? ORDER BY id ASC"
    )

    def _verify_checkpoint_slice(
        self,
        cps_slice: list[dict[str, Any]],
        prev_expected: str,
        min_retained_id: Optional[int],
        retention_floor_id: int,
    ) -> tuple[list[str], int, int, str]:
        """
        Verify a contiguous list of checkpoints in streaming chunks of 25 checkpoints (~2,500 rows)
        without holding self._lock so live IPC status/queries and NFQUEUE inserts never block.
        """
        errors: list[str] = []
        events_verified = 0
        cps_verified = 0
        CHUNK_CPS = 25

        for start_idx in range(0, len(cps_slice), CHUNK_CPS):
            if self._closing or self._conn is None:
                errors.append("Verification aborted: database closing")
                break
            chunk_cps = cps_slice[start_idx : start_idx + CHUNK_CPS]
            range_first_id = int(chunk_cps[0]["first_event_id"])
            range_last_id = int(chunk_cps[-1]["last_event_id"])
            chunk_rows = (
                self._conn.query(self._VERIFY_EVENTS_RANGE_SQL, (range_first_id, range_last_id))
                if min_retained_id is not None and range_last_id >= min_retained_id
                else []
            )
            row_idx = 0
            n_chunk_rows = len(chunk_rows)

            for cp in chunk_cps:
                if self._closing:
                    errors.append("Verification aborted: database closing")
                    break
                if cp["prev_chain_hash"] != prev_expected:
                    errors.append(f"Checkpoint #{cp['id']}: broken prev_chain_hash link")
                    break
                first_id_cp = int(cp["first_event_id"])
                last_id_cp = int(cp["last_event_id"])
                exp_cnt_cp = int(cp["event_count"])
                cp_body = {
                    "ts_iso": cp["ts_iso"],
                    "first_event_id": first_id_cp,
                    "last_event_id": last_id_cp,
                    "event_count": exp_cnt_cp,
                    "batch_merkle_sha512": cp["batch_merkle_sha512"],
                    "prev_chain_hash": cp["prev_chain_hash"],
                }
                expected_chain = sha512_hex(_canonical_json(cp_body))
                if expected_chain != cp["chain_hash"]:
                    errors.append(f"Checkpoint #{cp['id']}: chain_hash mismatch")
                    break
                signed_obj = dict(cp_body)
                signed_obj["chain_hash"] = cp["chain_hash"]
                if not self.vault.verify_json_object(signed_obj, cp["signature"]):
                    errors.append(f"Checkpoint #{cp['id']}: invalid {cp['sig_algorithm']} signature")
                    break

                if last_id_cp < retention_floor_id and (min_retained_id is None or last_id_cp < min_retained_id):
                    # Fully expired & monotonically pruned historical checkpoint: signature + chain link verified above
                    prev_expected = cp["chain_hash"]
                    cps_verified += 1
                    continue

                if min_retained_id is None:
                    errors.append(f"Checkpoint #{cp['id']}: all event rows missing/deleted ({exp_cnt_cp} expected)")
                    break

                # Detect any uncheckpointed row injected before first_id_cp
                if row_idx < n_chunk_rows and int(chunk_rows[row_idx]["id"]) < first_id_cp:
                    errors.append(
                        f"Checkpoint #{cp['id']}: uncheckpointed event #{chunk_rows[row_idx]['id']} injected outside checkpoint bounds"
                    )
                    break

                ev_start = row_idx
                while row_idx < n_chunk_rows and int(chunk_rows[row_idx]["id"]) <= last_id_cp:
                    row_idx += 1
                ev_rows = chunk_rows[ev_start:row_idx]

                if first_id_cp >= min_retained_id:
                    if len(ev_rows) != exp_cnt_cp:
                        errors.append(
                            f"Checkpoint #{cp['id']}: unauthorized event deletion detected ({len(ev_rows)}/{exp_cnt_cp} rows present)"
                        )
                        break
                    h = hashlib.sha512()
                    for r in ev_rows:
                        recomputed = _compute_row_hash(r)
                        if recomputed != r["row_hash"]:
                            errors.append(f"Event #{r['id']}: row content tampered (SHA-512 mismatch)")
                            break
                        h.update(f"{r['id']}:{r['row_hash']}\n".encode("ascii"))
                    if errors:
                        break
                    if h.hexdigest() != cp["batch_merkle_sha512"]:
                        errors.append(f"Checkpoint #{cp['id']}: batch Merkle SHA-512 mismatch")
                        break
                    events_verified += len(ev_rows)
                elif ev_rows:
                    # Single checkpoint straddling the authorized monotonic retention floor
                    for r in ev_rows:
                        if _compute_row_hash(r) != r["row_hash"]:
                            errors.append(f"Event #{r['id']}: row content tampered (SHA-512 mismatch)")
                            break
                    if errors:
                        break
                    events_verified += len(ev_rows)

                prev_expected = cp["chain_hash"]
                cps_verified += 1

            if errors:
                break

        return errors, events_verified, cps_verified, prev_expected

    def verify_chain(self, incremental: bool = False) -> dict[str, Any]:
        """
        Cryptographically verify the SHA-512 hash chain, event hashes, and ML-DSA-87 signatures.
        - Default `incremental=False` (used by `securepc doctor`, `db-verify`, `db_verify` IPC, and tests):
          performs a 100% cold verification of all checkpoints and retained rows in streaming 25-checkpoint
          batches (~2.5s on 500k rows) without holding `self._lock` or scanning `COUNT(*)` per checkpoint.
        - `incremental=True` (used by the 5-minute background System Twin heartbeat): verifies newly sealed
          checkpoints & anchor continuity in O(new_events) (<5 ms) once a cold baseline sweep has passed,
          performing a full cold re-sweep every 6 hours.
        """
        with self._maint_lock:
            with self._lock:
                if self._closing or not self._conn:
                    vstat = self.vault.get_status()
                    return {
                        "valid": False,
                        "errors": ["Database is closed"],
                        "checkpoints_verified": 0,
                        "events_verified": 0,
                        "db_backend": self.backend,
                        "kem_algorithm": vstat["kem_algorithm"],
                        "sig_algorithm": vstat["sig_algorithm"],
                        "hash_algorithm": vstat["hash_algorithm"],
                        "signing_key_fingerprint": vstat["signing_key_fingerprint"],
                        "verified_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    }
                self.seal_checkpoint(force=True)
                cps = self._conn.query("SELECT * FROM audit_checkpoints ORDER BY id ASC")
                bounds_q = self._conn.query("SELECT MIN(id) AS min_id, MAX(id) AS max_id FROM events")
                min_retained_id = (
                    int(bounds_q[0]["min_id"])
                    if (bounds_q and bounds_q[0].get("min_id") is not None)
                    else None
                )
                ok_floor, retention_floor_id, floor_err = self._read_verified_retention_floor()

            errors: list[str] = []
            if not ok_floor:
                errors.append(floor_err)
            elif min_retained_id is not None and min_retained_id > retention_floor_id:
                errors.append(
                    f"Unauthorized head event deletion detected (MIN(id)={min_retained_id} > authorized retention_floor={retention_floor_id})"
                )

            now_mono = time.monotonic()
            wm = self._verified_watermark
            if (
                not errors
                and incremental
                and wm is not None
                and (now_mono - float(wm.get("verified_mono", 0.0))) < 21600.0
                and len(cps) >= int(wm["cp_count"])
                and int(wm["cp_count"]) > 0
                and min_retained_id == wm.get("min_retained_id")
                and int(cps[int(wm["cp_count"]) - 1]["id"]) == int(wm["last_cp_id"])
                and cps[int(wm["cp_count"]) - 1]["chain_hash"] == wm["last_chain_hash"]
            ):
                base_idx = int(wm["cp_count"]) - 1
                anchor_prev = cps[base_idx]["prev_chain_hash"]
                tail_cps = cps[base_idx:]
                t_errs, t_events, t_cps_ok, final_chain_hash = self._verify_checkpoint_slice(
                    tail_cps, anchor_prev, min_retained_id, retention_floor_id
                )
                if not t_errs:
                    anchor_ev_cnt = int(wm.get("anchor_events_verified", 0))
                    tot_events = int(wm["events_verified"]) - anchor_ev_cnt + t_events
                    last_tail_ev = t_events if len(tail_cps) == 1 else int(tail_cps[-1]["event_count"])
                    self._verified_watermark = {
                        "cp_count": len(cps),
                        "last_cp_id": int(cps[-1]["id"]),
                        "last_chain_hash": final_chain_hash,
                        "min_retained_id": min_retained_id,
                        "events_verified": tot_events,
                        "anchor_events_verified": last_tail_ev,
                        "verified_mono": float(wm["verified_mono"]),
                    }
                    vstat = self.vault.get_status()
                    return {
                        "valid": True,
                        "errors": [],
                        "checkpoints_verified": len(cps),
                        "events_verified": tot_events,
                        "incremental": True,
                        "db_backend": self.backend,
                        "kem_algorithm": vstat["kem_algorithm"],
                        "sig_algorithm": vstat["sig_algorithm"],
                        "hash_algorithm": vstat["hash_algorithm"],
                        "signing_key_fingerprint": vstat["signing_key_fingerprint"],
                        "verified_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    }
                # Fall through to full cold sweep if incremental check detected any anomaly
                self._verified_watermark = None

            total_events_verified = 0
            cps_verified = 0
            final_hash = "0" * 128
            if not errors and cps:
                c_errs, total_events_verified, cps_verified, final_hash = self._verify_checkpoint_slice(
                    cps, "0" * 128, min_retained_id, retention_floor_id
                )
                errors.extend(c_errs)

            if not errors:
                if cps:
                    self._verified_watermark = {
                        "cp_count": len(cps),
                        "last_cp_id": int(cps[-1]["id"]),
                        "last_chain_hash": final_hash,
                        "min_retained_id": min_retained_id,
                        "events_verified": total_events_verified,
                        "anchor_events_verified": int(cps[-1]["event_count"]) if (min_retained_id is not None and int(cps[-1]["first_event_id"]) >= min_retained_id) else 0,
                        "verified_mono": now_mono,
                    }
            else:
                self._verified_watermark = None

            vstat = self.vault.get_status()
            return {
                "valid": len(errors) == 0,
                "errors": errors,
                "checkpoints_verified": len(cps) if not errors else cps_verified,
                "events_verified": total_events_verified,
                "db_backend": self.backend,
                "kem_algorithm": vstat["kem_algorithm"],
                "sig_algorithm": vstat["sig_algorithm"],
                "hash_algorithm": vstat["hash_algorithm"],
                "signing_key_fingerprint": vstat["signing_key_fingerprint"],
                "verified_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            }

    def repair_audit_chain(self) -> dict[str, Any]:
        """
        Explicit administrator self-healing for a broken/unverifiable audit chain
        (e.g., after signing key rotation or legacy pre-v2.4.1 embedded-NUL row drift).
        Streams in bounded 2,500-row batches so 500k+ row DBs use <15 MB RAM instead of >400 MB.
        Preserves a forensic pre-heal snapshot in quarantine before re-anchoring checkpoints.
        """
        with self._maint_lock:
            pre = self.verify_chain(incremental=False)
            if pre.get("valid"):
                return {"repaired": False, "backup_path": "", "verification": pre}

            parent = os.path.dirname(os.path.abspath(self.db_path))
            qdir = os.path.join(parent, "quarantine")
            os.makedirs(qdir, mode=0o700, exist_ok=True)
            ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            backup_path = os.path.join(qdir, f"{os.path.basename(self.db_path)}.{ts}.pre-chain-heal")
            try:
                if os.path.isfile(self.db_path):
                    shutil.copy2(self.db_path, backup_path)
                    os.chmod(backup_path, 0o600)
            except OSError:
                backup_path = ""

            fixed_rows = 0
            total_rows = 0
            first_seen_id: Optional[int] = None
            bsize = max(10, self.checkpoint_batch_size)
            sig_alg = self.vault.get_status()["sig_algorithm"]
            prev_hash = "0" * 128
            pending_cp_items: list[tuple[int, str]] = []

            def _flush_cp_chunk(items: list[tuple[int, str]], p_hash: str) -> str:
                f_id = items[0][0]
                l_id = items[-1][0]
                h = hashlib.sha512()
                for rid_i, rh_i in items:
                    h.update(f"{rid_i}:{rh_i}\n".encode("ascii"))
                batch_merkle = h.hexdigest()
                ts_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
                cp_body = {
                    "ts_iso": ts_iso,
                    "first_event_id": f_id,
                    "last_event_id": l_id,
                    "event_count": len(items),
                    "batch_merkle_sha512": batch_merkle,
                    "prev_chain_hash": p_hash,
                }
                c_hash = sha512_hex(_canonical_json(cp_body))
                signed_obj = dict(cp_body, chain_hash=c_hash)
                sig_b64 = self.vault.sign_json_object(signed_obj)
                self._conn.execute(
                    """
                    INSERT INTO audit_checkpoints (
                        ts_iso, first_event_id, last_event_id, event_count,
                        batch_merkle_sha512, prev_chain_hash, chain_hash, sig_algorithm, signature
                    ) VALUES (?,?,?,?,?,?,?,?,?)
                    """,
                    (ts_iso, f_id, l_id, len(items), batch_merkle, p_hash, c_hash, sig_alg, sig_b64),
                )
                return c_hash

            with self._lock:
                self._conn.exec_script("DELETE FROM audit_checkpoints;")
                cursor_id = 0
                while True:
                    batch_rows = self._conn.query(
                        "SELECT id, ts_iso, direction, scope, verdict, category, country_cc, proto, "
                        "src_ip, src_port, dst_ip, dst_port, domain, pid, binary, sha256, row_hash "
                        "FROM events WHERE id > ? ORDER BY id ASC LIMIT 2500",
                        (cursor_id,),
                    )
                    if not batch_rows:
                        break
                    self._conn.exec_script("BEGIN IMMEDIATE;")
                    try:
                        for r in batch_rows:
                            rid = int(r["id"])
                            if first_seen_id is None:
                                first_seen_id = rid
                            clean_r = dict(r)
                            had_nul = False
                            for k, v in list(clean_r.items()):
                                if isinstance(v, str) and "\x00" in v:
                                    clean_r[k] = v.replace("\x00", "")
                                    had_nul = True
                            expected_rh = _compute_row_hash(clean_r)
                            if had_nul or expected_rh != r["row_hash"]:
                                self._conn.execute(
                                    "UPDATE events SET ts_iso = ?, direction = ?, scope = ?, verdict = ?, category = ?, country_cc = ?, "
                                    "proto = ?, src_ip = ?, dst_ip = ?, domain = ?, binary = ?, sha256 = ?, row_hash = ? WHERE id = ?",
                                    (
                                        clean_r["ts_iso"], clean_r["direction"], clean_r["scope"], clean_r["verdict"],
                                        clean_r["category"], clean_r["country_cc"], clean_r["proto"], clean_r["src_ip"],
                                        clean_r["dst_ip"], clean_r["domain"], clean_r["binary"], clean_r["sha256"],
                                        expected_rh, rid,
                                    ),
                                    commit=False,
                                )
                                fixed_rows += 1
                            pending_cp_items.append((rid, expected_rh))
                            total_rows += 1
                            if len(pending_cp_items) >= bsize:
                                prev_hash = _flush_cp_chunk(pending_cp_items, prev_hash)
                                pending_cp_items.clear()
                        self._conn.exec_script("COMMIT;")
                    except Exception:
                        try:
                            self._conn.exec_script("ROLLBACK;")
                        except Exception:
                            pass
                        raise
                    cursor_id = int(batch_rows[-1]["id"])

                if pending_cp_items:
                    self._conn.exec_script("BEGIN IMMEDIATE;")
                    try:
                        prev_hash = _flush_cp_chunk(pending_cp_items, prev_hash)
                        pending_cp_items.clear()
                        self._conn.exec_script("COMMIT;")
                    except Exception:
                        try:
                            self._conn.exec_script("ROLLBACK;")
                        except Exception:
                            pass
                        raise

                self._write_retention_floor_meta(first_seen_id if first_seen_id is not None else 1)
                self._pending_since_cp = 0
                self._last_cp_time = time.time()
                self._summary_cache = None
                self._verified_watermark = None

            post = self.verify_chain(incremental=False)
            self._record_heal(
                "reanchored_audit_chain",
                f"Re-anchored {total_rows} event(s) ({fixed_rows} row hash(es) repaired) with {sig_alg}; pre-heal backup at {backup_path}",
            )
            return {
                "repaired": True,
                "fixed_rows": fixed_rows,
                "backup_path": backup_path,
                "verification": post,
            }

    def rekey(self) -> dict[str, Any]:
        """Transactionally rotate the 256-bit SQLCipher DEK in place and re-wrap with Hybrid ML-KEM-1024 + X448."""
        import secrets as _secrets

        with self._maint_lock:
            with self._lock:
                self.vault.ensure_initialized()
                dek_path = self.vault.dek_envelope_path
                prev_path = dek_path + ".prev"
                pending_path = dek_path + ".pending"
                if os.path.isfile(dek_path):
                    shutil.copy2(dek_path, prev_path)
                    os.chmod(prev_path, 0o600)

                new_dek = _secrets.token_bytes(32)
                new_env = self.vault.wrap_secret(new_dek, purpose="SecurePC-DB-DEK-v2")
                _write_json_with_backup(pending_path, new_env, mode=0o600)
                try:
                    self._conn.rekey(new_dek.hex())
                    _write_json_with_backup(dek_path, new_env, mode=0o600)
                finally:
                    for tmp_p in (pending_path, pending_path + ".bak", prev_path):
                        if os.path.exists(tmp_p):
                            try:
                                os.unlink(tmp_p)
                            except OSError:
                                pass

                self.seal_checkpoint(force=True)
                return {
                    "rekeyed": True,
                    "db_backend": self.backend,
                    "vault": self.vault.get_status(),
                }

    def _prune_old_events(self) -> None:
        cutoff = time.time() - (self.retention_days * 86400.0)
        with self._maint_lock:
            with self._lock:
                try:
                    pruned_any = False
                    # Monotonic primary-key pruning: keep from oldest event with ts_epoch >= cutoff so out-of-order
                    # millisecond timestamps never punch internal ID holes inside retained checkpoints.
                    keep_q = self._conn.query("SELECT MIN(id) AS keep_id FROM events WHERE ts_epoch >= ?", (cutoff,))
                    keep_id = int(keep_q[0]["keep_id"]) if (keep_q and keep_q[0].get("keep_id") is not None) else None
                    min_q = self._conn.query("SELECT MIN(id) AS min_id, MAX(id) AS max_id FROM events")
                    cur_min = int(min_q[0]["min_id"]) if (min_q and min_q[0].get("min_id") is not None) else None
                    cur_max = int(min_q[0]["max_id"]) if (min_q and min_q[0].get("max_id") is not None) else None
                    if cur_min is not None:
                        if keep_id is None and cur_max is not None:
                            # All existing events are older than cutoff
                            self._conn.execute("DELETE FROM events WHERE id <= ?", (cur_max,))
                            self._write_retention_floor_meta(cur_max + 1)
                            pruned_any = True
                        elif keep_id is not None and keep_id > cur_min:
                            self._conn.execute("DELETE FROM events WHERE id < ?", (keep_id,))
                            self._write_retention_floor_meta(keep_id)
                            pruned_any = True

                    cnt_row = self._conn.query("SELECT count(*) AS c FROM events")
                    total = int(cnt_row[0]["c"]) if cnt_row else 0
                    if total > self.max_events:
                        drop_n = total - self.max_events
                        cap_q = self._conn.query(
                            "SELECT id FROM events ORDER BY id ASC LIMIT 1 OFFSET ?",
                            (drop_n,),
                        )
                        if cap_q and cap_q[0].get("id") is not None:
                            new_floor = int(cap_q[0]["id"])
                            self._conn.execute("DELETE FROM events WHERE id < ?", (new_floor,))
                            self._write_retention_floor_meta(new_floor)
                            pruned_any = True

                    if pruned_any:
                        self._summary_cache = None
                        self._verified_watermark = None

                    try:
                        self._conn.exec_script("PRAGMA incremental_vacuum(1000);")
                    except Exception:
                        pass
                    try:
                        self._conn.exec_script("PRAGMA wal_checkpoint(PASSIVE);")
                    except Exception:
                        pass
                except Exception:
                    pass

    def compact(self) -> dict[str, Any]:
        """Prune expired events, reclaim incremental freelist pages, and truncate WAL sidecar."""
        with self._maint_lock:
            with self._lock:
                before_b = sum(
                    os.path.getsize(self.db_path + sfx)
                    for sfx in ("", "-wal", "-shm")
                    if os.path.isfile(self.db_path + sfx)
                )
                self._prune_old_events()
                self.seal_checkpoint(force=False)
                try:
                    self._conn.exec_script("PRAGMA incremental_vacuum(4000);")
                except Exception:
                    pass
                try:
                    self._conn.exec_script("PRAGMA wal_checkpoint(TRUNCATE);")
                except Exception:
                    pass
                after_b = sum(
                    os.path.getsize(self.db_path + sfx)
                    for sfx in ("", "-wal", "-shm")
                    if os.path.isfile(self.db_path + sfx)
                )
                return {
                    "compacted": True,
                    "before_bytes": before_b,
                    "after_bytes": after_b,
                    "reclaimed_bytes": max(0, before_b - after_b),
                }

    def query_events(
        self,
        *,
        scope: str = "",
        verdict: str = "",
        direction: str = "",
        country: str = "",
        proto: str = "",
        port: str = "",
        ip_query: str = "",
        domain_query: str = "",
        service_query: str = "",
        pid: Optional[int] = None,
        sha256: str = "",
        search: str = "",
        since_epoch: Optional[float] = None,
        until_epoch: Optional[float] = None,
        limit: int = 200,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Fast multi-criteria Blue Team log scanner query."""
        clauses: list[str] = []
        params: list[Any] = []

        if scope and scope.upper() != "ALL":
            clauses.append("scope = ?")
            params.append(scope.upper())
        if verdict and verdict.upper() != "ALL":
            clauses.append("verdict = ?")
            params.append(verdict.upper())
        if direction and direction.upper() != "ALL":
            clauses.append("direction = ?")
            params.append(direction.upper())
        if country:
            clauses.append("(country_cc = ? OR country_label LIKE ?)")
            params.extend([country.upper(), f"%{country}%"])
        if proto and proto.upper() != "ALL":
            clauses.append("proto = ?")
            params.append(proto.upper())
        if port and str(port).isdigit():
            clauses.append("(dst_port = ? OR src_port = ?)")
            params.extend([int(port), int(port)])
        if ip_query:
            clauses.append("(src_ip LIKE ? OR dst_ip LIKE ?)")
            params.extend([f"%{ip_query}%", f"%{ip_query}%"])
        if domain_query:
            clauses.append("(domain LIKE ? OR cert_summary LIKE ?)")
            params.extend([f"%{domain_query}%", f"%{domain_query}%"])
        if service_query:
            clauses.append("(service LIKE ? OR software LIKE ? OR container_name LIKE ? OR binary LIKE ?)")
            params.extend([f"%{service_query}%"] * 4)
        if pid is not None:
            clauses.append("(pid = ? OR ppid = ?)")
            params.extend([int(pid), int(pid)])
        if sha256:
            clauses.append("sha256 LIKE ?")
            params.append(f"{sha256.lower()}%")
        if since_epoch is not None:
            clauses.append("ts_epoch >= ?")
            params.append(float(since_epoch))
        if until_epoch is not None:
            clauses.append("ts_epoch <= ?")
            params.append(float(until_epoch))
        if search:
            like = f"%{search}%"
            clauses.append(
                "(dst_ip LIKE ? OR src_ip LIKE ? OR domain LIKE ? OR service LIKE ? OR software LIKE ? "
                "OR cmdline LIKE ? OR country_label LIKE ? OR category LIKE ? OR container_name LIKE ?)"
            )
            params.extend([like] * 9)

        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        lim = max(1, min(int(limit), 2000))
        off = max(0, int(offset))

        with self._lock:
            cnt = self._conn.query(f"SELECT count(*) AS c FROM events {where_sql}", tuple(params))
            total = int(cnt[0]["c"]) if cnt else 0
            rows = self._conn.query(
                f"SELECT * FROM events {where_sql} ORDER BY ts_epoch DESC, id DESC LIMIT ? OFFSET ?",
                tuple(params + [lim, off]),
            )
        return {"total": total, "limit": lim, "offset": off, "events": rows}

    def get_summary_counts(self) -> dict[str, Any]:
        now_s = time.time()
        cached = self._summary_cache
        if cached is not None and (now_s - cached[0]) < 60.0:
            return dict(cached[1])
        acquired = self._lock.acquire(blocking=(cached is None))
        if not acquired:
            return dict(cached[1]) if cached is not None else {}
        try:
            if not self._conn:
                return {}
            now_s = time.time()
            if self._summary_cache is not None and (now_s - self._summary_cache[0]) < 60.0:
                return dict(self._summary_cache[1])
            rows = self._conn.query(
                "SELECT scope, verdict, direction, count(*) AS c FROM events GROUP BY scope, verdict, direction"
            )
            tot = 0
            lan_total = 0
            pub_total = 0
            blocked_out = 0
            blocked_in = 0
            flagged = 0
            for r in rows:
                c = int(r["c"])
                tot += c
                if r["scope"] == "LAN":
                    lan_total += c
                elif r["scope"] == "PUBLIC":
                    pub_total += c
                if r["verdict"] == "BLOCKED":
                    if r["direction"] == "INBOUND":
                        blocked_in += c
                    else:
                        blocked_out += c
                elif r["verdict"] == "FLAGGED":
                    flagged += c
            cp_row = self._conn.query("SELECT count(*) AS c FROM audit_checkpoints")
            res_counts = {
                "total_events": tot,
                "lan_events": lan_total,
                "public_events": pub_total,
                "blocked_outbound": blocked_out,
                "blocked_inbound": blocked_in,
                "flagged_non_us": flagged,
                "checkpoints": int(cp_row[0]["c"]) if cp_row else 0,
            }
            self._summary_cache = (now_s, res_counts)
            return dict(res_counts)
        finally:
            self._lock.release()

    def record_temp_rule(self, rule_type: str, target: str, minutes: int, reason: str = "") -> dict[str, Any]:
        now = time.time()
        exp = now + (max(1, int(minutes)) * 60.0)
        with self._lock:
            rid = self._conn.execute(
                "INSERT INTO temp_rules (rule_type, target, created_epoch, expires_epoch, reason) VALUES (?,?,?,?,?)",
                (rule_type, target, now, exp, reason),
            )
        return {"id": rid, "rule_type": rule_type, "target": target, "created_epoch": now, "expires_epoch": exp, "reason": reason}

    def list_active_temp_rules(self) -> list[dict[str, Any]]:
        now = time.time()
        with self._lock:
            if not self._conn:
                return []
            self._conn.execute("DELETE FROM temp_rules WHERE expires_epoch <= ?", (now,))
            return self._conn.query("SELECT * FROM temp_rules WHERE expires_epoch > ? ORDER BY expires_epoch ASC", (now,))

    def record_hardening_snapshot(
        self,
        profile: str,
        score: int,
        grade: str,
        posture_fp: str,
        topology_fp: str,
        drift_count: int,
        regressions: int,
        healed_count: int,
        summary: dict[str, Any],
    ) -> dict[str, Any]:
        ts_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        sig_block = self.vault.sign_dual_pqc({
            "ts_iso": ts_iso,
            "profile": profile,
            "score": int(score),
            "posture_fp": posture_fp,
            "topology_fp": topology_fp,
            "drift_count": int(drift_count),
            "healed_count": int(healed_count),
        })
        with self._lock:
            rid = self._conn.execute(
                """
                INSERT INTO hardening_snapshots (
                    ts_iso, profile, score, grade, posture_fp, topology_fp,
                    drift_count, regressions, healed_count, summary_json, pqc_sig_json
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    ts_iso,
                    profile,
                    int(score),
                    grade,
                    posture_fp,
                    topology_fp,
                    int(drift_count),
                    int(regressions),
                    int(healed_count),
                    json.dumps(summary),
                    json.dumps(sig_block),
                ),
            )
            # Retain latest 200 posture snapshots cleanly
            self._conn.execute(
                "DELETE FROM hardening_snapshots WHERE id NOT IN (SELECT id FROM hardening_snapshots ORDER BY id DESC LIMIT 200)"
            )
        return {"id": rid, "ts_iso": ts_iso, "score": int(score), "grade": grade}

    def list_hardening_snapshots(self, limit: int = 30) -> list[dict[str, Any]]:
        with self._lock:
            if not self._conn:
                return []
            rows = self._conn.query(
                "SELECT id, ts_iso, profile, score, grade, posture_fp, topology_fp, drift_count, regressions, healed_count, summary_json FROM hardening_snapshots ORDER BY id DESC LIMIT ?",
                (max(1, min(int(limit), 200)),),
            )
        out = []
        for r in rows:
            item = dict(r)
            try:
                item["summary"] = json.loads(item.pop("summary_json", "{}"))
            except Exception:
                item["summary"] = {}
            out.append(item)
        return out

    def export_signed_csv(self, events: list[dict[str, Any]]) -> tuple[bytes, dict[str, Any]]:
        """Generate RFC-4180 CSV bytes plus an ML-DSA-87 + SHA-512 detached signature document."""
        cols = [
            "id", "ts_iso", "direction", "scope", "verdict", "category", "country_cc",
            "country_label", "proto", "src_ip", "src_port", "dst_ip", "dst_port",
            "iface", "domain", "cert_summary", "pid", "ppid", "user", "service",
            "software", "container_name", "binary", "sha256", "cmdline", "note",
        ]
        from securepc_input_guard import neutralize_csv_cell
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
        writer.writeheader()
        for row in events:
            safe_row = {
                k: (neutralize_csv_cell(v) if isinstance(v, str) else v)
                for k, v in row.items()
            }
            writer.writerow(safe_row)
        raw = buf.getvalue().encode("utf-8")
        vstat = self.vault.get_status()
        sig_payload = {
            "exported_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "format": "csv",
            "row_count": len(events),
            "sha512": sha512_hex(raw),
            "algorithm": vstat["sig_algorithm"],
            "signing_key_fingerprint": vstat["signing_key_fingerprint"],
        }
        sig_doc = dict(sig_payload)
        sig_doc["signature"] = self.vault.sign_json_object(sig_payload)
        return raw, sig_doc
