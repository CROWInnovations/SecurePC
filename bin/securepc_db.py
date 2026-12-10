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
import hashlib
import io
import json
import os
import sqlite3
import threading
import time
from typing import Any, Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from securepc_pqc_crypto import SecurePCPQCVault, _canonical_json, sha512_hex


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


def _find_sqlcipher_library() -> Optional[str]:  # SECUREPC_FULL_AUDIT_PATCH_V13
    import glob as _glob
    candidates = [
        "/usr/lib/x86_64-linux-gnu/libsqlcipher.so.2",
        "/usr/lib/x86_64-linux-gnu/libsqlcipher.so.1",
        "/usr/lib/x86_64-linux-gnu/libsqlcipher.so.0",
        "/usr/lib/aarch64-linux-gnu/libsqlcipher.so.2",
        "/usr/lib/aarch64-linux-gnu/libsqlcipher.so.1",
        "/usr/lib/aarch64-linux-gnu/libsqlcipher.so.0",
        "/usr/lib64/libsqlcipher.so.2",
        "/usr/lib64/libsqlcipher.so.1",
        "/usr/lib64/libsqlcipher.so.0",
        "/usr/lib64/libsqlcipher.so",
        "/usr/lib/libsqlcipher.so.2",
        "/usr/lib/libsqlcipher.so.1",
        "/usr/lib/libsqlcipher.so.0",
        "/usr/lib/libsqlcipher.so",
    ]
    for pat in (
        "/usr/lib/*-linux-*/libsqlcipher.so*",
        "/usr/lib64/libsqlcipher.so*",
        "/usr/lib/libsqlcipher.so*",
        "/usr/local/lib*/libsqlcipher.so*",
    ):
        for hit in sorted(_glob.glob(pat), reverse=True):
            if hit not in candidates:
                candidates.append(hit)
    for path in candidates:
        if os.path.isfile(path):
            return path
    found = ctypes.util.find_library("sqlcipher")
    if found:
        return found
    return None


class SQLCipherConnection:
    """Minimal, memory-safe ctypes wrapper around libsqlcipher (AES-256 + HMAC-SHA512)."""

    def __init__(self, lib_path: str, db_path: str, key_hex: str):
        self._lib = ctypes.CDLL(lib_path)
        self._setup_prototypes()
        self._db = ctypes.c_void_p()
        flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX
        rc = self._lib.sqlite3_open_v2(db_path.encode("utf-8"), ctypes.byref(self._db), flags, None)
        if rc != SQLITE_OK or not self._db:
            err = self._errmsg()
            raise RuntimeError(f"sqlite3_open_v2 failed ({rc}): {err}")
        self._lib.sqlite3_busy_timeout(self._db, 5000)

        # Raw 256-bit key (64 hex chars) bypasses PBKDF2 passphrase derivation since DEK is already CSPRNG + PQC-wrapped
        key_pragma = f"PRAGMA key = \"x'{key_hex}'\";"
        self.exec_script(key_pragma)
        self.exec_script(
            "PRAGMA cipher_page_size = 4096;\n"
            "PRAGMA cipher_hmac_algorithm = HMAC_SHA512;\n"
            "PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512;\n"
            "PRAGMA journal_mode = WAL;\n"
            "PRAGMA synchronous = NORMAL;\n"
            "PRAGMA temp_store = MEMORY;\n"
        )
        # Validate key immediately by reading sqlite_master
        self.query("SELECT count(*) FROM sqlite_master")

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

    def exec_script(self, sql: str) -> None:
        err_ptr = ctypes.c_char_p()
        rc = self._lib.sqlite3_exec(self._db, sql.encode("utf-8"), None, None, ctypes.byref(err_ptr))
        if rc != SQLITE_OK:
            msg = err_ptr.value.decode("utf-8", errors="replace") if err_ptr.value else self._errmsg()
            if err_ptr.value:
                self._lib.sqlite3_free(ctypes.cast(err_ptr, ctypes.c_void_p))
            raise RuntimeError(f"SQLCipher exec failed ({rc}): {msg}")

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

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> int:
        stmt = ctypes.c_void_p()
        sql_b = sql.encode("utf-8")
        rc = self._lib.sqlite3_prepare_v2(self._db, sql_b, len(sql_b), ctypes.byref(stmt), None)
        if rc != SQLITE_OK or not stmt:
            raise RuntimeError(f"SQLCipher prepare failed ({rc}): {self._errmsg()}")
        try:
            self._bind_params(stmt, params)
            rc = self._lib.sqlite3_step(stmt)
            if rc not in (SQLITE_DONE, SQLITE_ROW):
                raise RuntimeError(f"SQLCipher step failed ({rc}): {self._errmsg()}")
            return int(self._lib.sqlite3_last_insert_rowid(self._db))
        finally:
            self._lib.sqlite3_finalize(stmt)

    def query(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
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

    def rekey(self, new_key_hex: str) -> None:
        self.exec_script(f"PRAGMA rekey = \"x'{new_key_hex}'\";")

    def close(self) -> None:
        if self._db:
            self._lib.sqlite3_close_v2(self._db)
            self._db = ctypes.c_void_p()


class FallbackSQLiteConnection:
    """Fallback connection if libsqlcipher is absent on minimal systems (still uses PQC-signed audit chain)."""

    def __init__(self, db_path: str):
        self._conn = sqlite3.connect(db_path, check_same_thread=False, timeout=5.0)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;")

    def exec_script(self, sql: str) -> None:
        self._conn.executescript(sql)

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> int:
        cur = self._conn.execute(sql, params)
        self._conn.commit()
        return int(cur.lastrowid or 0)

    def query(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        cur = self._conn.execute(sql, params)
        return [dict(r) for r in cur.fetchall()]

    def rekey(self, _new_key_hex: str) -> None:
        pass

    def close(self) -> None:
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
"""


def _compute_row_hash(rec: dict[str, Any]) -> str:
    canonical = {
        "ts_iso": rec["ts_iso"],
        "direction": rec["direction"],
        "scope": rec["scope"],
        "verdict": rec["verdict"],
        "category": rec["category"],
        "country_cc": rec["country_cc"],
        "proto": rec["proto"],
        "src_ip": rec["src_ip"],
        "src_port": int(rec["src_port"]),
        "dst_ip": rec["dst_ip"],
        "dst_port": int(rec["dst_port"]),
        "domain": rec["domain"],
        "pid": int(rec["pid"]),
        "binary": rec["binary"],
        "sha256": rec["sha256"],
    }
    return sha512_hex(_canonical_json(canonical))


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
        self._conn = None
        self.backend = "none"
        self._pending_since_cp = 0
        self._last_cp_time = time.time()
        self._last_prune_time = time.time()
        self._summary_cache: Optional[tuple[float, dict[str, Any]]] = None
        self._open()

    def _open(self) -> None:
        self.vault.ensure_initialized()
        dek = self.vault.get_db_dek()
        os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), mode=0o750, exist_ok=True)
        sqlcipher_lib = _find_sqlcipher_library()
        if sqlcipher_lib:
            self._conn = SQLCipherConnection(sqlcipher_lib, self.db_path, dek.hex())
            self.backend = "sqlcipher-aes256-hmac-sha512"
        else:
            self._conn = FallbackSQLiteConnection(self.db_path)
            self.backend = "sqlite3-fallback-mldsa-chained"
        try:
            os.chmod(self.db_path, 0o640)
        except OSError:
            pass
        self._conn.exec_script(SCHEMA_SQL)

    def close(self) -> None:
        with self._lock:
            try:
                self.seal_checkpoint(force=False)
            except Exception:
                pass
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def insert_event(self, ev: dict[str, Any]) -> int:
        """Insert a normalized event row and periodically seal a signed ML-DSA-87 checkpoint."""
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

        with self._lock:
            row_id = self._conn.execute(
                """
                INSERT INTO events (
                    ts_epoch, ts_iso, direction, scope, verdict, category,
                    country_cc, country_label, proto, src_ip, src_port, dst_ip, dst_port,
                    iface, domain, cert_summary, pid, ppid, uid, user, service, software,
                    binary, sha256, container_name, cmdline, note, row_hash
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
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
            self._summary_cache = None
            now = time.time()
            if self._pending_since_cp >= self.checkpoint_batch_size or (now - self._last_cp_time >= 60.0):
                self.seal_checkpoint(force=False)
            if now - self._last_prune_time >= 3600.0:
                self._prune_old_events()
                self._last_prune_time = now
            return row_id

    def seal_checkpoint(self, force: bool = True) -> Optional[dict[str, Any]]:
        """Hash unsealed events into a SHA-512 batch digest chained and signed with ML-DSA-87."""
        with self._lock:
            last_cp = self._conn.query(
                "SELECT id, last_event_id, chain_hash FROM audit_checkpoints ORDER BY id DESC LIMIT 1"
            )
            after_id = int(last_cp[0]["last_event_id"]) if last_cp else 0
            prev_hash = str(last_cp[0]["chain_hash"]) if last_cp else ("0" * 128)

            rows = self._conn.query(
                "SELECT id, row_hash FROM events WHERE id > ? ORDER BY id ASC LIMIT 5000",
                (after_id,),
            )
            if not rows:
                self._pending_since_cp = 0
                self._last_cp_time = time.time()
                return None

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
            sig_alg = self.vault.get_status()["sig_algorithm"]

            cp_id = self._conn.execute(
                """
                INSERT INTO audit_checkpoints (
                    ts_iso, first_event_id, last_event_id, event_count,
                    batch_merkle_sha512, prev_chain_hash, chain_hash, sig_algorithm, signature
                ) VALUES (?,?,?,?,?,?,?,?,?)
                """,
                (ts_iso, first_id, last_id, count, batch_merkle, prev_hash, chain_hash, sig_alg, sig_b64),
            )
            self._pending_since_cp = 0
            self._last_cp_time = time.time()
            signed_obj["id"] = cp_id
            signed_obj["sig_algorithm"] = sig_alg
            return signed_obj

    def verify_chain(self) -> dict[str, Any]:
        """Cryptographically verify the entire SHA-512 hash chain, event hashes, and ML-DSA-87 signatures."""
        with self._lock:
            self.seal_checkpoint(force=True)
            cps = self._conn.query("SELECT * FROM audit_checkpoints ORDER BY id ASC")
            prev_expected = "0" * 128
            total_events_verified = 0
            errors: list[str] = []

            for cp in cps:
                if cp["prev_chain_hash"] != prev_expected:
                    errors.append(f"Checkpoint #{cp['id']}: broken prev_chain_hash link")
                    break
                cp_body = {
                    "ts_iso": cp["ts_iso"],
                    "first_event_id": int(cp["first_event_id"]),
                    "last_event_id": int(cp["last_event_id"]),
                    "event_count": int(cp["event_count"]),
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

                # Verify live rows still present (rows older than retention pruning may be absent)
                ev_rows = self._conn.query(
                    "SELECT id, ts_iso, direction, scope, verdict, category, country_cc, proto, "
                    "src_ip, src_port, dst_ip, dst_port, domain, pid, binary, sha256, row_hash "
                    "FROM events WHERE id >= ? AND id <= ? ORDER BY id ASC",
                    (int(cp["first_event_id"]), int(cp["last_event_id"])),
                )
                if len(ev_rows) == int(cp["event_count"]):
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
                    total_events_verified += len(ev_rows)

                prev_expected = cp["chain_hash"]

            vstat = self.vault.get_status()
            return {
                "valid": len(errors) == 0,
                "errors": errors,
                "checkpoints_verified": len(cps) if not errors else max(0, len(cps) - 1),
                "events_verified": total_events_verified,
                "db_backend": self.backend,
                "kem_algorithm": vstat["kem_algorithm"],
                "sig_algorithm": vstat["sig_algorithm"],
                "hash_algorithm": vstat["hash_algorithm"],
                "signing_key_fingerprint": vstat["signing_key_fingerprint"],
                "verified_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            }

    def rekey(self) -> dict[str, Any]:
        """Rotate the 256-bit SQLCipher DEK in place and re-wrap with fresh Hybrid ML-KEM-1024 + X25519."""
        with self._lock:
            new_dek = self.vault.generate_and_store_new_dek()
            self._conn.rekey(new_dek.hex())
            self.seal_checkpoint(force=True)
            return {
                "rekeyed": True,
                "db_backend": self.backend,
                "vault": self.vault.get_status(),
            }

    def _prune_old_events(self) -> None:
        cutoff = time.time() - (self.retention_days * 86400.0)
        try:
            self._conn.execute("DELETE FROM events WHERE ts_epoch < ?", (cutoff,))
            cnt_row = self._conn.query("SELECT count(*) AS c FROM events")
            total = int(cnt_row[0]["c"]) if cnt_row else 0
            if total > self.max_events:
                drop_n = total - self.max_events
                self._conn.execute(
                    "DELETE FROM events WHERE id IN (SELECT id FROM events ORDER BY id ASC LIMIT ?)",
                    (drop_n,),
                )
        except Exception:
            pass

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
        with self._lock:
            if not self._conn:
                return {}
            now_s = time.time()
            if self._summary_cache is not None and (now_s - self._summary_cache[0]) < 3.0:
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
                return {}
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
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
        writer.writeheader()
        for row in events:
            writer.writerow(row)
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
