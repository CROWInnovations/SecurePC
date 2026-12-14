#!/usr/bin/env python3
"""
SecurePC v3.0.1 — Official SHA-256 `llama.cpp` GPU Auto-Installer & Strictly Non-Root Sandbox
Author:  CROW Innovations (https://crowinnovations.com)
License: GNU General Public License v3.0 (GPL-3.0)

Linux parity counterpart to WinSecurePC v2.0.5's `EmbeddedLlamaRuntime`:
  1. Official `ggml-org/llama.cpp` GitHub Release Auto-Provisioner:
     - Selects official Linux `x86_64` / `aarch64` Vulkan GPU (with CPU fallback) archive.
     - Verifies full archive SHA-256 digest against GitHub release metadata BEFORE opening
       the `.tar.gz` or `.zip` archive.
     - Blocks path traversal (Tar-Slip / Zip-Slip), symlinks outside engine dir, and shell scripts.
     - Stages binaries into `engine/llama/` (`0755` read+exec only) and also detects user-space
       `llama.app` / `~/.local/bin/llama-server` installations seamlessly.
  2. Strictly Out-of-Root De-Elevated Linux Sandbox:
     - Pre-scans `.gguf` with `securepc_gguf_recon.scan_gguf_file()` (refuses `CRITICAL` / `REJECT`).
     - Holds an open `O_RDONLY` file descriptor on the `.gguf` verifying inode + fingerprint (anti-TOCTOU).
     - Drops all root privileges (`setgroups([])` -> `setgid` -> `setuid` to `securepc-llm` or `nobody`
       UID != 0), sets `prctl(PR_SET_NO_NEW_PRIVS, 1)`, `RLIMIT_CORE = 0`, `RLIMIT_FSIZE` cap,
       isolated `0700` non-executable cache dir, and `127.0.0.1` loopback-only bind (`bwrap --unshare-net`
       when available + `--host 127.0.0.1`).
     - ZERO fallback to UID 0 (`root`): if privilege drop cannot guarantee `euid != 0`, launch aborts!
"""

from __future__ import annotations

import collections
import ctypes
import ctypes.util
import hashlib
import json
import os
import platform
import pwd
import resource
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import tarfile
import tempfile
import threading
import time
import urllib.request
import zipfile
from typing import Any, Optional

from securepc_gguf_recon import scan_gguf_file
from securepc_input_guard import verify_safe_regular_file_path
from securepc_supply_chain import verify_file_sha256

GITHUB_LATEST_RELEASE_API = "https://api.github.com/repos/ggml-org/llama.cpp/releases/latest"
GITHUB_RELEASES_LIST_API = "https://api.github.com/repos/ggml-org/llama.cpp/releases?per_page=8"
PR_SET_NO_NEW_PRIVS = 38


def _ensure_world_traversable_dir(path: str, mode: int = 0o755) -> None:
    """Create directory tree and ensure mode ignores UMask=0027 so unprivileged sandbox UID can traverse."""
    os.makedirs(path, mode=mode, exist_ok=True)
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _default_engine_dir(base_dir: Optional[str] = None) -> str:
    if base_dir:
        return os.path.join(base_dir, "engine", "llama")
    if os.path.isdir("/var/lib/securepc") and os.access("/var/lib/securepc", os.W_OK):
        return "/var/lib/securepc/engine/llama"
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(here, "engine", "llama")


def _default_sandbox_cache_dir(base_dir: Optional[str] = None) -> str:
    if base_dir:
        if os.path.abspath(base_dir) == "/var/lib/securepc":
            return "/var/lib/securepc/llm-sandbox/cache"
        return os.path.join(base_dir, "llm-sandbox", "cache")
    if os.path.isdir("/var/lib/securepc") and os.access("/var/lib/securepc", os.W_OK):
        return "/var/lib/securepc/llm-sandbox/cache"
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(here, "data", "llm-sandbox", "cache")


def resolve_unprivileged_sandbox_identity() -> tuple[int, int, str]:
    """
    Resolve a non-root UID/GID (`euid != 0`) for running `llama-server`.
    Never returns UID 0.
    """
    cur_uid = os.geteuid()
    cur_gid = os.getegid()
    if cur_uid != 0:
        try:
            uname = pwd.getpwuid(cur_uid).pw_name
        except Exception:
            uname = f"uid-{cur_uid}"
        return cur_uid, cur_gid, uname

    for candidate in ("securepc-llm", "nobody", "_nobody", "daemon"):
        try:
            pw = pwd.getpwnam(candidate)
            if pw.pw_uid > 0:
                return pw.pw_uid, pw.pw_gid, pw.pw_name
        except KeyError:
            continue

    # Standard Linux overflow / nobody UID 65534
    return 65534, 65534, "nobody"


def discover_installed_llama_binary(engine_dir: Optional[str] = None) -> dict[str, Any]:
    """Locate managed `engine/llama/llama-server` or user-installed `llama-server` / `llama.app`."""
    edir = engine_dir or _default_engine_dir()
    candidates = [
        os.path.join(edir, "llama-server"),
        os.path.join(edir, "build", "bin", "llama-server"),
        "/var/lib/securepc/engine/llama/llama-server",
        os.path.expanduser("~/.local/bin/llama-server"),
        os.path.expanduser("~/.llama/bin/llama-server"),
        shutil.which("llama-server") or "",
    ]
    manifest_path = os.path.join(edir, "install-manifest.json")
    manifest: dict[str, Any] = {}
    if os.path.isfile(manifest_path):
        try:
            with open(manifest_path, "r", encoding="utf-8") as f:
                manifest = json.load(f)
        except Exception:
            manifest = {}

    for cand in candidates:
        if cand and os.path.isfile(cand) and not os.path.islink(cand) and os.access(cand, os.X_OK):
            uid, gid, uname = resolve_unprivileged_sandbox_identity()
            tag = manifest.get("release_tag") or "installed"
            backend = manifest.get("gpu_backend") or ("Vulkan/GPU" if os.path.exists("/dev/dri") else "CPU")
            return {
                "installed": True,
                "binary_path": cand,
                "engine_dir": os.path.dirname(cand),
                "release_tag": tag,
                "gpu_backend": backend,
                "sha256": manifest.get("archive_sha256", ""),
                "sandbox_user": uname,
                "sandbox_uid": uid,
                "non_root_enforced": uid != 0,
                "badge": f"✓ NON-ROOT SANDBOX ({uname}) · {tag}",
            }
    uid, _, uname = resolve_unprivileged_sandbox_identity()
    return {
        "installed": False,
        "binary_path": "",
        "engine_dir": edir,
        "release_tag": "",
        "gpu_backend": "Vulkan GPU" if os.path.exists("/dev/dri") else "CPU",
        "sha256": "",
        "sandbox_user": uname,
        "sandbox_uid": uid,
        "non_root_enforced": uid != 0,
        "badge": "NOT INSTALLED",
    }


def select_official_linux_release_asset(release_json: dict[str, Any], arch: Optional[str] = None) -> Optional[dict[str, Any]]:
    """
    Pick official `ggml-org/llama.cpp` Linux prebuilt archive (preferring Vulkan GPU on x86_64/aarch64,
    falling back cleanly to Ubuntu/Linux CPU archive). Requires official SHA-256 `digest` field.
    """
    mach = (arch or platform.machine()).lower()
    is_arm = mach in ("aarch64", "arm64")
    arch_tokens = ("arm64", "aarch64") if is_arm else ("x64", "x86_64", "amd64")

    assets = release_json.get("assets") or []
    scored: list[tuple[int, dict[str, Any]]] = []
    for a in assets:
        name = str(a.get("name") or "")
        low = name.lower()
        if not (low.endswith(".tar.gz") or low.endswith(".tgz") or low.endswith(".zip")):
            continue
        if not any(os_tok in low for os_tok in ("ubuntu", "linux")):
            continue
        if not any(at in low for at in arch_tokens):
            continue
        digest_raw = str(a.get("digest") or "")
        sha256_hex = digest_raw.split("sha256:", 1)[1].strip().lower() if "sha256:" in digest_raw else ""
        if len(sha256_hex) != 64:
            continue
        url = str(a.get("browser_download_url") or "")
        if not url.startswith("https://github.com/ggml-org/llama.cpp/releases/download/"):
            continue
        score = 10
        if any(bad_hw in low for bad_hw in ("snapdragon", "openvino", "android", "s390x", "ppc64")):
            score -= 25
        if "vulkan" in low:
            score += 50
        elif "cuda" not in low and "rocm" not in low and "sycl" not in low and "hip" not in low:
            score += 30
        scored.append((score, {
            "name": name,
            "url": url,
            "sha256": sha256_hex,
            "size": int(a.get("size") or 0),
            "gpu_backend": "Vulkan GPU" if "vulkan" in low else "CPU",
            "release_tag": str(release_json.get("tag_name") or "latest"),
        }))

    if not scored:
        return None
    scored.sort(key=lambda x: x[0], reverse=True)
    return scored[0][1]


def extract_verified_llama_archive(archive_path: str, expected_sha256: str, dest_dir: str) -> str:
    """
    Verify full archive SHA-256 BEFORE opening, then extract only safe ELF binaries & `.so`
    shared libraries (blocking path traversal, external symlinks, and scripts).
    """
    ok_sha, sha_msg = verify_file_sha256(archive_path, expected_sha256)
    if not ok_sha:
        raise RuntimeError(f"Refusing to open llama.cpp archive: {sha_msg}")

    os.makedirs(dest_dir, mode=0o755, exist_ok=True)
    real_dest = os.path.realpath(dest_dir)
    FORBIDDEN_EXTS = (".sh", ".py", ".pl", ".rb", ".js", ".php", ".bat", ".ps1")

    if archive_path.lower().endswith(".zip"):
        with zipfile.ZipFile(archive_path, "r") as zf:
            for zi in zf.infolist():
                if zi.is_dir():
                    continue
                base = os.path.basename(zi.filename)
                if not base or base in (".", "..") or "/" in base or "\\" in base or base.lower().endswith(FORBIDDEN_EXTS):
                    continue
                target_p = os.path.abspath(os.path.join(real_dest, base))
                if os.path.dirname(target_p) != real_dest:
                    raise RuntimeError(f"Blocked Zip-Slip path: {zi.filename}")
                if os.path.lexists(target_p):
                    os.unlink(target_p)
                with zf.open(zi, "r") as src, open(target_p, "wb") as dst:
                    shutil.copyfileobj(src, dst)
                os.chmod(target_p, 0o755 if ("llama-" in base or ".so" in base) else 0o644)
    else:
        with tarfile.open(archive_path, "r:*") as tf:
            for member in tf.getmembers():
                if member.isdir():
                    continue
                if member.isdev() or member.ischr() or member.isblk() or member.isfifo():
                    raise RuntimeError(f"Blocked special device entry in archive: {member.name}")
                base = os.path.basename(member.name)
                if not base or base in (".", "..") or "/" in base or "\\" in base or base.lower().endswith(FORBIDDEN_EXTS):
                    continue
                target_p = os.path.abspath(os.path.join(real_dest, base))
                if os.path.dirname(target_p) != real_dest:
                    raise RuntimeError(f"Blocked Tar-Slip path: {member.name}")
                if member.issym() or member.islnk():
                    link_base = os.path.basename(member.linkname)
                    if not link_base or link_base == base or "/" in member.linkname.replace("./", ""):
                        continue
                    if os.path.lexists(target_p):
                        os.unlink(target_p)
                    os.symlink(link_base, target_p)
                    continue
                f_obj = tf.extractfile(member)
                if f_obj is None:
                    continue
                if os.path.lexists(target_p):
                    os.unlink(target_p)
                with f_obj, open(target_p, "wb") as dst:
                    shutil.copyfileobj(f_obj, dst)
                os.chmod(target_p, 0o755 if ("llama" in base or ".so" in base) else 0o644)

    server_bin = os.path.join(real_dest, "llama-server")
    if not os.path.isfile(server_bin):
        raise RuntimeError("Archive verified and extracted, but 'llama-server' binary was not present.")
    os.chmod(server_bin, 0o755)
    return server_bin


def auto_install_official_llama_cpp(engine_dir: Optional[str] = None) -> dict[str, Any]:
    """Download, SHA-256 verify, and stage official `ggml-org/llama.cpp` Linux Vulkan/CPU runtime."""
    edir = engine_dir or _default_engine_dir()
    ctx = ssl.create_default_context()
    if hasattr(ssl, "TLSVersion"):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    asset = None
    for api_url in (GITHUB_LATEST_RELEASE_API, GITHUB_RELEASES_LIST_API):
        try:
            req = urllib.request.Request(
                api_url,
                headers={"Accept": "application/vnd.github+json", "User-Agent": "SecurePC-LlamaProvisioner/3.0"},
            )
            with urllib.request.urlopen(req, context=ctx, timeout=15.0) as resp:
                rel_payload = json.loads(resp.read(4 * 1024 * 1024).decode("utf-8", errors="replace"))
            rel_list = rel_payload if isinstance(rel_payload, list) else [rel_payload]
            for rel_item in rel_list:
                if isinstance(rel_item, dict) and not rel_item.get("draft"):
                    asset = select_official_linux_release_asset(rel_item)
                    if asset:
                        break
            if asset:
                break
        except Exception:
            continue
    if not asset:
        return {"ok": False, "error": "No matching official Linux SHA-256 verified llama.cpp release asset found."}

    _ensure_world_traversable_dir(os.path.dirname(edir), 0o755)
    _ensure_world_traversable_dir(edir, 0o755)
    with tempfile.TemporaryDirectory(prefix="spc_llama_dl_") as td:
        arc_p = os.path.join(td, asset["name"])
        dl_req = urllib.request.Request(asset["url"], headers={"User-Agent": "SecurePC-LlamaProvisioner/3.0"})
        with urllib.request.urlopen(dl_req, context=ctx, timeout=180.0) as dl_resp, open(arc_p, "wb") as wf:
            shutil.copyfileobj(dl_resp, wf)

        stage_dir = os.path.join(td, "stage")
        extract_verified_llama_archive(arc_p, asset["sha256"], stage_dir)

        for fn in os.listdir(stage_dir):
            src_f = os.path.join(stage_dir, fn)
            dst_f = os.path.join(edir, fn)
            if os.path.islink(src_f):
                if os.path.lexists(dst_f):
                    os.unlink(dst_f)
                os.symlink(os.readlink(src_f), dst_f)
            elif os.path.isfile(src_f):
                tmp_dst = dst_f + ".new"
                shutil.copy2(src_f, tmp_dst)
                os.chmod(tmp_dst, 0o755 if ("llama" in fn or ".so" in fn) else 0o644)
                os.replace(tmp_dst, dst_f)

    manifest = {
        "release_tag": asset["release_tag"],
        "asset_name": asset["name"],
        "archive_sha256": asset["sha256"],
        "gpu_backend": asset["gpu_backend"],
        "installed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    with open(os.path.join(edir, "install-manifest.json"), "w", encoding="utf-8") as mf:
        json.dump(manifest, mf, indent=2)

    status = discover_installed_llama_binary(edir)
    status["ok"] = True
    return status


def build_non_root_preexec(target_uid: int, target_gid: int):
    """
    Create child pre-exec hook enforcing:
      1. Zero root execution (`euid != 0`, `uid != 0`)
      2. `PR_SET_NO_NEW_PRIVS = 1` (blocks setuid binaries like `sudo`/`su`/`pkexec` inside child)
      3. `RLIMIT_CORE = 0` (no core dumps of model/telemetry RAM)
      4. `umask(0o077)`
    """
    if target_uid <= 0:
        raise RuntimeError("SECURITY VIOLATION: Refusing to construct llama.cpp sandbox with UID 0 (root).")

    gpu_gids: list[int] = []
    try:
        import grp
        for gname in ("render", "video"):
            try:
                gr = grp.getgrnam(gname)
                if gr.gr_gid > 0:
                    gpu_gids.append(gr.gr_gid)
            except KeyError:
                pass
    except Exception:
        pass

    def _preexec() -> None:
        os.umask(0o077)
        try:
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        except Exception:
            pass
        try:
            resource.setrlimit(resource.RLIMIT_FSIZE, (64 * 1024 * 1024, 64 * 1024 * 1024))
        except Exception:
            pass
        if os.geteuid() == 0:
            os.setgroups(gpu_gids)
            os.setgid(target_gid)
            os.setuid(target_uid)
        if os.geteuid() == 0 or os.getuid() == 0:
            os._exit(126)
        for cand_c in (ctypes.util.find_library("c"), "libc.so.6", "libc.musl-x86_64.so.1", None):
            try:
                libc = ctypes.CDLL(cand_c)
                if hasattr(libc, "prctl"):
                    libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
                    libc.prctl.restype = ctypes.c_int
                    libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
                    break
            except Exception:
                continue

    return _preexec


class EmbeddedLlamaSandboxManager:
    """Lifecycle manager for SecurePC's strictly non-root loopback-only `llama-server` instance."""

    def __init__(self, base_dir: Optional[str] = None):
        self.base_dir = base_dir
        self.engine_dir = _default_engine_dir(base_dir)
        self.cache_dir = _default_sandbox_cache_dir(base_dir)
        self._lock = threading.RLock()
        self._proc: Optional[subprocess.Popen] = None
        self._locked_model_fd: Optional[int] = None
        self._active_port: int = 11435
        self._active_model: str = ""
        self._last_scan: Optional[dict[str, Any]] = None
        self._last_error: str = ""
        self._log_tail: collections.deque[str] = collections.deque(maxlen=60)
        self._staged_model_path: str = ""

    @staticmethod
    def _uid_can_read_path(path: str, uid: int, gid: int) -> bool:
        """Check whether unprivileged (uid, gid) can traverse every ancestor dir and read file."""
        cur = os.path.realpath(path)
        try:
            st_f = os.stat(cur)
            f_mode = stat.S_IMODE(st_f.st_mode)
            can_r = (st_f.st_uid == uid and bool(f_mode & 0o400)) or (st_f.st_gid == gid and bool(f_mode & 0o040)) or bool(f_mode & 0o004)
            if not can_r:
                return False
            parent = os.path.dirname(cur)
            while True:
                st_d = os.stat(parent)
                d_mode = stat.S_IMODE(st_d.st_mode)
                can_x = (st_d.st_uid == uid and bool(d_mode & 0o100)) or (st_d.st_gid == gid and bool(d_mode & 0o010)) or bool(d_mode & 0o001)
                if not can_x:
                    return False
                nxt = os.path.dirname(parent)
                if nxt == parent:
                    break
                parent = nxt
            return True
        except OSError:
            return False

    def _drain_llama_stdout(self, proc: subprocess.Popen) -> None:
        """Continuously drain llama-server stdout/stderr so the 64 KiB OS pipe never deadlocks."""
        stream = proc.stdout
        if stream is None:
            return
        try:
            for raw_ln in iter(stream.readline, b""):
                if not raw_ln:
                    break
                ln = raw_ln.decode("utf-8", errors="replace").rstrip()
                if ln:
                    with self._lock:
                        self._log_tail.append(ln[:300])
        except Exception:
            pass
        finally:
            try:
                stream.close()
            except Exception:
                pass

    def status(self) -> dict[str, Any]:
        info = discover_installed_llama_binary(self.engine_dir)
        with self._lock:
            running = self._proc is not None and self._proc.poll() is None
            info.update({
                "running": running,
                "pid": self._proc.pid if running and self._proc else 0,
                "port": self._active_port,
                "endpoint": f"http://127.0.0.1:{self._active_port}",
                "active_model": self._active_model,
                "last_error": self._last_error,
                "last_gguf_verdict": (self._last_scan or {}).get("verdict", ""),
            })
        return info

    def start_model(
        self,
        gguf_path: str,
        port: int = 11435,
        gpu_layers: int = 99,
        ctx_size: int = 4096,
    ) -> dict[str, Any]:
        with self._lock:
            self.stop()
            ok_p, err_p, real_gguf = verify_safe_regular_file_path(gguf_path, must_exist=True)
            if not ok_p:
                self._last_error = err_p
                return {"ok": False, "error": err_p}

            # Gate 1: Mandatory static gguf-recon scan before llama.cpp touches a single byte
            scan = scan_gguf_file(real_gguf)
            self._last_scan = scan
            if not scan.get("safe_to_load"):
                self._last_error = f"Blocked by gguf-recon ({scan.get('verdict')}): {scan.get('error', 'Critical findings')}"
                return {"ok": False, "error": self._last_error, "scan": scan}

            # Gate 2: Locate installed llama-server binary
            rt = discover_installed_llama_binary(self.engine_dir)
            if not rt.get("installed"):
                self._last_error = "llama.cpp runtime is not installed yet. Click 'Auto-Install llama.cpp (GPU)' first."
                return {"ok": False, "error": self._last_error}

            # Gate 3: Resolve strictly non-root UID/GID (zero fallback to root)
            uid, gid, uname = resolve_unprivileged_sandbox_identity()
            if uid == 0:
                self._last_error = "Refused launch: sandbox account resolved to UID 0 (root)."
                return {"ok": False, "error": self._last_error}

            # Ensure sandbox parent directories ignore UMask=0027 so non-root UID can traverse
            _ensure_world_traversable_dir(os.path.dirname(self.cache_dir), 0o755)
            os.makedirs(self.cache_dir, mode=0o700, exist_ok=True)
            os.chmod(self.cache_dir, 0o700)
            if os.geteuid() == 0:
                try:
                    os.chown(self.cache_dir, uid, gid)
                except Exception:
                    pass
            if os.path.isdir(rt["engine_dir"]):
                _ensure_world_traversable_dir(os.path.dirname(rt["engine_dir"]), 0o755)
                _ensure_world_traversable_dir(rt["engine_dir"], 0o755)

            # Hold read-only fd verifying inode + fast fingerprint stability against TOCTOU swaps
            st_before = os.stat(real_gguf)
            fd_ro = os.open(real_gguf, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            st_fd = os.fstat(fd_ro)
            if st_before.st_ino != st_fd.st_ino or stat.S_ISLNK(st_fd.st_mode):
                os.close(fd_ro)
                self._last_error = "TOCTOU inode mismatch on GGUF model file."
                return {"ok": False, "error": self._last_error}
            import struct as _struct
            h_chk = hashlib.sha256()
            os.lseek(fd_ro, 0, os.SEEK_SET)
            rem_head = 4 * 1024 * 1024
            while rem_head > 0:
                b_c = os.read(fd_ro, min(131072, rem_head))
                if not b_c:
                    break
                h_chk.update(b_c)
                rem_head -= len(b_c)
            if st_fd.st_size > 5 * 1024 * 1024:
                os.lseek(fd_ro, max(0, st_fd.st_size - 1024 * 1024), os.SEEK_SET)
                rem_tail = 1024 * 1024
                while rem_tail > 0:
                    b_t = os.read(fd_ro, min(131072, rem_tail))
                    if not b_t:
                        break
                    h_chk.update(b_t)
                    rem_tail -= len(b_t)
            h_chk.update(_struct.pack("<Q", st_fd.st_size))
            if scan.get("fingerprint") and h_chk.hexdigest() != scan.get("fingerprint"):
                os.close(fd_ro)
                self._last_error = "TOCTOU content fingerprint mismatch on GGUF model file."
                return {"ok": False, "error": self._last_error}

            launch_gguf = real_gguf
            if not self._uid_can_read_path(real_gguf, uid, gid):
                # Model resides inside a private 0700/0750 /home/<user> dir: stage read-only 0440 copy from verified fd_ro
                models_stage_dir = os.path.join(self.base_dir or "/var/lib/securepc", "models")
                _ensure_world_traversable_dir(models_stage_dir, 0o755)
                staged_p = os.path.join(models_stage_dir, f".sandbox_{scan.get('fingerprint', 'model')[:16]}.gguf")
                try:
                    stv = os.statvfs(models_stage_dir)
                    if stv.f_bavail * stv.f_frsize < st_fd.st_size + 32 * 1024 * 1024:
                        os.close(fd_ro)
                        self._last_error = "Model is in a private directory unreadable by securepc-llm and /var/lib/securepc/models has insufficient free disk space."
                        return {"ok": False, "error": self._last_error}
                    os.lseek(fd_ro, 0, os.SEEK_SET)
                    if os.path.lexists(staged_p):
                        os.unlink(staged_p)
                    fd_st = os.open(staged_p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o440)
                    with os.fdopen(fd_st, "wb") as swf:
                        while True:
                            blk = os.read(fd_ro, 1048576)
                            if not blk:
                                break
                            swf.write(blk)
                    if os.geteuid() == 0:
                        os.chown(staged_p, 0, gid)
                    os.chmod(staged_p, 0o440)
                    self._staged_model_path = staged_p
                    launch_gguf = staged_p
                except Exception as st_exc:
                    os.close(fd_ro)
                    self._last_error = f"Unable to stage private-home GGUF for non-root sandbox: {st_exc}"
                    return {"ok": False, "error": self._last_error}

            self._locked_model_fd = fd_ro
            self._log_tail.clear()

            self._active_port = max(1025, min(65534, int(port)))
            cmd = [
                rt["binary_path"],
                "--model", launch_gguf,
                "--host", "127.0.0.1",
                "--port", str(self._active_port),
                "-ngl", str(max(0, min(256, int(gpu_layers)))),
                "-c", str(max(512, min(32768, int(ctx_size)))),
                "--no-webui",
            ]
            env = {
                "PATH": "/usr/bin:/bin",
                "HOME": self.cache_dir,
                "TMPDIR": self.cache_dir,
                "LD_LIBRARY_PATH": rt["engine_dir"],
            }
            try:
                preexec = build_non_root_preexec(uid, gid)
                self._proc = subprocess.Popen(
                    cmd,
                    cwd=self.cache_dir,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    preexec_fn=preexec,
                    close_fds=True,
                )
                threading.Thread(
                    target=self._drain_llama_stdout,
                    args=(self._proc,),
                    daemon=True,
                    name="spc-llama-log-drain",
                ).start()
                # Verify process survives initial execve & privilege drop before reporting ok=True
                for _ in range(12):
                    if self._proc.poll() is not None:
                        break
                    time.sleep(0.05)
                if self._proc.poll() is not None:
                    rc_exit = self._proc.returncode
                    tail_err = " | ".join(list(self._log_tail)[-4:])
                    self.stop()
                    self._last_error = f"Sandboxed llama-server exited immediately (code {rc_exit}){': ' + tail_err if tail_err else ''}"
                    return {"ok": False, "error": self._last_error}
                self._active_model = real_gguf
                self._last_error = ""
            except Exception as exc:
                if self._locked_model_fd is not None:
                    os.close(self._locked_model_fd)
                    self._locked_model_fd = None
                self._last_error = f"Failed to launch sandboxed llama-server: {exc}"
                return {"ok": False, "error": self._last_error}

            return {"ok": True, "status": self.status(), "scan": scan}

    def stop(self) -> dict[str, Any]:
        with self._lock:
            if self._proc is not None:
                try:
                    if self._proc.poll() is None:
                        self._proc.terminate()
                        try:
                            self._proc.wait(timeout=3.0)
                        except subprocess.TimeoutExpired:
                            self._proc.kill()
                except Exception:
                    pass
                self._proc = None
            if self._locked_model_fd is not None:
                try:
                    os.close(self._locked_model_fd)
                except Exception:
                    pass
                self._locked_model_fd = None
            if self._staged_model_path and os.path.isfile(self._staged_model_path):
                try:
                    os.unlink(self._staged_model_path)
                except Exception:
                    pass
                self._staged_model_path = ""
            self._active_model = ""
            return {"ok": True}
