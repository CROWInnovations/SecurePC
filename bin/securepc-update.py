#!/usr/bin/env python3
"""
SecurePC — Direct GitHub Version Checker & In-Place Updater
Author:  CROW Innovations (https://crowinnovations.com)
License: GNU General Public License v3.0 (GPL-3.0)
GitHub:  https://github.com/CROWInnovations/SecurePC

Reaches out directly over verified HTTPS to the official SecurePC GitHub
repository, compares the published version against the locally installed
version, and updates the installed SecurePC runtime in place when newer
(preserving /etc/securepc/* customizations and /var/log/securepc/* logs).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request

REPO_OWNER = "CROWInnovations"
REPO_NAME = "SecurePC"
BRANCH = "main"

RAW_VERSION_URL = f"https://raw.githubusercontent.com/{REPO_OWNER}/{REPO_NAME}/{BRANCH}/VERSION"
TAGS_API_URL = f"https://api.github.com/repos/{REPO_OWNER}/{REPO_NAME}/tags?per_page=25"
RELEASES_API_URL = f"https://api.github.com/repos/{REPO_OWNER}/{REPO_NAME}/releases/latest"
REPO_WEB_URL = f"https://github.com/{REPO_OWNER}/{REPO_NAME}"
TARBALL_URL = f"https://codeload.github.com/{REPO_OWNER}/{REPO_NAME}/tar.gz/refs/heads/{BRANCH}"

SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")
MAX_ARCHIVE_BYTES = 150 * 1024 * 1024  # 150 MiB safety cap


def parse_semver(ver_str: str) -> tuple[int, int, int]:
    m = SEMVER_RE.match((ver_str or "").strip())
    if not m:
        raise ValueError(f"Invalid semantic version string: {ver_str!r}")
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def read_local_version() -> str:
    script_dir = os.path.dirname(os.path.abspath(__file__))
    base_dir = os.path.dirname(script_dir)
    for vf in (os.path.join(base_dir, "VERSION"), "/usr/local/lib/securepc/VERSION"):
        if os.path.isfile(vf):
            try:
                with open(vf, "r", encoding="utf-8") as f:
                    v = f.readline().strip().lstrip("v")
                    parse_semver(v)
                    return v
            except Exception:
                pass
    return "0.0.0"


def https_get_bytes(url: str, timeout: float = 15.0, max_bytes: int = MAX_ARCHIVE_BYTES) -> bytes:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "SecurePC-Updater",
            "Accept": "application/vnd.github+json, text/plain, */*",
        },
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        data = resp.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise RuntimeError(f"Remote payload exceeded safety cap ({max_bytes} bytes)")
        return data


def fetch_github_version() -> tuple[str, str, str]:
    """Return (best_version_str, source_label, release_url) using strict SemVer comparison."""
    candidates: list[tuple[tuple[int, int, int], str, str, str]] = []
    primary_err = None

    # 1. Check canonical VERSION file on main branch
    try:
        raw = https_get_bytes(RAW_VERSION_URL, timeout=10.0, max_bytes=4096).decode("utf-8", errors="strict").strip()
        v = raw.splitlines()[0].strip().lstrip("v")
        tup = parse_semver(v)
        candidates.append((tup, f"{tup[0]}.{tup[1]}.{tup[2]}", "github:main/VERSION", REPO_WEB_URL))
    except Exception as exc:
        primary_err = exc

    # 2. Check GitHub Tags API for highest SemVer release tag
    try:
        tags_raw = https_get_bytes(TAGS_API_URL, timeout=10.0, max_bytes=262144).decode("utf-8", errors="strict")
        tags = json.loads(tags_raw)
        if isinstance(tags, list):
            for item in tags:
                name = str((item or {}).get("name") or "").strip()
                try:
                    tup = parse_semver(name)
                    v_norm = f"{tup[0]}.{tup[1]}.{tup[2]}"
                    candidates.append((tup, v_norm, f"github:tag/{name}", f"{REPO_WEB_URL}/releases/tag/{name}"))
                except ValueError:
                    continue
    except Exception as exc:
        if primary_err is None:
            primary_err = exc

    if not candidates:
        raise RuntimeError(f"Unable to query version from GitHub ({REPO_OWNER}/{REPO_NAME}): {primary_err}")

    candidates.sort(key=lambda x: x[0], reverse=True)
    _, best_ver, best_src, best_url = candidates[0]
    return best_ver, best_src, best_url


def check_for_updates() -> dict:
    """Compare installed SemVer against GitHub SemVer and return structured metadata."""
    import datetime

    local_ver = read_local_version()
    local_tup = parse_semver(local_ver)
    remote_ver, source, release_url = fetch_github_version()
    remote_tup = parse_semver(remote_ver)

    if remote_tup > local_tup:
        relation = "update_available"
        update_available = True
    elif remote_tup == local_tup:
        relation = "up_to_date"
        update_available = False
    else:
        relation = "ahead_of_github"
        update_available = False

    return {
        "ok": True,
        "repo": f"{REPO_OWNER}/{REPO_NAME}",
        "repo_url": REPO_WEB_URL,
        "release_url": release_url,
        "source": source,
        "local_version": local_ver,
        "remote_version": remote_ver,
        "update_available": update_available,
        "relation": relation,
        "checked_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
    }


def safe_extract_tarball(tar_path: str, dest_dir: str) -> str:
    real_dest = os.path.realpath(dest_dir)
    top_dirs = set()
    with tarfile.open(tar_path, "r:gz") as tf:
        for member in tf.getmembers():
            if not member.name or member.name.startswith("/") or ".." in member.name.split("/"):
                raise RuntimeError(f"Refusing unsafe archive member path: {member.name!r}")
            if member.issym() or member.islnk() or member.ischr() or member.isblk() or member.isfifo():
                raise RuntimeError(f"Refusing special or link archive member: {member.name!r}")
            target_path = os.path.realpath(os.path.join(real_dest, member.name))
            if target_path != real_dest and not target_path.startswith(real_dest + os.sep):
                raise RuntimeError(f"Archive path traversal blocked: {member.name!r}")
            top_dirs.add(member.name.split("/", 1)[0])
        # SECUREPC_FULL_AUDIT_PATCH_V13: Explicit member-by-member stream extraction (Python 3.9-3.14 & Bandit B202 clean)
        for member in tf.getmembers():
            out_p = os.path.realpath(os.path.join(real_dest, member.name))
            if member.isdir():
                os.makedirs(out_p, mode=0o755, exist_ok=True)
            elif member.isfile():
                os.makedirs(os.path.dirname(out_p), mode=0o755, exist_ok=True)
                src_f = tf.extractfile(member)
                if src_f is not None:
                    with src_f, open(out_p, "wb") as dst_f:
                        shutil.copyfileobj(src_f, dst_f)
                os.chmod(out_p, 0o755 if (member.mode & 0o111) else 0o644)

    if len(top_dirs) == 1:
        cand = os.path.join(real_dest, next(iter(top_dirs)))
        if os.path.isdir(cand):
            return cand
    return real_dest


PROTECTED_DATA_PREFIXES = (
    "/etc/securepc",
    "/var/log/securepc",
    "/var/lib/securepc/keys",
    "/var/lib/securepc/hardening",
    "/var/lib/securepc/llm",
    "/var/lib/securepc/llm-sandbox",
    "/var/lib/securepc/comms",
    "/var/lib/securepc/os_telemetry",
    "/var/lib/securepc/reports",
    "/var/lib/securepc/models",
    "/var/lib/securepc/engine",
    "/var/lib/securepc/ui_prefs",
    "/var/lib/securepc/quarantine",
    "/var/lib/securepc/backups",
)


def _is_protected_user_data_path(path: str) -> bool:
    norm = os.path.normpath(os.path.abspath(path))
    if norm.startswith("/var/lib/securepc/events.db"):
        return True
    for pfx in PROTECTED_DATA_PREFIXES:
        if norm == pfx or norm.startswith(pfx + os.sep):
            return True
    return False


def _remove_tree_no_follow(path: str) -> int:
    """Remove a file, symlink, or directory tree without ever following directory symlinks."""
    if _is_protected_user_data_path(path):
        return 0
    try:
        st = os.lstat(path)
    except OSError:
        return 0
    import stat as stat_mod
    if stat_mod.S_ISLNK(st.st_mode) or not stat_mod.S_ISDIR(st.st_mode):
        try:
            os.unlink(path)
            return 1
        except OSError:
            return 0
    cnt = 0
    try:
        for entry in list(os.scandir(path)):
            cnt += _remove_tree_no_follow(entry.path)
        os.rmdir(path)
        cnt += 1
    except OSError:
        pass
    return cnt


def compute_expected_release_files(src_dir: str) -> dict[str, set[str]]:
    """Compute exact expected file basenames for install_root, bin/, web/, and shipped lists/."""
    src_bin = os.path.join(src_dir, "bin")
    src_web = os.path.join(src_dir, "web")
    src_lists = os.path.join(src_dir, "lists")

    bin_files: set[str] = set()
    if os.path.isdir(src_bin):
        for entry in os.scandir(src_bin):
            if entry.is_file(follow_symlinks=False) and not entry.name.startswith(".") and not entry.name.endswith((".pyc", ".pyo")):
                bin_files.add(entry.name)

    web_files: set[str] = set()
    if os.path.isdir(src_web):
        for entry in os.scandir(src_web):
            if entry.is_file(follow_symlinks=False) and not entry.name.startswith("."):
                web_files.add(entry.name)
    if os.path.isfile(os.path.join(src_dir, "securepc_banner.jpg")):
        web_files.add("banner.jpg")

    shipped_lists: set[str] = set()
    if os.path.isdir(src_lists):
        for entry in os.scandir(src_lists):
            if entry.is_file(follow_symlinks=False) and entry.name.endswith((".txt", ".tsv", ".bin", ".bin.gz", ".json")):
                shipped_lists.add(entry.name)

    root_entries = {"bin", "web", "VERSION", "uninstall.sh", ".install-manifest.json"}
    return {
        "root": root_entries,
        "bin": bin_files,
        "web": web_files,
        "shipped_lists": shipped_lists,
    }


def write_install_manifest(src_dir: str, install_root: str, lists_dir: str = "") -> dict:
    """Persist 0600 root-owned release manifest so future updates prune retired files deterministically."""
    expected = compute_expected_release_files(src_dir)
    ver_s = "0.0.0"
    vf = os.path.join(src_dir, "VERSION")
    if os.path.isfile(vf):
        try:
            with open(vf, "r", encoding="utf-8") as f:
                ver_s = f.readline().strip().lstrip("v") or ver_s
        except Exception:
            pass
    manifest = {
        "schema": 1,
        "version": ver_s,
        "install_root": os.path.normpath(os.path.abspath(install_root)),
        "lists_dir": os.path.normpath(os.path.abspath(lists_dir)) if lists_dir else "",
        "bin_files": sorted(expected["bin"]),
        "web_files": sorted(expected["web"]),
        "shipped_lists": sorted(expected["shipped_lists"]),
    }
    os.makedirs(install_root, mode=0o755, exist_ok=True)
    m_path = os.path.join(install_root, ".install-manifest.json")
    tmp_p = m_path + f".tmp-{os.getpid()}"
    fd = os.open(tmp_p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as wf:
        json.dump(manifest, wf, indent=2, sort_keys=True)
    os.replace(tmp_p, m_path)
    return manifest


def cleanup_obsolete_installed_files(
    src_dir: str,
    install_root: str = "/usr/local/lib/securepc",
    lists_dir: str = "/var/lib/securepc/lists",
) -> dict:
    """
    Prune obsolete runtime files, retired shipped list files, and stale `__pycache__/*.pyc`
    bytecode left over from earlier SecurePC versions without ever touching `/etc/securepc`,
    PQC keys, SQLCipher databases, models, or `/var/log/securepc`.
    """
    import time

    real_root = os.path.normpath(os.path.abspath(install_root))
    real_lists = os.path.normpath(os.path.abspath(lists_dir)) if lists_dir else ""
    expected = compute_expected_release_files(src_dir)

    # Sanity check: never prune if source release or newly installed sentinels are missing/empty
    sentinels = (
        os.path.join(real_root, "bin", "securepc"),
        os.path.join(real_root, "bin", "securepc-monitor.py"),
        os.path.join(real_root, "bin", "securepc-console.py"),
        os.path.join(real_root, "bin", "securepc-admin-helper"),
        os.path.join(real_root, "web", "index.html"),
        os.path.join(real_root, "web", "app.js"),
    )
    if not expected["bin"] or not expected["web"]:
        return {"ok": False, "removed_paths": [], "removed_pycache": 0, "error": "Source release tree incomplete"}
    for sp in sentinels:
        if not os.path.isfile(sp) or os.path.getsize(sp) == 0:
            return {"ok": False, "removed_paths": [], "removed_pycache": 0, "error": f"Sentinel missing: {sp}"}

    removed_paths: list[str] = []
    removed_pycache = 0

    # 0. Check prior .install-manifest.json for retired shipped_lists in /var/lib/securepc/lists
    prev_manifest_path = os.path.join(real_root, ".install-manifest.json")
    if os.path.isfile(prev_manifest_path) and not os.path.islink(prev_manifest_path):
        try:
            with open(prev_manifest_path, "r", encoding="utf-8") as mf:
                prev_m = json.load(mf)
            if isinstance(prev_m, dict) and real_lists and os.path.isdir(real_lists):
                old_lists = set(prev_m.get("shipped_lists") or [])
                retired_lists = old_lists - expected["shipped_lists"]
                for rl in sorted(retired_lists):
                    if "/" in rl or "\\" in rl or rl in (".", ".."):
                        continue
                    cand_l = os.path.join(real_lists, rl)
                    if os.path.lexists(cand_l) and not _is_protected_user_data_path(cand_l):
                        if _remove_tree_no_follow(cand_l) > 0:
                            removed_paths.append(cand_l)
        except Exception:
            pass

    # 1. Prune top-level /usr/local/lib/securepc entries not in expected["root"]
    if os.path.isdir(real_root) and not os.path.islink(real_root):
        for entry in list(os.scandir(real_root)):
            if entry.name in expected["root"]:
                continue
            if entry.name == "__pycache__" or entry.name.endswith((".pyc", ".pyo")):
                removed_pycache += _remove_tree_no_follow(entry.path)
            else:
                if _remove_tree_no_follow(entry.path) > 0:
                    removed_paths.append(entry.path)

    # 2. Prune /usr/local/lib/securepc/bin (including stale __pycache__/*.pyc and retired modules)
    dest_bin = os.path.join(real_root, "bin")
    if os.path.isdir(dest_bin) and not os.path.islink(dest_bin):
        for entry in list(os.scandir(dest_bin)):
            if entry.name == "__pycache__" or entry.name.endswith((".pyc", ".pyo")):
                removed_pycache += _remove_tree_no_follow(entry.path)
                continue
            if entry.name not in expected["bin"]:
                if _remove_tree_no_follow(entry.path) > 0:
                    removed_paths.append(entry.path)

    # 3. Prune /usr/local/lib/securepc/web (any retired .js/.css/.html/.png/subdir)
    dest_web = os.path.join(real_root, "web")
    if os.path.isdir(dest_web) and not os.path.islink(dest_web):
        for entry in list(os.scandir(dest_web)):
            if entry.name == "__pycache__" or entry.name.endswith((".pyc", ".pyo")):
                removed_pycache += _remove_tree_no_follow(entry.path)
                continue
            if entry.name not in expected["web"]:
                if _remove_tree_no_follow(entry.path) > 0:
                    removed_paths.append(entry.path)

    # 4. Clean up orphaned /tmp/securepc-update-* staging dirs older than 2 hours (never touching active src_dir)
    active_tmp_abs = os.path.normpath(os.path.abspath(src_dir))
    if os.path.isdir("/tmp"):
        now_t = time.time()
        try:
            for entry in list(os.scandir("/tmp")):
                if not entry.name.startswith("securepc-update-"):
                    continue
                ep = os.path.normpath(os.path.abspath(entry.path))
                if active_tmp_abs == ep or active_tmp_abs.startswith(ep + os.sep):
                    continue
                try:
                    st_t = entry.stat(follow_symlinks=False)
                    if st_t.st_uid == os.geteuid() and (now_t - st_t.st_mtime) > 7200:
                        _remove_tree_no_follow(ep)
                except OSError:
                    pass
        except OSError:
            pass

    write_install_manifest(src_dir, real_root, real_lists)
    return {
        "ok": True,
        "removed_paths": removed_paths,
        "removed_count": len(removed_paths),
        "removed_pycache": removed_pycache,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="securepc update",
        description="Check GitHub for a newer SecurePC release and update the local installation.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Only check whether a newer version is available on GitHub without installing",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Download and reinstall from GitHub even if the installed version matches",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON status when used with --check",
    )
    parser.add_argument("--cleanup-installed", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--write-manifest", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--src-dir", default="", help=argparse.SUPPRESS)
    parser.add_argument("--install-root", default="/usr/local/lib/securepc", help=argparse.SUPPRESS)
    parser.add_argument("--lists-dir", default="/var/lib/securepc/lists", help=argparse.SUPPRESS)
    args = parser.parse_args()

    if args.write_manifest:
        src_d = args.src_dir or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        write_install_manifest(src_d, args.install_root, args.lists_dir)
        return 0

    if args.cleanup_installed:
        src_d = args.src_dir or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        rep = cleanup_obsolete_installed_files(src_d, args.install_root, args.lists_dir)
        if rep.get("removed_count", 0) > 0 or rep.get("removed_pycache", 0) > 0:
            print(
                f"    Cleaned up {rep.get('removed_count', 0)} obsolete file(s) and "
                f"{rep.get('removed_pycache', 0)} stale bytecode cache entry(ies)."
            )
        return 0 if rep.get("ok") else 1

    try:
        info = check_for_updates()
    except Exception as exc:
        if args.json:
            print(json.dumps({"ok": False, "local_version": read_local_version(), "error": str(exc)}))
        else:
            print(f"[!] Update check failed: {exc}", file=sys.stderr)
        return 1

    local_ver = info["local_version"]
    remote_ver = info["remote_version"]
    local_tup = parse_semver(local_ver)
    remote_tup = parse_semver(remote_ver)

    if args.json and args.check:
        print(json.dumps(info))
        return 0

    print(f"Checking official GitHub repository ({REPO_OWNER}/{REPO_NAME})...")
    print(f"  - Installed version: v{local_ver}")
    print(f"  - GitHub version:    v{remote_ver} ({info['source']})")

    if remote_tup <= local_tup and not args.force:
        if remote_tup < local_tup:
            print(f"Local SecurePC (v{local_ver}) is newer than GitHub (v{remote_ver}).")
        else:
            print(f"SecurePC is already up to date (v{local_ver}).")
        return 0

    if args.check:
        print(f"Update available: v{local_ver} -> v{remote_ver} (run 'sudo securepc --update' to install).")
        return 0

    if os.geteuid() != 0:
        print("Elevating privileges with sudo to install update...")
        cmd = ["sudo", sys.executable, "-I", os.path.abspath(__file__)]
        if args.force:
            cmd.append("--force")
        return subprocess.call(cmd)

    action_lbl = f"Updating SecurePC v{local_ver} -> v{remote_ver}" if remote_tup > local_tup else f"Reinstalling SecurePC v{remote_ver}"
    print(f"==> {action_lbl} from https://github.com/{REPO_OWNER}/{REPO_NAME} ...")

    tmp_root = tempfile.mkdtemp(prefix="securepc-update-")
    os.chmod(tmp_root, 0o700)
    try:
        archive_path = os.path.join(tmp_root, "securepc.tar.gz")
        blob = https_get_bytes(TARBALL_URL, timeout=60.0)
        with open(archive_path, "wb") as af:
            af.write(blob)

        extract_root = os.path.join(tmp_root, "src")
        os.makedirs(extract_root, mode=0o700, exist_ok=True)
        src_dir = safe_extract_tarball(archive_path, extract_root)

        installer = os.path.join(src_dir, "install.sh")
        ver_file = os.path.join(src_dir, "VERSION")
        if not os.path.isfile(installer):
            raise RuntimeError("Downloaded archive is missing install.sh")
        if os.path.isfile(ver_file):
            with open(ver_file, "r", encoding="utf-8") as vf:
                dl_ver = vf.readline().strip().lstrip("v")
            parse_semver(dl_ver)
        else:
            dl_ver = remote_ver

        os.chmod(installer, 0o755)
        rc = subprocess.call(["/bin/bash", installer], cwd=src_dir)
        if rc != 0:
            print(f"[!] Installer exited with status {rc}.", file=sys.stderr)
            return rc

        clean_rep = cleanup_obsolete_installed_files(src_dir, "/usr/local/lib/securepc", "/var/lib/securepc/lists")
        extra_clean = (
            f"; removed {clean_rep['removed_count']} retired file(s)"
            if clean_rep.get("removed_count", 0) > 0
            else ""
        )
        print(f"\n[+] SecurePC successfully updated to v{dl_ver} (existing /etc/securepc policies & logs preserved{extra_clean}).")
        return 0
    except Exception as exc:
        print(f"[!] Update failed: {exc}", file=sys.stderr)
        return 1
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
