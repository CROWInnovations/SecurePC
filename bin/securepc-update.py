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
    for vf in ("/usr/local/lib/securepc/VERSION", os.path.join(base_dir, "VERSION")):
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
    args = parser.parse_args()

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

        print(f"\n[+] SecurePC successfully updated to v{dl_ver} (existing /etc/securepc policies & logs preserved).")
        return 0
    except Exception as exc:
        print(f"[!] Update failed: {exc}", file=sys.stderr)
        return 1
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
