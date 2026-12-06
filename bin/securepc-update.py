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
TAGS_API_URL = f"https://api.github.com/repos/{REPO_OWNER}/{REPO_NAME}/tags?per_page=10"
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


def fetch_github_version() -> str:
    try:
        raw = https_get_bytes(RAW_VERSION_URL, timeout=12.0, max_bytes=4096).decode("utf-8", errors="strict").strip()
        v = raw.splitlines()[0].strip().lstrip("v")
        parse_semver(v)
        return v
    except Exception as primary_err:
        try:
            tags_raw = https_get_bytes(TAGS_API_URL, timeout=12.0, max_bytes=262144).decode("utf-8", errors="strict")
            tags = json.loads(tags_raw)
            best_tuple = None
            best_str = None
            if isinstance(tags, list):
                for item in tags:
                    name = str((item or {}).get("name") or "").strip()
                    try:
                        tup = parse_semver(name)
                        if best_tuple is None or tup > best_tuple:
                            best_tuple = tup
                            best_str = f"{tup[0]}.{tup[1]}.{tup[2]}"
                    except ValueError:
                        continue
            if best_str:
                return best_str
        except Exception:
            pass
        raise RuntimeError(f"Unable to query version from GitHub ({REPO_OWNER}/{REPO_NAME}): {primary_err}") from primary_err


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
        try:
            tf.extractall(path=real_dest, filter="data")
        except TypeError:
            tf.extractall(path=real_dest)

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
    args = parser.parse_args()

    local_ver = read_local_version()
    print(f"Checking official GitHub repository ({REPO_OWNER}/{REPO_NAME})...")
    try:
        remote_ver = fetch_github_version()
    except Exception as exc:
        print(f"[!] Update check failed: {exc}", file=sys.stderr)
        return 1

    local_tup = parse_semver(local_ver)
    remote_tup = parse_semver(remote_ver)

    print(f"  - Installed version: v{local_ver}")
    print(f"  - GitHub version:    v{remote_ver}")

    if remote_tup <= local_tup and not args.force:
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
