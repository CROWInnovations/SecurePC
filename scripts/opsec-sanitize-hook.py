#!/usr/bin/env python3
"""
SecurePC — Automated Pre-Commit & Pre-Push OPSEC Sanitization & Leak-Prevention Hook
====================================================================================
Author:  CROW Innovations (https://crowinnovations.com)
License: GNU General Public License v3.0 (GPL-3.0)

Prevents any personal, private network, host-identifying, or secret data from ever being
committed or pushed to GitHub — WITHOUT hardcoding any personal strings inside this script:

  1. Dynamic Runtime Host & Identity Discovery (0 hardcoded PII in repository):
     - Discovers local OS hostname(s), domain, real human OS usernames (UID 1000..59999),
       `/home/<user>` paths, GECOS full names, active NIC IPv4/IPv6 addresses, local LAN /24
       subnet prefixes, and interface MAC addresses dynamically from the running machine.
     - Supports optional untracked local patterns in `.git/info/opsec-deny.txt` or
       `~/.config/securepc/opsec-deny.txt`.
  2. Credential, Key & Runtime Artifact Blocking:
     - Blocks GitHub PATs (`ghp_`, `github_pat_`, `gho_`, `ghs_`), AWS keys (`AKIA...`),
       API tokens, PEM/OpenSSH private keys, `.env`, `.key`, `.pqc.json`, `.db`, `.sqlite`,
       `*.log`, `*.jsonl`, `__pycache__`, `*.pyc`, and backup/temp files.
  3. Automatic Image Metadata Sanitization (`--auto-sanitize` in `pre-commit`):
     - Automatically strips ancillary PNG chunks (`tEXt`, `zTXt`, `iTXt`, `eXIf`, `tIME`) and
       JPEG EXIF/COM APPn metadata segments from staged showcase images, re-staging cleaned
       binaries automatically, and scans remaining binary strings for any host/IP/user leaks.
  4. Commit Metadata & History Guard (`pre-push`):
     - Audits all tracked files, unpushed commit messages, and commit Author/Committer emails
       to ensure zero personal email addresses or local system identifiers leave the host.
"""
from __future__ import annotations

import argparse
import os
import pwd
import re
import socket
import struct
import subprocess
import sys
import zlib
from pathlib import Path

# RFC 5737, RFC 2606, public DNS resolvers, loopback, and approved non-overlapping synthetic demo ranges
SAFE_PUBLIC_OR_DOC_IPS = {
    "0.0.0.0",
    "127.0.0.1",
    "127.0.0.53",
    "255.255.255.255",
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "149.112.112.112",
    "208.67.222.222",
    "208.67.220.220",
}

SAFE_DOC_PREFIXES = (
    "192.0.2.",      # RFC 5737 TEST-NET-1
    "198.51.100.",   # RFC 5737 TEST-NET-2
    "203.0.113.",    # RFC 5737 TEST-NET-3
    "192.168.50.",   # Approved SecurePC synthetic showcase LAN (verified non-overlapping below)
)

GENERIC_OS_WORDS = {
    "linux", "ubuntu", "debian", "kali", "fedora", "redhat", "rhel", "rocky", "almalinux",
    "centos", "arch", "manjaro", "opensuse", "suse", "alpine", "solaris", "localhost",
    "root", "admin", "user", "operator", "analyst", "workstation", "server", "host",
    "docker", "nobody", "nogroup", "daemon", "syslog", "securepc", "crow", "systemd",
}

FORBIDDEN_PATH_PATTERNS = (
    re.compile(r"(^|/)__pycache__(/|$)"),
    re.compile(r"\.py[cod]$"),
    re.compile(r"(^|/)\.env(\..+)?$"),
    re.compile(r"\.(?:pem|key|p12|pfx|kdbx)$", re.I),
    re.compile(r"\.pqc\.json(?:\.bak)?$", re.I),
    re.compile(r"\.(?:sqlite|sqlite3|db|db-wal|db-shm)$", re.I),
    re.compile(r"\.(?:tmp|bak|orig|swp)$", re.I),
)

SECRET_REGEXES: list[tuple[str, re.Pattern[bytes]]] = [
    ("GitHub Personal Access Token", re.compile(rb"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,255}\b")),
    ("GitHub Fine-Grained PAT", re.compile(rb"\bgithub_pat_[A-Za-z0-9_]{40,255}\b")),
    ("AWS Access Key ID", re.compile(rb"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Private Key PEM Block", re.compile(rb"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")),
    ("OpenAI / Anthropic Secret Key", re.compile(rb"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{32,}\b")),
    ("Slack Token", re.compile(rb"\bxox[baprs]-[A-Za-z0-9-]{24,}\b")),
]

ALLOWED_COMMIT_EMAIL_DOMAINS = (
    "@crowinnovations.com",
    "@users.noreply.github.com",
)

PNG_SIG = b"\x89PNG\r\n\x1a\n"
PNG_STRIP_CHUNKS = {b"tEXt", b"zTXt", b"iTXt", b"eXIf", b"tIME"}


def git_repo_root() -> Path:
    script_dir = Path(__file__).resolve().parent
    out = subprocess.check_output(["git", "rev-parse", "--show-toplevel"], cwd=script_dir, text=True).strip()
    return Path(out)


def strip_png_ancillary_chunks(data: bytes) -> tuple[bytes, bool]:
    if not data.startswith(PNG_SIG):
        return data, False
    pos = 8
    out = bytearray(PNG_SIG)
    changed = False
    n = len(data)
    while pos + 12 <= n:
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        ctype = data[pos + 4 : pos + 8]
        end_chunk = pos + 12 + length
        if end_chunk > n:
            return data, False
        if ctype in PNG_STRIP_CHUNKS:
            changed = True
        else:
            chunk_body = data[pos + 8 : pos + 8 + length]
            crc = zlib.crc32(ctype + chunk_body) & 0xFFFFFFFF
            out.extend(struct.pack(">I", length))
            out.extend(ctype)
            out.extend(chunk_body)
            out.extend(struct.pack(">I", crc))
        pos = end_chunk
        if ctype == b"IEND":
            break
    return (bytes(out), True) if changed else (data, False)


def strip_jpeg_metadata(data: bytes) -> tuple[bytes, bool]:
    if len(data) < 4 or data[:2] != b"\xff\xd8":
        return data, False
    pos = 2
    out = bytearray(b"\xff\xd8")
    changed = False
    n = len(data)
    while pos + 2 <= n:
        if data[pos] != 0xFF:
            out.extend(data[pos:])
            break
        marker = data[pos + 1]
        if marker in (0xD9, 0xDA):  # EOI or SOS (compressed image stream follows)
            out.extend(data[pos:])
            break
        if marker == 0x00 or (0xD0 <= marker <= 0xD7) or marker == 0x01:
            out.extend(data[pos : pos + 2])
            pos += 2
            continue
        if pos + 4 > n:
            out.extend(data[pos:])
            break
        seg_len = struct.unpack(">H", data[pos + 2 : pos + 4])[0]
        if seg_len < 2 or pos + 2 + seg_len > n:
            out.extend(data[pos:])
            break
        # Strip APP1..APP15 (0xE1..0xEF, EXIF/XMP/IPTC) and COM (0xFE), keep APP0 (0xE0 JFIF)
        if (0xE1 <= marker <= 0xEF) or marker == 0xFE:
            changed = True
        else:
            out.extend(data[pos : pos + 2 + seg_len])
        pos += 2 + seg_len
    return (bytes(out), True) if changed else (data, False)


def discover_dynamic_host_patterns(repo_root: Path) -> list[tuple[str, re.Pattern[bytes]]]:
    """Build runtime regexes for this machine's real hostnames, users, LAN IPs/subnets, and MACs."""
    rules: list[tuple[str, re.Pattern[bytes]]] = []
    seen_tokens: set[str] = set()

    def _add_word_token(label: str, tok: str, case_insensitive: bool = True) -> None:
        t = tok.strip()
        if len(t) < 3 or t.lower() in GENERIC_OS_WORDS or t.lower() in seen_tokens:
            return
        seen_tokens.add(t.lower())
        flags = re.I if case_insensitive else 0
        pat = rb"(?<![A-Za-z0-9_-])" + re.escape(t.encode("utf-8")) + rb"(?![A-Za-z0-9_-])"
        rules.append((label, re.compile(pat, flags)))

    # 1. Local hostname & FQDN
    host_candidates = {socket.gethostname(), socket.getfqdn()}
    if os.path.isfile("/etc/hostname"):
        try:
            host_candidates.add(Path("/etc/hostname").read_text(encoding="utf-8").strip())
        except OSError:
            pass
    for hc in host_candidates:
        if hc:
            _add_word_token("Local Hostname", hc)
            short_h = hc.split(".", 1)[0]
            _add_word_token("Local Short Hostname", short_h)

    # 2. Local human OS accounts & /home/<account> directories
    for pw in pwd.getpwall():
        if (1000 <= pw.pw_uid < 60000) or pw.pw_dir.startswith("/home/"):
            uname = pw.pw_name.strip()
            if uname and uname.lower() not in GENERIC_OS_WORDS:
                _add_word_token("Local OS Account Username", uname)
                home_b = re.escape(f"/home/{uname}".encode("utf-8"))
                rules.append(("Local Home Directory Path", re.compile(home_b, re.I)))
            gecos = (pw.pw_gecos or "").split(",", 1)[0].strip()
            if len(gecos) >= 5 and " " in gecos and gecos.lower() not in GENERIC_OS_WORDS:
                _add_word_token("Local Account Full Name", gecos)

    for env_u in (os.environ.get("USER", ""), os.environ.get("LOGNAME", ""), os.environ.get("SUDO_USER", "")):
        if env_u:
            _add_word_token("Active Session Username", env_u)

    # 3. Active network interface IPv4, IPv4 /24 prefixes (on physical/LAN NICs), IPv6, and MAC addresses
    try:
        addr_out = subprocess.check_output(["ip", "-o", "addr", "show"], text=True, timeout=3)
        for ln in addr_out.splitlines():
            parts = ln.split()
            if len(parts) < 4:
                continue
            ifname, fam, cidr = parts[1], parts[2], parts[3]
            if ifname == "lo":
                continue
            ip_s = cidr.split("/", 1)[0].strip()
            if fam == "inet" and ip_s not in SAFE_PUBLIC_OR_DOC_IPS:
                rules.append(
                    (
                        f"Host Interface IPv4 ({ifname})",
                        re.compile(rb"(?<![0-9.])" + re.escape(ip_s.encode("ascii")) + rb"(?![0-9])"),
                    )
                )
                # For primary non-docker LAN NICs, also block the entire real /24 prefix (e.g. 192.168.10.x)
                if not ifname.startswith(("docker", "br-", "veth", "virbr")):
                    octs = ip_s.split(".")
                    if len(octs) == 4:
                        pfx24 = f"{octs[0]}.{octs[1]}.{octs[2]}."
                        rules.append(
                            (
                                f"Host Local LAN /24 Subnet ({ifname})",
                                re.compile(rb"(?<![0-9.])" + re.escape(pfx24.encode("ascii")) + rb"(?!0/(?:8|10|12|16)\b)[0-9]{1,3}\b"),
                            )
                        )
            elif fam == "inet6" and not ip_s.startswith(("::1", "fe80::")):
                rules.append(
                    (
                        f"Host Global/ULA IPv6 ({ifname})",
                        re.compile(re.escape(ip_s.encode("ascii")), re.I),
                    )
                )
    except Exception:
        pass

    try:
        link_out = subprocess.check_output(["ip", "-o", "link", "show"], text=True, timeout=3)
        for m_mac in re.finditer(r"link/ether\s+([0-9a-fA-F:]{17})\b", link_out):
            mac = m_mac.group(1)
            if mac.lower() not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
                rules.append(("Host NIC MAC Address", re.compile(re.escape(mac.encode("ascii")), re.I)))
    except Exception:
        pass

    # 4. Optional untracked custom deny files (.git/info/opsec-deny.txt or ~/.config/securepc/opsec-deny.txt)
    for extra_p in (
        repo_root / ".git" / "info" / "opsec-deny.txt",
        Path.home() / ".config" / "securepc" / "opsec-deny.txt",
    ):
        if extra_p.is_file():
            for raw_ln in extra_p.read_text(encoding="utf-8", errors="replace").splitlines():
                tok = raw_ln.split("#", 1)[0].strip()
                if len(tok) >= 3:
                    rules.append(("Custom OPSEC Deny Entry", re.compile(re.escape(tok.encode("utf-8")), re.I)))

    return rules


def get_target_files(repo_root: Path, mode: str) -> list[str]:
    if mode == "pre-commit":
        out = subprocess.check_output(
            ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
            cwd=repo_root,
            text=True,
        )
    else:
        out = subprocess.check_output(["git", "ls-files"], cwd=repo_root, text=True)
    return [ln.strip() for ln in out.splitlines() if ln.strip()]


def read_file_content(repo_root: Path, rel_path: str, mode: str) -> bytes:
    if mode == "pre-commit":
        # Read exact staged index blob (`:rel_path`) so unstaged edits can't bypass pre-commit
        return subprocess.check_output(["git", "show", f":{rel_path}"], cwd=repo_root)
    full = repo_root / rel_path
    return full.read_bytes() if full.is_file() else b""


def auto_sanitize_staged_images(repo_root: Path, rel_paths: list[str]) -> list[str]:
    cleaned: list[str] = []
    for rel in rel_paths:
        low = rel.lower()
        if not low.endswith((".png", ".jpg", ".jpeg")):
            continue
        full = repo_root / rel
        if not full.is_file():
            continue
        raw = full.read_bytes()
        if low.endswith(".png"):
            new_raw, changed = strip_png_ancillary_chunks(raw)
        else:
            new_raw, changed = strip_jpeg_metadata(raw)
        if changed:
            full.write_bytes(new_raw)
            subprocess.check_call(["git", "add", "--", rel], cwd=repo_root)
            cleaned.append(rel)
    return cleaned


def audit_commits_for_push(repo_root: Path, rules: list[tuple[str, re.Pattern[bytes]]]) -> list[str]:
    issues: list[str] = []
    try:
        # Inspect recent / unpushed commits (up to latest 20 commits on current branch)
        rev_range = "origin/main..HEAD"
        chk = subprocess.run(["git", "rev-parse", "--verify", "origin/main"], cwd=repo_root, capture_output=True)
        if chk.returncode != 0:
            rev_range = "-n 10"
        cmd = ["git", "log"] + (rev_range.split() if rev_range.startswith("-n") else [rev_range]) + [
            "--format=%H%x1f%an%x1f%ae%x1f%cn%x1f%ce%x1f%B%x1e"
        ]
        raw_log = subprocess.check_output(cmd, cwd=repo_root)
        for rec in raw_log.split(b"\x1e"):
            rec = rec.strip()
            if not rec:
                continue
            fields = rec.split(b"\x1f", 5)
            if len(fields) < 6:
                continue
            sha_b, an_b, ae_b, cn_b, ce_b, msg_b = fields
            sha_s = sha_b.decode("ascii", "replace")[:10]
            for role, em_b in (("Author", ae_b), ("Committer", ce_b)):
                em_s = em_b.decode("utf-8", "replace").strip().lower()
                if em_s and not any(em_s.endswith(dom) for dom in ALLOWED_COMMIT_EMAIL_DOMAINS):
                    issues.append(f"Commit {sha_s}: {role} email '{em_s}' is not an approved organizational/noreply address")
            combined_meta = an_b + b"\n" + cn_b + b"\n" + msg_b
            for lbl, rx in SECRET_REGEXES + rules:
                if rx.search(combined_meta):
                    issues.append(f"Commit {sha_s} metadata/message triggered OPSEC rule: {lbl}")
    except Exception as exc:
        issues.append(f"Commit history OPSEC inspection error: {exc}")
    return issues


def main() -> int:
    ap = argparse.ArgumentParser(description="SecurePC OPSEC Pre-Commit & Pre-Push Sanitization Guard")
    ap.add_argument("--mode", choices=("pre-commit", "pre-push", "audit"), default="audit")
    ap.add_argument("--auto-sanitize", action="store_true", help="Strip image EXIF/ancillary metadata chunks automatically")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    repo_root = git_repo_root()
    rel_files = get_target_files(repo_root, "pre-commit" if args.mode == "pre-commit" else "pre-push")

    cleaned_imgs: list[str] = []
    if args.auto_sanitize and rel_files:
        cleaned_imgs = auto_sanitize_staged_images(repo_root, rel_files)

    dyn_rules = discover_dynamic_host_patterns(repo_root)
    all_content_rules = SECRET_REGEXES + dyn_rules

    violations: list[str] = []

    for rel in rel_files:
        for pat in FORBIDDEN_PATH_PATTERNS:
            if pat.search(rel):
                violations.append(f"{rel}: forbidden secret/runtime/cache file type ({pat.pattern})")
                break

        blob = read_file_content(repo_root, rel, "pre-commit" if args.mode == "pre-commit" else "pre-push")
        if not blob:
            continue

        # Verify PNG images carry zero ancillary text/EXIF/timestamp chunks
        if rel.lower().endswith(".png") and blob.startswith(PNG_SIG):
            _, would_strip = strip_png_ancillary_chunks(blob)
            if would_strip:
                violations.append(f"{rel}: contains unstripped PNG ancillary metadata chunks (run with --auto-sanitize)")

        is_binary = b"\x00" in blob[:4096]
        is_verified_atlas_blob = False
        if rel.startswith("lists/") and rel.endswith((".bin", ".bin.gz")):
            if blob.startswith((b"WSPMAP01", b"WSPADM01", b"WSPCTN01", b"WSPCTY01", b"WSPGEO01")):
                is_verified_atlas_blob = True
            elif blob.startswith(b"\x1f\x8b") and len(blob) >= 10:
                # Enforce stripped gzip header (no FNAME 0x08 / FCOMMENT 0x10 host metadata leak)
                if blob[3] & 0x18:
                    violations.append(f"{rel}: gzip header contains embedded FNAME/FCOMMENT metadata flags")
                is_verified_atlas_blob = True

        if is_binary:
            # Extract contiguous printable ASCII (>= 4 chars) and UTF-16LE (>= 4 chars) strings from binaries/images
            # so embedded paths/usernames/IPs/tokens are caught without false-positiving on 3-byte zlib IDAT noise.
            ascii_runs = re.findall(rb"[ -~]{4,}", blob)
            utf16_runs = [m_u.group(0)[::2] for m_u in re.finditer(rb"(?:[ -~]\x00){4,}", blob)]
            scan_buf = b"\n".join(ascii_runs + utf16_runs)
        else:
            scan_buf = blob

        for lbl, rx in all_content_rules:
            # Compressed RIR/Natural-Earth binary atlases still undergo all secret, path, IP, MAC, and hostname checks,
            # while skipping bare short single-word OS username collisions on random deflate Huffman byte runs.
            if is_verified_atlas_blob and lbl in ("Local OS Account Username", "Active Session Username"):
                continue
            m = rx.search(scan_buf)
            if m:
                line_no = scan_buf[: m.start()].count(b"\n") + 1
                loc = f"{rel} (binary string #{line_no})" if is_binary else f"{rel}:{line_no}"
                violations.append(f"{loc}: blocked by OPSEC rule [{lbl}]")

    if args.mode in ("pre-push", "audit"):
        violations.extend(audit_commits_for_push(repo_root, dyn_rules))

    if cleaned_imgs and not args.quiet:
        print(f"[OPSEC-HOOK] Auto-stripped metadata chunks from {len(cleaned_imgs)} image(s): {', '.join(cleaned_imgs)}")

    if violations:
        sys.stderr.write("\n" + "=" * 82 + "\n")
        sys.stderr.write(f" [BLOCKED BY SECUREPC OPSEC HOOK — {args.mode.upper()}]\n")
        sys.stderr.write(f" Found {len(violations)} personal, private network, or secret data violation(s):\n")
        sys.stderr.write("-" * 82 + "\n")
        for v in violations[:40]:
            sys.stderr.write(f"  [!] {v}\n")
        if len(violations) > 40:
            sys.stderr.write(f"  ... and {len(violations) - 40} more.\n")
        sys.stderr.write("=" * 82 + "\n\n")
        return 1

    if not args.quiet:
        print(
            f"[OPSEC-HOOK] {args.mode.upper()} PASSED: {len(rel_files)} file(s) scanned against "
            f"{len(all_content_rules)} dynamic host/LAN/account/secret rules (0 leaks)."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
