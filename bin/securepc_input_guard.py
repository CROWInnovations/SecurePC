#!/usr/bin/env python3
"""
SecurePC v3.0.1 — Input Security Guard, Anti-Injection & Anti-Lockout Boundary
Author:  CROW Innovations (https://crowinnovations.com)
License: GNU General Public License v3.0 (GPL-3.0)

Enforces deterministic server-side input validation across IPC frames, HTTP APIs,
Polkit admin-helper arguments, CSV/report exports, and firewall block mutations:
  - 128 KiB IPC frame cap & 16 KiB configuration JSON cap
  - NUL, C0/C1 control char, and Unicode BiDi override (U+202A..202E, U+2066..2069) stripping
  - Leading-dash CLI option injection blocking (`-out`, `--config`, etc.)
  - Symlink / O_NOFOLLOW & realpath confinement check
  - Alternate IP encoding normalization (`::ffff:`, octal, hex, integer IPv4)
  - Anti-lockout CIDR guard protecting loopback, broad prefixes, and active SSH/XRDP peers
  - CSV / spreadsheet formula neutralization (`=`, `+`, `-`, `@`, `\t`, `\r`)
"""

from __future__ import annotations

import ipaddress
import os
import re
import stat
from typing import Any, Optional

MAX_IPC_FRAME_BYTES = 131072
MAX_CONFIG_JSON_BYTES = 16384
MAX_FIELD_CHARS = 2048

_BIDI_AND_CTRL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069\ufeff]"
)
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_text(
    raw: Any,
    max_len: int = MAX_FIELD_CHARS,
    allow_newlines: bool = False,
) -> str:
    """Strip NUL, C0/C1 control chars, and Unicode BiDi spoofing characters."""
    if raw is None:
        return ""
    s = str(raw)
    if not allow_newlines:
        s = s.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    else:
        s = s.replace("\r\n", "\n").replace("\r", "\n")
    s = _BIDI_AND_CTRL_RE.sub("", s).strip()
    if len(s) > max_len:
        s = s[:max_len]
    return s


def reject_cli_option_injection(token: str, field_name: str = "argument") -> str:
    """Ensure a token passed to a child binary cannot be interpreted as a CLI flag."""
    clean = sanitize_text(token, max_len=1024, allow_newlines=False)
    if not clean:
        raise ValueError(f"Empty {field_name}")
    if clean.startswith("-"):
        raise ValueError(f"Rejected leading-dash CLI option injection in {field_name}")
    if any(ch in clean for ch in ("\x00", "\n", "\r", "`", "$", ";", "|", "&", ">", "<")):
        raise ValueError(f"Rejected shell/metacharacter sequence in {field_name}")
    return clean


def neutralize_csv_cell(val: Any) -> str:
    """Neutralize spreadsheet formula execution (`=CMD|...`, `+`, `-`, `@`) in CSV exports."""
    s = sanitize_text(val, max_len=4096, allow_newlines=False)
    if s and s[0] in _FORMULA_PREFIXES:
        # Allow plain negative numbers like -42 or -3.14
        if s[0] == "-" and re.match(r"^-[0-9]+(?:\.[0-9]+)?$", s):
            return s
        return "'" + s
    return s


def normalize_ip_literal(raw: str) -> Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """
    Canonicalize standard IPv4/IPv6, IPv4-mapped IPv6 (`::ffff:192.0.2.1`),
    bracketed `[::1]`, zone-scoped `fe80::1%eth0`, and octal/hex/32-bit integer IPv4 literals.
    """
    s = sanitize_text(raw, max_len=128)
    if not s:
        return None
    if s.startswith("[") and "]" in s:
        s = s[1 : s.index("]")]
    if "%" in s:
        s = s.split("%", 1)[0]

    try:
        ip_obj = ipaddress.ip_address(s)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            return ip_obj.ipv4_mapped
        return ip_obj
    except ValueError:
        pass

    # Handle alternate IPv4 encodings (hex 0xC0000201, integer 3221225985, or octal 0300.0000.0002.0001)
    if re.match(r"^(?:0x[0-9a-fA-F]+|[0-9]+)(?:\.(?:0x[0-9a-fA-F]+|[0-9]+)){0,3}$", s):
        parts = s.split(".")
        try:
            vals: list[int] = []
            for p in parts:
                if p.lower().startswith("0x"):
                    vals.append(int(p, 16))
                elif len(p) > 1 and p.startswith("0") and all(c in "01234567" for c in p):
                    vals.append(int(p, 8))
                else:
                    vals.append(int(p, 10))
            if len(vals) == 1 and 0 <= vals[0] <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(vals[0])
            if len(vals) == 4 and all(0 <= v <= 255 for v in vals):
                return ipaddress.IPv4Address((vals[0] << 24) | (vals[1] << 16) | (vals[2] << 8) | vals[3])
        except ValueError:
            return None
    return None


def is_private_or_lan_ip(raw_ip: str) -> bool:
    """Return True for loopback, RFC1918, CGNAT (100.64/10), link-local, and IPv6 ULA/link-local."""
    ip_obj = normalize_ip_literal(raw_ip)
    if ip_obj is None:
        return False
    if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address):
        packed = int(ip_obj)
        b0 = (packed >> 24) & 0xFF
        b1 = (packed >> 16) & 0xFF
        if b0 == 10:
            return True
        if b0 == 172 and 16 <= b1 <= 31:
            return True
        if b0 == 192 and b1 == 168:
            return True
        if b0 == 100 and 64 <= b1 <= 127:  # RFC 6598 CGNAT / Tailscale / WireGuard carrier mesh
            return True
        if b0 == 169 and b1 == 254:
            return True
        return False
    # IPv6 ULA fc00::/7
    first_byte = ip_obj.packed[0]
    return (first_byte & 0xFE) == 0xFC


def validate_safe_domain(raw_domain: str) -> tuple[bool, str]:
    """Validate a clean FQDN for allow/block policy rules."""
    d = sanitize_text(raw_domain, max_len=255).lower().lstrip("*.")
    if not d:
        return False, "Empty domain"
    if d in ("localhost", "localhost.localdomain") or d.endswith(".local"):
        return False, f"Refusing local/loopback hostname '{d}'"
    if not _DOMAIN_RE.match(d):
        return False, f"Invalid domain syntax '{d}'"
    return True, d


def validate_block_target_anti_lockout(
    target: str,
    active_admin_ips: Optional[set[str]] = None,
) -> tuple[bool, str, str]:
    """
    Validate a block target (IP, CIDR, or domain) and prevent catastrophic lockouts:
      - Rejects loopback (`127.0.0.0/8`, `::1`), unspecified (`0.0.0.0/0`, `::/0`),
        multicast, and overly broad CIDRs (`< /16` IPv4 or `< /48` IPv6).
      - Rejects blocking an active SSH/XRDP remote management peer IP.
    Returns (ok, kind_or_error, canonical_target).
    """
    clean = sanitize_text(target, max_len=256)
    if not clean or clean.startswith("-"):
        return False, "Invalid or empty block target.", ""

    protected_ips = set(active_admin_ips or set())
    ssh_conn = os.environ.get("SSH_CONNECTION", "").strip().split()
    if ssh_conn:
        ip_ssh = normalize_ip_literal(ssh_conn[0])
        if ip_ssh:
            protected_ips.add(str(ip_ssh))

    # CIDR check
    if "/" in clean:
        addr_part, pfx_part = clean.split("/", 1)
        ip_base = normalize_ip_literal(addr_part)
        if ip_base is None or not pfx_part.isdigit():
            return False, f"Invalid CIDR '{clean}'", ""
        try:
            net = ipaddress.ip_network(f"{ip_base}/{int(pfx_part)}", strict=False)
        except ValueError as exc:
            return False, f"Invalid CIDR: {exc}", ""
        min_pfx = 16 if net.version == 4 else 48
        if net.is_unspecified or net.prefixlen < min_pfx:
            return False, f"Refusing overly broad block CIDR {net} (minimum /{min_pfx}).", ""
        if net.is_loopback or net.is_link_local:
            return False, f"Refusing to block loopback/link-local network {net}.", ""
        for admin_ip_s in protected_ips:
            adm_ip = normalize_ip_literal(admin_ip_s)
            if adm_ip and adm_ip.version == net.version and adm_ip in net:
                return False, f"Anti-lockout guard: {net} covers active SSH/admin peer {adm_ip}.", ""
        return True, "CIDR", str(net)

    # Single IP check
    ip_single = normalize_ip_literal(clean)
    if ip_single is not None:
        if ip_single.is_loopback or ip_single.is_unspecified or ip_single.is_link_local or ip_single.is_multicast:
            return False, f"Refusing to block loopback/system address {ip_single}.", ""
        if str(ip_single) in protected_ips:
            return False, f"Anti-lockout guard: refusing to block active SSH/admin peer {ip_single}.", ""
        sfx = "/32" if ip_single.version == 4 else "/128"
        return True, "IP", f"{ip_single}{sfx}"

    # Domain check
    ok_d, dom_or_err = validate_safe_domain(clean)
    if not ok_d:
        return False, dom_or_err, ""
    return True, "DOMAIN", dom_or_err


def verify_safe_regular_file_path(
    path: str,
    allowed_roots: Optional[list[str]] = None,
    must_exist: bool = True,
) -> tuple[bool, str, str]:
    """
    Verify path has no NULs/traversal, is not a symlink/FIFO/device (O_NOFOLLOW semantics),
    and optionally resides under allowed_roots.
    """
    p = sanitize_text(path, max_len=1024)
    if not p or "\x00" in str(path):
        return False, "Invalid file path", ""
    abs_p = os.path.abspath(p)
    try:
        if os.path.lexists(abs_p):
            lst = os.lstat(abs_p)
            if stat.S_ISLNK(lst.st_mode):
                return False, f"Rejected symlink target: {abs_p}", ""
            if must_exist and not stat.S_ISREG(lst.st_mode):
                return False, f"Rejected non-regular file (FIFO/device/dir): {abs_p}", ""
        elif must_exist:
            return False, f"File does not exist: {abs_p}", ""
    except OSError as exc:
        return False, f"Path inspection error: {exc}", ""

    real_p = os.path.realpath(abs_p)
    if allowed_roots:
        matched_root = False
        for root in allowed_roots:
            real_r = os.path.realpath(root)
            if real_p == real_r or real_p.startswith(real_r.rstrip(os.sep) + os.sep):
                matched_root = True
                break
        if not matched_root:
            return False, f"Path '{real_p}' is outside permitted roots", ""
    return True, "", real_p
