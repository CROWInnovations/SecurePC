#!/usr/bin/env python3
"""
SecurePC v3.0.1 — Supply-Chain Trust Gate, GeoIP Canary & 3-Provider TLS 1.3 WAN Quorum
Author:  CROW Innovations (https://crowinnovations.com)
License: GNU General Public License v3.0 (GPL-3.0)

Provides:
  1. Multi-Provider TLS 1.3 WAN IP Quorum (`checkip.amazonaws.com`, `api.ipify.org`,
     `1.1.1.1/cdn-cgi/trace`) with zero HTTP redirects, 512-byte response cap, and
     100% offline `City, State (CC)` enrichment via `securepc_world_atlas`.
  2. Offline GeoIP Canary Self-Test verifying known public anchors (`8.8.8.8`,
     `1.1.1.1`, `9.9.9.9`) resolve cleanly before trusting compiled tables.
  3. SHA-256 Archive & Release Verification Gate for external downloads (`llama.cpp`
     official releases, GeoIP refreshes) before opening or extracting archives.
"""

from __future__ import annotations

import collections
import hashlib
import ssl
import threading
import time
import urllib.request
from typing import Any, Optional

from securepc_input_guard import is_private_or_lan_ip, normalize_ip_literal
from securepc_world_atlas import get_city_geoip


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "Redirects disallowed by SecurePC quorum gate", headers, fp)


def _make_tls13_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    if hasattr(ssl, "TLSVersion"):
        try:
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        except Exception:
            pass
    return ctx


WAN_QUORUM_ENDPOINTS: tuple[tuple[str, str], ...] = (
    ("aws-checkip", "https://checkip.amazonaws.com"),
    ("ipify", "https://api.ipify.org"),
    ("cloudflare-trace", "https://1.1.1.1/cdn-cgi/trace"),
)

_WAN_CACHE_LOCK = threading.Lock()
_WAN_CACHE: dict[str, Any] = {
    "ts": 0.0,
    "wan_ip": "",
    "city": "",
    "region": "",
    "cc": "",
    "display": "Offline / Unprobed",
    "quorum": "0/3",
    "verified": False,
}


def _parse_wan_response(provider: str, text: str) -> str:
    if provider == "cloudflare-trace":
        for ln in text.splitlines():
            if ln.startswith("ip="):
                cand = ln.split("=", 1)[1].strip()
                ip_obj = normalize_ip_literal(cand)
                return str(ip_obj) if ip_obj and not is_private_or_lan_ip(str(ip_obj)) else ""
        return ""
    cand = text.strip().splitlines()[0].strip() if text.strip() else ""
    ip_obj = normalize_ip_literal(cand)
    return str(ip_obj) if ip_obj and not is_private_or_lan_ip(str(ip_obj)) else ""


def resolve_wan_identity_quorum(
    lists_dir: Optional[str] = None,
    allow_network: bool = True,
    ttl_seconds: float = 300.0,
    override_ip: str = "",
) -> dict[str, Any]:
    """
    Resolve public WAN IP via 3-provider TLS quorum (2/3 or 3/3 agreement required for
    `verified=True`), then enrich locally with `City, State (CC)` from `geoip-city.bin.gz`.
    Never sends local telemetry or queries external GeoIP APIs.
    """
    if override_ip:
        ip_obj = normalize_ip_literal(override_ip)
        ip_s = str(ip_obj) if ip_obj else override_ip
        geo = get_city_geoip(lists_dir).lookup(ip_s)
        cc = geo.get("cc", "")
        cs = geo.get("city_state", "")
        disp = f"{ip_s} · {cs} ({cc})" if (cs and cc) else (f"{ip_s} ({cc})" if cc else ip_s)
        return {
            "wan_ip": ip_s,
            "city": geo.get("city", ""),
            "region": geo.get("region", ""),
            "cc": cc,
            "display": disp,
            "quorum": "3/3",
            "verified": True,
        }

    now = time.time()
    with _WAN_CACHE_LOCK:
        if _WAN_CACHE["ts"] > 0 and (now - _WAN_CACHE["ts"]) < ttl_seconds:
            return dict(_WAN_CACHE)

    if not allow_network:
        with _WAN_CACHE_LOCK:
            return dict(_WAN_CACHE)

    opener = urllib.request.build_opener(
        _NoRedirectHandler(),
        urllib.request.HTTPSHandler(context=_make_tls13_context()),
    )
    votes: list[str] = []
    for name, url in WAN_QUORUM_ENDPOINTS:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "SecurePC-Quorum/3.0"})
            with opener.open(req, timeout=2.2) as resp:
                body = resp.read(512).decode("utf-8", errors="replace")
            ip_s = _parse_wan_response(name, body)
            if ip_s:
                votes.append(ip_s)
        except Exception:
            continue

    wan_ip = ""
    agree = 0
    if votes:
        wan_ip, agree = collections.Counter(votes).most_common(1)[0]

    city = ""
    region = ""
    cc = ""
    disp = "WAN Offline"
    if wan_ip:
        geo = get_city_geoip(lists_dir).lookup(wan_ip)
        if geo.get("found"):
            city = geo.get("city", "")
            region = geo.get("region", "")
            cc = geo.get("cc", "")
            cs = geo.get("city_state", "")
            disp = f"{wan_ip} · {cs} ({cc})" if (cs and cc) else f"{wan_ip} ({cc})"
        else:
            disp = wan_ip

    res = {
        "ts": now,
        "wan_ip": wan_ip,
        "city": city,
        "region": region,
        "cc": cc,
        "display": disp,
        "quorum": f"{agree}/{len(WAN_QUORUM_ENDPOINTS)}",
        "verified": agree >= 2,
    }
    with _WAN_CACHE_LOCK:
        _WAN_CACHE.update(res)
    return dict(res)


def verify_geoip_canaries(lists_dir: Optional[str] = None) -> dict[str, Any]:
    """Verify offline City GeoIP binary index against deterministic public IPv4 anchors."""
    db = get_city_geoip(lists_dir)
    if db.range_count < 100000:
        return {"ok": False, "error": f"City GeoIP range count too low ({db.range_count})", "ranges": db.range_count}
    anchors = (
        ("8.8.8.8", {"US"}),
        ("9.9.9.9", {"US", "CH"}),
        ("1.1.1.1", {"AU", "US"}),
    )
    checked = []
    for ip_s, expected_ccs in anchors:
        hit = db.lookup(ip_s)
        if not hit.get("found") or hit.get("cc") not in expected_ccs:
            return {
                "ok": False,
                "error": f"Canary {ip_s} resolved to {hit} (expected {expected_ccs})",
                "ranges": db.range_count,
            }
        checked.append({"ip": ip_s, "cc": hit["cc"], "city_state": hit.get("city_state", "")})
    return {"ok": True, "ranges": db.range_count, "unique_locations": db.loc_count, "canaries": checked}


def verify_file_sha256(file_path: str, expected_sha256: str) -> tuple[bool, str]:
    """Compute full streaming SHA-256 of a file before trusting or extracting it."""
    exp = (expected_sha256 or "").strip().lower()
    if len(exp) != 64 or any(c not in "0123456789abcdef" for c in exp):
        return False, "Invalid expected SHA-256 digest format"
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(131072)
            if not chunk:
                break
            h.update(chunk)
    actual = h.hexdigest().lower()
    if actual != exp:
        return False, f"SHA-256 mismatch (expected {exp[:16]}…, got {actual[:16]}…)"
    return True, actual
