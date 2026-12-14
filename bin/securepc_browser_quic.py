#!/usr/bin/env python3
"""
SecurePC v3.0.1 — Multi-Browser Session, Signed-In Account & QUIC (`UDP/443`) Attribution
Author:  CROW Innovations (https://crowinnovations.com)
License: GNU General Public License v3.0 (GPL-3.0)

Discovers all Linux browser profiles across:
  - Google Chrome, Chromium, Brave, Microsoft Edge, Vivaldi (`~/.config/...`, Snap, Flatpak)
  - Mozilla Firefox / Firefox ESR (`~/.mozilla/firefox`, Snap, Flatpak)

Safely snapshots locked SQLite WAL `History` / `places.sqlite` into a `0700` temp directory
(`mode=ro&immutable=1` — zero browser DB contention), parses `Preferences` (`account_info`)
and `Network Persistent State` (`h3` / `UDP 443` QUIC servers) + Google MultiLogin `/u/N/`
slots, and builds the 6-Tier `__ALL_BROWSERS__` Unified Forensic Lineage Graph.
"""

from __future__ import annotations

import glob
import json
import os
import pwd
import re
import shutil
import sqlite3
import tempfile
import time
import urllib.parse
from typing import Any, Optional

from securepc_world_atlas import get_city_geoip

AD_OR_TRACKER_HINTS = (
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "googletagmanager.com",
    "adnxs.com",
    "rubiconproject.com",
    "criteo.com",
    "taboola.com",
    "outbrain.com",
    "adsrvr.org",
    "scorecardresearch.com",
)

_MULTILOGIN_U_RE = re.compile(r"/u/(\d+)(?:/|$|\?)")
_AUTHUSER_RE = re.compile(r"[?&]authuser=([^&#]+)")


def _candidate_user_homes() -> list[tuple[str, str]]:
    homes: list[tuple[str, str]] = []
    seen: set[str] = set()
    for pw in pwd.getpwall():
        if (1000 <= pw.pw_uid < 60000 or pw.pw_uid == os.geteuid()) and os.path.isdir(pw.pw_dir):
            if pw.pw_dir not in seen:
                seen.add(pw.pw_dir)
                homes.append((pw.pw_name, pw.pw_dir))
    cur_home = os.path.expanduser("~")
    if os.path.isdir(cur_home) and cur_home not in seen:
        homes.append((os.environ.get("USER", "user"), cur_home))
    return homes


def _chromium_roots_for_home(home_dir: str) -> list[tuple[str, str]]:
    rel_Specs = (
        ("Google Chrome", ".config/google-chrome"),
        ("Chromium", ".config/chromium"),
        ("Chromium (Snap)", "snap/chromium/common/chromium"),
        ("Brave Browser", ".config/BraveSoftware/Brave-Browser"),
        ("Microsoft Edge", ".config/microsoft-edge"),
        ("Vivaldi", ".config/vivaldi"),
        ("Chrome (Flatpak)", ".var/app/com.google.Chrome/config/google-chrome"),
        ("Brave (Flatpak)", ".var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser"),
    )
    found: list[tuple[str, str]] = []
    for label, rel in rel_Specs:
        full = os.path.join(home_dir, rel)
        if os.path.isdir(full):
            found.append((label, full))
    return found


def _firefox_roots_for_home(home_dir: str) -> list[tuple[str, str]]:
    rel_specs = (
        ("Mozilla Firefox", ".mozilla/firefox"),
        ("Firefox (Snap)", "snap/firefox/common/.mozilla/firefox"),
        ("Firefox (Flatpak)", ".var/app/org.mozilla.firefox/.mozilla/firefox"),
    )
    found: list[tuple[str, str]] = []
    for label, rel in rel_specs:
        full = os.path.join(home_dir, rel)
        if os.path.isdir(full):
            found.append((label, full))
    return found


def _read_nonsymlink_json(path: str, max_bytes: int = 524288) -> Optional[dict[str, Any]]:
    """Read a user-owned JSON file without following symlinks (prevents root arbitrary-file reads)."""
    if not path or os.path.islink(path) or not os.path.isfile(path):
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as f:
            raw = f.read(max_bytes)
        doc = json.loads(raw.decode("utf-8", errors="replace"))
        return doc if isinstance(doc, dict) else None
    except Exception:
        return None


def _query_sqlite_snapshot(db_file: str, sql: str, params: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
    """Copy SQLite DB + active `-wal`/`-shm` sidecars to `0700` temp dir to read live browser WAL commits."""
    if not os.path.isfile(db_file) or os.path.islink(db_file):
        return []
    try:
        if os.path.getsize(db_file) > 120 * 1024 * 1024:
            return []
    except OSError:
        return []

    rows: list[tuple[Any, ...]] = []
    with tempfile.TemporaryDirectory(prefix="spc_bwal_") as td:
        os.chmod(td, 0o700)
        dst_db = os.path.join(td, "snap.sqlite")
        try:
            shutil.copy2(db_file, dst_db)
            for sfx in ("-wal", "-shm", "-journal"):
                side = db_file + sfx
                if os.path.isfile(side) and not os.path.islink(side):
                    shutil.copy2(side, dst_db + sfx)
            conn = sqlite3.connect(f"file:{dst_db}?mode=ro", uri=True, timeout=1.5)
            try:
                cur = conn.execute(sql, params)
                rows = cur.fetchall()
            finally:
                conn.close()
        except Exception:
            return []
    return rows


def _extract_multilogin_hint(url: str) -> str:
    m = _AUTHUSER_RE.search(url or "")
    if m:
        return urllib.parse.unquote(m.group(1))[:64]
    m2 = _MULTILOGIN_U_RE.search(url or "")
    if m2:
        return f"Google Slot /u/{m2.group(1)}"
    return ""


def _is_ad_or_tracker(host: str) -> bool:
    h = (host or "").lower().lstrip(".")
    return any(h == ad or h.endswith("." + ad) for ad in AD_OR_TRACKER_HINTS)


def discover_browser_sessions_and_quic(max_urls_per_profile: int = 12) -> list[dict[str, Any]]:
    """Scan local Chromium-family & Firefox profiles for signed-in accounts, tabs, and QUIC endpoints."""
    profiles: list[dict[str, Any]] = []
    for os_user, home in _candidate_user_homes():
        # 1. Chromium-family profiles
        for engine_label, root_dir in _chromium_roots_for_home(home):
            prof_dirs = [os.path.join(root_dir, "Default")] + sorted(glob.glob(os.path.join(root_dir, "Profile *")))
            for pdir in prof_dirs:
                if not os.path.isdir(pdir) or os.path.islink(pdir):
                    continue
                prof_name = os.path.basename(pdir)
                display_name = prof_name
                accounts: list[str] = []
                pref_p = os.path.join(pdir, "Preferences")
                pref = _read_nonsymlink_json(pref_p, 524288)
                if pref is not None:
                    display_name = (pref.get("profile") or {}).get("name") or prof_name
                    for acc in pref.get("account_info") or []:
                        if isinstance(acc, dict):
                            em = (acc.get("email") or "").strip()
                            if em and em not in accounts:
                                accounts.append(em)

                # Parse QUIC (`UDP/443` `h3`) endpoints from Network Persistent State
                quic_hosts: list[str] = []
                nps_p = os.path.join(pdir, "Network Persistent State")
                if not os.path.isfile(nps_p):
                    nps_p = os.path.join(pdir, "Network", "Network Persistent State")
                nps = _read_nonsymlink_json(nps_p, 524288)
                if nps is not None:
                    try:
                        servers = ((nps.get("net") or {}).get("http_server_properties") or {}).get("servers") or []
                        if isinstance(servers, list):
                            for sv in servers[:40]:
                                srv_s = str(sv.get("server") if isinstance(sv, dict) else "")
                                host_s = urllib.parse.urlparse(srv_s).hostname or srv_s.split(":", 1)[0]
                                if host_s and "." in host_s and host_s not in quic_hosts:
                                    quic_hosts.append(host_s)
                    except Exception:
                        pass

                hist_p = os.path.join(pdir, "History")
                visits: list[dict[str, Any]] = []
                if os.path.isfile(hist_p):
                    raw_rows = _query_sqlite_snapshot(
                        hist_p,
                        "SELECT url, title, last_visit_time FROM urls ORDER BY last_visit_time DESC LIMIT ?",
                        (max_urls_per_profile,),
                    )
                    for url_s, title_s, webkit_ts in raw_rows:
                        host = (urllib.parse.urlparse(str(url_s or "")).hostname or "").lower()
                        if not host:
                            continue
                        epoch_s = max(0.0, (int(webkit_ts or 0) / 1_000_000.0) - 11644473600.0) if webkit_ts else 0.0
                        slot = _extract_multilogin_hint(str(url_s or ""))
                        if slot and slot not in accounts and "@" in slot:
                            accounts.append(slot)
                        visits.append({
                            "url": str(url_s or "")[:240],
                            "host": host,
                            "title": str(title_s or host)[:80],
                            "ts_epoch": epoch_s,
                            "account_slot": slot,
                            "is_ad": _is_ad_or_tracker(host),
                        })

                if accounts or visits or quic_hosts:
                    profiles.append({
                        "os_user": os_user,
                        "engine": engine_label,
                        "profile_dir": prof_name,
                        "profile_name": display_name,
                        "accounts": accounts,
                        "visits": visits,
                        "quic_hosts": quic_hosts[:16],
                    })

        # 2. Firefox profiles
        for engine_label, ff_root in _firefox_roots_for_home(home):
            for pdir in sorted(glob.glob(os.path.join(ff_root, "*.*"))):
                if not os.path.isdir(pdir) or os.path.islink(pdir):
                    continue
                places_p = os.path.join(pdir, "places.sqlite")
                if not os.path.isfile(places_p) or os.path.islink(places_p):
                    continue
                accounts = []
                signed_p = os.path.join(pdir, "signedInUser.json")
                sd = _read_nonsymlink_json(signed_p, 65536)
                if sd is not None:
                    em = ((sd.get("accountData") or {}).get("email") or "").strip()
                    if em:
                        accounts.append(em)
                raw_rows = _query_sqlite_snapshot(
                    places_p,
                    "SELECT url, title, last_visit_date FROM moz_places WHERE last_visit_date IS NOT NULL ORDER BY last_visit_date DESC LIMIT ?",
                    (max_urls_per_profile,),
                )
                visits = []
                for url_s, title_s, moz_ts in raw_rows:
                    host = (urllib.parse.urlparse(str(url_s or "")).hostname or "").lower()
                    if not host:
                        continue
                    visits.append({
                        "url": str(url_s or "")[:240],
                        "host": host,
                        "title": str(title_s or host)[:80],
                        "ts_epoch": (int(moz_ts or 0) / 1_000_000.0) if moz_ts else 0.0,
                        "account_slot": _extract_multilogin_hint(str(url_s or "")),
                        "is_ad": _is_ad_or_tracker(host),
                    })
                if accounts or visits:
                    profiles.append({
                        "os_user": os_user,
                        "engine": engine_label,
                        "profile_dir": os.path.basename(pdir),
                        "profile_name": os.path.basename(pdir),
                        "accounts": accounts,
                        "visits": visits,
                        "quic_hosts": [],
                    })
    return profiles


def build_unified_all_browsers_forensic_report(
    db: Any = None,
    lists_dir: Optional[str] = None,
    showcase_profiles: Optional[list[dict[str, Any]]] = None,
    showcase_flows: Optional[list[dict[str, Any]]] = None,
) -> dict[str, Any]:
    """
    Build the 6-Tier `__ALL_BROWSERS__` Unified Multi-Browser & Multi-Account Flow Graph:
      Tier 0: Desktop Session (`user@linux-session`)
      Tier 1: Browser Engines (`Google Chrome`, `Mozilla Firefox`, `Brave Browser`)
      Tier 2: Profiles & Signed-In Accounts (`Profile 1 · analyst@corp.example`, `Default · ops@corp.example`)
      Tier 3: Primary Visited Websites (WAL History)
      Tier 4: Ad / Tracker / Cross-Origin Subframes
      Tier 5: Network Endpoints (`TCP/443 HTTPS` + `UDP/443 QUIC h3` Allowed & Blocked)
    """
    profiles = showcase_profiles if showcase_profiles is not None else discover_browser_sessions_and_quic()
    city_db = get_city_geoip(lists_dir)

    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    seen_nodes: set[str] = set()

    def _add_node(nid: str, tier: int, kind: str, title: str, subtitle: str, tone: str, meta: Optional[dict[str, Any]] = None) -> None:
        if nid in seen_nodes:
            return
        seen_nodes.add(nid)
        nodes.append({
            "id": nid,
            "tier": tier,
            "kind": kind,
            "label": title,
            "title": title,
            "sub": subtitle,
            "subtitle": subtitle,
            "tone": tone,
            "leg": "browser" if tier in (2, 3, 4) else ("ancestry" if tier in (0, 1) else "network"),
            "meta": meta or {},
        })

    root_user = profiles[0]["os_user"] if profiles else "operator"
    _add_node(
        "sess:desktop",
        0,
        "session",
        f"Desktop Session ({root_user})",
        "Unified Multi-Browser & QUIC Attribution",
        "orange",
    )

    host_to_site_node: dict[str, str] = {}
    engine_nodes: dict[str, str] = {}

    for idx, prof in enumerate(profiles):
        eng = prof["engine"]
        eng_id = f"eng:{eng}"
        if eng_id not in engine_nodes:
            engine_nodes[eng_id] = eng_id
            _add_node(eng_id, 1, "browser_engine", eng, "Active Browser Engine · TCP/443 + UDP/443 QUIC", "crimson")
            edges.append({"from": "sess:desktop", "to": eng_id, "label": "SpawnedEngine", "leg": "ancestry"})

        acc_str = ", ".join(prof["accounts"]) if prof.get("accounts") else "Local Profile (No Cloud Sync)"
        prof_id = f"prof:{idx}:{prof['profile_dir']}"
        _add_node(
            prof_id,
            2,
            "browser_profile",
            f"{prof['profile_name']} ({prof['profile_dir']})",
            f"Account: {acc_str}",
            "cyan",
            {"accounts": prof.get("accounts", []), "quic_count": len(prof.get("quic_hosts", []))},
        )
        edges.append({"from": eng_id, "to": prof_id, "label": "ProfileSession", "leg": "browser"})

        primary_site_id = prof_id
        for v in prof.get("visits", [])[:7]:
            host = v["host"]
            is_ad = bool(v.get("is_ad"))
            tier = 4 if is_ad else 3
            nid = f"site:{tier}:{host}"
            slot_note = f" [{v['account_slot']}]" if v.get("account_slot") else ""
            _add_node(
                nid,
                tier,
                "ad_subframe" if is_ad else "website",
                f"{host}{slot_note}",
                ("Ad / Tracker Subframe · " if is_ad else "Visited Tab · ") + (v.get("title") or host),
                "amber" if is_ad else "cyan",
            )
            src_id = primary_site_id if is_ad else prof_id
            edges.append({"from": src_id, "to": nid, "label": "AdSubframe" if is_ad else "TabNavigation", "leg": "browser"})
            if not is_ad:
                primary_site_id = nid
            host_to_site_node[host] = nid

        for qh in prof.get("quic_hosts", [])[:5]:
            qnid = f"net:quic:{qh}"
            src_id = host_to_site_node.get(qh, prof_id)
            _add_node(qnid, 5, "network", f"{qh} (UDP/443)", "QUIC HTTP/3 (h3) Persistent Endpoint", "emerald")
            edges.append({"from": src_id, "to": qnid, "label": "QUIC/h3", "leg": "network"})

    # Attach recent browser network flows from SQLCipher or showcase dataset
    recent_flows = showcase_flows
    if recent_flows is None and db is not None:
        try:
            q = db.query_events(limit=80)
            recent_flows = [
                e for e in q.get("events", [])
                if any(b in str(e.get("software") or "").lower() for b in ("chrome", "chromium", "firefox", "brave", "msedge", "vivaldi"))
            ][:18]
        except Exception:
            recent_flows = []

    for f in (recent_flows or []):
        dom = (f.get("domain") or "").split(" [cert:")[0].strip()
        dst_ip = f.get("dst_ip") or ""
        dport = int(f.get("dst_port") or 443)
        proto = (f.get("proto") or "TCP").upper()
        verdict = f.get("verdict") or "ALLOWED"
        geo = city_db.lookup(dst_ip)
        loc = f"{geo.get('city_state')} ({geo.get('cc')})" if geo.get("found") else (f.get("country_label") or f.get("country_cc") or "Public")
        nid = f"net:{dst_ip}:{dport}:{proto}"
        tone = "crimson" if verdict == "BLOCKED" else ("amber" if verdict == "FLAGGED" else "emerald")
        _add_node(
            nid,
            5,
            "network",
            f"{dom or dst_ip} ({dst_ip}:{dport})",
            f"{verdict} · {proto}/{dport} {'QUIC' if (proto == 'UDP' and dport == 443) else 'TLS'} · {loc}",
            tone,
            {"ip": dst_ip, "domain": dom, "port": dport, "proto": proto, "verdict": verdict},
        )
        parent_id = host_to_site_node.get(dom.lower(), next(iter(engine_nodes.values()), "sess:desktop"))
        edges.append({"from": parent_id, "to": nid, "label": f"{proto}/{dport}", "leg": "network"})

    total_accounts = sum(len(p.get("accounts", [])) for p in profiles)
    return {
        "alive": True,
        "unified_browsers": True,
        "target": {
            "pid": 0,
            "comm": "All Browsers & Accounts",
            "exe": "Unified Chromium / Firefox / Brave / Edge WAL & QUIC Engine",
            "cmdline": f"{len(profiles)} browser profile(s) · {total_accounts} signed-in account(s)",
            "user": root_user,
            "service": "browser-session.scope",
            "sha256": "",
            "installed_at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
            "package": {"status": "verified", "package": "multi-browser-wal", "detail": f"{len(profiles)} profile(s) attributed"},
        },
        "profiles": profiles,
        "ancestry": [],
        "children": [],
        "heuristics": [],
        "flow_graph": {"nodes": nodes, "edges": edges},
    }
