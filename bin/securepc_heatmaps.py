#!/usr/bin/env python3
"""
SecurePC v3.0.1 — 4-Mode Forensic Heatmaps & Blue-Team Exposure Matrix Engine
Author:  CROW Innovations (https://crowinnovations.com)
License: GNU General Public License v3.0 (GPL-3.0)

Aggregates real measured traffic & socket telemetry across 4 interactive heatmap modes:
  0. World Country & City Callouts (country totals + city lat/lon pins + top actors/domains)
  1. Calendar & 24-Hour Usage Breakdown (daily totals + click-any-day 00:00..23:00 breakdown)
  2. Services & Processes Treemap / Ranking (`include_services`, `include_processes` checkboxes)
  3. Blue-Team 8-Vector Exposure Matrix (`HTTPS 443`, `Cleartext 80/21`, `DNS 53/853`,
     `Remote Admin 22/3389`, `SMB/RPC`, `High/Custom Ports`, `Non-FVEY Foreign Geo`,
     `Outbound Ratio / Blocked`)

Supports `actor_filter` for 1-click right-click cross-map pivoting from Services & Processes
directly into World Country Map, Calendar & Hourly Usage, or Blue-Team Exposure Matrix.
"""

from __future__ import annotations

import collections
import datetime
from typing import Any, Optional

from securepc_geo_cert import COUNTRY_NAMES
from securepc_transfers import build_data_tracker_snapshot
from securepc_world_atlas import get_city_geoip

FVEY_SET = {"US", "GB", "CA", "AU", "NZ"}

EXPOSURE_VECTORS: tuple[tuple[str, str], ...] = (
    ("https_443", "HTTPS 443"),
    ("cleartext", "Cleartext 80/21"),
    ("dns", "DNS 53/853"),
    ("remote_admin", "Remote Admin 22/3389"),
    ("smb_rpc", "SMB / RPC"),
    ("high_custom", "High / Custom Ports"),
    ("non_fvey", "Non-FVEY Foreign Geo"),
    ("blocked_out", "Blocked / Tripwire"),
)


def _is_daemon_service(proc: str, svc: str) -> bool:
    s = (svc or "").lower()
    p = (proc or "").lower()
    if s.endswith(".service") or s.startswith("docker:"):
        return True
    return p in {
        "sshd", "systemd-resolved", "systemd-timesyncd", "chronyd", "ntpd",
        "nginx", "apache2", "httpd", "dockerd", "containerd", "cupsd", "avahi-daemon",
        "rsyslogd", "NetworkManager", "networkmanager", "snapd", "packagekitd",
    }


def compute_forensic_heatmaps(
    db: Any = None,
    lists_dir: Optional[str] = None,
    since_epoch: float = 0.0,
    until_epoch: float = 0.0,
    actor_filter: str = "",
    selected_day: str = "",
    include_services: bool = True,
    include_processes: bool = True,
    use_utc: bool = True,
    showcase_rows: Optional[list[dict[str, Any]]] = None,
) -> dict[str, Any]:
    snap = build_data_tracker_snapshot(
        db=db,
        lists_dir=lists_dir,
        since_epoch=since_epoch,
        until_epoch=until_epoch,
        limit=1200,
        showcase_rows=showcase_rows,
    )
    city_db = get_city_geoip(lists_dir)
    af_low = (actor_filter or "").strip().lower()

    countries: dict[str, dict[str, Any]] = {}
    city_pins: dict[str, dict[str, Any]] = {}
    days: dict[str, dict[str, Any]] = {}
    hourly_by_day: dict[str, list[dict[str, Any]]] = {}
    actors: dict[str, dict[str, Any]] = {}
    exposure: dict[str, dict[str, Any]] = {}

    tz = datetime.timezone.utc if use_utc else None

    for r in snap.get("rows", []):
        proc = str(r.get("process") or "kernel")
        svc = str(r.get("service") or proc)
        pid = int(r.get("pid") or 0)
        is_svc = _is_daemon_service(proc, svc)
        actor_key = svc if (is_svc and svc not in ("unknown", "")) else proc

        if af_low and af_low not in actor_key.lower() and af_low not in proc.lower():
            continue

        up_b = int(r.get("up_bytes") or 0)
        dn_b = int(r.get("down_bytes") or 0)
        tot_b = max(0, up_b + dn_b)
        weight = tot_b if tot_b > 0 else 1  # Flow-count fallback when stateless packet has 0 metered TCP EStats
        rem_ip = str(r.get("remote_ip") or "")
        dom = str(r.get("domain") or "—")
        dport = int(r.get("dst_port") or 0)
        verdict = str(r.get("verdict") or "ALLOWED")
        cc = str(r.get("cc") or "—").upper()

        # 1. World Country & City Callout Aggregation
        if cc and len(cc) == 2 and cc not in ("—", "LA"):
            c_rec = countries.setdefault(
                cc,
                {
                    "iso": cc,
                    "name": COUNTRY_NAMES.get(cc, cc),
                    "fvey": cc in FVEY_SET,
                    "flows": 0,
                    "blocked": 0,
                    "up_bytes": 0,
                    "down_bytes": 0,
                    "total_bytes": 0,
                    "weight": 0,
                    "top_domains": collections.Counter(),
                    "top_ips": collections.Counter(),
                    "top_actors": collections.Counter(),
                    "sample_pid": pid,
                },
            )
            c_rec["flows"] += 1
            if verdict == "BLOCKED":
                c_rec["blocked"] += 1
            c_rec["up_bytes"] += up_b
            c_rec["down_bytes"] += dn_b
            c_rec["total_bytes"] += tot_b
            c_rec["weight"] += weight
            if dom and dom != "—":
                c_rec["top_domains"][dom] += 1
            if rem_ip:
                c_rec["top_ips"][rem_ip] += 1
            c_rec["top_actors"][actor_key] += 1
            if pid > 0 and c_rec["sample_pid"] == 0:
                c_rec["sample_pid"] = pid

            geo = r.get("_geo") or city_db.lookup(rem_ip)
            if geo.get("found"):
                city_nm = geo.get("city") or geo.get("region") or cc
                reg_nm = geo.get("region") or ""
                pin_key = f"{cc}:{reg_nm}:{city_nm}"
                p_rec = city_pins.setdefault(
                    pin_key,
                    {
                        "iso": cc,
                        "city": city_nm,
                        "region": reg_nm,
                        "city_state": geo.get("city_state") or city_nm,
                        "lat": float(geo.get("lat") or 0.0),
                        "lon": float(geo.get("lon") or 0.0),
                        "flows": 0,
                        "blocked": 0,
                        "total_bytes": 0,
                        "weight": 0,
                        "sample_ip": rem_ip,
                        "sample_domain": dom if dom != "—" else rem_ip,
                        "sample_actor": actor_key,
                        "sample_pid": pid,
                    },
                )
                p_rec["flows"] += 1
                if verdict == "BLOCKED":
                    p_rec["blocked"] += 1
                p_rec["total_bytes"] += tot_b
                p_rec["weight"] += weight
                if dom != "—" and p_rec["sample_domain"] == p_rec["sample_ip"]:
                    p_rec["sample_domain"] = dom

        # 2. Calendar Daily & 24-Hour Hourly Usage
        ts = float(r.get("ts_epoch") or 0)
        if ts > 0:
            dt_obj = datetime.datetime.fromtimestamp(ts, tz=tz)
            day_s = dt_obj.strftime("%Y-%m-%d")
            hr = dt_obj.hour
            d_rec = days.setdefault(
                day_s,
                {
                    "date": day_s,
                    "flows": 0,
                    "blocked": 0,
                    "up_bytes": 0,
                    "down_bytes": 0,
                    "total_bytes": 0,
                    "weight": 0,
                    "top_actor": actor_key,
                    "sample_pid": pid,
                },
            )
            d_rec["flows"] += 1
            if verdict == "BLOCKED":
                d_rec["blocked"] += 1
            d_rec["up_bytes"] += up_b
            d_rec["down_bytes"] += dn_b
            d_rec["total_bytes"] += tot_b
            d_rec["weight"] += weight

            hrs = hourly_by_day.setdefault(
                day_s,
                [
                    {
                        "hour": h,
                        "label": f"{h:02d}:00",
                        "flows": 0,
                        "blocked": 0,
                        "up_bytes": 0,
                        "total_bytes": 0,
                        "weight": 0,
                        "top_actor": "",
                        "sample_pid": 0,
                    }
                    for h in range(24)
                ],
            )
            h_slot = hrs[hr]
            h_slot["flows"] += 1
            if verdict == "BLOCKED":
                h_slot["blocked"] += 1
            h_slot["up_bytes"] += up_b
            h_slot["total_bytes"] += tot_b
            h_slot["weight"] += weight
            if not h_slot["top_actor"]:
                h_slot["top_actor"] = actor_key
                h_slot["sample_pid"] = pid

        # 3. Services & Processes Usage Ranking
        if (is_svc and include_services) or ((not is_svc) and include_processes):
            a_rec = actors.setdefault(
                actor_key,
                {
                    "actor": actor_key,
                    "process": proc,
                    "service": svc,
                    "kind": "SERVICE" if is_svc else "PROCESS",
                    "pid": pid,
                    "flows": 0,
                    "blocked": 0,
                    "up_bytes": 0,
                    "down_bytes": 0,
                    "total_bytes": 0,
                    "weight": 0,
                    "countries": set(),
                },
            )
            a_rec["flows"] += 1
            if verdict == "BLOCKED":
                a_rec["blocked"] += 1
            a_rec["up_bytes"] += up_b
            a_rec["down_bytes"] += dn_b
            a_rec["total_bytes"] += tot_b
            a_rec["weight"] += weight
            if len(cc) == 2:
                a_rec["countries"].add(cc)

        # 4. Blue-Team 8-Vector Exposure Matrix
        ex = exposure.setdefault(
            actor_key,
            {
                "actor": actor_key,
                "process": proc,
                "kind": "SERVICE" if is_svc else "PROCESS",
                "pid": pid,
                "total_flows": 0,
                "cells": {vk: {"flows": 0, "bytes": 0, "score": 0} for vk, _ in EXPOSURE_VECTORS},
            },
        )
        ex["total_flows"] += 1

        def _bump(vk: str, risk_mult: int) -> None:
            c = ex["cells"][vk]
            c["flows"] += 1
            c["bytes"] += tot_b
            c["score"] += risk_mult

        if dport in (443, 8443):
            _bump("https_443", 1)
        elif dport in (80, 8080, 20, 21, 23, 666):
            _bump("cleartext", 4)
        elif dport in (53, 853, 5353):
            _bump("dns", 2)
        elif dport in (22, 3389, 5900, 5985, 5986):
            _bump("remote_admin", 5)
        elif dport in (135, 137, 138, 139, 445, 2049, 111):
            _bump("smb_rpc", 4)
        elif dport > 1024:
            _bump("high_custom", 2)

        if len(cc) == 2 and cc not in FVEY_SET and cc != "LA":
            _bump("non_fvey", 4)
        if verdict in ("BLOCKED", "FLAGGED"):
            _bump("blocked_out", 5)

    # Serialize counters cleanly
    world_list = []
    for c in sorted(countries.values(), key=lambda x: (x["total_bytes"], x["flows"]), reverse=True):
        world_list.append({
            "iso": c["iso"],
            "name": c["name"],
            "fvey": c["fvey"],
            "flows": c["flows"],
            "blocked": c["blocked"],
            "up_bytes": c["up_bytes"],
            "down_bytes": c["down_bytes"],
            "total_bytes": c["total_bytes"],
            "weight": c["weight"],
            "top_domains": [k for k, _ in c["top_domains"].most_common(4)],
            "top_ips": [k for k, _ in c["top_ips"].most_common(4)],
            "top_actors": [k for k, _ in c["top_actors"].most_common(3)],
            "sample_pid": c["sample_pid"],
        })

    pins_list = sorted(city_pins.values(), key=lambda x: (x["total_bytes"], x["flows"]), reverse=True)[:450]
    days_list = sorted(days.values(), key=lambda x: x["date"])
    active_day = selected_day if (selected_day and selected_day in hourly_by_day) else (days_list[-1]["date"] if days_list else "")
    hourly_list = hourly_by_day.get(active_day, [
        {"hour": h, "label": f"{h:02d}:00", "flows": 0, "blocked": 0, "up_bytes": 0, "total_bytes": 0, "weight": 0, "top_actor": "", "sample_pid": 0}
        for h in range(24)
    ])

    actors_list = []
    for a in sorted(actors.values(), key=lambda x: (x["total_bytes"], x["flows"]), reverse=True)[:60]:
        a_out = dict(a)
        a_out["countries"] = sorted(a["countries"])
        actors_list.append(a_out)

    exposure_rows = sorted(
        exposure.values(),
        key=lambda r: sum(c["score"] for c in r["cells"].values()),
        reverse=True,
    )[:24]

    return {
        "actor_filter": actor_filter,
        "world": {
            "countries": world_list,
            "city_pins": pins_list,
        },
        "calendar": {
            "days": days_list,
            "selected_day": active_day,
            "hourly": hourly_list,
        },
        "actors": actors_list,
        "exposure": {
            "vectors": [{"key": k, "label": lbl} for k, lbl in EXPOSURE_VECTORS],
            "rows": exposure_rows,
        },
    }
