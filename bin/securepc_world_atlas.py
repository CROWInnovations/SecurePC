#!/usr/bin/env python3
"""
SecurePC v3.0.1 — Sub-National World, State/Prefecture & City Vector Atlas + City GeoIP
Author:  CROW Innovations (https://crowinnovations.com)
License: GNU General Public License v3.0 (GPL-3.0)

100% offline, zero-cloud binary cartographic & city-geolocation engine compatible
byte-for-byte with WinSecurePC v2.0.5 binary atlas assets in `lists/`:
  - lists/world-countries.bin  (WSPMAP01, 241 sovereign countries, 1:50m Natural Earth CC0)
  - lists/world-admin1.bin.gz  (WSPADM01, 4,588 states, provinces & prefectures, 1:10m CC0)
  - lists/world-cities.bin     (WSPCTN01, 1,248 world cities & capitals, 1:50m CC0)
  - lists/geoip-city.bin.gz    (WSPCTY01, ~3.40M IPv4 city/state/lat/lon ranges, DB-IP CC BY 4.0)

Uses zero-object-overhead packed byte array binary search (`< 0.01 ms` per IP lookup).
"""

from __future__ import annotations

import bisect
import gzip
import os
import struct
import threading
from typing import Any, Optional

from securepc_input_guard import is_private_or_lan_ip, normalize_ip_literal

_ATLAS_LOCK = threading.RLock()
_CACHED_ATLAS: Optional["SecurePCWorldAtlas"] = None
_CACHED_CITY_DB: Optional["SecurePCCityGeoIP"] = None


def _resolve_list_file(lists_dir: Optional[str], filename: str) -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    repo_lists = os.path.join(os.path.dirname(here), "lists")
    candidates = []
    if lists_dir:
        candidates.append(os.path.join(lists_dir, filename))
    candidates.extend([
        os.path.join(repo_lists, filename),
        os.path.join("/var/lib/securepc/lists", filename),
        os.path.join("/usr/local/lib/securepc/lists", filename),
    ])
    for c in candidates:
        if c and os.path.isfile(c):
            return c
    return ""


class SecurePCCityGeoIP:
    """Zero-cloud offline IPv4 City, State/Region & Coordinate binary-search engine (WSPCTY01)."""

    def __init__(self, lists_dir: Optional[str] = None):
        self._lists_dir = lists_dir
        self.source_path = _resolve_list_file(lists_dir, "geoip-city.bin.gz")
        self.v6_tsv_path = _resolve_list_file(lists_dir, "world-geoip-v6.tsv")
        self.built_ts: int = 0
        self.loc_count: int = 0
        self.range_count: int = 0
        self._locs: list[tuple[str, str, str, float, float]] = []
        self._ranges_raw: bytes = b""
        self._v6_loaded: bool = False
        self._v6_starts: list[int] = []
        self._v6_ends: list[int] = []
        self._v6_ccs: list[str] = []
        if self.source_path:
            self._load(self.source_path)

    def _load(self, path: str) -> None:
        try:
            with gzip.open(path, "rb") as gf:
                raw = gf.read()
            if len(raw) < 20 or raw[:8] != b"WSPCTY01":
                return
            built_ts, loc_count, range_count = struct.unpack_from("<III", raw, 8)
            pos = 20
            locs: list[tuple[str, str, str, float, float]] = []
            n = len(raw)
            for _ in range(loc_count):
                if pos + 4 > n:
                    return
                cc = raw[pos : pos + 2].decode("ascii", errors="replace").upper()
                reg_len = raw[pos + 2]
                pos += 3
                reg = raw[pos : pos + reg_len].decode("utf-8", errors="replace") if reg_len else ""
                pos += reg_len
                city_len = raw[pos]
                pos += 1
                city = raw[pos : pos + city_len].decode("utf-8", errors="replace") if city_len else ""
                pos += city_len
                lat100, lon100 = struct.unpack_from("<hh", raw, pos)
                pos += 4
                locs.append((cc, reg, city, lat100 / 100.0, lon100 / 100.0))

            expected_ranges_bytes = range_count * 12
            if pos + expected_ranges_bytes > n:
                return
            self._locs = locs
            self._ranges_raw = raw[pos : pos + expected_ranges_bytes]
            self.built_ts = built_ts
            self.loc_count = loc_count
            self.range_count = range_count
        except Exception:
            self._locs = []
            self._ranges_raw = b""
            self.loc_count = 0
            self.range_count = 0

    def _ensure_v6_loaded(self) -> None:
        if self._v6_loaded:
            return
        with _ATLAS_LOCK:
            if self._v6_loaded:
                return
            self._v6_loaded = True
            if not self.v6_tsv_path or not os.path.isfile(self.v6_tsv_path):
                return
            starts: list[int] = []
            ends: list[int] = []
            ccs: list[str] = []
            try:
                with open(self.v6_tsv_path, "r", encoding="utf-8", errors="replace") as f:
                    for ln in f:
                        if not ln or ln[0] == "#":
                            continue
                        parts = ln.rstrip("\n").split("\t")
                        if len(parts) >= 3:
                            starts.append(int(parts[0], 16))
                            ends.append(int(parts[1], 16))
                            ccs.append(parts[2].strip().upper())
                self._v6_starts = starts
                self._v6_ends = ends
                self._v6_ccs = ccs
            except Exception:
                self._v6_starts = []
                self._v6_ends = []
                self._v6_ccs = []

    def lookup(self, ip_str: str) -> dict[str, Any]:
        if not ip_str or is_private_or_lan_ip(ip_str):
            return {"found": False}
        ip_obj = normalize_ip_literal(ip_str)
        if ip_obj is None:
            return {"found": False}
        if ip_obj.version == 6:
            self._ensure_v6_loaded()
            if not self._v6_starts:
                return {"found": False}
            t6 = int(ip_obj)
            idx = bisect.bisect_right(self._v6_starts, t6) - 1
            if 0 <= idx < len(self._v6_ends) and self._v6_starts[idx] <= t6 <= self._v6_ends[idx]:
                cc6 = self._v6_ccs[idx]
                atlas = get_world_atlas(self._lists_dir)
                feat = atlas.countries_by_iso.get(cc6)
                return {
                    "found": True,
                    "cc": cc6,
                    "region": "",
                    "city": "",
                    "city_state": feat["name"] if feat else "",
                    "lat": feat["label_lat"] if feat else 0.0,
                    "lon": feat["label_lon"] if feat else 0.0,
                }
            return {"found": False}
        if not self.range_count:
            return {"found": False}
        target = int(ip_obj)
        buf = self._ranges_raw
        lo = 0
        hi = self.range_count - 1
        while lo <= hi:
            mid = (lo + hi) >> 1
            start_ip, end_ip, loc_idx = struct.unpack_from("<III", buf, mid * 12)
            if target < start_ip:
                hi = mid - 1
            elif target > end_ip:
                lo = mid + 1
            else:
                if 0 <= loc_idx < len(self._locs):
                    cc, reg, city, lat, lon = self._locs[loc_idx]
                    label = (
                        city
                        if (city and reg and city.lower() == reg.lower())
                        else (f"{city}, {reg}" if (city and reg) else (city or reg))
                    )
                    return {
                        "found": True,
                        "cc": cc,
                        "region": reg,
                        "city": city,
                        "city_state": label,
                        "lat": lat,
                        "lon": lon,
                    }
                return {"found": False}
        return {"found": False}


class SecurePCWorldAtlas:
    """Loads sovereign countries (241), states/prefectures (4,588), and cities (1,248)."""

    MAINLAND_BOUNDS: dict[str, tuple[float, float, float, float]] = {
        "US": (-126.0, -66.0, 24.0, 50.0),
        "FR": (-5.8, 9.9, 41.2, 51.4),
        "NL": (3.1, 7.4, 50.6, 53.7),
        "GB": (-8.6, 2.2, 49.7, 61.0),
        "RU": (19.0, 178.0, 41.0, 76.0),
        "NO": (4.2, 31.5, 57.8, 71.5),
        "JP": (128.0, 146.5, 30.0, 46.0),
        "AU": (112.0, 155.0, -44.2, -10.2),
        "NZ": (165.5, 179.0, -47.5, -34.0),
        "PT": (-9.8, -6.0, 36.8, 42.3),
        "ES": (-9.6, 4.5, 35.8, 44.0),
        "DK": (7.8, 15.4, 54.4, 57.9),
        "CA": (-141.0, -52.5, 41.7, 72.0),
    }

    def __init__(self, lists_dir: Optional[str] = None):
        self.countries_path = _resolve_list_file(lists_dir, "world-countries.bin")
        self.admin1_path = _resolve_list_file(lists_dir, "world-admin1.bin.gz")
        self.cities_path = _resolve_list_file(lists_dir, "world-cities.bin")

        self.countries: list[dict[str, Any]] = []
        self.countries_by_iso: dict[str, dict[str, Any]] = {}
        self.admin1_by_iso: dict[str, list[dict[str, Any]]] = {}
        self.cities_by_iso: dict[str, list[dict[str, Any]]] = {}
        self.admin1_count: int = 0
        self.city_count: int = 0
        self.total_rings: int = 0
        self.total_vertices: int = 0
        self._countries_wire_cache: Optional[dict[str, Any]] = None

        if self.countries_path:
            self._load_countries(self.countries_path)
        if self.admin1_path:
            self._load_admin1(self.admin1_path)
        if self.cities_path:
            self._load_cities(self.cities_path)

    def _load_countries(self, path: str) -> None:
        try:
            with open(path, "rb") as f:
                raw = f.read()
            if len(raw) < 10 or raw[:8] != b"WSPMAP01":
                return
            (count,) = struct.unpack_from("<H", raw, 8)
            pos = 10
            rings_sum = 0
            verts_sum = 0
            for _ in range(count):
                iso_len = raw[pos]
                pos += 1
                iso = raw[pos : pos + iso_len].decode("utf-8", errors="replace").strip().upper()
                pos += iso_len
                nm_len = raw[pos]
                pos += 1
                name = raw[pos : pos + nm_len].decode("utf-8", errors="replace").strip()
                pos += nm_len
                lbl_lon100, lbl_lat100, ring_count = struct.unpack_from("<hhH", raw, pos)
                pos += 6
                rings: list[list[int]] = []
                for _ in range(ring_count):
                    (v_count,) = struct.unpack_from("<H", raw, pos)
                    pos += 2
                    n_shorts = v_count * 2
                    coords = list(struct.unpack_from(f"<{n_shorts}h", raw, pos))
                    pos += n_shorts * 2
                    rings.append(coords)
                    verts_sum += v_count
                rings_sum += ring_count
                feat = {
                    "iso": iso,
                    "name": name,
                    "label_lon": lbl_lon100 / 100.0,
                    "label_lat": lbl_lat100 / 100.0,
                    "rings": rings,
                }
                self.countries.append(feat)
                if iso and iso not in self.countries_by_iso:
                    self.countries_by_iso[iso] = feat
            self.total_rings = rings_sum
            self.total_vertices = verts_sum
        except Exception:
            self.countries = []
            self.countries_by_iso = {}

    def _load_admin1(self, path: str) -> None:
        try:
            with gzip.open(path, "rb") as gf:
                raw = gf.read()
            if len(raw) < 10 or raw[:8] != b"WSPADM01":
                return
            (count,) = struct.unpack_from("<H", raw, 8)
            pos = 10
            loaded = 0
            for _ in range(count):
                iso_len = raw[pos]
                pos += 1
                iso = raw[pos : pos + iso_len].decode("utf-8", errors="replace").strip().upper()
                pos += iso_len
                nm_len = raw[pos]
                pos += 1
                name = raw[pos : pos + nm_len].decode("utf-8", errors="replace").strip()
                pos += nm_len
                lbl_lon, lbl_lat, min_lon, max_lon, min_lat, max_lat, ring_count = struct.unpack_from(
                    "<hhhhhhH", raw, pos
                )
                pos += 14
                rings: list[list[int]] = []
                for _ in range(ring_count):
                    (v_count,) = struct.unpack_from("<H", raw, pos)
                    pos += 2
                    n_shorts = v_count * 2
                    coords = list(struct.unpack_from(f"<{n_shorts}h", raw, pos))
                    pos += n_shorts * 2
                    rings.append(coords)
                rec = {
                    "iso": iso,
                    "name": name,
                    "label_lon": lbl_lon / 100.0,
                    "label_lat": lbl_lat / 100.0,
                    "min_lon": min_lon / 100.0,
                    "max_lon": max_lon / 100.0,
                    "min_lat": min_lat / 100.0,
                    "max_lat": max_lat / 100.0,
                    "rings": rings,
                }
                self.admin1_by_iso.setdefault(iso, []).append(rec)
                loaded += 1
            self.admin1_count = loaded
        except Exception:
            self.admin1_by_iso = {}
            self.admin1_count = 0

    def _load_cities(self, path: str) -> None:
        try:
            with open(path, "rb") as f:
                raw = f.read()
            if len(raw) < 10 or raw[:8] != b"WSPCTN01":
                return
            (count,) = struct.unpack_from("<H", raw, 8)
            pos = 10
            loaded = 0
            for _ in range(count):
                iso_len = raw[pos]
                pos += 1
                iso = raw[pos : pos + iso_len].decode("utf-8", errors="replace").strip().upper()
                pos += iso_len
                nm_len = raw[pos]
                pos += 1
                name = raw[pos : pos + nm_len].decode("utf-8", errors="replace").strip()
                pos += nm_len
                a1_len = raw[pos]
                pos += 1
                a1 = raw[pos : pos + a1_len].decode("utf-8", errors="replace").strip() if a1_len else ""
                pos += a1_len
                lon100, lat100, rank, is_cap = struct.unpack_from("<hhBB", raw, pos)
                pos += 6
                rec = {
                    "iso": iso,
                    "name": name,
                    "admin1": a1,
                    "lon": lon100 / 100.0,
                    "lat": lat100 / 100.0,
                    "rank": int(rank),
                    "capital": bool(is_cap),
                }
                self.cities_by_iso.setdefault(iso, []).append(rec)
                loaded += 1
            self.city_count = loaded
        except Exception:
            self.cities_by_iso = {}
            self.city_count = 0

    def get_country_focus_bounds(self, iso2: str) -> tuple[float, float, float, float]:
        cc = (iso2 or "").strip().upper()
        if cc in self.MAINLAND_BOUNDS:
            return self.MAINLAND_BOUNDS[cc]
        feat = self.countries_by_iso.get(cc)
        if not feat or not feat["rings"]:
            return (-180.0, 180.0, -58.0, 84.0)
        c_lon = feat["label_lon"]
        c_lat = feat["label_lat"]
        lo_x, hi_x, lo_y, hi_y = 180.0, -180.0, 90.0, -90.0
        any_ring = False
        for r in feat["rings"]:
            if len(r) < 6:
                continue
            xs = [r[i] / 100.0 for i in range(0, len(r), 2)]
            ys = [r[i] / 100.0 for i in range(1, len(r), 2)]
            rx0, rx1, ry0, ry1 = min(xs), max(xs), min(ys), max(ys)
            if len(feat["rings"]) > 1 and (
                abs((rx0 + rx1) * 0.5 - c_lon) > 38.0 or abs((ry0 + ry1) * 0.5 - c_lat) > 25.0
            ):
                continue
            lo_x = min(lo_x, rx0)
            hi_x = max(hi_x, rx1)
            lo_y = min(lo_y, ry0)
            hi_y = max(hi_y, ry1)
            any_ring = True
        if not any_ring:
            lo_x, hi_x = c_lon - 3.0, c_lon + 3.0
            lo_y, hi_y = c_lat - 2.0, c_lat + 2.0
        if hi_x - lo_x < 3.5:
            mid = (lo_x + hi_x) * 0.5
            lo_x, hi_x = mid - 1.75, mid + 1.75
        if hi_y - lo_y < 2.2:
            mid = (lo_y + hi_y) * 0.5
            lo_y, hi_y = mid - 1.1, mid + 1.1
        return (max(-180.0, lo_x), min(180.0, hi_x), max(-58.0, lo_y), min(84.0, hi_y))

    def to_countries_wire_payload(self) -> dict[str, Any]:
        if self._countries_wire_cache is not None:
            return self._countries_wire_cache
        payload = {
            "country_count": len(self.countries),
            "admin1_total": self.admin1_count,
            "city_total": self.city_count,
            "countries": [
                {
                    "iso": f["iso"],
                    "name": f["name"],
                    "lon": f["label_lon"],
                    "lat": f["label_lat"],
                    "bounds": list(self.get_country_focus_bounds(f["iso"])),
                    "rings": f["rings"],
                }
                for f in self.countries
            ],
        }
        self._countries_wire_cache = payload
        return payload

    def to_country_detail_payload(self, iso2: str) -> dict[str, Any]:
        cc = (iso2 or "").strip().upper()
        feat = self.countries_by_iso.get(cc)
        return {
            "iso": cc,
            "name": feat["name"] if feat else cc,
            "bounds": list(self.get_country_focus_bounds(cc)),
            "admin1": self.admin1_by_iso.get(cc, []),
            "cities": self.cities_by_iso.get(cc, []),
        }


def get_world_atlas(lists_dir: Optional[str] = None) -> SecurePCWorldAtlas:
    global _CACHED_ATLAS
    with _ATLAS_LOCK:
        if _CACHED_ATLAS is None or (_CACHED_ATLAS.countries == [] and lists_dir):
            _CACHED_ATLAS = SecurePCWorldAtlas(lists_dir=lists_dir)
        return _CACHED_ATLAS


def get_city_geoip(lists_dir: Optional[str] = None) -> SecurePCCityGeoIP:
    global _CACHED_CITY_DB
    with _ATLAS_LOCK:
        if _CACHED_CITY_DB is None or (_CACHED_CITY_DB.range_count == 0 and lists_dir):
            _CACHED_CITY_DB = SecurePCCityGeoIP(lists_dir=lists_dir)
        return _CACHED_CITY_DB
