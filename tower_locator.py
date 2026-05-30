#!/usr/bin/env python3
"""
tower_locator.py — Enrich a pcap_analyzer.py CSV with tower coordinates.

Queries providers in the order defined in PROVIDERS.  The first one to return
a result is used; remaining providers are tried only on failure (404 / error).

Results are cached in a CSV keyed by (MCC, MNC, TAC, cell_id) so subsequent
runs skip already-resolved towers.  Each cached entry records which provider
supplied the data.

The enriched CSV gains four columns:
    tower_lat, tower_lon, tower_accuracy_m, tower_source

Usage:
    python3 tower_locator.py output.csv [enriched.csv] [--cache tower_cache.csv]
"""

import csv
import json
import os
import sys
import time
import urllib.request
import urllib.error
from argparse import ArgumentParser
from datetime import datetime, timezone

# ── provider configuration ────────────────────────────────────────────────────
# Keys live in config.py (gitignored). Copy config.example.py → config.py and
# fill in your keys. Providers are tried in the listed order; the first to
# return a result wins. Leave api_key as "YOUR_…" to skip a provider.
# BeaconDB needs no key — set api_key to None to enable it.

try:
    from config import PROVIDERS
except ImportError:
    # config.py missing — all keyed providers will be skipped; only BeaconDB runs.
    PROVIDERS = [
        {"name": "OpenCellID", "api_key": "YOUR_OPENCELLID_API_KEY"},
        {"name": "Google",     "api_key": "YOUR_GOOGLE_API_KEY"},
        {"name": "BeaconDB",   "api_key": None},
    ]

# Single high-signal cell makes the API snap its result to the tower itself
FAKE_SIGNAL_DBM  = -50
REQUEST_DELAY_S  = 0.25   # pause between requests (seconds)


# ── cache ─────────────────────────────────────────────────────────────────────

CACHE_FIELDS = [
    "mcc", "mnc", "tac", "cell_id",
    "tower_lat", "tower_lon", "tower_accuracy_m", "tower_source",
    "queried_at",
]


def load_cache(path):
    """Return dict mapping (mcc, mnc, tac, cell_id) → (lat, lon, accuracy_m, source)."""
    cache = {}
    try:
        with open(path, newline="") as f:
            for row in csv.DictReader(f):
                key = (row["mcc"], row["mnc"], row["tac"], row["cell_id"])
                cache[key] = (
                    row["tower_lat"],
                    row["tower_lon"],
                    row.get("tower_accuracy_m", ""),
                    row.get("tower_source", ""),      # absent in old cache files
                )
    except FileNotFoundError:
        pass
    return cache


def append_cache(path, mcc, mnc, tac, cell_id, lat, lon, accuracy_m, source):
    """Append one resolved tower entry to the cache CSV."""
    write_header = not os.path.exists(path)
    with open(path, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=CACHE_FIELDS)
        if write_header:
            w.writeheader()
        w.writerow({
            "mcc": mcc, "mnc": mnc, "tac": tac, "cell_id": cell_id,
            "tower_lat":        lat,
            "tower_lon":        lon,
            "tower_accuracy_m": accuracy_m or "",
            "tower_source":     source,
            "queried_at":       datetime.now(tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        })


# ── per-provider query functions ──────────────────────────────────────────────

def _post_json(url, payload):
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read())


def _query_google(mcc, mnc, tac, cell_id, api_key):
    url  = f"https://www.googleapis.com/geolocation/v1/geolocate?key={api_key}"
    data = _post_json(url, {
        "considerIp": False,
        "cellTowers": [{
            "mobileCountryCode": int(mcc),
            "mobileNetworkCode": int(mnc),
            "locationAreaCode":  int(tac),
            "cellId":            int(cell_id),
            "signalStrength":    FAKE_SIGNAL_DBM,
        }],
    })
    loc = data["location"]
    acc = data.get("accuracy")
    return str(loc["lat"]), str(loc["lng"]), str(round(acc)) if acc else ""


def _query_opencellid(mcc, mnc, tac, cell_id, api_key):
    # api.opencellid.org is deprecated; the live endpoint is Unwired Labs
    data = _post_json("https://us1.unwiredlabs.com/v2/process.php", {
        "token":  api_key,
        "radio":  "LTE",
        "mcc":    int(mcc),
        "mnc":    int(mnc),
        "cells":  [{"lac": int(tac), "cid": int(cell_id)}],
        "address": 0,
    })
    if data.get("status") != "ok" or "lat" not in data:
        raise ValueError(data.get("message", "cell not found"))
    acc = data.get("accuracy")
    return str(data["lat"]), str(data["lon"]), str(round(acc)) if acc else ""


def _query_beacondb(mcc, mnc, tac, cell_id, api_key):   # api_key unused
    data = _post_json("https://beacondb.net/v1/geolocate", {
        "cellTowers": [{
            "radioType":         "lte",
            "mobileCountryCode": int(mcc),
            "mobileNetworkCode": int(mnc),
            "locationAreaCode":  int(tac),
            "cellId":            int(cell_id),
        }],
    })
    loc = data["location"]
    acc = data.get("accuracy")
    return str(loc["lat"]), str(loc["lng"]), str(round(acc)) if acc else ""


_PROVIDER_FNS = {
    "Google":     _query_google,
    "OpenCellID": _query_opencellid,
    "BeaconDB":   _query_beacondb,
}


def _active_providers():
    """Yield providers that have a real key (not a YOUR_… placeholder)."""
    for p in PROVIDERS:
        key = p.get("api_key")
        if isinstance(key, str) and key.startswith("YOUR_"):
            continue
        yield p


def query_tower(mcc, mnc, tac, cell_id):
    """
    Try each active provider in order.
    Returns (lat, lon, accuracy_m, source_name) or (None, None, None, None).
    """
    for p in _active_providers():
        name = p["name"]
        try:
            lat, lon, acc = _PROVIDER_FNS[name](mcc, mnc, tac, cell_id, p.get("api_key"))
            return lat, lon, acc, name
        except urllib.error.HTTPError as e:
            body = e.read().decode(errors="replace")
            print(f"    {name}: HTTP {e.code} — {body[:80].strip()}")
        except (urllib.error.URLError, ValueError, KeyError, json.JSONDecodeError) as e:
            print(f"    {name}: {e}")
    return None, None, None, None


# ── enrichment ────────────────────────────────────────────────────────────────

def enrich(input_csv, output_csv, cache_path):
    active = list(_active_providers())
    if not active:
        sys.exit("No providers configured. Add at least one API key to PROVIDERS.")
    print(f"Provider order: {' → '.join(p['name'] for p in active)}")

    with open(input_csv, newline="") as f:
        reader     = csv.DictReader(f)
        fieldnames = list(reader.fieldnames or [])
        rows       = list(reader)

    towers = {
        (row["mcc"], row["mnc"], row["tac"], row["cell_id"])
        for row in rows
        if all(row.get(k) for k in ("mcc", "mnc", "tac", "cell_id"))
    }
    print(f"Found {len(towers)} unique towers in {input_csv}")

    cache  = load_cache(cache_path)
    misses = sorted(t for t in towers if t not in cache)
    print(f"  Cache hits: {len(towers) - len(misses)}  API queries needed: {len(misses)}")

    for mcc, mnc, tac, cell_id in misses:
        print(f"  cell {cell_id} (MCC={mcc} MNC={mnc} TAC={tac})")
        lat, lon, acc, src = query_tower(mcc, mnc, tac, cell_id)
        if lat is not None:
            cache[(mcc, mnc, tac, cell_id)] = (lat, lon, acc, src)
            append_cache(cache_path, mcc, mnc, tac, cell_id, lat, lon, acc, src)
            suffix = f"  ±{acc} m" if acc else ""
            print(f"    → {src}: {lat}, {lon}{suffix}")
        else:
            print("    → not found in any provider")
        time.sleep(REQUEST_DELAY_S)

    if not misses:
        print("  (all towers cached — delete tower_cache.csv to re-query)")

    drop = {"tower_lat", "tower_lon", "tower_accuracy_m", "tower_source"}
    out_fields = [f for f in fieldnames if f not in drop]
    out_fields += ["tower_lat", "tower_lon", "tower_accuracy_m", "tower_source"]

    with open(output_csv, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=out_fields)
        writer.writeheader()
        for row in rows:
            key = (row.get("mcc",""), row.get("mnc",""), row.get("tac",""), row.get("cell_id",""))
            tlat, tlon, tacc, tsrc = cache.get(key, ("", "", "", ""))
            row["tower_lat"]        = tlat or ""
            row["tower_lon"]        = tlon or ""
            row["tower_accuracy_m"] = tacc or ""
            row["tower_source"]     = tsrc or ""
            writer.writerow({k: row.get(k, "") for k in out_fields})

    print(f"Wrote {len(rows)} rows → {output_csv}")


# ── main ──────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    parser = ArgumentParser(
        description="Enrich pcap_analyzer CSV with tower coordinates from multiple providers"
    )
    parser.add_argument("csv",    help="Input CSV from pcap_analyzer.py")
    parser.add_argument("output", nargs="?", help="Output CSV (default: overwrites input)")
    parser.add_argument("--cache", default="tower_cache.csv", metavar="FILE",
                        help="Shared cache CSV (default: tower_cache.csv)")
    args = parser.parse_args()

    enrich(args.csv, args.output or args.csv, args.cache)
