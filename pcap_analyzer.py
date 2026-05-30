#!/usr/bin/env python3
"""
pcap_analyzer.py — Extract cell tower, GPS, and signal data from a rayhunter PCAP.

Produces a CSV with one row per relevant packet. Four packet types are extracted:
  SIB1            — LTE broadcast carrying cell identity (MCC/MNC/TAC/cellId)
  MeasurementReport — UE report with serving-cell RSRP and RSRQ
  SignalReport      — Raw modem signal measurements (GSMTAP type 17)
  TimingAdvance     — MAC-layer timing advance values (GSMTAP type 15, frame_nr field)

Cell identity is carried forward from the most recent SIB1 on the same ARFCN
so that non-SIB1 rows have context about which cell they belong to.

Usage:
    python3 pcap_analyzer.py <capture.pcapng> <output.csv>
"""

import csv
import json
import subprocess
import sys
from argparse import ArgumentParser


# 3GPP TS 36.133 RSRP/RSRQ conversion constants
RSRP_OFFSET = 141   # RSRP (dBm) = range_index − 141  (index range: 0–97)
RSRQ_SCALE  = 0.5   # RSRQ (dB)  = range_index × 0.5 − 20  (index range: 0–34)
RSRQ_OFFSET = 20


# ── tshark helpers ────────────────────────────────────────────────────────────

def tshark_json(pcap, display_filter=None):
    """Run tshark and return a list of packet dicts (tshark -T json format)."""
    cmd = ["tshark", "-r", pcap, "-T", "json"]
    if display_filter:
        cmd += ["-Y", display_filter]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if not result.stdout.strip():
        return []
    return json.loads(result.stdout)


def tshark_fields(pcap, display_filter, fields):
    """
    Run tshark with -T fields -e <field> … and return a list of dicts.
    Empty field values are represented as empty strings.
    """
    cmd = ["tshark", "-r", pcap, "-T", "fields", "-Y", display_filter]
    for f in fields:
        cmd += ["-e", f]
    result = subprocess.run(cmd, capture_output=True, text=True)
    rows = []
    for line in result.stdout.splitlines():
        parts = line.split("\t")
        # Pad to the number of requested fields in case trailing tabs are omitted
        while len(parts) < len(fields):
            parts.append("")
        rows.append(dict(zip(fields, parts)))
    return rows


# ── field converters ──────────────────────────────────────────────────────────

def parse_gps(comment):
    """Parse GPS JSON from a frame comment. Returns (unix_ts, lat, lon)."""
    if not comment:
        return None, None, None
    try:
        d = json.loads(comment)
        return d.get("unix_ts"), d.get("lat"), d.get("lon")
    except (json.JSONDecodeError, TypeError):
        return None, None, None


def hex_to_int(hex_str):
    """Convert a plain hex string (e.g. '04d2') to a decimal integer."""
    return int(hex_str, 16) if hex_str else None


def cell_id_from_hex(hex_str):
    """
    Convert the 8-char hex cellIdentity field to a decimal integer.
    LTE cellIdentity is 28 bits stored in 32 bits with 4 LSB padding bits,
    so we shift right by 4 to get the actual value.
    """
    return int(hex_str, 16) >> 4 if hex_str else None


def rsrp_to_dbm(index):
    """Convert RSRP range index (3GPP 36.133 Table 9.1.4-1) to dBm."""
    return int(index) - RSRP_OFFSET if index else None


def rsrq_to_db(index):
    """Convert RSRQ range index (3GPP 36.133 Table 9.1.7-1) to dB."""
    return int(index) * RSRQ_SCALE - RSRQ_OFFSET if index else None


def find_in(obj, key):
    """Recursively find the first occurrence of key in a nested dict/list."""
    if isinstance(obj, dict):
        if key in obj:
            return obj[key]
        for v in obj.values():
            r = find_in(v, key)
            if r is not None:
                return r
    elif isinstance(obj, list):
        for item in obj:
            r = find_in(item, key)
            if r is not None:
                return r
    return None


# ── per-type collectors ───────────────────────────────────────────────────────

def collect_sib1(pcap):
    """
    Extract SIB1 (SystemInformationBlockType1) packets.
    These carry the serving-cell identity: MCC, MNC, TAC, cellIdentity, ARFCN.
    """
    fields = [
        "frame.number", "frame.comment",
        "e212.mcc", "e212.mnc",
        "lte-rrc.trackingAreaCode",  # 16-bit hex, e.g. "04d2"
        "lte-rrc.cellIdentity",      # 28-bit hex in 32-bit field, e.g. "02716020"
        "gsmtap.arfcn",
    ]
    rows = tshark_fields(pcap, "lte-rrc.systemInformationBlockType1_element", fields)
    records = []
    for r in rows:
        gps_ts, lat, lon = parse_gps(r.get("frame.comment"))
        records.append({
            "frame":         r.get("frame.number"),
            "packet_type":   "SIB1",
            "gps_timestamp": gps_ts,
            "latitude":      lat,
            "longitude":     lon,
            "mcc":           r.get("e212.mcc") or None,
            "mnc":           r.get("e212.mnc") or None,
            "tac":           hex_to_int(r.get("lte-rrc.trackingAreaCode")),
            "cell_id":       cell_id_from_hex(r.get("lte-rrc.cellIdentity")),
            "arfcn":         r.get("gsmtap.arfcn") or None,
            "signal_dbm":    None,
            "rsrp_dbm":      None,
            "rsrq_db":       None,
            "timing_advance": None,
        })
    return records


def collect_measurements(pcap):
    """
    Extract MeasurementReport packets.
    These carry the UE's serving-cell RSRP and RSRQ measurements.
    Cell identity fields are filled in later from the SIB1 state.
    """
    packets = tshark_json(pcap, "lte-rrc.measurementReport_element")
    records = []
    for pkt in packets:
        layers = pkt.get("_source", {}).get("layers", {})
        frame  = layers.get("frame", {})
        gsmtap = layers.get("gsmtap", {})
        lte    = layers.get("lte_rrc", {})

        # Serving-cell measurements are in measResultPCell_element
        pcell = find_in(lte, "lte-rrc.measResultPCell_element")
        if not pcell:
            continue

        # frame.comment is in the pkt_comment layer in tshark JSON output
        comment = layers.get("pkt_comment", {}).get("frame.comment")
        gps_ts, lat, lon = parse_gps(comment)
        records.append({
            "frame":         frame.get("frame.number"),
            "packet_type":   "MeasurementReport",
            "gps_timestamp": gps_ts,
            "latitude":      lat,
            "longitude":     lon,
            "mcc":           None,  # filled from cell state
            "mnc":           None,
            "tac":           None,
            "cell_id":       None,
            "arfcn":         gsmtap.get("gsmtap.arfcn") or None,
            "signal_dbm":    None,
            "rsrp_dbm":      rsrp_to_dbm(pcell.get("lte-rrc.rsrpResult")),
            "rsrq_db":       rsrq_to_db(pcell.get("lte-rrc.rsrqResult")),
            "timing_advance": None,
        })
    return records


def collect_timing_advances(pcap):
    """
    Extract timing advance values from GSMTAP type-15 (LTE MAC framed) frames.
    Rayhunter encodes the TA value in the gsmtap.frame_nr field of these frames.
    The filter gsmtap.frame_nr && gsmtap.type==15 selects only frames where TA
    is present (frame_nr == 0 means no TA was reported).
    Cell identity is filled in later from SIB1 state.
    """
    fields = [
        "frame.number", "frame.comment",
        "gsmtap.arfcn", "gsmtap.frame_nr",
    ]
    # 2047 (0x7FF) is rayhunter's sentinel for "no TA in this frame"; exclude it.
    rows = tshark_fields(pcap, "gsmtap.frame_nr && gsmtap.type==15", fields)
    records = []
    for r in rows:
        ta = r.get("gsmtap.frame_nr")
        if not ta or int(ta) == 2047:
            continue
        gps_ts, lat, lon = parse_gps(r.get("frame.comment"))
        records.append({
            "frame":          r.get("frame.number"),
            "packet_type":    "TimingAdvance",
            "gps_timestamp":  gps_ts,
            "latitude":       lat,
            "longitude":      lon,
            "mcc":            None,
            "mnc":            None,
            "tac":            None,
            "cell_id":        None,
            "arfcn":          r.get("gsmtap.arfcn") or None,
            "signal_dbm":     None,
            "rsrp_dbm":       None,
            "rsrq_db":        None,
            "timing_advance": int(ta),
        })
    return records


def collect_signal_reports(pcap):
    """
    Extract GSMTAP type-17 frames, which are raw modem signal measurements.
    These provide periodic RSSI readings on the serving cell's ARFCN.
    Cell identity is filled in later from SIB1 state.
    """
    fields = [
        "frame.number", "frame.comment",
        "gsmtap.arfcn", "gsmtap.signal_dbm",
    ]
    rows = tshark_fields(pcap, "gsmtap.type==17", fields)
    records = []
    for r in rows:
        sig = r.get("gsmtap.signal_dbm")
        if not sig:
            continue
        gps_ts, lat, lon = parse_gps(r.get("frame.comment"))
        records.append({
            "frame":         r.get("frame.number"),
            "packet_type":   "SignalReport",
            "gps_timestamp": gps_ts,
            "latitude":      lat,
            "longitude":     lon,
            "mcc":           None,
            "mnc":           None,
            "tac":           None,
            "cell_id":       None,
            "arfcn":         r.get("gsmtap.arfcn") or None,
            "signal_dbm":    sig,
            "rsrp_dbm":      None,
            "rsrq_db":       None,
            "timing_advance": None,
        })
    return records


# ── state propagation ────────────────────────────────────────────────────────

CELL_KEYS   = ("mcc", "mnc", "tac", "cell_id")
METRIC_KEYS = ("signal_dbm", "rsrp_dbm", "rsrq_db", "timing_advance")


def apply_all_state(records):
    """
    Carry all known values forward so every row has the full picture.

    Cell identity (mcc/mnc/tac/cell_id) comes from the most recent SIB1.
    When the serving cell changes, measurement metrics are reset to None so
    stale readings from a previous tower don't bleed into the new one.

    Metrics (signal_dbm, rsrp_dbm, rsrq_db, timing_advance) each come from
    the most recent packet that reported that specific value, regardless of
    packet type — this is the "check immediate previous packets" correlation
    the user described.

    Records must be sorted by frame number before calling.
    """
    state = dict.fromkeys(CELL_KEYS + METRIC_KEYS)

    for rec in records:
        if rec["packet_type"] == "SIB1":
            new_cell_id = rec["cell_id"]
            # Reset metrics only when actually switching to a different cell
            if (new_cell_id is not None
                    and state["cell_id"] is not None
                    and new_cell_id != state["cell_id"]):
                for k in METRIC_KEYS:
                    state[k] = None
            for k in CELL_KEYS:
                if rec[k] is not None:
                    state[k] = rec[k]
        else:
            # Update state with any metric this packet contributes
            for k in METRIC_KEYS:
                if rec[k] is not None:
                    state[k] = rec[k]

        # Fill missing cell identity from state; carry other metrics forward too,
        # EXCEPT timing_advance — only the row that directly measured it carries it,
        # so we never silently pair a stale TA with a different cell's tower pin.
        for k in CELL_KEYS + METRIC_KEYS:
            if rec[k] is None:
                if k == "timing_advance" and rec["packet_type"] != "TimingAdvance":
                    continue
                rec[k] = state[k]

    return records


# ── main ──────────────────────────────────────────────────────────────────────

FIELDNAMES = [
    "frame", "packet_type",
    "gps_timestamp", "latitude", "longitude",
    "mcc", "mnc", "tac", "cell_id",
    "arfcn", "signal_dbm", "rsrp_dbm", "rsrq_db",
    "timing_advance",
]


def analyze(pcap, output_csv):
    print("Extracting SIB1 (cell identity)...")
    sib1 = collect_sib1(pcap)
    print(f"  {len(sib1)} rows")

    print("Extracting MeasurementReport (RSRP/RSRQ)...")
    meas = collect_measurements(pcap)
    print(f"  {len(meas)} rows")

    print("Extracting SignalReport (raw modem signal)...")
    sigs = collect_signal_reports(pcap)
    print(f"  {len(sigs)} rows")

    print("Extracting TimingAdvance (MAC layer)...")
    tas = collect_timing_advances(pcap)
    print(f"  {len(tas)} rows")

    # Sort all records by frame number and propagate cell identity forward
    all_records = sorted(sib1 + meas + sigs + tas, key=lambda r: int(r["frame"] or 0))
    all_records = apply_all_state(all_records)

    with open(output_csv, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDNAMES)
        writer.writeheader()
        writer.writerows(all_records)

    print(f"Wrote {len(all_records)} rows → {output_csv}")


if __name__ == "__main__":
    parser = ArgumentParser(description="Analyze a rayhunter PCAP for cell tower and signal data")
    parser.add_argument("pcap",   help="Input .pcapng file")
    parser.add_argument("output", help="Output .csv file")
    args = parser.parse_args()
    analyze(args.pcap, args.output)
