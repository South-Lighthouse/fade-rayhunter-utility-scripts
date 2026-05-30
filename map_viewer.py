#!/usr/bin/env python3
"""
map_viewer.py — Interactive HTML map from pcap_analyzer.py / tower_locator.py CSV.

Shows the device path, per-measurement data, TA distance ring, and (when tower
coordinates are available from tower_locator.py) a marker for each unique cell
tower.  A warning chip appears whenever the current measurement has no tower
location in Google's database.

Usage:
    python3 map_viewer.py <input.csv> [output.html]
"""

import csv
import json
import sys
from argparse import ArgumentParser
from collections import defaultdict
from datetime import datetime, timezone

TA_METERS_PER_STEP = 78.125   # 16 × Ts × c / 2, Ts = 1/30.72 MHz

# Accuracy circles larger than this are sentinel/default values (e.g. BeaconDB's 25 000 m),
# not real estimates — skip drawing them.
MAX_ACCURACY_CIRCLE_M = 5000


# ── data preparation ──────────────────────────────────────────────────────────

def load_and_aggregate(csv_path):
    """
    Collapse the CSV to one entry per GPS timestamp.
    Returns (points, towers) where towers is one entry per unique cell_id
    that has a resolved Google location.
    """
    buckets = defaultdict(dict)
    with open(csv_path, newline="") as f:
        for row in csv.DictReader(f):
            ts = row.get("gps_timestamp")
            if not ts or not row.get("latitude"):
                continue
            b = buckets[ts]
            for k, v in row.items():
                if v:
                    b[k] = v

    points    = []
    tower_set = {}   # cell_id → tower dict (deduplicated)

    for ts in sorted(buckets.keys(), key=int):
        b       = buckets[ts]
        ta_str  = b.get("timing_advance")
        ta      = int(ta_str) if ta_str else None
        dt      = datetime.fromtimestamp(int(ts), tz=timezone.utc)
        cell_id = b.get("cell_id", "")

        tw_lat = float(b["tower_lat"]) if b.get("tower_lat") else None
        tw_lon = float(b["tower_lon"]) if b.get("tower_lon") else None

        if cell_id and tw_lat is not None and cell_id not in tower_set:
            acc_str = b.get("tower_accuracy_m", "")
            tower_set[cell_id] = {
                "cell_id":    cell_id,
                "lat": tw_lat, "lon": tw_lon,
                "mcc":    b.get("mcc", ""),
                "mnc":    b.get("mnc", ""),
                "tac":    b.get("tac", ""),
                "accuracy_m": int(float(acc_str)) if acc_str else None,
                "accuracy_ok": int(float(acc_str)) <= MAX_ACCURACY_CIRCLE_M if acc_str else False,
                "source": b.get("tower_source", ""),
            }

        points.append({
            "ts":  int(ts),
            "iso": dt.strftime("%Y-%m-%d %H:%M:%S UTC"),
            "lat": float(b["latitude"]),
            "lon": float(b["longitude"]),
            "cell_id":    cell_id,
            "mcc":        b.get("mcc",        ""),
            "mnc":        b.get("mnc",        ""),
            "tac":        b.get("tac",        ""),
            "arfcn":      b.get("arfcn",      ""),
            "signal_dbm": b.get("signal_dbm", ""),
            "rsrp_dbm":   b.get("rsrp_dbm",   ""),
            "rsrq_db":    b.get("rsrq_db",    ""),
            "ta":         ta,
            "ta_inner_m": round(ta * TA_METERS_PER_STEP)       if ta is not None else None,
            "ta_outer_m": round((ta + 1) * TA_METERS_PER_STEP) if ta is not None else None,
            "tower_lat":  tw_lat,
            "tower_lon":  tw_lon,
            "tower_src":  b.get("tower_source", ""),
        })

    towers = list(tower_set.values())
    return points, towers


# ── HTML generation ───────────────────────────────────────────────────────────

HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Rayhunter Capture Map</title>
<link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css"/>
<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }

  body {
    font-family: system-ui, -apple-system, 'Helvetica Neue', sans-serif;
    background: #f0f0f5;
    color: #1c1c1e;
    display: flex;
    flex-direction: column;
    height: 100vh;
  }

  #map { flex: 1; min-height: 0; }

  #panel {
    background: #fff;
    border-top: 2px solid #d1d1d6;
    padding: 10px 14px;
    display: flex;
    flex-direction: column;
    gap: 8px;
    flex-shrink: 0;
  }

  /* ── slider row ── */
  #slider-row { display: flex; align-items: center; gap: 10px; }

  #btn-play {
    background: #c0392b;
    border: none;
    color: #fff;
    font-size: 16px;
    width: 34px; height: 28px;
    border-radius: 4px;
    cursor: pointer;
    flex-shrink: 0;
  }
  #btn-play:hover { background: #e74c3c; }

  #slider {
    flex: 1;
    cursor: pointer;
    accent-color: #c0392b;
    height: 4px;
  }

  #speed-select {
    background: #f4f4f8;
    color: #1c1c1e;
    border: 1px solid #d1d1d6;
    border-radius: 4px;
    padding: 2px 6px;
    font-size: 12px;
    cursor: pointer;
  }

  #time-label {
    font-size: 12px;
    color: #636366;
    flex-shrink: 0;
    min-width: 185px;
    text-align: right;
  }

  /* ── measurement chips ── */
  #fields { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }

  .chip {
    background: #f4f4f8;
    border: 1px solid #d1d1d6;
    border-radius: 4px;
    padding: 3px 10px;
    font-size: 12px;
    white-space: nowrap;
    display: flex;
    align-items: center;
    gap: 4px;
  }
  .chip-label { color: #636366; }
  .chip-value { color: #c0392b; font-weight: 600; }

  /* warning chip — shown when the current cell has no Google location */
  #warn-chip {
    background: #c0392b;
    border: 1px solid #922b21;
    border-radius: 4px;
    padding: 3px 10px;
    font-size: 12px;
    color: #fff;
    font-weight: 700;
    display: none;
    align-items: center;
    gap: 4px;
  }

  #note { font-size: 11px; color: #3a3a3c; }

  .leaflet-tile-pane { filter: grayscale(100%); }
</style>
</head>
<body>

<div id="map"></div>

<div id="panel">

  <div id="slider-row">
    <button id="btn-play" title="Play / Pause">▶</button>
    <input id="slider" type="range" min="0" max="__MAX__" value="0" step="1">
    <select id="speed-select" title="Playback speed">
      <option value="400">0.5×</option>
      <option value="200" selected>1×</option>
      <option value="100">2×</option>
      <option value="50">4×</option>
    </select>
    <span id="time-label">—</span>
  </div>

  <div id="fields">
    <!-- measurement chips injected by JS -->
    <div id="warn-chip">⚠ Tower location unknown</div>
  </div>

  <div id="note">
    TA ring = approx. distance to serving tower &nbsp;·&nbsp;
    inner = TA × 78.125 m &nbsp;·&nbsp; outer = (TA+1) × 78.125 m &nbsp;·&nbsp;
    <span style="color:#1e90ff">●</span> Google &nbsp;
    <span style="color:#27ae60">●</span> OpenCellID &nbsp;
    <span style="color:#8e44ad">●</span> BeaconDB &nbsp;·&nbsp;
    dashed ring = provider accuracy (68 % confidence)
  </div>

</div>

<script>
const POINTS = __POINTS_JSON__;
const TOWERS = __TOWERS_JSON__;

// ── map setup ──────────────────────────────────────────────────────────────
const map = L.map('map').setView([__CENTER_LAT__, __CENTER_LON__], __ZOOM__);

L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
  attribution: '© <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors',
  maxZoom: 20,
}).addTo(map);

// Full device path — muted trail
const allCoords = POINTS.map(p => [p.lat, p.lon]);
L.polyline(allCoords, { color: '#336', weight: 3, opacity: 0.4 }).addTo(map);

// Active tail — red, last N steps
const TAIL_LEN = 25;
const tailLine = L.polyline([], { color: '#e74c3c', weight: 4, opacity: 0.85 }).addTo(map);

// Current device position marker
const dot = L.circleMarker(allCoords[0], {
  radius: 8, color: '#fff', weight: 2,
  fillColor: '#e74c3c', fillOpacity: 1,
}).addTo(map);

// ── tower markers ──────────────────────────────────────────────────────────
const MAX_ACC_M = __MAX_ACC_M__;   // accuracy circles beyond this are suppressed

// Colour varies by data source so you can see at a glance where each pin came from.
const SOURCE_STYLE = {
  'Google':     { fill: '#1e90ff', border: '#0a4fa8' },
  'OpenCellID': { fill: '#27ae60', border: '#1a7a40' },
  'BeaconDB':   { fill: '#8e44ad', border: '#6c3483' },
};
const DEFAULT_STYLE = { fill: '#888', border: '#444' };

// One marker + one optional accuracy circle per unique tower; neither is on the
// map until that tower becomes the active serving cell.
const towerMarkers    = {};
const towerAccCircles = {};

TOWERS.forEach(t => {
  const col = SOURCE_STYLE[t.source] || DEFAULT_STYLE;
  const accOk  = t.accuracy_m && t.accuracy_m <= MAX_ACC_M;
  const accLabel = t.accuracy_m
    ? (accOk ? `Accuracy: ±${t.accuracy_m} m` : `Accuracy: ±${t.accuracy_m} m ⚠ low confidence`)
    : '';
  const tip = [
    `Cell ${t.cell_id}`,
    `MCC ${t.mcc} / MNC ${t.mnc} · TAC ${t.tac}`,
    t.source ? `Source: ${t.source}` : '',
    accLabel,
  ].filter(Boolean).join('<br>');

  towerMarkers[t.cell_id] = L.circleMarker([t.lat, t.lon], {
    radius: 10, weight: 3, fillOpacity: 1,
    color: col.border, fillColor: col.fill,
  }).bindTooltip(tip, { direction: 'top' });

  if (accOk) {
    towerAccCircles[t.cell_id] = L.circle([t.lat, t.lon], {
      radius: t.accuracy_m,
      color: col.fill, weight: 3, dashArray: '5 4',
      fillColor: col.fill, fillOpacity: 0.07,
    });
  }
});

let activeTowerMarker = null;
let activeTowerAcc    = null;

function updateTower(p) {
  if (activeTowerMarker) { map.removeLayer(activeTowerMarker); activeTowerMarker = null; }
  if (activeTowerAcc)    { map.removeLayer(activeTowerAcc);    activeTowerAcc    = null; }

  const warn = document.getElementById('warn-chip');
  if (p.tower_lat != null && towerMarkers[p.cell_id]) {
    activeTowerMarker = towerMarkers[p.cell_id];
    activeTowerMarker.addTo(map);
    if (towerAccCircles[p.cell_id]) {
      activeTowerAcc = towerAccCircles[p.cell_id];
      activeTowerAcc.addTo(map);
    }
    warn.style.display = 'none';
  } else {
    warn.style.display = 'flex';
  }
}

// ── TA ring ────────────────────────────────────────────────────────────────
let ringInner = null, ringOuter = null;

function clearRing() {
  if (ringInner) { map.removeLayer(ringInner); ringInner = null; }
  if (ringOuter) { map.removeLayer(ringOuter); ringOuter = null; }
}

function drawRing(lat, lon, innerM, outerM) {
  clearRing();
  const opts = {
    color: '#e67e22', weight: 3, dashArray: '8 5',
    fillColor: '#f39c12', fillOpacity: 0.07,
  };
  ringOuter = L.circle([lat, lon], { radius: outerM, ...opts }).addTo(map);
  // Inner circle masks the centre to create an annulus effect
  ringInner = L.circle([lat, lon], {
    radius: innerM,
    color: '#e67e22', weight: 3, dashArray: '6 4',
    fillColor: '#fff', fillOpacity: 0.65,
  }).addTo(map);
}

// ── info chips ─────────────────────────────────────────────────────────────
const CHIPS = [
  { id: 'cell_id',    label: 'Cell ID'    },
  { id: 'mcc_mnc',    label: 'MCC/MNC'   },
  { id: 'tac',        label: 'TAC'        },
  { id: 'arfcn',      label: 'ARFCN'     },
  { id: 'signal',     label: 'Signal'     },
  { id: 'rsrp',       label: 'RSRP'      },
  { id: 'rsrq',       label: 'RSRQ'      },
  { id: 'ta',         label: 'TA'         },
  { id: 'ta_range',   label: 'TA range'   },
  { id: 'tower_src',  label: 'Tower src'  },
];

const fieldsDiv = document.getElementById('fields');
const warnChip  = document.getElementById('warn-chip');

// Insert chips before the warning chip so it stays at the end
CHIPS.forEach(c => {
  const el = document.createElement('div');
  el.className = 'chip';
  el.innerHTML =
    `<span class="chip-label">${c.label}</span>` +
    `<span class="chip-value" id="c-${c.id}">—</span>`;
  fieldsDiv.insertBefore(el, warnChip);
});

function setChip(id, val) {
  document.getElementById('c-' + id).textContent = val || '—';
}

// ── update ─────────────────────────────────────────────────────────────────
let lastCellId = null;

function update(i) {
  const p      = POINTS[i];
  const latlng = [p.lat, p.lon];

  dot.setLatLng(latlng);
  tailLine.setLatLngs(allCoords.slice(Math.max(0, i - TAIL_LEN), i + 1));

  // TA ring
  if (p.ta_inner_m != null) {
    drawRing(p.lat, p.lon, p.ta_inner_m, p.ta_outer_m);
  } else {
    clearRing();
  }

  // Flash dot on cell change
  if (p.cell_id && p.cell_id !== lastCellId) {
    dot.setStyle({ fillColor: '#f39c12' });
    setTimeout(() => dot.setStyle({ fillColor: '#e74c3c' }), 600);
    lastCellId = p.cell_id;
  }

  // Tower marker highlight + warning
  updateTower(p);

  // Chips
  document.getElementById('time-label').textContent = p.iso;
  setChip('cell_id',  p.cell_id);
  setChip('mcc_mnc',  (p.mcc && p.mnc) ? p.mcc + '/' + p.mnc : '');
  setChip('tac',      p.tac);
  setChip('arfcn',    (p.arfcn && p.arfcn !== '0') ? p.arfcn : '');
  setChip('signal',   p.signal_dbm ? p.signal_dbm + ' dBm' : '');
  setChip('rsrp',     p.rsrp_dbm   ? p.rsrp_dbm   + ' dBm' : '');
  setChip('rsrq',     p.rsrq_db    ? p.rsrq_db    + ' dB'  : '');
  setChip('ta',       p.ta != null  ? String(p.ta) : '');
  setChip('ta_range', p.ta_inner_m != null
    ? p.ta_inner_m + ' – ' + p.ta_outer_m + ' m' : '');
  setChip('tower_src', p.tower_src || '');
}

// ── controls ────────────────────────────────────────────────────────────────
const slider   = document.getElementById('slider');
const btnPlay  = document.getElementById('btn-play');
const speedSel = document.getElementById('speed-select');

slider.addEventListener('input', () => update(+slider.value));

document.addEventListener('keydown', e => {
  if (e.key === 'ArrowRight') { slider.value = Math.min(+slider.value + 1, POINTS.length - 1); update(+slider.value); }
  if (e.key === 'ArrowLeft')  { slider.value = Math.max(+slider.value - 1, 0);                 update(+slider.value); }
  if (e.key === ' ')          { btnPlay.click(); e.preventDefault(); }
});

let playing = false, timer = null;

function stepPlay() {
  const next = (+slider.value + 1) % POINTS.length;
  slider.value = next;
  update(next);
  map.panTo([POINTS[next].lat, POINTS[next].lon], { animate: true, duration: 0.15 });
}

btnPlay.addEventListener('click', () => {
  playing = !playing;
  btnPlay.textContent = playing ? '⏸' : '▶';
  if (playing) {
    timer = setInterval(stepPlay, +speedSel.value);
  } else {
    clearInterval(timer);
  }
});

speedSel.addEventListener('change', () => {
  if (playing) {
    clearInterval(timer);
    timer = setInterval(stepPlay, +speedSel.value);
  }
});

update(0);
</script>
</body>
</html>
"""


def generate_html(points, towers, output_path):
    center_lat = sum(p["lat"] for p in points) / len(points)
    center_lon = sum(p["lon"] for p in points) / len(points)

    lat_span = max(p["lat"] for p in points) - min(p["lat"] for p in points)
    lon_span = max(p["lon"] for p in points) - min(p["lon"] for p in points)
    span = max(lat_span, lon_span)
    zoom = 15 if span < 0.01 else 14 if span < 0.05 else 13 if span < 0.15 else 12

    html = (HTML_TEMPLATE
            .replace("__POINTS_JSON__", json.dumps(points, separators=(",", ":")))
            .replace("__TOWERS_JSON__", json.dumps(towers, separators=(",", ":")))
            .replace("__CENTER_LAT__",  str(round(center_lat, 6)))
            .replace("__CENTER_LON__",  str(round(center_lon, 6)))
            .replace("__MAX__",         str(len(points) - 1))
            .replace("__ZOOM__",        str(zoom))
            .replace("__MAX_ACC_M__",   str(MAX_ACCURACY_CIRCLE_M)))

    with open(output_path, "w") as f:
        f.write(html)

    print(f"Wrote {output_path}  ({len(points)} time steps, {len(towers)} tower markers, zoom {zoom})")


# ── main ──────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    parser = ArgumentParser(description="Generate an interactive map from pcap_analyzer.py CSV output")
    parser.add_argument("csv",    help="Input CSV (from pcap_analyzer.py or tower_locator.py)")
    parser.add_argument("output", nargs="?", default="map.html", help="Output HTML file (default: map.html)")
    args = parser.parse_args()

    points, towers = load_and_aggregate(args.csv)
    if not points:
        sys.exit("No GPS data found in CSV.")

    generate_html(points, towers, args.output)
