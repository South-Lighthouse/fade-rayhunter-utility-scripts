# fade-rayhunter-utility-scripts

A set of Python tools to extract, enrich, and visualise cellular network data from [rayhunter](https://github.com/EFForg/rayhunter) captures. The scripts parse PCAP files, look up cell tower locations from public databases, and produce an interactive map showing the device path, signal measurements, timing advance rings, and resolved tower positions for each specific measurement file.

## Requirements

### Capture files

The scripts expect PCAP files produced by the rayhunter fork maintained at [SouthLighthouse](https://github.com/South-Lighthouse/rayhunter), specifically the branch that adds:

- **GPS coordinates** embedded as JSON frame comments (`{"unix_ts": …, "lat": …, "lon": …}`)
- **Timing advance** values encoded in the `gsmtap.frame_nr` field of GSMTAP type-15 frames
- **Signal strength** via GSMTAP type-17 frames

This branch is intended to be submitted as a pull request to the upstream rayhunter repository. Until it is merged, use the SouthLighthouse fork to generate captures.

### System dependencies

- **Python 3.9+**
- **tshark** (Wireshark CLI) — used by `pcap_analyzer.py` to parse captures
- An internet connection for tower location lookups

### Tower location API keys

At least one provider API key is recommended (BeaconDB works without one as a fallback):

| Provider | Key required | Sign up |
|---|---|---|
| OpenCellID / Unwired Labs | Yes (free tier available) | [opencellid.org](https://opencellid.org) |
| Google Geolocation API | Yes (billing required) | [console.cloud.google.com](https://console.cloud.google.com) |
| BeaconDB | No | — |

---

## Setup

```bash
# 1. Clone the repository
git clone https://github.com/South-Lighthouse/fade-rayhunter-utility-scripts
cd rayhunter-analysis

# 2. Copy the config template and add your API keys
cp config.example.py config.py
$EDITOR config.py
```

In `config.py`, set your keys and arrange providers in the priority order you want:

```python
PROVIDERS = [
    {"name": "OpenCellID", "api_key": "pk.your_key_here"},
    {"name": "Google",     "api_key": "AIza..."},
    {"name": "BeaconDB",   "api_key": None},   # always enabled, no key needed
]
```

---

## Usage

Drop one or more `.pcapng` files into this folder, then run:

```bash
python3 process.py
```

That's it. For each capture the pipeline will:

1. Create a subfolder named after the file (e.g. `capture_madrid/`)
2. Move the PCAP into that folder
3. Run **`pcap_analyzer.py`** → `output.csv` (raw extracted measurements)
4. Run **`tower_locator.py`** → `enriched.csv` (adds tower coordinates from the configured providers)
5. Run **`map_viewer.py`** → `map.html` (self-contained interactive map)

Open `<capture-name>/map.html` in any browser — no server needed.

To process a specific file:

```bash
python3 process.py path/to/capture.pcapng
```

---

## Output

### `output.csv`

One row per relevant packet (SIB1, MeasurementReport, SignalReport, TimingAdvance) with:

| Field | Description |
|---|---|
| `gps_timestamp` / `latitude` / `longitude` | Device position at time of packet |
| `mcc`, `mnc`, `tac`, `cell_id` | Serving cell identity |
| `signal_dbm` | Raw modem RSSI |
| `rsrp_dbm`, `rsrq_db` | LTE serving-cell measurements |
| `timing_advance` | MAC-layer TA (directly measured rows only) |

### `enriched.csv`

`output.csv` plus four columns added by `tower_locator.py`:

| Field | Description |
|---|---|
| `tower_lat`, `tower_lon` | Resolved tower coordinates |
| `tower_accuracy_m` | Provider's stated accuracy radius (68 % confidence) |
| `tower_source` | Which provider resolved this tower (`OpenCellID`, `Google`, `BeaconDB`) |

### `map.html`

Interactive Leaflet map with:

- **Device path** — full grey trail + red active tail
- **TA ring** — dashed orange annulus centred on the device position; the serving tower should lie within it (`TA × 78.125 m` inner, `(TA+1) × 78.125 m` outer)
- **Tower pin** — colour-coded by provider; accuracy circle shown when the provider's stated error is below 5 km
- **Time slider** and play/pause controls to scrub through the capture
- **Warning chip** when the current cell has no resolved tower location

---

## Shared tower cache

`tower_cache.csv` is written to the project root and shared across all captures. Towers resolved once are never queried again. Delete the file to force a full re-query.

---

## Scripts

| Script | Purpose |
|---|---|
| `pcap_analyzer.py` | Extracts measurements from a `.pcapng` using tshark |
| `tower_locator.py` | Queries location providers and writes the enriched CSV |
| `map_viewer.py` | Reads the enriched CSV and generates the HTML map |
| `process.py` | Orchestrates the full pipeline for one or more captures |

# Disclaimers

- This code is a reimplementation of previous utility scripts used in the [FADe project](http://fadeproject.org) to enable the analysis of cell tower traffic with a geographic context.
- This code was generated partially with the help of Claude Code, but tested on real devices to ensure the data is accurate and the code polished.