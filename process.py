#!/usr/bin/env python3
"""
process.py — Pipeline runner for rayhunter PCAP captures.

Drop one or more .pcapng files in the same directory as this script, then run:

    python3 process.py               # process every new PCAP found here
    python3 process.py foo.pcapng    # process a specific file

For each PCAP the script will:
  1. Create a subfolder named after the file (e.g. 1780057037/)
  2. Move the PCAP into that folder
  3. Run pcap_analyzer.py  → <folder>/output.csv
  4. Run tower_locator.py  → <folder>/enriched.csv  (tower_cache.csv stays here)
  5. Run map_viewer.py     → <folder>/map.html

PCAPs already inside subfolders are ignored so re-running is safe.
"""

import subprocess
import sys
from argparse import ArgumentParser
from pathlib import Path

HERE = Path(__file__).parent.resolve()


def run(cmd):
    """Run a command, streaming its output live. Raises on failure."""
    print(f"  $ {' '.join(str(c) for c in cmd)}")
    result = subprocess.run(cmd)
    if result.returncode != 0:
        raise RuntimeError(f"exited with code {result.returncode}")


def process(pcap: Path):
    folder = HERE / pcap.stem
    print(f"\n{'─' * 60}")
    print(f"  {pcap.name}  →  {pcap.stem}/")
    print(f"{'─' * 60}")

    folder.mkdir(exist_ok=True)

    # Ensure the capture folder is gitignored (idempotent)
    gitignore = HERE / ".gitignore"
    entry = f"{pcap.stem}/\n"
    if gitignore.exists():
        if entry.strip() not in gitignore.read_text():
            with gitignore.open("a") as f:
                f.write(entry)
    # (if .gitignore doesn't exist the folder is already covered by */output.csv etc.)

    # Move PCAP into its folder (skip if already there)
    dest = folder / pcap.name
    if pcap.resolve() != dest.resolve():
        pcap.rename(dest)
    pcap = dest

    output_csv   = folder / "output.csv"
    enriched_csv = folder / "enriched.csv"
    map_html     = folder / "map.html"
    cache_csv    = HERE  / "tower_cache.csv"   # shared across all captures

    run(["python3", HERE / "pcap_analyzer.py", pcap, output_csv])
    run(["python3", HERE / "tower_locator.py", output_csv, enriched_csv,
         "--cache", cache_csv])
    run(["python3", HERE / "map_viewer.py",    enriched_csv, map_html])

    print(f"\n  ✓  {map_html.relative_to(HERE)}")


def main():
    parser = ArgumentParser(description="Batch-process rayhunter PCAP captures")
    parser.add_argument("pcaps", nargs="*",
                        help="PCAP files to process (default: all *.pcapng / *.pcap in this directory)")
    args = parser.parse_args()

    if args.pcaps:
        targets = [Path(p).resolve() for p in args.pcaps]
    else:
        # Only files directly in this directory — subfolders are ignored
        targets = sorted(HERE.glob("*.pcapng")) + sorted(HERE.glob("*.pcap"))

    if not targets:
        sys.exit("No .pcapng / .pcap files found. Drop a capture here and re-run.")

    print(f"Processing {len(targets)} capture(s)…")
    failed = []
    for pcap in targets:
        try:
            process(pcap)
        except RuntimeError as e:
            print(f"\n  ERROR processing {pcap.name}: {e}", file=sys.stderr)
            failed.append(pcap.name)

    print()
    if failed:
        print(f"Failed: {', '.join(failed)}")
        sys.exit(1)
    else:
        print("All captures processed.")


if __name__ == "__main__":
    main()
