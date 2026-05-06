# ECH Privacy Chain Scanner

A Python scanner that audits the Encrypted Client Hello privacy chain across the Tranco Top 10K.


## Requirements

- you need Python 3.10+
- you also need a Tranco list CSV (download from https://tranco-list.eu/)

## Setup

```bash
python -m venv .venv
.venv\Scripts\Activate.ps1        # Windows PowerShell
pip install -r requirements.txt
```

## Run

Scan the Top 10,000 domains:

```bash
python -m ech_scanner.main --tranco path/to/top-1m.csv --limit 10000 --concurrency 50
```

Results are written to `scan_results.db` (SQLite). The full scan takes about 40 minutes.

## run the visualizer for the three charts

```bash
python -m ech_scanner.visualize --db scan_results.db --out grades.png
```

## Quick test

Sanity check on 200 domains. This takes about a minute:

```bash
python -m ech_scanner.main --tranco path/to/top-1m.csv --limit 200 --concurrency 30
```
