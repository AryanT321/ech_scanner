from __future__ import annotations
import argparse
import asyncio
import csv
import logging
import time
from pathlib import Path
from typing import List

import httpx

from .scanner import scanDomain
from .storage import ResultStore

LOG = logging.getLogger("ech_scanner")


def loadTranco(path: Path, limit: int) -> List[str]:
   
    domains: List[str] = []
    with open(path, newline="") as f:
        for row in csv.reader(f):
            if not row:
                continue
            d = row[1].strip() if len(row) >= 2 else row[0].strip()
            if d and not d.startswith("#"):
                domains.append(d)
            if len(domains) >= limit:
                break
    return domains


async def run(
    trancoCsv: Path,
    outDb: Path,
    concurrency: int,
    limit: int,
    dohUrl: str,
    probeEch: bool,
) -> None:
    domains = loadTranco(trancoCsv, limit)
    LOG.info("Loaded %d domains from %s", len(domains), trancoCsv)

    store = ResultStore(outDb)
    sem = asyncio.Semaphore(concurrency)

    timeout = httpx.Timeout(10.0, connect=5.0)
    limits = httpx.Limits(
        max_keepalive_connections=concurrency,
        max_connections=concurrency * 2,
    )

    started = time.monotonic()
    completed = 0

    async with httpx.AsyncClient(
        timeout=timeout, limits=limits, http2=True, verify=True
    ) as client:
        tasks = [
            asyncio.create_task(
                scanDomain(
                    d,
                    client,
                    sem,
                    dohUrl=dohUrl,
                    probeEchHandshake=probeEch,
                )
            )
            for d in domains
        ]
        for fut in asyncio.as_completed(tasks):
            try:
                result = await fut
                store.upsert(result)
            except Exception:
                LOG.exception("Scan task raised")
                continue

            completed += 1
            if completed % 100 == 0 or completed == len(domains):
                elapsed = time.monotonic() - started
                rate = completed / elapsed if elapsed > 0 else 0.0
                remaining = len(domains) - completed
                eta = remaining / rate if rate > 0 else 0.0
                LOG.info(
                    "[%d/%d]  %.1f/s  eta %.0fs",
                    completed, len(domains), rate, eta,
                )

    counts = store.gradeCounts()
    LOG.info("Final grades: %s", counts)
    store.close()


def main() -> None:
    p = argparse.ArgumentParser(
        prog="ech-scanner",
        description="Audit the ECH privacy chain across the Tranco Top 10K.",
    )
    p.add_argument("--tranco", type=Path, required=True,
                   help="Path to Tranco CSV (rank,domain).")
    p.add_argument("--db", type=Path, default=Path("scan_results.db"),
                   help="Output SQLite path.")
    p.add_argument("--concurrency", type=int, default=50,
                   help="Max concurrent scans (default 50).")
    p.add_argument("--limit", type=int, default=10_000,
                   help="Max domains to scan from the list.")
    p.add_argument("--doh-url", dest="dohUrl",
                   default="https://cloudflare-dns.com/dns-query",
                   help="DoH endpoint to use for HTTPS RR lookups.")
    p.add_argument("--probe-ech", dest="probeEch", action="store_true",
                   help="Attempt real ECH handshake via openssl s_client "
                        "(requires OpenSSL 3.5+ with ECH support).")
    p.add_argument("--log-level", dest="logLevel", default="INFO",
                   choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    args = p.parse_args()

    logging.basicConfig(
        level=args.logLevel,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    asyncio.run(run(
        trancoCsv=args.tranco,
        outDb=args.db,
        concurrency=args.concurrency,
        limit=args.limit,
        dohUrl=args.dohUrl,
        probeEch=args.probeEch,
    ))


if __name__ == "__main__":
    main()
