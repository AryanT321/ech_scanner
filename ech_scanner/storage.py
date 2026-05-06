
from __future__ import annotations
import sqlite3
from pathlib import Path
from typing import Iterator, Tuple

from .models import ScanResult

_SCHEMA = """
CREATE TABLE IF NOT EXISTS results (
    domain                  TEXT PRIMARY KEY,
    httpsRrPresent          INTEGER,
    echInDns                INTEGER,
    echConfigB64            TEXT,
    echPublicName           TEXT,
    echConfigValid          INTEGER,
    dnssecAd                INTEGER,
    tlsReachable            INTEGER,
    echHandshakeOk          INTEGER,
    hstsPresent             INTEGER,
    hstsMaxAge              INTEGER,
    hstsIncludesubdomains   INTEGER,
    hstsPreload             INTEGER,
    grade                   TEXT,
    notes                   TEXT,
    error                   TEXT,
    elapsedMs               REAL
);
CREATE INDEX IF NOT EXISTS idx_results_grade ON results(grade);
"""


class ResultStore:
    def __init__(self, path: Path | str):
        self.path = str(path)
        self._conn = sqlite3.connect(self.path, isolation_level=None)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.executescript(_SCHEMA)

    def upsert(self, r: ScanResult) -> None:
        row = r.toRow()
        cols = list(row.keys())
        sql = (
            f"INSERT OR REPLACE INTO results ({','.join(cols)}) "
            f"VALUES ({','.join('?' for _ in cols)})"
        )
        self._conn.execute(sql, [row[c] for c in cols])

    def gradeCounts(self) -> dict[str, int]:
        cur = self._conn.execute(
            "SELECT grade, COUNT(*) FROM results GROUP BY grade"
        )
        return {g: n for g, n in cur.fetchall()}

    def iterAll(self) -> Iterator[Tuple]:
        cur = self._conn.execute("SELECT * FROM results")
        yield from cur

    def close(self) -> None:
        self._conn.close()
