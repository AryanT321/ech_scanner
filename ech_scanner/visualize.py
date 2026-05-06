from __future__ import annotations
import argparse
import sqlite3
from pathlib import Path

import matplotlib.pyplot as plt

GRADES = ["A", "B", "C", "D", "F"]
gradeColors = {
    "A": "#2ecc71",
    "B": "#3498db",
    "C": "#f39c12",
    "D": "#95a5a6",
    "F": "#e74c3c",
}


def _gradeCounts(conn: sqlite3.Connection) -> dict[str, int]:
    cur = conn.execute("SELECT grade, COUNT(*) FROM results GROUP BY grade")
    return {g: n for g, n in cur.fetchall()}


def _chainBreakdown(conn: sqlite3.Connection) -> dict[str, int]:
    q = """
    SELECT
      SUM(httpsRrPresent)        AS https_rr,
      SUM(echInDns)              AS ech_dns,
      SUM(echConfigValid)        AS ech_valid,
      SUM(dnssecAd)              AS dnssec_ad,
      SUM(tlsReachable)          AS tls_ok,
      SUM(hstsPresent)           AS hsts,
      SUM(CASE WHEN hstsMaxAge >= 31536000 THEN 1 ELSE 0 END) AS hsts_strong,
      SUM(hstsPreload)           AS hsts_preload,
      COUNT(*)                   AS total
    FROM results
    """
    row = conn.execute(q).fetchone()
    keys = ["https_rr", "ech_dns", "ech_valid", "dnssec_ad",
            "tls_ok", "hsts", "hsts_strong", "hsts_preload", "total"]
    return {k: (v or 0) for k, v in zip(keys, row)}


def plot(dbPath: Path, outPath: Path) -> None:
    conn = sqlite3.connect(dbPath)
    try:
        grades = _gradeCounts(conn)
        chain = _chainBreakdown(conn)
    finally:
        conn.close()

    total = chain.pop("total")
    fig, (ax1, ax2, ax3) = plt.subplots(1, 3, figsize=(16, 5))

    values = [grades.get(g, 0) for g in GRADES]
    ax1.bar(GRADES, values, color=[gradeColors[g] for g in GRADES])
    ax1.set_title(f"ECH Privacy Chain Grades (N={total})")
    ax1.set_xlabel("Grade")
    ax1.set_ylabel("Domains")
    for i, v in enumerate(values):
        if v:
            ax1.text(i, v, str(v), ha="center", va="bottom", fontsize=9)

    nz = [(g, v) for g, v in zip(GRADES, values) if v]
    if nz:
        labels, vals = zip(*nz)
        ax2.pie(
            vals,
            labels=labels,
            colors=[gradeColors[g] for g in labels],
            autopct="%1.1f%%",
            startangle=90,
        )
        ax2.set_title("Grade share")

    chainLabels = {
        "https_rr":     "HTTPS RR present",
        "ech_dns":      "ECH in DNS",
        "ech_valid":    "ECHConfig parses",
        "dnssec_ad":    "DNSSEC AD set",
        "tls_ok":       "TLS reachable",
        "hsts":         "HSTS present",
        "hsts_strong":  "HSTS ≥1y",
        "hsts_preload": "HSTS preload",
    }
    keys = list(chainLabels.keys())
    pcts = [100.0 * chain[k] / total if total else 0.0 for k in keys]
    ax3.barh([chainLabels[k] for k in keys], pcts, color="#34495e")
    ax3.set_xlim(0, 100)
    ax3.set_xlabel("% of domains")
    ax3.set_title("Chain attribute coverage")
    ax3.invert_yaxis()
    for i, p in enumerate(pcts):
        ax3.text(p + 0.5, i, f"{p:.1f}%", va="center", fontsize=8)

    plt.tight_layout()
    plt.savefig(outPath, dpi=150)
    print(f"Saved {outPath}")


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--db", type=Path, default=Path("scan_results.db"))
    p.add_argument("--out", type=Path, default=Path("grades.png"))
    args = p.parse_args()
    plot(args.db, args.out)


if __name__ == "__main__":
    main()
