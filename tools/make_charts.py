#!/usr/bin/env python3
"""Render the honeypot findings charts from a stats.json.

    python tools/make_charts.py --stats docs/findings/stats.json --out-dir charts

tools/build_site.py calls this for the dashboard. The PNGs are not committed.
"""

from __future__ import annotations

import argparse
import json
import unicodedata
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

HERE = Path(__file__).resolve().parent.parent
FINDINGS = HERE / "docs" / "findings"

# Dark theme, matched to the dashboard cards so the PNGs blend in and stay
# readable on GitHub in either light or dark mode.
BG = "#161b22"
INK = "#e6edf3"
ACCENT = "#3fb0d8"
ACCENT2 = "#e5698f"
WARN = "#e3b341"
GRID = "#2a3038"
MAX_LABEL = 70

plt.rcParams.update(
    {
        "figure.facecolor": BG,
        "savefig.facecolor": BG,
        "axes.facecolor": BG,
        "axes.edgecolor": GRID,
        "axes.labelcolor": INK,
        "text.color": INK,
        "xtick.color": INK,
        "ytick.color": INK,
        "font.size": 11,
        "axes.titlesize": 13,
        "axes.titleweight": "bold",
        "figure.dpi": 130,
        # A password such as pa$$w0rd is not a formula. Parsing it crashed the job.
        "text.parse_math": False,
    }
)


def clean_label(text: str) -> str:
    """Labels are attacker input: no control or bidi characters, and a sane length."""
    # Category C* also covers lone surrogates, which cannot be drawn or encoded.
    printable = "".join(" " if unicodedata.category(c)[0] == "C" else c for c in text)
    label = " ".join(printable.split())
    return label if len(label) <= MAX_LABEL else label[: MAX_LABEL - 1] + "…"


def _hbar(labels, values, title, target: Path, color=ACCENT, xlabel="events"):
    labels, values = [clean_label(x) for x in labels[::-1]], values[::-1]  # biggest at top
    fig, ax = plt.subplots(figsize=(8, max(2.4, 0.44 * len(labels) + 1)))
    # Numeric positions: two labels that look the same must not share one bar.
    bars = ax.barh(range(len(labels)), values, color=color)
    ax.set_yticks(range(len(labels)), labels)
    ax.set_title(title, loc="left", pad=10)
    ax.set_xlabel(xlabel)
    ax.spines[["top", "right"]].set_visible(False)
    ax.xaxis.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for b, v in zip(bars, values, strict=True):
        ax.text(v, b.get_y() + b.get_height() / 2, f" {v:,}", va="center", fontsize=9)
    fig.tight_layout()
    fig.savefig(target, bbox_inches="tight")
    plt.close(fig)
    print("wrote", target.name)


def render(data: dict, out_dir: Path) -> None:
    """Draw every chart that has data into `out_dir`."""
    out_dir.mkdir(parents=True, exist_ok=True)
    charts = [
        ("chart_kinds.png", "What attackers did (event types)", ACCENT, "events",
         [(r["kind"].replace("cowrie_", ""), r["n"]) for r in data.get("by_kind", [])]),
        ("chart_ips.png", "Loudest attacker IPs", ACCENT2, "events",
         [(f"{r['ip']} ({r.get('country') or '??'})", r["n"]) for r in data.get("top_ips", [])]),
        ("chart_countries.png", "Attacks by country", ACCENT, "events",
         [(r["country"], r["n"]) for r in data.get("top_countries", [])]),
        ("chart_creds.png", "Most-tried username / password", ACCENT, "attempts",
         [(r["cred"], r["n"]) for r in data.get("top_credentials", [])[:12]]),
        ("chart_commands.png", "Most-run commands in the fake shell", ACCENT, "times run",
         [(r["cmd"], r["n"]) for r in data.get("top_commands", []) if r.get("cmd")][:10]),
    ]
    for fname, title, color, xlabel, rows in charts:
        if rows:
            labels, values = [row[0] for row in rows], [row[1] for row in rows]
            _hbar(labels, values, title, out_dir / fname, color=color, xlabel=xlabel)


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stats", type=Path, default=FINDINGS / "stats.json")
    ap.add_argument("--out-dir", type=Path, default=FINDINGS)
    args = ap.parse_args(argv)
    data = json.loads(args.stats.read_text(encoding="utf-8"))
    t = data["totals"]
    print(f"{t['events']:,} events from {t['distinct_ips']} IPs")
    render(data, args.out_dir)


if __name__ == "__main__":
    main()
