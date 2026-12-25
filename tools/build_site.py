#!/usr/bin/env python3
"""Build the dashboard from a sensor export: page, stats.json and charts.

    python tools/build_site.py --input raw.json --out _site

Accepts the current export format and the older one a sensor may still send. The
committed docs/findings/stats.json is the seed: it supplies the last real AI briefing,
which an old export does not know. Needs matplotlib.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
from datetime import date, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from export_stats import PUBLISHED, ai_summary, digest_entry  # noqa: E402

DOCS = Path(__file__).resolve().parents[1] / "docs"
REDACTED = "[sensor]"

# Published lists, and the fields of their rows. Everything else is dropped.
TABLES = {
    "by_kind": ("kind", "n"),
    "top_ips": ("ip", "n", "country", "as_org"),
    "top_countries": ("country", "n"),
    "top_credentials": ("cred", "n"),
    "top_usernames": ("username", "n"),
    "top_commands": ("cmd", "n"),
}


def redact(value, secret: str):
    """An attacker can type the sensor's own address into a command or username."""
    if isinstance(value, str):
        return re.sub(re.escape(secret), REDACTED, value, flags=re.IGNORECASE)
    if isinstance(value, list):
        return [redact(item, secret) for item in value]
    if isinstance(value, dict):
        return {key: redact(item, secret) for key, item in value.items()}
    return value


def table(raw: dict, name: str) -> list[dict]:
    rows = raw.get(name, [])
    if not isinstance(rows, list) or not all(
        isinstance(row, dict) and isinstance(row.get("n"), int) for row in rows
    ):
        raise ValueError(f"{name} is not a list of counted rows")
    label = TABLES[name][0]
    return [
        {key: row.get(key) for key in TABLES[name]} for row in rows if row.get(label) is not None
    ]


def latest_digest(raw: dict) -> dict | None:
    digest = raw.get("latest_digest")
    if not digest:
        return None
    if "status" in digest:
        return {key: digest.get(key) for key in PUBLISHED}
    return digest_entry(digest)


def period(raw: dict) -> dict:
    if "period" in raw:
        return {key: raw["period"][key] for key in ("from", "to")}
    hours = sorted(row["hour"] for row in raw.get("by_hour", []))
    if not hours:
        return {"from": None, "to": None}
    return {"from": f"{hours[0]}:00:00Z", "to": f"{hours[-1]}:00:00Z"}


def last_ai(raw: dict, latest: dict | None, seed: dict) -> dict | None:
    known = [raw.get("last_ai_digest"), seed.get("last_ai_digest")]
    if latest and latest["status"] == "ai":
        known.append(ai_summary(latest))
    return max((k for k in known if k), key=lambda k: k["day"], default=None)


def streak(raw: dict, latest: dict | None, seed: dict) -> int | None:
    """Template digests in a row, or None if this export cannot tell.

    An old export only holds the latest digest. That is enough up to the day after the
    seed. Later, a model may have answered on a day we never saw, so nothing is claimed.
    """
    if "fallback_streak" in raw:
        return raw["fallback_streak"]
    if latest and latest["status"] == "ai":
        return 0
    known, seen = seed.get("fallback_streak"), seed.get("latest_digest")
    if not latest or known is None or not seen:
        return None
    if latest["day"] == seen["day"]:
        return known
    following = date.fromisoformat(seen["day"]) + timedelta(days=1)
    return known + 1 if latest["day"] == following.isoformat() else None


def normalise(raw, seed: dict, secret: str | None = None) -> dict:
    """The published JSON, whichever format came in. ValueError if it is unusable."""
    totals = raw.get("totals") if isinstance(raw, dict) else None
    if not isinstance(totals, dict) or not isinstance(totals.get("events"), int):
        raise ValueError("the export has no totals.events")
    if totals["events"] <= 0:
        raise ValueError("the export has no events")
    if secret:
        raw = redact(raw, secret)
    try:
        latest, span = latest_digest(raw), period(raw)
        ai, in_a_row = last_ai(raw, latest, seed), streak(raw, latest, seed)
        # An old export has no timestamp. The newest thing it mentions is the safe guess.
        newest = max(filter(None, [span["to"], (latest or {}).get("created_at")]), default=None)
        return {
            "generated_from": str(raw.get("generated_from", "LogKompass Cowrie sensor")),
            "exported_at": raw.get("exported_at") or newest,
            "period": span,
            "totals": {
                "events": totals["events"],
                "distinct_ips": int(totals.get("distinct_ips") or 0),
                "events_all_time": int(totals.get("events_all_time") or totals["events"]),
            },
            **{name: table(raw, name) for name in TABLES},
            "latest_digest": latest,
            "last_ai_digest": ai,
            "fallback_streak": in_a_row,
            "ai_history_complete": raw.get("ai_history_complete", in_a_row is not None),
        }
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError(f"unexpected export format: {type(error).__name__} {error}") from error


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--input", type=Path, required=True, help="JSON from tools/export_stats.py")
    ap.add_argument("--seed", type=Path, default=DOCS / "findings" / "stats.json")
    ap.add_argument("--out", type=Path, default=Path("_site"))
    args = ap.parse_args(argv)
    try:
        seed = json.loads(args.seed.read_text(encoding="utf-8")) if args.seed.is_file() else {}
        raw = json.loads(args.input.read_text(encoding="utf-8"))
        data = normalise(raw, seed, secret=os.environ.get("SENSOR_HOST"))
    except ValueError as error:  # JSONDecodeError included
        print(f"refusing to build: {error}", file=sys.stderr)
        return 1

    from make_charts import render  # needs matplotlib, so only once the data is fine

    findings = args.out / "findings"
    findings.mkdir(parents=True, exist_ok=True)
    (findings / "stats.json").write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
    render(data, findings)
    shutil.copyfile(DOCS / "index.html", args.out / "index.html")

    latest, ai = data["latest_digest"] or {}, data["last_ai_digest"] or {}
    print(f"events: {data['totals']['events']}, exported at {data['exported_at']}")
    print(f"latest digest: {latest.get('day')}, {latest.get('status')}")
    print(f"last AI digest: {ai.get('day')}, template streak {data['fallback_streak']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
