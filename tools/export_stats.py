#!/usr/bin/env python3
"""Export honeypot attack stats from the LogKompass database to JSON.

Run this on the sensor. It opens the database read-only and also understands one that
has not been migrated yet. tools/build_site.py turns the output into the dashboard:

    sudo -u logkompass /opt/logkompass/.venv/bin/python tools/export_stats.py \
        --db /var/lib/logkompass/logkompass.db > stats.json

Standard library only and no logkompass import, so it runs with any Python 3.
"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

FOOTER_RE = re.compile(r"^model: (?P<model>.+) via (?P<provider>.+), [\d.]+ s$")
NOTICE_RE = re.compile(r"^\[template (?:fallback|digest)[:,] (?P<reason>.*)\]$")
NOT_RECORDED = "not recorded"
LEAKED = "a model answered, but leaked its reasoning"
# Short copy of logkompass.util.REASONING_RE, for rows written before a status existed.
LEAK_RE = re.compile(r"\b(?:we|i) need to (?:write|output)\b|\bthe user wants\b|\blet me (?:analyze|think)\b", re.I)
PUBLISHED = (
    "day", "created_at", "status", "model", "provider", "reason", "failures", "lines"
)


def digest_entry(row: dict) -> dict:
    """Structured digest from a `digests` row, or from the old export's three fields.

    Rows without a status were written before it existed. Their label blamed validation
    even when no model had answered, so the reason is given as not recorded.
    """
    header, _, body = row["text"].partition("\n")
    lines = [line.strip() for line in body.splitlines() if line.strip()]
    footer = FOOTER_RE.match(lines[-1]) if lines else None
    if lines and lines[-1].startswith("model:"):
        lines.pop()
    notice = NOTICE_RE.match(lines[0]) if lines else None
    if notice:
        lines.pop(0)

    status, reason = row.get("status"), None
    if status is None:
        path = row.get("path")
        is_ai = path != "template_fallback" if path else footer is not None
        status = "ai" if is_ai else "template"
        reason = None if is_ai else NOT_RECORDED
        if is_ai and LEAK_RE.search(row["text"]):
            status, reason = "rejected", LEAKED
    elif status != "ai":
        reason = notice.group("reason") if notice else NOT_RECORDED
    entry = {
        "day": row["day"],
        "created_at": row["created_at"],
        "status": status,
        "model": None,
        "provider": None,
        "reason": reason,
        # Outcomes only. The stored details can name hosts.
        "failures": dict(Counter(a["outcome"] for a in json.loads(row.get("errors") or "[]"))),
        "lines": lines[:5],
    }
    if status == "ai":
        entry["model"] = row.get("model") or (footer.group("model") if footer else None)
        entry["provider"] = row.get("provider") or (footer.group("provider") if footer else None)
    return entry


def ai_summary(entry: dict) -> dict:
    return {key: entry[key] for key in ("day", "model", "provider", "created_at")}


def digests(conn: sqlite3.Connection) -> dict:
    """Latest digest, last real AI digest, and the template digests since then."""
    out: dict = {"latest_digest": None, "last_ai_digest": None, "fallback_streak": 0}
    for row in conn.execute("SELECT * FROM digests ORDER BY day DESC"):
        entry = digest_entry(dict(row))
        out["latest_digest"] = out["latest_digest"] or entry
        if entry["status"] == "ai":
            out["last_ai_digest"] = ai_summary(entry)
            break
        if entry["status"] != "disabled":  # nobody asked a model that day
            out["fallback_streak"] += 1
    return out


def export(db: str) -> dict:
    conn = sqlite3.connect(f"{Path(db).resolve().as_uri()}?mode=ro", uri=True, timeout=30)
    conn.row_factory = sqlite3.Row

    def rows(sql: str) -> list[dict]:
        return [dict(r) for r in conn.execute(sql)]

    events, ips, first, last = conn.execute(
        "select count(*), count(distinct ip), min(ts), max(ts) from events"
    ).fetchone()
    pruned = conn.execute(
        "select value from state where key = 'pruned_events_total'"
    ).fetchone()

    out = {
        "generated_from": "LogKompass Cowrie sensor",
        "ai_history_complete": True,
        "exported_at": f"{datetime.now(timezone.utc):%Y-%m-%dT%H:%M:%SZ}",  # noqa: UP017 old Pythons
        "period": {"from": first, "to": last},
        "totals": {
            "events": events,
            "distinct_ips": ips,
            "events_all_time": events + int(pruned[0] if pruned else 0),
        },
        "by_kind": rows(
            "select kind, count(*) n from events group by kind order by n desc"
        ),
        "top_ips": rows(
            "select e.ip, count(*) n, ac.country, ac.as_org "
            "from events e left join actors ac on e.ip = ac.ip "
            "where e.ip is not null group by e.ip order by n desc limit 12"
        ),
        "top_countries": rows(
            "select coalesce(ac.country, '??') country, count(*) n "
            "from events e left join actors ac on e.ip = ac.ip "
            "where e.ip is not null group by 1 order by n desc limit 10"
        ),
        "top_credentials": rows(
            "select username || '/' || coalesce(password, '') cred, count(*) n "
            "from events where password is not null and username is not null group by cred "
            "order by n desc limit 15"
        ),
        "top_usernames": rows(
            "select username, count(*) n from events where username is not null "
            "group by username order by n desc limit 12"
        ),
        "top_commands": rows(
            "select substr(command, 1, 80) cmd, count(*) n from events "
            "where command is not null group by command order by n desc limit 12"
        ),
        **digests(conn),
    }
    conn.close()
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default="/var/lib/logkompass/logkompass.db")
    args = ap.parse_args()
    print(json.dumps(export(args.db), indent=1))


if __name__ == "__main__":
    main()
