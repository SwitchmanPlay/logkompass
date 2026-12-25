#!/usr/bin/env python3
"""Rebuild the findings table: one row per day, rule, IP and subject.

Older versions stored a new copy of most findings every 15 minutes and raised R05 for
countries that had logged in before. This recomputes the findings of every stored day
from its events with the live config. Days whose events are already gone keep one old
row per finding, the one with the highest count. Safe to run again.

Dry run first, it only prints counts. --apply makes a database backup before writing:

    sudo -u logkompass /opt/logkompass/.venv/bin/python /opt/logkompass/tools/clean_findings.py \\
        --config /etc/logkompass/config.toml [--apply]
"""

from __future__ import annotations

import argparse
import os
import shutil
import sqlite3
import sys
import tomllib
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from logkompass.cli import make_geo  # noqa: E402
from logkompass.config import Config  # noqa: E402
from logkompass.enrich.history import StoreHistory  # noqa: E402
from logkompass.models import Finding  # noqa: E402
from logkompass.rules import evaluate_day  # noqa: E402
from logkompass.store import Store  # noqa: E402
from logkompass.util import now_utc  # noqa: E402


def load_config(path: str) -> Config:
    """Rules, paths and GeoIP only, so no API key or Telegram token has to be set."""
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    return Config.from_dict({k: v for k, v in data.items() if k not in ("llm", "notify")})


def read_only(db: str) -> sqlite3.Connection:
    return sqlite3.connect(f"{Path(db).resolve().as_uri()}?mode=ro", uri=True, timeout=30)


def backup(db: str) -> Path:
    size, free = Path(db).stat().st_size, shutil.disk_usage(Path(db).resolve().parent).free
    if free < size * 1.2:
        raise SystemExit(f"not enough disk space for a backup: {size} bytes needed, {free} free")
    target = Path(f"{Path(db).with_suffix('')}.backup-{now_utc():%Y%m%dT%H%M%S}.db")
    # The database holds passwords and addresses: owner only, from the first byte.
    os.close(os.open(target, os.O_CREAT | os.O_EXCL, 0o600))
    source, copy = read_only(db), sqlite3.connect(target)
    try:
        source.backup(copy)
    finally:
        source.close()
        copy.close()
    return target


def columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}


def legacy_findings(conn: sqlite3.Connection, table: str, skip_days: list[str]) -> list[Finding]:
    """One row per key, with the highest count, for days that have no events any more."""
    marks = ", ".join("?" for _ in skip_days)
    rows = conn.execute(
        "SELECT *, MAX(IFNULL(count, 0)) AS top, CASE rule_id"
        "   WHEN 'R04_success_after_failures' THEN IFNULL(username, '')"
        "   WHEN 'R06_new_key_fingerprint' THEN replace(IFNULL(detail, ''), 'unseen public key ', '')"
        "   ELSE '' END AS what"
        f" FROM {table} WHERE substr(ts, 1, 10) NOT IN ({marks})"
        " GROUP BY substr(ts, 1, 10), rule_id, ip, what",
        skip_days,
    )
    return [
        Finding(
            rule_id=row["rule_id"],
            severity=row["severity"],
            ts=row["ts"],
            window_from=row["window_from"],
            window_to=row["window_to"],
            ip=row["ip"],
            username=row["username"],
            count=row["count"],
            # Old samples hold raw attacker text, today's rules replace odd names.
            detail=(row["detail"] or "").split(", e.g. ")[0],
            subject=row["what"],
        )
        for row in rows
    ]


def clean(store: Store, cfg: Config, write: bool) -> tuple[Counter, Counter]:
    """Return row counts per rule (before, after)."""
    conn = store.conn
    current = "day" in columns(conn, "findings")
    legacy = "findings_legacy" if columns(conn, "findings_legacy") else None
    if not current:
        legacy = "findings"
    before: Counter[str] = Counter()
    for table in {legacy, "findings"} - {None}:
        before.update(dict(conn.execute(f"SELECT rule_id, COUNT(*) FROM {table} GROUP BY rule_id")))

    after: Counter[str] = Counter()
    days = store.days_with_events()
    geo = make_geo(cfg)
    history = StoreHistory(
        store, geo=geo if geo.enabled else None, known_fingerprints=cfg.rules.known_key_fingerprints
    )
    for day in days:
        findings = evaluate_day(store, day, cfg.rules, history)
        after.update(finding.rule_id for finding in findings)
        if write:
            store.replace_findings(day, findings)
    geo.close()

    kept: set[tuple] = set()
    if current:
        for row in conn.execute("SELECT day, rule_id, ip, subject FROM findings"):
            if row["day"] not in days:
                kept.add(tuple(row))
    old = legacy_findings(conn, legacy, days) if legacy else []
    old = [f for f in old if (f.day, f.rule_id, f.ip, f.subject) not in kept]
    after.update(key[1] for key in kept)
    after.update(finding.rule_id for finding in old)
    if write and legacy:
        store.insert_findings(old)
        # Last step: until here an interrupted run can simply be started again.
        conn.execute("DROP TABLE findings_legacy")
    return before, after


def report(before: Counter, after: Counter) -> None:
    print(f"{'rule':32s} {'before':>10s} {'after':>10s}")
    for rule in sorted(before | after):
        print(f"{rule:32s} {before[rule]:10d} {after[rule]:10d}")
    print(f"{'total':32s} {before.total():10d} {after.total():10d}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--config", default="/etc/logkompass/config.toml")
    parser.add_argument("--db", help="override [paths] db")
    parser.add_argument("--apply", action="store_true", help="write the result")
    parser.add_argument("--no-backup", action="store_true")
    args = parser.parse_args(argv)

    cfg = load_config(args.config)
    db = args.db or cfg.paths.db
    if not Path(db).is_file():
        raise SystemExit(f"no database at {db}")
    if args.apply and not args.no_backup:
        print(f"backup: {backup(db)}")
    with Store.open(db) if args.apply else Store(read_only(db)) as store:
        before, after = clean(store, cfg, write=args.apply)
    report(before, after)
    if not args.apply:
        print("dry run, nothing written")
    elif not args.no_backup:
        print("delete the backup once all looks fine: prune does not reach the addresses in it")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
