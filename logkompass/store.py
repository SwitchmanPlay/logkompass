"""SQLite persistence: schema, idempotent writes, cursor state.

Every write path is idempotent. Replaying the same log twice must insert nothing
the second time, otherwise a retried timer run would invent an attack.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

from . import masking
from .models import ACCEPTED_KINDS, FAILED_KINDS, Actor, Event, Finding
from .util import REASONING_RE, day_bounds, mask_text, now_utc, parse_iso

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  id            INTEGER PRIMARY KEY,
  ts            TEXT    NOT NULL,
  host          TEXT    NOT NULL,
  kind          TEXT    NOT NULL,
  username      TEXT,
  ip            TEXT,
  port          INTEGER,
  method        TEXT,
  key_fp        TEXT,
  raw_hash      TEXT    NOT NULL,
  raw           TEXT    NOT NULL,
  password      TEXT,
  command       TEXT,
  UNIQUE(raw_hash, ts)
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_ip ON events(ip);
CREATE INDEX IF NOT EXISTS idx_events_kind ON events(kind);

CREATE TABLE IF NOT EXISTS actors (
  ip            TEXT PRIMARY KEY,
  first_seen    TEXT NOT NULL,
  last_seen     TEXT NOT NULL,
  country       TEXT,
  asn           INTEGER,
  as_org        TEXT,
  total_events  INTEGER NOT NULL DEFAULT 0,
  total_failed  INTEGER NOT NULL DEFAULT 0,
  ever_accepted INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS state (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS digests (
  day        TEXT PRIMARY KEY,
  text       TEXT NOT NULL,
  model      TEXT NOT NULL,
  path       TEXT NOT NULL,
  latency_ms INTEGER,
  created_at TEXT NOT NULL,
  status     TEXT,
  provider   TEXT,
  errors     TEXT
);
"""

# Columns added after the first release, for databases that already existed.
# digests.status stays NULL on old rows: the reason for a fallback was not recorded.
ADDED_COLUMNS = {
    "events": ("password", "command"),
    "digests": ("status", "provider", "errors"),
}

# One row per day and subject, so running the rules again cannot pile up copies.
# Kept apart from SCHEMA because an older table has to be moved out of the way first.
FINDINGS_SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
  id          INTEGER PRIMARY KEY,
  day         TEXT NOT NULL,
  ts          TEXT NOT NULL,
  rule_id     TEXT NOT NULL,
  severity    TEXT NOT NULL,
  ip          TEXT,
  username    TEXT,
  window_from TEXT,
  window_to   TEXT,
  count       INTEGER,
  detail      TEXT,
  subject     TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_findings_key
  ON findings(day, rule_id, IFNULL(ip, ''), subject);
"""

SCHEMA_VERSION = 2  # PRAGMA user_version; databases from before it existed say 0

GeoLookup = Callable[[str], tuple[str | None, int | None, str | None]]


@dataclass
class InsertResult:
    seen: int = 0
    inserted: int = 0

    @property
    def duplicates(self) -> int:
        return self.seen - self.inserted


def _row_to_event(row: sqlite3.Row) -> Event:
    return Event(
        ts=row["ts"],
        host=row["host"],
        kind=row["kind"],
        raw=row["raw"],
        raw_hash=row["raw_hash"],
        username=row["username"],
        ip=row["ip"],
        port=row["port"],
        method=row["method"],
        key_fp=row["key_fp"],
        password=row["password"] if "password" in row.keys() else None,  # noqa: SIM118 sqlite3.Row: `in` checks values
        command=row["command"] if "command" in row.keys() else None,  # noqa: SIM118
    )


class Store:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn
        self.conn.row_factory = sqlite3.Row

    @classmethod
    def open(cls, path: str | Path) -> Store:
        target = str(path)
        if target != ":memory:":
            Path(target).parent.mkdir(parents=True, exist_ok=True)
        # The collector can hold the write lock for a while on a small host.
        conn = sqlite3.connect(target, timeout=30)
        store = cls(conn)
        store.migrate()
        return store

    def _schema_version(self) -> int:
        return int(self.conn.execute("PRAGMA user_version").fetchone()[0])

    def migrate(self) -> None:
        """Bring the schema up to date. Nothing is deleted, and it is instant."""
        if self._schema_version() >= SCHEMA_VERSION:
            return
        # Timer runs overlap: take the write lock first, then look again.
        self.conn.execute("BEGIN IMMEDIATE")
        with self.conn:
            if self._schema_version() < SCHEMA_VERSION:
                self._upgrade()

    def _upgrade(self) -> None:
        findings = {row["name"] for row in self.conn.execute("PRAGMA table_info(findings)")}
        if findings and "day" not in findings:
            # Its UNIQUE key cannot be changed in place. tools/clean_findings.py
            # turns the old rows into clean ones and drops this table.
            self.conn.execute("ALTER TABLE findings RENAME TO findings_legacy")
            self.conn.execute("DROP INDEX IF EXISTS idx_findings_ts")
        for statement in (SCHEMA + FINDINGS_SCHEMA).split(";"):
            self.conn.execute(statement)
        for table, columns in ADDED_COLUMNS.items():
            existing = {row["name"] for row in self.conn.execute(f"PRAGMA table_info({table})")}
            for column in columns:
                if column not in existing:
                    self.conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} TEXT")
        self._flag_old_leaks()
        self.conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

    def _flag_old_leaks(self) -> None:
        """Before validation was strict, leaked reasoning was once stored as a briefing."""
        rows = self.conn.execute(
            "SELECT day, text FROM digests WHERE status IS NULL AND path != 'template_fallback'"
        ).fetchall()
        for row in rows:
            if REASONING_RE.search(row["text"]):
                self.conn.execute(
                    "UPDATE digests SET status = 'rejected' WHERE day = ?", (row["day"],)
                )

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> Store:
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    # ---------- writes ----------

    def insert_events(self, events: Iterable[Event], geo: GeoLookup | None = None) -> InsertResult:
        result = InsertResult()
        for event in events:
            result.seen += 1
            cur = self.conn.execute(
                "INSERT OR IGNORE INTO events"
                " (ts, host, kind, username, ip, port, method, key_fp, raw_hash, raw,"
                "  password, command)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                event.as_row(),
            )
            if cur.rowcount:
                result.inserted += 1
                if event.ip:
                    self._touch_actor(event, geo)
        self.conn.commit()
        return result

    def _touch_actor(self, event: Event, geo: GeoLookup | None) -> None:
        assert event.ip is not None
        failed = 1 if event.kind in FAILED_KINDS else 0
        accepted = 1 if event.kind in ACCEPTED_KINDS else 0
        row = self.conn.execute("SELECT * FROM actors WHERE ip = ?", (event.ip,)).fetchone()
        if row is None:
            country = asn = as_org = None
            if geo is not None:
                country, asn, as_org = geo(event.ip)
            self.conn.execute(
                "INSERT INTO actors"
                " (ip, first_seen, last_seen, country, asn, as_org,"
                "  total_events, total_failed, ever_accepted)"
                " VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)",
                (event.ip, event.ts, event.ts, country, asn, as_org, failed, accepted),
            )
            return
        self.conn.execute(
            "UPDATE actors SET"
            "  first_seen = MIN(first_seen, ?),"
            "  last_seen = MAX(last_seen, ?),"
            "  total_events = total_events + 1,"
            "  total_failed = total_failed + ?,"
            "  ever_accepted = MAX(ever_accepted, ?)"
            " WHERE ip = ?",
            (event.ts, event.ts, failed, accepted, event.ip),
        )

    def set_actor_geo(
        self, ip: str, country: str | None, asn: int | None, as_org: str | None
    ) -> None:
        self.conn.execute(
            "UPDATE actors SET country = ?, asn = ?, as_org = ? WHERE ip = ?",
            (country, asn, as_org, ip),
        )
        self.conn.commit()

    def backfill_geo(self, geo: GeoLookup) -> int:
        rows = self.conn.execute(
            "SELECT ip FROM actors WHERE country IS NULL AND asn IS NULL"
        ).fetchall()
        updated = 0
        for row in rows:
            country, asn, as_org = geo(row["ip"])
            if country or asn:
                self.set_actor_geo(row["ip"], country, asn, as_org)
                updated += 1
        return updated

    def insert_findings(self, findings: Iterable[Finding]) -> InsertResult:
        with self.conn:
            return self._insert_findings(findings)

    def replace_findings(self, day: str, findings: Sequence[Finding]) -> InsertResult:
        """Make `findings` the complete set for one day. `inserted` counts the new ones."""
        if any(finding.day != day for finding in findings):
            raise ValueError(f"findings of another day passed for {day}")
        self.conn.execute("BEGIN IMMEDIATE")
        with self.conn:
            known = {(f.rule_id, f.ip, f.subject) for f in self.findings_on_day(day)}
            self.conn.execute("DELETE FROM findings WHERE day = ?", (day,))
            stored = self._insert_findings(findings).inserted
        fresh = sum(1 for f in findings if (f.rule_id, f.ip, f.subject) not in known)
        return InsertResult(seen=stored, inserted=fresh)

    def _insert_findings(self, findings: Iterable[Finding]) -> InsertResult:
        result = InsertResult()
        for finding in findings:
            result.seen += 1
            cur = self.conn.execute(
                "INSERT OR IGNORE INTO findings"
                " (day, ts, rule_id, severity, ip, username, window_from, window_to, count,"
                "  detail, subject)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                finding.as_row(),
            )
            if cur.rowcount:
                result.inserted += 1
        return result

    def record_digest(
        self,
        day: str,
        text: str,
        model: str,
        path: str,
        latency_ms: int | None,
        created_at: str,
        status: str | None = None,
        provider: str | None = None,
        errors: str | None = None,
    ) -> None:
        """Store the digest of a day. A template never replaces what a model wrote."""
        if path == "template_fallback" and self.conn.execute(
            "SELECT 1 FROM digests WHERE day = ? AND path != 'template_fallback'"
            " AND IFNULL(status, 'ai') = 'ai'",
            (day,),
        ).fetchone():
            return
        self.conn.execute(
            "INSERT OR REPLACE INTO digests"
            " (day, text, model, path, latency_ms, created_at, status, provider, errors)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (day, text, model, path, latency_ms, created_at, status, provider, errors),
        )
        self.conn.commit()

    def get_state(self, key: str, default: str | None = None) -> str | None:
        row = self.conn.execute("SELECT value FROM state WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else default

    def set_state(self, key: str, value: str) -> None:
        self.set_states({key: value})

    def set_states(self, values: dict[str, str]) -> None:
        """All or nothing: an offset is only meaningful together with its inode."""
        with self.conn:
            self.conn.executemany(
                "INSERT INTO state (key, value) VALUES (?, ?)"
                " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                [(key, str(value)) for key, value in values.items()],
            )

    def prune(self, days: int) -> dict:
        """Delete what is older than `days` full UTC days, in one transaction.

        Digests stay as a history of which model answered, without addresses.
        """
        cutoff_day = (now_utc() - timedelta(days=days)).date().isoformat()
        # Whole days only: a day's findings are recomputed from all of its events.
        cutoff = day_bounds(cutoff_day)[0]
        self.conn.execute("BEGIN IMMEDIATE")
        with self.conn:
            events = self.conn.execute("DELETE FROM events WHERE ts < ?", (cutoff,)).rowcount
            findings = self.conn.execute(
                "DELETE FROM findings WHERE day < ?", (cutoff_day,)
            ).rowcount
            if self.conn.execute("PRAGMA table_info(findings_legacy)").fetchall():
                findings += self.conn.execute(
                    "DELETE FROM findings_legacy WHERE ts < ?", (cutoff,)
                ).rowcount
            actors = self.conn.execute(
                "DELETE FROM actors WHERE ip NOT IN"
                " (SELECT DISTINCT ip FROM events WHERE ip IS NOT NULL)"
            ).rowcount
            masked = self._mask_old_digests(cutoff_day)
            # The dashboard still shows how much was ever captured.
            self.conn.execute(
                "INSERT INTO state (key, value) VALUES ('pruned_events_total', ?)"
                " ON CONFLICT(key) DO UPDATE"
                " SET value = CAST(value AS INTEGER) + excluded.value",
                (str(events),),
            )
        return {
            "cutoff": cutoff,
            "events": events,
            "findings": findings,
            "actors": actors,
            "digests_masked": masked,
        }

    def mask_old_ips(self) -> dict:
        """Mask addresses older than twelve months. No row is deleted, no other field changes.

        One day per transaction, so the collector never waits long.
        """
        cutoff = masking.cutoff_day(now_utc())
        self.conn.execute("PRAGMA secure_delete = ON")  # do not leave the old text in the file
        done_before = self.get_state("ips_masked_before") or ""
        days = [
            row[0]
            for row in self.conn.execute(
                "SELECT DISTINCT substr(ts, 1, 10) FROM events WHERE ts >= ? AND ts < ? ORDER BY 1",
                (done_before, cutoff),
            )
        ]
        events = sum(self._mask_day(day) for day in days)
        self.conn.execute("BEGIN IMMEDIATE")
        with self.conn:
            self.conn.execute(
                "DELETE FROM actors WHERE last_seen < ? AND ip NOT LIKE '%x'", (cutoff,)
            )
            for table, mask in (("findings", masking.mask_finding), ("digests", masking.mask_digest)):
                key = "id" if table == "findings" else "day"
                rows = self.conn.execute(f"SELECT * FROM {table} WHERE day < ?", (cutoff,)).fetchall()
                for row in rows:
                    self._write_changes(table, key, dict(row), mask(dict(row)))
            self.conn.execute(
                "INSERT INTO state (key, value) VALUES ('ips_masked_before', ?)"
                " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (cutoff,),
            )
        return {"cutoff": cutoff, "days": len(days), "events": events}

    def _write_changes(self, table: str, key: str, old: dict, new: dict) -> None:
        changed = {name: value for name, value in new.items() if value != old[name]}
        if changed:
            fields = ", ".join(f"{name} = ?" for name in changed)
            self.conn.execute(
                f"UPDATE {table} SET {fields} WHERE {key} = ?", (*changed.values(), old[key])
            )

    def _mask_day(self, day: str) -> int:
        """Mask one day and move its counts from the full addresses to the masked ones."""
        start, end = day_bounds(day)
        self.conn.execute("BEGIN IMMEDIATE")
        with self.conn:
            rows = self.conn.execute(
                "SELECT * FROM events WHERE ts >= ? AND ts < ?", (start, end)
            ).fetchall()
            moved: dict[str, dict] = {}
            for row in rows:
                old = dict(row)
                new = masking.mask_event(old)
                self._write_changes("events", "id", old, new)
                if new["ip"] == old["ip"]:
                    continue
                part = {
                    "ip": old["ip"], "first_seen": old["ts"], "last_seen": old["ts"],
                    "country": None, "asn": None, "as_org": None, "total_events": 1,
                    "total_failed": int(old["kind"] in FAILED_KINDS),
                    "ever_accepted": int(old["kind"] in ACCEPTED_KINDS),
                }
                known = moved.get(old["ip"])
                moved[old["ip"]] = masking.merge_actors(known, part) if known else part
            for ip, part in moved.items():
                actor = self.conn.execute("SELECT * FROM actors WHERE ip = ?", (ip,)).fetchone()
                if actor:
                    part |= {key: actor[key] for key in ("country", "asn", "as_org")}
                    self.conn.execute(
                        "UPDATE actors SET total_events = MAX(total_events - ?, 0),"
                        " total_failed = MAX(total_failed - ?, 0) WHERE ip = ?",
                        (part["total_events"], part["total_failed"], ip),
                    )
                part["ip"] = masking.mask_ip(ip)
                there = self.conn.execute(
                    "SELECT * FROM actors WHERE ip = ?", (part["ip"],)
                ).fetchone()
                part = masking.merge_actors(dict(there), part) if there else part
                self.conn.execute(
                    f"INSERT OR REPLACE INTO actors ({', '.join(part)})"
                    f" VALUES ({', '.join('?' * len(part))})",
                    tuple(part.values()),
                )
        return len(rows)

    def _mask_old_digests(self, before_day: str) -> int:
        masked = 0
        rows = self.conn.execute(
            "SELECT day, text, errors FROM digests WHERE day < ?", (before_day,)
        ).fetchall()
        for row in rows:
            text = mask_text(row["text"])
            if text != row["text"] or row["errors"] is not None:
                self.conn.execute(
                    "UPDATE digests SET text = ?, errors = NULL WHERE day = ?", (text, row["day"])
                )
                masked += 1
        return masked

    # ---------- reads ----------

    def events_between(self, start: str, end: str) -> list[Event]:
        rows = self.conn.execute(
            "SELECT * FROM events WHERE ts >= ? AND ts < ? ORDER BY ts, id", (start, end)
        ).fetchall()
        return [_row_to_event(row) for row in rows]

    def distinct_commands_between(self, start: str, end: str, length: int) -> list[str]:
        rows = self.conn.execute(
            "SELECT DISTINCT substr(command, 1, ?) AS command FROM events INDEXED BY idx_events_ts"
            " WHERE ts >= ? AND ts < ? AND command IS NOT NULL",
            (length, start, end),
        ).fetchall()
        return [row["command"] for row in rows]

    def events_on_day(self, day: str) -> list[Event]:
        start, end = day_bounds(day)
        return self.events_between(start, end)

    def count_events_between(self, start: str, end: str) -> int:
        row = self.conn.execute(
            "SELECT COUNT(*) AS n FROM events WHERE ts >= ? AND ts < ?", (start, end)
        ).fetchone()
        return int(row["n"])

    def ip_counts_between(
        self, start: str, end: str, exclude_kinds: Iterable[str] = ()
    ) -> dict[str | None, int]:
        """Event counts per source IP (None for events without one) in a window."""
        kinds = tuple(exclude_kinds)
        clause = f" AND kind NOT IN ({', '.join('?' for _ in kinds)})" if kinds else ""
        rows = self.conn.execute(
            "SELECT ip, COUNT(*) AS n FROM events WHERE ts >= ? AND ts < ?"
            + clause
            + " GROUP BY ip",
            (start, end, *kinds),
        ).fetchall()
        return {row["ip"]: int(row["n"]) for row in rows}

    def actor(self, ip: str) -> Actor | None:
        row = self.conn.execute("SELECT * FROM actors WHERE ip = ?", (ip,)).fetchone()
        if row is None:
            return None
        return Actor(**{key: row[key] for key in row.keys()})  # noqa: SIM118

    def actors(self, ips: Sequence[str] | None = None) -> dict[str, Actor]:
        if ips is None:
            rows = self.conn.execute("SELECT * FROM actors").fetchall()
        else:
            if not ips:
                return {}
            marks = ",".join("?" for _ in ips)
            rows = self.conn.execute(
                f"SELECT * FROM actors WHERE ip IN ({marks})", tuple(ips)
            ).fetchall()
        return {
            row["ip"]: Actor(**{key: row[key] for key in row.keys()})  # noqa: SIM118
            for row in rows
        }

    def new_ips_on_day(self, day: str) -> int:
        start, end = day_bounds(day)
        row = self.conn.execute(
            "SELECT COUNT(*) AS n FROM actors WHERE first_seen >= ? AND first_seen < ?",
            (start, end),
        ).fetchone()
        return int(row["n"])

    def accepted_countries_before(self, before: str) -> set[str]:
        kinds = sorted(ACCEPTED_KINDS)
        marks = ", ".join("?" for _ in kinds)
        # EXISTS stops at the first hit; a honeypot has thousands of logins per IP.
        rows = self.conn.execute(
            "SELECT DISTINCT a.country AS country FROM actors a"
            " WHERE a.country IS NOT NULL AND EXISTS ("
            "   SELECT 1 FROM events e WHERE e.ip = a.ip AND e.ts < ?"
            f"  AND e.kind IN ({marks}))",
            (before, *kinds),
        ).fetchall()
        return {row["country"] for row in rows}

    def key_fingerprints_before(self, before: str) -> set[str]:
        rows = self.conn.execute(
            "SELECT DISTINCT key_fp FROM events"
            " WHERE kind = 'accepted_publickey' AND key_fp IS NOT NULL AND ts < ?",
            (before,),
        ).fetchall()
        return {row["key_fp"] for row in rows}

    def findings_on_day(self, day: str) -> list[Finding]:
        rows = self.conn.execute(
            "SELECT * FROM findings WHERE day = ? ORDER BY ts, id", (day,)
        ).fetchall()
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
                detail=row["detail"] or "",
                subject=row["subject"],
            )
            for row in rows
        ]

    def last_digest(self) -> sqlite3.Row | None:
        return self.conn.execute(
            "SELECT * FROM digests ORDER BY day DESC LIMIT 1"
        ).fetchone()

    def fallback_streak(self, day: str | None = None) -> tuple[int, str | None]:
        """(template digests in a row up to `day`, day of the last AI digest before them).

        Runs with --no-model are skipped: nobody asked a model on those days.
        """
        streak = 0
        rows = self.conn.execute(
            "SELECT day, path, status FROM digests WHERE day <= ? ORDER BY day DESC",
            (day or "9999",),
        )
        for row in rows:
            if row["status"] == "disabled":
                continue
            if row["path"] != "template_fallback" and row["status"] in (None, "ai"):
                return streak, row["day"]
            streak += 1
        return streak, None

    def stats(self) -> dict:
        totals = self.conn.execute(
            "SELECT COUNT(*) AS events,"
            " SUM(CASE WHEN kind = 'other' THEN 1 ELSE 0 END) AS unparsed,"
            " MIN(ts) AS first_ts, MAX(ts) AS last_ts"
            " FROM events"
        ).fetchone()
        events = int(totals["events"] or 0)
        unparsed = int(totals["unparsed"] or 0)
        kinds = {
            row["kind"]: int(row["n"])
            for row in self.conn.execute(
                "SELECT kind, COUNT(*) AS n FROM events GROUP BY kind ORDER BY n DESC"
            ).fetchall()
        }
        top = [
            {"ip": row["ip"], "count": int(row["n"])}
            for row in self.conn.execute(
                "SELECT ip, COUNT(*) AS n FROM events WHERE ip IS NOT NULL"
                " GROUP BY ip ORDER BY n DESC LIMIT 5"
            ).fetchall()
        ]
        actors = int(
            self.conn.execute("SELECT COUNT(*) AS n FROM actors").fetchone()["n"]
        )
        findings = int(
            self.conn.execute("SELECT COUNT(*) AS n FROM findings").fetchone()["n"]
        )
        page_count = int(self.conn.execute("PRAGMA page_count").fetchone()[0])
        page_size = int(self.conn.execute("PRAGMA page_size").fetchone()[0])
        return {
            "events": events,
            "unparsed": unparsed,
            "parse_rate": round(1.0 - (unparsed / events), 4) if events else 1.0,
            "kinds": kinds,
            "actors": actors,
            "findings": findings,
            "top_ips": top,
            "first_event": totals["first_ts"],
            "last_event": totals["last_ts"],
            "db_bytes": page_count * page_size,
        }

    def days_with_events(self, since: str = "", until: str = "9999") -> list[str]:
        """UTC days that have events, from day `since` up to and including day `until`."""
        rows = self.conn.execute(
            "SELECT DISTINCT substr(ts, 1, 10) AS day FROM events"
            " WHERE ts >= ? AND ts < ? ORDER BY day",
            (since, until + "U"),  # "U" sorts right after the "T" of a timestamp
        ).fetchall()
        return [row["day"] for row in rows]

    def latest_day(self) -> str | None:
        row = self.conn.execute("SELECT MAX(ts) AS ts FROM events").fetchone()
        return parse_iso(row["ts"]).date().isoformat() if row and row["ts"] else None
