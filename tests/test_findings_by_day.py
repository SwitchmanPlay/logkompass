"""A day's findings are a function of that day's events, however often the rules run."""

from __future__ import annotations

import importlib.util
import json
import sqlite3
import threading
from datetime import timedelta
from pathlib import Path

import pytest
from helpers import make_event, memory_store, minutes

from logkompass import cli
from logkompass.aggregate import build_aggregate
from logkompass.config import RuleSettings
from logkompass.enrich.history import StoreHistory
from logkompass.models import Finding
from logkompass.rules import evaluate_day
from logkompass.store import SCHEMA, Store
from logkompass.util import iso, parse_iso

_SPEC = importlib.util.spec_from_file_location(
    "clean_findings", Path(__file__).resolve().parents[1] / "tools" / "clean_findings.py"
)
clean_tool = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(clean_tool)

RC = RuleSettings()
RO = "203.0.113.9"

OLD_FINDINGS = """
CREATE TABLE findings (
  id INTEGER PRIMARY KEY, ts TEXT NOT NULL, rule_id TEXT NOT NULL, severity TEXT NOT NULL,
  ip TEXT, username TEXT, window_from TEXT, window_to TEXT, count INTEGER, detail TEXT,
  UNIQUE(rule_id, ip, window_from)
);
CREATE INDEX idx_findings_ts ON findings(ts);
"""


def rules_for(store, day):
    return evaluate_day(store, day, RC, StoreHistory(store))


def keys(findings):
    return sorted((f.rule_id, f.ip, f.subject) for f in findings)


def spray(day):
    return [make_event(ts=f"{day}T10:00:{i:02d}Z", username=f"u{i}") for i in range(9)]


def test_running_the_rules_again_changes_nothing():
    store = memory_store()
    store.insert_events(spray("2026-09-20"))
    first = store.replace_findings("2026-09-20", rules_for(store, "2026-09-20"))
    again = store.replace_findings("2026-09-20", rules_for(store, "2026-09-20"))
    assert (first.inserted, first.duplicates) == (1, 0)
    assert (again.inserted, again.duplicates) == (0, 1)
    assert len(store.findings_on_day("2026-09-20")) == 1


def test_late_events_update_the_day_instead_of_adding_rows():
    store = memory_store()
    store.insert_events(spray("2026-09-20"))
    store.replace_findings("2026-09-20", rules_for(store, "2026-09-20"))
    store.insert_events([make_event(ts="2026-09-20T23:00:00Z", username="late")])
    store.replace_findings("2026-09-20", rules_for(store, "2026-09-20"))
    (finding,) = store.findings_on_day("2026-09-20")
    assert finding.count == 10


def test_replace_refuses_findings_of_another_day():
    store = memory_store()
    other = Finding("R01_burst", "medium", "2026-09-21T10:00:00Z", "a", "b", ip=RO)
    with pytest.raises(ValueError):
        store.replace_findings("2026-09-20", [other])


def test_a_burst_across_midnight_belongs_to_the_day_it_ends():
    store = memory_store()
    store.insert_events(minutes("2026-09-20T23:55:00Z", 12, step=0))
    store.insert_events(minutes("2026-09-21T00:02:00Z", 12, step=0))
    assert "R01_burst" not in {f.rule_id for f in rules_for(store, "2026-09-20")}
    (burst,) = [f for f in rules_for(store, "2026-09-21") if f.rule_id == "R01_burst"]
    assert burst.count == 24
    assert burst.day == "2026-09-21"


def test_a_login_after_midnight_still_sees_the_failures_before():
    store = memory_store()
    store.insert_events(minutes("2026-09-20T23:50:00Z", 3, step=1))
    store.insert_events([make_event(ts="2026-09-21T00:10:00Z", kind="accepted_password")])
    found = {f.rule_id: f for f in rules_for(store, "2026-09-21")}
    assert found["R04_success_after_failures"].count == 3
    # The other rules only count the new day.
    assert found["R03_high_value_user"].count == 1


def test_every_finding_is_stamped_inside_its_day():
    store = memory_store()
    store.insert_events(spray("2026-09-20") + minutes("2026-09-20T12:00:00Z", 6, kind="kex_failure"))
    findings = rules_for(store, "2026-09-20")
    assert {f.rule_id for f in findings} >= {"R02_user_spray", "R07_protocol_noise"}
    assert {f.day for f in findings} == {"2026-09-20"}


def test_two_unseen_keys_from_one_ip_both_survive():
    store = memory_store()
    store.insert_events(
        [
            make_event(ts=f"2026-09-20T1{i}:00:00Z", kind="accepted_publickey", key_fp=f"SHA256:{i}")
            for i in range(2)
        ]
    )
    store.replace_findings("2026-09-20", rules_for(store, "2026-09-20"))
    subjects = [
        f.subject for f in store.findings_on_day("2026-09-20") if f.rule_id.startswith("R06")
    ]
    assert subjects == ["SHA256:0", "SHA256:1"]


def test_r04_reports_each_account_once_with_the_worst_count():
    store = memory_store()
    store.insert_events(minutes("2026-09-20T10:00:00Z", 5, step=1))
    for minute, user in ((3, "root"), (9, "root"), (9, "admin")):
        store.insert_events(
            [make_event(ts=f"2026-09-20T10:0{minute}:30Z", kind="accepted_password", username=user)]
        )
    found = [f for f in rules_for(store, "2026-09-20") if f.rule_id.startswith("R04")]
    assert sorted((f.subject, f.count) for f in found) == [("admin", 5), ("root", 5)]


def test_honeypot_logins_count_as_known_countries():
    # R05 announced the "first successful login from RO" every single day.
    store = memory_store()
    for day in ("2026-09-19", "2026-09-20"):
        store.insert_events(
            [make_event(ts=f"{day}T10:00:00Z", kind="cowrie_login_success", ip=RO)],
            geo=lambda ip: ("RO", 1, "X"),
        )
    assert store.accepted_countries_before("2026-09-20T00:00:00Z") == {"RO"}
    assert store.accepted_countries_before("2026-09-19T10:00:00Z") == set()
    assert any(f.rule_id.startswith("R05") for f in rules_for(store, "2026-09-19"))
    assert not any(f.rule_id.startswith("R05") for f in rules_for(store, "2026-09-20"))


def test_aggregate_reads_by_day():
    store = memory_store()
    store.insert_events(spray("2026-09-20"))
    store.replace_findings("2026-09-20", rules_for(store, "2026-09-20"))
    assert build_aggregate(store, "2026-09-20")["findings_summary"]["total"] == 1
    assert build_aggregate(store, "2026-09-21")["findings_summary"]["total"] == 0


# ---------- command line ----------


def write_config(tmp_path, db):
    config = tmp_path / "config.toml"
    config.write_text(f'host = "canary-01"\n[paths]\ndb = "{db.as_posix()}"\n')
    return config


def test_rules_recompute_whole_days_and_keep_days_without_events(tmp_path, capsys, monkeypatch):
    db = tmp_path / "lk.db"
    config = write_config(tmp_path, db)
    now = parse_iso("2026-09-21T12:00:00Z")
    with Store.open(db) as store:
        # 01:00 on the 20th is outside "24h", but its day is touched.
        store.insert_events([make_event(ts="2026-09-20T01:00:00Z", username=f"u{i}") for i in range(8)])
        store.insert_events([make_event(ts="2026-09-21T01:00:00Z", username="root")])
        store.insert_findings(
            [Finding("R01_burst", "medium", "2026-09-01T10:00:00Z", "a", "b", ip=RO, count=30)]
        )
    for step in range(4):
        moment = now + timedelta(minutes=15 * step)
        monkeypatch.setattr(cli, "now_utc", lambda moment=moment: moment)
        assert cli.main(["--config", str(config), "rules", "--since", "24h"]) == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["days"] == ["2026-09-20", "2026-09-21"]
        assert payload["new_findings"] == (2 if step == 0 else 0)
    with Store.open(db) as store:
        assert [f.rule_id for f in store.findings_on_day("2026-09-20")] == ["R02_user_spray"]
        assert [f.rule_id for f in store.findings_on_day("2026-09-21")] == ["R03_high_value_user"]
        assert len(store.findings_on_day("2026-09-01")) == 1


# ---------- migration and cleanup ----------


def old_database(path):
    """A database as the deployed version leaves it: one R02 row per run."""
    conn = sqlite3.connect(path)
    conn.executescript(OLD_FINDINGS)
    start = parse_iso("2026-09-20T10:05:00Z")
    rows = [("R02_user_spray", "medium", iso(start + timedelta(minutes=15 * i)), None, 9) for i in range(8)]
    rows += [("R05_new_country_success", "high", iso(start + timedelta(minutes=15 * i)), "root", 1) for i in range(8)]
    # A day whose events are gone: only the old rows know about it.
    rows += [("R02_user_spray", "medium", f"2026-08-01T1{i}:00:00Z", None, 10 + i) for i in range(3)]
    conn.executemany(
        "INSERT INTO findings (rule_id, severity, ts, username, count, ip, window_from, detail)"
        f" VALUES (?1, ?2, ?3, ?4, ?5, '{RO}', ?3, 'x distinct usernames, e.g. evil name')",
        rows,
    )
    conn.commit()
    conn.close()
    raw = Store(sqlite3.connect(path))  # not Store.open, which would migrate
    raw.conn.executescript(SCHEMA)
    raw.insert_events(
        [make_event(ts=f"{day}T10:00:{i:02d}Z", ip=RO, username=f"u{i}", kind=kind)
         for day in ("2026-09-19", "2026-09-20")
         for i, kind in enumerate(["cowrie_login_failed"] * 9 + ["cowrie_login_success"])],
        geo=lambda ip: ("RO", 1, "X"),
    )
    raw.close()


def test_migration_keeps_the_old_rows_aside(tmp_path):
    db = tmp_path / "lk.db"
    old_database(db)
    with Store.open(db) as store:
        assert store.findings_on_day("2026-09-20") == []
        assert store.conn.execute("SELECT COUNT(*) FROM findings_legacy").fetchone()[0] == 19
        assert store.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 20
    with Store.open(db) as store:  # opening it again must not move anything
        assert store.conn.execute("SELECT COUNT(*) FROM findings_legacy").fetchone()[0] == 19


def test_two_processes_can_open_an_old_database_at_once(tmp_path):
    db = tmp_path / "lk.db"
    old_database(db)
    errors = []
    barrier = threading.Barrier(4)

    def opener():
        barrier.wait()
        try:
            Store.open(db).close()
        except Exception as error:  # noqa: BLE001
            errors.append(error)

    threads = [threading.Thread(target=opener) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []
    with Store.open(db) as store:
        assert store.conn.execute("SELECT COUNT(*) FROM findings_legacy").fetchone()[0] == 19


def clean(tmp_path, db, *extra):
    return clean_tool.main(["--config", str(write_config(tmp_path, db)), *extra])


@pytest.mark.parametrize("migrated", [False, True])
def test_cleanup_dry_run_writes_nothing(tmp_path, capsys, migrated):
    db = tmp_path / "lk.db"
    old_database(db)
    if migrated:
        Store.open(db).close()
    before = db.read_bytes()
    assert clean(tmp_path, db) == 0
    out = capsys.readouterr().out
    assert db.read_bytes() == before
    assert "dry run" in out
    assert RO not in out
    assert "19" in out


@pytest.mark.parametrize("migrated", [False, True])
def test_cleanup_recomputes_and_drops_the_old_table(tmp_path, capsys, migrated):
    db = tmp_path / "lk.db"
    old_database(db)
    if migrated:
        Store.open(db).close()
    assert clean(tmp_path, db) == 0
    planned = capsys.readouterr().out.split("dry run")[0]
    assert clean(tmp_path, db, "--apply") == 0
    applied = capsys.readouterr().out
    assert planned.strip() in applied

    backups = [p for p in tmp_path.iterdir() if "backup" in p.name]
    assert len(backups) == 1
    saved = sqlite3.connect(backups[0])
    table = "findings_legacy" if migrated else "findings"
    assert saved.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 19
    saved.close()

    with Store.open(db) as store:
        tables = {r[0] for r in store.conn.execute("SELECT name FROM sqlite_master")}
        assert "findings_legacy" not in tables
        assert keys(store.findings_on_day("2026-09-20")) == [
            ("R02_user_spray", RO, ""), ("R04_success_after_failures", RO, "u9"),
        ]
        # The first day keeps its genuine R05, the false repeat is gone.
        assert "R05_new_country_success" in {f.rule_id for f in store.findings_on_day("2026-09-19")}
        (kept,) = store.findings_on_day("2026-08-01")
        assert kept.count == 12
        assert "evil" not in kept.detail

    assert clean(tmp_path, db, "--apply", "--no-backup") == 0  # safe to rerun
    with Store.open(db) as store:
        assert len(store.findings_on_day("2026-08-01")) == 1
