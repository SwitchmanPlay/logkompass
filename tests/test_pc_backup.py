from __future__ import annotations

import importlib.util
import json
import sqlite3
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
from helpers import make_event

from logkompass.store import Store

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("pc_backup", ROOT / "scripts" / "pc_backup.py")
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)
NOW = datetime(2026, 12, 27, 12, tzinfo=UTC)


@pytest.fixture
def setup(tmp_path, monkeypatch):
    """The real remote script against a real database; only ssh and gpg are replaced."""
    db = tmp_path / "server.db"
    with Store.open(db) as store:
        store.insert_events(
            [make_event(ts=f"2026-12-{d}T{h:02d}:00:00Z", username="ü\n'\"") for d in (24, 25, 26, 27) for h in (0, 9, 23)]
        )
    cfg = {"db": db.as_posix(), "target": str(tmp_path / "copy"), "ssh": []}

    def fake_ask(cfg, what):
        code = B.REMOTE.replace("ARGS", repr((cfg["db"], what))).replace("TABLES", repr(list(B.SMALL_TABLES)))
        return subprocess.run([sys.executable, "-"], input=code.encode(), capture_output=True, check=True).stdout

    monkeypatch.setattr(B, "ask_server", fake_ask)
    monkeypatch.setattr(B, "encrypt", lambda cfg, data: b"X" + data[::-1])
    monkeypatch.setattr(B, "decrypt", lambda cfg, path: path.read_bytes()[1:][::-1])
    return cfg, db, tmp_path


def dump(path):
    conn = sqlite3.connect(path)
    return {t: conn.execute(f"SELECT * FROM {t} ORDER BY 1").fetchall() for t in ("events", "actors", "state", "digests")}


def test_only_finished_days_are_copied_and_a_second_run_is_idle(setup):
    cfg, _, _ = setup
    assert B.run(cfg, NOW) == {"new_days": 3, "days": 3, "events": 9}
    assert B.run(cfg, NOW)["new_days"] == 0


def test_a_restored_database_is_identical(setup):
    cfg, db, tmp = setup
    B.run(cfg, datetime(2026, 12, 29, tzinfo=UTC))
    B.restore(cfg, tmp / "back.db")
    assert dump(tmp / "back.db") == dump(db)
    with Store.open(tmp / "back.db") as store:  # and the program accepts it
        assert store.stats()["events"] == 12
    with pytest.raises(B.BackupError):
        B.restore(cfg, tmp / "back.db")


def test_a_day_that_grew_is_fetched_again_but_deletions_never_reach_the_copy(setup):
    cfg, db, _ = setup
    B.run(cfg, NOW)
    with Store.open(db) as store:
        store.insert_events([make_event(ts="2026-12-24T12:00:00Z")])
        store.conn.execute("DELETE FROM events WHERE ts LIKE '2026-12-25%'")
        store.conn.commit()
    assert B.run(cfg, NOW) == {"new_days": 1, "days": 3, "events": 10}


def test_damage_is_noticed(setup):
    cfg, _, _ = setup
    B.run(cfg, NOW)
    assert B.verify(cfg) == {"files_ok": 4}
    path = Path(cfg["target"]) / "events-2026-12-24.jsonl.gz.gpg"
    path.write_bytes(path.read_bytes()[:-40] + b"0" * 40)
    with pytest.raises(Exception):  # noqa: B017 - any error will do, silence would not
        B.verify(cfg)


def test_a_copy_that_does_not_decrypt_replaces_nothing(setup, monkeypatch):
    cfg, db, _ = setup
    B.run(cfg, NOW)
    path = Path(cfg["target"]) / "events-2026-12-24.jsonl.gz.gpg"
    before = path.read_bytes()
    with Store.open(db) as store:
        store.insert_events([make_event(ts="2026-12-24T12:00:00Z")])
    good = B.encrypt
    monkeypatch.setattr(B, "encrypt", lambda cfg, data: good(cfg, B.gzip.compress(b"{}")))
    with pytest.raises(B.BackupError):
        B.run(cfg, NOW)
    assert path.read_bytes() == before


def sql(db, *statements):
    conn = sqlite3.connect(db)
    for statement in statements:
        conn.execute(statement)
    conn.commit()
    conn.close()


def test_an_emptied_table_does_not_replace_the_old_copy(setup):
    cfg, db, _ = setup
    B.run(cfg, NOW)
    first = Path(cfg["target"]) / "tables-2026-12-27.jsonl.gz.gpg"
    before = first.read_bytes()
    sql(db, "DELETE FROM actors", "DELETE FROM state")
    B.run(cfg, NOW)
    B.run(cfg, NOW + B.timedelta(days=6))
    assert len(list(first.parent.glob("tables-*"))) == 1
    B.run(cfg, NOW + B.timedelta(days=7))
    assert len(list(first.parent.glob("tables-*"))) == 2 and first.read_bytes() == before


def test_a_rebuilt_server_database_can_still_be_restored(setup):
    cfg, db, tmp = setup
    B.run(cfg, NOW)
    sql(db, "DELETE FROM events")
    with Store.open(db) as store:
        store.insert_events([make_event(ts=f"2026-12-28T{h:02d}:00:00Z") for h in range(5)])
    sql(db, "UPDATE events SET id = id - (SELECT min(id) FROM events) + 1")
    B.run(cfg, datetime(2026, 12, 30, tzinfo=UTC))
    assert B.restore(cfg, tmp / "back.db")["events"] == 14


def test_a_lost_or_outdated_manifest_loses_nothing(setup):
    cfg, db, tmp = setup
    B.run(cfg, NOW)
    manifest = Path(cfg["target"]) / "manifest.json"
    old = manifest.read_bytes()
    with Store.open(db) as store:
        store.insert_events([make_event(ts="2026-12-24T12:00:00Z")])
    B.run(cfg, NOW)
    manifest.write_bytes(old)  # as if the PC died between the file and its entry
    sql(db, "DELETE FROM events WHERE ts LIKE '2026-12-24%'", "DELETE FROM events WHERE ts LIKE '2026-12-25T09%'")
    assert B.verify(cfg) == {"files_ok": 4}
    manifest.unlink()
    assert B.run(cfg, NOW)["events"] == 10
    assert B.restore(cfg, tmp / "back.db")["events"] == 10


def test_a_day_whose_events_were_exchanged_keeps_both_versions(setup):
    cfg, db, tmp = setup
    B.run(cfg, NOW)
    sql(db, "DELETE FROM events WHERE ts IN ('2026-12-24T00:00:00Z', '2026-12-24T09:00:00Z')")
    with Store.open(db) as store:
        store.insert_events([make_event(ts=f"2026-12-24T1{n}:30:00Z") for n in range(4)])
    assert B.run(cfg, NOW) == {"new_days": 1, "days": 3, "events": 14}
    assert B.run(cfg, NOW)["new_days"] == 0
    assert B.restore(cfg, tmp / "back.db")["events"] == 13  # 9 old and 4 new, none twice


def test_a_day_with_the_same_number_of_other_events_is_fetched(setup):
    cfg, db, tmp = setup
    B.run(cfg, NOW)
    with Store.open(db) as store:
        store.insert_events([make_event(ts="2026-12-24T12:00:00Z")])
    sql(db, "DELETE FROM events WHERE ts = '2026-12-24T09:00:00Z'")
    assert B.run(cfg, NOW)["new_days"] == 1
    assert B.run(cfg, NOW)["new_days"] == 0
    assert B.restore(cfg, tmp / "back.db")["events"] == 10


def test_restore_names_a_damaged_day(setup):
    cfg, _, tmp = setup
    B.run(cfg, NOW)
    target = Path(cfg["target"])
    (target / "manifest.json").unlink()
    (target / "events-2026-12-24.jsonl.gz.gpg").write_bytes(b"broken")
    with pytest.raises(B.BackupError, match="events-2026-12-24"):
        B.restore(cfg, tmp / "back.db")


def test_an_outdated_manifest_does_not_let_a_smaller_day_win(setup):
    cfg, db, tmp = setup
    B.run(cfg, NOW)
    path = Path(cfg["target"]) / "manifest.json"
    manifest = json.loads(path.read_text())
    manifest["events-2026-12-24.jsonl.gz.gpg"]["rows"] = 1
    path.write_text(json.dumps(manifest))
    sql(db, "DELETE FROM events WHERE ts = '2026-12-24T09:00:00Z'")
    B.run(cfg, NOW)
    assert B.restore(cfg, tmp / "back.db")["events"] == 9


def test_a_lost_file_is_reported_even_if_the_server_has_a_part_of_it(setup):
    cfg, db, _ = setup
    B.run(cfg, NOW)
    (Path(cfg["target"]) / "events-2026-12-24.jsonl.gz.gpg").unlink()
    sql(db, "DELETE FROM events WHERE ts = '2026-12-24T09:00:00Z'")
    for _ in range(2):
        with pytest.raises(B.BackupError, match="gone"):
            B.run(cfg, NOW)


def test_one_damaged_file_does_not_stop_new_days(setup):
    cfg, _, _ = setup
    B.run(cfg, NOW)
    target = Path(cfg["target"])
    (target / "manifest.json").unlink()
    (target / "events-2026-12-24.jsonl.gz.gpg").write_bytes(b"broken")
    with pytest.raises(B.BackupError, match="damaged"):
        B.run(cfg, datetime(2026, 12, 29, tzinfo=UTC))
    assert (target / "events-2026-12-27.jsonl.gz.gpg").is_file()


def test_a_file_that_disappeared_is_reported(setup):
    cfg, db, _ = setup
    B.run(cfg, NOW)
    sql(db, "DELETE FROM events WHERE ts LIKE '2026-12-24%'")
    (Path(cfg["target"]) / "events-2026-12-24.jsonl.gz.gpg").unlink()
    with pytest.raises(B.BackupError, match="gone"):
        B.run(cfg, NOW)


def test_days_with_different_columns_can_be_restored_together(setup):
    cfg, db, tmp = setup
    B.run(cfg, NOW)
    sql(db, "ALTER TABLE events ADD COLUMN extra TEXT DEFAULT 'x'")
    B.run(cfg, datetime(2026, 12, 29, tzinfo=UTC))
    assert B.restore(cfg, tmp / "back.db")["events"] == 12


def test_an_empty_success_marker_does_not_break_the_warning(tmp_path, monkeypatch):
    shown = []
    monkeypatch.setattr(B, "HOME", tmp_path)
    monkeypatch.setattr(B.os, "name", "nt")
    monkeypatch.setattr(B.subprocess, "run", lambda args, **k: shown.append(args))
    (tmp_path / "last-success.txt").write_text("")
    B.warn_if_old(NOW)
    assert "never" in shown[0][-1]


def test_failures_are_logged_without_the_address(tmp_path, monkeypatch):
    monkeypatch.setattr(B, "HOME", tmp_path)
    monkeypatch.setattr(B, "warn_if_old", lambda now: None)
    (tmp_path / "config.json").write_text(json.dumps({"ssh": ["secret-host"], "target": str(tmp_path / "t"), "db": "x"}))

    class Failed:
        returncode, stdout, stderr = 255, b"", b"ssh: connect to host secret-host"

    monkeypatch.setattr(B.subprocess, "run", lambda *a, **k: Failed())
    assert B.main(["run"]) == 1
    text = (tmp_path / "backup.log").read_text()
    assert "FAILED" in text and "secret-host" not in text


def test_no_settings_in_the_repository():
    assert B.HOME.resolve() != ROOT and ROOT not in B.HOME.resolve().parents
