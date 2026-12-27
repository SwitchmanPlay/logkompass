from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from helpers import make_event, memory_store

from logkompass import cli
from logkompass import store as store_module
from logkompass.config import Config, ConfigError
from logkompass.models import Finding
from logkompass.util import parse_iso

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def today(monkeypatch):
    monkeypatch.setattr(store_module, "now_utc", lambda: parse_iso("2026-12-25T15:30:00Z"))


def finding(day):
    return Finding("R01_burst", "medium", f"{day}T10:00:00Z", "a", "b", ip="198.51.100.7", count=20)


def test_prune_only_removes_whole_days():
    # Half a day left behind would change that day's findings when they are recomputed.
    store = memory_store()
    for ts in ("2026-12-14T23:59:59Z", "2026-12-15T00:00:00Z", "2026-12-15T20:00:00Z"):
        store.insert_events([make_event(ts=ts)])
    store.insert_findings([finding("2026-12-14"), finding("2026-12-15")])
    result = store.prune(10)
    assert result["cutoff"] == "2026-12-15T00:00:00Z"
    assert (result["events"], result["findings"]) == (1, 1)
    assert store.days_with_events() == ["2026-12-15"]


def test_prune_keeps_the_total_of_deleted_events():
    store = memory_store()
    store.insert_events([make_event(ts=f"2026-11-0{d}T10:00:00Z") for d in range(1, 4)])
    store.prune(10)
    store.insert_events([make_event(ts="2026-11-05T10:00:00Z")])
    store.prune(10)
    assert store.get_state("pruned_events_total") == "4"


def test_prune_masks_old_digests_but_keeps_their_history():
    store = memory_store()
    for day in ("2026-11-01", "2026-12-20"):
        store.record_digest(
            day, "Loudest source 198.51.100.7", "m", "cloud_llm", 1, f"{day}T07:00:00Z",
            status="ai", provider="p", errors='[{"detail": "198.51.100.7"}]',
        )
    assert store.prune(10)["digests_masked"] == 1
    old, new = store.conn.execute("SELECT * FROM digests ORDER BY day").fetchall()
    assert (old["text"], old["errors"]) == ("Loudest source 198.51.100.x", None)
    assert (old["model"], old["status"], old["provider"]) == ("m", "ai", "p")
    assert "198.51.100.7" in new["text"] and "198.51.100.7" in new["errors"]
    assert store.prune(10)["digests_masked"] == 0


def test_prune_covers_the_findings_of_older_versions():
    store = memory_store()
    store.conn.execute("CREATE TABLE findings_legacy (ts TEXT, ip TEXT)")
    store.conn.executemany(
        "INSERT INTO findings_legacy VALUES (?, 'x')",
        [("2026-11-01T10:00:00Z",), ("2026-12-20T10:00:00Z",)],
    )
    store.conn.commit()
    assert store.prune(10)["findings"] == 1
    assert store.conn.execute("SELECT COUNT(*) FROM findings_legacy").fetchone()[0] == 1


def test_a_failed_prune_changes_nothing(monkeypatch):
    store = memory_store()
    store.insert_events([make_event(ts="2026-11-01T10:00:00Z")])
    monkeypatch.setattr(store_module, "mask_text", lambda text: 1 / 0)
    store.record_digest("2026-11-01", "198.51.100.7", "m", "cloud_llm", 1, "x")
    with pytest.raises(ZeroDivisionError):
        store.prune(10)
    assert store.stats()["events"] == 1
    assert store.get_state("pruned_events_total") is None


@pytest.mark.parametrize("days", ["0", "-5", "x"])
def test_days_must_be_positive(days, tmp_path, capsys):
    # --days 0 used to fall back to the configured value without a word.
    with pytest.raises(SystemExit) as caught:
        cli.main(["prune", "--days", days])
    assert caught.value.code == 2


@pytest.mark.parametrize("days", [0, -1, "many", True, 1.5])
def test_retention_days_are_validated(days):
    with pytest.raises(ConfigError):
        Config.from_dict({"retention_days": days}, env={})


def test_the_installer_enables_its_timers_but_never_a_deletion():
    timers = {p.name for p in (ROOT / "systemd").glob("*.timer")}
    deploy = (ROOT / "scripts" / "deploy.sh").read_text(encoding="utf-8")
    assert timers == {f"logkompass-{n}.timer" for n in ("collect", "digest", "mask", "masklogs")}
    for timer in timers:
        assert f"systemctl enable --now {timer}" in deploy
        assert (ROOT / "systemd" / timer.replace(".timer", ".service")).is_file()
    units = "".join(p.read_text(encoding="utf-8") for p in (ROOT / "systemd").iterdir())
    assert "prune" not in units
    # The installer only mentions it to remove the job that older versions installed.
    for line in deploy.splitlines():
        if "prune" in line:
            assert line.startswith(("systemctl disable --now ", "rm -f /etc/systemd/system/"))


def test_digest_history_survives_a_real_prune_run(tmp_path, capsys):
    db = tmp_path / "lk.db"
    config = tmp_path / "config.toml"
    config.write_text(f'retention_days = 10\n[paths]\ndb = "{db.as_posix()}"\n')
    assert cli.main(["--config", str(config), "prune"]) == 0
    assert json.loads(capsys.readouterr().out)["cutoff"] == "2026-12-15T00:00:00Z"
    assert sqlite3.connect(db).execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0
