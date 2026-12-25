"""Sensor export and dashboard build, for the old and the new JSON shape."""

from __future__ import annotations

import importlib
import json
import sqlite3
import sys
from pathlib import Path

import pytest
from helpers import make_event

from logkompass.store import Store

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
export_stats = importlib.import_module("export_stats")
build_site = importlib.import_module("build_site")

AI_TEXT = (
    "LogKompass h, {day}\n\nline 1\nline 2\nline 3\nline 4\nline 5\n\n"
    "model: nvidia/some-model:free via openrouter-x, 294.9 s"
)
TEMPLATE_TEXT = (
    "LogKompass h, {day}\n\n[template fallback, model output failed validation]\n"
    "line 1\nline 2\nline 3\nline 4\nline 5\n\n"
    "model: none, deterministic template, 2026-12-24T07:07:46Z"
)


def old_export(day="2026-12-23", text=TEMPLATE_TEXT):
    return {
        "generated_from": "LogKompass Cowrie sensor",
        "totals": {"events": 100, "distinct_ips": 2},
        "by_kind": [{"kind": "cowrie_connect", "n": 100}],
        "top_ips": [{"ip": "198.51.100.7", "n": 60, "country": "NL", "as_org": "X"}],
        "top_countries": [{"country": "NL", "n": 60}],
        "top_credentials": [{"cred": "root/pa$$w0rd", "n": 5}],
        "top_usernames": [{"username": "root", "n": 5}],
        "top_commands": [{"cmd": "echo $SHELL; echo $PATH", "n": 5}],
        "by_hour": [{"hour": "2026-09-27T19", "n": 1}, {"hour": "2026-12-24T11", "n": 2}],
        "latest_digest": {
            "day": day, "text": text.format(day=day), "created_at": "2026-12-24T07:07:46Z"
        },
    }


SEED = {
    "last_ai_digest": {
        "day": "2026-10-16", "model": "m", "provider": "p", "created_at": "2026-10-17T07:08:00Z"
    },
    "latest_digest": {"day": "2026-12-23", "status": "template"},
    "fallback_streak": 68,
}


# ---------- export ----------


def seeded(path):
    with Store.open(path) as store:
        store.insert_events([make_event(ts=f"2026-12-0{d}T10:00:00Z") for d in range(1, 5)])
        for day, status in (("01", "ai"), ("02", "unreachable"), ("03", "disabled"), ("04", "rejected")):
            ai = status == "ai"
            text = (AI_TEXT if ai else TEMPLATE_TEXT.replace(
                ", model output failed validation]", ": 1 model failed to answer, 1 answer rejected]"
            )).format(day=f"2026-12-{day}")
            store.record_digest(
                f"2026-12-{day}", text, "m1" if ai else "template",
                "cloud_llm" if ai else "template_fallback", None, f"2026-12-{day}T23:00:00Z",
                status=status, provider="p1" if ai else None,
                errors=json.dumps([
                    {"provider": "a", "model": "m", "outcome": "unreachable", "detail": "secret-host"},
                    {"provider": "b", "model": "m", "outcome": "rejected", "detail": "secret-host"},
                ]),
            )
        store.set_state("pruned_events_total", "96")


def test_export_shape(tmp_path):
    db = tmp_path / "lk.db"
    seeded(db)
    data = export_stats.export(str(db))
    assert "by_hour" not in data
    assert data["exported_at"].endswith("Z")
    assert data["period"] == {"from": "2026-12-01T10:00:00Z", "to": "2026-12-04T10:00:00Z"}
    assert data["totals"] == {"events": 4, "distinct_ips": 1, "events_all_time": 100}
    latest = data["latest_digest"]
    assert (latest["day"], latest["status"], latest["model"]) == ("2026-12-04", "rejected", None)
    assert latest["lines"] == [f"line {i}" for i in range(1, 6)]
    assert latest["reason"] == "1 model failed to answer, 1 answer rejected"
    assert latest["failures"] == {"unreachable": 1, "rejected": 1}
    assert data["last_ai_digest"] == {
        "day": "2026-12-01", "model": "m1", "provider": "p1", "created_at": "2026-12-01T23:00:00Z"
    }
    assert data["fallback_streak"] == 2
    assert "secret-host" not in json.dumps(data)


def test_export_reads_a_database_that_was_never_migrated(tmp_path):
    db = tmp_path / "old.db"
    conn = sqlite3.connect(db)
    conn.executescript(
        "CREATE TABLE events (id INTEGER PRIMARY KEY, ts TEXT, host TEXT, kind TEXT, username TEXT,"
        " ip TEXT, password TEXT, command TEXT);"
        "CREATE TABLE actors (ip TEXT PRIMARY KEY, country TEXT, as_org TEXT);"
        "CREATE TABLE state (key TEXT PRIMARY KEY, value TEXT);"
        "CREATE TABLE digests (day TEXT PRIMARY KEY, text TEXT, model TEXT, path TEXT,"
        " latency_ms INTEGER, created_at TEXT);"
        "INSERT INTO events VALUES (1, '2026-10-18T10:00:00Z', 'h', 'k', 'root', '198.51.100.7', 'x', NULL);"
    )
    conn.executemany(
        "INSERT INTO digests VALUES (?, ?, ?, ?, NULL, ?)",
        [
            ("2026-10-18", AI_TEXT.format(day="2026-10-18"), "real-model", "cloud_llm", "a"),
            ("2026-10-19", TEMPLATE_TEXT.format(day="2026-10-19"), "template", "template_fallback", "b"),
        ],
    )
    conn.commit()
    conn.close()
    before = db.read_bytes()
    data = export_stats.export(str(db))
    assert db.read_bytes() == before
    assert data["latest_digest"]["status"] == "template"
    # The old label said "failed validation" even when no model had answered.
    assert data["latest_digest"]["reason"] == "not recorded"
    assert data["last_ai_digest"]["model"] == "real-model"
    assert data["last_ai_digest"]["provider"] == "openrouter-x"
    assert data["fallback_streak"] == 1


# ---------- normalising ----------


def test_old_shape_is_normalised_with_the_seed():
    data = build_site.normalise(old_export(), SEED)
    assert data["last_ai_digest"]["day"] == "2026-10-16"
    assert data["fallback_streak"] == 68
    assert data["ai_history_complete"] is True
    assert "text" not in data["latest_digest"]
    assert data["latest_digest"]["status"] == "template"
    assert data["latest_digest"]["reason"] == "not recorded"
    assert data["latest_digest"]["lines"][0] == "line 1"
    assert data["period"] == {"from": "2026-09-27T19:00:00Z", "to": "2026-12-24T11:00:00Z"}
    assert data["exported_at"] == "2026-12-24T11:00:00Z"
    assert "by_hour" not in data


def test_a_new_ai_digest_in_the_old_shape_wins_over_the_seed():
    data = build_site.normalise(old_export(text=AI_TEXT), SEED)
    assert data["latest_digest"]["status"] == "ai"
    assert data["last_ai_digest"] == {
        "day": "2026-12-23", "model": "nvidia/some-model:free", "provider": "openrouter-x",
        "created_at": "2026-12-24T07:07:46Z",
    }
    assert data["fallback_streak"] == 0


def test_without_a_seed_nothing_is_claimed():
    data = build_site.normalise(old_export(), {})
    assert data["last_ai_digest"] is None
    assert data["fallback_streak"] is None


def test_new_shape_passes_through_and_is_stable(tmp_path):
    db = tmp_path / "lk.db"
    seeded(db)
    exported = export_stats.export(str(db))
    data = build_site.normalise(dict(exported, surprise="x"), SEED)
    assert data == exported
    assert build_site.normalise(data, {}) == data


@pytest.mark.parametrize(
    "raw",
    [[], {}, {"totals": {}}, {"totals": {"events": 0}}, {"totals": {"events": "9"}},
     dict(old_export(), top_ips="x"), dict(old_export(), by_kind=[{"kind": "x"}])],
)
def test_unusable_input_is_refused(raw):
    with pytest.raises(ValueError):
        build_site.normalise(raw, SEED)


def test_the_sensor_address_is_redacted_everywhere():
    raw = old_export()
    raw["top_commands"][0]["cmd"] = "ping sensor.example.net"
    raw["latest_digest"]["text"] = raw["latest_digest"]["text"].replace("line 1", "SENSOR.example.net")
    data = build_site.normalise(raw, SEED, secret="sensor.example.net")
    assert "sensor.example.net" not in json.dumps(data).lower()
    assert "[sensor]" in data["top_commands"][0]["cmd"]


def test_build_writes_a_complete_site(tmp_path, monkeypatch, capsys):
    pytest.importorskip("matplotlib")
    source, seed, out = tmp_path / "raw.json", tmp_path / "seed.json", tmp_path / "_site"
    source.write_text(json.dumps(old_export()), encoding="utf-8")
    seed.write_text(json.dumps(SEED), encoding="utf-8")
    monkeypatch.setenv("SENSOR_HOST", "198.51.100.7")
    args = ["--input", str(source), "--seed", str(seed), "--out", str(out)]
    assert build_site.main(args) == 0
    assert (out / "index.html").read_bytes() == (ROOT / "docs" / "index.html").read_bytes()
    names = {p.name for p in (out / "findings").iterdir()}
    assert names == {
        "stats.json", "chart_kinds.png", "chart_ips.png", "chart_countries.png",
        "chart_creds.png", "chart_commands.png",
    }
    assert "198.51.100.7" not in (out / "findings" / "stats.json").read_text(encoding="utf-8")
    assert "198.51.100.7" not in capsys.readouterr().out


def test_build_refuses_garbage_without_touching_the_output(tmp_path):
    source = tmp_path / "raw.json"
    source.write_text("ssh: connect timed out", encoding="utf-8")
    out = tmp_path / "_site"
    assert build_site.main(["--input", str(source), "--out", str(out)]) == 1
    assert not out.exists()


def test_the_committed_seed_knows_the_last_real_briefing():
    seed = json.loads((ROOT / "docs" / "findings" / "stats.json").read_text(encoding="utf-8"))
    assert "by_hour" not in seed
    assert (seed["last_ai_digest"]["day"], seed["fallback_streak"]) == ("2026-10-16", 68)
    assert "failed validation" not in json.dumps(seed)
    assert build_site.normalise(seed, {}) == seed


def test_an_old_export_after_the_seed_admits_the_gap():
    # A sensor on old code only sends its latest digest. A model may have answered in between.
    data = build_site.normalise(old_export(day="2026-12-28"), SEED)
    assert data["ai_history_complete"] is False
    assert data["fallback_streak"] is None
    next_day = build_site.normalise(old_export(day="2026-12-24"), SEED)
    assert next_day["ai_history_complete"] is True
    assert next_day["fallback_streak"] == 69


def test_a_leaked_answer_is_not_an_ai_briefing():
    leak = AI_TEXT.replace("line 1", "We need to output exactly five lines, plain text.")
    data = build_site.normalise(old_export(text=leak), SEED)
    assert data["latest_digest"]["status"] == "rejected"
    assert data["last_ai_digest"]["day"] == "2026-10-16"
