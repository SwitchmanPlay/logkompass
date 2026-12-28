"""A honeypot's visitors choose how long its log lines are. That must not stop the collector."""

import json
import tracemalloc

import pytest

from logkompass.collect import collect_once, cowrie, tail
from logkompass.config import Config
from logkompass.store import Store


def command(text, second=0):
    return json.dumps(
        {
            "eventid": "cowrie.command.input",
            "input": text,
            "sensor": "pot",
            "timestamp": f"2026-12-27T10:00:{second:02d}.000000Z",
            "src_ip": "203.0.113.7",
        }
    )


@pytest.fixture
def setup(tmp_path):
    cfg = Config()
    cfg.collect.source = "cowrie"
    cfg.collect.cowrie_json_path = str(tmp_path / "cowrie.json")
    return Store.open(tmp_path / "db.sqlite"), cfg, tmp_path / "cowrie.json"


def commands(store):
    return [r["command"] for r in store.conn.execute("SELECT command FROM events ORDER BY ts")]


def test_a_long_command_is_stored_shortened(setup):
    store, cfg, log = setup
    log.write_text(command("x" * 100_000) + "\n", encoding="utf-8")
    assert collect_once(store, cfg)["inserted"] == 1
    row = store.conn.execute("SELECT command, raw FROM events").fetchone()
    assert row["command"] == "x" * cowrie.MAX_FIELD_CHARS
    assert len(row["raw"]) == cowrie.MAX_RAW_CHARS


def test_an_oversized_line_is_passed_and_counted(setup, capsys):
    store, cfg, log = setup
    lines = [command("before", 1), command("x" * 3 * tail.MAX_LINE_BYTES, 2), command("after", 3)]
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    result = collect_once(store, cfg)
    assert (result["inserted"], result["cut"]) == (2, 1)
    assert result["offset"] == log.stat().st_size
    assert commands(store) == ["before", "after"]
    assert "too long" in capsys.readouterr().err
    assert collect_once(store, cfg)["lines"] == 0


def test_a_half_written_long_line_waits(setup, monkeypatch):
    monkeypatch.setattr(tail, "MAX_LINE_BYTES", 100)
    store, cfg, log = setup
    log.write_text("x" * 500, encoding="utf-8")
    assert collect_once(store, cfg)["offset"] == 0
    with log.open("a", encoding="utf-8") as handle:
        handle.write("\n")
    result = collect_once(store, cfg)
    assert (result["offset"], result["cut"]) == (log.stat().st_size, 1)


def test_one_run_reads_several_batches(setup, monkeypatch):
    monkeypatch.setattr(tail, "MAX_BATCH_BYTES", 1000)
    store, cfg, log = setup
    log.write_text("".join(command(f"c{i}", i) + "\n" for i in range(40)), encoding="utf-8")
    assert collect_once(store, cfg)["inserted"] == 40
    assert commands(store) == [f"c{i}" for i in range(40)]


def test_batches_survive_rotation(setup, monkeypatch):
    monkeypatch.setattr(tail, "MAX_BATCH_BYTES", 1000)
    store, cfg, log = setup
    log.write_text(command("first", 0) + "\n", encoding="utf-8")
    collect_once(store, cfg)
    with log.open("a", encoding="utf-8") as handle:
        handle.writelines(command(f"c{i}", i) + "\n" for i in range(1, 30))
    log.rename(log.with_name("cowrie.json.1"))
    log.write_text(command("new", 30) + "\n", encoding="utf-8")
    result = collect_once(store, cfg)
    assert (result["inserted"], result["lost_tail"]) == (30, False)


def test_the_line_cap_covers_the_whole_run(setup, monkeypatch):
    monkeypatch.setattr(tail, "MAX_BATCH_BYTES", 1000)
    store, cfg, log = setup
    cfg.collect.max_lines_per_run = 15
    log.write_text("".join(command(f"c{i}", i) + "\n" for i in range(40)), encoding="utf-8")
    assert [collect_once(store, cfg)["inserted"] for _ in range(4)] == [15, 15, 10, 0]


def test_memory_stays_flat_in_a_flood(setup):
    store, cfg, log = setup
    with log.open("w", encoding="utf-8") as handle:
        for i in range(60):
            handle.write(command(f"{i}" + "x" * 900_000, i) + "\n")
    tracemalloc.start()
    try:
        assert collect_once(store, cfg)["inserted"] == 60
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 60 * 1024 * 1024
