"""Addresses older than twelve months are masked, and nothing else changes."""

from __future__ import annotations

import json
import os
from dataclasses import replace
from datetime import UTC, datetime

import pytest
from helpers import make_event
from test_pc_backup import B, dump
from test_pc_backup import setup as setup  # noqa: PLC0414 - the fixture

from logkompass import masking as M
from logkompass import store as store_module
from logkompass.models import Finding
from logkompass.store import Store

NOW = datetime(2027, 12, 26, 12, tzinfo=UTC)  # everything before 26 Dec 2026 is too old
IPS = ("198.51.100.7", "198.51.100.8", "203.0.113.9")


@pytest.fixture(autouse=True)
def now(monkeypatch):
    monkeypatch.setattr(store_module, "now_utc", lambda: NOW)


def fill(store):
    events = [
        make_event(ts=f"2026-12-{day}T10:0{n}:00Z", ip=ip, raw=f'{day} {n} "src_ip": "{ip}" v1.2')
        for day in (24, 25, 26)
        for n, ip in enumerate(IPS)
    ]
    events[0] = replace(events[0], command="wget http://192.0.2.55/x.sh; uname -a")
    store.insert_events(events, geo=lambda ip: ("NL", 1, "Org"))
    store.insert_findings(
        [Finding("R01_burst", "medium", f"2026-12-{d}T10:00:00Z", "a", "b", ip=ip, count=20) for d in (24, 26) for ip in IPS]
    )


def rows(store, table):
    return [dict(r) for r in store.conn.execute(f"SELECT * FROM {table} ORDER BY 1")]


def test_only_old_addresses_change_and_no_event_is_lost():
    with Store.open(":memory:") as store:
        fill(store)
        before = rows(store, "events")
        assert store.mask_old_ips() == {"cutoff": "2026-12-26", "days": 2, "events": 6}
        after = rows(store, "events")
        assert len(after) == len(before) == 9
        for old, new in zip(before, after, strict=True):
            if old["ts"] >= "2026-12-26":
                assert new == old
                continue
            assert new["ip"] in ("198.51.100.x", "203.0.113.x") and old["ip"] not in json.dumps(new)
            assert new["raw_hash"] != old["raw_hash"]
            same = set(old) - {"ip", "raw", "raw_hash", "command"}
            assert {k: old[k] for k in same} == {k: new[k] for k in same}
        assert after[0]["command"] == "wget http://192.0.2.x/x.sh; uname -a"
        assert after[0]["raw"].endswith("v1.2")
        assert len(rows(store, "findings")) == 6
        assert store.mask_old_ips()["events"] == 0  # a second run has nothing to do
        assert rows(store, "events") == after


def test_counts_move_to_the_masked_address():
    with Store.open(":memory:") as store:
        fill(store)
        store.mask_old_ips()
        totals = {a["ip"]: (a["total_events"], a["country"]) for a in rows(store, "actors")}
        assert totals == {
            "198.51.100.x": (4, "NL"), "203.0.113.x": (2, "NL"), **dict.fromkeys(IPS, (1, "NL")),
        }


def test_the_copy_is_masked_the_same_way_and_keeps_every_event(setup):
    cfg, db, tmp = setup
    with Store.open(db) as store:
        fill(store)
    B.run(cfg, datetime(2026, 12, 29, tzinfo=UTC))
    with Store.open(db) as store:
        store.mask_old_ips()
    result = B.run(cfg, NOW)
    assert result["new_days"] == 0 and result["events"] == 21
    B.restore(cfg, tmp / "back.db")
    assert dump(tmp / "back.db")["events"] == dump(db)["events"]
    for name in B.load_manifest(B.Path(cfg["target"])):
        if name < "events-2026-12-26":
            assert b"198.51.100.7" not in B.gzip.decompress(B.decrypt(cfg, B.Path(cfg["target"]) / name))
    assert B.run(cfg, NOW)["new_days"] == 0
    assert B.verify(cfg)["files_ok"] == 6


def test_old_table_copies_are_masked_too(setup):
    cfg, db, _ = setup
    with Store.open(db) as store:
        fill(store)
    B.run(cfg, datetime(2026, 12, 29, tzinfo=UTC))
    B.run(cfg, datetime(2028, 1, 10, tzinfo=UTC))
    old = B.Path(cfg["target"]) / "tables-2026-12-29.jsonl.gz.gpg"
    assert b"198.51.100.7" not in B.gzip.decompress(B.decrypt(cfg, old))


def test_only_old_finished_log_files_are_rewritten(tmp_path):
    line = '{"src_ip":"198.51.100.7","message":"SSH-2.0-Go 1.2.3"}\n'
    for name in ("cowrie.json.2026-12-25", "cowrie.json.2026-12-26", "cowrie.json", "other.txt"):
        (tmp_path / name).write_bytes(line.encode() + b"\xff\n")
    os.utime(tmp_path / "cowrie.json.2026-12-25", (1, 1))
    assert M.mask_logs(tmp_path, NOW) == 1
    assert M.mask_logs(tmp_path, NOW) == 0
    old = tmp_path / "cowrie.json.2026-12-25"
    assert old.read_bytes() == line.replace("100.7", "100.x").encode() + b"\xff\n"
    assert old.stat().st_mtime == 1
    assert (tmp_path / "cowrie.json.2026-12-26").read_bytes().startswith(line.encode())
    assert len(list(tmp_path.iterdir())) == 4
