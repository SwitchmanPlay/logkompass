"""No line may get lost: not to the per-run cap, a half-written line or a rotation."""

from __future__ import annotations

import json
import os

import pytest
from helpers import memory_store

from logkompass.collect import collect_once
from logkompass.collect.tail import read_new_lines
from logkompass.config import Config


def write(path, *lines, mode="wb", end="\n"):
    with open(path, mode) as handle:
        handle.write("".join(line + end for line in lines).encode())


def stamp(path, seconds):
    os.utime(path, (1_700_000_000 + seconds, 1_700_000_000 + seconds))


class Reader:
    """Drives read_new_lines the way collect_once does, keeping its state."""

    def __init__(self, path, cap=50):
        self.path, self.cap = path, cap
        self.offset, self.inode, self.last = 0, None, None

    def run(self):
        self.last = read_new_lines(str(self.path), self.offset, self.inode, self.cap)
        self.offset, self.inode = self.last.offset, self.last.inode
        return [line.strip() for line in self.last.lines]

    def drain(self):
        out = []
        while chunk := self.run():
            assert len(chunk) <= self.cap
            out += chunk
        return out


def test_the_cap_leaves_the_rest_for_the_next_run(tmp_path):
    log = tmp_path / "x.json"
    lines = [f"line {i}" for i in range(120)]
    write(log, *lines)
    reader = Reader(log)
    assert [len(reader.run()) for _ in range(4)] == [50, 50, 20, 0]
    assert Reader(log).drain() == lines


def test_offsets_are_bytes_even_with_broken_encoding(tmp_path):
    log = tmp_path / "x.json"
    log.write_bytes("пароль\n".encode() + b"\xff\xfe bad\n" + b"last\n")
    reader = Reader(log, cap=1)
    assert reader.drain() == ["пароль", "\ufffd\ufffd bad", "last"]
    assert reader.offset == log.stat().st_size


def test_a_half_written_line_waits_until_it_is_complete(tmp_path):
    log = tmp_path / "x.json"
    log.write_bytes(b'one\n{"half":')
    reader = Reader(log)
    assert reader.run() == ["one"]
    assert reader.offset == 4
    write(log, " 1}", mode="ab")
    assert reader.run() == ['{"half": 1}']


def test_rotation_finishes_the_old_file_first(tmp_path):
    log = tmp_path / "cowrie.json"
    write(log, "a", "b")
    reader = Reader(log)
    reader.run()
    write(log, "c", mode="ab")
    write(log, "d without newline", mode="ab", end="")
    os.rename(log, tmp_path / "cowrie.json.2026-12-01")
    write(log, "e")
    assert reader.run() == ["c", "d without newline", "e"]
    assert reader.last.rotated is True
    assert reader.last.lost_tail is False
    assert reader.run() == []
    assert reader.last.rotated is False


@pytest.mark.parametrize("cap", [1, 2, 3, 50])
def test_several_rotations_are_read_in_order_within_the_budget(tmp_path, cap):
    log = tmp_path / "cowrie.json"
    write(log, "a1", "a2")
    reader = Reader(log, cap=cap)
    first = reader.run()
    # Older than the file we were reading: already collected long ago.
    write(tmp_path / "cowrie.json.2026-11-30", "ancient")
    stamp(tmp_path / "cowrie.json.2026-11-30", 0)
    for number, day in enumerate(("2026-12-01", "2026-12-02", "2026-12-03"), start=1):
        rotated = tmp_path / f"cowrie.json.{day}"
        os.rename(log, rotated)
        stamp(rotated, number * 100)
        write(log, f"n{number}-1", f"n{number}-2")
    (tmp_path / "cowrie.json.2026-12-02.gz").write_bytes(b"\x1f\x8b garbage\n")
    expected = ["a1", "a2", "n1-1", "n1-2", "n2-1", "n2-2", "n3-1", "n3-2"]
    assert first + reader.drain() == expected


def test_an_unfindable_old_file_is_reported(tmp_path):
    log = tmp_path / "x.log"
    write(log, "a")
    reader = Reader(log)
    reader.run()
    os.rename(log, tmp_path / "moved-away")
    write(log, "b")
    assert reader.run() == ["b"]
    assert reader.last.rotated is True
    assert reader.last.lost_tail is True


def test_a_truncated_file_is_read_from_the_start(tmp_path):
    log = tmp_path / "x.log"
    write(log, "a", "b", "c")
    reader = Reader(log)
    reader.run()
    write(log, "d")  # copytruncate keeps the inode
    assert reader.run() == ["d"]
    assert reader.last.rotated is True


def cowrie_line(i):
    return json.dumps(
        {"eventid": "cowrie.login.failed", "src_ip": "198.51.100.7", "username": "u",
         "password": f"p{i}", "timestamp": f"2026-12-01T00:{i // 60:02d}:{i % 60:02d}.0Z"}
    )


@pytest.mark.parametrize("source", ["cowrie", "authlog"])
def test_collect_reads_everything_across_cap_and_rotation(tmp_path, source):
    log = tmp_path / "source.log"
    if source == "cowrie":
        lines = [cowrie_line(i) for i in range(120)]
    else:
        lines = [
            f"2026-12-01T00:{i // 60:02d}:{i % 60:02d}Z h sshd[1]: Failed password for root"
            f" from 198.51.100.7 port {1000 + i} ssh2" for i in range(120)
        ]
    key = "cowrie_json_path" if source == "cowrie" else "authlog_path"
    cfg = Config.from_dict(
        {"collect": {"source": source, key: str(log), "max_lines_per_run": 50}}, env={}
    )
    store = memory_store()
    write(log, *lines[:80])
    assert collect_once(store, cfg)["inserted"] == 50
    os.rename(log, tmp_path / "source.log.1")
    write(log, *lines[80:])
    results = [collect_once(store, cfg) for _ in range(3)]
    assert [r["inserted"] for r in results] == [50, 20, 0]
    assert not any(r["lost_tail"] for r in results)
    assert store.stats()["events"] == 120


def test_valid_json_that_is_no_object_is_skipped():
    from logkompass.collect.cowrie import events_from_cowrie_lines
    from logkompass.collect.journald import events_from_json

    assert events_from_cowrie_lines(["[]", "5"]).skipped == 2
    assert events_from_json("[]\n5\n").skipped == 2


def test_an_unreadable_log_directory_does_not_stop_collection(tmp_path, monkeypatch):
    log = tmp_path / "x.log"
    write(log, "a")
    reader = Reader(log)
    reader.run()
    os.rename(log, tmp_path / "x.log.1")
    write(log, "b")

    def denied(_path):
        raise PermissionError("no listing for this user")

    monkeypatch.setattr(os, "listdir", denied)
    assert reader.run() == ["b"]
    assert reader.last.lost_tail is True


def test_an_unreadable_rotated_file_is_skipped_and_reported(tmp_path, monkeypatch):
    import builtins

    log = tmp_path / "x.log"
    write(log, "a")
    reader = Reader(log)
    reader.run()
    os.rename(log, tmp_path / "x.log.1")
    write(log, "b")
    real_open = builtins.open

    def guarded(name, *args, **kwargs):
        if str(name).endswith(".1"):
            raise PermissionError("rotated files belong to root")
        return real_open(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", guarded)
    assert reader.run() == ["b"]
    assert reader.last.lost_tail is True
    assert reader.run() == []


@pytest.mark.parametrize("cap", [1, 50])
def test_copytruncate_finishes_the_copy_first(tmp_path, cap):
    log = tmp_path / "x.log"
    write(log, "first", "second")
    reader = Reader(log, cap=50)
    reader.run()
    reader.cap = cap
    write(log, "late 1", "late 2", mode="ab")
    (tmp_path / "x.log.1").write_bytes(log.read_bytes())
    write(log, "new")  # truncated in place, same inode
    assert reader.drain() == ["late 1", "late 2", "new"]


def test_truncation_without_a_copy_is_reported(tmp_path):
    log = tmp_path / "x.log"
    write(log, "a", "b", "c")
    reader = Reader(log)
    reader.run()
    write(log, "d")
    assert reader.run() == ["d"]
    assert reader.last.lost_tail is True


def test_a_poisoned_cowrie_line_cannot_block_collection(tmp_path):
    log = tmp_path / "cowrie.json"
    odd = {"eventid": "cowrie.login.failed", "src_ip": "198.51.100.7",
           "timestamp": "2026-12-01T00:00:00Z"}
    write(
        log,
        json.dumps({**odd, "username": "a", "password": "\ud800"}),
        json.dumps({**odd, "username": ["x"], "password": {"y": 1}}),
        json.dumps({**odd, "username": "fine", "password": "p", "src_ip": ["1"]}),
    )
    cfg = Config.from_dict({"collect": {"source": "cowrie", "cowrie_json_path": str(log)}}, env={})
    store = memory_store()
    collect_once(store, cfg)
    assert collect_once(store, cfg)["lines"] == 0
    assert store.stats()["events"] == 2  # the third has no usable address
