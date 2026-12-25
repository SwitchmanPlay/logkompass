"""journalctl -n returns the newest lines, so a backlog used to lose its oldest ones."""

from __future__ import annotations

import json
import sys

import pytest
from helpers import memory_store

from logkompass.collect import collect_once
from logkompass.collect.journald import (
    build_command,
    default_runner,
    events_from_json,
    read_journal,
)
from logkompass.config import Config


def entry(i, **extra):
    record = {
        "__CURSOR": f"c{i}",
        "__REALTIME_TIMESTAMP": str(1_790_000_000_000_000 + i * 1_000_000),
        "MESSAGE": f"Failed password for root from 198.51.100.7 port {1000 + i} ssh2",
    }
    record.update(extra)
    return json.dumps(record)


def test_the_command_does_not_limit_the_output():
    assert "-n" not in build_command("ssh", "c1")


def test_a_backlog_is_collected_oldest_first():
    journal = [entry(i) for i in range(120)]

    def runner(cmd):
        start = int(cmd[-1][1:]) + 1 if "--after-cursor" in cmd else 0
        return iter(journal[start:])

    store = memory_store()
    cfg = Config.from_dict({"collect": {"max_lines_per_run": 50}}, env={})
    assert [collect_once(store, cfg, runner=runner)["inserted"] for _ in range(4)] == [50, 50, 20, 0]


def test_the_cursor_moves_past_skipped_records():
    batch = events_from_json("\n".join([entry(1), entry(2, MESSAGE=None)]))
    assert (len(batch.events), batch.skipped, batch.cursor) == (1, 1, "c2")


def test_the_stream_is_cut_off_and_the_process_stopped():
    # Endless output: only a reader that stops early can return at all.
    endless = "import itertools\nfor i in itertools.count(): print('{\"MESSAGE\": 1}', flush=True)"
    batch = read_journal(max_lines=5, runner=lambda cmd: default_runner([sys.executable, "-c", endless]))
    assert batch.skipped == 5


def test_a_failing_journalctl_is_an_error():
    script = "import sys; print('no such unit', file=sys.stderr); sys.exit(3)"
    with pytest.raises(RuntimeError, match="no such unit"):
        list(default_runner([sys.executable, "-c", script]))
