"""Chart labels are attacker input: passwords with $, control characters, long lines."""

from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path

import pytest

pytest.importorskip("matplotlib")
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
make_charts = importlib.import_module("make_charts")


@pytest.mark.parametrize(
    "label", ["root/pa$$w0rd", "echo $SHELL; echo $PATH", "a $\\foo$ b", "root/$^$", "", "\ud800"]
)
def test_attacker_labels_do_not_crash_the_job(tmp_path, label):
    make_charts._hbar([label], [3], "t", tmp_path / "t.png")
    assert (tmp_path / "t.png").stat().st_size > 0


def test_labels_are_cleaned_and_capped():
    assert make_charts.clean_label("a\nb\x1b[0m\u202ec") == "a b [0m c"
    assert len(make_charts.clean_label("x" * 500)) <= make_charts.MAX_LABEL


def test_labels_that_look_the_same_keep_their_own_bar(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(make_charts.plt, "close", seen.append)
    make_charts._hbar(["x" * 100 + "1", "x" * 100 + "2"], [3, 2], "t", tmp_path / "t.png")
    bars = seen[0].axes[0].patches
    assert len({bar.get_y() for bar in bars}) == 2


def test_paths_are_options_and_input_is_utf8(tmp_path):
    stats = tmp_path / "in.json"
    data = {
        "totals": {"events": 1, "distinct_ips": 1},
        "by_kind": [{"kind": "cowrie_connect", "n": 1}],
        "top_ips": [], "top_credentials": [{"cred": "ж/ж", "n": 1}], "top_commands": [],
    }
    stats.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    make_charts.main(["--stats", str(stats), "--out-dir", str(tmp_path / "out")])
    assert {p.name for p in (tmp_path / "out").iterdir()} == {"chart_kinds.png", "chart_creds.png"}
