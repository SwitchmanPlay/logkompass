"""Runs the dashboard script against a tiny fake DOM and reads what a visitor would see."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

PAGE = Path(__file__).resolve().parents[1] / "docs" / "index.html"
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node is not installed")

FAKE_DOM = """
class El {
  constructor(tag){ this.tag = tag; this.children = []; this.own = ''; this.style = {}; this.className = ''; }
  set textContent(t){ this.own = String(t); this.children = []; }
  get textContent(){ return this.own + this.children.map(c => c.textContent ?? String(c)).join(' '); }
  set innerHTML(t){ if (t !== '') throw new Error('innerHTML used with data'); this.textContent = ''; }
  append(...c){ this.children.push(...c); }
  replaceChildren(...c){ this.own = ''; this.children = c; }
  getContext(){ return {}; }
}
const ids = {};
globalThis.window = {};
globalThis.document = {
  createElement: t => new El(t),
  getElementById: id => ids[id] ??= new El(id),
};
const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const RealDate = Date;
globalThis.Date = class extends RealDate {
  constructor(...a){ super(...(a.length ? a : [input.now])); }
  static now(){ return new RealDate(input.now).getTime(); }
};
globalThis.fetch = async () => ({ ok: true, json: async () => input.data });
setTimeout(() => console.log(JSON.stringify(
  Object.fromEntries(Object.entries(ids).map(([k, v]) => [k, v.textContent]))
)), 50);
"""


def show(data, now="2026-12-25T12:00:00Z"):
    script = re.findall(r"<script>(.*?)</script>", PAGE.read_text(encoding="utf-8"), re.S)[-1]
    done = subprocess.run(
        [NODE, "-e", FAKE_DOM + script], input=json.dumps({"data": data, "now": now}),
        capture_output=True, text=True, encoding="utf-8", timeout=30, check=True,
    )
    return json.loads(done.stdout)


def snapshot(status="template", reason="not recorded", streak=68, **digest):
    return {
        "exported_at": "2026-12-25T04:00:00Z",
        "period": {"from": "2026-09-27T19:00:00Z", "to": "2026-12-25T04:00:00Z"},
        "totals": {"events": 1000, "distinct_ips": 7, "events_all_time": 1500},
        "by_kind": [{"kind": "cowrie_command", "n": 5}],
        "latest_digest": {
            "day": "2026-12-23", "created_at": "2026-12-24T07:07:46Z", "status": status,
            "reason": reason, "lines": ["<b>one</b>", "two"], "text": "raw", **digest,
        },
        "last_ai_digest": {
            "day": "2026-10-16", "model": "nvidia/some-model:free", "provider": "openrouter-x",
        },
        "fallback_streak": streak,
        "ai_history_complete": True,
    }


@needs_node
def test_a_template_day_is_not_called_ai():
    page = show(snapshot())
    assert "Latest briefing" in page["app"] and "Latest AI briefing" not in page["app"]
    assert "Fixed template, no AI" in page["app"]
    assert "reason not recorded" in page["app"]
    assert "No AI briefing for 68 days" in page["app"]
    assert "2026-10-16" in page["app"] and "some-model" in page["app"]
    assert "<b>one</b>" in page["app"]
    assert "2026-09-27 to 2026-12-25" in page["app"]
    assert "1,500" in page["app"]


@needs_node
def test_new_reasons_are_shown():
    page = show(snapshot("rejected", "3 models failed to answer, 1 answer rejected", streak=1))
    assert "3 models failed to answer, 1 answer rejected" in page["app"]
    assert "No AI briefing for" not in page["app"]


@needs_node
def test_an_ai_day_names_model_and_provider():
    page = show(snapshot("ai", None, 0, model="google/gemma", provider="openrouter-gemma"))
    assert "AI (google/gemma via openrouter-gemma)" in page["app"]
    assert "Fixed template" not in page["app"]


@needs_node
def test_live_only_while_the_snapshot_is_fresh():
    assert show(snapshot())["badge-text"] == "LIVE SENSOR"
    assert show(snapshot(), now="2026-12-26T04:00:01Z")["badge-text"] == "SNAPSHOT 2026-12-25"


@needs_node
@pytest.mark.parametrize("footer,expected", [
    ("model: none, deterministic template, 2026-12-24T07:07:46Z", "Fixed template, no AI"),
    ("model: a/b:free via openrouter-b, 3.1 s", "AI (a/b:free via openrouter-b)"),
])
def test_the_old_json_shape_still_works(footer, expected):
    old = {
        "totals": {"events": 10, "distinct_ips": 1},
        "by_hour": [{"hour": "2026-12-24T03", "n": 1}, {"hour": "2026-12-24T09", "n": 1}],
        "latest_digest": {
            "day": "2026-12-23", "created_at": "2026-12-24T07:07:46Z",
            "text": f"LogKompass h, 2026-12-23\n\nfirst line\nsecond line\n\n{footer}",
        },
    }
    page = show(old)
    assert expected in page["app"]
    assert "first line" in page["app"] and "deterministic" not in page["app"]
    assert page["badge-text"] == "SNAPSHOT 2026-12-24"


def test_the_page_makes_no_claim_before_the_data_is_loaded():
    static = re.sub(r"<script>.*?</script>", "", PAGE.read_text(encoding="utf-8"), flags=re.S)
    assert "LIVE SENSOR" not in static
    assert "innerHTML" not in PAGE.read_text(encoding="utf-8")


@needs_node
def test_a_dead_collector_is_not_live_even_if_the_export_is_new():
    data = snapshot()
    data["period"]["to"] = "2026-12-18T04:00:00Z"
    assert show(data)["badge-text"] == "SNAPSHOT 2026-12-18"


@needs_node
def test_a_gap_in_the_history_is_not_called_the_last_briefing():
    data = dict(snapshot(streak=None), ai_history_complete=False)
    page = show(data)
    assert "last known AI briefing" in page["app"]
    assert "No AI briefing for" not in page["app"]
