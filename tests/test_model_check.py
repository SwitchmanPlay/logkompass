"""Free models disappear. Both the tool and the probe have to notice."""

from __future__ import annotations

import importlib
import sys
import tomllib
from pathlib import Path

import pytest
from helpers import make_event, memory_store, minutes

from logkompass.aggregate import build_aggregate
from logkompass.config import Config, Provider
from logkompass.digest import render_template, validate
from logkompass.probe import check_model_ids

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
model_check = importlib.import_module("model_check")

FREE = {"prompt": "0", "completion": "0"}
LISTING = [
    {"id": "good/one:free", "pricing": FREE, "architecture": {"output_modalities": ["text"]},
     "reasoning": {"mandatory": False, "default_enabled": True}},
    {"id": "thinks/always:free", "pricing": FREE, "architecture": {"output_modalities": ["text"]},
     "reasoning": {"mandatory": True}},
    {"id": "paints/only:free", "pricing": FREE, "architecture": {"output_modalities": ["image", "text"]}},
    {"id": "costs/money", "pricing": {"prompt": "0.1", "completion": "0"}},
    {"id": "openrouter/auto", "pricing": {"prompt": "-1", "completion": "-1"}},
]


def config(*models, base_url="https://openrouter.ai/api/v1"):
    return Config(providers=[Provider(name=m, base_url=base_url, model=m) for m in models])


def test_probe_names_models_that_are_gone():
    check = check_model_ids(config("good/one:free", "gone/two:free"), fetch=lambda: LISTING)
    assert not check.ok
    assert "gone/two:free" in check.detail and "good/one:free" not in check.detail
    assert check_model_ids(config("good/one:free"), fetch=lambda: LISTING).ok


def test_routing_suffixes_are_not_missing_models():
    assert check_model_ids(config("costs/money:nitro"), fetch=lambda: LISTING).ok


def test_probe_ignores_other_servers_and_network_errors():
    def offline():
        raise OSError("no route")

    local = config("qwen", base_url="http://127.0.0.1:8081/v1")
    assert check_model_ids(local, fetch=offline).ok
    check = check_model_ids(config("good/one:free"), fetch=offline)
    assert check.ok and "not checked" in check.detail


def test_only_free_text_models_are_listed():
    assert [m["id"] for m in model_check.free_text_models(LISTING)] == [
        "good/one:free", "thinks/always:free",
    ]


def keys(value):
    if isinstance(value, dict):
        return {key: keys(item) for key, item in value.items()}
    if isinstance(value, list):
        return keys(value[0]) if value else None
    return None


def test_the_sample_has_the_shape_the_models_really_get():
    store = memory_store()
    events = minutes("2026-09-20T10:00:00Z", 30, step=0)
    events.append(make_event(ts="2026-09-20T10:01:00Z", kind="accepted_password"))
    store.insert_events(events, geo=lambda ip: ("NL", 1, "X"))
    from logkompass.config import RuleSettings
    from logkompass.enrich.history import StoreHistory
    from logkompass.rules import evaluate_day

    store.replace_findings(
        "2026-09-20", evaluate_day(store, "2026-09-20", RuleSettings(), StoreHistory(store))
    )
    real, sample = build_aggregate(store, "2026-09-20"), model_check.SAMPLE
    assert set(sample) == set(real)
    for part in ("totals", "top_ips", "top_users", "comparison", "privacy", "findings"):
        assert keys(sample[part]) == keys(real[part]), part
    assert set(sample["findings_summary"]) == set(real["findings_summary"])
    assert validate(sample, render_template(sample)) == (True, "ok")


def test_the_block_is_valid_config():
    blocks = "\n".join(model_check.toml_block(m) for m in LISTING[:2])
    cfg = Config.from_dict(tomllib.loads(blocks), env={"OPENROUTER_API_KEY": "k"})
    first, second = cfg.providers
    assert first.model == "good/one:free"
    assert first.extra_body == {"reasoning": {"enabled": False}}
    # Switching reasoning off is an HTTP 400 here, so it needs room to think instead.
    assert second.extra_body == {}
    assert second.max_tokens > first.max_tokens


def test_list_needs_no_key_and_shows_what_is_gone(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    monkeypatch.setattr(model_check, "fetch_openrouter_models", lambda: LISTING)
    path = tmp_path / "config.toml"
    path.write_text(
        '[[llm.providers]]\nname = "x"\nbase_url = "https://openrouter.ai/api/v1"\n'
        'model = "gone/two:free"\napi_key = "env:OPENROUTER_API_KEY"\n'
        '[notify]\ntelegram_token = "env:NOT_SET_HERE"\n'
    )
    model_check.main(["--list", "--config", str(path)])
    out = capsys.readouterr().out
    assert "good/one:free" in out
    assert "gone/two:free" in out.split("gone from OpenRouter")[1]
    with pytest.raises(SystemExit):
        model_check.main([])
