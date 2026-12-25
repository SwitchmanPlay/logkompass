"""The repository is public: the sensor's address and port must not come back."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

from logkompass.config import Config

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / ".github" / "workflows" / "refresh-dashboard.yml").read_text(encoding="utf-8")


def test_the_workflow_takes_the_sensor_from_secrets_only():
    for name in ("SENSOR_HOST", "SENSOR_PORT", "SENSOR_USER", "SENSOR_SSH_KEY"):
        values = re.findall(rf"^\s*{name}:\s*(.+)$", WORKFLOW, re.M)
        assert values and set(values) == {f"${{{{ secrets.{name} }}}}"}
    assert not re.search(r"\d{1,3}(\.\d{1,3}){3}", WORKFLOW)


def test_the_workflow_cannot_commit():
    assert "contents: write" not in WORKFLOW
    assert "git push" not in WORKFLOW and "git commit" not in WORKFLOW


def test_the_example_config_loads_and_skips_what_is_gone():
    data = tomllib.loads((ROOT / "config.example.toml").read_text(encoding="utf-8"))
    env = {"OPENROUTER_API_KEY": "k", "LOGKOMPASS_TG_TOKEN": "t", "LOGKOMPASS_TG_CHAT": "1"}
    cfg = Config.from_dict(data, env=env)
    assert [p.model for p in cfg.providers] == [
        "qwen3-27b",
        "google/gemma-4-31b-it:free",
        "google/gemma-4-26b-a4b-it:free",
        "nvidia/nemotron-3-ultra-550b-a55b:free",
        "openrouter/free",
    ]
    nemotron = cfg.providers[3]
    assert nemotron.extra_body == {"reasoning": {"enabled": False}}
    assert min(p.max_tokens for p in cfg.providers[1:]) > 700


def test_the_design_docs_name_no_server():
    spec = ROOT / "docs" / "superpowers" / "specs" / "2026-09-27-cowrie-honeypot-phase1-design.md"
    addresses = set(re.findall(r"\d{1,3}(?:\.\d{1,3}){3}", spec.read_text(encoding="utf-8")))
    assert addresses <= {"0.0.0.0"}
