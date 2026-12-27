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
        "nvidia/nemotron-3.5-super-vl:free",
        "nvidia/nemotron-3.5-lightning:free",
        "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning:free",
        "openrouter/free",
        "google/gemma-4-31b-it:free",
        "google/gemma-4-26b-a4b-it:free",
    ]
    assert all(p.extra_body == {"reasoning": {"enabled": False}} for p in cfg.providers[1:4])
    assert min(p.max_tokens for p in cfg.providers[1:]) > 700


def test_the_design_docs_name_no_server():
    spec = ROOT / "docs" / "superpowers" / "specs" / "2026-09-27-cowrie-honeypot-phase1-design.md"
    addresses = set(re.findall(r"\d{1,3}(?:\.\d{1,3}){3}", spec.read_text(encoding="utf-8")))
    assert addresses <= {"0.0.0.0"}


def test_the_collector_unit_can_read_cowries_log_under_home():
    from logkompass.config import Collect

    assert Collect().cowrie_json_path.startswith("/home/")
    unit = (Path(__file__).resolve().parents[1] / "systemd" / "logkompass-collect.service").read_text()
    assert "ProtectHome=read-only" in unit  # "true" would hide /home and stop collection
