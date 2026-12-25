"""The repository is public: the sensor's address and port must not come back."""

from __future__ import annotations

import re
from pathlib import Path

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
