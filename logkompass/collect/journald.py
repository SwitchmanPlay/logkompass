"""Read sshd events out of journald as JSON, resuming from a saved cursor.

Ubuntu 24.04 cloud images often ship without rsyslog, so /var/log/auth.log may not
exist at all. Journald is the reliable source, which is why it is the default.
"""

from __future__ import annotations

import json
import subprocess
import tempfile
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime
from itertools import islice

from ..models import Event
from ..parse import parse_line
from ..util import UTC, iso


@dataclass
class JournalBatch:
    events: list[Event] = field(default_factory=list)
    cursor: str | None = None
    skipped: int = 0


def build_command(unit: str | list[str], cursor: str | None) -> list[str]:
    """journalctl accepts repeated -u, so one command covers ssh and sshd.

    Debian family names the unit ssh.service, RHEL family sshd.service. Passing
    both means the same config file works on Ubuntu and Oracle Linux; a unit
    that does not exist contributes no records rather than failing.

    No -n here: it returns the newest N entries, so after a longer pause the oldest
    ones would be skipped for good. The reader stops after max_lines instead.
    """
    units = [unit] if isinstance(unit, str) else list(unit)
    cmd = ["journalctl"]
    for name in units:
        cmd += ["-u", name]
    cmd += ["-o", "json", "--no-pager"]
    if cursor:
        cmd += ["--after-cursor", cursor]
    return cmd


def default_runner(cmd: list[str]) -> Iterator[str]:
    """Stream stdout line by line. Closing the generator early stops the process."""
    with tempfile.TemporaryFile() as errors:  # a pipe nobody reads could block it
        process = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=errors, text=True, encoding="utf-8", errors="replace"
        )
        assert process.stdout is not None
        try:
            yield from process.stdout
            code = process.wait()
        finally:
            process.kill()
            process.stdout.close()
            process.wait()
        if code != 0:
            errors.seek(0)
            message = errors.read(200).decode("utf-8", "replace").strip()
            raise RuntimeError(f"journalctl failed ({code}): {message}")


def record_timestamp(record: dict) -> str | None:
    raw = record.get("__REALTIME_TIMESTAMP")
    if raw:
        try:
            return iso(datetime.fromtimestamp(int(raw) / 1_000_000, tz=UTC))
        except (ValueError, OSError):
            return None
    return None


def events_from_json(
    text: str | Iterable[str], host_default: str = "localhost"
) -> JournalBatch:
    batch = JournalBatch()
    for line in text.splitlines() if isinstance(text, str) else text:
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            batch.skipped += 1
            continue
        if not isinstance(record, dict):
            batch.skipped += 1
            continue
        # Also for records skipped below, or the same ones come back every run.
        if record.get("__CURSOR"):
            batch.cursor = record["__CURSOR"]
        message = record.get("MESSAGE")
        if isinstance(message, list):  # journald returns byte arrays for odd payloads
            message = "".join(chr(c) for c in message if isinstance(c, int))
        ts = record_timestamp(record)
        if not message or not ts:
            batch.skipped += 1
            continue
        host = record.get("_HOSTNAME") or host_default
        batch.events.append(parse_line(str(message), ts, host))
    return batch


def read_journal(
    unit: str | list[str] = ("ssh", "sshd"),
    cursor: str | None = None,
    max_lines: int = 50000,
    runner=None,
    host: str = "localhost",
) -> JournalBatch:
    run = runner or default_runner
    output = run(build_command(unit, cursor))
    lines = iter(output.splitlines() if isinstance(output, str) else output)
    try:
        return events_from_json(islice(lines, max_lines), host_default=host)
    finally:
        if hasattr(lines, "close"):
            lines.close()
