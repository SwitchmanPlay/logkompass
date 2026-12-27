"""File based fallback collector. Offsets and rotation are handled in tail.py."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime

from ..models import Event
from ..parse import parse_line
from ..util import UTC, iso, now_utc, parse_iso
from .tail import TailResult, read_new_lines

SYSLOG_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"(?P<proc>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<message>.*)$"
)
ISO_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T[\d:.]+(?:[+-]\d{2}:\d{2}|Z))\s+(?P<host>\S+)\s+"
    r"(?P<proc>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<message>.*)$"
)
SSH_PROCS = ("sshd", "sshd-session", "sshd-auth")


@dataclass
class AuthlogBatch:
    events: list[Event] = field(default_factory=list)
    offset: int = 0
    inode: int | None = None
    rotated: bool = False
    lost_tail: bool = False
    skipped: int = 0
    cut: int = 0
    more: bool = False


def split_line(line: str, now: datetime | None = None) -> tuple[str, str, str] | None:
    """Return (ts_iso, host, message) for a syslog line, or None if unparseable."""
    match = ISO_RE.match(line.strip())
    if match:
        return iso(parse_iso(match.group("ts"))), match.group("host"), match.group("message")
    match = SYSLOG_RE.match(line.strip())
    if not match:
        return None
    reference = now or now_utc()
    stamp = match.group("ts")
    try:
        naive = datetime.strptime(f"{reference.year} {stamp}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
    moment = naive.replace(tzinfo=UTC)
    if (moment - reference).days > 1:  # December log read in January
        moment = moment.replace(year=reference.year - 1)
    return iso(moment), match.group("host"), match.group("message")


def events_from_lines(
    lines: list[str], host: str = "localhost", now: datetime | None = None
) -> AuthlogBatch:
    batch = AuthlogBatch()
    for line in lines:
        if not line.strip():
            continue
        parts = split_line(line, now=now)
        if parts is None:
            batch.skipped += 1
            continue
        ts, line_host, message = parts
        if not any(proc in line for proc in SSH_PROCS):
            batch.skipped += 1
            continue
        batch.events.append(parse_line(message, ts, line_host or host))
    return batch


def read_authlog(
    path: str,
    offset: int = 0,
    inode: int | None = None,
    max_lines: int = 50000,
    host: str = "localhost",
    reader=None,
    now: datetime | None = None,
) -> AuthlogBatch:
    if reader is not None:
        tail = TailResult(*reader(path, offset, inode))
    else:
        tail = read_new_lines(path, offset, inode, max_lines)
    batch = events_from_lines(tail.lines, host=host, now=now)
    batch.offset = tail.offset
    batch.inode = tail.inode
    batch.rotated = tail.rotated
    batch.lost_tail = tail.lost_tail
    batch.cut, batch.more = tail.cut, tail.more
    return batch
