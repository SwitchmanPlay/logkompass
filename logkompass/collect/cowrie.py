"""Collector for a Cowrie honeypot's JSON event log.

Cowrie writes one JSON object per line (``output_jsonlog``). Unlike sshd, it
captures the passwords attackers try and the commands they run once "inside",
so those land in the Event's ``password`` and ``command`` fields.

Reading is shared with :mod:`logkompass.collect.authlog`, see
:mod:`logkompass.collect.tail`: a run is idempotent, resumable and survives rotation.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from ..models import Event
from ..util import is_ip, iso, parse_iso, sha1
from .tail import TailResult, read_new_lines

# Cowrie eventid -> (our kind). Everything else (client.version, kex,
# direct-tcpip, …) is background noise we intentionally skip.
EVENT_KINDS = {
    "cowrie.session.connect": "cowrie_connect",
    "cowrie.login.failed": "cowrie_login_failed",
    "cowrie.login.success": "cowrie_login_success",
    "cowrie.command.input": "cowrie_command",
    "cowrie.session.closed": "cowrie_session",
}

# The attacker decides how long these get. The start says enough, see story.MAX_COMMAND.
MAX_FIELD_CHARS = 4000
MAX_RAW_CHARS = 16000


@dataclass
class CowrieBatch:
    events: list[Event] = field(default_factory=list)
    offset: int = 0
    inode: int | None = None
    rotated: bool = False
    lost_tail: bool = False
    skipped: int = 0
    cut: int = 0
    more: bool = False


def _text(value) -> str | None:
    """Attackers can send lone surrogates, which SQLite refuses and would stop the run,
    and text of any length."""
    if value is None:
        return None
    return str(value)[:MAX_FIELD_CHARS].encode("utf-8", "replace").decode("utf-8")


def _event_from_record(record: dict, line: str, host_default: str) -> Event | None:
    kind = EVENT_KINDS.get(str(record.get("eventid")))
    ip = record.get("src_ip")
    stamp = record.get("timestamp")
    if kind is None or not isinstance(ip, str) or not is_ip(ip) or not stamp:
        return None
    try:
        ts = iso(parse_iso(stamp))
    except (ValueError, TypeError, AttributeError, OverflowError):
        return None
    port = record.get("src_port")
    return Event(
        ts=ts,
        host=_text(record.get("sensor")) or host_default,
        kind=kind,
        raw=line[:MAX_RAW_CHARS],
        raw_hash=sha1(line),
        username=_text(record.get("username")),
        ip=ip,
        port=int(port) if isinstance(port, int) else None,
        method="ssh",
        password=_text(record.get("password")),
        command=_text(record.get("input")),
    )


def events_from_cowrie_lines(lines: list[str], host: str = "localhost") -> CowrieBatch:
    batch = CowrieBatch()
    for line in lines:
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
        event = _event_from_record(record, line, host)
        if event is None:
            batch.skipped += 1
            continue
        batch.events.append(event)
    return batch


def read_cowrie(
    path: str,
    offset: int = 0,
    inode: int | None = None,
    max_lines: int = 50000,
    host: str = "localhost",
    reader=None,
) -> CowrieBatch:
    if reader is not None:
        tail = TailResult(*reader(path, offset, inode))
    else:
        tail = read_new_lines(path, offset, inode, max_lines)
    batch = events_from_cowrie_lines(tail.lines, host=host)
    batch.offset = tail.offset
    batch.inode = tail.inode
    batch.rotated = tail.rotated
    batch.lost_tail = tail.lost_tail
    batch.cut, batch.more = tail.cut, tail.more
    return batch
