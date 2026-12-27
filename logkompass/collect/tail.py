"""Resumable reader for log files that grow and get rotated.

The saved position is an inode plus a byte offset, and it always names the next unread
byte. A run stops after `max_lines`; whatever is left is read by the next run, also when
the rest sits in a file that has been rotated away in the meantime.

Attackers choose how long a honeypot line is, so size is limited too. A run also stops
after `MAX_BATCH_BYTES`, and a line over `MAX_LINE_BYTES` is stepped over without being
loaded: its first bytes are kept, the offset moves past all of it.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

MAX_LINE_BYTES = 1024 * 1024
MAX_BATCH_BYTES = 8 * 1024 * 1024
_CHUNK = 64 * 1024
COMPRESSED = (".gz", ".bz2", ".xz", ".zst", ".lz4", ".zip")


@dataclass
class TailResult:
    lines: list[str] = field(default_factory=list)
    offset: int = 0
    inode: int | None = None
    rotated: bool = False
    lost_tail: bool = False  # the file we were reading is gone, its rest is unknown
    cut: int = 0  # lines that were too long and kept only in part
    more: bool = False  # stopped at the size limit, there is more to read now


def _rotated_files(path: Path) -> list[tuple[int, str, os.stat_result]]:
    """Uncompressed siblings such as auth.log.1 or cowrie.json.2026-12-01, oldest first."""
    found = []
    for name in os.listdir(path.parent):
        if not name.startswith(path.name + ".") or name.endswith(COMPRESSED):
            continue
        full = path.parent / name
        if full.is_file():
            stat = os.stat(full)
            found.append((stat.st_mtime_ns, str(full), stat))
    return sorted(found, key=lambda item: item[:2])


def _pending(path: Path, offset: int, inode: int) -> list[tuple[str, int]] | None:
    """The file with `inode` and every newer rotated one, or None if it is gone."""
    files = _rotated_files(path)
    for index, (_mtime, name, stat) in enumerate(files):
        if stat.st_ino == inode and stat.st_size >= offset:
            return [(name, offset), *((newer, 0) for _, newer, _ in files[index + 1:])]
    return None


def _next_line(handle) -> tuple[bytes, int, bool]:
    """(the line's first MAX_LINE_BYTES, its full length, whether it has a newline)."""
    head = handle.readline(MAX_LINE_BYTES)
    size, chunk = len(head), head
    while chunk and not chunk.endswith(b"\n"):
        chunk = handle.readline(_CHUNK)
        size += len(chunk)
    return head, size, chunk.endswith(b"\n")


def _read(
    handle, budget: int, complete_only: bool, byte_budget: int
) -> tuple[list[str], int, int]:
    """Up to `budget` lines and about `byte_budget` bytes, the offset right after the
    last line returned, and how many of the lines were cut."""
    lines: list[str] = []
    start = offset = handle.tell()
    cut = 0
    while len(lines) < budget and offset - start < byte_budget:
        head, size, complete = _next_line(handle)
        # The writer may still be busy with a line that has no newline yet.
        if not size or (complete_only and not complete):
            break
        cut += size > len(head)
        lines.append(head.decode("utf-8", "replace"))
        offset += size
    return lines, offset, cut


def _truncated_copy(path: Path, offset: int) -> list[tuple[str, int]] | None:
    """copytruncate keeps the inode; what we had not read yet is only in the newest copy."""
    copies = _rotated_files(path)
    if copies and copies[-1][2].st_size >= offset:
        return [(copies[-1][1], offset)]
    return None


def read_new_lines(path: str, offset: int, inode: int | None, max_lines: int) -> TailResult:
    result = TailResult()
    budget = MAX_BATCH_BYTES

    def take(handle, complete_only: bool) -> bool:
        """Read into the result. True when this run has read enough."""
        nonlocal budget
        start = handle.tell()
        lines, result.offset, cut = _read(
            handle, max_lines - len(result.lines), complete_only, budget
        )
        result.lines += lines
        result.cut += cut
        budget -= result.offset - start
        result.more = budget <= 0
        return result.more or len(result.lines) >= max_lines

    with open(path, "rb") as current:
        stat = os.fstat(current.fileno())
        start = offset
        truncated = inode in (None, stat.st_ino) and stat.st_size < offset
        if truncated or (inode is not None and stat.st_ino != inode):
            start = 0
            result.rotated = True
            # Rotated files are often private to root. That may cost their last lines,
            # but it must never stop us from reading the live file.
            try:
                pending = (
                    _truncated_copy(Path(path), offset)
                    if truncated
                    else _pending(Path(path), offset, inode)
                )
            except OSError:
                pending = None
            result.lost_tail = pending is None
            for name, position in pending or []:
                try:
                    with open(name, "rb") as old:
                        old.seek(position)
                        full = take(old, False)
                        result.inode = os.fstat(old.fileno()).st_ino
                except OSError:
                    result.lost_tail = True
                    continue
                if full:
                    return result
        current.seek(start)
        take(current, True)
        result.inode = stat.st_ino
    return result
