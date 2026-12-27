"""Mask IP addresses that are older than twelve months. Every row and every other field stays.

One implementation for three places: the database (`logkompass mask`), Cowrie's own log
files (this file, run as the cowrie user) and the copy on a PC (scripts/pc_backup.py).
That is why it uses the standard library only and imports nothing from the package.

    python3 masking.py /home/cowrie/cowrie/var/log/cowrie     # finished daily log files
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

FULL_IP_DAYS = 365
IPV4_RE = re.compile(r"(?<![\w.])(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}(?![\w]|\.\d)")
LOG_RE = re.compile(r"cowrie\.(?:json|log)\.(\d{4}-\d{2}-\d{2})")


def cutoff_day(now: datetime) -> str:
    """Days before this one get masked."""
    return (now - timedelta(days=FULL_IP_DAYS)).date().isoformat()


def mask_ip(value: str | None) -> str | None:
    """Drop the last IPv4 octet or the last 64 bits of IPv6."""
    try:
        address = ipaddress.ip_address(value or "")
    except ValueError:
        return value
    if address.version == 4:
        return str(address).rpartition(".")[0] + ".x"
    return ":".join(address.exploded.split(":")[:4]) + "::x"


def mask_text(text: str | None, ip: str | None = None) -> str | None:
    if text and ip:
        text = text.replace(ip, mask_ip(ip) or ip)
    return IPV4_RE.sub(r"\1.x", text) if text else text


def mask_event(row: dict) -> dict:
    ip = row["ip"]
    changed = {key: mask_text(row.get(key), ip) for key in ("raw", "command", "username", "password")}
    # The old hash was made from the full line: with only 256 candidates it would give the address away.
    marker = hashlib.sha1(f"masked:{row['id']}".encode()).hexdigest()
    return {**row, **{k: v for k, v in changed.items() if k in row}, "ip": mask_ip(ip), "raw_hash": marker}


def mask_finding(row: dict) -> dict:
    ip = mask_ip(row["ip"])
    new = {**row, "ip": ip}
    for key in ("detail", "subject", "username"):
        if key in row:
            new[key] = mask_text(row[key], row["ip"])
    if ip != row["ip"] and "subject" in row:
        new["subject"] = f"{new['subject']}#{row['id']}"  # two masked addresses can look the same
    return new


def mask_digest(row: dict) -> dict:
    return {**row, "text": mask_text(row["text"]), "errors": mask_text(row.get("errors"))}


def merge_actors(one: dict, two: dict) -> dict:
    """Two addresses that look the same once masked."""
    return {
        **one,
        **{key: one[key] or two[key] for key in ("country", "asn", "as_org")},
        "first_seen": min(one["first_seen"], two["first_seen"]),
        "last_seen": max(one["last_seen"], two["last_seen"]),
        "total_events": one["total_events"] + two["total_events"],
        "total_failed": one["total_failed"] + two["total_failed"],
        "ever_accepted": max(one["ever_accepted"], two["ever_accepted"]),
    }


def mask_rows(table: str, rows: list[dict], cutoff: str) -> list[dict]:
    """The rows of one table of a backup file."""
    if table == "events":
        return [mask_event(row) if row["ts"] < cutoff else row for row in rows]
    if table == "findings":
        return [mask_finding(row) if row["day"] < cutoff else row for row in rows]
    if table == "digests":
        return [mask_digest(row) if row["day"] < cutoff else row for row in rows]
    if table == "actors":
        merged: dict[str, dict] = {}
        for row in rows:
            if row["last_seen"] < cutoff:
                row = {**row, "ip": mask_ip(row["ip"])}
            known = merged.get(row["ip"])
            merged[row["ip"]] = merge_actors(known, row) if known else row
        return list(merged.values())
    return rows


def mask_logs(folder: Path, now: datetime) -> int:
    """Finished log files only; today's file is still being written."""
    done = 0
    for path in sorted(folder.iterdir()):
        match = LOG_RE.fullmatch(path.name)
        if not match or match.group(1) >= cutoff_day(now) or path.is_symlink():
            continue
        temp = path.with_name(path.name + ".masking")
        changed = False
        with path.open(encoding="utf-8", errors="surrogateescape", newline="") as old, temp.open(
            "w", encoding="utf-8", errors="surrogateescape", newline=""
        ) as new:
            for line in old:
                masked = mask_text(line)
                changed |= masked != line
                new.write(masked)
        if changed:
            stat = path.stat()
            os.chmod(temp, stat.st_mode)
            os.utime(temp, ns=(stat.st_atime_ns, stat.st_mtime_ns))
            os.replace(temp, path)
            done += 1
        else:
            temp.unlink()
    return done


if __name__ == "__main__":
    print(f"masked {mask_logs(Path(sys.argv[1]), datetime.now(UTC))} log files")
