#!/usr/bin/env python3
"""Encrypted long-term copy of the event data, pulled to a PC over SSH.

    python pc_backup.py run                      # fetch every day that is missing or grew
    python pc_backup.py verify                   # decrypt everything and check it
    python pc_backup.py restore --out new.db     # rebuild a database from the copy

One file per finished UTC day (events-YYYY-MM-DD.jsonl.gz.gpg) plus one per month for the
small tables. The plain text exists only in memory. Each file is decrypted again and
compared before it counts. A copy is never replaced by one with fewer rows and never
deleted, so it stays complete even if the server deletes old events one day.

Settings are in config.json next to the key, outside the repository:
    {"ssh": ["-p", "22", "user@host"], "target": "D:/backup", "gpg": "gpg", "db": "/path/on/server.db"}

By hand, without this script: gpg -d FILE | gunzip   (it asks for the passphrase)
Standard library and GnuPG only.
"""

from __future__ import annotations

import argparse
import contextlib
import gzip
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

HOME = Path(os.environ.get("LOGKOMPASS_BACKUP_HOME", Path.home() / ".logkompass-backup"))
WARN_AFTER_DAYS = 3
SMALL_TABLES = ("actors", "digests", "findings", "state")
DAY_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

# Runs on the server through stdin, so nothing has to be installed there. Read-only.
REMOTE = r'''
import gzip, json, sqlite3, sys
db, what = ARGS
c = sqlite3.connect("file:" + db + "?mode=ro", uri=True, timeout=60)
if what == "days":
    print(json.dumps(dict(c.execute("select substr(ts,1,10), count(*) from events group by 1"))))
else:
    out = gzip.GzipFile(fileobj=sys.stdout.buffer, mode="wb", mtime=0)
    tables = TABLES if what == "small" else ["events"]
    for t in tables:
        sql = [r[0] for r in c.execute(
            "select sql from sqlite_master where tbl_name=? and sql is not null order by type desc", (t,))]
        where, args = ("", ()) if what == "small" else (" where ts >= ? and ts < ? order by id", (what, what + "U"))
        cur = c.execute("select * from " + t + where, args)
        head = {"table": t, "sql": sql, "columns": [d[0] for d in cur.description]}
        out.write((json.dumps(head) + "\n").encode())
        for row in cur:
            out.write((json.dumps(row) + "\n").encode())
    out.close()
'''


class BackupError(RuntimeError):
    pass


def load_settings() -> dict:
    return json.loads((HOME / "config.json").read_text(encoding="utf-8"))


def ask_server(cfg: dict, what: str) -> bytes:
    if what not in ("days", "small") and not DAY_RE.fullmatch(what):
        raise BackupError(f"not a day: {what!r}")
    script = REMOTE.replace("ARGS", repr((cfg["db"], what))).replace("TABLES", repr(list(SMALL_TABLES)))
    done = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=20", *cfg["ssh"],
         "sudo -n -u logkompass python3 -"],
        input=script.encode(), capture_output=True, timeout=900, creationflags=NO_WINDOW,
    )
    if done.returncode:
        # Not the message itself: it can hold the address.
        raise BackupError(f"the server did not deliver {what}, ssh exit code {done.returncode}")
    return done.stdout


def gpg(cfg: dict, args: list[str], data: bytes) -> bytes:
    done = subprocess.run(
        [cfg.get("gpg", "gpg"), "--homedir", (HOME / "gnupg").as_posix(), "--batch", "--quiet", "--yes",
         "--no-symkey-cache", "--pinentry-mode", "loopback",
         "--passphrase-file", (HOME / "backup-key.txt").as_posix(), *args],
        input=data, capture_output=True, creationflags=NO_WINDOW,
    )
    if done.returncode:
        raise BackupError(f"gpg failed: {done.stderr.decode('utf-8', 'replace').strip()[:300]}")
    return done.stdout


def encrypt(cfg: dict, data: bytes) -> bytes:
    return gpg(cfg, ["--symmetric", "--cipher-algo", "AES256", "--s2k-digest-algo", "SHA512",
                     "--s2k-count", "65011712", "--compress-algo", "none"], data)


def decrypt(cfg: dict, path: Path) -> bytes:
    return gpg(cfg, ["--decrypt"], path.read_bytes())


def read_rows(packed: bytes):
    """Yield (header, rows) per table."""
    header, rows = None, []
    for line in gzip.decompress(packed).decode("utf-8").split("\n"):
        if not line:
            continue
        value = json.loads(line)
        if isinstance(value, dict):
            if header:
                yield header, rows
            header, rows = value, []
        else:
            rows.append(value)
    if header:
        yield header, rows


def digest(packed: bytes) -> str:
    return hashlib.sha256(gzip.decompress(packed)).hexdigest()


def write_file(path: Path, data: bytes) -> None:
    temp = path.with_name(path.name + ".part")
    with temp.open("wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temp, path)


def save(cfg: dict, name: str, packed: bytes) -> dict:
    """Encrypt, read back from the disk, compare, and only then give it its real name."""
    target = Path(cfg["target"])
    entry = {"rows": sum(len(rows) for _, rows in read_rows(packed)), "sha256": digest(packed)}
    fresh = target / f"{name}.new"
    write_file(fresh, encrypt(cfg, packed))
    if digest(decrypt(cfg, fresh)) != entry["sha256"]:
        fresh.unlink()
        raise BackupError(f"{name} does not decrypt to what was sent")
    os.replace(fresh, target / name)
    return entry


def load_manifest(target: Path) -> dict:
    path = target / "manifest.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}


def run(cfg: dict, now: datetime) -> dict:
    target = Path(cfg["target"])
    target.mkdir(parents=True, exist_ok=True)
    manifest = load_manifest(target)
    on_server = json.loads(ask_server(cfg, "days"))
    # The collector needs a moment after midnight to pick up the last lines of a day.
    newest = (now - timedelta(days=1, hours=2)).date().isoformat()
    fetched = 0
    for day, rows in sorted(on_server.items()):
        name = f"events-{day}.jsonl.gz.gpg"
        known = manifest.get(name, {}).get("rows", -1) if (target / name).is_file() else -1
        if day > newest or rows <= known:
            continue
        packed = ask_server(cfg, day)
        got = sum(len(r) for _, r in read_rows(packed))
        if got < rows:
            raise BackupError(f"{day}: {got} of {rows} events arrived")
        manifest[name] = save(cfg, name, packed)
        write_file(target / "manifest.json", json.dumps(manifest, indent=1, sort_keys=True).encode())
        fetched += 1
    name = f"tables-{now:%Y-%m}.jsonl.gz.gpg"
    manifest[name] = save(cfg, name, ask_server(cfg, "small"))
    write_file(target / "manifest.json", json.dumps(manifest, indent=1, sort_keys=True).encode())
    days = [n for n in manifest if n.startswith("events-")]
    return {"new_days": fetched, "days": len(days), "events": sum(manifest[n]["rows"] for n in days)}


def verify(cfg: dict) -> dict:
    target = Path(cfg["target"])
    manifest = load_manifest(target)
    for name, entry in manifest.items():
        if digest(decrypt(cfg, target / name)) != entry["sha256"]:
            raise BackupError(f"{name} is damaged")
    return {"files_ok": len(manifest)}


def restore(cfg: dict, out: Path) -> dict:
    if out.exists():
        raise BackupError(f"{out} already exists")
    target = Path(cfg["target"])
    manifest = load_manifest(target)
    if not manifest:
        raise BackupError("no manifest, nothing to restore")
    tables = max((n for n in manifest if n.startswith("tables-")), default=None)
    counts: dict[str, int] = {}
    with contextlib.closing(sqlite3.connect(out)) as conn:
        for name in [tables, *sorted(n for n in manifest if n.startswith("events-"))]:
            if name is None:
                continue
            packed = decrypt(cfg, target / name)
            if digest(packed) != manifest[name]["sha256"]:
                raise BackupError(f"{name} is damaged")
            with conn:
                for header, rows in read_rows(packed):
                    table = header["table"]
                    if table not in (*SMALL_TABLES, "events"):
                        raise BackupError(f"unexpected table {table!r}")
                    if table not in counts:
                        for sql in header["sql"]:  # the table first, then its indexes
                            conn.execute(sql)
                        counts[table] = 0
                    marks = ",".join("?" * len(header["columns"]))
                    columns = ",".join(f'"{c}"' for c in header["columns"])
                    conn.executemany(f"INSERT INTO {table} ({columns}) VALUES ({marks})", rows)
                    counts[table] += len(rows)
        conn.execute("PRAGMA user_version = 2")
        conn.commit()
        if conn.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise BackupError("the restored database is not intact")
    return counts


def log(text: str) -> None:
    with (HOME / "backup.log").open("a", encoding="utf-8") as handle:
        handle.write(f"{datetime.now(UTC):%Y-%m-%dT%H:%M:%SZ} {text}\n")


def warn_if_old(now: datetime) -> None:
    """A backup that fails silently is no backup: show a message after a few days."""
    marker = HOME / "last-success.txt"
    last = datetime.fromisoformat(marker.read_text().strip()) if marker.is_file() else None
    if os.name == "nt" and (last is None or now - last > timedelta(days=WARN_AFTER_DAYS)):
        since = f"{last:%d %b %Y}" if last else "never"
        subprocess.run(
            ["msg.exe", os.environ.get("USERNAME", "*"),
             f"LogKompass backup fails. Last good copy: {since}. Details: {HOME / 'backup.log'}"],
            creationflags=NO_WINDOW, check=False,
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=("run", "verify", "restore"))
    parser.add_argument("--out", type=Path, help="restore: the new database file")
    args = parser.parse_args(argv)
    if args.action == "restore" and not args.out:
        parser.error("restore needs --out")
    now = datetime.now(UTC)
    try:
        cfg = load_settings()
        if args.action == "run":
            result = run(cfg, now)
            (HOME / "last-success.txt").write_text(now.isoformat())
        else:
            result = verify(cfg) if args.action == "verify" else restore(cfg, args.out)
    except Exception as error:  # noqa: BLE001 - every failure has to end up in the log
        reason = str(error) if isinstance(error, BackupError) else type(error).__name__
        log(f"{args.action} FAILED: {reason}")
        if args.action == "run":
            warn_if_old(now)
        if sys.stderr:  # None under pythonw
            print(f"{args.action} failed: {reason}", file=sys.stderr)
        return 1
    log(f"{args.action} ok: {json.dumps(result)}")
    if sys.stdout:
        print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
