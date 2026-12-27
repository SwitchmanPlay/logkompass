#!/usr/bin/env python3
"""Encrypted long-term copy of the event data, pulled to a PC over SSH.

    python pc_backup.py run                      # fetch every day that is missing or grew
    python pc_backup.py verify                   # decrypt everything and check it
    python pc_backup.py restore --out new.db     # rebuild a database from the copy

One file per finished UTC day (events-YYYY-MM-DD.jsonl.gz.gpg) plus a new one every week for
the small tables (tables-YYYY-MM-DD). The plain text exists only in memory. Each file is
decrypted again and compared before it counts. A day is only replaced by one that contains all
of its events; otherwise both stay (events-YYYY-MM-DD.2...). Nothing is ever deleted here, so
the copy stays complete even if the server deletes old events one day.
IP addresses older than twelve months are masked here too: days on every run, the small
tables once a week. masking.py from the logkompass folder has to lie next to this script.
The files are the truth: manifest.json is only a list of them and is rebuilt if it is lost.

Settings are in config.json next to the key, outside the repository:
    {"ssh": ["-p", "22", "user@host"], "target": "/path/to/backup", "gpg": "gpg", "db": "/path/on/server.db"}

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

HERE = Path(__file__).resolve().parent
sys.path += [str(HERE), str(HERE.parent / "logkompass")]
import masking  # noqa: E402

HOME = Path(os.environ.get("LOGKOMPASS_BACKUP_HOME", Path.home() / ".logkompass-backup"))
WARN_AFTER_DAYS = 3
TABLES_EVERY_DAYS = 7
SMALL_TABLES = ("actors", "digests", "findings", "state")
DAY_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

# Runs on the server through stdin, so nothing has to be installed there. Read-only.
REMOTE = r'''
import gzip, json, sqlite3, sys
db, what = ARGS
c = sqlite3.connect("file:" + db + "?mode=ro", uri=True, timeout=60)
if what == "days":
    print(json.dumps({d: [n, ids] for d, n, ids in c.execute(
        "select substr(ts,1,10), count(*), sum(id) from events group by 1")}))
else:
    out = gzip.GzipFile(fileobj=sys.stdout.buffer, mode="wb", mtime=0)
    tables = TABLES if what == "small" else ["events"]
    for t in tables:
        sql = [r[0] for r in c.execute(
            "select sql from sqlite_master where tbl_name=? and sql is not null order by type desc", (t,))]
        where, args = ("", ()) if what == "small" else (" where ts >= ? and ts < ? order by id", (what, what + "U"))
        cur = c.execute("select * from " + t + where, args)
        head = {"table": t, "sql": sql, "columns": [d[0] for d in cur.description],
                "version": c.execute("pragma user_version").fetchone()[0]}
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
        # Relative paths, because the gpg that comes with Git does not know "C:".
        [cfg.get("gpg", "gpg"), "--homedir", "gnupg", "--batch", "--quiet", "--yes",
         "--no-symkey-cache", "--pinentry-mode", "loopback",
         "--passphrase-file", "backup-key.txt", *args],
        input=data, capture_output=True, creationflags=NO_WINDOW, cwd=HOME,
    )
    if done.returncode:
        raise BackupError(f"gpg failed: {done.stderr.decode('utf-8', 'replace').strip()[:300]}")
    return done.stdout


def encrypt(cfg: dict, data: bytes) -> bytes:
    return gpg(cfg, ["--symmetric", "--cipher-algo", "AES256", "--s2k-digest-algo", "SHA512",
                     "--s2k-count", "65011712", "--compress-algo", "none"], data)


def decrypt(cfg: dict, path: Path) -> bytes:
    if not path.is_file():
        raise BackupError(f"{path.name} is missing")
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


def describe(name: str, packed: bytes) -> dict:
    """The manifest entry of one file. Its events have to be from the day in its name."""
    rows = ids = 0
    day = name.removeprefix("events-")[:10] if name.startswith("events-") else None
    for header, items in read_rows(packed):
        rows += len(items)
        if day:
            ts = header["columns"].index("ts")
            if any(not str(item[ts]).startswith(day) for item in items):
                raise BackupError(f"{name} holds events of another day")
            ids += sum(item[header["columns"].index("id")] for item in items)
    # "seen" is what the server held for this day: as long as it says the same, nothing is new.
    return {"rows": rows, "seen": [rows, ids], "sha256": digest(packed)}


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
    entry = describe(name, packed)
    fresh = target / f"{name}.new"
    write_file(fresh, encrypt(cfg, packed))
    if digest(decrypt(cfg, fresh)) != entry["sha256"]:
        fresh.unlink()
        raise BackupError(f"{name} does not decrypt to what was sent")
    os.replace(fresh, target / name)
    return entry


def load_manifest(target: Path) -> dict:
    try:
        return json.loads((target / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def save_manifest(target: Path, manifest: dict) -> None:
    write_file(target / "manifest.json", json.dumps(manifest, indent=1, sort_keys=True).encode())


def open_file(cfg: dict, manifest: dict, name: str) -> bytes:
    """Decrypt one file. If it is good but unknown or newer than its entry, fix the entry."""
    target = Path(cfg["target"])
    packed = decrypt(cfg, target / name)
    known = manifest.get(name)
    if known and digest(packed) == known["sha256"]:
        return packed
    entry = describe(name, packed)
    if known and entry["rows"] < known["rows"]:
        raise BackupError(f"{name} has {entry['rows']} rows, there were {known['rows']}")
    manifest[name] = entry
    save_manifest(target, manifest)
    return packed


def add_unlisted(cfg: dict, manifest: dict) -> list[str]:
    """Take up files that the manifest does not know. Returns the damaged ones."""
    bad = []
    for path in sorted(Path(cfg["target"]).glob("*.jsonl.gz.gpg")):
        if path.name not in manifest:
            try:
                open_file(cfg, manifest, path.name)
            except Exception:  # noqa: BLE001 - whatever is wrong, the other files still count
                bad.append(path.name)
    return bad


def event_keys(packed: bytes) -> set[tuple]:
    keys = set()
    for header, rows in read_rows(packed):
        raw_hash, ts = header["columns"].index("raw_hash"), header["columns"].index("ts")
        keys |= {(row[raw_hash], row[ts]) for row in rows}
    return keys


def files_of(manifest: dict, day: str) -> list[str]:
    return sorted((n for n in manifest if n.startswith(f"events-{day}.")), reverse=True)


def store_day(cfg: dict, manifest: dict, day: str, packed: bytes) -> str | None:
    """Save a day without losing an event that only the copy has. Returns the file, if any."""
    target = Path(cfg["target"])
    new = event_keys(packed)
    name, stored = None, set()
    for known in files_of(manifest, day):
        if (target / known).is_file():
            old = event_keys(open_file(cfg, manifest, known))
            stored |= old
            replaceable = old <= new
        else:
            replaceable = manifest[known]["rows"] <= len(new)
        if replaceable and name is None:
            name = known
    if stored and new <= stored:
        return None
    if name is None:
        name, number = f"events-{day}.jsonl.gz.gpg", 2
        while name in manifest or (target / name).exists():
            name, number = f"events-{day}.{number}.jsonl.gz.gpg", number + 1
    manifest[name] = save(cfg, name, packed)
    save_manifest(target, manifest)
    return name


def mask_file(cfg: dict, manifest: dict, name: str, cutoff: str) -> None:
    """Rewrite one file with old addresses masked. Same rows, checked like any other file."""
    packed = open_file(cfg, manifest, name)
    out, before, after = [], [], []
    for header, rows in read_rows(packed):
        old = [dict(zip(header["columns"], row, strict=True)) for row in rows]
        new = masking.mask_rows(header["table"], old, cutoff)
        if header["table"] != "actors" and len(new) != len(old):
            raise BackupError(f"{name}: masking lost rows")
        before.append(old)
        after.append(new)
        out += [header, *([row[c] for c in header["columns"]] for row in new)]
    if before == after:
        return
    text = "".join(json.dumps(line) + "\n" for line in out)
    seen = manifest[name].get("seen")
    manifest[name] = {**save(cfg, name, gzip.compress(text.encode(), mtime=0)), "seen": seen}


def mask_old(cfg: dict, manifest: dict, now: datetime, tables: bool) -> None:
    cutoff = masking.cutoff_day(now)
    for name in sorted(manifest):
        is_day = name.startswith("events-")
        done = manifest[name].get("masked")
        due = name[7:17] < cutoff and not done if is_day else tables and done != cutoff
        if due and (Path(cfg["target"]) / name).is_file():
            mask_file(cfg, manifest, name, cutoff)
            manifest[name]["masked"] = cutoff
            save_manifest(Path(cfg["target"]), manifest)


def run(cfg: dict, now: datetime) -> dict:
    target = Path(cfg["target"])
    target.mkdir(parents=True, exist_ok=True)
    manifest = load_manifest(target)
    bad = add_unlisted(cfg, manifest)
    on_server = json.loads(ask_server(cfg, "days"))
    # The collector needs a moment after midnight to pick up the last lines of a day.
    newest = (now - timedelta(days=1, hours=2)).date().isoformat()
    fetched = 0
    for day, (rows, ids) in sorted(on_server.items()):
        present = [n for n in files_of(manifest, day) if (target / n).is_file()]
        if day > newest or any(manifest[n].get("seen") == [rows, ids] for n in present):
            continue
        packed = ask_server(cfg, day)
        got = sum(len(r) for _, r in read_rows(packed))
        if got < rows:
            raise BackupError(f"{day}: {got} of {rows} events arrived")
        stored = store_day(cfg, manifest, day, packed)
        if stored:
            fetched += 1
        else:  # the copy already had all of it
            manifest[present[0]]["seen"] = [rows, ids]
            save_manifest(target, manifest)
    recent = f"tables-{now - timedelta(days=TABLES_EVERY_DAYS - 1):%Y-%m-%d}"
    new_tables = not any(n >= recent for n in manifest if n.startswith("tables-"))
    if new_tables:
        name = f"tables-{now:%Y-%m-%d}.jsonl.gz.gpg"
        manifest[name] = save(cfg, name, ask_server(cfg, "small"))
        save_manifest(target, manifest)
    mask_old(cfg, manifest, now, new_tables)
    missing = [n for n in manifest if not (target / n).is_file()]
    if missing:
        raise BackupError(f"{len(missing)} files are gone, the first is {min(missing)}")
    if bad:
        raise BackupError(f"{len(bad)} files are damaged, the first is {bad[0]}")
    days = [n for n in manifest if n.startswith("events-")]
    return {"new_days": fetched, "days": len({n[7:17] for n in days}), "events": sum(manifest[n]["rows"] for n in days)}


def verify(cfg: dict) -> dict:
    target = Path(cfg["target"])
    manifest = load_manifest(target)
    bad = add_unlisted(cfg, manifest)
    if bad:
        raise BackupError(f"{len(bad)} files are damaged, the first is {bad[0]}")
    for name in sorted(manifest):
        open_file(cfg, manifest, name)
    return {"files_ok": len(manifest)}


def insert(conn: sqlite3.Connection, table: str, columns: list[str], rows: list[list]) -> int:
    present = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
    for column in columns:
        if column not in present:
            conn.execute(f'ALTER TABLE {table} ADD COLUMN "{column}"')

    def statement(names: list[str]) -> str:
        quoted = ",".join(f'"{name}"' for name in names)
        return f"INSERT INTO {table} ({quoted}) VALUES ({','.join('?' * len(names))})"

    before = conn.total_changes
    conn.execute("SAVEPOINT day")
    try:
        conn.executemany(statement(columns), rows)
    except sqlite3.IntegrityError:
        # The ids exist already: the server database was rebuilt once, or a day has two files.
        # These events get new ids; the same event twice is still stored once.
        conn.execute("ROLLBACK TO day")
        if table != "events":
            raise
        before = conn.total_changes
        at = columns.index("id")
        rest = columns[:at] + columns[at + 1 :]
        once = statement(rest) + " ON CONFLICT(raw_hash, ts) DO NOTHING"
        conn.executemany(once, [r[:at] + r[at + 1 :] for r in rows])
    conn.execute("RELEASE day")
    return conn.total_changes - before


def restore(cfg: dict, out: Path) -> dict:
    if out.exists():
        raise BackupError(f"{out} already exists")
    target = Path(cfg["target"])
    manifest = load_manifest(target)
    bad = add_unlisted(cfg, manifest)
    if not manifest:
        raise BackupError("no files, nothing to restore")
    tables = max((n for n in manifest if n.startswith("tables-")), default=None)
    counts: dict[str, int] = {}
    with contextlib.closing(sqlite3.connect(out)) as conn:
        # The newest day first: it has the newest table layout.
        for name in [tables, *sorted((n for n in manifest if n.startswith("events-")), reverse=True)]:
            if name is None:
                continue
            packed = open_file(cfg, manifest, name)
            with conn:
                for header, rows in read_rows(packed):
                    table = header["table"]
                    if table not in (*SMALL_TABLES, "events"):
                        raise BackupError(f"unexpected table {table!r}")
                    if table not in counts:
                        for sql in header["sql"]:  # the table first, then its indexes
                            conn.execute(sql)
                        counts[table] = 0
                        conn.execute(f"PRAGMA user_version = {int(header['version'])}")
                    counts[table] += insert(conn, table, header["columns"], rows)
        conn.commit()
        if conn.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise BackupError("the restored database is not intact")
    if bad:
        raise BackupError(f"restored without {len(bad)} damaged files: {', '.join(bad)}")
    return counts


def log(text: str) -> None:
    with (HOME / "backup.log").open("a", encoding="utf-8") as handle:
        handle.write(f"{datetime.now(UTC):%Y-%m-%dT%H:%M:%SZ} {text}\n")


def warn_if_old(now: datetime) -> None:
    """A backup that fails silently is no backup: show a message after a few days."""
    try:
        last = datetime.fromisoformat((HOME / "last-success.txt").read_text().strip())
    except (OSError, ValueError):
        last = None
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
