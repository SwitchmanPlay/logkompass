"""Collection entry point. Journald first, auth.log as the fallback."""

from __future__ import annotations

import sys

from ..config import Config
from ..store import GeoLookup, Store
from . import authlog, cowrie, journald


def collect_once(
    store: Store,
    cfg: Config,
    geo: GeoLookup | None = None,
    runner=None,
    reader=None,
) -> dict:
    """Pull new log lines, parse and store them. Idempotent, cursor based."""
    if cfg.collect.source == "journald":
        cursor = store.get_state("journal_cursor")
        batch = journald.read_journal(
            unit=cfg.collect.units,
            cursor=cursor,
            max_lines=cfg.collect.max_lines_per_run,
            runner=runner,
            host=cfg.host,
        )
        result = store.insert_events(batch.events, geo=geo)
        if batch.cursor:
            store.set_state("journal_cursor", batch.cursor)
        source_detail = {"cursor": bool(batch.cursor)}
    else:
        source = cfg.collect.source
        read, path = (
            (cowrie.read_cowrie, cfg.collect.cowrie_json_path)
            if source == "cowrie"
            else (authlog.read_authlog, cfg.collect.authlog_path)
        )
        inode = store.get_state(f"{source}_inode")
        batch = read(
            path=path,
            offset=int(store.get_state(f"{source}_offset", "0") or 0),
            inode=int(inode) if inode else None,
            max_lines=cfg.collect.max_lines_per_run,
            host=cfg.host,
            reader=reader,
        )
        result = store.insert_events(batch.events, geo=geo)
        position = {f"{source}_offset": str(batch.offset)}
        if batch.inode is not None:
            position[f"{source}_inode"] = str(batch.inode)
        store.set_states(position)
        if batch.lost_tail:
            print("log rotated, but its unread rest could not be read", file=sys.stderr)
        source_detail = {
            "offset": batch.offset,
            "rotated": batch.rotated,
            "lost_tail": batch.lost_tail,
        }

    return {
        "source": cfg.collect.source,
        "lines": result.seen,
        "inserted": result.inserted,
        "duplicates": result.duplicates,
        "skipped": batch.skipped,
        **source_detail,
    }
