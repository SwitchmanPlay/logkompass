"""Command line interface: collect | rules | aggregate | digest | probe | stats | mask | prune."""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from dataclasses import asdict
from pathlib import Path

from . import __version__
from .aggregate import build_aggregate
from .collect import collect_once
from .config import Config, ConfigError
from .digest import DigestResult, format_message, make_digest, streak_warning
from .enrich.geoip import GeoIp
from .enrich.history import StoreHistory
from .llm import LlmClient
from .notify import stdout as stdout_sink
from .notify import telegram as telegram_sink
from .probe import run_probe
from .rules import evaluate_day
from .store import Store
from .util import day_bounds, in_quiet_hours, iso, mask_text, now_utc, parse_duration

DEFAULT_CONFIG_PATHS = ("config.toml", "/etc/logkompass/config.toml")


def find_config(explicit: str | None) -> str:
    if explicit:
        return explicit
    for candidate in DEFAULT_CONFIG_PATHS:
        if Path(candidate).is_file():
            return candidate
    raise ConfigError(
        "no config file found; pass --config or create ./config.toml"
    )


def load(args) -> tuple[Config, Store]:
    cfg = Config.load(find_config(args.config))
    if args.db:
        cfg.paths.db = args.db
    return cfg, Store.open(cfg.paths.db)


def make_geo(cfg: Config) -> GeoIp:
    return GeoIp.from_paths(cfg.paths.geoip_country, cfg.paths.geoip_asn)


def make_client(cfg: Config) -> LlmClient:
    # One attempt per provider: free models rate-limit a quick retry (429), so
    # redundancy comes from the provider chain, not from retrying one model.
    # Providers without a key go in too, so the digest can say they were skipped.
    return LlmClient(cfg.providers, retries=0)


def emit(data: dict) -> None:
    print(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False))


def cmd_collect(args) -> int:
    cfg, store = load(args)
    geo = make_geo(cfg)
    try:
        result = collect_once(store, cfg, geo=geo if geo.enabled else None)
        if geo.enabled:
            result["geo_backfilled"] = store.backfill_geo(geo)
    finally:
        geo.close()
        store.close()
    emit(result)
    return 0


def cmd_rules(args) -> int:
    cfg, store = load(args)
    try:
        until = now_utc()
        since = until - parse_duration(args.since)
        # Whole days, because a day's findings replace the ones stored before.
        days = store.days_with_events(iso(since)[:10], iso(until)[:10])
        geo = make_geo(cfg)
        history = StoreHistory(
            store, geo=geo if geo.enabled else None,
            known_fingerprints=cfg.rules.known_key_fingerprints,
        )
        findings, new, repeated = [], 0, 0
        for day in days:
            found = evaluate_day(store, day, cfg.rules, history)
            result = store.replace_findings(day, found)
            findings += found
            new += result.inserted
            repeated += result.duplicates
        events = sum(store.count_events_between(*day_bounds(day)) for day in days)
        geo.close()
    finally:
        store.close()
    emit(
        {
            "window": {"from": iso(since), "to": iso(until)},
            "days": days,
            "events": events,
            "findings": [f.to_dict() for f in findings],
            "new_findings": new,
            "repeat_findings": repeated,
        }
    )
    return 0


def resolve_day(store: Store, day: str | None) -> str:
    if day and day != "today":
        return day
    if day == "today" or day is None:
        return now_utc().date().isoformat() if day == "today" else (
            store.latest_day() or now_utc().date().isoformat()
        )
    return day


def cmd_aggregate(args) -> int:
    cfg, store = load(args)
    try:
        day = resolve_day(store, args.day)
        aggregate = build_aggregate(
            store,
            day,
            host=cfg.host,
            mask=args.mask,
            owner_ips=cfg.rules.owner_ips,
            baseline_min_days=cfg.rules.baseline_min_days,
        )
    finally:
        store.close()
    text = json.dumps(aggregate, indent=2, sort_keys=True, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(text + "\n")
    else:
        print(text)
    return 0


def record_result(store: Store, result: DigestResult, message: str) -> tuple[int, str | None]:
    """Store the digest, then return (fallback streak, warning for the owner)."""
    store.record_digest(
        day=result.day,
        text=message,
        model=result.model,
        path=result.path,
        latency_ms=result.latency_ms,
        created_at=iso(now_utc()),
        status=result.status,
        provider=result.provider,
        errors=json.dumps([asdict(attempt) for attempt in result.attempts]),
    )
    streak, last_ai_day = store.fallback_streak(result.day)
    if result.status == "disabled":
        return streak, None
    return streak, streak_warning(streak, last_ai_day, result.attempts)


def cmd_digest(args) -> int:
    cfg = Config.load(find_config(args.config))
    if args.db:
        cfg.paths.db = args.db
    mask = args.mask or cfg.notify.mask_ips
    store = None
    if args.input:
        aggregate = json.loads(Path(args.input).read_text())
    else:
        store = Store.open(cfg.paths.db)
        aggregate = build_aggregate(
            store,
            resolve_day(store, args.day),
            host=cfg.host,
            mask=mask,
            owner_ips=cfg.rules.owner_ips,
            baseline_min_days=cfg.rules.baseline_min_days,
        )
    client = None if args.no_model else make_client(cfg)
    result = make_digest(aggregate, client=client)
    message = format_message(result, mask=mask)

    # Recorded before sending, because the streak decides whether to add a warning.
    # A storage problem must not cost the owner today's message, so it only fails later.
    exit_code, streak, warning = 0, None, None
    if store is not None and not args.no_store:
        try:
            streak, warning = record_result(store, result, message)
        except sqlite3.Error as error:
            print(f"digest not stored: {error}", file=sys.stderr)
            exit_code = 1
    if store is not None:
        store.close()
    if warning:
        warning = mask_text(warning) if mask else warning
        print(warning, file=sys.stderr)
        message = f"{message}\n\n{warning}"

    sink_result: dict = {"ok": True, "sink": "none"}
    if args.notify == "telegram":
        silent = in_quiet_hours(now_utc().hour, cfg.quiet_hours)
        sink_result = telegram_sink.send(
            cfg.notify.telegram_token or "",
            cfg.notify.chat_id or "",
            message,
            disable_notification=silent,
        )
    elif args.notify == "stdout":
        sink_result = stdout_sink.send(message)

    if args.notify != "stdout":
        emit(
            {
                "day": result.day,
                "path": result.path,
                "status": result.status,
                "fallback_streak": streak,
                "warning": warning,
                "provider": result.provider,
                "model": result.model,
                "latency_ms": result.latency_ms,
                "errors": result.errors,
                "notify": sink_result,
            }
        )
    return exit_code


def cmd_probe(args) -> int:
    cfg = Config.load(find_config(args.config))
    if args.db:
        cfg.paths.db = args.db
    checks = run_probe(cfg, skip_model=args.skip_model)
    for check in checks:
        print(check.line())
    return 0 if all(check.ok for check in checks) else 1


def cmd_stats(args) -> int:
    cfg, store = load(args)
    try:
        stats = store.stats()
        stats["days_with_events"] = len(store.days_with_events())
        last = store.last_digest()
        if last is not None:
            stats["last_digest"] = {
                "day": last["day"],
                "path": last["path"],
                "status": last["status"],
                "model": last["model"],
                "latency_ms": last["latency_ms"],
            }
        if args.mask:
            from .util import mask_ip

            stats["top_ips"] = [
                {"ip": mask_ip(item["ip"]), "count": item["count"]} for item in stats["top_ips"]
            ]
    finally:
        store.close()
    emit(stats)
    return 0


def cmd_prune(args) -> int:
    cfg, store = load(args)
    try:
        result = store.prune(args.days if args.days is not None else cfg.retention_days)
    finally:
        store.close()
    emit(result)
    return 0


def cmd_mask(args) -> int:
    _, store = load(args)
    try:
        result = store.mask_old_ips()
    finally:
        store.close()
    emit(result)
    return 0


def positive_int(text: str) -> int:
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return value


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="logkompass", description="SSH log triage with a local LLM")
    parser.add_argument("--version", action="version", version=f"logkompass {__version__}")
    parser.add_argument("--config", help="path to config.toml")
    parser.add_argument("--db", help="override [paths] db")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("collect", help="pull new log lines into the database").set_defaults(
        func=cmd_collect
    )

    rules = sub.add_parser("rules", help="run detections, day by day")
    rules.add_argument("--since", default="24h", help="recompute every UTC day this touches, e.g. 24h, 7d")
    rules.set_defaults(func=cmd_rules)

    aggregate = sub.add_parser("aggregate", help="build the daily rollup JSON")
    aggregate.add_argument("--day", help="YYYY-MM-DD or today")
    aggregate.add_argument("--out", help="write JSON to this file instead of stdout")
    aggregate.add_argument("--mask", action="store_true", help="mask IPs for publishing")
    aggregate.set_defaults(func=cmd_aggregate)

    digest = sub.add_parser("digest", help="turn the rollup into five lines")
    digest.add_argument("--day", help="YYYY-MM-DD or today")
    digest.add_argument("--input", help="read an aggregate JSON file instead of the database")
    digest.add_argument("--notify", choices=["stdout", "telegram", "none"], default="stdout")
    digest.add_argument("--mask", action="store_true")
    digest.add_argument("--no-model", action="store_true", help="force the template path")
    digest.add_argument("--no-store", action="store_true")
    digest.set_defaults(func=cmd_digest)

    probe = sub.add_parser("probe", help="health check")
    probe.add_argument("--skip-model", action="store_true")
    probe.set_defaults(func=cmd_probe)

    stats = sub.add_parser("stats", help="totals, parse rate, top talkers")
    stats.add_argument("--mask", action="store_true")
    stats.set_defaults(func=cmd_stats)

    sub.add_parser("mask", help="mask IP addresses older than 12 months, keep everything else").set_defaults(
        func=cmd_mask
    )

    prune = sub.add_parser("prune", help="delete events older than the retention window")
    prune.add_argument("--days", type=positive_int, help="default: retention_days")
    prune.set_defaults(func=cmd_prune)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except ConfigError as error:
        print(f"config error: {error}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
