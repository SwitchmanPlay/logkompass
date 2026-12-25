#!/usr/bin/env python3
"""Check which free OpenRouter models currently produce a valid LogKompass briefing.

Free models come and go, rate-limit, and some "reasoning" models leak their thoughts
into the answer.

    python tools/model_check.py --list --config config.toml

shows the free text models and which configured models are gone. It needs no key.
Without --list, every free model gets the real briefing prompt and has to pass the same
validation as in production; the models that pass are printed as config blocks to paste.
Nothing is written. Run that on the sensor, where the API key is:

    sudo systemd-run --pipe --wait --uid=logkompass \
        -p EnvironmentFile=/etc/logkompass/env --working-directory=/opt/logkompass \
        /opt/logkompass/.venv/bin/python tools/model_check.py --limit 25
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import tomllib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from logkompass.config import Config, Provider  # noqa: E402
from logkompass.digest import make_digest  # noqa: E402
from logkompass.llm import (  # noqa: E402
    LlmClient,
    fetch_openrouter_models,
    missing_openrouter_models,
)

BASE_URL = "https://openrouter.ai/api/v1"

# Same shape as logkompass.aggregate.build_aggregate, a test compares the two.
SAMPLE = {
    "day": "2026-10-01",
    "host": "honeypot-01",
    "totals": {
        "events": 12041, "failed": 31, "accepted": 5012, "distinct_ips": 127,
        "unparsed": 0, "ignored_lifecycle": 0, "owner_events_excluded": 0,
    },
    "kinds": {"cowrie_command": 4120, "cowrie_login_success": 5012, "cowrie_login_failed": 31},
    "top_ips": [
        {"ip": "198.51.100.176", "count": 9017, "country": "BG", "as_org": "Example Net Ltd",
         "first_seen": "2026-09-28", "users": 14},
        {"ip": "203.0.113.20", "count": 803, "country": "US", "as_org": "Example Cloud",
         "first_seen": "2026-10-01", "users": 3},
    ],
    "top_users": [
        {"username": "root", "count": 6120}, {"username": "admin", "count": 411},
        {"username": "<odd name, 57 chars>", "count": 96},
    ],
    "countries": {"BG": 9017, "US": 803},
    "findings": [
        {"rule_id": "R04_success_after_failures", "severity": "high", "ip": "203.0.113.20",
         "username": "root", "count": 7,
         "detail": "accepted ssh after 7 failures in the previous 60 minutes"},
        {"rule_id": "R03_high_value_user", "severity": "low", "ip": "198.51.100.176",
         "count": 5230, "detail": "targeted admin, root"},
    ],
    "findings_summary": {
        "total": 88,
        "by_rule": {
            "R04_success_after_failures": {"severity": "high", "findings": 1, "distinct_ips": 1},
            "R03_high_value_user": {"severity": "low", "findings": 87, "distinct_ips": 87},
        },
    },
    "comparison": {
        "events_vs_7day_avg": 1.24, "seven_day_avg_events": 9710.5, "days_of_history": 7,
        "baseline_ready": True, "baseline_min_days": 5, "new_ips_today": 22,
    },
    "privacy": {"ips_masked": False},
}


def free_text_models(listing: list[dict]) -> list[dict]:
    def is_free(entry: dict) -> bool:
        pricing = entry.get("pricing") or {}
        return all(str(pricing.get(key, "1")) in ("0", "0.0") for key in ("prompt", "completion"))

    return [
        entry
        for entry in listing
        if is_free(entry)
        # Music and image models list text as a second output.
        and ((entry.get("architecture") or {}).get("output_modalities") or ["text"]) == ["text"]
    ]


def provider_for(entry: dict, key: str | None = None) -> Provider:
    """Settings that leave room for an answer. Thinking counts against max_tokens."""
    reasoning = entry.get("reasoning") or {}
    # The router can pick a model that insists on thinking.
    must_think = reasoning.get("mandatory") or entry["id"] == "openrouter/free"
    return Provider(
        name="openrouter-" + re.sub(r"[^a-z0-9]+", "-", entry["id"].split("/")[-1].lower()).strip("-"),
        base_url=BASE_URL,
        model=entry["id"],
        api_key=key,
        timeout_seconds=90,
        max_tokens=4000 if must_think else 1500,
        extra_body={"reasoning": {"enabled": False}} if reasoning and not must_think else {},
    )


def toml_block(entry: dict) -> str:
    provider = provider_for(entry)
    lines = [
        "[[llm.providers]]",
        f"name = {json.dumps(provider.name)}",
        f"base_url = {json.dumps(provider.base_url)}",
        f"model = {json.dumps(provider.model)}",
        'api_key = "env:OPENROUTER_API_KEY"',
        f"timeout_seconds = {provider.timeout_seconds}",
        f"max_tokens = {provider.max_tokens}",
        "temperature = 0.0",
    ]
    if provider.extra_body:
        lines.append("extra_body = { reasoning = { enabled = false } }")
    return "\n".join(lines) + "\n"


def check(entry: dict, key: str) -> tuple[bool, str]:
    result = make_digest(SAMPLE, client=LlmClient([provider_for(entry, key)], retries=0))
    if result.status == "ai":
        return True, f"PASS ({result.latency_ms} ms, {result.model})"
    attempt = result.attempts[0]
    return False, f"{attempt.outcome.upper()} {attempt.detail}"


def configured_providers(path: str) -> list[Provider]:
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    data.pop("notify", None)  # its secrets are required, and nothing is sent here
    return Config.from_dict(data).providers


def print_list(listing: list[dict], config: str | None) -> None:
    free = free_text_models(listing)
    print(f"{len(free)} free text models:")
    for entry in free:
        reasoning = entry.get("reasoning") or {}
        note = "always thinks" if reasoning.get("mandatory") else (
            "thinks by default" if reasoning.get("default_enabled") else ""
        )
        print(f"  {entry['id']:56s} {note}".rstrip())
    if config:
        missing = missing_openrouter_models(configured_providers(config), listing)
        print(f"\nconfigured but gone from OpenRouter: {', '.join(missing) or 'none'}")


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--list", action="store_true", help="only list models, needs no API key")
    ap.add_argument("--config", help="with --list: report configured models that are gone")
    ap.add_argument("--limit", type=int, default=25)
    ap.add_argument("--pause", type=float, default=6.0, help="seconds between models (avoid 429)")
    args = ap.parse_args(argv)
    if args.list:
        print_list(fetch_openrouter_models(), args.config)
        return
    key = os.environ.get("OPENROUTER_API_KEY", "")
    if not key:
        raise SystemExit("OPENROUTER_API_KEY not set (--list works without it)")
    models = free_text_models(fetch_openrouter_models())
    print(f"{len(models)} free models available; testing up to {args.limit}\n")
    passed = []
    for entry in models[: args.limit]:
        ok, verdict = check(entry, key)
        print(f"{entry['id']:56s} {verdict}")
        if ok:
            passed.append(entry)
        time.sleep(args.pause)
    print("\nPassed, ready to paste:\n" if passed else "\nNo model passed right now.")
    for entry in passed:
        print(toml_block(entry))


if __name__ == "__main__":
    main()
