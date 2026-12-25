"""Fact check for a model-written briefing, against the aggregate it was given.

Numbers inside names (rule ids, networks, usernames, dates) are not counts, so those
tokens are blanked first. Whatever number is left has to exist in the JSON. When a
wording is unclear the answer is rejected: the next model, or the template, takes over.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections.abc import Iterable

from .util import IPV4_RE, is_ip, mask_ip

BLANK = " · "
MONTHS = (
    "January", "February", "March", "April", "May", "June", "July",
    "August", "September", "October", "November", "December",
)
MONTH = rf"(?:{'|'.join(MONTHS)}|(?:{'|'.join(name[:3] for name in MONTHS)})t?\b\.?)"
ANY_DATE_RE = re.compile(
    rf"\d{{4}}-\d{{2}}-\d{{2}}|\b\d{{1,2}}(?:st|nd|rd|th)? {MONTH}|\b{MONTH} \d{{1,2}}\b"
)
MASKED_IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){2}\.[xX]\b")
IPV6_RE = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}(?:[0-9A-Fa-f]{1,4}|x)?(?![\w:])")
NUMBER = r"(?:\d{1,3}(?:,\d{3})+(?!\d)(?:\.\d+)?|\d+(?:\.\d+)?)"
NUMBER_RE = re.compile(NUMBER)
PERCENT_RE = re.compile(rf"({NUMBER})[\s-]*(?:%|percent\b|per cent\b|pct\b|percentage points?\b)", re.I)
RATIO_RE = re.compile(
    rf"({NUMBER})(?:\s?[x×](?!\w)|[- ]?fold\b| times (?:the|its)\b| ratio\b)"
    rf"|\bratio (?:of |is |was )?({NUMBER})",
    re.I,
)
UP_DOWN_RE = re.compile(
    r"\b(?:(?P<up>above|higher|more|up|increase[ds]?|over|rise|rose|greater|exceed\w*)"
    r"|(?P<down>below|lower|less|fewer|down|decrease[ds]?|under|drop\w*|fell|reduction))\b",
    re.I,
)
# Digits that belong to a term, not to a claim about this day.
TERMS_RE = re.compile(
    r"\b(?:7[- ]days?|24[- ]?h(?:ours?|rs?)?|ports? 22|fail2ban|ipv[46]|ssh-?2|2fa|sha-?256|ed25519)\b",
    re.I,
)
NUMBER_WORDS_RE = re.compile(
    r"\b(?:eleven|twelve|(?:thir|four|fif|six|seven|eigh|nine)teen"
    r"|(?:twen|thir|for|fif|six|seven|eigh|nine)ty"
    r"|hundreds?|thousands?|millions?|billions?|dozens?)\b",
    re.I,
)
SEVERE = r"(?:high|critical|severe|serious)"
NO_HIGH_RE = re.compile(
    rf"\b(?:no|zero|0|not an?y?|without(?: any)?)\s+(?:[\w/]+,?\s+){{0,2}}{SEVERE}\b(?:[- ]severity)?(?: findings?)?"
    rf"|\b{SEVERE}(?:[- ]severity)?(?: findings?| alerts?)?\s*(?::|-|were|was|are|is)?\s*(?:none|zero|0|absent|nothing)\b",
    re.I,
)
NO_FINDINGS_RE = re.compile(r"\bno (?:\w+ )?findings\b(?! (?:above|below))", re.I)
HIGH_CLAIM_RE = re.compile(
    r"(?<![\w-])(?:high|critical)[- ](?:severity|findings?|alerts?)\b"
    r"|(?:^|[.;(]\s*)high\s*[:)]"
    r"|\b(?:severity|rated|marked|flagged|classified|ranked)(?::| is| as)? (?:high|critical)\b",
    re.I | re.M,
)


def _walk(value, skip: frozenset[str] = frozenset()) -> Iterable:
    if isinstance(value, dict):
        for key, item in value.items():
            if key not in skip:
                yield from _walk(item, skip)
    elif isinstance(value, list):
        for item in value:
            yield from _walk(item, skip)
    else:
        yield value


def _number(text: str) -> float:
    return float(text.replace(",", ""))


def _token(literal: str) -> str:
    return rf"(?<!\w){re.escape(literal)}(?!\w)"


class Facts:
    """Everything in the aggregate that a briefing is allowed to repeat."""

    def __init__(self, aggregate: dict) -> None:
        comparison = aggregate.get("comparison") or {}
        findings = aggregate.get("findings") or []
        by_rule = (aggregate.get("findings_summary") or {}).get("by_rule") or {}
        top_ips = aggregate.get("top_ips") or []

        self.ratio: float | None = comparison.get("events_vs_7day_avg")
        self.events = (aggregate.get("totals") or {}).get("events")
        # Only the ip fields count: a username can look like an address.
        self.ips = {str(item["ip"]) for item in [*top_ips, *findings] if item.get("ip")}
        self.ips |= {mask_ip(ip) or ip for ip in self.ips}
        self.rule_ids = {str(f.get("rule_id")) for f in findings} | set(by_rule)
        self.has_high = any(
            item.get("severity") == "high" for item in [*findings, *by_rule.values()]
        )
        self.dates = {
            match
            for value in _walk(aggregate)
            if isinstance(value, str)
            for match in re.findall(r"^\d{4}-\d{2}-\d{2}(?=$|T)", value)
        }
        self.networks = {str(item["as_org"]) for item in top_ips if item.get("as_org")}
        self.names = {str(aggregate.get("host") or "")}
        self.usernames = {
            str(item["username"])
            for item in [*(aggregate.get("top_users") or []), *findings]
            if item.get("username")
        }

        numbers = {
            float(value)
            for value in _walk(aggregate, frozenset({"events_vs_7day_avg"}))
            if isinstance(value, int | float) and not isinstance(value, bool)
        }
        for finding in findings:
            # Our own rule text ("within 10 minutes") is a fact, the sampled names are not.
            text, _, sample = str(finding.get("detail") or "").partition(", e.g. ")
            self.usernames |= {name for name in sample.split(", ") if name}
            self.names |= set(re.findall(r"SHA256:\S+", text))
            numbers |= {_number(n) for n in NUMBER_RE.findall(re.sub(r"SHA256:\S+", "", text))}
        self.numbers = numbers | {float(math.floor(n + 0.5)) for n in numbers}


def _date_forms(day: str) -> str:
    """Regex for one known date: 2026-09-14, 14 Sep, September 14th, 2026."""
    year, month, number = day.split("-")
    name = MONTHS[int(month) - 1]
    names = rf"(?:{name}|{name[:3]}t?\.?)"
    dom = rf"0?{int(number)}(?:st|nd|rd|th)?"
    tail = rf"(?:,? {year})?(?!\w)"
    return rf"{day}(?!\w)|(?<!\w){dom}(?: of)? {names}{tail}|(?<!\w){names} {dom}{tail}"


def _check_ips(text: str, facts: Facts) -> tuple[str, str | None]:
    known = {ip.lower() for ip in facts.ips}
    known_v6 = {ipaddress.ip_address(ip) for ip in facts.ips if is_ip(ip)}
    for pattern in (IPV4_RE, MASKED_IP_RE, IPV6_RE):
        for found in pattern.findall(text):
            if found.lower() in known or (is_ip(found) and ipaddress.ip_address(found) in known_v6):
                continue
            if pattern is IPV6_RE and not (is_ip(found) or "::" in found):
                continue  # a clock time such as 10:00:00
            return text, f"an IP that is not in the aggregate: {found}"
        text = pattern.sub(BLANK, text)
    return text, None


def _check_dates(text: str, facts: Facts) -> tuple[str, str | None]:
    for day in facts.dates:
        text = re.sub(_date_forms(day), BLANK, text)
    wrong = ANY_DATE_RE.search(text)
    return text, f"a date that is not in the aggregate: {wrong.group(0)}" if wrong else None


def _check_severity(text: str, facts: Facts) -> str | None:
    if facts.has_high:
        denial = NO_HIGH_RE.search(text) or NO_FINDINGS_RE.search(text)
        if denial:
            return f"claims there is no high finding, but there is one: {denial.group(0)}"
        return None
    claim = HIGH_CLAIM_RE.search(NO_HIGH_RE.sub(BLANK, text))
    return f"claims a high finding that does not exist: {claim.group(0).strip()}" if claim else None


def _blank_names(text: str, facts: Facts) -> str:
    literals = set(facts.networks) | {n for n in facts.names if n}
    # "M247 Europe SRL" is often shortened to "M247 Europe".
    literals |= {
        word for org in facts.networks for word in org.split()
        if re.search(r"\d", word) and re.search(r"[^\W\d]", word)
    }
    literals |= {n for n in facts.usernames if re.search(r"\d", n)}
    for literal in sorted(literals, key=len, reverse=True):
        if not literal.isdigit():
            text = re.sub(_token(literal), BLANK, text, flags=re.I)
    # An all-digit username looks like a count, so it only counts as a name in context.
    for name in (n for n in facts.usernames if n.isdigit()):
        text = re.sub(rf"([\"'`]){name}\1", BLANK, text)
        text = re.sub(
            r"(?:user|account|name|login).*",
            lambda m, name=name: re.sub(rf"(?<![\w.,]){name}(?!\w|[.,]\d)", BLANK, m.group(0)),
            text,
            flags=re.I,
        )
    return TERMS_RE.sub(BLANK, text)


def _percent_ok(match: re.Match, ratio: float | None) -> bool:
    if ratio is None:
        return False
    value, text = _number(match.group(1)), match.string
    if re.match(r"\s+of\b", text[match.end():]):
        return abs(value - ratio * 100) <= 0.5
    change = (ratio - 1) * 100
    if abs(value - abs(change)) > 0.5:
        return False
    line_start = text.rfind("\n", 0, match.start()) + 1
    after = UP_DOWN_RE.search(text[match.end():match.end() + 20].split("\n")[0])
    before = list(UP_DOWN_RE.finditer(text[max(line_start, match.start() - 30):match.start()]))
    direction = after or (before[-1] if before else None)
    if text[max(0, match.start() - 1):match.start()] in ("-", "−"):
        return change <= 0
    return direction is None or (change >= 0 if direction.group("up") else change <= 0)


def _check_numbers(text: str, facts: Facts) -> str | None:
    word = NUMBER_WORDS_RE.search(text)
    if word:
        return f"a number written as a word: {word.group(0)}"
    for match in PERCENT_RE.finditer(text):
        if not _percent_ok(match, facts.ratio):
            return f"a percentage that does not match the 7-day comparison: {match.group(0)}"
    text = PERCENT_RE.sub(BLANK, text)
    for match in RATIO_RE.finditer(text):
        if facts.ratio is None or abs(_number(match.group(1) or match.group(2)) - facts.ratio) > 0.05:
            return f"a ratio that does not match the 7-day comparison: {match.group(0)}"
    text = RATIO_RE.sub(BLANK, text)

    seen = set()
    for match in NUMBER_RE.finditer(text):
        before = re.search(r"\w*\Z", text[:match.start()]).group(0)
        after = re.match(r"\w*", text[match.end():]).group(0)
        if before or after:  # "4k", "R06"
            return f"not an exact number from the aggregate: {before}{match.group(0)}{after}"
        value = _number(match.group(0))
        if value not in facts.numbers:
            return f"a number that is not in the aggregate: {match.group(0)}"
        seen.add(value)
    if facts.events and float(facts.events) not in seen:
        return f"the event total {facts.events} is missing"
    return None


def find_problem(aggregate: dict, lines: list[str]) -> str | None:
    """Name the first claim the aggregate does not support, or return None."""
    facts = Facts(aggregate)
    text = re.sub(r"[\u2010-\u2013]", "-", "\n".join(lines))
    text = re.sub(r"[\u00a0\u2009\u202f]", " ", text)
    text, problem = _check_ips(text, facts)
    if problem:
        return problem
    text, problem = _check_dates(text, facts)
    if problem:
        return problem
    # R03_high_value_user contains "high". Short forms ("R05") are fine too.
    for rule_id in sorted(facts.rule_ids, key=len, reverse=True):
        text = re.sub(f"{_token(rule_id)}|{_token(rule_id.split('_')[0])}", BLANK, text)
    return _check_severity(text, facts) or _check_numbers(_blank_names(text, facts), facts)
