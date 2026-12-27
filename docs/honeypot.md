# Running LogKompass as a live SSH honeypot

LogKompass started as an SSH auth-log triage tool for a single quiet server. This
document is about the more interesting thing it became: the front end of a real
**SSH honeypot sensor** that sits on the public internet, lets attackers "in" to a
fake shell, and turns what they do into a daily plain-English briefing.

> **TL;DR** — a disposable VM answers port 22 with [Cowrie](https://github.com/cowrie/cowrie)
> (a fake SSH server). LogKompass ingests Cowrie's events — including the
> **passwords tried and the commands run** — enriches and stores them, and sends a
> short daily summary to Telegram, written by a free LLM or, when none gives a usable
> answer, by a fixed template. Real admin access stays on a
> separate high port, and the VM sits in its own network, apart from other machines.

## Why a honeypot?

A hardened server hides SSH on a non-standard port, so it sees almost no attacks —
the logs are empty and there is nothing to triage. That is good security but a
boring dataset. Internet-wide credential-stuffing overwhelmingly targets **port 22**.
So instead of hiding, we expose an *intentional* port 22 on a throwaway machine and
record the flood. The premise held: 1,858 events from 12 addresses in a
little over two hours of data on the first evening.

## Architecture

```mermaid
flowchart LR
    A["Attackers / botnets"] -->|port 22| C
    subgraph VM["Sensor VM: Oracle Always Free, isolated VCN"]
      C["Cowrie honeypot<br/>fake SSH shell"]
      C -->|cowrie.json| L["LogKompass<br/>collect every 15 min"]
      L --> DB[("SQLite")]
      DB --> D["Daily aggregate + LLM digest"]
      SSHD["Real sshd, high port<br/>admin only"]
    end
    ADMIN["You"] -.->|admin SSH| SSHD
    D -->|briefing| TG["Telegram"]
```

- **Port 22 → Cowrie.** An `iptables` redirect sends public `:22` to Cowrie on
  `:2222`. Attackers get a convincing emulated shell and never touch a real OS.
- **Admin SSH → a separate high port.** The real `sshd` was moved off 22 and is the
  only way in for the operator. Verified distinct: `:22` presents Cowrie's banner, the
  admin port the real one.
- **Isolation.** The sensor lives in its own cloud network, separate from any real
  infrastructure. Even a (rare) Cowrie escape reaches only a disposable free VM.
- **Automation.** `systemd` timers run collection every 15 minutes and the digest
  daily. No event is deleted automatically. Full IP addresses are kept for 12 months, then
  a nightly job masks their last part.
- **Honest briefings.** The dashboard shows which model wrote a briefing, or that none
  did. The exact reason is stored since 26 December 2026. Between 19 October and 23 December 2026 it was the template
  every day, see the [case study](case-study.md#what-went-wrong-68-days-without-ai).

## What LogKompass adds

The honeypot produces rich events that ordinary `sshd` logs never contain. The
ingestion layer ([`logkompass/collect/cowrie.py`](../logkompass/collect/cowrie.py))
maps Cowrie's JSON into LogKompass `Event`s and captures two new fields:

| Field | Meaning |
|-------|---------|
| `password` | the actual password an attacker tried |
| `command`  | a command they ran once "inside" the fake shell |

Cowrie login events reuse the existing failed/accepted classification, so all of
LogKompass's rules, aggregation and the LLM digest work unchanged.

## Findings (early snapshot)

The charts below come from the dashboard and are redrawn every 6 hours by
[`tools/make_charts.py`](../tools/make_charts.py). The text around them describes the
**first few hours of traffic**, so the numbers in the charts have moved on.

**1,858 events from 12 distinct IPs** in the first hours.

![What attackers did](https://switchmanplay.github.io/logkompass/findings/chart_kinds.png)

Note the shape: attackers don't just knock — **507 commands** were run inside the
fake shell, and Cowrie "accepted" hundreds of logins to watch what happens next.

![Loudest attacker IPs](https://switchmanplay.github.io/logkompass/findings/chart_ips.png)

A single host dominated the volume, hammering the sensor with automated activity.

![Most-tried credentials](https://switchmanplay.github.io/logkompass/findings/chart_creds.png)

Password guessing from a list: `root/123456`, `root/1234`, `root/admin`… The
standout, `root/LeitboGi0ro`, is too specific to be a guess, which points to automated,
not human, attackers.

![Most-run commands](https://switchmanplay.github.io/logkompass/findings/chart_commands.png)

The commands reveal intent: reconnaissance, and small test scripts that check whether
the machine really executes files.

## Reproduce it

```bash
# on the sensor
sudo -u logkompass /opt/logkompass/.venv/bin/python tools/export_stats.py \
    --db /var/lib/logkompass/logkompass.db > raw.json
# anywhere with matplotlib: page, data and charts
python tools/build_site.py --input raw.json --out _site
```

`docs/findings/stats.json` in the repository is only a seed. It remembers the last real
AI briefing for exports that do not carry it; the live data is never committed.

## Safety notes

- The honeypot is a **separate, disposable** free VM with its own throwaway key; the
  operator's real machines are untouched.
- Cowrie is an emulator — attackers never reach a real filesystem or real
  credentials.
- The sensor's outbound access should be limited so it can't be turned against
  others.

## Roadmap

- More views for the [dashboard](https://switchmanplay.github.io/logkompass/): attack
  map, top ASNs, credential wordcloud.
