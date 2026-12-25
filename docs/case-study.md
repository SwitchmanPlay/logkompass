# Case study: an SSH honeypot that reports on itself

**Live dashboard:** https://switchmanplay.github.io/logkompass/ ·
**Code:** https://github.com/SwitchmanPlay/logkompass

A small, end-to-end security project: put a fake SSH server on the public internet,
capture what attackers do, and turn it into a daily plain-English briefing and a
self-refreshing dashboard — all on free infrastructure.

---

## The problem

LogKompass began as a tool that summarised the SSH auth log of one hardened server.
On a properly locked-down box that log is nearly empty — SSH is on a non-standard
port, so almost nothing reaches it. The daily summary was, in effect, *"nothing
happened again."* Technically fine, but it demonstrated nothing and produced no
interesting data.

So I inverted it: instead of hiding, **expose an intentional port 22 on a disposable
machine and record the flood.**

## What I built

```
             ┌────────────────────────────────────────────────────┐
attackers ──▶│  Sensor VM (Oracle Always Free, isolated network)   │
   :22       │                                                     │
             │  Cowrie honeypot  ──cowrie.json──▶  LogKompass       │
             │  (fake shell)                      collect (15 min)  │
             │                                        │             │
             │  real admin SSH, high port             ▼             │
             │  (attackers never see it)          SQLite ──▶ daily  │
             │                                    aggregate + GeoIP │
             │                                        │             │
             └────────────────────────────────────────┼────────────┘
                                                       ▼
                          resilient LLM chain ──▶ 5-line briefing ──▶ Telegram
                                                       │
                    GitHub Actions (every 6 h) ──▶ GitHub Pages dashboard
```

- **Cowrie** answers port 22 with an emulated shell; attackers "log in" and run
  commands, but never touch a real system. Real admin SSH lives on a separate high
  port, on a separate cloud network — the trap can't endanger anything.
- **LogKompass** ingests Cowrie's events every 15 minutes, capturing the usernames,
  **passwords**, and **commands** attackers use, and enriches each source IP with
  country and network (GeoIP).
- A **chain of free LLMs** turns the day's aggregate into five plain lines. Detection
  is pure Python with tests; the model only writes prose, and its output is checked:
  a model that leaks its reasoning or states an IP, date, count or severity the data
  does not support is skipped to the next one, and a deterministic template is the
  final safety net.
- A **GitHub Actions** job rebuilds the public dashboard every 6 hours, reaching the
  sensor through a **dedicated key locked to a single read-only command** — the
  honeypot holds no credentials of its own.

## Results (first ~3 days)

The premise held immediately: the first real attacker arrived within minutes.

| | |
|---|---|
| **Events captured** | **~39,700** |
| **Distinct attacker IPs** | **309** |
| **Commands run in the fake shell** | **~10,500** |
| **Time-to-first-attack** | minutes |

**What the data shows**

- **A botnet, not people.** Most traffic came from a tight cluster of Bulgarian IPs
  (`109.160.32.x`, ASN *TechTies Inc.*), each hitting the sensor thousands of times —
  the signature of a single automated campaign spread across a subnet. Other volume
  came from the US and the Philippines.
- **Credential stuffing from a dictionary.** The most-tried logins were classic
  defaults — `support/support`, `root/123456`, `admin/admin`, `root/111111` — the
  same lists baked into IoT/Linux botnet malware.
- **Automated infection attempts.** Once "inside", attackers ran reconnaissance
  (`uname -s -v -n -r -m`), manipulated `PATH`, and wrote and executed shell scripts
  to stage a next-stage payload — exactly the behaviour of a self-propagating worm.
- **A real anomaly, surfaced automatically.** Once a baseline built up, the briefing
  flagged the *first successful login from a new country* as high-severity — the kind
  of signal that matters on a real server.

## Engineering highlights

- **Cloud + networking:** provisioned an isolated VM, opened only the ports needed,
  moved admin SSH off 22 with an `iptables` redirect, and hardened the host.
- **Test-driven ingestion:** the new Cowrie collector and its data-model changes were
  written test-first, with an additive database migration.
- **Untrusted LLM output:** validated against the data, with a multi-model fallback
  chain and a deterministic template, after a real reasoning leak in production.
- **Threat intel:** GeoIP enrichment (country + ASN) turns raw IPs into "who and
  where."
- **Security-conscious automation:** the CI refresh uses a throwaway key restricted
  to one forced command, so a public-facing honeypot never holds push credentials.
- **Shipped:** dashboard on GitHub Pages, data refreshed on a schedule, daily briefing
  to Telegram.

## What went wrong: 68 days without AI

From 17 October to 23 December 2026 no model wrote a usable briefing. On 67 of these 68
days in a row the template stood in, and the one model answer, for 18 October, was leaked
reasoning. From 20 to 30 October every model refused the prompt with HTTP 400, because duplicate
findings had made it too large. That was fixed on 31 October, and then the chain failed for
three other reasons at once, day after day:

- The first model had been retired (HTTP 404).
- Two models shared a free pool that was rate-limited every morning (HTTP 429).
- The last one spent its whole limit of 700 tokens on thinking and returned an empty answer.
  With thinking switched off, the same model writes a valid briefing in about a second.

Nobody noticed, because the pipeline hid it well:

- The message blamed "failed validation" even when no model had answered at all.
- The real errors were only printed to the server's journal, not stored with the digest.
- The dashboard removed the fallback notice and kept the heading "Latest AI briefing"
  with a hard-coded model name.

The fallback did its job, the reporting around it did not. Now every attempt is stored
with its outcome, the owner is warned from the second template day in a row, the health
check fails, and the dashboard names who wrote the briefing and when a model last did.
A silent fallback is an outage without an alarm.

## Stack

Python · SQLite · Cowrie · systemd · Oracle Cloud (Always Free) · GeoIP2 ·
OpenRouter LLMs · GitHub Actions · GitHub Pages · matplotlib

---

*Numbers are a rolling snapshot and keep growing; see the
[live dashboard](https://switchmanplay.github.io/logkompass/) for current figures and
[docs/honeypot.md](honeypot.md) for the technical detail.*
