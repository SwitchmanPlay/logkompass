# LogKompass

SSH authentication log triage for a single small server. Deterministic rules find the
signal, an LLM writes five lines of English, systemd runs it every 15 minutes,
SQLite keeps the history. No agent, no cloud log pipeline.

## 🍯 Live SSH honeypot

LogKompass also runs as the front end of a real **SSH honeypot**: a public port 22
answered by [Cowrie](https://github.com/cowrie/cowrie), capturing the passwords and
commands attackers use. It geolocates them, writes a daily briefing, and shows it all on
a dashboard that is rebuilt every 6 hours and says whether a model or the template wrote
the latest briefing.

**▶ [Live dashboard](https://switchmanplay.github.io/logkompass/)** ·
**📄 [Case study](docs/case-study.md)** ·
**🔧 [Architecture & findings](docs/honeypot.md)**

[![LogKompass honeypot dashboard — loudest attacker IPs by country](https://switchmanplay.github.io/logkompass/findings/chart_ips.png)](https://switchmanplay.github.io/logkompass/)

<sub>Live attacker traffic — click the chart for the full dashboard.</sub>

The model is pluggable and tried in order: a local Qwen3 27B over the LAN or Tailscale
first, a free hosted model second, a deterministic template third. Whichever one wrote
the message is recorded in the `digests` table and printed with the digest, so "local" is a
verifiable claim rather than a README promise.

```
journald -> parse -> SQLite -> rules -> 24h aggregate (JSON) -> LLM -> 5 lines -> Telegram
```

Built around one rule: **the model never decides anything.** Detection is pure Python
with unit tests. The model only turns an already-computed summary into prose, and if it
is unreachable or states something the data does not support, a deterministic template
writes the digest instead and says why.

## Why this exists

A public SSH port collects a few thousand credential-stuffing attempts a day. Reading
`journalctl` is useless at that volume, and hosted SIEM tooling is absurd for one box.
This is the small version that actually gets read: one message a day that says whether
anything changed.

## What it does

- Reads sshd events from journald with a saved cursor, or from `auth.log` or Cowrie's
  JSON log with byte offset and inode tracking. Re-running it inserts nothing new, and a
  backlog, a half-written line or a log rotation loses nothing as long as the rotated
  file is still there uncompressed. If it is not, `collect` reports `lost_tail`.
- Parses 9 event kinds across Debian/Ubuntu and RHEL/Oracle Linux wording. Genuinely
  unmatched lines are kept in an `other` bucket and counted, so the parse rate is a
  visible metric instead of a silent gap.
- Classifies systemd and PAM lifecycle chatter (`Started OpenSSH server daemon`,
  `session opened for user`, `Server listening on`) as `ignored`: understood, stored,
  but not authentication. Those lines are excluded from the rules and from the digest
  totals. Without this the parse rate reads as a parser failure when the parser is fine
  — on the reference Oracle Linux 9 host it was the difference between 0.38 and 1.0.
- Keeps the operator's own addresses (`rules.owner_ips`) out of top talkers and top
  usernames, so the digest cannot introduce you as the loudest attacker. Findings from
  those addresses are kept but tagged `"owner": true`, and the 7-day baseline is
  filtered the same way.
- Enriches IPs with country and ASN from local MaxMind GeoLite2 files. Offline, no API.
- Runs 7 rules, severity `info` to `high`, each with tests for the firing and the
  near-miss case. Findings belong to a UTC day and are recomputed from all of its events,
  so running the rules more often never adds copies.
- Aggregates a day into a small JSON object and asks the model for exactly five lines.
- Sends to Telegram, silent during quiet hours.

### Rules

| id | severity | fires when |
| --- | --- | --- |
| `R01_burst` | medium | >= 20 failures from one IP inside a 10 minute sliding window |
| `R02_user_spray` | medium | one IP tried >= 8 distinct usernames |
| `R03_high_value_user` | low | attempts against `root`, `admin`, `oracle`, `postgres`, `jenkins`, `git` |
| `R04_success_after_failures` | high | a login succeeded from an IP that failed >= 3 times in the previous hour |
| `R05_new_country_success` | high | first successful login from that country within the retention window |
| `R06_new_key_fingerprint` | high | successful publickey login with a fingerprint not seen within the retention window |
| `R07_protocol_noise` | info | >= 5 key exchange failures or malformed banners from one IP |

R01 to R03 and R07 describe the background noise. R04 to R06 are the ones worth a
notification: on a correctly configured host they should only ever fire for the owner.
History for R05 and R06 only looks at earlier days, so today's own events cannot
normalise today's detection and re-running the rules is stable.

## Example digest

On a honeypot the briefing tells what attackers were after:

```
Today: 3778 visits from 140 addresses, about as busy as usual.

What they wanted: They looked for Telegram login files to take over accounts and checked for
a running crypto miner with "ps | grep '[Mm]iner'".

Logins they tried: The password "123456" was tried 204 times, and "root" was tried 1148 times.

Odd find: Odd guest of the day: someone knocked as "claude", the name of an AI tool, 22 times.

For you: Nothing to do. All of this happened inside the trap, not on a real system.
```

On a normal server it stays a short security summary:

```
LogKompass canary-01, 2026-09-20

4193 auth events from 212 IPs, 18 percent above the 7-day average.
Loudest source 198.51.100.x, NL, Example Hosting, 890 attempts, first seen 14 Sep.
Mostly password guessing against root, admin and ubuntu across 14 usernames.
High: accepted login from a new country, AT, user danya, key auth. Looks like you.
No action needed. Password auth stays open by design on this host.

model: qwen3-27b via local-qwen3, 6.4 s
```

The IPs in this README are masked or from documentation ranges. `--mask` masks the
output of `digest`, `aggregate` and `stats`. The honeypot dashboard is the exception: it
shows full attacker addresses on purpose, see [Privacy](#privacy-and-retention).

## Install

```bash
git clone https://github.com/SwitchmanPlay/logkompass.git
cd logkompass
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
cp config.example.toml config.toml   # edit paths and providers
.venv/bin/logkompass --config config.toml probe
```

Runtime dependencies: none. Python 3.11+ standard library only, `geoip2` is an optional
extra. That is deliberate, the target is a 1 GB free-tier VM.

## Usage

```bash
logkompass collect                     # pull new lines from journald
logkompass rules --since 24h           # recompute the findings of every day this touches
logkompass aggregate --day today       # the JSON the model gets to see
logkompass digest --day today --notify telegram
logkompass probe                       # health check: logs, db, digests, geoip, notify, models
logkompass stats --mask                # totals, parse rate, top talkers
logkompass prune                       # by hand only: delete what is older than retention_days
```

```bash
python tools/model_check.py --list --config config.toml   # free models, and yours that are gone
python tools/clean_findings.py --config config.toml       # once after upgrading, dry run first
```

Deployment is `sudo bash scripts/deploy.sh`: service user, venv, systemd timer every 15
minutes, digest timer at 07:05. Nothing is deleted unless you run `prune` yourself, but IP addresses older than 12 months are masked every night. Server setup for a fresh Ubuntu host is
`scripts/bootstrap_canary.sh`. Both are idempotent.

- [docs/oracle-cloud.md](docs/oracle-cloud.md) for the Oracle Cloud Always Free walkthrough,
  including the iptables trap that silently drops traffic on Ubuntu images.
- [docs/model-providers.md](docs/model-providers.md) for local vs hosted models and the
  three deployment shapes.

## Model layer

Providers are an ordered list. The first one that answers wins, everything is
OpenAI-compatible, and which path ran is written into the `digests` table.

```toml
[[llm.providers]]
name = "local-qwen3"
base_url = "http://100.x.y.z:8081/v1"     # llama.cpp / vLLM on your own machine
model = "qwen3-27b"
extra_body = { chat_template_kwargs = { enable_thinking = false } }

[[llm.providers]]
name = "openrouter-free"
base_url = "https://openrouter.ai/api/v1"
model = "google/gemma-4-31b-it:free"
api_key = "env:OPENROUTER_API_KEY"
```

Three guards around the model output:

1. **Shape.** Five usable lines, markdown bullets stripped, absurd lengths rejected. Anything
   after the fifth line is cut off.
2. **Grounding.** Every IP, date, number and percentage in the answer must match the
   aggregate, and so must the trend and the common country names. The event total has to
   be there, links and shell commands are refused, and "no high-severity findings" is only
   accepted when that is true. A model that invents an attacker is worse than no model,
   so the answer is discarded. This checks that a number exists in the data, not that the
   sentence around it uses it correctly.
3. **Fallback.** On failure a deterministic template writes the same five lines from the
   same JSON. The message says how many models failed to answer and how many answers were
   rejected, and the `digests` table keeps each attempt with its reason. From the second
   template day in a row the message carries a warning and `probe` fails.

On a honeypot the raw commands never reach the model. Fixed patterns in
[`logkompass/story.py`](logkompass/story.py) turn them into sentences written there, and only
short, plain user names and passwords that came from two or more addresses are quoted, plus a
fixed list of known service names such as "minecraft". Each line of the answer is then checked against the facts for that line: quoted strings, numbers,
which count belongs to which name, and topics such as Telegram or crypto mining. Free wording
around the facts is not checked.

Attackers choose the usernames that end up in the prompt. Anything that is not a short,
plain name is replaced by a placeholder first, and the prompt declares all strings data.

Only the aggregate is ever sent to a model: counts, top talkers, countries, findings.
No raw log lines, no usernames beyond the top few, and `mask_ips = true` truncates IPs
before they leave the host. With the local provider nothing leaves the network at all.

## Privacy and retention

IP addresses are personal data under GDPR. The public honeypot has recorded since 27
September 2026. It keeps full addresses for 12 months. After that a nightly job masks them
(`203.0.113.x`) in the database, including the raw lines and typed commands, and in Cowrie's
log files; the encrypted copy on a PC follows with its next runs. The events and everything
else in them stay. To delete whole events there is `prune`, which nothing runs on its own. If you run this on your own
server, choose periods you can justify. Secrets exist only as `env:NAME` references, and the
database is in `.gitignore`.

The public honeypot dashboard shows full source addresses of the loudest attackers. They
come only from a machine that exists to be attacked, and naming them is the point of that
page. Nothing from a regular server is published.

## Tests

```bash
.venv/bin/pytest -q
```

Covers the parser against two real-world fixtures, Debian/Ubuntu and Oracle Linux 9
with OpenSSH 9.8 (>95 percent parse rate on both, last octet masked), every rule firing
and not firing, idempotent inserts, history scoping, config validation including typo
rejection, the provider fallback chain, the fact check on model output, log rotation,
the dashboard build, a golden digest, and the CLI end to end. No network, no real log files, no real model: transports, log
readers and GeoIP readers are injected.

## Limits

- Single host. Multi-host would need a collector protocol, not a bigger SQLite file.
- No blocking. It watches, it does not firewall. fail2ban would poison the dataset, and
  the point is measurement.
- GeoIP is country and ASN only, city data is noise at this resolution.
- The digest is best effort prose. The database is the source of truth. The fifth line
  is a model-written recommendation, not a rule result.
- Trend comparisons are suppressed until `rules.baseline_min_days` days of history
  exist. A "25 percent below the 7-day average" claim built from three days is noise
  dressed as a metric.
- The `ignored` bucket is a curated allowlist of known-benign wording. A new distro or
  OpenSSH release can move a line back into `other`; that is the intended failure mode,
  since `other` is visible and silent misclassification would not be.

MIT licensed.
