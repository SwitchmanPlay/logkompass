# Local model, hosted model, or both

The digest is the only place a model is involved, and it is optional: without any
provider the deterministic template still produces the same five lines. So this choice is
about prose quality and about what you can claim on a CV, not about whether the tool works.

## Recommendation

Configure **both**, local first. It costs nothing extra and it is the honest answer to
"what happens when your workstation is off".

```toml
[[llm.providers]]           # 1st: your own hardware
name = "local-qwen3"
base_url = "http://100.x.y.z:8081/v1"
model = "qwen3-27b"
extra_body = { chat_template_kwargs = { enable_thinking = false } }

[[llm.providers]]           # 2nd: free hosted, only used when the first is unreachable
name = "openrouter-gemma31"
base_url = "https://openrouter.ai/api/v1"
model = "google/gemma-4-31b-it:free"
api_key = "env:OPENROUTER_API_KEY"
max_tokens = 1500
```

A provider whose API key env var is missing is marked unavailable and skipped with a
reason, so the same config file works on a machine that has no key. Which provider
answered is stored per digest (`digests.path`, `provider`, `model`). `digests.status` says
how it went: `ai`, `rejected` (a model answered, but not usably), `unreachable` (none gave
any text), `not_configured` or `disabled`. `digests.errors` keeps the reason per model.

## Three deployment shapes

### A. Server calls your workstation (local primary)

The VPS reaches your machine over Tailscale or WireGuard and uses the 27B model you
already run on port 8081.

- Nothing leaves your hardware. Strongest privacy claim, and true, not marketing.
- Best prose, because a 27B model beats a small hosted free tier at summarising.
- Needs a tunnel, and the workstation has to be awake at 07:05. Install Tailscale on both
   sides and use the `100.x.y.z` address as `base_url`. Never expose port 8081 publicly.

### B. Workstation pulls the aggregate (local, no tunnel)

The VPS only produces JSON. Your machine fetches it over SSH and runs the digest locally:

```bash
bash scripts/pc_digest.sh danya@<public-ip> 2242 2026-09-20
```

- No inbound path to your model at all, no VPN to maintain.
- Manual or driven by a local scheduler, and Telegram delivery moves to your machine.
- Good default if you dislike tunnels. `--no-store` keeps the server database clean.

### C. Server calls a hosted free model (cloud primary)

- Fully unattended, works while everything of yours is powered off.
- The aggregate leaves your infrastructure. It contains attacker IPs, counts, countries,
  and your own usernames from successful logins. Set `mask_ips = true` to truncate IPs
  first. Free tiers also usually train on your data, and rate limits change without notice.
- Reasonable as the second provider, weak as the only one.

## Running the local model

With llama.cpp:

```bash
llama-server -m Huihui-Qwen3-27B-IQ4_XS.gguf --host 0.0.0.0 --port 8081 --ctx-size 8192
```

The digest prompt is small, roughly 1 to 2k tokens of JSON in and 150 out, so an 8k
context is plenty and IQ4_XS is fine. Bind to the Tailscale interface rather than
`0.0.0.0` if the machine is on an untrusted network.

**Qwen3 thinking mode.** Qwen3 emits `<think>` blocks by default, which wastes tokens and
breaks the five-line contract. Two defences, both already in place:
`extra_body.chat_template_kwargs.enable_thinking = false` in the request, and
`strip_thinking()` on the response for servers that ignore the switch.

## Prompt and guards

The system prompt asks for exactly five lines, plain text, max 30 words each, and forbids
numbers that are not in the JSON. `temperature = 0.0`. Then the output is checked
(`logkompass/grounding.py`):

1. Five usable lines after stripping markdown bullets, no leaked reasoning.
2. Every IP, date, number and percentage has to match the aggregate, the event total has
   to be mentioned, and the severity claim has to be true. Rounded numbers and number
   words ("4k", "dozens") are thrown away too.
3. On any failure the next provider gets its turn, and after the last one the template
   writes the digest. The message says how many models failed and how many answers were
   rejected.

The guards are why a rounding model degrades into a boring digest instead of a wrong one.
From the second template digest in a row the message carries a warning with the reasons,
and `logkompass probe` fails.

**Reasoning models on OpenRouter.** Thinking counts against `max_tokens`. If it uses them
up, the reply is an HTTP 200 with empty text and `finish_reason: length`. Switch it off
with `extra_body = { reasoning = { enabled = false } }`. If an OpenRouter model still runs into
the limit that way, the client asks once more with thinking switched off. A few models make reasoning
mandatory and answer that with HTTP 400; give those a higher `max_tokens` instead.

## Free hosted model IDs drift

OpenRouter renames and retires `:free` models regularly, so a hard-coded id will
eventually 404. The honeypot once went 68 days without a usable model answer, and one of its models
had disappeared by the end. What helps:

- Keep the local provider first in the chain. A retired hosted id then costs you nothing.
- List more than one hosted fallback, as in `config.example.toml`. The last one there,
  `openrouter/free`, is a router that picks any free model.
- See what is gone, without a key. A listed model can still be dead, only a real request
  (below) shows that:

```bash
python tools/model_check.py --list --config config.toml
```

- Find out which models pass right now. This sends each free model the real prompt, so it
  needs the API key, and prints config blocks for the ones that pass:

```bash
OPENROUTER_API_KEY=... python tools/model_check.py --limit 25
```

`logkompass probe` also names configured models that no longer exist, and reports which
provider answered.

**What leaves the host when a hosted model is used:** the aggregate only, i.e. counts,
top talker IPs, countries, ASNs and the top usernames. No raw log lines. That is still
your server's attack surface data going to a third party under their free-tier terms, so
set `notify.mask_ips = true` (or keep the local provider primary) if that matters. The
digest prints which provider wrote it, so this is always auditable after the fact.
