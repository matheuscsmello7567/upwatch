# upwatch

[![CI](https://github.com/matheuscsmello7567/upwatch/actions/workflows/ci.yml/badge.svg)](https://github.com/matheuscsmello7567/upwatch/actions/workflows/ci.yml)
[![Monitor](https://github.com/matheuscsmello7567/upwatch/actions/workflows/monitor.yml/badge.svg)](https://github.com/matheuscsmello7567/upwatch/actions/workflows/monitor.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

> **An uptime monitor that runs free on a GitHub Actions schedule, tells you once when a site goes down (and once when it is back), and publishes a static status page, without ever showing the private URLs it watches. Standard library only.**

**Live page:** https://matheuscsmello7567.github.io/upwatch/

![The status page during the demo: one service down, one unstable](docs/demo.png)

## Demo

Two simulated hours on your machine, in a few seconds. A fake server on `127.0.0.1` plays a shop that never fails, an API that goes down for maintenance, a blog that keeps flapping and docs that get too slow:

```console
$ uv run python examples/demo.py
--- run 1 at 09:00 UTC
    Shop: ok 3 ms -> unknown
    API: ok 2 ms -> unknown
    ...
--- run 5 at 09:40 UTC
ALERT DOWN: API is failing (unexpected HTTP status) since 2026-12-14 09:40 UTC.
--- run 7 at 10:00 UTC
ALERT FLAPPING: Blog keeps going up and down; up/down alerts are paused until it settles (2026-12-14 10:00 UTC).
ALERT DOWN: Docs is failing (timed out) since 2026-12-14 10:00 UTC.
--- run 9 at 10:20 UTC
ALERT UP: API is back up (2026-12-14 10:20 UTC).
ALERT UP: Docs is back up (2026-12-14 10:20 UTC).
--- run 17 at 11:40 UTC
ALERT UP: Blog settled and is up (2026-12-14 11:40 UTC).
Page written to demo-site/index.html
```

Six alerts for two hours of trouble: the API failed four runs in a row and sent one DOWN and one UP; the blog flipped eight times and sent one FLAPPING and one "settled". The docs timed out twice (more than the 1 s timeout) and went DOWN and back UP.

## How it works

```
 schedule (every 10 min)
   │
   ├─ check job (read-only token)            ├─ publish job (can write, runs no project code)
   │   config ← UPWATCH_CONFIG secret        │   state.json + index.html + status.json
   │   state  ← status-data branch           │   → ONE commit, force-pushed to status-data
   │   upwatch run → alerts (Telegram/ntfy)  │   → GitHub Pages serves it
   │   → artifact: state.json + site/        │
```

Each run, for every target:

1. **Check** it with a hardened HTTP client (see the threat model) and judge the answer: any 2xx by default, or `expect_status`, plus optional `expect_text` in the body. A failure is retried once inside the run.
2. **Decide** with a small state machine ([`policy.py`](src/upwatch/policy.py)): DOWN after `fail_threshold` failed runs in a row, UP after `recover_threshold` good ones (one blip is not an outage). Each status is announced once. If the last 10 outcomes change between up and down 6 times or more, one FLAPPING alert goes out and up/down alerts pause until the target settles, then the settled state is announced.
3. **Alert** through the configured channel. If the channel fails, the alert stays in the state and goes out first on the next run (at most 20 are kept).
4. **Save** the state and the last 1008 checks per target (a week at 10 minutes) and **render** the page and `status.json`.

Without the `UPWATCH_CONFIG` secret the workflow checks the neutral public endpoints in [`examples/public.toml`](examples/public.toml); that is what the live page shows.

## Use it for your own sites

1. Fork or copy this repository (keep it public: scheduled Actions minutes are free there).
2. Write your config from [`examples/upwatch.example.toml`](examples/upwatch.example.toml) and save it as the repository secret **`UPWATCH_CONFIG`** (Settings → Secrets and variables → Actions). Target names are published on the page; URLs are not (unless you set `show_url = true`, and even then credentials and query values are removed).
3. For alerts, set `channel = "telegram"` and the secrets `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID`, or `channel = "ntfy"` and `NTFY_TOPIC_URL` (plus `NTFY_TOKEN` for a protected topic).
4. Run the **Monitor** workflow once by hand (Actions → Monitor → Run workflow); it creates the `status-data` branch. Then point GitHub Pages at it (Settings → Pages → Deploy from a branch → `status-data`, `/`).

Locally, keep the real config in `upwatch.local.toml` (git-ignored) and run `uv run upwatch run --config upwatch.local.toml`.

## Threat model

Who can do what, and what stops them:

| Threat | Defense |
| --- | --- |
| A target (or anyone who controls its DNS) points the monitor at internal services: `localhost`, the router, `10.x`, cloud metadata at `169.254.169.254` or Azure's `168.63.129.16` (GitHub runners are Azure VMs) | [`addresses.py`](src/upwatch/net/addresses.py) allows only globally routable unicast addresses. Loopback, private, link-local, CGNAT, multicast, reserved and metadata addresses are blocked, also when wrapped in IPv6 (`::ffff:127.0.0.1`, 6to4, Teredo, NAT64). A range opens only through `allow_networks`; a metadata address only when listed by itself. |
| DNS rebinding: the name resolves to a public IP for the check and to a private one for the connection | Each hop is resolved once, **every** answer must pass the policy, and the socket connects to that checked address. The certificate is still verified against the name (SNI and `Host` keep the real name). |
| A redirect to a private address, to `file:`/`javascript:`, from https to http, or with credentials | Every `Location` is parsed and judged again like a new URL; at most `max_redirects` hops. Basic auth from the config URL is never sent to another origin. |
| A server answers slowly, a byte at a time, or with a huge body | One deadline covers DNS, connect, TLS handshake, headers and body; a watchdog closes the socket when it passes, also in the middle of a handshake. At most 20 targets, so a run of all-timeouts still ends inside the job limit. Bodies stop at `max_body_kib` (declared length, chunked and close-delimited alike). |
| Man in the middle | TLS is always verified (TLS 1.2+); a context with verification off is refused in code, and the config has no switch for it. |
| Private URLs leak through the public repo: logs, artifacts, the page, `status.json`, the `status-data` branch, alerts, error messages | The state stores ids, names, timings and a fixed list of error kinds, never a URL. Errors are classified and their raw text dropped. Config errors name the key, never the value. Shown URLs lose user, password, query values and fragment. A test runs the whole service with a URL full of secrets and searches every output for them. |
| Script injection into the page through a target name, the title or a URL | Everything is escaped with `html.escape`; the page has no JavaScript, and a Content-Security-Policy with `default-src 'none'` and the hash of its one inline style blocks scripts anyway. |
| A target name starting with `::` injects a GitHub workflow command | Every log line starts with `check: `. |
| Alert storms | Hysteresis, one alert per status change, flapping detection, a capped retry queue. |
| Alert-channel secrets | Only from environment variables (Actions secrets); validated by shape, never printed. The Telegram token lives only in the request URL. |
| A compromised dependency | No runtime dependencies, and the scheduled job runs straight from `src/` on a pinned Python: nothing is built or downloaded from PyPI where the secrets are. Dev tools are locked in `uv.lock`; Actions are pinned to commit SHAs; pre-commit hooks frozen to SHAs; Dependabot waits 7 days before proposing a release. |
| The workflow token is abused | `permissions: {}` by default. The job that runs upwatch only reads. The job that pushes never runs project code and keeps the token out of `.git/config`. Fork pull requests get no secrets and do not trigger the monitor. |

Known and accepted:

- `allow_networks` applies to every target, so a hostile target could redirect into an opened range and read success or failure on the public page. Open a range only when the runner can reach it, and only for targets you trust.
- If the publish job fails, the next run starts from the last published state and may repeat an alert once per run until publishing works again (a red run that GitHub e-mails about).
- `zizmor` runs `--offline` in CI, so it does not confirm that a pinned SHA belongs to the tag in its comment; Dependabot updates the pins.
- A secret in the URL **path** cannot be told apart from a normal path: keep `show_url = false` (the default) for such URLs.

Out of scope: a malicious repository owner (they write the config), and availability of GitHub itself (if Actions is down, the monitor is too).

## Stack

- Python 3.12+ with the standard library only — `http.client`, `ssl`, `socket`, `ipaddress`, `tomllib`, `html`, `json`. Nothing to install at runtime, nothing to update.
- GitHub Actions (scheduler) and GitHub Pages (hosting), both free for public repositories.
- Tests: pytest + [trustme](https://github.com/python-trio/trustme) (a throwaway CA for TLS tests) · Types: mypy `--strict` · Lint: ruff · CI: GitHub Actions + zizmor.

## Run

```bash
uv run python examples/demo.py
```

Needs Python 3.12+ and [uv](https://docs.astral.sh/uv/). The page lands in `demo-site/index.html`.

## Test

```bash
uv run pytest
```

351 tests, 100% branch coverage, no network: only loopback sockets are allowed (a fixture refuses anything else), servers are fakes on `127.0.0.1`, TLS uses a test CA. Edge cases covered with real sockets: timeout, slow drip, DNS failure and slow DNS, rebinding, redirect to a private or metadata address, https→http, oversized bodies (declared, chunked, close-delimited, Content-Length next to chunked), untrusted and mismatched certificates, refused and dropped connections, garbage instead of HTTP, a flapping target.

Manual mutation testing: [`scripts/mutation.py`](scripts/mutation.py) breaks the code on purpose, one plausible bug at a time, and checks that a test fails. Results in [`docs/mutation-testing.md`](docs/mutation-testing.md).

## Why another monitor

There are excellent ones, and upwatch does not try to replace them:

- **[Uptime Kuma](https://github.com/louislam/uptime-kuma)** — the most popular: a web UI, dozens of notification channels, many check types. It needs a server running all the time, and a monitor on the same VPS as the sites goes down with them.
- **[Gatus](https://github.com/TwiN/gatus)** — config in YAML, rich conditions, great for GitOps. Also a service that needs a host.
- **[Upptime](https://github.com/upptime/upptime)** — the closest idea: GitHub Actions plus Pages. It commits on every run to the main branch (the history grows forever), opens issues for incidents and ships a full front-end.

upwatch exists because the case here is small and specific: a few sites on Render and a VPS, a phone alert when one falls, zero cost, and the monitor running somewhere else than the things it watches. Its difference is being small enough to read in one sitting (no dependencies), with a client that takes SSRF, DNS rebinding and leaks into public logs seriously, alerts that do not storm, and a history branch that is always one commit. If you need many check types or a UI, use one of the three above.

## Technical decisions

- **GitHub Actions + Pages instead of a service** — free in a public repository, and independent from Render and the VPS it watches (a monitor on the VPS cannot report the VPS falling). Trade-offs: GitHub may delay scheduled runs by some minutes, and it disables schedules in repositories with no activity for 60 days (it emails a warning first; re-enable in the Actions tab).
- **Standard library only** — `http.client` with a pinned socket gives exact control over DNS pinning and deadlines, which `requests`/`httpx` hide behind their pools; zero dependencies is also zero supply-chain surface at runtime.
- **Ports and adapters** — the monitor depends on `Checker`, `StateStore`, `Notifier`, `PageRenderer`, `Clock`, `Resolver` and `HttpClient` interfaces ([`ports.py`](src/upwatch/ports.py)); the CLI is the only place that picks the real ones, and the tests swap every one.
- **A watchdog thread for the deadline** — socket timeouts apply per read, so a server dripping one byte per second never trips them; closing the socket from a timer bounds the whole exchange.
- **Every DNS answer must pass, not just the first** — a mixed public/private answer is the classic rebinding setup.
- **State on a branch, force-pushed as one commit** — readable and auditable like any file, survives cache eviction, and never grows. `main` stays protected by required checks because nothing pushes to it automatically.
- **The writing job never runs project code** — the code that talks to untrusted servers runs with a read-only token; the job with `contents: write` only moves files.
- **Repository secrets, not an environment** — zizmor's auditor persona suggests a GitHub environment. Considered and declined: only the owner can push, fork pull requests never get secrets, and an environment would record a deployment every ten minutes.
- **Deterministic output** — sorted JSON, fixed time format, no randomness: the same state renders the same bytes, checked against golden files.
- **What was left out** — TCP/DNS/ping checks, multiple regions, a web UI, a PyPI package. The page is English; the owner's alerts are short enough not to need translation.

## License

[MIT](LICENSE)
