<!--
  TEMPLATE CHECKLIST — delete this comment block when done.
  1. Replace every <PLACEHOLDER>.
  2. Fix the CI badge URL (OWNER/REPO).
  3. Record a GIF (ScreenToGif / Peek) into docs/demo.gif, or link a live demo.
  4. Keep the "Run" section to ONE command.
  4b. In .github/dependabot.yml, uncomment the ecosystem of this stack (uv or npm).
  4c. Python: commit uv.lock (CI runs `uv sync --locked`), put pytest in the `dev`
      group and align the CI matrix in ci.yml with `requires-python`.
  5. No personal data, no secrets — this repo is public.
  6. Fill in the repo page, which the README does not set:
       gh repo edit --description "<the sentence below>" --add-topic <lang> --add-topic <domain> ...
     (5 to 10 topics: language, framework, domain, kind of tool). At the first
     version, tag it (`git tag -a v0.1.0 -m "<name> 0.1.0"`) and publish a Release.
-->

# <Project name>

[![CI](https://github.com/OWNER/REPO/actions/workflows/ci.yml/badge.svg)](https://github.com/OWNER/REPO/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

> **<One sentence: the problem this solves and for whom.>**

![Demo](docs/demo.gif)

<!-- No GIF? Use a link instead: **Live demo:** https://... -->

## Stack

- <Language / framework> — <why, in a few words>
- <Database / external API / library>
- Tests: <pytest | vitest | jest> · Lint: <ruff | eslint> · CI: GitHub Actions

## Run

```bash
<one command, e.g. `uv run <app>`, `npm run dev`, or `docker compose up`>
```

<Prerequisites, if any: e.g. Python 3.12 + uv, or Node 22.>

## Test

```bash
<e.g. `uv run pytest` or `npm test`>
```

## Technical decisions

- **<Decision>** — <why; what was the trade-off; what was rejected>.
- **<Decision>** — <why>.

## License

[MIT](LICENSE)
