"""The PageRenderer adapters: a static HTML page and a status.json, both deterministic.

The HTML has no JavaScript at all. Every piece of text that comes from the config or the
state goes through html.escape, and a Content-Security-Policy (with the hash of the one inline
style) blocks scripts even if escaping were ever missed.
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
from datetime import datetime

from upwatch.models import CheckResult
from upwatch.ports import StatusPage, TargetView

PROJECT_URL = "https://github.com/matheuscsmello7567/upwatch"

CSS = """
:root{color-scheme:light dark;--bg:#f7f7f5;--card:#fff;--text:#1d1f21;--muted:#5f6368;
--line:#e3e3df;--up:#1a7f37;--down:#c62828;--warn:#b26a00;--none:#9aa0a6}
@media (prefers-color-scheme:dark){:root{--bg:#121314;--card:#1c1d1f;--text:#e8eaed;
--muted:#a0a4a8;--line:#2e3033;--up:#3fb950;--down:#f85149;--warn:#d29922;--none:#6e7681}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
font:16px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:46rem;margin:0 auto;padding:2.5rem 1rem 3rem}
h1{font-size:1.6rem;margin:0 0 .25rem}
.overall{margin:0 0 2rem;font-weight:600}
.overall.up{color:var(--up)}.overall.down{color:var(--down)}.overall.warn{color:var(--warn)}
ul.targets{list-style:none;margin:0;padding:0;display:grid;gap:1rem}
.target{background:var(--card);border:1px solid var(--line);border-radius:.75rem;
padding:1rem 1.25rem}
.head{display:flex;align-items:center;gap:.6rem}
.head h2{font-size:1.1rem;margin:0;flex:1;overflow-wrap:anywhere}
.badge{font-size:.8rem;font-weight:600;padding:.1rem .6rem;border-radius:1rem;color:#fff;
background:var(--none)}
.up .badge{background:var(--up)}.down .badge{background:var(--down)}
.flapping .badge{background:var(--warn)}
.url{margin:.25rem 0 0;color:var(--muted);font-size:.85rem;overflow-wrap:anywhere}
dl{display:grid;grid-template-columns:repeat(auto-fit,minmax(8rem,1fr));gap:.5rem;margin:.9rem 0}
dl div{margin:0}dt{color:var(--muted);font-size:.8rem}
dd{margin:0;font-variant-numeric:tabular-nums}
.bars{display:flex;gap:2px;height:1.75rem;margin:0;padding:0;list-style:none}
.bars li{flex:1;border-radius:2px;background:var(--none)}
.bars li.ok{background:var(--up)}.bars li.fail{background:var(--down)}
.legend{margin:.3rem 0 0;color:var(--muted);font-size:.8rem}
.error{margin:.6rem 0 0;color:var(--down);font-size:.9rem}
footer{margin-top:2.5rem;color:var(--muted);font-size:.85rem}
footer a{color:inherit}
""".strip()

CSS_HASH = base64.b64encode(hashlib.sha256(CSS.encode()).digest()).decode("ascii")
CSP = f"default-src 'none'; style-src 'sha256-{CSS_HASH}'; base-uri 'none'; form-action 'none'"

_LABELS = {"up": "Up", "down": "Down", "flapping": "Unstable", "unknown": "Checking"}


def _e(text: str) -> str:
    return html.escape(text, quote=True)


def _when(moment: datetime | None) -> str:
    return "-" if moment is None else moment.strftime("%Y-%m-%d %H:%M UTC")


def _percent(value: float | None) -> str:
    return "-" if value is None else f"{value:.2f}%"


def _overall(targets: tuple[TargetView, ...]) -> tuple[str, str]:
    down = sum(view.status == "down" for view in targets)
    if down:
        return "down", f"{down} of {len(targets)} down"
    if all(view.status == "up" for view in targets):
        return "up", "All systems up"
    if any(view.status == "flapping" for view in targets):
        return "warn", "Some systems are unstable"
    return "warn", "Waiting for the first checks"


def _bar(result: CheckResult) -> str:
    if result.ok:
        detail = f"{result.latency_ms} ms"
        css = "ok"
    else:
        detail = result.error.description if result.error is not None else "failed"
        css = "fail"
    return f'<li class="{css}" title="{_e(_when(result.checked_at))} · {_e(detail)}"></li>'


def _target(view: TargetView) -> str:
    last = view.last
    latency = "-" if last is None or last.latency_ms is None else f"{last.latency_ms} ms"
    parts = [
        f'<li class="target {_e(view.status)}">',
        '<div class="head"><h2>'
        f'{_e(view.name)}</h2><span class="badge">{_LABELS[view.status]}</span></div>',
    ]
    if view.shown_url is not None:
        parts.append(f'<p class="url">{_e(view.shown_url)}</p>')
    parts.append(
        "<dl>"
        f"<div><dt>Response</dt><dd>{latency}</dd></div>"
        f"<div><dt>Uptime 24 h</dt><dd>{_percent(view.uptime_24h)}</dd></div>"
        f"<div><dt>Uptime 7 d</dt><dd>{_percent(view.uptime_7d)}</dd></div>"
        f"<div><dt>Status since</dt><dd>{_e(_when(view.since))}</dd></div>"
        "</dl>"
    )
    if view.recent:
        up = sum(result.ok for result in view.recent)
        parts.append(
            '<ol class="bars" aria-hidden="true">'
            + "".join(_bar(result) for result in view.recent)
            + "</ol>"
            f'<p class="legend">Last {len(view.recent)} checks, oldest first: '
            f"{up} up, {len(view.recent) - up} down.</p>"
        )
    if last is not None and not last.ok and last.error is not None:
        parts.append(f'<p class="error">Last error: {_e(last.error.description)}</p>')
    parts.append("</li>")
    return "".join(parts)


class HtmlRenderer:
    filename = "index.html"

    def render(self, page: StatusPage) -> str:
        overall_class, overall_text = _overall(page.targets)
        title = _e(page.title)
        return (
            "<!doctype html>\n"
            '<html lang="en">\n<head>\n<meta charset="utf-8">\n'
            '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
            f'<meta http-equiv="Content-Security-Policy" content="{CSP}">\n'
            '<meta name="referrer" content="no-referrer">\n'
            '<meta http-equiv="refresh" content="300">\n'
            f"<title>{title}</title>\n<style>{CSS}</style>\n</head>\n<body>\n<main>\n"
            f'<header><h1>{title}</h1><p class="overall {overall_class}">'
            f"{overall_text}</p></header>\n"
            '<ul class="targets">\n'
            + "\n".join(_target(view) for view in page.targets)
            + "\n</ul>\n"
            f"<footer>Updated {_e(_when(page.generated_at))} by "
            f'<a href="{PROJECT_URL}">upwatch</a>.</footer>\n'
            "</main>\n</body>\n</html>\n"
        )


def _round(value: float | None) -> float | None:
    return None if value is None else round(value, 2)


class JsonRenderer:
    filename = "status.json"

    def render(self, page: StatusPage) -> str:
        document = {
            "title": page.title,
            "generated_at": _when(page.generated_at),
            "targets": [
                {
                    "id": view.id,
                    "name": view.name,
                    "url": view.shown_url,
                    "status": view.status,
                    "since": None if view.since is None else _when(view.since),
                    "last_checked": None if view.last is None else _when(view.last.checked_at),
                    "latency_ms": None if view.last is None else view.last.latency_ms,
                    "uptime_24h": _round(view.uptime_24h),
                    "uptime_7d": _round(view.uptime_7d),
                }
                for view in page.targets
            ],
        }
        return json.dumps(document, sort_keys=True, ensure_ascii=False, indent=2) + "\n"
