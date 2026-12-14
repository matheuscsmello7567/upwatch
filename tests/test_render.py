from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from upwatch.models import CheckResult, ErrorKind
from upwatch.ports import StatusPage, TargetView
from upwatch.render import CSP, CSS, HtmlRenderer, JsonRenderer

GOLDEN = Path(__file__).parent / "golden"
NOW = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)


def result(minutes_ago: int, ok: bool, error: ErrorKind | None = None) -> CheckResult:
    return CheckResult(
        "x",
        NOW - timedelta(minutes=minutes_ago),
        ok=ok,
        latency_ms=210 if ok else None,
        status_code=200 if ok else 503,
        error=None if ok else (error or ErrorKind.HTTP_STATUS),
    )


def view(
    name: str = "Site",
    status: str = "up",
    *,
    shown_url: str | None = None,
    recent: tuple[CheckResult, ...] = (),
    uptime: float | None = None,
) -> TargetView:
    return TargetView(
        id=name.lower(),
        name=name,
        shown_url=shown_url,
        status=status,
        flapping=status == "flapping",
        since=NOW - timedelta(hours=5) if status != "unknown" else None,
        last=recent[-1] if recent else None,
        uptime_24h=uptime,
        uptime_7d=uptime,
        recent=recent,
    )


SAMPLE = StatusPage(
    title="Acme status",
    generated_at=NOW,
    targets=(
        view("Website", "up", recent=(result(20, True), result(10, True)), uptime=100.0),
        view(
            "API",
            "down",
            shown_url="https://api.example/health?token=***",
            recent=(result(20, True), result(10, False, ErrorKind.TIMEOUT)),
            uptime=96.551724,
        ),
        view("Previews", "flapping", recent=(result(10, False), result(0, True)), uptime=50.0),
        view("Staging", "unknown"),
    ),
)


@pytest.mark.parametrize(
    ("renderer", "golden"),
    [(HtmlRenderer(), "index.html"), (JsonRenderer(), "status.json")],
)
def test_output_matches_the_golden_file_byte_for_byte(
    renderer: HtmlRenderer | JsonRenderer, golden: str
) -> None:
    """Regenerate on purpose with UPWATCH_UPDATE_GOLDEN=1 and review the diff."""
    rendered = renderer.render(SAMPLE)
    path = GOLDEN / golden
    if os.environ.get("UPWATCH_UPDATE_GOLDEN") == "1":  # pragma: no cover - maintenance only
        path.write_text(rendered, encoding="utf-8", newline="\n")
    assert rendered == path.read_text(encoding="utf-8")
    assert renderer.filename == golden


def test_rendering_twice_gives_the_same_bytes() -> None:
    assert HtmlRenderer().render(SAMPLE) == HtmlRenderer().render(SAMPLE)


def test_text_from_the_config_is_escaped() -> None:
    evil = '<script>alert("x")</script>'
    page = StatusPage(
        title=f"T {evil}",
        generated_at=NOW,
        targets=(view(evil, "up", shown_url='https://a.example/"><img src=x onerror=alert(1)>'),),
    )
    out = HtmlRenderer().render(page)
    assert "<script" not in out
    assert "<img" not in out
    assert "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;" in out
    assert "&quot;&gt;&lt;img src=x onerror=alert(1)&gt;" in out


def test_the_page_has_no_script_and_a_policy_that_forbids_one() -> None:
    out = HtmlRenderer().render(SAMPLE)
    assert "<script" not in out
    assert f'content="{CSP}"' in out
    assert "default-src 'none'" in CSP
    assert "script-src" not in CSP  # falls back to default-src 'none'


def test_the_policy_allows_exactly_the_inline_style_on_the_page() -> None:
    out = HtmlRenderer().render(SAMPLE)
    style = re.search(r"<style>(.*?)</style>", out, re.DOTALL)
    assert style is not None
    digest = base64.b64encode(hashlib.sha256(style.group(1).encode()).digest()).decode()
    assert style.group(1) == CSS
    assert f"'sha256-{digest}'" in CSP


@pytest.mark.parametrize(
    ("statuses", "css", "text"),
    [
        (("up", "up"), "up", "All systems up"),
        (("up", "down", "down"), "down", "2 of 3 down"),
        (("up", "flapping"), "warn", "Some systems are unstable"),
        (("up", "unknown"), "warn", "Waiting for the first checks"),
    ],
)
def test_the_headline_sums_up_the_targets(statuses: tuple[str, ...], css: str, text: str) -> None:
    page = StatusPage(
        title="S",
        generated_at=NOW,
        targets=tuple(view(f"T{index}", status) for index, status in enumerate(statuses)),
    )
    assert f'<p class="overall {css}">{text}</p>' in HtmlRenderer().render(page)


def test_bars_explain_each_check_and_the_legend_counts_them() -> None:
    out = HtmlRenderer().render(SAMPLE)
    assert '<li class="ok" title="2026-12-14 11:40 UTC · 210 ms"></li>' in out
    assert '<li class="fail" title="2026-12-14 11:50 UTC · timed out"></li>' in out
    assert "Last 2 checks, oldest first: 1 up, 1 down." in out


def test_a_failed_bar_without_an_error_kind_still_says_failed() -> None:
    odd = CheckResult("x", NOW, ok=False)
    out = HtmlRenderer().render(
        StatusPage(title="S", generated_at=NOW, targets=(view("A", "down", recent=(odd,)),))
    )
    assert "· failed" in out
    assert "Last error" not in out


def test_the_last_error_is_shown_for_a_failing_target() -> None:
    out = HtmlRenderer().render(SAMPLE)
    assert '<p class="error">Last error: timed out</p>' in out


def test_the_url_line_appears_only_when_a_url_is_shown() -> None:
    out = HtmlRenderer().render(SAMPLE)
    assert out.count('<p class="url">') == 1


def test_status_json_hides_urls_unless_shown_and_rounds_numbers() -> None:
    data = json.loads(JsonRenderer().render(SAMPLE))
    by_id = {item["id"]: item for item in data["targets"]}
    assert by_id["website"]["url"] is None
    assert by_id["api"]["url"] == "https://api.example/health?token=***"
    assert by_id["api"]["uptime_24h"] == 96.55
    assert by_id["staging"] == {
        "id": "staging",
        "name": "Staging",
        "url": None,
        "status": "unknown",
        "since": None,
        "last_checked": None,
        "latency_ms": None,
        "uptime_24h": None,
        "uptime_7d": None,
    }
    assert data["generated_at"] == "2026-12-14 12:00 UTC"
