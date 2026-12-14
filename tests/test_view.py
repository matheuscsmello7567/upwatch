from __future__ import annotations

from datetime import UTC, datetime, timedelta

from upwatch.models import (
    CheckResult,
    Config,
    ErrorKind,
    Settings,
    Snapshot,
    Status,
    Target,
    TargetState,
)
from upwatch.view import RECENT_CHECKS, build_page

NOW = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)
API = Target(id="api", name="API", url="https://user:pw@api.example/health?token=x", show_url=True)
SITE = Target(id="site", name="Site", url="https://site.example/")
CONFIG = Config(targets=(API, SITE), settings=Settings(title="Acme"))


def checks(target_id: str, oks: list[bool], every: timedelta) -> tuple[CheckResult, ...]:
    """Results ending at NOW, oldest first."""
    count = len(oks)
    return tuple(
        CheckResult(
            target_id,
            NOW - every * (count - 1 - index),
            ok=ok,
            latency_ms=100 + index if ok else None,
            status_code=200 if ok else None,
            error=None if ok else ErrorKind.TIMEOUT,
        )
        for index, ok in enumerate(oks)
    )


def test_targets_keep_the_config_order_and_the_title() -> None:
    page = build_page(CONFIG, Snapshot(), NOW)
    assert page.title == "Acme"
    assert page.generated_at == NOW
    assert [view.id for view in page.targets] == ["api", "site"]


def test_a_target_never_checked_is_unknown_with_no_numbers() -> None:
    view = build_page(CONFIG, Snapshot(), NOW).targets[1]
    assert view.status == "unknown"
    assert view.last is None
    assert view.uptime_24h is None
    assert view.uptime_7d is None
    assert view.recent == ()


def test_the_url_is_shown_only_when_asked_and_always_redacted() -> None:
    page = build_page(CONFIG, Snapshot(), NOW)
    assert page.targets[0].shown_url == "https://api.example/health?token=***"
    assert page.targets[1].shown_url is None


def test_uptime_counts_only_checks_inside_each_window() -> None:
    hourly = checks("site", [False] * 24 * 6 + [True] * 23 + [False], timedelta(hours=1))
    page = build_page(CONFIG, Snapshot(history={"site": hourly}), NOW)
    view = page.targets[1]
    # Last 24 h: the 24 checks after NOW - 24 h exclusive -> 23 up of 24.
    assert view.uptime_24h == 23 / 24 * 100
    # Last 7 days: 7 * 24 = 168 checks -> 23 up.
    assert view.uptime_7d == 23 / 168 * 100


def test_the_last_check_and_recent_bars_come_from_history() -> None:
    history = checks("site", [True] * (RECENT_CHECKS + 5), timedelta(minutes=10))
    state = TargetState(status=Status.UP, since=NOW - timedelta(days=1))
    page = build_page(CONFIG, Snapshot(states={"site": state}, history={"site": history}), NOW)
    view = page.targets[1]
    assert view.last == history[-1]
    assert view.recent == history[-RECENT_CHECKS:]
    assert view.status == "up"
    assert view.since == NOW - timedelta(days=1)


def test_flapping_shows_as_its_own_status() -> None:
    state = TargetState(status=Status.UP, flapping=True)
    view = build_page(CONFIG, Snapshot(states={"site": state}), NOW).targets[1]
    assert view.status == "flapping"
    assert view.flapping
