"""Turn the saved state into what the page may show. Pure: same input, same page."""

from __future__ import annotations

from datetime import datetime, timedelta

from upwatch.models import CheckResult, Config, Snapshot, TargetState
from upwatch.ports import StatusPage, TargetView
from upwatch.redact import redact_url

RECENT_CHECKS = 48


def _uptime(history: tuple[CheckResult, ...], now: datetime, window: timedelta) -> float | None:
    inside = [result for result in history if result.checked_at > now - window]
    if not inside:
        return None
    return sum(result.ok for result in inside) / len(inside) * 100


def build_page(config: Config, snapshot: Snapshot, now: datetime) -> StatusPage:
    views: list[TargetView] = []
    for target in config.targets:
        state = snapshot.states.get(target.id, TargetState())
        history = snapshot.history.get(target.id, ())
        views.append(
            TargetView(
                id=target.id,
                name=target.name,
                shown_url=redact_url(target.url) if target.show_url else None,
                status="flapping" if state.flapping else state.status.value,
                flapping=state.flapping,
                since=state.since,
                last=history[-1] if history else None,
                uptime_24h=_uptime(history, now, timedelta(hours=24)),
                uptime_7d=_uptime(history, now, timedelta(days=7)),
                recent=history[-RECENT_CHECKS:],
            )
        )
    return StatusPage(title=config.settings.title, generated_at=now, targets=tuple(views))
