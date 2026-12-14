from __future__ import annotations

from datetime import UTC, datetime, timedelta

from upwatch.models import (
    AlertKind,
    Announced,
    CheckResult,
    ErrorKind,
    Settings,
    Status,
    TargetState,
)
from upwatch.policy import FLAP_EXIT_CHANGES, Rules, advance

START = datetime(2026, 12, 14, 9, 0, tzinfo=UTC)
DEFAULT = Rules(fail_threshold=2, recover_threshold=2, flap_window=10, flap_threshold=6)
TWITCHY = Rules(fail_threshold=1, recover_threshold=1, flap_window=10, flap_threshold=4)


def result(ok: bool, minute: int, error: ErrorKind = ErrorKind.TIMEOUT) -> CheckResult:
    return CheckResult(
        target_id="t",
        checked_at=START + timedelta(minutes=10 * minute),
        ok=ok,
        error=None if ok else error,
    )


def run(
    outcomes: str, rules: Rules = DEFAULT, state: TargetState | None = None
) -> tuple[TargetState, list[tuple[int, AlertKind, Announced]]]:
    """Feed a string of outcomes ('+' up, '-' down); collect (index, alert, previous)."""
    current = state or TargetState()
    alerts: list[tuple[int, AlertKind, Announced]] = []
    for index, char in enumerate(outcomes):
        decision = advance(current, result(char == "+", index), rules)
        if decision.alert is not None:
            alerts.append((index, decision.alert, decision.previous))
        current = decision.state
    return current, alerts


def test_coming_up_for_the_first_time_is_silent() -> None:
    state, alerts = run("++")
    assert alerts == []
    assert state.status is Status.UP
    assert state.announced is Announced.UP
    assert state.since == START + timedelta(minutes=10)


def test_one_success_is_not_enough_to_call_it_up() -> None:
    state, _ = run("+")
    assert state.status is Status.UNKNOWN


def test_going_down_alerts_once_however_long_it_stays_down() -> None:
    state, alerts = run("++------")
    assert alerts == [(3, AlertKind.DOWN, Announced.UP)]
    assert state.status is Status.DOWN
    assert state.since == START + timedelta(minutes=30)
    assert state.fail_streak == 6


def test_a_single_blip_is_not_an_outage() -> None:
    state, alerts = run("++-++-+")
    assert alerts == []
    assert state.status is Status.UP


def test_coming_back_sends_one_up_alert() -> None:
    state, alerts = run("++---++++")
    assert alerts == [(3, AlertKind.DOWN, Announced.UP), (6, AlertKind.UP, Announced.DOWN)]
    assert state.status is Status.UP
    assert state.announced is Announced.UP


def test_down_from_the_very_first_run_is_reported() -> None:
    _, alerts = run("--")
    assert alerts == [(1, AlertKind.DOWN, Announced.NOTHING)]


def test_the_last_error_is_kept_for_the_alert_text() -> None:
    state = TargetState()
    for minute, error in enumerate([ErrorKind.DNS, ErrorKind.TLS]):
        state = advance(state, result(False, minute, error), DEFAULT).state
    assert state.last_error is ErrorKind.TLS
    state = advance(state, result(True, 3), DEFAULT).state
    assert state.last_error is ErrorKind.TLS


def test_flapping_sends_one_alert_and_mutes_up_and_down_until_it_settles() -> None:
    state, alerts = run("+-+-+-+-+-", TWITCHY)
    assert alerts == [
        (1, AlertKind.DOWN, Announced.UP),
        (2, AlertKind.UP, Announced.DOWN),
        (3, AlertKind.DOWN, Announced.UP),
        (4, AlertKind.FLAPPING, Announced.DOWN),
    ]
    assert state.flapping
    assert state.announced is Announced.FLAPPING


def test_flapping_ends_with_the_state_it_settled_in() -> None:
    state, flapping_alerts = run("+-+-+-+-+-", TWITCHY)
    state, alerts = run("+" * 10, TWITCHY, state)
    # Window of 10: settled once at most FLAP_EXIT_CHANGES change is left in it.
    assert FLAP_EXIT_CHANGES == 1
    assert alerts == [(8, AlertKind.UP, Announced.FLAPPING)]
    assert not state.flapping
    assert flapping_alerts[-1][1] is AlertKind.FLAPPING


def test_flapping_can_settle_down_too() -> None:
    state, _ = run("+-+-+-+-+-", TWITCHY)
    state, alerts = run("-" * 10, TWITCHY, state)
    assert alerts == [(7, AlertKind.DOWN, Announced.FLAPPING)]
    assert state.status is Status.DOWN


def test_with_default_thresholds_an_on_off_target_alerts_only_once() -> None:
    _, alerts = run("++" + "+-" * 20)
    assert alerts == [(8, AlertKind.FLAPPING, Announced.UP)]


def test_the_window_keeps_only_the_last_outcomes() -> None:
    state, _ = run("-" * 3 + "+" * 15)
    assert state.recent == (True,) * 10


def test_advance_does_not_touch_the_state_it_was_given() -> None:
    before = TargetState()
    advance(before, result(False, 0), TWITCHY)
    assert before == TargetState()


def test_the_default_rules_are_the_default_settings() -> None:
    assert Rules.from_settings(Settings()) == DEFAULT


def test_rules_come_from_the_settings() -> None:
    rules = Rules.from_settings(
        Settings(fail_threshold=3, recover_threshold=4, flap_window=12, flap_threshold=5)
    )
    assert rules == Rules(fail_threshold=3, recover_threshold=4, flap_window=12, flap_threshold=5)
