"""When to tell the owner something: a pure state machine, one step per check.

- A target is DOWN after ``fail_threshold`` failures in a row and UP after
  ``recover_threshold`` successes in a row (hysteresis: one blip is not an outage).
- Each status is announced once (deduplication). Coming up for the first time is silent;
  coming back after DOWN sends an UP alert.
- Flapping: the last ``flap_window`` outcomes are kept; when they change between up and down
  ``flap_threshold`` times or more, one FLAPPING alert goes out and UP/DOWN alerts pause. It
  ends when at most FLAP_EXIT_CHANGES change is left in the window, and then the status it
  settled in is announced.
"""

from __future__ import annotations

from dataclasses import dataclass
from itertools import pairwise

from upwatch.models import (
    AlertKind,
    Announced,
    CheckResult,
    Settings,
    Status,
    TargetState,
)

FLAP_EXIT_CHANGES = 1


@dataclass(frozen=True, slots=True)
class Rules:
    fail_threshold: int
    recover_threshold: int
    flap_window: int
    flap_threshold: int

    @classmethod
    def from_settings(cls, settings: Settings) -> Rules:
        return cls(
            fail_threshold=settings.fail_threshold,
            recover_threshold=settings.recover_threshold,
            flap_window=settings.flap_window,
            flap_threshold=settings.flap_threshold,
        )


@dataclass(frozen=True, slots=True)
class Decision:
    state: TargetState
    alert: AlertKind | None
    # What had been announced before this alert ("back up" and "settled" read differently).
    previous: Announced


_ANNOUNCED_BY = {
    AlertKind.UP: Announced.UP,
    AlertKind.DOWN: Announced.DOWN,
    AlertKind.FLAPPING: Announced.FLAPPING,
}


def advance(state: TargetState, result: CheckResult, rules: Rules) -> Decision:
    ok = result.ok
    recent = (*state.recent, ok)[-rules.flap_window :]
    fail_streak = 0 if ok else state.fail_streak + 1
    ok_streak = state.ok_streak + 1 if ok else 0

    status, since = state.status, state.since
    if ok and ok_streak >= rules.recover_threshold and status is not Status.UP:
        status, since = Status.UP, result.checked_at
    elif not ok and fail_streak >= rules.fail_threshold and status is not Status.DOWN:
        status, since = Status.DOWN, result.checked_at

    changes = sum(before != after for before, after in pairwise(recent))
    # Hysteresis: easy to enter, slow to leave.
    flapping = changes > FLAP_EXIT_CHANGES if state.flapping else changes >= rules.flap_threshold

    announced = state.announced
    alert: AlertKind | None = None
    if flapping:
        if announced is not Announced.FLAPPING:
            alert = AlertKind.FLAPPING
    elif status is Status.DOWN and announced is not Announced.DOWN:
        alert = AlertKind.DOWN
    elif status is Status.UP and announced in {Announced.DOWN, Announced.FLAPPING}:
        alert = AlertKind.UP

    if alert is not None:
        now_announced = _ANNOUNCED_BY[alert]
    elif status is Status.UP and announced is Announced.NOTHING:
        now_announced = Announced.UP  # first time up: nothing worth a message
    else:
        now_announced = announced

    new_state = TargetState(
        status=status,
        since=since,
        fail_streak=fail_streak,
        ok_streak=ok_streak,
        recent=recent,
        flapping=flapping,
        announced=now_announced,
        last_error=state.last_error if ok else result.error,
    )
    return Decision(state=new_state, alert=alert, previous=announced)
