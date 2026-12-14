"""One monitoring run: check every target, decide what to say, say it, save, render.

The Monitor only talks to ports, so every piece (checker, store, notifier, renderers, clock)
can be swapped, and is, in the tests.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from upwatch.models import Alert, AlertKind, CheckResult, Config, Snapshot, TargetState
from upwatch.notifiers import NotifyError
from upwatch.policy import Rules, advance
from upwatch.ports import Checker, Clock, FetchError, Notifier, PageRenderer, StateStore
from upwatch.store import StoreError
from upwatch.view import build_page

MAX_PENDING = 20


@dataclass(frozen=True, slots=True)
class RunResult:
    lines: tuple[str, ...]
    sent: int
    pending: int
    warnings: tuple[str, ...]
    pages: dict[str, str]


def _line(name: str, result: CheckResult, state: TargetState) -> str:
    if result.ok:
        outcome = f"ok {result.latency_ms} ms"
    else:
        reason = result.error.description if result.error is not None else "failed"
        outcome = f"fail ({reason})"
    status = "flapping" if state.flapping else state.status.value
    return f"{name}: {outcome} -> {status}"


class Monitor:
    def __init__(
        self,
        config: Config,
        checker: Checker,
        store: StateStore,
        notifier: Notifier,
        renderers: Sequence[PageRenderer],
        clock: Clock,
    ) -> None:
        self._config = config
        self._checker = checker
        self._store = store
        self._notifier = notifier
        self._renderers = renderers
        self._clock = clock
        self._rules = Rules.from_settings(config.settings)

    def run(self) -> RunResult:
        warnings: list[str] = []
        try:
            previous = self._store.load()
        except StoreError as error:
            # Keep monitoring: losing history is better than going blind.
            warnings.append(f"state file unreadable ({error}); starting fresh")
            previous = Snapshot()

        states: dict[str, TargetState] = {}
        history: dict[str, tuple[CheckResult, ...]] = {}
        alerts: list[Alert] = []
        lines: list[str] = []
        keep = self._config.settings.history_size
        for target in self._config.targets:
            result = self._checker.check(target)
            decision = advance(previous.states.get(target.id, TargetState()), result, self._rules)
            states[target.id] = decision.state
            history[target.id] = (*previous.history.get(target.id, ()), result)[-keep:]
            lines.append(_line(target.name, result, decision.state))
            if decision.alert is not None:
                alerts.append(
                    Alert(
                        kind=decision.alert,
                        target_id=target.id,
                        target_name=target.name,
                        at=result.checked_at,
                        previous=decision.previous,
                        error=(
                            decision.state.last_error if decision.alert is AlertKind.DOWN else None
                        ),
                    )
                )

        queue = [*previous.pending, *alerts]
        sent = 0
        while queue:
            try:
                self._notifier.send(queue[0])
            except (FetchError, NotifyError) as error:
                reason = error.kind.value if isinstance(error, FetchError) else str(error)
                warnings.append(
                    f"alert channel failed ({reason}); {len(queue)} alert(s) kept for the next run"
                )
                break
            queue.pop(0)
            sent += 1

        # The cap applies only to what could not be sent: a big outage still alerts in full.
        snapshot = Snapshot(states=states, history=history, pending=tuple(queue[-MAX_PENDING:]))
        self._store.save(snapshot)
        page = build_page(self._config, snapshot, self._clock.now())
        pages = {renderer.filename: renderer.render(page) for renderer in self._renderers}
        return RunResult(
            lines=tuple(lines),
            sent=sent,
            pending=len(queue),
            warnings=tuple(warnings),
            pages=pages,
        )
