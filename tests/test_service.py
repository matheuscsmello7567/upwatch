from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from upwatch.models import (
    Alert,
    AlertKind,
    CheckResult,
    Config,
    ErrorKind,
    Settings,
    Snapshot,
    Status,
    Target,
)
from upwatch.notifiers import NotifyError
from upwatch.ports import FetchError, StatusPage
from upwatch.render import HtmlRenderer, JsonRenderer
from upwatch.service import MAX_PENDING, Monitor
from upwatch.store import JsonStateStore, StoreError

START = datetime(2026, 12, 14, 9, 0, tzinfo=UTC)
SECRET_URL = "https://admin:hunter2@secret-host.internal/health?token=abc123"
API = Target(id="api", name="API", url=SECRET_URL)
SITE = Target(id="site", name="Site", url="https://site.example/")
SETTINGS = Settings(retries=0, fail_threshold=1, recover_threshold=1, history_size=10)


class Clock:
    def __init__(self) -> None:
        self.moment = START

    def now(self) -> datetime:
        return self.moment

    def tick(self) -> None:
        self.moment += timedelta(minutes=10)


class ScriptedChecker:
    """Each target answers with the next outcome from its script ('+' up, '-' down)."""

    def __init__(self, clock: Clock, scripts: dict[str, str]) -> None:
        self._clock = clock
        self._scripts = {key: list(value) for key, value in scripts.items()}

    def check(self, target: Target) -> CheckResult:
        ok = self._scripts[target.id].pop(0) == "+"
        return CheckResult(
            target.id,
            self._clock.now(),
            ok=ok,
            latency_ms=42 if ok else None,
            status_code=200 if ok else None,
            error=None if ok else ErrorKind.TIMEOUT,
        )


class MemoryStore:
    def __init__(self, snapshot: Snapshot | None = None, *, damaged: bool = False) -> None:
        self.snapshot = snapshot or Snapshot()
        self.damaged = damaged

    def load(self) -> Snapshot:
        if self.damaged:
            raise StoreError("the state file is damaged")
        return self.snapshot

    def save(self, snapshot: Snapshot) -> None:
        self.snapshot = snapshot
        self.damaged = False


class Inbox:
    """A notifier that can be told to fail."""

    def __init__(self) -> None:
        self.received: list[Alert] = []
        self.failure: Exception | None = None

    def send(self, alert: Alert) -> None:
        if self.failure is not None:
            raise self.failure
        self.received.append(alert)


def monitor(
    scripts: dict[str, str],
    *,
    targets: tuple[Target, ...] = (API, SITE),
    store: MemoryStore | None = None,
    inbox: Inbox | None = None,
    settings: Settings = SETTINGS,
) -> tuple[Monitor, Clock, MemoryStore, Inbox]:
    clock = Clock()
    store = store or MemoryStore()
    inbox = inbox or Inbox()
    service = Monitor(
        Config(targets=targets, settings=settings),
        ScriptedChecker(clock, scripts),
        store,
        inbox,
        [HtmlRenderer(), JsonRenderer()],
        clock,
    )
    return service, clock, store, inbox


def test_a_run_checks_every_target_saves_the_state_and_renders_the_pages() -> None:
    service, _, store, inbox = monitor({"api": "+", "site": "+"})
    result = service.run()
    assert result.lines == ("API: ok 42 ms -> up", "Site: ok 42 ms -> up")
    assert set(store.snapshot.states) == {"api", "site"}
    assert store.snapshot.states["api"].status is Status.UP
    assert len(store.snapshot.history["api"]) == 1
    assert inbox.received == []
    assert set(result.pages) == {"index.html", "status.json"}
    assert "All systems up" in result.pages["index.html"]
    assert result.warnings == ()


def test_an_outage_alerts_once_across_runs_and_then_says_it_is_back() -> None:
    service, clock, _, inbox = monitor({"api": "+---+", "site": "+++++"})
    lines = []
    for _ in range(5):
        lines.append(service.run().lines[0])
        clock.tick()
    assert [alert.kind for alert in inbox.received] == [AlertKind.DOWN, AlertKind.UP]
    down = inbox.received[0]
    assert (down.target_id, down.target_name, down.error) == ("api", "API", ErrorKind.TIMEOUT)
    assert down.at == START + timedelta(minutes=10)
    assert inbox.received[1].error is None
    assert lines[1] == "API: fail (timed out) -> down"


def test_a_failed_send_keeps_the_alert_for_the_next_run_in_order() -> None:
    inbox = Inbox()
    inbox.failure = FetchError(ErrorKind.TIMEOUT)
    service, clock, store, _ = monitor({"api": "+--+", "site": "++++"}, inbox=inbox)
    service.run()
    clock.tick()
    failed = service.run()
    assert failed.sent == 0
    assert failed.pending == 1
    assert failed.warnings == ("alert channel failed (timeout); 1 alert(s) kept for the next run",)
    assert [a.kind for a in store.snapshot.pending] == [AlertKind.DOWN]

    inbox.failure = NotifyError("telegram answered HTTP 502")
    clock.tick()
    still = service.run()
    assert still.warnings == (
        "alert channel failed (telegram answered HTTP 502); 1 alert(s) kept for the next run",
    )

    inbox.failure = None
    clock.tick()
    recovered = service.run()
    assert [a.kind for a in inbox.received] == [AlertKind.DOWN, AlertKind.UP]
    assert recovered.sent == 2
    assert recovered.pending == 0
    assert store.snapshot.pending == ()


def test_the_queue_of_unsent_alerts_is_capped_dropping_the_oldest() -> None:
    old = tuple(
        Alert(AlertKind.DOWN, "api", "API", START - timedelta(minutes=index))
        for index in range(MAX_PENDING + 5)
    )
    inbox = Inbox()
    inbox.failure = FetchError(ErrorKind.DNS)
    service, _, store, _ = monitor(
        {"api": "+", "site": "+"}, store=MemoryStore(Snapshot(pending=old)), inbox=inbox
    )
    service.run()
    assert store.snapshot.pending == old[-MAX_PENDING:]


def test_a_big_outage_sends_every_alert_when_the_channel_works() -> None:
    many = tuple(Target(id=f"t{i}", name=f"T{i}", url=f"https://t{i}.example/") for i in range(25))
    service, _, store, inbox = monitor({t.id: "-" for t in many}, targets=many)
    result = service.run()
    assert len(inbox.received) == 25
    assert result.sent == 25
    assert store.snapshot.pending == ()


def test_history_keeps_only_the_configured_number_of_checks() -> None:
    service, clock, store, _ = monitor({"api": "+" * 15, "site": "+" * 15})
    for _ in range(15):
        service.run()
        clock.tick()
    history = store.snapshot.history["api"]
    assert len(history) == SETTINGS.history_size
    assert history[-1].checked_at == START + timedelta(minutes=140)


def test_targets_removed_from_the_config_are_forgotten() -> None:
    service, _, store, _ = monitor({"api": "+", "site": "+"})
    service.run()
    only_site, _, _, _ = monitor({"site": "+"}, targets=(SITE,), store=store)
    only_site.run()
    assert set(store.snapshot.states) == {"site"}
    assert set(store.snapshot.history) == {"site"}


def test_a_damaged_state_file_starts_fresh_with_a_warning() -> None:
    service, _, store, _ = monitor({"api": "+", "site": "+"}, store=MemoryStore(damaged=True))
    result = service.run()
    assert result.warnings == (
        "state file unreadable (the state file is damaged); starting fresh",
    )
    assert set(store.snapshot.states) == {"api", "site"}


def test_the_page_time_is_taken_after_the_checks() -> None:
    clock = Clock()

    class SlowChecker(ScriptedChecker):
        def check(self, target: Target) -> CheckResult:
            outcome = super().check(target)
            clock.tick()
            return outcome

    seen: list[StatusPage] = []

    class Spy:
        filename = "spy.txt"

        def render(self, page: StatusPage) -> str:
            seen.append(page)
            return ""

    Monitor(
        Config(targets=(API, SITE), settings=SETTINGS),
        SlowChecker(clock, {"api": "+", "site": "+"}),
        MemoryStore(),
        Inbox(),
        [Spy()],
        clock,
    ).run()
    assert seen[0].generated_at == START + timedelta(minutes=20)


def test_no_url_or_credential_leaks_into_logs_alerts_pages_or_the_state_file(
    tmp_path: Path,
) -> None:
    store_path = tmp_path / "state.json"
    clock = Clock()
    inbox = Inbox()
    service = Monitor(
        Config(targets=(API,), settings=SETTINGS),
        ScriptedChecker(clock, {"api": "+-+"}),
        JsonStateStore(store_path),
        inbox,
        [HtmlRenderer(), JsonRenderer()],
        clock,
    )
    outputs: list[str] = []
    for _ in range(3):
        result = service.run()
        outputs.extend(result.lines)
        outputs.extend(result.warnings)
        outputs.extend(result.pages.values())
        clock.tick()
    outputs.extend(alert.message for alert in inbox.received)
    outputs.append(store_path.read_text(encoding="utf-8"))
    assert inbox.received
    everything = "\n".join(outputs)
    for secret in ("secret-host", "hunter2", "admin", "abc123", "token"):
        assert secret not in everything
