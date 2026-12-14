from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime

import pytest

from upwatch.checker import HttpChecker
from upwatch.clock import SystemClock
from upwatch.models import CheckResult, ErrorKind, Settings, Target
from upwatch.ports import FetchError, Limits, Response

NOW = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)
TARGET = Target(id="site", name="Site", url="https://site.example/")


class FixedClock:
    def now(self) -> datetime:
        return NOW


class ScriptedClient:
    """Answers each request with the next scripted response or error."""

    def __init__(self, *answers: Response | ErrorKind) -> None:
        self._answers = list(answers)
        self.calls: list[tuple[str, str, Limits]] = []

    def request(
        self,
        method: str,
        url: str,
        *,
        limits: Limits,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
        follow_redirects: bool = True,
    ) -> Response:
        self.calls.append((method, url, limits))
        answer = self._answers.pop(0)
        if isinstance(answer, ErrorKind):
            raise FetchError(answer)
        return answer


class Ticker:
    """perf_counter stand-in: each call moves 0.25 s forward."""

    def __init__(self) -> None:
        self.value = 0.0

    def __call__(self) -> float:
        self.value += 0.25
        return self.value


def checker(
    client: ScriptedClient, settings: Settings | None = None, sleeps: list[float] | None = None
) -> HttpChecker:
    record = sleeps if sleeps is not None else []
    return HttpChecker(
        client,
        settings or Settings(retries=0),
        FixedClock(),
        timer=Ticker(),
        sleep=record.append,
    )


def test_a_2xx_answer_is_up_with_its_latency() -> None:
    result = checker(ScriptedClient(Response(200, b"hi"))).check(TARGET)
    assert result == CheckResult(
        target_id="site", checked_at=NOW, ok=True, latency_ms=250, status_code=200
    )


def test_the_request_uses_the_target_method_and_the_configured_limits() -> None:
    client = ScriptedClient(Response(200, b""))
    settings = Settings(retries=0, timeout=7, max_redirects=1, max_body_bytes=2048)
    head = Target(id="h", name="H", url="https://h.example/", method="HEAD")
    checker(client, settings).check(head)
    assert client.calls == [
        ("HEAD", "https://h.example/", Limits(timeout=7, max_redirects=1, max_body_bytes=2048))
    ]


@pytest.mark.parametrize("status", [199, 301, 404, 500, 503])
def test_anything_but_2xx_is_down_by_default(status: int) -> None:
    result = checker(ScriptedClient(Response(status, b""))).check(TARGET)
    assert not result.ok
    assert result.error is ErrorKind.HTTP_STATUS
    assert result.status_code == status
    assert result.latency_ms == 250


def test_the_expected_status_list_replaces_2xx() -> None:
    target = Target(id="t", name="T", url="https://t.example/", expect_status=(204, 401))
    assert checker(ScriptedClient(Response(401, b""))).check(target).ok
    assert not checker(ScriptedClient(Response(200, b""))).check(target).ok


def test_the_expected_text_must_be_in_the_body() -> None:
    target = Target(id="t", name="T", url="https://t.example/", expect_text="Olá")
    assert checker(ScriptedClient(Response(200, "<p>Olá!</p>".encode()))).check(target).ok
    missing = checker(ScriptedClient(Response(200, b"<p>maintenance</p>"))).check(target)
    assert not missing.ok
    assert missing.error is ErrorKind.CONTENT
    assert missing.status_code == 200


def test_a_fetch_error_is_down_with_its_kind_and_no_latency() -> None:
    result = checker(ScriptedClient(ErrorKind.TIMEOUT)).check(TARGET)
    assert result == CheckResult(
        target_id="site", checked_at=NOW, ok=False, error=ErrorKind.TIMEOUT
    )


def test_a_failure_is_retried_after_the_delay() -> None:
    sleeps: list[float] = []
    client = ScriptedClient(ErrorKind.CONNECTION, Response(200, b""))
    result = checker(client, Settings(retries=2, retry_delay=1.5), sleeps).check(TARGET)
    assert result.ok
    assert sleeps == [1.5]
    assert len(client.calls) == 2


def test_after_the_last_retry_the_last_failure_is_kept() -> None:
    sleeps: list[float] = []
    client = ScriptedClient(ErrorKind.CONNECTION, ErrorKind.DNS, Response(500, b""))
    result = checker(client, Settings(retries=2, retry_delay=3), sleeps).check(TARGET)
    assert result.error is ErrorKind.HTTP_STATUS
    assert sleeps == [3, 3]


def test_a_success_is_not_retried() -> None:
    sleeps: list[float] = []
    client = ScriptedClient(Response(200, b""))
    checker(client, Settings(retries=3), sleeps).check(TARGET)
    assert sleeps == []
    assert len(client.calls) == 1


def test_the_system_clock_is_utc_without_microseconds() -> None:
    now = SystemClock().now()
    assert now.tzinfo is UTC
    assert now.microsecond == 0
