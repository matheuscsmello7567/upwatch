"""The Checker adapter: one HTTP check of a target, judged by status code and expected text."""

from __future__ import annotations

import time
from collections.abc import Callable

from upwatch.models import CheckResult, ErrorKind, Settings, Target
from upwatch.ports import Clock, FetchError, HttpClient, Limits


class HttpChecker:
    def __init__(
        self,
        client: HttpClient,
        settings: Settings,
        clock: Clock,
        *,
        timer: Callable[[], float] = time.perf_counter,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._client = client
        self._settings = settings
        self._clock = clock
        self._timer = timer
        self._sleep = sleep
        self._limits = Limits(
            timeout=settings.timeout,
            max_redirects=settings.max_redirects,
            max_body_bytes=settings.max_body_bytes,
        )

    def check(self, target: Target) -> CheckResult:
        """Check once, then retry a failure up to ``settings.retries`` times (blips are common)."""
        result = self._once(target)
        for _ in range(self._settings.retries):
            if result.ok:
                break
            self._sleep(self._settings.retry_delay)
            result = self._once(target)
        return result

    def _once(self, target: Target) -> CheckResult:
        checked_at = self._clock.now()
        started = self._timer()
        try:
            response = self._client.request(target.method, target.url, limits=self._limits)
        except FetchError as failure:
            return CheckResult(target.id, checked_at, ok=False, error=failure.kind)
        latency_ms = round((self._timer() - started) * 1000)
        status = response.status
        if target.expect_status is None:
            status_ok = 200 <= status <= 299
        else:
            status_ok = status in target.expect_status
        error: ErrorKind | None = None
        if not status_ok:
            error = ErrorKind.HTTP_STATUS
        elif target.expect_text is not None and target.expect_text.encode() not in response.body:
            error = ErrorKind.CONTENT
        return CheckResult(
            target.id,
            checked_at,
            ok=error is None,
            latency_ms=latency_ms,
            status_code=status,
            error=error,
        )
