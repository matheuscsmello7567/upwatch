"""The ports: every piece the monitor talks to sits behind one of these, so tests can swap it."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from upwatch.models import Alert, CheckResult, ErrorKind, Snapshot, Target
from upwatch.net.addresses import IPAddress


@dataclass(frozen=True, slots=True)
class Limits:
    timeout: float
    max_redirects: int
    max_body_bytes: int


@dataclass(frozen=True, slots=True)
class Response:
    status: int
    body: bytes
    redirects: int = 0


class FetchError(Exception):
    """A request failed. Carries only the kind: raw error text may hold hosts or URLs."""

    def __init__(self, kind: ErrorKind) -> None:
        super().__init__(kind.value)
        self.kind = kind


class ResolveError(Exception):
    """The name did not resolve."""


class Clock(Protocol):
    def now(self) -> datetime: ...


class Resolver(Protocol):
    def resolve(self, host: str, port: int, timeout: float) -> list[IPAddress]:
        """Return the addresses of ``host``; raise ResolveError, or TimeoutError when slow."""
        ...


class HttpClient(Protocol):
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
        """Send one request (following redirects when asked); raise FetchError on failure."""
        ...


class Checker(Protocol):
    def check(self, target: Target) -> CheckResult: ...


class StateStore(Protocol):
    def load(self) -> Snapshot: ...

    def save(self, snapshot: Snapshot) -> None: ...


class Notifier(Protocol):
    def send(self, alert: Alert) -> None:
        """Deliver one alert; raise FetchError (or NotifyError) when it did not go out."""
        ...


class PageRenderer(Protocol):
    filename: str

    def render(self, page: StatusPage) -> str: ...


@dataclass(frozen=True, slots=True)
class TargetView:
    """What the page may show about one target: never the raw URL."""

    id: str
    name: str
    shown_url: str | None
    status: str
    flapping: bool
    since: datetime | None
    last: CheckResult | None
    uptime_24h: float | None
    uptime_7d: float | None
    recent: tuple[CheckResult, ...]


@dataclass(frozen=True, slots=True)
class StatusPage:
    title: str
    generated_at: datetime
    targets: tuple[TargetView, ...]
