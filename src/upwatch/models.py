"""Domain types. Plain immutable data: no I/O here."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Literal

from upwatch.net.addresses import IPNetwork


class Status(StrEnum):
    UNKNOWN = "unknown"
    UP = "up"
    DOWN = "down"


class ErrorKind(StrEnum):
    """Why a check failed. A fixed list: raw error text never reaches logs, alerts or the page."""

    TIMEOUT = "timeout"
    DNS = "dns"
    CONNECTION = "connection"
    TLS = "tls"
    BLOCKED = "blocked"
    REDIRECT = "redirect"
    TOO_LARGE = "too_large"
    PROTOCOL = "protocol"
    HTTP_STATUS = "http_status"
    CONTENT = "content"

    @property
    def description(self) -> str:
        return _ERROR_DESCRIPTIONS[self]


_ERROR_DESCRIPTIONS = {
    ErrorKind.TIMEOUT: "timed out",
    ErrorKind.DNS: "name did not resolve",
    ErrorKind.CONNECTION: "connection failed",
    ErrorKind.TLS: "TLS certificate or handshake failed",
    ErrorKind.BLOCKED: "address blocked by the SSRF policy",
    ErrorKind.REDIRECT: "redirect refused",
    ErrorKind.TOO_LARGE: "response too large",
    ErrorKind.PROTOCOL: "invalid HTTP response",
    ErrorKind.HTTP_STATUS: "unexpected HTTP status",
    ErrorKind.CONTENT: "expected text not found",
}


class Announced(StrEnum):
    """The last thing the owner was told about a target, so the same news is never sent twice."""

    NOTHING = "nothing"
    UP = "up"
    DOWN = "down"
    FLAPPING = "flapping"


class AlertKind(StrEnum):
    DOWN = "down"
    UP = "up"
    FLAPPING = "flapping"


type Channel = Literal["none", "console", "telegram", "ntfy"]
type Method = Literal["GET", "HEAD"]


@dataclass(frozen=True, slots=True)
class Target:
    id: str
    name: str
    url: str
    method: Method = "GET"
    # None means any 2xx after redirects.
    expect_status: tuple[int, ...] | None = None
    expect_text: str | None = None
    show_url: bool = False


@dataclass(frozen=True, slots=True)
class Settings:
    title: str = "Status"
    timeout: float = 10.0
    retries: int = 1
    retry_delay: float = 3.0
    fail_threshold: int = 2
    recover_threshold: int = 2
    flap_window: int = 10
    # Changes between up and down inside the window: 6 = three drops and returns.
    flap_threshold: int = 6
    max_redirects: int = 3
    max_body_bytes: int = 1024 * 1024
    history_size: int = 1008
    allow_networks: tuple[IPNetwork, ...] = ()


@dataclass(frozen=True, slots=True)
class Config:
    targets: tuple[Target, ...]
    settings: Settings = field(default_factory=Settings)
    channel: Channel = "none"


@dataclass(frozen=True, slots=True)
class CheckResult:
    target_id: str
    checked_at: datetime
    ok: bool
    latency_ms: int | None = None
    status_code: int | None = None
    error: ErrorKind | None = None


@dataclass(frozen=True, slots=True)
class TargetState:
    status: Status = Status.UNKNOWN
    since: datetime | None = None
    fail_streak: int = 0
    ok_streak: int = 0
    recent: tuple[bool, ...] = ()
    flapping: bool = False
    announced: Announced = Announced.NOTHING
    last_error: ErrorKind | None = None


@dataclass(frozen=True, slots=True)
class Alert:
    kind: AlertKind
    target_id: str
    target_name: str
    at: datetime
    previous: Announced = Announced.NOTHING
    error: ErrorKind | None = None

    @property
    def message(self) -> str:
        when = self.at.strftime("%Y-%m-%d %H:%M UTC")
        if self.kind is AlertKind.DOWN:
            reason = self.error.description if self.error is not None else "failing"
            return f"DOWN: {self.target_name} is failing ({reason}) since {when}."
        if self.kind is AlertKind.FLAPPING:
            return (
                f"FLAPPING: {self.target_name} keeps going up and down; "
                f"up/down alerts are paused until it settles ({when})."
            )
        if self.previous is Announced.FLAPPING:
            return f"UP: {self.target_name} settled and is up ({when})."
        return f"UP: {self.target_name} is back up ({when})."


@dataclass(frozen=True, slots=True)
class Snapshot:
    """Everything that survives between runs."""

    states: dict[str, TargetState] = field(default_factory=dict)
    history: dict[str, tuple[CheckResult, ...]] = field(default_factory=dict)
    pending: tuple[Alert, ...] = ()
