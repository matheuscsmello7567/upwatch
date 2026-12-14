import ipaddress
import socket
import threading
import time
from typing import Any

import pytest

from upwatch.net.resolver import SystemResolver
from upwatch.ports import ResolveError


def info(address: str, family: int = socket.AF_INET) -> tuple[Any, ...]:
    sockaddr = (address, 443) if family == socket.AF_INET else (address, 443, 0, 0)
    return (family, socket.SOCK_STREAM, 6, "", sockaddr)


def test_resolves_localhost_with_the_system_resolver() -> None:
    addresses = SystemResolver().resolve("localhost", 80, timeout=5)
    assert addresses
    assert all(address.is_loopback for address in addresses)


def test_the_system_resolver_is_looked_up_at_call_time(monkeypatch: pytest.MonkeyPatch) -> None:
    """So a test guard (or any patch) on socket.getaddrinfo is always honored."""
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_a, **_k: [info("192.0.2.9")])
    assert SystemResolver().resolve("anything.test", 80, timeout=5) == [
        ipaddress.ip_address("192.0.2.9")
    ]


def test_keeps_the_order_and_drops_duplicates() -> None:
    answers = [
        info("2001:db8::1", socket.AF_INET6),
        info("192.0.2.1"),
        info("2001:db8::1", socket.AF_INET6),
        info("192.0.2.1"),
    ]
    resolver = SystemResolver(lambda *_a, **_k: answers)
    assert resolver.resolve("a.test", 443, timeout=5) == [
        ipaddress.ip_address("2001:db8::1"),
        ipaddress.ip_address("192.0.2.1"),
    ]


def test_asks_for_stream_sockets_on_the_given_port() -> None:
    seen: list[tuple[Any, ...]] = []

    def fake(*args: Any, **kwargs: Any) -> list[tuple[Any, ...]]:
        seen.append((args, kwargs))
        return [info("192.0.2.1")]

    SystemResolver(fake).resolve("a.test", 8443, timeout=5)
    assert seen == [(("a.test", 8443), {"type": socket.SOCK_STREAM})]


@pytest.mark.parametrize(
    "error", [socket.gaierror(-2, "Name or service not known"), UnicodeError()]
)
def test_a_failed_lookup_is_a_resolve_error_without_its_text(error: Exception) -> None:
    def fail(*_a: Any, **_k: Any) -> list[tuple[Any, ...]]:
        raise error

    with pytest.raises(ResolveError) as caught:
        SystemResolver(fail).resolve("nowhere.test", 443, timeout=5)
    assert str(caught.value) == ""


def test_a_slow_lookup_times_out_on_time() -> None:
    release = threading.Event()

    def slow(*_a: Any, **_k: Any) -> list[tuple[Any, ...]]:
        release.wait(5)
        return [info("192.0.2.1")]

    start = time.monotonic()
    with pytest.raises(TimeoutError):
        SystemResolver(slow).resolve("slow.test", 443, timeout=0.2)
    assert time.monotonic() - start < 2
    release.set()
