"""DNS through the operating system, with a deadline (getaddrinfo itself has none)."""

from __future__ import annotations

import ipaddress
import socket
import threading
from collections.abc import Callable
from typing import Any

from upwatch.net.addresses import IPAddress
from upwatch.ports import ResolveError

type GetAddrInfo = Callable[..., list[tuple[Any, ...]]]


class SystemResolver:
    """The Resolver adapter. The lookup runs in a daemon thread so a slow DNS cannot hold the
    check past its deadline (the thread is abandoned, not killed; it ends on its own)."""

    def __init__(self, getaddrinfo: GetAddrInfo | None = None) -> None:
        self._getaddrinfo = getaddrinfo

    def resolve(self, host: str, port: int, timeout: float) -> list[IPAddress]:
        # Looked up at call time, not bound at import, so a patched socket.getaddrinfo is honored.
        lookup = self._getaddrinfo or socket.getaddrinfo
        outcome: list[list[IPAddress] | None] = []

        def work() -> None:
            try:
                answers = lookup(host, port, type=socket.SOCK_STREAM)
            except (OSError, UnicodeError):
                outcome.append(None)
                return
            unique = dict.fromkeys(ipaddress.ip_address(answer[4][0]) for answer in answers)
            outcome.append(list(unique))

        worker = threading.Thread(target=work, daemon=True)
        worker.start()
        worker.join(timeout)
        if not outcome:
            raise TimeoutError
        addresses = outcome[0]
        if addresses is None:
            raise ResolveError
        return addresses
