"""Fake HTTP(S) servers on 127.0.0.1 for the client tests.

A behavior gets the accepted socket and the raw request, and writes whatever bytes the test
needs: a normal response, a slow drip, garbage, nothing at all.
"""

from __future__ import annotations

import ipaddress
import socket
import ssl
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from types import TracebackType

from upwatch.net.addresses import IPAddress
from upwatch.ports import ResolveError

type Behavior = Callable[[socket.socket, bytes], None]


def response_bytes(
    status: int = 200,
    body: bytes = b"ok",
    headers: dict[str, str] | None = None,
    *,
    content_length: bool = True,
) -> bytes:
    lines = [f"HTTP/1.1 {status} X"]
    for key, value in (headers or {}).items():
        lines.append(f"{key}: {value}")
    if content_length:
        lines.append(f"Content-Length: {len(body)}")
    lines.append("Connection: close")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body


def respond(
    status: int = 200,
    body: bytes = b"ok",
    headers: dict[str, str] | None = None,
    *,
    content_length: bool = True,
) -> Behavior:
    def behavior(conn: socket.socket, _request: bytes) -> None:
        conn.sendall(response_bytes(status, body, headers, content_length=content_length))

    return behavior


def redirect(location: str, status: int = 302) -> Behavior:
    return respond(status, b"", {"Location": location})


def silent(seconds: float) -> Behavior:
    """Accept the request and answer nothing for ``seconds``."""

    def behavior(_conn: socket.socket, _request: bytes) -> None:
        time.sleep(seconds)

    return behavior


def drip(data: bytes, every: float) -> Behavior:
    """Send one byte at a time: each read is quick, the whole response never ends in time."""

    def behavior(conn: socket.socket, _request: bytes) -> None:
        for byte in data:
            conn.sendall(bytes([byte]))
            time.sleep(every)

    return behavior


def raw(data: bytes) -> Behavior:
    def behavior(conn: socket.socket, _request: bytes) -> None:
        conn.sendall(data)

    return behavior


def hang_up(_conn: socket.socket, _request: bytes) -> None:
    """Close without answering."""


def _read_request(conn: socket.socket) -> bytes:
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(65536)
        if not chunk:
            return data
        data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    for line in head.split(b"\r\n"):
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"content-length":
            wanted = int(value.strip())
            while len(body) < wanted:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                body += chunk
    return head + b"\r\n\r\n" + body


class FakeServer:
    """Serves ``routes`` (path -> behavior) on 127.0.0.1, optionally over TLS."""

    def __init__(
        self,
        routes: dict[str, Behavior] | Behavior,
        tls: ssl.SSLContext | None = None,
    ) -> None:
        self._routes = routes
        self._tls = tls
        self.requests: list[bytes] = []
        self.connections = 0
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(16)
        self.port: int = self._listener.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def __enter__(self) -> FakeServer:
        return self

    def __exit__(
        self,
        _type: type[BaseException] | None,
        _value: BaseException | None,
        _traceback: TracebackType | None,
    ) -> None:
        self._listener.close()

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self._listener.accept()
            except OSError:
                return
            self.connections += 1
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            if self._tls is not None:
                conn = self._tls.wrap_socket(conn, server_side=True)
            request = _read_request(conn)
            self.requests.append(request)
            self._behavior_for(request)(conn, request)
        except OSError:
            pass
        finally:
            conn.close()

    def _behavior_for(self, request: bytes) -> Behavior:
        if callable(self._routes):
            return self._routes
        path = request.split(b" ", 2)[1].decode("latin-1").split("?")[0]
        return self._routes.get(path, respond(404, b"not found"))


class FakeResolver:
    """Resolves names from a table; anything else fails like NXDOMAIN."""

    def __init__(self, table: dict[str, list[str]] | None = None, *, slow: bool = False) -> None:
        self._table = table or {}
        self._slow = slow
        self.calls: list[str] = []

    def resolve(self, host: str, port: int, timeout: float) -> list[IPAddress]:
        self.calls.append(host)
        if self._slow:
            raise TimeoutError
        if host not in self._table:
            raise ResolveError
        return [ipaddress.ip_address(address) for address in self._table[host]]


@contextmanager
def server(
    routes: dict[str, Behavior] | Behavior, tls: ssl.SSLContext | None = None
) -> Iterator[FakeServer]:
    with FakeServer(routes, tls) as running:
        yield running
