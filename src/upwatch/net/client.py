"""An HTTP client that is hard to aim at the wrong place.

- Every hop is resolved once, every address is checked against the AddressPolicy, and the
  connection goes to the checked address (DNS pinning): a second, different DNS answer
  (rebinding) never gets a connection. TLS still verifies the certificate against the name.
- Every redirect is parsed and checked again: http(s) only, no credentials, no https->http.
- One deadline covers DNS, connect, TLS, headers and body. A watchdog closes the socket when it
  passes, so a server that drips one byte at a time cannot stretch it.
- The body is read up to a limit; a bigger one is an error, not a memory problem.
- TLS is always verified; a context with verification off is refused.
- Errors carry an ErrorKind only. Raw exception text (which may name hosts) is dropped.
"""

from __future__ import annotations

import base64
import contextlib
import http.client
import ipaddress
import socket
import ssl
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from urllib.parse import unquote, urljoin, urlsplit

from upwatch import __version__
from upwatch.models import ErrorKind
from upwatch.net.addresses import AddressPolicy, IPAddress
from upwatch.ports import FetchError, Limits, ResolveError, Resolver, Response

USER_AGENT = f"upwatch/{__version__} (+https://github.com/matheuscsmello7567/upwatch)"
_REDIRECTS = frozenset({301, 302, 303, 307, 308})
_DEFAULT_PORTS = {"http": 80, "https": 443}


def _default_tls_context() -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


@dataclass(frozen=True, slots=True)
class _Url:
    url: str
    scheme: str
    host: str
    port: int
    target: str
    authorization: str | None

    @property
    def origin(self) -> tuple[str, str, int]:
        return (self.scheme, self.host, self.port)


def _parse(url: str, *, allow_credentials: bool) -> _Url:
    """Split an http(s) URL. Raises ValueError for anything else."""
    if not url.isascii() or any(char <= " " or char == "\x7f" for char in url):
        raise ValueError("not a plain ASCII URL")
    parts = urlsplit(url)
    host, port = parts.hostname, parts.port  # .port raises ValueError when invalid
    if parts.scheme not in _DEFAULT_PORTS or not host:
        raise ValueError("not an http(s) URL with a host")
    authorization = None
    if parts.username is not None or parts.password is not None:
        if not allow_credentials:
            raise ValueError("credentials in a redirect")
        pair = f"{unquote(parts.username or '')}:{unquote(parts.password or '')}"
        authorization = "Basic " + base64.b64encode(pair.encode()).decode("ascii")
    target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    # Relative redirects are joined against the URL without credentials.
    without_credentials = parts._replace(netloc=parts.netloc.rpartition("@")[2]).geturl()
    return _Url(
        url=without_credentials,
        scheme=parts.scheme,
        host=host,
        port=port if port is not None else _DEFAULT_PORTS[parts.scheme],
        target=target,
        authorization=authorization,
    )


class _PinnedConnection(http.client.HTTPConnection):
    """HTTP(S) connection to a fixed address, with the real name for Host and SNI."""

    def __init__(
        self,
        host: str,
        port: int,
        address: str,
        tls: ssl.SSLContext | None,
        *,
        timeout: float,
    ) -> None:
        super().__init__(host, port, timeout=timeout)
        self._address = address
        self._tls = tls
        self._raw: socket.socket | None = None
        self._aborted = False

    def connect(self) -> None:
        raw = socket.create_connection((self._address, self.port), self.timeout)
        # Kept so abort() can cut a TLS handshake too (self.sock is set only after it).
        self._raw = raw
        if self._aborted:
            raw.close()
            raise TimeoutError
        self.sock = (
            raw if self._tls is None else self._tls.wrap_socket(raw, server_hostname=self.host)
        )
        if self._aborted:
            raise TimeoutError

    def abort(self) -> None:
        """Called by the watchdog thread: unblock the connect, handshake or read waiting."""
        self._aborted = True
        for sock in (self.sock, self._raw):
            if sock is not None:
                with contextlib.suppress(OSError):  # already closed: nothing to unblock
                    sock.shutdown(socket.SHUT_RDWR)


class _Watchdog:
    def __init__(self, seconds: float, connection: _PinnedConnection) -> None:
        self.fired = False
        self._connection = connection
        self._timer = threading.Timer(seconds, self._fire)
        self._timer.daemon = True

    def _fire(self) -> None:
        self.fired = True
        self._connection.abort()

    def __enter__(self) -> _Watchdog:
        self._timer.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._timer.cancel()


def _classify(error: Exception, *, fired: bool) -> ErrorKind:
    if fired or isinstance(error, TimeoutError):
        return ErrorKind.TIMEOUT
    if isinstance(error, ssl.SSLError):
        return ErrorKind.TLS
    if isinstance(error, http.client.RemoteDisconnected):
        return ErrorKind.CONNECTION
    if isinstance(error, http.client.HTTPException):
        return ErrorKind.PROTOCOL
    if isinstance(error, OSError):
        return ErrorKind.CONNECTION
    return ErrorKind.PROTOCOL


def _read_limited(response: http.client.HTTPResponse, limit: int) -> bytes:
    # http.client sets .length from Content-Length, and None when the body is chunked or
    # runs until the connection closes (a Content-Length next to chunked is ignored).
    if response.length is not None:
        if response.length > limit:
            raise FetchError(ErrorKind.TOO_LARGE)
        return response.read()  # raises IncompleteRead when the body is cut short
    data = response.read(limit + 1)
    if len(data) > limit:
        raise FetchError(ErrorKind.TOO_LARGE)
    return data


class SafeHttpClient:
    """The HttpClient adapter used for checks and for alert channels."""

    def __init__(
        self,
        resolver: Resolver,
        policy: AddressPolicy,
        *,
        ssl_context: ssl.SSLContext | None = None,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        context = ssl_context or _default_tls_context()
        if context.verify_mode is not ssl.CERT_REQUIRED or not context.check_hostname:
            raise ValueError("TLS verification cannot be turned off")
        self._resolver = resolver
        self._policy = policy
        self._tls = context
        self._monotonic = monotonic

    @property
    def tls_context(self) -> ssl.SSLContext:
        return self._tls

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
        deadline = self._monotonic() + limits.timeout
        try:
            current = _parse(url, allow_credentials=True)
        except ValueError:
            raise FetchError(ErrorKind.PROTOCOL) from None
        first_origin = current.origin
        authorization = current.authorization
        redirects = 0
        while True:
            sent = {
                "User-Agent": USER_AGENT,
                "Accept": "*/*",
                "Accept-Encoding": "identity",
                "Connection": "close",
                **(headers or {}),
            }
            if authorization is not None and current.origin == first_origin:
                sent["Authorization"] = authorization
            status, location, data = self._exchange(
                method, current, sent, body, limits.max_body_bytes, deadline
            )
            if not (follow_redirects and status in _REDIRECTS and location is not None):
                return Response(status=status, body=data, redirects=redirects)
            if redirects >= limits.max_redirects:
                raise FetchError(ErrorKind.REDIRECT)
            try:
                following = _parse(urljoin(current.url, location), allow_credentials=False)
            except ValueError:
                raise FetchError(ErrorKind.REDIRECT) from None
            if current.scheme == "https" and following.scheme == "http":
                raise FetchError(ErrorKind.REDIRECT)
            current = following
            redirects += 1

    def _address_for(self, url: _Url, deadline: float) -> IPAddress:
        remaining = deadline - self._monotonic()
        if remaining <= 0:
            raise FetchError(ErrorKind.TIMEOUT)
        try:
            addresses = [ipaddress.ip_address(url.host)]
        except ValueError:
            try:
                addresses = self._resolver.resolve(url.host, url.port, remaining)
            except TimeoutError:
                raise FetchError(ErrorKind.TIMEOUT) from None
            except ResolveError:
                raise FetchError(ErrorKind.DNS) from None
        if not addresses:
            raise FetchError(ErrorKind.DNS)
        # Every answer must pass: a mixed public/private answer is a classic rebinding setup.
        if not all(self._policy.allows(address) for address in addresses):
            raise FetchError(ErrorKind.BLOCKED)
        return addresses[0]

    def _exchange(
        self,
        method: str,
        url: _Url,
        headers: Mapping[str, str],
        body: bytes | None,
        max_body: int,
        deadline: float,
    ) -> tuple[int, str | None, bytes]:
        address = self._address_for(url, deadline)
        remaining = deadline - self._monotonic()
        if remaining <= 0:
            raise FetchError(ErrorKind.TIMEOUT)
        tls = self._tls if url.scheme == "https" else None
        connection = _PinnedConnection(url.host, url.port, str(address), tls, timeout=remaining)
        response: http.client.HTTPResponse | None = None
        with _Watchdog(remaining, connection) as watchdog:
            try:
                connection.request(method, url.target, body=body, headers=dict(headers))
                response = connection.getresponse()
                status, location = response.status, response.getheader("Location")
                data = b"" if method == "HEAD" else _read_limited(response, max_body)
            except FetchError:
                raise
            except Exception as error:
                raise FetchError(_classify(error, fired=watchdog.fired)) from None
            finally:
                # The response owns the socket once the server says Connection: close.
                if response is not None:
                    response.close()
                connection.close()
            if watchdog.fired:
                raise FetchError(ErrorKind.TIMEOUT)
        return status, location, data
