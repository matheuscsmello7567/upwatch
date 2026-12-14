"""The safe HTTP client, against fake servers on 127.0.0.1. Nothing here leaves the machine."""

from __future__ import annotations

import http.client
import socket
import ssl
import threading
import time
from collections.abc import Callable, Iterator

import pytest
import trustme

from tests.servers import (
    FakeResolver,
    drip,
    hang_up,
    raw,
    redirect,
    respond,
    response_bytes,
    server,
    silent,
)
from upwatch.models import ErrorKind
from upwatch.net.addresses import AddressPolicy, IPAddress, parse_networks
from upwatch.net.client import SafeHttpClient, _classify, _PinnedConnection, _Watchdog
from upwatch.ports import FetchError, Limits

LIMITS = Limits(timeout=2.0, max_redirects=3, max_body_bytes=1024)
LOOPBACK_OPEN = AddressPolicy(parse_networks(["127.0.0.0/8"]))
NAMES = {"status.test": ["127.0.0.1"], "other.test": ["127.0.0.1"]}


def client(
    resolver: FakeResolver | None = None,
    policy: AddressPolicy = LOOPBACK_OPEN,
    tls: ssl.SSLContext | None = None,
) -> SafeHttpClient:
    return SafeHttpClient(resolver or FakeResolver(NAMES), policy, ssl_context=tls)


def fetch_error(call: object) -> ErrorKind:
    assert callable(call)
    with pytest.raises(FetchError) as caught:
        call()
    return caught.value.kind


# ---- the happy path and what goes over the wire -------------------------------------------


def test_gets_a_page_through_the_pinned_address_with_the_real_host_header() -> None:
    with server({"/health": respond(200, b"all good")}) as fake:
        response = client().request("GET", f"http://status.test:{fake.port}/health", limits=LIMITS)
    assert response.status == 200
    assert response.body == b"all good"
    assert response.redirects == 0
    request = fake.requests[0].decode("latin-1")
    assert request.startswith("GET /health HTTP/1.1\r\n")
    assert f"Host: status.test:{fake.port}\r\n" in request
    assert "User-Agent: upwatch/" in request
    assert "Accept-Encoding: identity" in request


def test_keeps_the_query_string_in_the_request() -> None:
    with server({"/q": respond()}) as fake:
        client().request("GET", f"http://status.test:{fake.port}/q?a=1", limits=LIMITS)
    assert fake.requests[0].startswith(b"GET /q?a=1 HTTP/1.1")


def test_an_empty_path_becomes_slash() -> None:
    with server({"/": respond()}) as fake:
        client().request("GET", f"http://status.test:{fake.port}", limits=LIMITS)
    assert fake.requests[0].startswith(b"GET / HTTP/1.1")


def test_head_does_not_read_a_body() -> None:
    with server(raw(response_bytes(200, b"x" * 5000))) as fake:
        response = client().request("HEAD", f"http://status.test:{fake.port}/", limits=LIMITS)
    assert response.status == 200
    assert response.body == b""


def test_posts_a_body_with_extra_headers() -> None:
    with server({"/send": respond(200, b"{}")}) as fake:
        client().request(
            "POST",
            f"http://status.test:{fake.port}/send",
            limits=LIMITS,
            headers={"Content-Type": "application/json"},
            body=b'{"text": "hi"}',
        )
    request = fake.requests[0]
    assert b"Content-Type: application/json" in request
    assert request.endswith(b'{"text": "hi"}')


def test_an_ip_literal_skips_dns() -> None:
    resolver = FakeResolver()
    with server(respond()) as fake:
        client(resolver).request("GET", f"http://127.0.0.1:{fake.port}/", limits=LIMITS)
    assert resolver.calls == []


def test_an_ipv6_literal_is_sent_in_brackets() -> None:
    with socket.socket(socket.AF_INET6) as probe:
        try:
            probe.bind(("::1", 0))
        except OSError:  # pragma: no cover - only on machines without IPv6 loopback
            pytest.skip("no IPv6 loopback here")
    policy = AddressPolicy(parse_networks(["::1/128"]))
    with socket.socket(socket.AF_INET6) as listener:
        listener.bind(("::1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]

        def answer() -> None:
            conn, _ = listener.accept()
            with conn:
                conn.recv(65536)
                conn.sendall(response_bytes())

        threading.Thread(target=answer, daemon=True).start()
        response = client(policy=policy).request("GET", f"http://[::1]:{port}/", limits=LIMITS)
    assert response.status == 200


# ---- SSRF: where the client refuses to go ---------------------------------------------------


def test_refuses_a_name_that_resolves_to_loopback_by_default() -> None:
    with server(respond()) as fake:
        kind = fetch_error(
            lambda: client(policy=AddressPolicy()).request(
                "GET", f"http://status.test:{fake.port}/", limits=LIMITS
            )
        )
    assert kind is ErrorKind.BLOCKED
    assert fake.connections == 0


def test_refuses_when_any_resolved_address_is_private() -> None:
    resolver = FakeResolver({"mixed.test": ["93.184.215.14", "10.0.0.7"]})
    kind = fetch_error(
        lambda: client(resolver, AddressPolicy()).request(
            "GET", "http://mixed.test/", limits=LIMITS
        )
    )
    assert kind is ErrorKind.BLOCKED


def test_refuses_a_metadata_ip_literal() -> None:
    kind = fetch_error(
        lambda: client(policy=AddressPolicy()).request(
            "GET", "http://169.254.169.254/latest/meta-data/", limits=LIMITS
        )
    )
    assert kind is ErrorKind.BLOCKED


def test_resolves_once_per_hop_so_a_rebinding_answer_never_gets_a_connection() -> None:
    """The address that passed the policy is the address that gets the connection."""

    class Rebinding(FakeResolver):
        def resolve(self, host: str, port: int, timeout: float) -> list[IPAddress]:
            answer = "evil.test" if self.calls else host
            return super().resolve(answer, port, timeout)

    resolver = Rebinding({"status.test": ["127.0.0.1"], "evil.test": ["10.0.0.1"]})
    with server({"/": respond()}) as fake:
        response = client(resolver).request(
            "GET", f"http://status.test:{fake.port}/", limits=LIMITS
        )
    assert response.status == 200
    assert resolver.calls == ["status.test"]


def test_redirect_to_a_private_address_is_refused_before_connecting() -> None:
    with server({"/": redirect("http://10.0.0.1/admin")}) as fake:
        kind = fetch_error(
            lambda: client().request("GET", f"http://status.test:{fake.port}/", limits=LIMITS)
        )
    assert kind is ErrorKind.BLOCKED


def test_redirect_to_a_name_that_resolves_to_metadata_is_refused() -> None:
    resolver = FakeResolver({**NAMES, "sneaky.test": ["169.254.169.254"]})
    with server({"/": redirect("http://sneaky.test/latest/meta-data/")}) as fake:
        kind = fetch_error(
            lambda: client(resolver).request(
                "GET", f"http://status.test:{fake.port}/", limits=LIMITS
            )
        )
    assert kind is ErrorKind.BLOCKED


# ---- DNS --------------------------------------------------------------------------------------


def test_a_name_that_does_not_resolve_is_a_dns_error() -> None:
    kind = fetch_error(lambda: client().request("GET", "http://nowhere.test/", limits=LIMITS))
    assert kind is ErrorKind.DNS


def test_an_empty_answer_is_a_dns_error() -> None:
    resolver = FakeResolver({"empty.test": []})
    kind = fetch_error(
        lambda: client(resolver).request("GET", "http://empty.test/", limits=LIMITS)
    )
    assert kind is ErrorKind.DNS


def test_slow_dns_is_a_timeout() -> None:
    kind = fetch_error(
        lambda: client(FakeResolver(slow=True)).request("GET", "http://slow.test/", limits=LIMITS)
    )
    assert kind is ErrorKind.TIMEOUT


# ---- timeouts -----------------------------------------------------------------------------------


def test_a_server_that_never_answers_times_out_on_time() -> None:
    limits = Limits(timeout=0.5, max_redirects=0, max_body_bytes=1024)
    with server(silent(3)) as fake:
        start = time.monotonic()
        kind = fetch_error(
            lambda: client().request("GET", f"http://status.test:{fake.port}/", limits=limits)
        )
    assert kind is ErrorKind.TIMEOUT
    assert time.monotonic() - start < 2


def test_a_slow_drip_cannot_stretch_the_deadline() -> None:
    """Every byte arrives well within the socket timeout; the whole answer never does."""
    limits = Limits(timeout=0.6, max_redirects=0, max_body_bytes=1024)
    with server(drip(response_bytes(200, b"x" * 100), every=0.05)) as fake:
        start = time.monotonic()
        kind = fetch_error(
            lambda: client().request("GET", f"http://status.test:{fake.port}/", limits=limits)
        )
    assert kind is ErrorKind.TIMEOUT
    assert time.monotonic() - start < 2


def test_no_time_left_before_connecting_is_a_timeout() -> None:
    ticks = iter([0.0, 0.0, 99.0])
    slow_clock = SafeHttpClient(FakeResolver(NAMES), LOOPBACK_OPEN, monotonic=lambda: next(ticks))
    kind = fetch_error(lambda: slow_clock.request("GET", "http://status.test:9/", limits=LIMITS))
    assert kind is ErrorKind.TIMEOUT


def test_no_time_left_before_a_redirect_hop_is_a_timeout() -> None:
    with server({"/": redirect("/next"), "/next": respond()}) as fake:
        ticks = iter([0.0, 0.0, 0.0, 99.0])
        slow_clock = SafeHttpClient(
            FakeResolver(NAMES), LOOPBACK_OPEN, monotonic=lambda: next(ticks)
        )
        kind = fetch_error(
            lambda: slow_clock.request("GET", f"http://status.test:{fake.port}/", limits=LIMITS)
        )
    assert kind is ErrorKind.TIMEOUT


# ---- response size --------------------------------------------------------------------------


def test_a_declared_huge_body_is_refused_without_reading_it() -> None:
    huge = b"HTTP/1.1 200 OK\r\nContent-Length: 999999999\r\n\r\n" + b"x" * 10
    with server(raw(huge)) as fake:
        kind = fetch_error(
            lambda: client().request("GET", f"http://status.test:{fake.port}/", limits=LIMITS)
        )
    assert kind is ErrorKind.TOO_LARGE


def test_an_undeclared_huge_body_stops_at_the_limit() -> None:
    with server(respond(200, b"x" * 5000, content_length=False)) as fake:
        kind = fetch_error(
            lambda: client().request("GET", f"http://status.test:{fake.port}/", limits=LIMITS)
        )
    assert kind is ErrorKind.TOO_LARGE


def test_a_small_body_without_a_declared_length_is_read_whole() -> None:
    with server(respond(200, b"small", content_length=False)) as fake:
        response = client().request("GET", f"http://status.test:{fake.port}/", limits=LIMITS)
    assert response.body == b"small"


def test_a_body_that_stops_mid_way_is_a_timeout_not_a_short_success() -> None:
    """Without Content-Length the body ends when the connection closes; the watchdog's close
    must not pass for a normal end."""
    limits = Limits(timeout=0.5, max_redirects=0, max_body_bytes=1024)

    def stall(conn: socket.socket, _request: bytes) -> None:
        conn.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\npartial")
        time.sleep(3)

    with server(stall) as fake:
        kind = fetch_error(
            lambda: client().request("GET", f"http://status.test:{fake.port}/", limits=limits)
        )
    assert kind is ErrorKind.TIMEOUT


def test_an_answer_that_arrives_after_the_watchdog_fired_is_not_trusted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Whether the cut-off read raises or just ends depends on the OS; both must time out."""

    def fired_at_once(self: _Watchdog) -> _Watchdog:
        self.fired = True
        return self

    monkeypatch.setattr(_Watchdog, "__enter__", fired_at_once)
    with server(respond(200, b"too late")) as fake:
        kind = fetch_error(
            lambda: client().request("GET", f"http://status.test:{fake.port}/", limits=LIMITS)
        )
    assert kind is ErrorKind.TIMEOUT


def test_a_body_exactly_at_the_limit_is_fine() -> None:
    with server(respond(200, b"x" * 1024)) as fake:
        response = client().request("GET", f"http://status.test:{fake.port}/", limits=LIMITS)
    assert len(response.body) == 1024


def test_a_content_length_next_to_chunked_cannot_lift_the_limit() -> None:
    chunk = b"x" * 600
    body = b"".join(b"%x\r\n%s\r\n" % (len(chunk), chunk) for _ in range(3)) + b"0\r\n\r\n"
    head = (
        b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nTransfer-Encoding: chunked\r\n"
        b"Connection: close\r\n\r\n"
    )
    with server(raw(head + body)) as fake:
        kind = fetch_error(
            lambda: client().request("GET", f"http://status.test:{fake.port}/", limits=LIMITS)
        )
    assert kind is ErrorKind.TOO_LARGE


def test_a_chunked_body_over_the_limit_is_refused() -> None:
    chunk = b"x" * 600
    body = b"".join(b"%x\r\n%s\r\n" % (len(chunk), chunk) for _ in range(3)) + b"0\r\n\r\n"
    head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    with server(raw(head + body)) as fake:
        kind = fetch_error(
            lambda: client().request("GET", f"http://status.test:{fake.port}/", limits=LIMITS)
        )
    assert kind is ErrorKind.TOO_LARGE


# ---- redirects --------------------------------------------------------------------------------


def test_follows_a_relative_redirect() -> None:
    with server({"/": redirect("/home"), "/home": respond(200, b"home")}) as fake:
        response = client().request("GET", f"http://status.test:{fake.port}/", limits=LIMITS)
    assert (response.status, response.body, response.redirects) == (200, b"home", 1)


def test_follows_a_redirect_to_another_allowed_host_and_resolves_it_again() -> None:
    resolver = FakeResolver(NAMES)
    with (
        server({"/": respond(200, b"there")}) as target,
        server({"/": redirect(f"http://other.test:{target.port}/")}) as start,
    ):
        response = client(resolver).request(
            "GET", f"http://status.test:{start.port}/", limits=LIMITS
        )
    assert response.body == b"there"
    assert resolver.calls == ["status.test", "other.test"]


def test_too_many_redirects_is_an_error() -> None:
    limits = Limits(timeout=2, max_redirects=2, max_body_bytes=1024)
    with server(redirect("/again")) as fake:
        kind = fetch_error(
            lambda: client().request("GET", f"http://status.test:{fake.port}/", limits=limits)
        )
    assert kind is ErrorKind.REDIRECT
    assert len(fake.requests) == 3


def test_zero_redirects_allowed_means_the_first_redirect_fails() -> None:
    limits = Limits(timeout=2, max_redirects=0, max_body_bytes=1024)
    with server(redirect("/elsewhere")) as fake:
        kind = fetch_error(
            lambda: client().request("GET", f"http://status.test:{fake.port}/", limits=limits)
        )
    assert kind is ErrorKind.REDIRECT


@pytest.mark.parametrize(
    "location",
    [
        "ftp://status.test/file",
        "javascript:alert(1)",
        "http://user:pw@status.test/",
        "http://status.test/café",
        "http://status.test:99999/",
    ],
)
def test_a_redirect_to_something_odd_is_refused(location: str) -> None:
    with server(redirect(location)) as fake:
        kind = fetch_error(
            lambda: client().request("GET", f"http://status.test:{fake.port}/", limits=LIMITS)
        )
    assert kind is ErrorKind.REDIRECT


def test_a_redirect_without_location_is_returned_as_is() -> None:
    with server(respond(302, b"")) as fake:
        response = client().request("GET", f"http://status.test:{fake.port}/", limits=LIMITS)
    assert response.status == 302


def test_redirects_are_not_followed_when_not_asked() -> None:
    with server(redirect("/next")) as fake:
        response = client().request(
            "GET", f"http://status.test:{fake.port}/", limits=LIMITS, follow_redirects=False
        )
    assert response.status == 302
    assert len(fake.requests) == 1


def test_basic_auth_from_the_url_goes_to_the_same_origin_only() -> None:
    with (
        server({"/": respond(200, b"there")}) as target,
        server(
            {"/": redirect("/in"), "/in": redirect(f"http://other.test:{target.port}/")}
        ) as start,
    ):
        client().request("GET", f"http://ann:s3cret@status.test:{start.port}/", limits=LIMITS)
    assert b"Authorization: Basic YW5uOnMzY3JldA==" in start.requests[0]
    assert b"Authorization: Basic YW5uOnMzY3JldA==" in start.requests[1]
    assert b"Authorization" not in target.requests[0]


def test_percent_encoded_credentials_are_decoded() -> None:
    with server(respond()) as fake:
        client().request("GET", f"http://a%40b:p%3Aw@status.test:{fake.port}/", limits=LIMITS)
    # base64("a@b:p:w")
    assert b"Authorization: Basic YUBiOnA6dw==" in fake.requests[0]


# ---- TLS ----------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def ca() -> trustme.CA:
    return trustme.CA()


def tls_server_context(ca: trustme.CA, name: str) -> ssl.SSLContext:
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ca.issue_cert(name).configure_cert(context)
    return context


def trusting(ca: trustme.CA) -> ssl.SSLContext:
    context = ssl.create_default_context()
    ca.configure_trust(context)
    return context


@pytest.fixture
def tls_server(ca: trustme.CA) -> Iterator[int]:
    with server(respond(200, b"secure"), tls=tls_server_context(ca, "status.test")) as fake:
        yield fake.port


def test_https_works_with_a_trusted_certificate_for_the_name(
    ca: trustme.CA, tls_server: int
) -> None:
    response = client(tls=trusting(ca)).request(
        "GET", f"https://status.test:{tls_server}/", limits=LIMITS
    )
    assert response.body == b"secure"


def test_an_untrusted_certificate_is_a_tls_error(tls_server: int) -> None:
    kind = fetch_error(
        lambda: client().request("GET", f"https://status.test:{tls_server}/", limits=LIMITS)
    )
    assert kind is ErrorKind.TLS


def test_a_certificate_for_another_name_is_a_tls_error(ca: trustme.CA, tls_server: int) -> None:
    kind = fetch_error(
        lambda: client(tls=trusting(ca)).request(
            "GET", f"https://other.test:{tls_server}/", limits=LIMITS
        )
    )
    assert kind is ErrorKind.TLS


def test_https_to_http_redirect_is_refused(ca: trustme.CA) -> None:
    with (
        server(respond(200, b"plain")) as plain,
        server(
            redirect(f"http://other.test:{plain.port}/"), tls=tls_server_context(ca, "status.test")
        ) as secure,
    ):
        kind = fetch_error(
            lambda: client(tls=trusting(ca)).request(
                "GET", f"https://status.test:{secure.port}/", limits=LIMITS
            )
        )
    assert kind is ErrorKind.REDIRECT
    assert plain.connections == 0


def _no_hostname_check(context: ssl.SSLContext) -> None:
    context.check_hostname = False


def _no_verification(context: ssl.SSLContext) -> None:
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE


@pytest.mark.parametrize("weaken", [_no_hostname_check, _no_verification])
def test_tls_verification_cannot_be_turned_off(weaken: Callable[[ssl.SSLContext], None]) -> None:
    context = ssl.create_default_context()
    weaken(context)
    with pytest.raises(ValueError, match="verification"):
        SafeHttpClient(FakeResolver(), LOOPBACK_OPEN, ssl_context=context)


def test_the_default_context_verifies_and_refuses_old_tls() -> None:
    context = SafeHttpClient(FakeResolver(), LOOPBACK_OPEN).tls_context
    assert context.verify_mode is ssl.CERT_REQUIRED
    assert context.check_hostname
    assert context.minimum_version >= ssl.TLSVersion.TLSv1_2


# ---- broken servers ---------------------------------------------------------------------------


def test_a_closed_port_is_a_connection_error() -> None:
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        port = reserved.getsockname()[1]
    # Windows takes about two seconds to report a refused loopback connection.
    patient = Limits(timeout=10, max_redirects=0, max_body_bytes=1024)
    kind = fetch_error(
        lambda: client().request("GET", f"http://status.test:{port}/", limits=patient)
    )
    assert kind is ErrorKind.CONNECTION


def test_hanging_up_without_an_answer_is_a_connection_error() -> None:
    with server(hang_up) as fake:
        kind = fetch_error(
            lambda: client().request("GET", f"http://status.test:{fake.port}/", limits=LIMITS)
        )
    assert kind is ErrorKind.CONNECTION


def test_garbage_instead_of_http_is_a_protocol_error() -> None:
    with server(raw(b"HELLO THERE\r\n\r\n")) as fake:
        kind = fetch_error(
            lambda: client().request("GET", f"http://status.test:{fake.port}/", limits=LIMITS)
        )
    assert kind is ErrorKind.PROTOCOL


def test_a_body_shorter_than_declared_is_a_protocol_error() -> None:
    with server(raw(b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nshort")) as fake:
        kind = fetch_error(
            lambda: client().request("GET", f"http://status.test:{fake.port}/", limits=LIMITS)
        )
    assert kind is ErrorKind.PROTOCOL


def test_errors_carry_no_raw_text() -> None:
    kind_only = FetchError(ErrorKind.DNS)
    assert str(kind_only) == "dns"


# ---- internals that real servers rarely reach ---------------------------------------------------


@pytest.mark.parametrize(
    ("error", "fired", "kind"),
    [
        (OSError("reset"), True, ErrorKind.TIMEOUT),
        (TimeoutError(), False, ErrorKind.TIMEOUT),
        (ssl.SSLError("bad"), False, ErrorKind.TLS),
        (http.client.RemoteDisconnected("closed"), False, ErrorKind.CONNECTION),
        (http.client.BadStatusLine("x"), False, ErrorKind.PROTOCOL),
        (ConnectionResetError(), False, ErrorKind.CONNECTION),
        (AttributeError("race after abort"), False, ErrorKind.PROTOCOL),
    ],
)
def test_errors_are_classified_without_their_text(
    error: Exception, fired: bool, kind: ErrorKind
) -> None:
    assert _classify(error, fired=fired) is kind


def test_a_malformed_url_is_a_failed_check_not_a_crash() -> None:
    kind = fetch_error(lambda: client().request("GET", "https://a.example:44a/", limits=LIMITS))
    assert kind is ErrorKind.PROTOCOL


def test_an_abort_before_connecting_closes_the_new_socket() -> None:
    with server(respond()) as fake:
        connection = _PinnedConnection("status.test", fake.port, "127.0.0.1", None, timeout=1)
        connection.abort()
        with pytest.raises(TimeoutError):
            connection.connect()
    assert connection._raw is not None
    assert connection._raw.fileno() == -1


def test_an_abort_during_the_tls_handshake_cuts_it() -> None:
    """self.sock is still None while the handshake runs: the raw socket must be reachable."""
    left, right = socket.socketpair()
    with left, right:
        connection = _PinnedConnection("status.test", 443, "127.0.0.1", None, timeout=1)
        connection._raw = left
        connection.abort()
        assert right.recv(1) == b""


def test_a_handshake_that_ends_after_the_abort_is_refused(ca: trustme.CA) -> None:
    class AbortingContext:
        def __init__(self, connection: _PinnedConnection) -> None:
            self.connection = connection

        def wrap_socket(self, sock: socket.socket, server_hostname: str) -> socket.socket:
            self.connection.abort()
            return sock

    with server(respond()) as fake:
        connection = _PinnedConnection("status.test", fake.port, "127.0.0.1", None, timeout=1)
        connection._tls = AbortingContext(connection)  # type: ignore[assignment]
        with pytest.raises(TimeoutError):
            connection.connect()
        connection.close()


def test_aborting_before_connecting_is_harmless() -> None:
    _PinnedConnection("status.test", 80, "127.0.0.1", None, timeout=1).abort()


def test_aborting_a_closed_socket_is_harmless() -> None:
    connection = _PinnedConnection("status.test", 80, "127.0.0.1", None, timeout=1)
    connection.sock = socket.socket()
    connection.sock.close()
    connection.abort()
