import socket

import pytest

from tests.conftest import RealNetworkError


def test_a_connection_outside_the_machine_is_refused() -> None:
    with socket.socket() as sock, pytest.raises(RealNetworkError):
        sock.connect(("93.184.215.14", 80))


def test_create_connection_to_a_real_host_is_refused() -> None:
    with pytest.raises(RealNetworkError):
        socket.create_connection(("8.8.8.8", 53), timeout=1)


def test_resolving_a_real_name_is_refused() -> None:
    with pytest.raises(RealNetworkError):
        socket.getaddrinfo("example.com", 443)


def test_loopback_stays_open_for_fake_servers() -> None:
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        with socket.create_connection(server.getsockname(), timeout=1):
            pass
