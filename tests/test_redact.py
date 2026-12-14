import pytest

from upwatch.redact import redact_url


@pytest.mark.parametrize(
    ("url", "shown"),
    [
        ("https://example.com/", "https://example.com/"),
        ("https://example.com", "https://example.com"),
        ("http://example.com:8080/health", "http://example.com:8080/health"),
        ("https://user:hunter2@example.com/", "https://example.com/"),
        ("https://user@example.com/x", "https://example.com/x"),
        ("https://example.com/h?token=abc123&v=2", "https://example.com/h?token=***&v=***"),
        ("https://example.com/h?abc123secret", "https://example.com/h?***"),
        ("https://example.com/h?a=1&tok", "https://example.com/h?a=***&***"),
        ("https://example.com/h#secret-fragment", "https://example.com/h"),
        ("https://[2001:db8::1]:8443/", "https://[2001:db8::1]:8443/"),
        ("https://EXAMPLE.com/", "https://example.com/"),
    ],
)
def test_shows_the_url_without_credentials_query_values_or_fragment(url: str, shown: str) -> None:
    assert redact_url(url) == shown


def test_never_leaks_a_password_even_when_the_url_is_odd() -> None:
    shown = redact_url("https://a:b@c@example.com/?k=v")
    assert "b@c" not in shown
    assert "a:" not in shown
    assert "=v" not in shown


def test_a_url_without_a_host_is_shown_as_hidden() -> None:
    assert redact_url("not a url") == "(hidden)"
    assert redact_url("https://user:pw@/path") == "(hidden)"


def test_a_url_with_an_invalid_port_is_shown_as_hidden() -> None:
    assert redact_url("https://example.com:99999/") == "(hidden)"
