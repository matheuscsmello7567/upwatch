from __future__ import annotations

import io
import json
from collections.abc import Mapping
from datetime import UTC, datetime

import pytest

from upwatch.models import Alert, AlertKind, Announced, ErrorKind
from upwatch.notifiers import (
    NOTIFY_LIMITS,
    ChannelError,
    ConsoleNotifier,
    NotifyError,
    NtfyNotifier,
    NullNotifier,
    TelegramNotifier,
    build_notifier,
)
from upwatch.ports import FetchError, Limits, Response

TOKEN = "123456789:AAH-abcdefghijklmnopqrstuvwxyz_0123"
AT = datetime(2026, 12, 14, 9, 30, tzinfo=UTC)
DOWN = Alert(AlertKind.DOWN, "api", "Billing — staging", AT, Announced.UP, ErrorKind.TIMEOUT)
UP = Alert(AlertKind.UP, "api", "API", AT, Announced.DOWN)
SETTLED = Alert(AlertKind.UP, "api", "API", AT, Announced.FLAPPING)
FLAPPING = Alert(AlertKind.FLAPPING, "api", "API", AT, Announced.UP)


TELEGRAM_OK = Response(200, b'{"ok":true}')


class RecordingClient:
    def __init__(self, answer: Response | ErrorKind = TELEGRAM_OK) -> None:
        self.answer = answer
        self.sent: list[dict[str, object]] = []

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
        self.sent.append(
            {
                "method": method,
                "url": url,
                "limits": limits,
                "headers": dict(headers or {}),
                "body": body,
                "follow_redirects": follow_redirects,
            }
        )
        if isinstance(self.answer, ErrorKind):
            raise FetchError(self.answer)
        return self.answer


def test_alert_texts_say_what_happened_and_when() -> None:
    assert DOWN.message == (
        "DOWN: Billing — staging is failing (timed out) since 2026-12-14 09:30 UTC."
    )
    assert UP.message == "UP: API is back up (2026-12-14 09:30 UTC)."
    assert SETTLED.message == "UP: API settled and is up (2026-12-14 09:30 UTC)."
    assert FLAPPING.message == (
        "FLAPPING: API keeps going up and down; up/down alerts are paused until it settles "
        "(2026-12-14 09:30 UTC)."
    )
    no_reason = Alert(AlertKind.DOWN, "api", "API", AT, Announced.UP)
    assert "(failing)" in no_reason.message


def test_console_prints_one_line_per_alert() -> None:
    out = io.StringIO()
    ConsoleNotifier(out).send(DOWN)
    assert out.getvalue() == f"ALERT {DOWN.message}\n"


def test_null_sends_nothing() -> None:
    NullNotifier().send(DOWN)


def test_telegram_posts_json_to_the_bot_api_without_following_redirects() -> None:
    client = RecordingClient()
    TelegramNotifier(client, TOKEN, "-1001234567890").send(DOWN)
    [sent] = client.sent
    assert sent["method"] == "POST"
    assert sent["url"] == f"https://api.telegram.org/bot{TOKEN}/sendMessage"
    assert sent["limits"] == NOTIFY_LIMITS
    assert sent["follow_redirects"] is False
    assert sent["headers"] == {"Content-Type": "application/json"}
    body = sent["body"]
    assert isinstance(body, bytes)
    assert json.loads(body) == {
        "chat_id": "-1001234567890",
        "text": DOWN.message,
        "disable_web_page_preview": True,
    }


def test_telegram_refusing_the_message_is_an_error_that_hides_the_token() -> None:
    client = RecordingClient(Response(401, b'{"ok":false,"description":"Unauthorized"}'))
    with pytest.raises(NotifyError) as caught:
        TelegramNotifier(client, TOKEN, "42").send(DOWN)
    assert str(caught.value) == "telegram answered HTTP 401"
    assert TOKEN not in str(caught.value)


def test_a_network_failure_reaches_the_caller_as_a_kind_only() -> None:
    client = RecordingClient(ErrorKind.TIMEOUT)
    with pytest.raises(FetchError) as caught:
        TelegramNotifier(client, TOKEN, "42").send(DOWN)
    assert caught.value.kind is ErrorKind.TIMEOUT


@pytest.mark.parametrize(
    ("alert", "priority", "tags"),
    [(DOWN, "high", "red_circle"), (UP, "default", "green_circle"), (FLAPPING, "high", "warning")],
)
def test_ntfy_posts_the_text_with_a_title_priority_and_tag(
    alert: Alert, priority: str, tags: str
) -> None:
    client = RecordingClient(Response(200, b"{}"))
    NtfyNotifier(client, "https://ntfy.sh/upwatch-7f3a9c2e1b", None).send(alert)
    [sent] = client.sent
    assert sent["url"] == "https://ntfy.sh/upwatch-7f3a9c2e1b"
    assert sent["headers"] == {"Title": "upwatch", "Priority": priority, "Tags": tags}
    assert sent["body"] == alert.message.encode()
    assert sent["follow_redirects"] is False


def test_ntfy_sends_an_access_token_when_given() -> None:
    client = RecordingClient(Response(200, b"{}"))
    NtfyNotifier(client, "https://ntfy.example/alerts", "tk_abc").send(UP)
    headers = client.sent[0]["headers"]
    assert isinstance(headers, dict)
    assert headers["Authorization"] == "Bearer tk_abc"


def test_ntfy_refusing_is_an_error_without_the_topic() -> None:
    client = RecordingClient(Response(403, b""))
    with pytest.raises(NotifyError) as caught:
        NtfyNotifier(client, "https://ntfy.sh/secret-topic", None).send(UP)
    assert str(caught.value) == "ntfy answered HTTP 403"


# ---- building the channel from the environment ----------------------------------------------


def test_none_and_console_need_no_secrets() -> None:
    client = RecordingClient()
    assert isinstance(build_notifier("none", {}, client), NullNotifier)
    assert isinstance(build_notifier("console", {}, client), ConsoleNotifier)


def test_telegram_reads_its_secrets_from_the_environment() -> None:
    client = RecordingClient()
    env = {"TELEGRAM_BOT_TOKEN": TOKEN, "TELEGRAM_CHAT_ID": "@acme_status"}
    notifier = build_notifier("telegram", env, client)
    notifier.send(UP)
    assert client.sent[0]["url"] == f"https://api.telegram.org/bot{TOKEN}/sendMessage"


def test_ntfy_reads_its_secrets_from_the_environment() -> None:
    client = RecordingClient(Response(200, b""))
    env = {"NTFY_TOPIC_URL": "https://ntfy.sh/upwatch-7f3a9c2e1b", "NTFY_TOKEN": "tk_x"}
    build_notifier("ntfy", env, client).send(UP)
    headers = client.sent[0]["headers"]
    assert isinstance(headers, dict)
    assert headers["Authorization"] == "Bearer tk_x"


def test_an_empty_ntfy_token_means_no_token() -> None:
    client = RecordingClient(Response(200, b""))
    build_notifier("ntfy", {"NTFY_TOPIC_URL": "https://ntfy.sh/t", "NTFY_TOKEN": ""}, client).send(
        UP
    )
    headers = client.sent[0]["headers"]
    assert isinstance(headers, dict)
    assert "Authorization" not in headers


@pytest.mark.parametrize(
    ("channel", "env", "message"),
    [
        ("telegram", {"TELEGRAM_CHAT_ID": "42"}, "TELEGRAM_BOT_TOKEN is not set"),
        ("telegram", {"TELEGRAM_BOT_TOKEN": TOKEN}, "TELEGRAM_CHAT_ID is not set"),
        (
            "telegram",
            {"TELEGRAM_BOT_TOKEN": "", "TELEGRAM_CHAT_ID": "4"},
            "TELEGRAM_BOT_TOKEN is not set",
        ),
        (
            "telegram",
            {"TELEGRAM_BOT_TOKEN": "123:short/../x", "TELEGRAM_CHAT_ID": "42"},
            "TELEGRAM_BOT_TOKEN does not look like a bot token",
        ),
        (
            "telegram",
            {"TELEGRAM_BOT_TOKEN": TOKEN, "TELEGRAM_CHAT_ID": "chat?x=1"},
            "TELEGRAM_CHAT_ID must be a number or an @channel name",
        ),
        ("ntfy", {}, "NTFY_TOPIC_URL is not set"),
        (
            "ntfy",
            {"NTFY_TOPIC_URL": "http://ntfy.sh/plain-http"},
            "NTFY_TOPIC_URL must be an https URL",
        ),
        (
            "ntfy",
            {"NTFY_TOPIC_URL": "https://user:pw@ntfy.sh/t"},
            "NTFY_TOPIC_URL must be an https URL",
        ),
        ("ntfy", {"NTFY_TOPIC_URL": "https://ntfy.sh/t\n"}, "NTFY_TOPIC_URL must be an https URL"),
        ("ntfy", {"NTFY_TOPIC_URL": "https://ntfy.sh/t "}, "NTFY_TOPIC_URL must be an https URL"),
        (
            "ntfy",
            {"NTFY_TOPIC_URL": "https://ntfy.sh:44a/t"},
            "NTFY_TOPIC_URL must be an https URL",
        ),
        (
            "ntfy",
            {"NTFY_TOPIC_URL": "https://ntfy.sh/t", "NTFY_TOKEN": "bad token\n"},
            "NTFY_TOKEN must be a single line of visible characters",
        ),
    ],
)
def test_missing_or_odd_secrets_are_named_but_never_echoed(
    channel: str, env: dict[str, str], message: str
) -> None:
    with pytest.raises(ChannelError) as caught:
        build_notifier(channel, env, RecordingClient())  # type: ignore[arg-type]
    assert str(caught.value) == message
    for value in env.values():
        if value:
            assert value not in str(caught.value)
