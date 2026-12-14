"""The Notifier adapters. Secrets come only from environment variables (CI secrets), never
from the config file, and no error message repeats them."""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Mapping
from typing import TextIO

from upwatch.models import Alert, AlertKind, Channel
from upwatch.net.client import _parse
from upwatch.ports import HttpClient, Limits, Notifier

NOTIFY_LIMITS = Limits(timeout=10, max_redirects=0, max_body_bytes=64 * 1024)
_BOT_TOKEN = re.compile(r"[0-9]{1,20}:[A-Za-z0-9_-]{20,100}")
_CHAT_ID = re.compile(r"-?[0-9]{1,20}|@[A-Za-z0-9_]{4,64}")
_VISIBLE = re.compile(r"[\x21-\x7e]{1,512}")


class ChannelError(ValueError):
    """The alert channel is not configured properly. Names the variable, never its value."""


class NotifyError(Exception):
    """The channel answered but did not take the alert."""


class NullNotifier:
    def send(self, alert: Alert) -> None:
        """Alerts are still tracked (and shown on the page); they just go nowhere."""


class ConsoleNotifier:
    def __init__(self, stream: TextIO | None = None) -> None:
        self._stream = stream

    def send(self, alert: Alert) -> None:
        print(f"ALERT {alert.message}", file=self._stream or sys.stdout)


class TelegramNotifier:
    def __init__(self, client: HttpClient, token: str, chat_id: str) -> None:
        self._client = client
        self._url = f"https://api.telegram.org/bot{token}/sendMessage"
        self._chat_id = chat_id

    def send(self, alert: Alert) -> None:
        body = {"chat_id": self._chat_id, "text": alert.message, "disable_web_page_preview": True}
        response = self._client.request(
            "POST",
            self._url,
            limits=NOTIFY_LIMITS,
            headers={"Content-Type": "application/json"},
            body=json.dumps(body).encode(),
            follow_redirects=False,
        )
        if response.status != 200:
            raise NotifyError(f"telegram answered HTTP {response.status}")


_NTFY_STYLE = {
    AlertKind.DOWN: ("high", "red_circle"),
    AlertKind.UP: ("default", "green_circle"),
    AlertKind.FLAPPING: ("high", "warning"),
}


class NtfyNotifier:
    def __init__(self, client: HttpClient, topic_url: str, token: str | None) -> None:
        self._client = client
        self._url = topic_url
        self._token = token

    def send(self, alert: Alert) -> None:
        priority, tags = _NTFY_STYLE[alert.kind]
        headers = {"Title": "upwatch", "Priority": priority, "Tags": tags}
        if self._token is not None:
            headers["Authorization"] = f"Bearer {self._token}"
        response = self._client.request(
            "POST",
            self._url,
            limits=NOTIFY_LIMITS,
            headers=headers,
            body=alert.message.encode(),
            follow_redirects=False,
        )
        if response.status != 200:
            raise NotifyError(f"ntfy answered HTTP {response.status}")


def _required(env: Mapping[str, str], name: str) -> str:
    value = env.get(name, "")
    if not value:
        raise ChannelError(f"{name} is not set")
    return value


def _telegram(env: Mapping[str, str], client: HttpClient) -> TelegramNotifier:
    token = _required(env, "TELEGRAM_BOT_TOKEN")
    chat_id = _required(env, "TELEGRAM_CHAT_ID")
    if not _BOT_TOKEN.fullmatch(token):
        raise ChannelError("TELEGRAM_BOT_TOKEN does not look like a bot token")
    if not _CHAT_ID.fullmatch(chat_id):
        raise ChannelError("TELEGRAM_CHAT_ID must be a number or an @channel name")
    return TelegramNotifier(client, token, chat_id)


def _ntfy(env: Mapping[str, str], client: HttpClient) -> NtfyNotifier:
    topic_url = _required(env, "NTFY_TOPIC_URL")
    try:
        parsed = _parse(topic_url, allow_credentials=False)  # the client's own parser
    except ValueError:
        raise ChannelError("NTFY_TOPIC_URL must be an https URL") from None
    if parsed.scheme != "https":
        raise ChannelError("NTFY_TOPIC_URL must be an https URL")
    token = env.get("NTFY_TOKEN") or None
    if token is not None and not _VISIBLE.fullmatch(token):
        raise ChannelError("NTFY_TOKEN must be a single line of visible characters")
    return NtfyNotifier(client, topic_url, token)


def build_notifier(
    channel: Channel,
    env: Mapping[str, str],
    client: HttpClient,
    stream: TextIO | None = None,
) -> Notifier:
    if channel == "telegram":
        return _telegram(env, client)
    if channel == "ntfy":
        return _ntfy(env, client)
    if channel == "console":
        return ConsoleNotifier(stream)
    return NullNotifier()
