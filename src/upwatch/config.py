"""Read and validate the TOML config.

Validation is strict: an unknown key is an error (a typo must not silently fall back to a
default), and every message names the place to fix. Messages never repeat a URL, because a
URL may carry a password or token and CI logs of a public repository are public.
"""

from __future__ import annotations

import ipaddress
import re
import tomllib
import unicodedata
from collections.abc import Mapping
from typing import cast, get_args
from urllib.parse import urlsplit

from upwatch.models import Channel, Config, Method, Settings, Target
from upwatch.net.addresses import parse_networks

# 20 x (2 tries x 10 s + 3 s) = 7.7 min worst case, inside the 15 min job.
MAX_TARGETS = 20
MAX_URL_LENGTH = 2048
_CHANNELS: tuple[str, ...] = get_args(Channel.__value__)
_METHODS: tuple[str, ...] = get_args(Method.__value__)
_HOST = re.compile(r"[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*\.?")
_SAFE_KEY = re.compile(r"[A-Za-z0-9_-]{1,40}")


class ConfigError(ValueError):
    """The config cannot be used. The message says where and why, never the offending URL."""


def slugify(name: str) -> str:
    ascii_name = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode("ascii")
    return re.sub(r"[^a-z0-9]+", "-", ascii_name.lower()).strip("-")


class _Table:
    """Reads one TOML table and fails on anything unexpected."""

    def __init__(self, data: object, path: str) -> None:
        if not isinstance(data, dict):
            raise ConfigError(f"{path}: must be a table")
        self._data = cast("dict[str, object]", data)
        self._path = path
        self._seen: set[str] = set()

    def _where(self, key: str) -> str:
        return key if self._path == "config" else f"{self._path}.{key}"

    def get(self, key: str) -> object | None:
        self._seen.add(key)
        return self._data.get(key)

    def text(self, key: str, default: str | None, *, longest: int) -> str | None:
        value = self.get(key)
        if value is None:
            return default
        if not isinstance(value, str):
            raise ConfigError(f"{self._where(key)}: must be text")
        if not 1 <= len(value) <= longest:
            raise ConfigError(f"{self._where(key)}: must be 1 to {longest} characters")
        if any(unicodedata.category(char).startswith("C") for char in value):
            raise ConfigError(f"{self._where(key)}: control characters are not allowed")
        return value

    def integer(self, key: str, default: int, lowest: int, highest: int) -> int:
        value = self.get(key)
        if value is None:
            return default
        if isinstance(value, bool) or not isinstance(value, int):
            raise ConfigError(f"{self._where(key)}: must be an integer")
        if not lowest <= value <= highest:
            raise ConfigError(f"{self._where(key)}: must be between {lowest} and {highest}")
        return value

    def number(self, key: str, default: float, lowest: float, highest: float) -> float:
        value = self.get(key)
        if value is None:
            return default
        if (
            isinstance(value, bool)
            or not isinstance(value, int | float)
            or not lowest <= value <= highest
        ):
            raise ConfigError(
                f"{self._where(key)}: must be a number between {lowest:g} and {highest:g}"
            )
        return float(value)

    def flag(self, key: str, default: bool) -> bool:
        value = self.get(key)
        if value is None:
            return default
        if not isinstance(value, bool):
            raise ConfigError(f"{self._where(key)}: must be true or false")
        return value

    def texts(self, key: str) -> list[str]:
        value = self.get(key)
        if value is None:
            return []
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            raise ConfigError(f"{self._where(key)}: must be a list of text")
        return cast("list[str]", value)

    def finish(self) -> None:
        for key in self._data:
            if key not in self._seen:
                shown = f"'{key}'" if _SAFE_KEY.fullmatch(key) else "(unprintable)"
                raise ConfigError(f"{self._path}: unknown key {shown}")


def _settings(data: object) -> Settings:
    table = _Table({} if data is None else data, "settings")
    defaults = Settings()
    flap_window = table.integer("flap_window", defaults.flap_window, 4, 50)
    flap_threshold = table.integer("flap_threshold", defaults.flap_threshold, 4, 50)
    if flap_threshold > flap_window:
        raise ConfigError(
            f"settings.flap_threshold: must be between 4 and settings.flap_window ({flap_window})"
        )
    try:
        networks = parse_networks(table.texts("allow_networks"))
    except ValueError as error:
        raise ConfigError(f"settings.{error}") from None
    settings = Settings(
        title=table.text("title", defaults.title, longest=60) or defaults.title,
        timeout=table.number("timeout_seconds", defaults.timeout, 1, 60),
        retries=table.integer("retries", defaults.retries, 0, 3),
        retry_delay=table.number("retry_delay_seconds", defaults.retry_delay, 0, 30),
        fail_threshold=table.integer("fail_threshold", defaults.fail_threshold, 1, 10),
        recover_threshold=table.integer("recover_threshold", defaults.recover_threshold, 1, 10),
        flap_window=flap_window,
        flap_threshold=flap_threshold,
        max_redirects=table.integer("max_redirects", defaults.max_redirects, 0, 10),
        max_body_bytes=table.integer("max_body_kib", defaults.max_body_bytes // 1024, 1, 10240)
        * 1024,
        history_size=table.integer("history_size", defaults.history_size, 10, 10000),
        allow_networks=networks,
    )
    table.finish()
    return settings


def _channel(data: object) -> Channel:
    table = _Table({} if data is None else data, "alerts")
    channel = table.text("channel", "none", longest=20)
    if channel not in _CHANNELS:
        raise ConfigError(f"alerts.channel: must be one of {', '.join(_CHANNELS)}")
    table.finish()
    return cast("Channel", channel)


def _url(value: object, where: str) -> str:
    if value is None:
        raise ConfigError(f"{where}: is required")
    if not isinstance(value, str):
        raise ConfigError(f"{where}: must be an http(s) URL")
    if len(value) > MAX_URL_LENGTH:
        raise ConfigError(f"{where}: must be at most {MAX_URL_LENGTH} characters")
    if not value.isascii():
        raise ConfigError(f"{where}: must be ASCII; write international names as xn--...")
    if any(char <= " " or char == "\x7f" for char in value):
        raise ConfigError(f"{where}: must be a URL without spaces or control characters")
    try:
        parts = urlsplit(value)  # raises on odd brackets; the message would echo the URL
        host = parts.hostname
        parts.port  # noqa: B018 - parsing the port is the check
    except ValueError:
        raise ConfigError(f"{where}: must be a valid URL (host, port and brackets)") from None
    if parts.scheme not in {"http", "https"} or not host:
        raise ConfigError(f"{where}: must be an http(s) URL with a host")
    if not _is_ip_literal(host) and not _HOST.fullmatch(host):
        raise ConfigError(f"{where}: must be a URL with a valid host name")
    if parts.scheme == "http" and (parts.username is not None or parts.password is not None):
        raise ConfigError(f"{where}: credentials need https (over http they travel in clear)")
    return parts._replace(fragment="").geturl()


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _expect_status(value: object, where: str) -> tuple[int, ...] | None:
    if value is None:
        return None
    if not isinstance(value, list) or not 1 <= len(value) <= 20:
        raise ConfigError(f"{where}: must list 1 to 20 status codes")
    codes = cast("list[object]", value)
    if not all(
        isinstance(code, int) and not isinstance(code, bool) and 100 <= code <= 599
        for code in codes
    ):
        raise ConfigError(f"{where}: codes must be between 100 and 599")
    return tuple(cast("list[int]", codes))


def _target(data: object, index: int) -> Target:
    path = f"targets[{index}]"
    table = _Table(data, path)
    name = table.text("name", None, longest=60)
    if name is None:
        raise ConfigError(f"{path}.name: is required")
    name = name.strip()
    target_id = slugify(name)
    if not target_id:
        raise ConfigError(f"{path}.name: must contain a letter or a digit")
    url = _url(table.get("url"), f"{path}.url")
    method = table.text("method", "GET", longest=10)
    if method not in _METHODS:
        raise ConfigError(f"{path}.method: must be GET or HEAD")
    expect_text = table.text("expect_text", None, longest=200)
    if method == "HEAD" and expect_text is not None:
        raise ConfigError(f"{path}.expect_text: a HEAD response has no body")
    target = Target(
        id=target_id,
        name=name,
        url=url,
        method=cast("Method", method),
        expect_status=_expect_status(table.get("expect_status"), f"{path}.expect_status"),
        expect_text=expect_text,
        show_url=table.flag("show_url", default=False),
    )
    table.finish()
    return target


def _targets(data: object) -> tuple[Target, ...]:
    if data is None or data == []:
        raise ConfigError("targets: at least one target is required")
    if not isinstance(data, list):
        raise ConfigError("targets: must be a list of tables")
    items = cast("list[object]", data)
    if len(items) > MAX_TARGETS:
        raise ConfigError(f"targets: at most {MAX_TARGETS} targets")
    targets: list[Target] = []
    seen: set[str] = set()
    for index, item in enumerate(items):
        target = _target(item, index)
        if target.id in seen:
            raise ConfigError(
                f"targets[{index}].name: {target.name!r} has the same id ({target.id}) "
                "as another target"
            )
        seen.add(target.id)
        targets.append(target)
    return tuple(targets)


def load_config(text: str) -> Config:
    try:
        data: Mapping[str, object] = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise ConfigError(f"config: not valid TOML ({error})") from None
    root = _Table(dict(data), "config")
    settings = _settings(root.get("settings"))
    channel = _channel(root.get("alerts"))
    targets = _targets(root.get("targets"))
    root.finish()
    return Config(targets=targets, settings=settings, channel=channel)
