"""Command line and composition root: the only place that picks the real adapters."""

from __future__ import annotations

import argparse
import os
import re
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TextIO

from upwatch import __version__
from upwatch.checker import HttpChecker
from upwatch.clock import SystemClock
from upwatch.config import ConfigError, load_config
from upwatch.models import Config
from upwatch.net.addresses import AddressPolicy
from upwatch.net.client import SafeHttpClient
from upwatch.net.resolver import SystemResolver
from upwatch.notifiers import ChannelError, build_notifier
from upwatch.render import HtmlRenderer, JsonRenderer
from upwatch.service import Monitor
from upwatch.store import JsonStateStore

MAX_CONFIG_BYTES = 1024 * 1024
_VARIABLE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


class _SetupError(Exception):
    pass


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="upwatch",
        description="Check a list of URLs, alert when one goes down or comes back, "
        "and write a static status page.",
    )
    parser.add_argument("--version", action="version", version=f"upwatch {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser(
        "run", help="check every target once, send alerts, save the state, write the page"
    )
    source = run.add_mutually_exclusive_group(required=True)
    source.add_argument("--config", type=Path, help="TOML config file")
    source.add_argument(
        "--config-env",
        metavar="NAME",
        help="read the TOML config from this environment variable (a CI secret)",
    )
    run.add_argument("--state", type=Path, default=Path("state.json"), help="state file")
    run.add_argument("--site", type=Path, default=Path("site"), help="where to write the page")
    return parser


def _read_config(args: argparse.Namespace, env: Mapping[str, str]) -> Config:
    if args.config_env is not None:
        if not _VARIABLE.fullmatch(args.config_env):
            raise _SetupError("--config-env must be a variable name")
        text = env.get(args.config_env, "")
        if not text:
            raise _SetupError(f"environment variable {args.config_env} is empty")
    else:
        path: Path = args.config
        try:
            if path.stat().st_size > MAX_CONFIG_BYTES:
                raise _SetupError(f"{path} is larger than {MAX_CONFIG_BYTES} bytes")
            text = path.read_bytes().decode("utf-8")
        except (OSError, UnicodeDecodeError):
            raise _SetupError(f"cannot read the config file {path}") from None
    return load_config(text)


def main(
    argv: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    args = _parser().parse_args(argv)
    env = os.environ if env is None else env
    out = stdout or sys.stdout
    err = stderr or sys.stderr
    clock = SystemClock()
    try:
        config = _read_config(args, env)
        client = SafeHttpClient(SystemResolver(), AddressPolicy(config.settings.allow_networks))
        notifier = build_notifier(config.channel, env, client, out)
    except (_SetupError, ConfigError, ChannelError) as error:
        print(f"upwatch: {error}", file=err)
        return 2

    monitor = Monitor(
        config,
        HttpChecker(client, config.settings, clock),
        JsonStateStore(args.state),
        notifier,
        [HtmlRenderer(), JsonRenderer()],
        clock,
    )
    result = monitor.run()

    args.site.mkdir(parents=True, exist_ok=True)
    for filename, content in result.pages.items():
        (args.site / filename).write_text(content, encoding="utf-8", newline="\n")
    for line in result.lines:
        # Prefixed so that no target name can start a GitHub workflow command ("::...").
        print(f"check: {line}", file=out)
    for warning in result.warnings:
        if env.get("GITHUB_ACTIONS") == "true":
            print(f"::warning::{warning}", file=out)
        else:
            print(f"warning: {warning}", file=err)
    print(f"{result.sent} alert(s) sent, {result.pending} pending", file=out)
    return 0
