"""Watch upwatch handle an outage, a flapping service and a timeout, all on your machine.

    uv run python examples/demo.py            # 20 simulated runs, page in demo-site/
    uv run python examples/demo.py --cycles 6 --out /tmp/upwatch-demo

A fake server on 127.0.0.1 plays four services; a simulated clock moves 10 minutes per run,
so two hours of monitoring take a few seconds. Nothing leaves the machine. The config opens
127.0.0.0/8 with allow_networks, which is exactly the explicit opt-in a private target needs.
"""

from __future__ import annotations

import argparse
import sys
import threading
import time
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from upwatch.checker import HttpChecker
from upwatch.config import load_config
from upwatch.net.addresses import AddressPolicy
from upwatch.net.client import SafeHttpClient
from upwatch.net.resolver import SystemResolver
from upwatch.notifiers import ConsoleNotifier
from upwatch.render import HtmlRenderer, JsonRenderer
from upwatch.service import Monitor
from upwatch.store import JsonStateStore

START = datetime(2026, 12, 14, 9, 0, tzinfo=UTC)


class Scenario:
    """What each fake service does on a given run."""

    def __init__(self) -> None:
        self.cycle = 0
        self._blog_requests = 0
        self._lock = threading.Lock()

    def answer(self, path: str) -> tuple[int, bytes, float]:
        """Return (status, body, delay in seconds) for a request."""
        if path == "/shop":
            return 200, b"Welcome to the shop", 0.0
        if path == "/api":
            down = 3 <= self.cycle <= 6
            return (503, b"maintenance", 0.0) if down else (200, b'{"ok": true}', 0.0)
        if path == "/blog":
            with self._lock:
                self._blog_requests += 1
                odd = self._blog_requests % 2 == 1
            return (200, b"blog", 0.0) if odd or self.cycle > 8 else (500, b"oops", 0.0)
        if path == "/docs":
            slow = self.cycle in {5, 6}
            return 200, b"docs", 1.5 if slow else 0.0
        return 404, b"not found", 0.0


def serve(scenario: Scenario) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            status, body, delay = scenario.answer(self.path)
            time.sleep(delay)
            try:
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except ConnectionError:
                pass  # upwatch gave up waiting (the slow Docs runs): that is the point

        def log_message(self, format: str, *args: object) -> None:
            """Quiet: the demo prints what upwatch sees, not the server log."""

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class SimulatedClock:
    def __init__(self) -> None:
        self.moment = START

    def now(self) -> datetime:
        return self.moment


def config_for(port: int) -> str:
    base = f"http://127.0.0.1:{port}"
    return f"""
[settings]
title = "Demo status"
timeout_seconds = 1
retries = 0
allow_networks = ["127.0.0.0/8"]   # the fake services live on loopback

[alerts]
channel = "console"

[[targets]]
name = "Shop"
url = "{base}/shop"
expect_text = "Welcome"

[[targets]]
name = "API"
url = "{base}/api"

[[targets]]
name = "Blog"
url = "{base}/blog"

[[targets]]
name = "Docs"
url = "{base}/docs"
"""


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cycles", type=int, default=20)
    parser.add_argument("--out", type=Path, default=Path("demo-site"))
    args = parser.parse_args(argv)

    scenario = Scenario()
    server = serve(scenario)
    try:
        config = load_config(config_for(server.server_address[1]))
        clock = SimulatedClock()
        client = SafeHttpClient(SystemResolver(), AddressPolicy(config.settings.allow_networks))
        monitor = Monitor(
            config,
            HttpChecker(client, config.settings, clock),
            JsonStateStore(args.out / "state.json"),
            ConsoleNotifier(sys.stdout),
            [HtmlRenderer(), JsonRenderer()],
            clock,
        )
        (args.out / "state.json").unlink(missing_ok=True)
        for cycle in range(args.cycles):
            scenario.cycle = cycle
            print(f"--- run {cycle + 1} at {clock.now():%H:%M} UTC")
            result = monitor.run()
            for line in result.lines:
                print(f"    {line}")
            clock.moment += timedelta(minutes=10)
        args.out.mkdir(parents=True, exist_ok=True)
        for filename, content in result.pages.items():
            (args.out / filename).write_text(content, encoding="utf-8", newline="\n")
        print(f"Page written to {args.out / 'index.html'}")
    finally:
        server.shutdown()
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
