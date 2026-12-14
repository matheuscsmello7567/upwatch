"""Manual mutation testing: break the code on purpose, one change at a time, and check that
at least one test fails. A test that has never failed proves nothing.

    uv run python scripts/mutation.py            # every mutation, markdown table on stdout
    uv run python scripts/mutation.py M5 M12     # only those
    uv run python scripts/mutation.py --write    # also rewrite docs/mutation-testing.md

Coverage is off during the runs, so only a failing assertion counts as a kill. Each file is
restored and checked by SHA-256 before the next mutation.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import subprocess
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "upwatch"


@dataclass(frozen=True)
class Mutation:
    id: str
    description: str
    file: str
    old: str
    new: str


MUTATIONS = [
    # SSRF policy
    Mutation(
        "M1",
        "multicast counted as public",
        "net/addresses.py",
        "return address.is_global and not address.is_multicast",
        "return address.is_global",
    ),
    Mutation(
        "M2",
        "metadata opened by any allowed range",
        "net/addresses.py",
        "network.prefixlen == network.max_prefixlen and address in network",
        "address in network",
    ),
    Mutation(
        "M3",
        "IPv4-mapped IPv6 not unwrapped",
        "net/addresses.py",
        "if address.ipv4_mapped is not None:",
        "if False:",
    ),
    Mutation(
        "M4",
        "6to4 / Teredo / NAT64 not unwrapped",
        "net/addresses.py",
        "if not all(self.allows(inner) for inner in _wrapped_ipv4(address)):",
        "if False:",
    ),
    # Safe client
    Mutation(
        "M5",
        "only the first DNS answer checked (rebinding door)",
        "net/client.py",
        "if not all(self._policy.allows(address) for address in addresses):",
        "if not self._policy.allows(addresses[0]):",
    ),
    Mutation(
        "M6",
        "address policy skipped",
        "net/client.py",
        "raise FetchError(ErrorKind.BLOCKED)",
        "pass",
    ),
    Mutation(
        "M7",
        "connects to the name, not the checked address (no DNS pinning)",
        "net/client.py",
        "socket.create_connection((self._address, self.port), self.timeout)",
        "socket.create_connection((self.host, self.port), self.timeout)",
    ),
    Mutation(
        "M8",
        "https -> http redirect allowed",
        "net/client.py",
        'if current.scheme == "https" and following.scheme == "http":',
        "if False:",
    ),
    Mutation(
        "M9",
        "credentials allowed inside a redirect",
        "net/client.py",
        "following = _parse(urljoin(current.url, location), allow_credentials=False)",
        "following = _parse(urljoin(current.url, location), allow_credentials=True)",
    ),
    Mutation(
        "M10",
        "basic auth sent to every origin",
        "net/client.py",
        "if authorization is not None and current.origin == first_origin:",
        "if authorization is not None:",
    ),
    Mutation(
        "M11",
        "one redirect more than the limit",
        "net/client.py",
        "if redirects >= limits.max_redirects:",
        "if redirects > limits.max_redirects:",
    ),
    Mutation(
        "M12",
        "declared Content-Length not checked",
        "net/client.py",
        "if response.length > limit:",
        "if False:",
    ),
    Mutation(
        "M13",
        "undeclared body read past the limit",
        "net/client.py",
        "    data = response.read(limit + 1)\n    if len(data) > limit:",
        "    data = response.read()\n    if False:",
    ),
    Mutation(
        "M14",
        "TLS verification may be turned off",
        "net/client.py",
        "if context.verify_mode is not ssl.CERT_REQUIRED or not context.check_hostname:",
        "if False:",
    ),
    Mutation(
        "M15",
        "no watchdog: one socket timeout per read (slow drip wins)",
        "net/client.py",
        "self._timer.start()",
        "pass",
    ),
    Mutation(
        "M16",
        "answer trusted after the deadline passed",
        "net/client.py",
        "            if watchdog.fired:\n                raise FetchError(ErrorKind.TIMEOUT)",
        "            if False:\n                raise FetchError(ErrorKind.TIMEOUT)",
    ),
    Mutation(
        "M17",
        "DNS lookup without a deadline",
        "net/resolver.py",
        "worker.join(timeout)",
        "worker.join()",
    ),
    # Alert policy
    Mutation(
        "M18",
        "no hysteresis: one failure is an outage",
        "policy.py",
        "fail_streak >= rules.fail_threshold",
        "fail_streak >= 1",
    ),
    Mutation(
        "M19",
        "no deduplication: DOWN sent every run",
        "policy.py",
        "elif status is Status.DOWN and announced is not Announced.DOWN:",
        "elif status is Status.DOWN:",
    ),
    Mutation(
        "M20",
        "flapping does not mute up/down alerts",
        "policy.py",
        "    if flapping:\n        if announced",
        "    if False:\n        if announced",
    ),
    Mutation(
        "M21",
        "flapping never ends",
        "policy.py",
        "flapping = changes > FLAP_EXIT_CHANGES",
        "flapping = True",
    ),
    Mutation(
        "M22",
        "no 'back up' alert after an outage",
        "policy.py",
        "announced in {Announced.DOWN, Announced.FLAPPING}",
        "announced in {Announced.FLAPPING}",
    ),
    # Service
    Mutation(
        "M23",
        "alert dropped when sending fails",
        "service.py",
        "                break\n            queue.pop(0)",
        "                queue.pop(0)\n                break\n            queue.pop(0)",
    ),
    Mutation("M24", "history grows without bound", "service.py", "result)[-keep:]", "result)"),
    # Config
    Mutation(
        "M25",
        "unknown config keys accepted",
        "config.py",
        'raise ConfigError(f"{self._path}: unknown key {shown}")',
        "pass",
    ),
    Mutation(
        "M26",
        "config error repeats the URL (may hold a password)",
        "config.py",
        'raise ConfigError(f"{where}: must be an http(s) URL with a host")',
        'raise ConfigError(f"{where}: must be an http(s) URL with a host: {value}")',
    ),
    # What is shown
    Mutation(
        "M27",
        "password kept in the shown URL",
        "redact.py",
        'netloc = host if port is None else f"{host}:{port}"',
        "netloc = parts.netloc",
    ),
    Mutation(
        "M28",
        "query values shown",
        "redact.py",
        'urlencode([(piece.partition("=")[0], "***")], safe="*") if "=" in piece',
        'piece if "=" in piece',
    ),
    Mutation(
        "M29",
        "raw URL on the page when show_url is on",
        "view.py",
        "redact_url(target.url) if target.show_url",
        "target.url if target.show_url",
    ),
    Mutation(
        "M30",
        "target name not escaped (XSS)",
        "render.py",
        "f'{_e(view.name)}</h2>",
        "f'{view.name}</h2>",
    ),
    Mutation(
        "M31",
        "page without Content-Security-Policy",
        "render.py",
        'f\'<meta http-equiv="Content-Security-Policy" content="{CSP}">\\n\'',
        "''",
    ),
    Mutation(
        "M32",
        "workflow-command prefix dropped from log lines",
        "cli.py",
        'print(f"check: {line}", file=out)',
        "print(line, file=out)",
    ),
    # Alert channels
    Mutation(
        "M33",
        "Telegram error message carries the token URL",
        "notifiers.py",
        'raise NotifyError(f"telegram answered HTTP {response.status}")',
        'raise NotifyError(f"telegram answered HTTP {response.status} at {self._url}")',
    ),
    Mutation(
        "M34",
        "alert channel follows redirects",
        "notifiers.py",
        "            body=json.dumps(body).encode(),\n            follow_redirects=False,",
        "            body=json.dumps(body).encode(),\n            follow_redirects=True,",
    ),
    Mutation(
        "M35",
        "plain-http ntfy topic accepted",
        "notifiers.py",
        'if parsed.scheme != "https":',
        "if False:",
    ),
    # Checker and store
    Mutation(
        "M36",
        "expected text ignored",
        "checker.py",
        "elif target.expect_text is not None and",
        "elif False and",
    ),
    Mutation(
        "M37",
        "failures not retried",
        "checker.py",
        "for _ in range(self._settings.retries):",
        "for _ in range(0):",
    ),
    Mutation(
        "M38",
        "state file loaded leniently (unknown status accepted)",
        "store.py",
        "        return kind(_text(value))\n    except ValueError:\n        _damaged()",
        "        return kind(_text(value))\n    except ValueError:\n        return list(kind)[0]",
    ),
]


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _run(mutation: Mutation) -> tuple[bool, str]:
    path = SRC / mutation.file
    original = path.read_bytes()
    digest = _sha(path)
    text = original.decode("utf-8")
    if text.count(mutation.old) != 1:
        raise SystemExit(f"{mutation.id}: the text to mutate must occur exactly once")
    try:
        path.write_bytes(text.replace(mutation.old, mutation.new).encode("utf-8"))
        completed = subprocess.run(
            [sys.executable, "-m", "pytest", "-x", "-q", "--no-cov", "-p", "no:cacheprovider"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )
    finally:
        path.write_bytes(original)
    if _sha(path) != digest:
        raise SystemExit(f"{mutation.id}: {path} was not restored")
    failed = re.search(r"^FAILED (\S+)", completed.stdout, re.MULTILINE)
    killer = failed.group(1).replace("tests/", "") if failed else ""
    return completed.returncode != 0, killer


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("ids", nargs="*")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    chosen = [m for m in MUTATIONS if not args.ids or m.id in args.ids]
    rows = []
    killed = 0
    for mutation in chosen:
        dead, killer = _run(mutation)
        killed += dead
        verdict = killer if dead else "**SURVIVED**"
        print(f"{mutation.id}: {'killed' if dead else 'SURVIVED'} {killer}", file=sys.stderr)
        rows.append(
            f"| {mutation.id} | {mutation.description} | `src/upwatch/{mutation.file}` "
            f"| {verdict} |"
        )
    table = "\n".join(
        [
            f"{killed} of {len(chosen)} mutations killed",
            "",
            "| # | Mutation | File | Killed by (first failing test) |",
            "| --- | --- | --- | --- |",
            *rows,
        ]
    )
    print(table)
    if args.write:
        today = datetime.now(UTC).date().isoformat()
        (ROOT / "docs" / "mutation-testing.md").write_text(
            "# Mutation testing (manual)\n\n"
            "A test that has never failed proves nothing. `uv run python scripts/mutation.py` "
            "applies each mutation below to one file, runs the whole suite with coverage off "
            "(so only a failing assertion counts as a kill), then restores the file and checks "
            "it by SHA-256 before the next one.\n\n"
            "Each mutation is a bug someone could plausibly write: a security check deleted, a "
            "limit loosened, a default made unsafe.\n\n"
            f"## Run of {today}\n\n{table}\n",
            encoding="utf-8",
            newline="\n",
        )
    return 0 if killed == len(chosen) else 1


if __name__ == "__main__":
    raise SystemExit(main())
