"""The README demo must keep working: it runs the real adapters against fake local services."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from examples.demo import main


def test_the_demo_shows_an_outage_a_timeout_and_a_flapping_service(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["--out", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    alerts = [line for line in out.splitlines() if line.startswith("ALERT ")]
    assert alerts == [
        "ALERT DOWN: API is failing (unexpected HTTP status) since 2026-12-14 09:40 UTC.",
        "ALERT FLAPPING: Blog keeps going up and down; up/down alerts are paused until it "
        "settles (2026-12-14 10:00 UTC).",
        "ALERT DOWN: Docs is failing (timed out) since 2026-12-14 10:00 UTC.",
        "ALERT UP: API is back up (2026-12-14 10:20 UTC).",
        "ALERT UP: Docs is back up (2026-12-14 10:20 UTC).",
        "ALERT UP: Blog settled and is up (2026-12-14 11:40 UTC).",
    ]
    status = json.loads((tmp_path / "status.json").read_text(encoding="utf-8"))
    assert [target["status"] for target in status["targets"]] == ["up", "up", "up", "up"]
    assert "127.0.0.1" not in (tmp_path / "index.html").read_text(encoding="utf-8")
