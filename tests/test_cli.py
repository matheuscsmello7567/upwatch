from __future__ import annotations

import io
import json
import runpy
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.servers import FakeServer, respond, server
from upwatch import __version__
from upwatch.cli import MAX_CONFIG_BYTES, main


@pytest.fixture
def fake() -> Iterator[FakeServer]:
    with server({"/ok": respond(200, b"healthy"), "/down": respond(503, b"")}) as running:
        yield running


def config_text(port: int, channel: str = "console") -> str:
    return f"""
[settings]
title = "Test status"
retries = 0
fail_threshold = 1
allow_networks = ["127.0.0.0/8"]

[alerts]
channel = "{channel}"

[[targets]]
name = "Healthy"
url = "http://127.0.0.1:{port}/ok"
expect_text = "healthy"

[[targets]]
name = "Broken"
url = "http://127.0.0.1:{port}/down"
"""


def run(args: list[str], env: dict[str, str] | None = None) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = main(args, env=env or {}, stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


def test_a_run_checks_alerts_saves_and_writes_the_site(fake: FakeServer, tmp_path: Path) -> None:
    config = tmp_path / "upwatch.toml"
    config.write_text(config_text(fake.port), encoding="utf-8")
    state, site = tmp_path / "data" / "state.json", tmp_path / "site"
    code, out, err = run(
        ["run", "--config", str(config), "--state", str(state), "--site", str(site)]
    )
    assert code == 0
    assert err == ""
    lines = out.splitlines()
    checks = [line for line in lines if line.startswith("check: ")]
    assert checks[0].startswith("check: Healthy: ok ")
    assert checks[0].endswith(" ms -> unknown")  # one success is not yet "up"
    assert checks[1] == "check: Broken: fail (unexpected HTTP status) -> down"
    assert "ALERT DOWN: Broken is failing (unexpected HTTP status)" in out
    assert lines[-1] == "1 alert(s) sent, 0 pending"
    assert json.loads(state.read_text(encoding="utf-8"))["version"] == 1
    assert "Test status" in (site / "index.html").read_text(encoding="utf-8")
    assert json.loads((site / "status.json").read_text(encoding="utf-8"))["title"] == "Test status"


def test_the_config_can_come_from_an_environment_variable(
    fake: FakeServer, tmp_path: Path
) -> None:
    env = {"UPWATCH_CONFIG": config_text(fake.port, "none")}
    code, out, _ = run(
        [
            "run",
            "--config-env",
            "UPWATCH_CONFIG",
            "--state",
            str(tmp_path / "s.json"),
            "--site",
            str(tmp_path / "site"),
        ],
        env,
    )
    assert code == 0
    assert "check: Broken: fail" in out
    assert "ALERT" not in out


def test_warnings_become_github_annotations_inside_actions(
    fake: FakeServer, tmp_path: Path
) -> None:
    state = tmp_path / "state.json"
    state.write_text("{damaged", encoding="utf-8")
    env = {"UPWATCH_CONFIG": config_text(fake.port, "none"), "GITHUB_ACTIONS": "true"}
    args = ["run", "--config-env", "UPWATCH_CONFIG", "--state", str(state)]
    code, out, _ = run([*args, "--site", str(tmp_path / "site")], env)
    assert code == 0
    assert "::warning::state file unreadable (the state file is damaged); starting fresh" in out


def test_warnings_go_to_stderr_outside_actions(fake: FakeServer, tmp_path: Path) -> None:
    state = tmp_path / "state.json"
    state.write_text("{damaged", encoding="utf-8")
    env = {"UPWATCH_CONFIG": config_text(fake.port, "none")}
    args = ["run", "--config-env", "UPWATCH_CONFIG", "--state", str(state)]
    code, _, err = run([*args, "--site", str(tmp_path / "site")], env)
    assert code == 0
    assert err == "warning: state file unreadable (the state file is damaged); starting fresh\n"


@pytest.mark.parametrize(
    ("args", "env", "message"),
    [
        (["--config-env", "UPWATCH_CONFIG"], {}, "environment variable UPWATCH_CONFIG is empty"),
        (["--config-env", "bad-name"], {}, "--config-env must be a variable name"),
        (["--config", "missing.toml"], {}, "cannot read the config file missing.toml"),
        (["--config-env", "C"], {"C": "[[targets]]\nname = 'A'"}, "targets[0].url: is required"),
        (
            ["--config-env", "C"],
            {
                "C": "[alerts]\nchannel = 'telegram'\n[[targets]]\nname='A'\nurl='https://a.example/'"
            },
            "TELEGRAM_BOT_TOKEN is not set",
        ),
    ],
)
def test_setup_mistakes_exit_with_2_and_a_clear_message(
    args: list[str],
    env: dict[str, str],
    message: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    code, out, err = run(["run", *args], env)
    assert code == 2
    assert out == ""
    assert err == f"upwatch: {message}\n"


def test_an_oversized_config_file_is_refused(tmp_path: Path) -> None:
    config = tmp_path / "big.toml"
    config.write_bytes(b"#" * (MAX_CONFIG_BYTES + 1))
    code, _, err = run(["run", "--config", str(config)])
    assert code == 2
    assert "is larger than" in err


def test_a_config_file_that_is_not_utf8_is_refused(tmp_path: Path) -> None:
    config = tmp_path / "latin1.toml"
    config.write_bytes(b"title = '\xff'")
    code, _, err = run(["run", "--config", str(config)])
    assert code == 2
    assert "cannot read the config file" in err


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        main(["--version"])
    assert caught.value.code == 0
    assert capsys.readouterr().out == f"upwatch {__version__}\n"


def test_a_command_is_required(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        main([])
    assert caught.value.code == 2
    assert "required" in capsys.readouterr().err


def test_python_dash_m_runs_the_cli(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["upwatch", "--version"])
    with pytest.raises(SystemExit) as caught:
        runpy.run_module("upwatch", run_name="__main__")
    assert caught.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_main_defaults_to_the_real_environment_and_streams(
    fake: FakeServer,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("UPWATCH_TEST_CONFIG", config_text(fake.port, "none"))
    monkeypatch.chdir(tmp_path)
    assert main(["run", "--config-env", "UPWATCH_TEST_CONFIG"]) == 0
    assert "check: Healthy" in capsys.readouterr().out
    assert (tmp_path / "state.json").exists()
    assert (tmp_path / "site" / "index.html").exists()
