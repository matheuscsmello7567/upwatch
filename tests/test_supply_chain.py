"""Guards the pins and settings that keep CI and the scheduled monitor reproducible and tight."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
SHA = re.compile(r"[0-9a-f]{40}")


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _locked_version(package: str) -> str:
    found = re.search(
        rf'^name = "{package}"\nversion = "([^"]+)"', _text(ROOT / "uv.lock"), re.MULTILINE
    )
    assert found is not None
    return found.group(1)


def test_there_are_workflows_to_check() -> None:
    assert [path.name for path in WORKFLOWS] == ["ci.yml", "monitor.yml"]


def test_upwatch_has_no_runtime_dependencies() -> None:
    project = tomllib.loads(_text(ROOT / "pyproject.toml"))["project"]
    assert project["dependencies"] == []


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda p: p.name)
def test_actions_are_pinned_to_a_commit_sha(workflow: Path) -> None:
    refs = re.findall(r"uses: *\S+@(\S+)", _text(workflow))
    assert refs
    assert all(SHA.fullmatch(ref) for ref in refs)


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda p: p.name)
def test_workflows_start_with_no_permissions(workflow: Path) -> None:
    assert re.search(r"^permissions: \{\}$", _text(workflow), re.MULTILINE)


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda p: p.name)
def test_every_checkout_drops_the_token(workflow: Path) -> None:
    text = _text(workflow)
    checkouts = re.findall(r"uses: actions/checkout@\S+.*\n((?: {8,}.*\n)*)", text)
    assert checkouts
    assert all("persist-credentials: false" in block for block in checkouts)


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda p: p.name)
def test_setup_uv_installs_a_fixed_uv_version(workflow: Path) -> None:
    steps = re.findall(r"uses: astral-sh/setup-uv@\S+.*\n((?: {8,}.*\n)*)", _text(workflow))
    assert steps
    assert all(re.search(r'version: "\d+\.\d+\.\d+"', step) for step in steps)


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda p: p.name)
def test_no_expression_is_pasted_into_a_shell_script(workflow: Path) -> None:
    """${{ }} inside run: is template injection; values go through env: instead."""
    for block in re.findall(r"run: \|\n((?: {10,}.*\n)*)", _text(workflow)):
        assert "${{" not in block


def test_only_the_publish_job_can_write_and_it_runs_no_project_code() -> None:
    monitor = _text(ROOT / ".github" / "workflows" / "monitor.yml")
    publish = monitor.split("\n  publish:\n", 1)[1]
    check = monitor.split("\n  check:\n", 1)[1].split("\n  publish:\n", 1)[0]
    assert "contents: write" in publish
    assert "contents: write" not in check
    assert "uv " not in publish
    assert "upwatch" not in publish.replace("upwatch never", "")


def test_the_monitor_builds_nothing_and_pins_python() -> None:
    """The job with the secrets downloads no build backend and runs a known Python."""
    check = _text(ROOT / ".github" / "workflows" / "monitor.yml").split("\n  publish:\n")[0]
    assert "uv sync" not in check
    assert "--no-project --python 3.13 python -m upwatch" in check
    assert "PYTHONPATH: src" in check


def test_publish_copies_only_the_expected_files() -> None:
    publish = _text(ROOT / ".github" / "workflows" / "monitor.yml").split("\n  publish:\n")[1]
    assert "cp out/state.json out/site/index.html out/site/status.json pub/" in publish
    assert "cd out" not in publish


def test_pre_commit_hooks_are_frozen_to_a_commit_sha() -> None:
    revs = re.findall(r"rev: *(\S+)", _text(ROOT / ".pre-commit-config.yaml"))
    assert revs
    assert all(SHA.fullmatch(rev) for rev in revs)


def test_pre_commit_ruff_matches_the_locked_ruff() -> None:
    assert f"# frozen: v{_locked_version('ruff')}" in _text(ROOT / ".pre-commit-config.yaml")


def test_the_real_config_and_outputs_are_ignored_by_git() -> None:
    ignored = _text(ROOT / ".gitignore").splitlines()
    for pattern in ("*.local.toml", "state.json", "site/", "demo-site/", ".env"):
        assert pattern in ignored
