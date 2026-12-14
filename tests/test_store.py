from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest

from upwatch.models import (
    Alert,
    AlertKind,
    Announced,
    CheckResult,
    ErrorKind,
    Snapshot,
    Status,
    TargetState,
)
from upwatch.store import MAX_STATE_BYTES, JsonStateStore, StoreError

AT = datetime(2026, 12, 14, 9, 30, tzinfo=UTC)

SNAPSHOT = Snapshot(
    states={
        "api": TargetState(
            status=Status.DOWN,
            since=AT,
            fail_streak=3,
            ok_streak=0,
            recent=(True, False, False, False),
            flapping=False,
            announced=Announced.DOWN,
            last_error=ErrorKind.TLS,
        ),
        "site": TargetState(),
    },
    history={
        "api": (
            CheckResult(
                "api", AT - timedelta(minutes=10), ok=True, latency_ms=120, status_code=200
            ),
            CheckResult("api", AT, ok=False, error=ErrorKind.TLS),
        ),
        "site": (),
    },
    pending=(
        Alert(
            kind=AlertKind.DOWN,
            target_id="api",
            target_name="Prévias API",
            at=AT,
            previous=Announced.UP,
            error=ErrorKind.TLS,
        ),
    ),
)


def test_a_missing_file_is_an_empty_snapshot(tmp_path: Path) -> None:
    assert JsonStateStore(tmp_path / "state.json").load() == Snapshot()


def test_what_is_saved_loads_back_the_same(tmp_path: Path) -> None:
    store = JsonStateStore(tmp_path / "nested" / "state.json")
    store.save(SNAPSHOT)
    assert store.load() == SNAPSHOT


def test_the_file_is_byte_for_byte_deterministic(tmp_path: Path) -> None:
    first, second = tmp_path / "a.json", tmp_path / "b.json"
    JsonStateStore(first).save(SNAPSHOT)
    JsonStateStore(second).save(SNAPSHOT)
    assert first.read_bytes() == second.read_bytes()
    assert first.read_bytes().endswith(b"\n")
    data = json.loads(first.read_text(encoding="utf-8"))
    assert data["version"] == 1
    assert list(data["targets"]) == ["api", "site"]


def test_history_is_stored_compactly(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    JsonStateStore(path).save(SNAPSHOT)
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["targets"]["api"]["history"] == [
        ["2026-12-14T09:20:00Z", 1, 120, 200, None],
        ["2026-12-14T09:30:00Z", 0, None, None, "tls"],
    ]
    assert data["targets"]["api"]["state"]["recent"] == "+---"


def test_saving_leaves_no_temporary_file(tmp_path: Path) -> None:
    JsonStateStore(tmp_path / "state.json").save(SNAPSHOT)
    assert [p.name for p in tmp_path.iterdir()] == ["state.json"]


def test_times_are_stored_in_utc(tmp_path: Path) -> None:
    brasilia = timezone(timedelta(hours=-3))
    local = Snapshot(
        states={"x": TargetState(since=datetime(2026, 12, 14, 6, 30, tzinfo=brasilia))}
    )
    store = JsonStateStore(tmp_path / "state.json")
    store.save(local)
    assert store.load().states["x"].since == AT


@pytest.mark.parametrize(
    "mangle",
    [
        lambda d: "not json at all {",
        lambda d: [],
        lambda d: {**d, "version": 2},
        lambda d: {**d, "targets": []},
        lambda d: {**d, "pending": {}},
        lambda d: d | {"targets": {"api": {"state": {}, "history": []}}},
        lambda d: d | {"targets": {"api": {"history": []}}},
        lambda d: _set(d, ["targets", "api", "state", "status"], "maybe"),
        lambda d: _set(d, ["targets", "api", "state", "fail_streak"], -1),
        lambda d: _set(d, ["targets", "api", "state", "fail_streak"], True),
        lambda d: _set(d, ["targets", "api", "state", "recent"], "+x"),
        lambda d: _set(d, ["targets", "api", "state", "flapping"], "no"),
        lambda d: _set(d, ["targets", "api", "state", "since"], "2026-12-14T09:30:00"),
        lambda d: _set(d, ["targets", "api", "state", "since"], "yesterday"),
        lambda d: _set(d, ["targets", "api", "state", "since"], 5),
        lambda d: _set(d, ["targets", "api", "state", "last_error"], "boom"),
        lambda d: _set(d, ["targets", "api", "history"], [["2026-12-14T09:30:00Z", 1]]),
        lambda d: _set(d, ["targets", "api", "history"], "[]"),
        lambda d: _set(
            d, ["targets", "api", "history"], [["2026-12-14T09:30:00Z", 2, 1, 1, None]]
        ),
        lambda d: _set(
            d, ["targets", "api", "history"], [["2026-12-14T09:30:00Z", 1, "1", 200, None]]
        ),
        lambda d: _set(d, ["pending"], [{"kind": "down"}]),
        lambda d: _set(d, ["pending"], ["down"]),
        lambda d: _set(d, ["pending", 0, "target_name"], 7),
    ],
)
def test_a_damaged_file_is_refused_as_a_whole(tmp_path: Path, mangle: object) -> None:
    path = tmp_path / "state.json"
    JsonStateStore(path).save(SNAPSHOT)
    assert callable(mangle)
    damaged = mangle(json.loads(path.read_text(encoding="utf-8")))
    path.write_text(damaged if isinstance(damaged, str) else json.dumps(damaged), encoding="utf-8")
    with pytest.raises(StoreError):
        JsonStateStore(path).load()


def test_an_oversized_file_is_refused_before_parsing(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    path.write_bytes(b" " * (MAX_STATE_BYTES + 1))
    with pytest.raises(StoreError, match="too large"):
        JsonStateStore(path).load()


def test_invalid_utf8_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    path.write_bytes(b'{"version": 1, "x": "\xff"}')
    with pytest.raises(StoreError):
        JsonStateStore(path).load()


def _set(data: object, keys: list[str | int], value: object) -> object:
    node = data
    for key in keys[:-1]:
        node = node[key]  # type: ignore[index]
    node[keys[-1]] = value  # type: ignore[index]
    return data


def test_a_deeply_nested_file_is_damaged_not_a_crash(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    path.write_text("[" * 200_000, encoding="utf-8")
    with pytest.raises(StoreError):
        JsonStateStore(path).load()
