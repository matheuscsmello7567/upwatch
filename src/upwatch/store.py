"""The StateStore adapter: one JSON file, written atomically and byte-for-byte deterministic.

The file holds target ids, names, statuses, timings and error kinds; never a URL. It is read
strictly: anything unexpected makes the whole file invalid (StoreError) instead of loading
half of it.
"""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import NoReturn, cast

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

FORMAT_VERSION = 1
MAX_STATE_BYTES = 20 * 1024 * 1024


class StoreError(Exception):
    """The state file cannot be used."""


def _damaged() -> NoReturn:
    raise StoreError("the state file is damaged")


def _time_text(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _opt_time_text(value: datetime | None) -> str | None:
    return None if value is None else _time_text(value)


def _table(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        _damaged()
    return cast("dict[str, object]", value)


def _list(value: object) -> list[object]:
    if not isinstance(value, list):
        _damaged()
    return cast("list[object]", value)


def _count(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        _damaged()
    return value


def _opt_count(value: object) -> int | None:
    return None if value is None else _count(value)


def _text(value: object) -> str:
    if not isinstance(value, str):
        _damaged()
    return value


def _flag(value: object) -> bool:
    if not isinstance(value, bool):
        _damaged()
    return value


def _time(value: object) -> datetime:
    try:
        parsed = datetime.fromisoformat(_text(value))
    except ValueError:
        _damaged()
    if parsed.tzinfo is None:
        _damaged()
    return parsed.astimezone(UTC)


def _opt_time(value: object) -> datetime | None:
    return None if value is None else _time(value)


def _enum[E: StrEnum](kind: type[E], value: object) -> E:
    try:
        return kind(_text(value))
    except ValueError:
        _damaged()


def _opt_error(value: object) -> ErrorKind | None:
    return None if value is None else _enum(ErrorKind, value)


def _encode_state(state: TargetState) -> dict[str, object]:
    return {
        "status": state.status.value,
        "since": _opt_time_text(state.since),
        "fail_streak": state.fail_streak,
        "ok_streak": state.ok_streak,
        "recent": "".join("+" if ok else "-" for ok in state.recent),
        "flapping": state.flapping,
        "announced": state.announced.value,
        "last_error": None if state.last_error is None else state.last_error.value,
    }


def _decode_state(value: object) -> TargetState:
    data = _table(value)
    try:
        recent_text = _text(data["recent"])
        if set(recent_text) - {"+", "-"}:
            _damaged()
        return TargetState(
            status=_enum(Status, data["status"]),
            since=_opt_time(data["since"]),
            fail_streak=_count(data["fail_streak"]),
            ok_streak=_count(data["ok_streak"]),
            recent=tuple(char == "+" for char in recent_text),
            flapping=_flag(data["flapping"]),
            announced=_enum(Announced, data["announced"]),
            last_error=_opt_error(data["last_error"]),
        )
    except KeyError:
        _damaged()


def _encode_result(result: CheckResult) -> list[object]:
    return [
        _time_text(result.checked_at),
        1 if result.ok else 0,
        result.latency_ms,
        result.status_code,
        None if result.error is None else result.error.value,
    ]


def _decode_result(target_id: str, value: object) -> CheckResult:
    row = _list(value)
    if len(row) != 5 or row[1] not in (0, 1) or isinstance(row[1], bool):
        _damaged()
    at, ok, latency, status, error = row
    return CheckResult(
        target_id=target_id,
        checked_at=_time(at),
        ok=ok == 1,
        latency_ms=_opt_count(latency),
        status_code=_opt_count(status),
        error=_opt_error(error),
    )


def _encode_alert(alert: Alert) -> dict[str, object]:
    return {
        "kind": alert.kind.value,
        "target_id": alert.target_id,
        "target_name": alert.target_name,
        "at": _time_text(alert.at),
        "previous": alert.previous.value,
        "error": None if alert.error is None else alert.error.value,
    }


def _decode_alert(value: object) -> Alert:
    data = _table(value)
    try:
        return Alert(
            kind=_enum(AlertKind, data["kind"]),
            target_id=_text(data["target_id"]),
            target_name=_text(data["target_name"]),
            at=_time(data["at"]),
            previous=_enum(Announced, data["previous"]),
            error=_opt_error(data["error"]),
        )
    except KeyError:
        _damaged()


def encode(snapshot: Snapshot) -> str:
    ids = sorted(set(snapshot.states) | set(snapshot.history))
    document = {
        "version": FORMAT_VERSION,
        "targets": {
            target_id: {
                "state": _encode_state(snapshot.states.get(target_id, TargetState())),
                "history": [_encode_result(r) for r in snapshot.history.get(target_id, ())],
            }
            for target_id in ids
        },
        "pending": [_encode_alert(alert) for alert in snapshot.pending],
    }
    return json.dumps(document, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n"


def decode(text: str) -> Snapshot:
    try:
        document = _table(json.loads(text))
    except (ValueError, RecursionError):
        _damaged()
    if document.get("version") != FORMAT_VERSION:
        _damaged()
    states: dict[str, TargetState] = {}
    history: dict[str, tuple[CheckResult, ...]] = {}
    for target_id, entry in _table(document.get("targets")).items():
        data = _table(entry)
        if "state" not in data:
            _damaged()
        states[target_id] = _decode_state(data["state"])
        history[target_id] = tuple(
            _decode_result(target_id, row) for row in _list(data.get("history"))
        )
    pending = tuple(_decode_alert(item) for item in _list(document.get("pending")))
    return Snapshot(states=states, history=history, pending=pending)


class JsonStateStore:
    def __init__(self, path: Path) -> None:
        self._path = path

    def load(self) -> Snapshot:
        if not self._path.exists():
            return Snapshot()
        if self._path.stat().st_size > MAX_STATE_BYTES:
            raise StoreError("the state file is too large")
        try:
            text = self._path.read_bytes().decode("utf-8")
        except UnicodeDecodeError:
            _damaged()
        return decode(text)

    def save(self, snapshot: Snapshot) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self._path.with_name(self._path.name + ".tmp")
        temporary.write_text(encode(snapshot), encoding="utf-8", newline="\n")
        os.replace(temporary, self._path)
