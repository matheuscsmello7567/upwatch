"""The Clock adapter: UTC, whole seconds (so stored history and the page stay tidy)."""

from __future__ import annotations

from datetime import UTC, datetime


class SystemClock:
    def now(self) -> datetime:
        return datetime.now(UTC).replace(microsecond=0)
