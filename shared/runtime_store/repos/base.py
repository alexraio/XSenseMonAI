"""Shared repository protocol and time utilities for `RuntimeStore`."""

from __future__ import annotations

import sqlite3
from contextlib import AbstractContextManager
from datetime import UTC, datetime
from typing import Protocol


def utc_now_iso() -> str:
    """Return the current UTC timestamp formatted as an ISO-8601 string."""
    return datetime.now(tz=UTC).isoformat()


class SQLiteStoreBackend(Protocol):
    """Minimal connection, locking, and transaction contract exposed to repositories."""

    def connect(self) -> AbstractContextManager[sqlite3.Connection]: ...

    def exclusive_lock(self) -> AbstractContextManager[None]: ...

    def transaction(self) -> AbstractContextManager[sqlite3.Connection]: ...
