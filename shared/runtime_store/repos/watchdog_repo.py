"""Telemetry Silence Watchdog incident repository."""

from __future__ import annotations

import sqlite3
import uuid
from typing import Any

from .base import SQLiteStoreBackend, utc_now_iso

MAX_WATCHDOG_INCIDENTS = 200


class WatchdogRepository:
    """Persistence repository for Telemetry Silence Watchdog incidents."""

    def __init__(self, db: SQLiteStoreBackend) -> None:
        self._db = db

    @staticmethod
    def _row_to_watchdog_incident(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "check_key": str(row["check_key"]),
            "target": str(row["target"]),
            "severity": str(row["severity"]),
            "status": str(row["status"]),
            "title": str(row["title"]),
            "detail": str(row["detail"] or ""),
            "opened_at": str(row["opened_at"]),
            "resolved_at": row["resolved_at"],
            "downtime_seconds": (
                int(row["downtime_seconds"])
                if row["downtime_seconds"] is not None
                else None
            ),
            "reminder_count": int(row["reminder_count"] or 0),
            "acknowledged_at": row["acknowledged_at"],
            "acknowledged_by": str(row["acknowledged_by"] or ""),
        }

    def open_watchdog_incident(
        self,
        *,
        check_key: str,
        target: str,
        severity: str,
        title: str,
        detail: str = "",
        opened_at: str | None = None,
    ) -> str:
        """Insert a new firing watchdog incident (deduplicated per check_key) and prune resolved rows."""
        clean_key = str(check_key)[:120]
        clean_target = str(target)[:160]
        clean_title = str(title)[:240]
        clean_detail = str(detail or "")[:1000]
        ts = opened_at or utc_now_iso()
        clean_sev = severity.strip().upper()
        if clean_sev not in {"INFO", "WARNING", "CRITICAL"}:
            clean_sev = "WARNING"

        with self._db.transaction() as conn:
            existing = conn.execute(
                """
                SELECT id FROM watchdog_incidents
                WHERE check_key = ? AND status = 'firing'
                ORDER BY opened_at DESC, rowid DESC
                LIMIT 1
                """,
                (clean_key,),
            ).fetchone()
            if existing is not None:
                existing_id = str(existing["id"])
                conn.execute(
                    """
                    UPDATE watchdog_incidents
                    SET severity = ?, title = ?, detail = ?
                    WHERE id = ?
                    """,
                    (clean_sev, clean_title, clean_detail, existing_id),
                )
                return existing_id

            inc_id = uuid.uuid4().hex[:16]
            conn.execute(
                """
                INSERT INTO watchdog_incidents (
                    id, check_key, target, severity, status, title, detail, opened_at
                ) VALUES (?, ?, ?, ?, 'firing', ?, ?, ?)
                """,
                (
                    inc_id,
                    clean_key,
                    clean_target,
                    clean_sev,
                    clean_title,
                    clean_detail,
                    ts,
                ),
            )
            conn.execute(
                """
                DELETE FROM watchdog_incidents
                WHERE status = 'resolved'
                  AND id NOT IN (
                      SELECT id FROM watchdog_incidents
                      ORDER BY opened_at DESC, rowid DESC
                      LIMIT ?
                  )
                """,
                (MAX_WATCHDOG_INCIDENTS,),
            )
        return inc_id

    def update_watchdog_incident_reminder(
        self, incident_id: str, *, detail: str | None = None
    ) -> None:
        """Increment reminder counter and optionally refresh incident detail."""
        with self._db.transaction() as conn:
            if detail is not None:
                conn.execute(
                    """
                    UPDATE watchdog_incidents
                    SET reminder_count = reminder_count + 1, detail = ?
                    WHERE id = ? AND status = 'firing'
                    """,
                    (str(detail)[:1000], incident_id),
                )
            else:
                conn.execute(
                    """
                    UPDATE watchdog_incidents
                    SET reminder_count = reminder_count + 1
                    WHERE id = ? AND status = 'firing'
                    """,
                    (incident_id,),
                )

    def resolve_watchdog_incident(
        self,
        incident_id: str,
        *,
        detail: str = "",
        resolved_at: str | None = None,
        downtime_seconds: int = 0,
    ) -> None:
        """Mark an active watchdog incident as resolved with recorded downtime."""
        ts = resolved_at or utc_now_iso()
        safe_downtime = max(0, int(downtime_seconds))
        with self._db.transaction() as conn:
            conn.execute(
                """
                UPDATE watchdog_incidents
                SET status = 'resolved',
                    resolved_at = ?,
                    downtime_seconds = ?,
                    detail = CASE WHEN ? != '' THEN ? ELSE detail END
                WHERE id = ?
                """,
                (ts, safe_downtime, detail, str(detail)[:1000], incident_id),
            )

    def resolve_watchdog_incidents_by_check_key(
        self,
        check_key: str,
        *,
        detail: str = "",
        resolved_at: str | None = None,
        downtime_seconds: int = 0,
    ) -> int:
        """Resolve all active firing watchdog incidents for a given check_key."""
        ts = resolved_at or utc_now_iso()
        safe_downtime = max(0, int(downtime_seconds))
        clean_detail = str(detail)[:1000]
        with self._db.transaction() as conn:
            cur = conn.execute(
                """
                UPDATE watchdog_incidents
                SET status = 'resolved',
                    resolved_at = ?,
                    downtime_seconds = ?,
                    detail = CASE WHEN ? != '' THEN ? ELSE detail END
                WHERE check_key = ? AND status = 'firing'
                """,
                (ts, safe_downtime, detail, clean_detail, str(check_key)[:120]),
            )
            return cur.rowcount

    def acknowledge_watchdog_incident(self, incident_id: str, *, actor: str) -> bool:
        """Acknowledge an active watchdog incident to mute intermediate reminders."""
        ts = utc_now_iso()
        with self._db.transaction() as conn:
            cur = conn.execute(
                """
                UPDATE watchdog_incidents
                SET acknowledged_at = ?, acknowledged_by = ?
                WHERE id = ? AND status = 'firing'
                """,
                (ts, str(actor or "admin")[:80], incident_id),
            )
            return cur.rowcount > 0

    def list_watchdog_incidents(
        self, *, limit: int = 50, status: str = ""
    ) -> list[dict[str, Any]]:
        """List recent watchdog incidents ordered newest-first."""
        safe_limit = max(1, min(int(limit), MAX_WATCHDOG_INCIDENTS))
        clean_status = (status or "").strip().lower()
        with self._db.connect() as conn:
            if clean_status in {"firing", "resolved"}:
                rows = conn.execute(
                    """
                    SELECT * FROM watchdog_incidents
                    WHERE status = ?
                    ORDER BY opened_at DESC, rowid DESC
                    LIMIT ?
                    """,
                    (clean_status, safe_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM watchdog_incidents
                    ORDER BY opened_at DESC, rowid DESC
                    LIMIT ?
                    """,
                    (safe_limit,),
                ).fetchall()
        return [self._row_to_watchdog_incident(r) for r in rows]

    def get_open_watchdog_incidents(self) -> list[dict[str, Any]]:
        """Return all currently firing watchdog incidents."""
        return self.list_watchdog_incidents(limit=MAX_WATCHDOG_INCIDENTS, status="firing")
