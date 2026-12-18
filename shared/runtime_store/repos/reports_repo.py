"""Service heartbeats, AI reports, manual triggers, and audit log repository."""

from __future__ import annotations

import json
import sqlite3
import uuid
from typing import Any

from .base import SQLiteStoreBackend, utc_now_iso


class ReportsRepository:
    """Persistence repository for service heartbeats, AI reports, triggers, and audit events."""

    def __init__(self, db: SQLiteStoreBackend) -> None:
        self._db = db

    # ------------------------------------------------------------------
    # Service Heartbeats
    # ------------------------------------------------------------------
    def upsert_service_status(
        self,
        *,
        service: str,
        status: str,
        applied_config_version: int,
        detail: str = "",
    ) -> None:
        now = utc_now_iso()
        with self._db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO service_status (service, status, applied_config_version, detail, last_heartbeat)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(service) DO UPDATE SET
                    status = excluded.status,
                    applied_config_version = excluded.applied_config_version,
                    detail = excluded.detail,
                    last_heartbeat = excluded.last_heartbeat
                """,
                (service, status, int(applied_config_version), detail, now),
            )

    def list_service_statuses(self) -> list[dict[str, Any]]:
        with self._db.connect() as conn:
            rows = conn.execute(
                "SELECT service, status, applied_config_version, detail, last_heartbeat FROM service_status"
            ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # AI Reports
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_report(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "created_at": row["created_at"],
            "window_start": row["window_start"],
            "window_end": row["window_end"],
            "router_source": row["router_source"],
            "severity": row["severity"],
            "title": row["title"],
            "executive_summary": row["executive_summary"],
            "key_findings": json.loads(row["key_findings_json"] or "[]"),
            "recommended_actions": json.loads(row["recommended_actions_json"] or "[]"),
            "suspicious_ips": json.loads(row["suspicious_ips_json"] or "[]"),
            "trigger_reasons": json.loads(row["trigger_reasons_json"] or "[]"),
            "suggested_rules": json.loads(row["suggested_rules_json"] or "[]"),
            "llm_provider": row["llm_provider"],
            "model_used": row["model_used"],
            "input_tokens": int(row["input_tokens"]),
            "output_tokens": int(row["output_tokens"]),
            "anonymized": bool(row["anonymized"]),
            "privacy_audit_id": str(row["privacy_audit_id"] or ""),
            "is_read": bool(row["is_read"]),
        }

    def insert_ai_report(
        self,
        *,
        severity: str,
        title: str,
        executive_summary: str,
        key_findings: list[str],
        recommended_actions: list[str],
        suspicious_ips: list[str],
        trigger_reasons: list[str] | None = None,
        suggested_rules: list[dict[str, Any]] | None = None,
        router_source: str = "pfsense",
        llm_provider: str = "",
        model_used: str = "",
        input_tokens: int = 0,
        output_tokens: int = 0,
        anonymized: bool = False,
        privacy_audit_id: str = "",
        window_start: str | None = None,
        window_end: str | None = None,
        created_at: str | None = None,
        report_id: str | None = None,
        is_read: bool = False,
    ) -> str:
        rid = report_id or uuid.uuid4().hex[:16]
        ts = created_at or utc_now_iso()
        with self._db.transaction() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO ai_reports (
                    id, created_at, window_start, window_end, router_source,
                    severity, title, executive_summary,
                    key_findings_json, recommended_actions_json,
                    suspicious_ips_json, trigger_reasons_json,
                    suggested_rules_json,
                    llm_provider, model_used, input_tokens, output_tokens,
                    anonymized, privacy_audit_id, is_read
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rid,
                    ts,
                    window_start,
                    window_end,
                    router_source,
                    severity.upper(),
                    title,
                    executive_summary,
                    json.dumps(key_findings, ensure_ascii=False),
                    json.dumps(recommended_actions, ensure_ascii=False),
                    json.dumps(suspicious_ips, ensure_ascii=False),
                    json.dumps(trigger_reasons or [], ensure_ascii=False),
                    json.dumps(suggested_rules or [], ensure_ascii=False),
                    llm_provider,
                    model_used,
                    int(input_tokens),
                    int(output_tokens),
                    1 if anonymized else 0,
                    str(privacy_audit_id or ""),
                    1 if is_read else 0,
                ),
            )
        return rid

    def list_ai_reports(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        severity: str | None = None,
        unread_only: bool = False,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if severity and severity.upper() in {"INFO", "WARNING", "CRITICAL"}:
            clauses.append("severity = ?")
            params.append(severity.upper())
        if unread_only:
            clauses.append("is_read = 0")
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = (
            f"SELECT * FROM ai_reports {where_sql} "
            "ORDER BY created_at DESC LIMIT ? OFFSET ?"
        )
        params.extend([limit, offset])
        with self._db.connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [self._row_to_report(r) for r in rows]

    def get_ai_report(self, report_id: str) -> dict[str, Any] | None:
        with self._db.connect() as conn:
            row = conn.execute("SELECT * FROM ai_reports WHERE id = ?", (report_id,)).fetchone()
        return self._row_to_report(row) if row else None

    def set_report_read(self, report_id: str, is_read: bool = True) -> bool:
        with self._db.transaction() as conn:
            cur = conn.execute(
                "UPDATE ai_reports SET is_read = ? WHERE id = ?",
                (1 if is_read else 0, report_id),
            )
            return cur.rowcount > 0

    def mark_all_reports_read(self) -> int:
        with self._db.transaction() as conn:
            cur = conn.execute("UPDATE ai_reports SET is_read = 1 WHERE is_read = 0")
            return cur.rowcount

    def count_unread_reports(self) -> int:
        with self._db.connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM ai_reports WHERE is_read = 0").fetchone()
        return int(row["cnt"]) if row else 0

    def count_all_reports(self) -> int:
        with self._db.connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM ai_reports").fetchone()
        return int(row["cnt"]) if row else 0

    # ------------------------------------------------------------------
    # Manual Analysis Trigger Queue & Audit Log
    # ------------------------------------------------------------------
    def enqueue_manual_trigger(self, requested_by: str) -> dict[str, Any]:
        tid = uuid.uuid4().hex[:12]
        now = utc_now_iso()
        with self._db.transaction() as conn:
            existing = conn.execute(
                "SELECT * FROM manual_triggers WHERE status IN ('pending', 'running') ORDER BY requested_at DESC LIMIT 1"
            ).fetchone()
            if existing is not None:
                return dict(existing)
            conn.execute(
                """
                INSERT INTO manual_triggers (id, requested_by, requested_at, status, detail)
                VALUES (?, ?, ?, 'pending', 'Queued for analyzer')
                """,
                (tid, requested_by, now),
            )
            row = conn.execute("SELECT * FROM manual_triggers WHERE id = ?", (tid,)).fetchone()
            assert row is not None
            return dict(row)

    def claim_pending_trigger(self) -> dict[str, Any] | None:
        now = utc_now_iso()
        with self._db.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM manual_triggers WHERE status = 'pending' ORDER BY requested_at ASC LIMIT 1"
            ).fetchone()
            if row is None:
                return None
            conn.execute(
                "UPDATE manual_triggers SET status = 'running', started_at = ?, detail = 'Analysis in progress' WHERE id = ?",
                (now, row["id"]),
            )
            updated = conn.execute(
                "SELECT * FROM manual_triggers WHERE id = ?", (row["id"],)
            ).fetchone()
            return dict(updated) if updated else None

    def complete_manual_trigger(self, trigger_id: str, *, status: str, detail: str = "") -> None:
        now = utc_now_iso()
        final_status = "completed" if status == "completed" else "failed"
        with self._db.transaction() as conn:
            conn.execute(
                "UPDATE manual_triggers SET status = ?, completed_at = ?, detail = ? WHERE id = ?",
                (final_status, now, detail, trigger_id),
            )

    def get_trigger(self, trigger_id: str) -> dict[str, Any] | None:
        with self._db.connect() as conn:
            row = conn.execute("SELECT * FROM manual_triggers WHERE id = ?", (trigger_id,)).fetchone()
        return dict(row) if row else None

    def record_audit_event(self, *, actor: str, action: str, detail: str = "") -> None:
        now = utc_now_iso()
        with self._db.transaction() as conn:
            conn.execute(
                "INSERT INTO audit_log (timestamp, actor, action, detail) VALUES (?, ?, ?, ?)",
                (now, actor, action, detail),
            )

    def list_audit_log(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._db.connect() as conn:
            rows = conn.execute(
                "SELECT id, timestamp, actor, action, detail FROM audit_log ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]
