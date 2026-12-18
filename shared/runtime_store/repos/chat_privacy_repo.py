"""XSenseBot chat sessions/messages and LLM privacy audit log repository."""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from .base import SQLiteStoreBackend, utc_now_iso

MAX_PRIVACY_AUDIT_PAYLOAD_CHARS = 32_768
MAX_PRIVACY_AUDIT_ROWS = 2000


class ChatPrivacyRepository:
    """Persistence repository for XSenseBot chat history and LLM privacy audit logs."""

    def __init__(self, db: SQLiteStoreBackend) -> None:
        self._db = db

    # ------------------------------------------------------------------
    # XSenseBot Chat Sessions & Messages
    # ------------------------------------------------------------------
    def create_chat_session(
        self,
        user_id: str,
        title: str = "New chat",
        *,
        max_sessions_per_user: int = 30,
    ) -> dict[str, Any]:
        sid = uuid.uuid4().hex[:16]
        now = utc_now_iso()
        clean_title = (title or "New chat").strip()[:120] or "New chat"
        cap = max(1, int(max_sessions_per_user))
        with self._db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO chat_sessions (id, user_id, title, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (sid, user_id, clean_title, now, now),
            )
            # Auto-prune oldest sessions beyond per-user cap (messages cascade-delete)
            conn.execute(
                """
                DELETE FROM chat_sessions
                WHERE user_id = ?
                  AND id NOT IN (
                      SELECT id FROM chat_sessions
                      WHERE user_id = ?
                      ORDER BY updated_at DESC, rowid DESC
                      LIMIT ?
                  )
                """,
                (user_id, user_id, cap),
            )
        return {
            "id": sid,
            "user_id": user_id,
            "title": clean_title,
            "created_at": now,
            "updated_at": now,
            "message_count": 0,
        }

    def list_chat_sessions(self, user_id: str, limit: int = 30) -> list[dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 100))
        with self._db.connect() as conn:
            rows = conn.execute(
                """
                SELECT s.id, s.user_id, s.title, s.created_at, s.updated_at,
                       COUNT(m.id) AS message_count
                FROM chat_sessions s
                LEFT JOIN chat_messages m ON m.session_id = s.id
                WHERE s.user_id = ?
                GROUP BY s.id
                ORDER BY s.updated_at DESC, s.rowid DESC
                LIMIT ?
                """,
                (user_id, safe_limit),
            ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "user_id": str(r["user_id"]),
                "title": str(r["title"]),
                "created_at": str(r["created_at"]),
                "updated_at": str(r["updated_at"]),
                "message_count": int(r["message_count"]),
            }
            for r in rows
        ]

    def get_chat_session(self, session_id: str, user_id: str) -> dict[str, Any] | None:
        with self._db.connect() as conn:
            session_row = conn.execute(
                "SELECT id, user_id, title, created_at, updated_at FROM chat_sessions WHERE id = ? AND user_id = ?",
                (session_id, user_id),
            ).fetchone()
            if session_row is None:
                return None
            msg_rows = conn.execute(
                """
                SELECT id, session_id, role, content, tool_calls_json,
                       attached_objects_json, model_used,
                       privacy_status, anonymization_summary, privacy_audit_id,
                       created_at
                FROM chat_messages
                WHERE session_id = ?
                ORDER BY created_at ASC, rowid ASC
                """,
                (session_id,),
            ).fetchall()
        messages = [
            {
                "id": str(r["id"]),
                "session_id": str(r["session_id"]),
                "role": str(r["role"]),
                "content": str(r["content"]),
                "tool_calls": json.loads(r["tool_calls_json"] or "[]"),
                "attached_objects": json.loads(r["attached_objects_json"] or "[]"),
                "model_used": str(r["model_used"] or ""),
                "privacy_status": str(r["privacy_status"] or ""),
                "anonymization_summary": str(r["anonymization_summary"] or ""),
                "privacy_audit_id": str(r["privacy_audit_id"] or ""),
                "created_at": str(r["created_at"]),
            }
            for r in msg_rows
        ]
        return {
            "id": str(session_row["id"]),
            "user_id": str(session_row["user_id"]),
            "title": str(session_row["title"]),
            "created_at": str(session_row["created_at"]),
            "updated_at": str(session_row["updated_at"]),
            "message_count": len(messages),
            "messages": messages,
        }

    def delete_chat_session(self, session_id: str, user_id: str) -> bool:
        with self._db.transaction() as conn:
            cur = conn.execute(
                "DELETE FROM chat_sessions WHERE id = ? AND user_id = ?",
                (session_id, user_id),
            )
            return cur.rowcount > 0

    def append_chat_message(
        self,
        session_id: str,
        user_id: str,
        *,
        role: str,
        content: str,
        tool_calls: list[dict[str, Any]] | None = None,
        attached_objects: list[dict[str, Any]] | None = None,
        model_used: str = "",
        privacy_status: str = "",
        anonymization_summary: str = "",
        privacy_audit_id: str = "",
        auto_title: str | None = None,
    ) -> dict[str, Any]:
        if role not in {"user", "assistant"}:
            raise ValueError("Chat message role must be 'user' or 'assistant'")
        mid = uuid.uuid4().hex[:16]
        now = utc_now_iso()
        tc_json = json.dumps(tool_calls or [], ensure_ascii=False)
        ao_json = json.dumps(attached_objects or [], ensure_ascii=False)
        clean_model = str(model_used or "")[:120]
        clean_privacy_status = str(privacy_status or "")[:24]
        clean_anon_summary = str(anonymization_summary or "")[:200]
        clean_audit_id = str(privacy_audit_id or "")[:64]

        with self._db.transaction() as conn:
            sess = conn.execute(
                "SELECT id, title FROM chat_sessions WHERE id = ? AND user_id = ?",
                (session_id, user_id),
            ).fetchone()
            if sess is None:
                raise ValueError(f"Chat session '{session_id}' not found for user")

            conn.execute(
                """
                INSERT INTO chat_messages (
                    id, session_id, role, content, tool_calls_json,
                    attached_objects_json, model_used,
                    privacy_status, anonymization_summary, privacy_audit_id,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    mid,
                    session_id,
                    role,
                    content,
                    tc_json,
                    ao_json,
                    clean_model,
                    clean_privacy_status,
                    clean_anon_summary,
                    clean_audit_id,
                    now,
                ),
            )

            new_title = str(sess["title"])
            if auto_title and new_title == "New chat":
                candidate = " ".join(str(auto_title).strip().split())[:60]
                if candidate:
                    new_title = candidate

            conn.execute(
                "UPDATE chat_sessions SET title = ?, updated_at = ? WHERE id = ?",
                (new_title, now, session_id),
            )

        return {
            "id": mid,
            "session_id": session_id,
            "role": role,
            "content": content,
            "tool_calls": tool_calls or [],
            "attached_objects": attached_objects or [],
            "model_used": clean_model,
            "privacy_status": clean_privacy_status,
            "anonymization_summary": clean_anon_summary,
            "privacy_audit_id": clean_audit_id,
            "created_at": now,
            "session_title": new_title,
        }

    # ------------------------------------------------------------------
    # LLM Privacy Audit Log (Security Auditing)
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_privacy_audit(
        row: sqlite3.Row, *, include_payload: bool
    ) -> dict[str, Any]:
        counts_raw = json.loads(row["entity_counts_json"] or "{}")
        counts = {
            str(k): int(v)
            for k, v in counts_raw.items()
            if isinstance(k, str) and int(v) > 0
        }
        item: dict[str, Any] = {
            "id": str(row["id"]),
            "timestamp": str(row["timestamp"]),
            "source": str(row["source"]),
            "actor": str(row["actor"] or "system"),
            "llm_provider": str(row["llm_provider"] or ""),
            "model_used": str(row["model_used"] or ""),
            "endpoint_host": str(row["endpoint_host"] or ""),
            "is_cloud": bool(row["is_cloud"]),
            "privacy_status": str(row["privacy_status"]),
            "entity_counts": counts,
            "total_masked_entities": int(row["total_masked_entities"] or 0),
            "payload_sha256": str(row["payload_sha256"] or ""),
            "has_payload": bool(row["sanitized_payload"]),
            "payload_truncated": bool(row["payload_truncated"]),
            "payload_note": str(row["payload_note"] or ""),
            "reference_id": str(row["reference_id"] or ""),
        }
        if include_payload:
            item["sanitized_payload"] = str(row["sanitized_payload"] or "")
        return item

    def record_llm_privacy_audit(
        self,
        *,
        source: str,
        actor: str = "system",
        llm_provider: str = "",
        model_used: str = "",
        endpoint_host: str = "",
        is_cloud: bool = False,
        privacy_status: str = "local",
        entity_counts: dict[str, int] | None = None,
        payload_sha256: str = "",
        sanitized_payload: str = "",
        payload_note: str = "",
        reference_id: str = "",
        timestamp: str | None = None,
        retention_days: int = 90,
        max_rows: int = MAX_PRIVACY_AUDIT_ROWS,
    ) -> str:
        clean_source = source.strip().lower()
        if clean_source not in {"analyzer", "xsensebot"}:
            raise ValueError("privacy audit source must be 'analyzer' or 'xsensebot'")

        clean_status = privacy_status.strip().lower()
        if clean_status not in {"anonymized", "unmasked", "local"}:
            raise ValueError("privacy_status must be 'anonymized', 'unmasked', or 'local'")

        clean_counts = {
            str(k): int(v)
            for k, v in (entity_counts or {}).items()
            if int(v) > 0
        }
        total_masked = sum(clean_counts.values())

        # Hard privacy invariant: NEVER store unmasked/local outbound payloads on disk
        stored_payload = ""
        truncated = False
        note = str(payload_note or "").strip()
        if clean_status == "anonymized":
            raw_payload = str(sanitized_payload or "")
            if len(raw_payload) > MAX_PRIVACY_AUDIT_PAYLOAD_CHARS:
                stored_payload = raw_payload[:MAX_PRIVACY_AUDIT_PAYLOAD_CHARS]
                truncated = True
            else:
                stored_payload = raw_payload
            if not note:
                note = "Sanitized outbound payload captured (real values never stored)."
        elif clean_status == "local":
            if not note:
                note = "Payload capture skipped — local on-premises LLM."
        else:
            if not note:
                note = "Payload capture skipped — cloud anonymization disabled (raw payload not stored)."

        audit_id = uuid.uuid4().hex[:16]
        now_dt = datetime.now(tz=UTC)
        ts = timestamp or now_dt.isoformat()
        safe_retention = max(1, min(int(retention_days), 3650))
        cutoff_iso = (now_dt - timedelta(days=safe_retention)).isoformat()
        safe_max_rows = max(10, int(max_rows))

        with self._db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO llm_privacy_audit (
                    id, timestamp, source, actor, llm_provider, model_used,
                    endpoint_host, is_cloud, privacy_status, entity_counts_json,
                    total_masked_entities, payload_sha256, sanitized_payload,
                    payload_truncated, payload_note, reference_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    audit_id,
                    ts,
                    clean_source,
                    str(actor or "system")[:80],
                    str(llm_provider or "")[:40],
                    str(model_used or "")[:120],
                    str(endpoint_host or "")[:160],
                    1 if is_cloud else 0,
                    clean_status,
                    json.dumps(clean_counts, ensure_ascii=False),
                    total_masked,
                    str(payload_sha256 or "")[:64],
                    stored_payload,
                    1 if truncated else 0,
                    note[:240],
                    str(reference_id or "")[:64],
                ),
            )
            conn.execute(
                "DELETE FROM llm_privacy_audit WHERE timestamp < ?",
                (cutoff_iso,),
            )
            conn.execute(
                """
                DELETE FROM llm_privacy_audit
                WHERE id NOT IN (
                    SELECT id FROM llm_privacy_audit
                    ORDER BY timestamp DESC, rowid DESC
                    LIMIT ?
                )
                """,
                (safe_max_rows,),
            )
        return audit_id

    def list_llm_privacy_audit(
        self,
        *,
        limit: int = 100,
        offset: int = 0,
        source: str = "",
        privacy_status: str = "",
        include_payload: bool = False,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        clean_src = (source or "").strip().lower()
        if clean_src in {"analyzer", "xsensebot"}:
            clauses.append("source = ?")
            params.append(clean_src)
        clean_status = (privacy_status or "").strip().lower()
        if clean_status in {"anonymized", "unmasked", "local"}:
            clauses.append("privacy_status = ?")
            params.append(clean_status)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        safe_limit = max(1, min(int(limit), 2000))
        safe_offset = max(0, int(offset))
        sql = (
            f"SELECT * FROM llm_privacy_audit {where_sql} "
            "ORDER BY timestamp DESC, rowid DESC LIMIT ? OFFSET ?"
        )
        params.extend([safe_limit, safe_offset])
        with self._db.connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [
            self._row_to_privacy_audit(r, include_payload=include_payload)
            for r in rows
        ]

    def get_llm_privacy_audit(self, audit_id: str) -> dict[str, Any] | None:
        with self._db.connect() as conn:
            row = conn.execute(
                "SELECT * FROM llm_privacy_audit WHERE id = ?",
                (audit_id,),
            ).fetchone()
        if row is None:
            return None
        return self._row_to_privacy_audit(row, include_payload=True)

    def get_llm_privacy_audit_summary(self) -> dict[str, Any]:
        with self._db.connect() as conn:
            rows = conn.execute(
                """
                SELECT timestamp, source, privacy_status, entity_counts_json, total_masked_entities
                FROM llm_privacy_audit
                """
            ).fetchall()

        total_calls = len(rows)
        cloud_anonymized = 0
        cloud_unmasked = 0
        local_calls = 0
        total_entities_masked = 0
        by_source: dict[str, int] = {"analyzer": 0, "xsensebot": 0}
        by_entity_category: dict[str, int] = {}
        timestamps: list[str] = []

        for r in rows:
            src = str(r["source"] or "")
            if src in by_source:
                by_source[src] += 1
            status_val = str(r["privacy_status"] or "")
            if status_val == "anonymized":
                cloud_anonymized += 1
            elif status_val == "unmasked":
                cloud_unmasked += 1
            elif status_val == "local":
                local_calls += 1

            total_entities_masked += int(r["total_masked_entities"] or 0)
            try:
                counts_obj = json.loads(r["entity_counts_json"] or "{}")
            except (json.JSONDecodeError, TypeError):
                counts_obj = {}
            if isinstance(counts_obj, dict):
                for cat, cnt in counts_obj.items():
                    if int(cnt) > 0:
                        by_entity_category[str(cat)] = by_entity_category.get(str(cat), 0) + int(cnt)
            if r["timestamp"]:
                timestamps.append(str(r["timestamp"]))

        cloud_calls = cloud_anonymized + cloud_unmasked
        cloud_anonymized_pct = (
            round((cloud_anonymized / cloud_calls) * 100.0, 1) if cloud_calls > 0 else 100.0
        )
        return {
            "total_calls": total_calls,
            "cloud_calls": cloud_calls,
            "cloud_anonymized": cloud_anonymized,
            "cloud_unmasked": cloud_unmasked,
            "local_calls": local_calls,
            "cloud_anonymized_pct": cloud_anonymized_pct,
            "total_entities_masked": total_entities_masked,
            "by_source": by_source,
            "by_entity_category": by_entity_category,
            "oldest_timestamp": min(timestamps) if timestamps else None,
            "newest_timestamp": max(timestamps) if timestamps else None,
        }

    def prune_llm_privacy_audit(self, *, retention_days: int) -> int:
        safe_retention = max(1, min(int(retention_days), 3650))
        cutoff_iso = (datetime.now(tz=UTC) - timedelta(days=safe_retention)).isoformat()
        with self._db.transaction() as conn:
            cur = conn.execute(
                "DELETE FROM llm_privacy_audit WHERE timestamp < ?",
                (cutoff_iso,),
            )
            return int(cur.rowcount)
