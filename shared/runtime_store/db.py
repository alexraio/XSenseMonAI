"""Thread- and multi-process-safe SQLite runtime store for XSenseMon."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
import sqlite3
import threading
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .crypto import SecretBox, mask_secret
from .settings_schema import (
    SETTINGS_SPECS,
    SPECS_BY_KEY,
    coerce_setting_value,
    validate_settings_updates,
)

SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
SESSION_TTL_HOURS = 24 * 7
MAX_PRIVACY_AUDIT_PAYLOAD_CHARS = 32_768
MAX_PRIVACY_AUDIT_ROWS = 2000
MAX_WATCHDOG_INCIDENTS = 200

VALID_STATE_NAMESPACES = frozenset(
    {
        "dhcp_leases",
        "scheduler_state",
        "dedup_cache",
        "fritzbox_collector_state",
        "watchdog_state",
    }
)
VALID_RULE_TYPES = frozenset({"flow", "endpoint", "fritzbox"})

logger = logging.getLogger(__name__)


def _utc_now_iso() -> str:
    return datetime.now(tz=UTC).isoformat()


def hash_password(password: str) -> str:
    """Hash a plaintext password using scrypt with a random 16-byte salt."""
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters long")
    salt = os.urandom(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
    )
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${digest.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    """Verify a plaintext password against a stored scrypt hash in constant time."""
    try:
        scheme, n_s, r_s, p_s, salt_hex, digest_hex = encoded.split("$")
        if scheme != "scrypt":
            return False
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=bytes.fromhex(salt_hex),
            n=int(n_s),
            r=int(r_s),
            p=int(p_s),
            dklen=len(bytes.fromhex(digest_hex)),
        )
        return hmac.compare_digest(derived, bytes.fromhex(digest_hex))
    except (ValueError, TypeError):
        return False


def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


class RuntimeStore:
    """Shared SQLite WAL store for settings, auth, heartbeats, reports, and triggers."""

    def __init__(
        self,
        db_path: Path,
        *,
        secret_key_path: Path | None = None,
        master_key: str | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.secret_box = SecretBox(
            secret_key_path or self.db_path.parent / ".secret.key",
            master_key=master_key,
        )
        self._init_schema()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        """Open a configured SQLite connection with WAL timeouts and foreign keys enabled."""
        conn = sqlite3.connect(
            self.db_path,
            timeout=10.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA busy_timeout=5000")
            conn.execute("PRAGMA foreign_keys=ON")
            yield conn
        finally:
            conn.close()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        with self.connect() as conn:
            yield conn

    @contextmanager
    def exclusive_lock(self) -> Iterator[None]:
        """Acquire the store's re-entrant write lock across multi-step operations."""
        with self._lock:
            yield

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Acquire `exclusive_lock` and run an atomic `BEGIN IMMEDIATE` transaction."""
        with self._lock, self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
                if conn.in_transaction:
                    conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def snapshot_to_file(self, destination_path: Path) -> None:
        """Write a consistent online SQLite backup snapshot of the store to `destination_path`."""
        with self._lock, self.connect() as src_conn:
            dst_conn = sqlite3.connect(destination_path)
            try:
                src_conn.backup(dst_conn)
            finally:
                dst_conn.close()

    def restore_from_file(self, source_path: Path) -> None:
        """Atomically replace the live SQLite database from `source_path` and ensure schema."""
        with self._lock:
            src_conn = sqlite3.connect(f"file:{source_path}?mode=ro", uri=True)
            dst_conn = sqlite3.connect(
                self.db_path,
                timeout=10.0,
                isolation_level=None,
                check_same_thread=False,
            )
            try:
                dst_conn.execute("PRAGMA busy_timeout=5000")
                src_conn.backup(dst_conn)
            finally:
                src_conn.close()
                dst_conn.close()
            self._init_schema()

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    is_secret INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    email TEXT NOT NULL DEFAULT '',
                    role TEXT NOT NULL CHECK(role IN ('admin', 'readonly')),
                    timezone TEXT NOT NULL DEFAULT 'UTC',
                    theme TEXT NOT NULL DEFAULT 'dark',
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS sessions (
                    token_hash TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    expires_at TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS api_keys (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    name TEXT NOT NULL,
                    prefix TEXT NOT NULL,
                    key_hash TEXT NOT NULL UNIQUE,
                    last_used_at TEXT DEFAULT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS service_status (
                    service TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    applied_config_version INTEGER NOT NULL DEFAULT 0,
                    detail TEXT NOT NULL DEFAULT '',
                    last_heartbeat TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS ai_reports (
                    id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    window_start TEXT DEFAULT NULL,
                    window_end TEXT DEFAULT NULL,
                    router_source TEXT NOT NULL DEFAULT 'pfsense',
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    executive_summary TEXT NOT NULL,
                    key_findings_json TEXT NOT NULL DEFAULT '[]',
                    recommended_actions_json TEXT NOT NULL DEFAULT '[]',
                    suspicious_ips_json TEXT NOT NULL DEFAULT '[]',
                    trigger_reasons_json TEXT NOT NULL DEFAULT '[]',
                    suggested_rules_json TEXT NOT NULL DEFAULT '[]',
                    llm_provider TEXT NOT NULL DEFAULT '',
                    model_used TEXT NOT NULL DEFAULT '',
                    input_tokens INTEGER NOT NULL DEFAULT 0,
                    output_tokens INTEGER NOT NULL DEFAULT 0,
                    anonymized INTEGER NOT NULL DEFAULT 0,
                    privacy_audit_id TEXT NOT NULL DEFAULT '',
                    is_read INTEGER NOT NULL DEFAULT 0
                );

                CREATE INDEX IF NOT EXISTS idx_ai_reports_created_at
                    ON ai_reports(created_at DESC);

                CREATE TABLE IF NOT EXISTS manual_triggers (
                    id TEXT PRIMARY KEY,
                    requested_by TEXT NOT NULL,
                    requested_at TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('pending', 'running', 'completed', 'failed')),
                    started_at TEXT DEFAULT NULL,
                    completed_at TEXT DEFAULT NULL,
                    detail TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    detail TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS chat_sessions (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    title TEXT NOT NULL DEFAULT 'New chat',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_chat_sessions_user_updated
                    ON chat_sessions(user_id, updated_at DESC);

                CREATE TABLE IF NOT EXISTS chat_messages (
                    id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL REFERENCES chat_sessions(id) ON DELETE CASCADE,
                    role TEXT NOT NULL CHECK(role IN ('user', 'assistant')),
                    content TEXT NOT NULL,
                    tool_calls_json TEXT NOT NULL DEFAULT '[]',
                    attached_objects_json TEXT NOT NULL DEFAULT '[]',
                    model_used TEXT NOT NULL DEFAULT '',
                    privacy_status TEXT NOT NULL DEFAULT '',
                    anonymization_summary TEXT NOT NULL DEFAULT '',
                    privacy_audit_id TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_chat_messages_session_created
                    ON chat_messages(session_id, created_at ASC);

                CREATE TABLE IF NOT EXISTS llm_privacy_audit (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    source TEXT NOT NULL,
                    actor TEXT NOT NULL DEFAULT 'system',
                    llm_provider TEXT NOT NULL DEFAULT '',
                    model_used TEXT NOT NULL DEFAULT '',
                    endpoint_host TEXT NOT NULL DEFAULT '',
                    is_cloud INTEGER NOT NULL DEFAULT 0,
                    privacy_status TEXT NOT NULL,
                    entity_counts_json TEXT NOT NULL DEFAULT '{}',
                    total_masked_entities INTEGER NOT NULL DEFAULT 0,
                    payload_sha256 TEXT NOT NULL DEFAULT '',
                    sanitized_payload TEXT NOT NULL DEFAULT '',
                    payload_truncated INTEGER NOT NULL DEFAULT 0,
                    payload_note TEXT NOT NULL DEFAULT '',
                    reference_id TEXT NOT NULL DEFAULT ''
                );

                CREATE INDEX IF NOT EXISTS idx_llm_privacy_audit_timestamp
                    ON llm_privacy_audit(timestamp DESC);

                CREATE INDEX IF NOT EXISTS idx_llm_privacy_audit_source_status
                    ON llm_privacy_audit(source, privacy_status);

                CREATE TABLE IF NOT EXISTS runtime_state_blobs (
                    namespace TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS suppression_rules (
                    rule_type TEXT NOT NULL CHECK(rule_type IN ('flow', 'endpoint', 'fritzbox')),
                    rule_id TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    payload_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (rule_type, rule_id)
                );

                CREATE INDEX IF NOT EXISTS idx_suppression_rules_type
                    ON suppression_rules(rule_type);

                CREATE TABLE IF NOT EXISTS watchdog_incidents (
                    id TEXT PRIMARY KEY,
                    check_key TEXT NOT NULL,
                    target TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('firing', 'resolved')),
                    title TEXT NOT NULL,
                    detail TEXT NOT NULL DEFAULT '',
                    opened_at TEXT NOT NULL,
                    resolved_at TEXT DEFAULT NULL,
                    downtime_seconds INTEGER DEFAULT NULL,
                    reminder_count INTEGER NOT NULL DEFAULT 0,
                    acknowledged_at TEXT DEFAULT NULL,
                    acknowledged_by TEXT NOT NULL DEFAULT ''
                );

                CREATE INDEX IF NOT EXISTS idx_watchdog_incidents_opened_at
                    ON watchdog_incidents(opened_at DESC);
                """
            )
            existing_cols = {
                str(r["name"])
                for r in conn.execute("PRAGMA table_info(ai_reports)").fetchall()
            }
            if "suggested_rules_json" not in existing_cols:
                conn.execute(
                    "ALTER TABLE ai_reports ADD COLUMN suggested_rules_json TEXT NOT NULL DEFAULT '[]'"
                )
            if "anonymized" not in existing_cols:
                conn.execute(
                    "ALTER TABLE ai_reports ADD COLUMN anonymized INTEGER NOT NULL DEFAULT 0"
                )
            if "privacy_audit_id" not in existing_cols:
                conn.execute(
                    "ALTER TABLE ai_reports ADD COLUMN privacy_audit_id TEXT NOT NULL DEFAULT ''"
                )

            existing_msg_cols = {
                str(r["name"])
                for r in conn.execute("PRAGMA table_info(chat_messages)").fetchall()
            }
            if "privacy_status" not in existing_msg_cols:
                conn.execute(
                    "ALTER TABLE chat_messages ADD COLUMN privacy_status TEXT NOT NULL DEFAULT ''"
                )
            if "anonymization_summary" not in existing_msg_cols:
                conn.execute(
                    "ALTER TABLE chat_messages ADD COLUMN anonymization_summary TEXT NOT NULL DEFAULT ''"
                )
            if "privacy_audit_id" not in existing_msg_cols:
                conn.execute(
                    "ALTER TABLE chat_messages ADD COLUMN privacy_audit_id TEXT NOT NULL DEFAULT ''"
                )
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    "INSERT OR IGNORE INTO meta (key, value) VALUES ('config_version', '1')"
                )
                conn.execute(
                    "INSERT OR IGNORE INTO meta (key, value) VALUES ('rules_version', '1')"
                )
                now = _utc_now_iso()
                for spec in SETTINGS_SPECS:
                    raw_default = self._serialize_setting(spec.default, spec.is_secret)
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO settings (key, value, is_secret, updated_at)
                        VALUES (?, ?, ?, ?)
                        """,
                        (spec.key, raw_default, 1 if spec.is_secret else 0, now),
                    )
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def _serialize_setting(self, value: Any, is_secret: bool) -> str:
        if isinstance(value, bool):
            text = "true" if value else "false"
        else:
            text = str(value if value is not None else "")
        return self.secret_box.encrypt(text) if is_secret else text

    def _deserialize_setting(self, key: str, raw_value: str) -> Any:
        spec = SPECS_BY_KEY.get(key)
        if spec is None:
            return raw_value
        text = self.secret_box.decrypt(raw_value) if spec.is_secret else raw_value
        return coerce_setting_value(spec, text)

    # ------------------------------------------------------------------
    # Settings & Config Versioning
    # ------------------------------------------------------------------
    def get_config_version(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT value FROM meta WHERE key = 'config_version'").fetchone()
            return int(row["value"]) if row else 1

    def get_raw_settings(self) -> dict[str, Any]:
        """Return all settings with decrypted secrets for backend services."""
        result = {spec.key: spec.default for spec in SETTINGS_SPECS}
        with self._connect() as conn:
            rows = conn.execute("SELECT key, value FROM settings").fetchall()
        for row in rows:
            key = str(row["key"])
            if key in SPECS_BY_KEY:
                result[key] = self._deserialize_setting(key, str(row["value"]))
        return result

    def get_public_settings(self) -> dict[str, Any]:
        """Return all settings with secrets masked and `has_<secret>` flags."""
        raw = self.get_raw_settings()
        masked: dict[str, Any] = {}
        for spec in SETTINGS_SPECS:
            val = raw.get(spec.key, spec.default)
            if spec.is_secret:
                secret_str = str(val or "")
                masked[spec.key] = mask_secret(secret_str)
                masked[f"has_{spec.key}"] = bool(secret_str)
            else:
                masked[spec.key] = val
        return masked

    def update_settings(
        self,
        updates: dict[str, Any],
        *,
        actor: str = "system",
        skip_empty_secrets: bool = True,
    ) -> int:
        """Atomically persist validated settings updates and increment config_version."""
        filtered: dict[str, Any] = {}
        for key, value in updates.items():
            spec = SPECS_BY_KEY.get(key)
            if spec is None:
                raise ValueError(f"Unknown setting key: '{key}'")
            if spec.is_secret and skip_empty_secrets and value is None:
                continue
            filtered[key] = value

        validated = validate_settings_updates(filtered)
        if not validated:
            return self.get_config_version()

        now = _utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                for key, val in validated.items():
                    spec = SPECS_BY_KEY[key]
                    stored = self._serialize_setting(val, spec.is_secret)
                    conn.execute(
                        """
                        INSERT INTO settings (key, value, is_secret, updated_at)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(key) DO UPDATE SET
                            value = excluded.value,
                            is_secret = excluded.is_secret,
                            updated_at = excluded.updated_at
                        """,
                        (key, stored, 1 if spec.is_secret else 0, now),
                    )
                row = conn.execute(
                    "SELECT value FROM meta WHERE key = 'config_version'"
                ).fetchone()
                next_ver = (int(row["value"]) if row else 1) + 1
                conn.execute(
                    "INSERT OR REPLACE INTO meta (key, value) VALUES ('config_version', ?)",
                    (str(next_ver),),
                )
                changed_keys = ", ".join(sorted(validated.keys()))
                conn.execute(
                    "INSERT INTO audit_log (timestamp, actor, action, detail) VALUES (?, ?, ?, ?)",
                    (now, actor, "settings_updated", f"Updated keys: {changed_keys}"),
                )
                conn.execute("COMMIT")
                return next_ver
            except Exception:
                conn.execute("ROLLBACK")
                raise

    # ------------------------------------------------------------------
    # Users, Sessions & API Keys
    # ------------------------------------------------------------------
    def has_any_user(self) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
            return bool(row and int(row["cnt"]) > 0)

    def _row_to_user(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "username": row["username"],
            "email": row["email"],
            "role": row["role"],
            "timezone": row["timezone"],
            "theme": row["theme"],
            "is_active": bool(row["is_active"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def create_user(
        self,
        *,
        username: str,
        password: str,
        role: str = "readonly",
        email: str = "",
        timezone: str = "UTC",
        theme: str = "dark",
    ) -> dict[str, Any]:
        clean_user = username.strip()
        if not clean_user or len(clean_user) < 2:
            raise ValueError("Username must be at least 2 characters long")
        if role not in {"admin", "readonly"}:
            raise ValueError("Role must be 'admin' or 'readonly'")
        if theme not in {"dark", "light", "system"}:
            theme = "dark"

        now = _utc_now_iso()
        user_id = uuid.uuid4().hex[:16]
        pw_hash = hash_password(password)
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """
                    INSERT INTO users (
                        id, username, password_hash, email, role, timezone, theme, is_active, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                    """,
                    (user_id, clean_user, pw_hash, email.strip(), role, timezone.strip() or "UTC", theme, now, now),
                )
                conn.execute("COMMIT")
            except sqlite3.IntegrityError as exc:
                conn.execute("ROLLBACK")
                raise ValueError(f"Username '{clean_user}' already exists") from exc
            except Exception:
                conn.execute("ROLLBACK")
                raise
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            assert row is not None
            return self._row_to_user(row)

    def authenticate_user(self, username: str, password: str) -> dict[str, Any] | None:
        clean_user = username.strip()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE lower(username) = lower(?)",
                (clean_user,),
            ).fetchone()
        if row is None or not bool(row["is_active"]):
            return None
        if not verify_password(password, str(row["password_hash"])):
            return None
        return self._row_to_user(row)

    def get_user_by_id(self, user_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return self._row_to_user(row) if row else None

    def list_users(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM users ORDER BY created_at ASC").fetchall()
        return [self._row_to_user(r) for r in rows]

    def update_user_profile(
        self,
        user_id: str,
        *,
        email: str | None = None,
        timezone: str | None = None,
        theme: str | None = None,
        role: str | None = None,
        is_active: bool | None = None,
    ) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if row is None:
                raise ValueError("User not found")

            next_role = role if role is not None else str(row["role"])
            next_active = int(is_active) if is_active is not None else int(row["is_active"])
            if next_role not in {"admin", "readonly"}:
                raise ValueError("Role must be 'admin' or 'readonly'")

            if (row["role"] == "admin" and int(row["is_active"]) == 1) and (
                next_role != "admin" or next_active == 0
            ):
                admin_cnt_row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM users WHERE role = 'admin' AND is_active = 1 AND id != ?",
                    (user_id,),
                ).fetchone()
                if not admin_cnt_row or int(admin_cnt_row["cnt"]) == 0:
                    raise ValueError("Cannot demote or disable the last active admin user")

            next_email = email.strip() if email is not None else str(row["email"])
            next_tz = (timezone.strip() or "UTC") if timezone is not None else str(row["timezone"])
            next_theme = theme if theme in {"dark", "light", "system"} else str(row["theme"])
            now = _utc_now_iso()

            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """
                    UPDATE users
                    SET email = ?, timezone = ?, theme = ?, role = ?, is_active = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (next_email, next_tz, next_theme, next_role, next_active, now, user_id),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
            updated = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            assert updated is not None
            return self._row_to_user(updated)

    def change_user_password(self, user_id: str, new_password: str) -> None:
        pw_hash = hash_password(new_password)
        now = _utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                cur = conn.execute(
                    "UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
                    (pw_hash, now, user_id),
                )
                if cur.rowcount == 0:
                    raise ValueError("User not found")
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def verify_user_password(self, user_id: str, password: str) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT password_hash FROM users WHERE id = ?", (user_id,)).fetchone()
        if row is None:
            return False
        return verify_password(password, str(row["password_hash"]))

    def delete_user(self, user_id: str) -> bool:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT role, is_active FROM users WHERE id = ?", (user_id,)).fetchone()
            if row is None:
                return False
            if row["role"] == "admin" and int(row["is_active"]) == 1:
                other = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM users WHERE role = 'admin' AND is_active = 1 AND id != ?",
                    (user_id,),
                ).fetchone()
                if not other or int(other["cnt"]) == 0:
                    raise ValueError("Cannot delete the last active admin user")
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
                conn.execute("COMMIT")
                return True
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def create_session(self, user_id: str, ttl_hours: int = SESSION_TTL_HOURS) -> str:
        raw_token = secrets.token_urlsafe(32)
        token_hash = _hash_token(raw_token)
        now = datetime.now(tz=UTC)
        expires = now + timedelta(hours=ttl_hours)
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    "DELETE FROM sessions WHERE expires_at <= ?",
                    (now.isoformat(),),
                )
                conn.execute(
                    "INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)",
                    (token_hash, user_id, expires.isoformat(), now.isoformat()),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        return raw_token

    def get_user_by_session(self, raw_token: str) -> dict[str, Any] | None:
        if not raw_token:
            return None
        token_hash = _hash_token(raw_token)
        now_iso = _utc_now_iso()
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT u.* FROM sessions s
                JOIN users u ON u.id = s.user_id
                WHERE s.token_hash = ? AND s.expires_at > ? AND u.is_active = 1
                """,
                (token_hash, now_iso),
            ).fetchone()
        return self._row_to_user(row) if row else None

    def revoke_session(self, raw_token: str) -> None:
        if not raw_token:
            return
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (_hash_token(raw_token),))

    def create_api_key(self, user_id: str, name: str) -> dict[str, Any]:
        clean_name = name.strip() or "API Key"
        raw_key = f"xsm_{secrets.token_urlsafe(28)}"
        key_hash = _hash_token(raw_key)
        key_id = uuid.uuid4().hex[:12]
        prefix = raw_key[:11]
        now = _utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """
                    INSERT INTO api_keys (id, user_id, name, prefix, key_hash, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (key_id, user_id, clean_name, prefix, key_hash, now),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        return {
            "id": key_id,
            "name": clean_name,
            "prefix": prefix,
            "api_key": raw_key,
            "created_at": now,
            "last_used_at": None,
        }

    def list_api_keys(self, user_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, name, prefix, last_used_at, created_at FROM api_keys WHERE user_id = ? ORDER BY created_at DESC",
                (user_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def revoke_api_key(self, user_id: str, key_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM api_keys WHERE id = ? AND user_id = ?",
                (key_id, user_id),
            )
            return cur.rowcount > 0

    def authenticate_api_key(self, raw_key: str) -> dict[str, Any] | None:
        if not raw_key:
            return None
        key_hash = _hash_token(raw_key)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT u.*, k.id AS api_key_id FROM api_keys k
                JOIN users u ON u.id = k.user_id
                WHERE k.key_hash = ? AND u.is_active = 1
                """,
                (key_hash,),
            ).fetchone()
            if row is None:
                return None
            conn.execute(
                "UPDATE api_keys SET last_used_at = ? WHERE id = ?",
                (_utc_now_iso(), row["api_key_id"]),
            )
            return self._row_to_user(row)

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
        now = _utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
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
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def list_service_statuses(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT service, status, applied_config_version, detail, last_heartbeat FROM service_status"
            ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # AI Reports
    # ------------------------------------------------------------------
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
        ts = created_at or _utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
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
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        return rid

    def _row_to_report(self, row: sqlite3.Row) -> dict[str, Any]:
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
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [self._row_to_report(r) for r in rows]

    def get_ai_report(self, report_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM ai_reports WHERE id = ?", (report_id,)).fetchone()
        return self._row_to_report(row) if row else None

    def set_report_read(self, report_id: str, is_read: bool = True) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "UPDATE ai_reports SET is_read = ? WHERE id = ?",
                (1 if is_read else 0, report_id),
            )
            return cur.rowcount > 0

    def mark_all_reports_read(self) -> int:
        with self._lock, self._connect() as conn:
            cur = conn.execute("UPDATE ai_reports SET is_read = 1 WHERE is_read = 0")
            return cur.rowcount

    def count_unread_reports(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM ai_reports WHERE is_read = 0").fetchone()
        return int(row["cnt"]) if row else 0

    def count_all_reports(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM ai_reports").fetchone()
        return int(row["cnt"]) if row else 0

    # ------------------------------------------------------------------
    # Manual Analysis Trigger Queue
    # ------------------------------------------------------------------
    def enqueue_manual_trigger(self, requested_by: str) -> dict[str, Any]:
        tid = uuid.uuid4().hex[:12]
        now = _utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                existing = conn.execute(
                    "SELECT * FROM manual_triggers WHERE status IN ('pending', 'running') ORDER BY requested_at DESC LIMIT 1"
                ).fetchone()
                if existing is not None:
                    conn.execute("COMMIT")
                    return dict(existing)
                conn.execute(
                    """
                    INSERT INTO manual_triggers (id, requested_by, requested_at, status, detail)
                    VALUES (?, ?, ?, 'pending', 'Queued for analyzer')
                    """,
                    (tid, requested_by, now),
                )
                conn.execute("COMMIT")
                row = conn.execute("SELECT * FROM manual_triggers WHERE id = ?", (tid,)).fetchone()
                assert row is not None
                return dict(row)
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def claim_pending_trigger(self) -> dict[str, Any] | None:
        now = _utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT * FROM manual_triggers WHERE status = 'pending' ORDER BY requested_at ASC LIMIT 1"
                ).fetchone()
                if row is None:
                    conn.execute("COMMIT")
                    return None
                conn.execute(
                    "UPDATE manual_triggers SET status = 'running', started_at = ?, detail = 'Analysis in progress' WHERE id = ?",
                    (now, row["id"]),
                )
                conn.execute("COMMIT")
                updated = conn.execute(
                    "SELECT * FROM manual_triggers WHERE id = ?", (row["id"],)
                ).fetchone()
                return dict(updated) if updated else None
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def complete_manual_trigger(self, trigger_id: str, *, status: str, detail: str = "") -> None:
        now = _utc_now_iso()
        final_status = "completed" if status == "completed" else "failed"
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE manual_triggers SET status = ?, completed_at = ?, detail = ? WHERE id = ?",
                (final_status, now, detail, trigger_id),
            )

    def get_trigger(self, trigger_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM manual_triggers WHERE id = ?", (trigger_id,)).fetchone()
        return dict(row) if row else None

    def record_audit_event(self, *, actor: str, action: str, detail: str = "") -> None:
        now = _utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    "INSERT INTO audit_log (timestamp, actor, action, detail) VALUES (?, ?, ?, ?)",
                    (now, actor, action, detail),
                )
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def list_audit_log(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, timestamp, actor, action, detail FROM audit_log ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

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
        now = _utc_now_iso()
        clean_title = (title or "New chat").strip()[:120] or "New chat"
        cap = max(1, int(max_sessions_per_user))
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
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
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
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
        with self._connect() as conn:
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
        with self._connect() as conn:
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
        with self._lock, self._connect() as conn:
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
        now = _utc_now_iso()
        tc_json = json.dumps(tool_calls or [], ensure_ascii=False)
        ao_json = json.dumps(attached_objects or [], ensure_ascii=False)
        clean_model = str(model_used or "")[:120]
        clean_privacy_status = str(privacy_status or "")[:24]
        clean_anon_summary = str(anonymization_summary or "")[:200]
        clean_audit_id = str(privacy_audit_id or "")[:64]

        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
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
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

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

        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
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
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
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
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [
            self._row_to_privacy_audit(r, include_payload=include_payload)
            for r in rows
        ]

    def get_llm_privacy_audit(self, audit_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM llm_privacy_audit WHERE id = ?",
                (audit_id,),
            ).fetchone()
        if row is None:
            return None
        return self._row_to_privacy_audit(row, include_payload=True)

    def get_llm_privacy_audit_summary(self) -> dict[str, Any]:
        with self._connect() as conn:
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
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                cur = conn.execute(
                    "DELETE FROM llm_privacy_audit WHERE timestamp < ?",
                    (cutoff_iso,),
                )
                conn.execute("COMMIT")
                return int(cur.rowcount)
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    # ------------------------------------------------------------------
    # Consolidated Machine Runtime State Blobs
    # ------------------------------------------------------------------
    @staticmethod
    def _validate_state_namespace(namespace: str) -> str:
        clean = str(namespace or "").strip()
        if clean not in VALID_STATE_NAMESPACES:
            raise ValueError(
                f"Invalid state namespace '{namespace}'. Expected one of: {sorted(VALID_STATE_NAMESPACES)}"
            )
        return clean

    def get_state_blob(self, namespace: str) -> dict[str, Any] | None:
        """Fetch a persisted JSON state blob for `namespace`, or `None` if absent."""
        clean_ns = self._validate_state_namespace(namespace)
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM runtime_state_blobs WHERE namespace = ?",
                (clean_ns,),
            ).fetchone()
        if row is None:
            return None
        try:
            loaded = json.loads(row["payload_json"] or "{}")
            return loaded if isinstance(loaded, dict) else None
        except (json.JSONDecodeError, TypeError):
            return None

    def set_state_blob(self, namespace: str, payload: dict[str, Any]) -> None:
        """Atomically persist a JSON object state blob for `namespace`."""
        clean_ns = self._validate_state_namespace(namespace)
        if not isinstance(payload, dict):
            raise ValueError(f"State blob for '{clean_ns}' must be a JSON object")
        serialized = json.dumps(payload, ensure_ascii=False)
        now = _utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """
                    INSERT INTO runtime_state_blobs (namespace, payload_json, updated_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(namespace) DO UPDATE SET
                        payload_json = excluded.payload_json,
                        updated_at = excluded.updated_at
                    """,
                    (clean_ns, serialized, now),
                )
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    # ------------------------------------------------------------------
    # Consolidated Suppression Rules (`flow`, `endpoint`, `fritzbox`)
    # ------------------------------------------------------------------
    @staticmethod
    def _validate_rule_type(rule_type: str) -> str:
        clean = str(rule_type or "").strip().lower()
        if clean not in VALID_RULE_TYPES:
            raise ValueError(
                f"Invalid rule_type '{rule_type}'. Expected one of: {sorted(VALID_RULE_TYPES)}"
            )
        return clean

    def get_rules_version(self) -> int:
        """Return monotonic suppression rules version counter."""
        with self._connect() as conn:
            row = conn.execute("SELECT value FROM meta WHERE key = 'rules_version'").fetchone()
        return int(row["value"]) if row else 1

    def list_suppression_rules(self, rule_type: str) -> list[dict[str, Any]]:
        """Return ordered suppression rule dictionaries for `rule_type`."""
        clean_type = self._validate_rule_type(rule_type)
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT payload_json FROM suppression_rules
                WHERE rule_type = ?
                ORDER BY rowid ASC
                """,
                (clean_type,),
            ).fetchall()
        rules: list[dict[str, Any]] = []
        for row in rows:
            try:
                parsed = json.loads(row["payload_json"] or "{}")
                if isinstance(parsed, dict):
                    rules.append(parsed)
            except (json.JSONDecodeError, TypeError):
                continue
        return rules

    def replace_suppression_rules(
        self, rule_type: str, rules: list[dict[str, Any]]
    ) -> int:
        """Atomically replace all rules for `rule_type` and increment `rules_version`."""
        clean_type = self._validate_rule_type(rule_type)
        if not isinstance(rules, list):
            raise ValueError("rules must be a list of JSON objects")

        now = _utc_now_iso()
        seen_ids: set[str] = set()
        rows_to_insert: list[tuple[str, str, int, str, str]] = []
        for raw_item in rules:
            if not isinstance(raw_item, dict):
                raise ValueError("Each suppression rule must be a JSON object")
            item = dict(raw_item)
            rid = str(item.get("id") or "").strip()
            if not rid:
                canonical = json.dumps(item, sort_keys=True, ensure_ascii=False)
                prefix = {
                    "flow": "flow",
                    "endpoint": "ep",
                    "fritzbox": "fb",
                }[clean_type]
                rid = f"{prefix}-{hashlib.sha256(canonical.encode('utf-8')).hexdigest()[:8]}"
                item["id"] = rid
            if rid in seen_ids:
                continue
            seen_ids.add(rid)
            enabled = 1 if bool(item.get("enabled", True)) else 0
            rows_to_insert.append(
                (
                    clean_type,
                    rid,
                    enabled,
                    json.dumps(item, ensure_ascii=False),
                    now,
                )
            )

        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    "DELETE FROM suppression_rules WHERE rule_type = ?",
                    (clean_type,),
                )
                if rows_to_insert:
                    conn.executemany(
                        """
                        INSERT INTO suppression_rules (
                            rule_type, rule_id, enabled, payload_json, updated_at
                        ) VALUES (?, ?, ?, ?, ?)
                        """,
                        rows_to_insert,
                    )
                ver_row = conn.execute(
                    "SELECT value FROM meta WHERE key = 'rules_version'"
                ).fetchone()
                next_ver = (int(ver_row["value"]) if ver_row else 1) + 1
                conn.execute(
                    "INSERT OR REPLACE INTO meta (key, value) VALUES ('rules_version', ?)",
                    (str(next_ver),),
                )
                conn.execute("COMMIT")
                return next_ver
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    # ------------------------------------------------------------------
    # Legacy JSON State & Rule Migration (Idempotent One-Shot)
    # ------------------------------------------------------------------
    @staticmethod
    def _read_json_safe(path: Path) -> Any | None:
        if not path.is_file():
            return None
        try:
            text = path.read_text(encoding="utf-8").strip()
            if not text:
                return None
            return json.loads(text)
        except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
            logger.warning("Failed to parse legacy JSON file %s during migration: %s", path, exc)
            return None

    def migrate_legacy_json_state(
        self,
        *,
        config_dir: Path | None = None,
        legacy_analyzer_state_dir: Path | None = None,
        legacy_fritzbox_state_dir: Path | None = None,
        rename_migrated_rules: bool = True,
    ) -> dict[str, Any]:
        """Import legacy JSON state blobs and suppression rules into SQLite once.

        Legacy state files (`analyzer_state` / `fritzbox_state`) are read strictly read-only.
        Legacy `config/known_*.json` rule files are renamed to `*.json.migrated` only after
        the SQLite transaction commits cleanly (when `rename_migrated_rules=True`).
        """
        summary: dict[str, Any] = {
            "migrated_blobs": [],
            "migrated_rules": {},
            "renamed_files": [],
        }
        now = _utc_now_iso()

        blob_candidates: list[tuple[str, Path | None]] = [
            (
                "dhcp_leases",
                legacy_analyzer_state_dir / "dhcp_leases.json"
                if legacy_analyzer_state_dir is not None
                else None,
            ),
            (
                "scheduler_state",
                legacy_analyzer_state_dir / "scheduler_state.json"
                if legacy_analyzer_state_dir is not None
                else None,
            ),
            (
                "dedup_cache",
                legacy_analyzer_state_dir / "dedup_cache.json"
                if legacy_analyzer_state_dir is not None
                else None,
            ),
            (
                "fritzbox_collector_state",
                legacy_fritzbox_state_dir / "fritzbox_collector_state.json"
                if legacy_fritzbox_state_dir is not None
                else None,
            ),
        ]

        rule_candidates: list[tuple[str, Path | None]] = [
            ("flow", config_dir / "known_flows.json" if config_dir is not None else None),
            (
                "endpoint",
                config_dir / "known_endpoint_rules.json" if config_dir is not None else None,
            ),
            (
                "fritzbox",
                config_dir / "known_fritzbox_rules.json" if config_dir is not None else None,
            ),
        ]

        files_to_rename: list[Path] = []
        rules_bumped = False

        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                for ns, path in blob_candidates:
                    if path is None or not path.is_file():
                        continue
                    meta_key = f"migrated_blob_{ns}"
                    done_row = conn.execute(
                        "SELECT value FROM meta WHERE key = ?", (meta_key,)
                    ).fetchone()
                    existing_row = conn.execute(
                        "SELECT 1 FROM runtime_state_blobs WHERE namespace = ?", (ns,)
                    ).fetchone()
                    if done_row is not None or existing_row is not None:
                        continue

                    parsed = self._read_json_safe(path)
                    if parsed is None:
                        continue

                    if ns == "dhcp_leases":
                        leases_list: list[dict[str, Any]] = []
                        if isinstance(parsed, dict):
                            if isinstance(parsed.get("leases"), list):
                                leases_list = [
                                    item for item in parsed["leases"] if isinstance(item, dict)
                                ]
                            else:
                                leases_list = [
                                    item for item in parsed.values() if isinstance(item, dict)
                                ]
                        elif isinstance(parsed, list):
                            leases_list = [item for item in parsed if isinstance(item, dict)]
                        normalized_blob: dict[str, Any] = {"version": 1, "leases": leases_list}
                    elif isinstance(parsed, dict):
                        normalized_blob = parsed
                    else:
                        continue

                    conn.execute(
                        """
                        INSERT OR IGNORE INTO runtime_state_blobs (namespace, payload_json, updated_at)
                        VALUES (?, ?, ?)
                        """,
                        (ns, json.dumps(normalized_blob, ensure_ascii=False), now),
                    )
                    conn.execute(
                        "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)",
                        (meta_key, now),
                    )
                    summary["migrated_blobs"].append(ns)

                for rtype, path in rule_candidates:
                    if path is None or not path.is_file():
                        continue
                    meta_key = f"migrated_rules_{rtype}"
                    done_row = conn.execute(
                        "SELECT value FROM meta WHERE key = ?", (meta_key,)
                    ).fetchone()
                    existing_cnt_row = conn.execute(
                        "SELECT COUNT(*) AS cnt FROM suppression_rules WHERE rule_type = ?",
                        (rtype,),
                    ).fetchone()
                    existing_cnt = int(existing_cnt_row["cnt"]) if existing_cnt_row else 0
                    if done_row is not None or existing_cnt > 0:
                        continue

                    parsed = self._read_json_safe(path)
                    if parsed is None:
                        continue

                    raw_list: list[Any] = []
                    if isinstance(parsed, dict):
                        if rtype == "flow":
                            raw_list = parsed.get("flows", parsed.get("rules", []))
                        else:
                            raw_list = parsed.get("rules", [])
                    elif isinstance(parsed, list):
                        raw_list = parsed
                    if not isinstance(raw_list, list):
                        raw_list = []

                    inserted = 0
                    seen_ids: set[str] = set()
                    prefix = {"flow": "flow", "endpoint": "ep", "fritzbox": "fb"}[rtype]
                    for item in raw_list:
                        if not isinstance(item, dict):
                            continue
                        rule_dict = dict(item)
                        rid = str(rule_dict.get("id") or "").strip()
                        if not rid:
                            canon = json.dumps(rule_dict, sort_keys=True, ensure_ascii=False)
                            rid = f"{prefix}-{hashlib.sha256(canon.encode('utf-8')).hexdigest()[:8]}"
                            rule_dict["id"] = rid
                        if rid in seen_ids:
                            continue
                        seen_ids.add(rid)
                        enabled = 1 if bool(rule_dict.get("enabled", True)) else 0
                        conn.execute(
                            """
                            INSERT OR IGNORE INTO suppression_rules (
                                rule_type, rule_id, enabled, payload_json, updated_at
                            ) VALUES (?, ?, ?, ?, ?)
                            """,
                            (
                                rtype,
                                rid,
                                enabled,
                                json.dumps(rule_dict, ensure_ascii=False),
                                now,
                            ),
                        )
                        inserted += 1

                    conn.execute(
                        "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)",
                        (meta_key, now),
                    )
                    summary["migrated_rules"][rtype] = inserted
                    if inserted > 0:
                        rules_bumped = True
                    files_to_rename.append(path)

                if rules_bumped:
                    ver_row = conn.execute(
                        "SELECT value FROM meta WHERE key = 'rules_version'"
                    ).fetchone()
                    next_ver = (int(ver_row["value"]) if ver_row else 1) + 1
                    conn.execute(
                        "INSERT OR REPLACE INTO meta (key, value) VALUES ('rules_version', ?)",
                        (str(next_ver),),
                    )

                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

        if rename_migrated_rules and files_to_rename:
            for src in files_to_rename:
                dst = src.with_name(f"{src.name}.migrated")
                if dst.exists():
                    dst = src.with_name(f"{src.name}.migrated.{int(time.time())}")
                try:
                    src.rename(dst)
                    summary["renamed_files"].append(str(dst))
                except OSError as exc:
                    logger.warning(
                        "Migrated %s to SQLite but could not rename to %s: %s",
                        src,
                        dst,
                        exc,
                    )

        return summary

    # ------------------------------------------------------------------
    # Telemetry Silence Watchdog Incidents
    # ------------------------------------------------------------------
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
        ts = opened_at or _utc_now_iso()
        clean_sev = severity.strip().upper()
        if clean_sev not in {"INFO", "WARNING", "CRITICAL"}:
            clean_sev = "WARNING"

        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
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
                    conn.execute("COMMIT")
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
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
        return inc_id

    def update_watchdog_incident_reminder(
        self, incident_id: str, *, detail: str | None = None
    ) -> None:
        """Increment reminder counter and optionally refresh incident detail."""
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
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
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def resolve_watchdog_incident(
        self,
        incident_id: str,
        *,
        detail: str = "",
        resolved_at: str | None = None,
        downtime_seconds: int = 0,
    ) -> None:
        """Mark an active watchdog incident as resolved with recorded downtime."""
        ts = resolved_at or _utc_now_iso()
        safe_downtime = max(0, int(downtime_seconds))
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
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
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def resolve_watchdog_incidents_by_check_key(
        self,
        check_key: str,
        *,
        detail: str = "",
        resolved_at: str | None = None,
        downtime_seconds: int = 0,
    ) -> int:
        """Resolve all active firing watchdog incidents for a given check_key."""
        ts = resolved_at or _utc_now_iso()
        safe_downtime = max(0, int(downtime_seconds))
        clean_detail = str(detail)[:1000]
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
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
                conn.execute("COMMIT")
                return cur.rowcount
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def acknowledge_watchdog_incident(self, incident_id: str, *, actor: str) -> bool:
        """Acknowledge an active watchdog incident to mute intermediate reminders."""
        ts = _utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                cur = conn.execute(
                    """
                    UPDATE watchdog_incidents
                    SET acknowledged_at = ?, acknowledged_by = ?
                    WHERE id = ? AND status = 'firing'
                    """,
                    (ts, str(actor or "admin")[:80], incident_id),
                )
                conn.execute("COMMIT")
                return cur.rowcount > 0
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def list_watchdog_incidents(
        self, *, limit: int = 50, status: str = ""
    ) -> list[dict[str, Any]]:
        """List recent watchdog incidents ordered newest-first."""
        safe_limit = max(1, min(int(limit), MAX_WATCHDOG_INCIDENTS))
        clean_status = (status or "").strip().lower()
        with self._connect() as conn:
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
