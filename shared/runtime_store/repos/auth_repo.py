"""Authentication, user, session, and API key repository for `RuntimeStore`."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sqlite3
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from .base import SQLiteStoreBackend, utc_now_iso

SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
SESSION_TTL_HOURS = 24 * 7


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


class AuthRepository:
    """Persistence repository for users, cookie sessions, and personal API keys."""

    def __init__(self, db: SQLiteStoreBackend) -> None:
        self._db = db

    @staticmethod
    def _row_to_user(row: sqlite3.Row) -> dict[str, Any]:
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

    def has_any_user(self) -> bool:
        with self._db.connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
            return bool(row and int(row["cnt"]) > 0)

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

        now = utc_now_iso()
        user_id = uuid.uuid4().hex[:16]
        pw_hash = hash_password(password)
        with self._db.exclusive_lock():
            try:
                with self._db.transaction() as conn:
                    conn.execute(
                        """
                        INSERT INTO users (
                            id, username, password_hash, email, role, timezone, theme, is_active, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                        """,
                        (
                            user_id,
                            clean_user,
                            pw_hash,
                            email.strip(),
                            role,
                            timezone.strip() or "UTC",
                            theme,
                            now,
                            now,
                        ),
                    )
            except sqlite3.IntegrityError as exc:
                raise ValueError(f"Username '{clean_user}' already exists") from exc
            with self._db.connect() as conn:
                row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            assert row is not None
            return self._row_to_user(row)

    def authenticate_user(self, username: str, password: str) -> dict[str, Any] | None:
        clean_user = username.strip()
        with self._db.connect() as conn:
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
        with self._db.connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return self._row_to_user(row) if row else None

    def list_users(self) -> list[dict[str, Any]]:
        with self._db.connect() as conn:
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
        with self._db.transaction() as conn:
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
            now = utc_now_iso()

            conn.execute(
                """
                UPDATE users
                SET email = ?, timezone = ?, theme = ?, role = ?, is_active = ?, updated_at = ?
                WHERE id = ?
                """,
                (next_email, next_tz, next_theme, next_role, next_active, now, user_id),
            )
            updated = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            assert updated is not None
            return self._row_to_user(updated)

    def change_user_password(self, user_id: str, new_password: str) -> None:
        pw_hash = hash_password(new_password)
        now = utc_now_iso()
        with self._db.transaction() as conn:
            cur = conn.execute(
                "UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
                (pw_hash, now, user_id),
            )
            if cur.rowcount == 0:
                raise ValueError("User not found")

    def verify_user_password(self, user_id: str, password: str) -> bool:
        with self._db.connect() as conn:
            row = conn.execute("SELECT password_hash FROM users WHERE id = ?", (user_id,)).fetchone()
        if row is None:
            return False
        return verify_password(password, str(row["password_hash"]))

    def delete_user(self, user_id: str) -> bool:
        with self._db.transaction() as conn:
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
            conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
            return True

    def create_session(self, user_id: str, ttl_hours: int = SESSION_TTL_HOURS) -> str:
        raw_token = secrets.token_urlsafe(32)
        token_hash = _hash_token(raw_token)
        now = datetime.now(tz=UTC)
        expires = now + timedelta(hours=ttl_hours)
        with self._db.transaction() as conn:
            conn.execute(
                "DELETE FROM sessions WHERE expires_at <= ?",
                (now.isoformat(),),
            )
            conn.execute(
                "INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)",
                (token_hash, user_id, expires.isoformat(), now.isoformat()),
            )
        return raw_token

    def get_user_by_session(self, raw_token: str) -> dict[str, Any] | None:
        if not raw_token:
            return None
        token_hash = _hash_token(raw_token)
        now_iso = utc_now_iso()
        with self._db.connect() as conn:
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
        with self._db.transaction() as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (_hash_token(raw_token),))

    def create_api_key(self, user_id: str, name: str) -> dict[str, Any]:
        clean_name = name.strip() or "API Key"
        raw_key = f"xsm_{secrets.token_urlsafe(28)}"
        key_hash = _hash_token(raw_key)
        key_id = uuid.uuid4().hex[:12]
        prefix = raw_key[:11]
        now = utc_now_iso()
        with self._db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO api_keys (id, user_id, name, prefix, key_hash, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (key_id, user_id, clean_name, prefix, key_hash, now),
            )
        return {
            "id": key_id,
            "name": clean_name,
            "prefix": prefix,
            "api_key": raw_key,
            "created_at": now,
            "last_used_at": None,
        }

    def list_api_keys(self, user_id: str) -> list[dict[str, Any]]:
        with self._db.connect() as conn:
            rows = conn.execute(
                "SELECT id, name, prefix, last_used_at, created_at FROM api_keys WHERE user_id = ? ORDER BY created_at DESC",
                (user_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def revoke_api_key(self, user_id: str, key_id: str) -> bool:
        with self._db.transaction() as conn:
            cur = conn.execute(
                "DELETE FROM api_keys WHERE id = ? AND user_id = ?",
                (key_id, user_id),
            )
            return cur.rowcount > 0

    def authenticate_api_key(self, raw_key: str) -> dict[str, Any] | None:
        if not raw_key:
            return None
        key_hash = _hash_token(raw_key)
        with self._db.transaction() as conn:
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
                (utc_now_iso(), row["api_key_id"]),
            )
            return self._row_to_user(row)
