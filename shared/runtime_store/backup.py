"""Portable AEAD-encrypted backup & restore engine for XSenseMon SQLite state."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import os
import secrets
import sqlite3
import struct
import tarfile
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .settings_schema import SETTINGS_SPECS

if TYPE_CHECKING:
    from .db import RuntimeStore

BACKUP_MAGIC = b"XSB1"
BACKUP_FORMAT_VERSION = 1
MIN_BACKUP_PASSPHRASE_LENGTH = 12
MAX_BACKUP_PASSPHRASE_LENGTH = 256
MAX_BACKUP_UPLOAD_BYTES = 100 * 1024 * 1024
MAX_EXTRACTED_MEMBER_BYTES = 250 * 1024 * 1024
MAX_HEADER_BYTES = 65_536

SCRYPT_N = 32_768
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_MAXMEM = 64 * 1024 * 1024

ALLOWED_ARCHIVE_MEMBERS = frozenset({"manifest.json", "xsensemon.db", "secrets.json"})
REQUIRED_TABLES = frozenset(
    {"meta", "settings", "users", "suppression_rules", "runtime_state_blobs"}
)
CONFIG_ONLY_CLEARED_TABLES = (
    "ai_reports",
    "chat_messages",
    "chat_sessions",
    "audit_log",
    "llm_privacy_audit",
    "manual_triggers",
    "watchdog_incidents",
)


class BackupError(ValueError):
    """Raised when a backup archive is invalid, malformed, or unsafe to restore."""


class BackupAuthError(BackupError):
    """Raised when backup decryption or authentication tag verification fails."""


def validate_passphrase(passphrase: str) -> str:
    """Validate backup/restore passphrase bounds without mutating inner characters."""
    if not isinstance(passphrase, str) or len(passphrase) < MIN_BACKUP_PASSPHRASE_LENGTH:
        raise BackupError(
            f"Passphrase must be at least {MIN_BACKUP_PASSPHRASE_LENGTH} characters long"
        )
    if len(passphrase) > MAX_BACKUP_PASSPHRASE_LENGTH:
        raise BackupError(
            f"Passphrase must not exceed {MAX_BACKUP_PASSPHRASE_LENGTH} characters"
        )
    return passphrase


def _derive_key(passphrase: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(
        passphrase.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        maxmem=SCRYPT_MAXMEM,
        dklen=32,
    )


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(65_536):
            digest.update(chunk)
    return digest.hexdigest()


def _table_count(conn: sqlite3.Connection, table: str) -> int:
    row = conn.execute(f"SELECT COUNT(*) AS cnt FROM {table}").fetchone()  # noqa: S608
    return int(row[0]) if row else 0


def create_encrypted_backup(
    store: RuntimeStore,
    passphrase: str,
    *,
    mode: Literal["full", "config_only"] = "full",
) -> tuple[bytes, dict[str, Any]]:
    """Create a portable AEAD-encrypted `.xsb` backup archive of `store`."""
    valid_passphrase = validate_passphrase(passphrase)
    if mode not in {"full", "config_only"}:
        raise BackupError("Backup mode must be 'full' or 'config_only'")

    created_at = datetime.now(tz=UTC).isoformat()

    with tempfile.TemporaryDirectory(prefix="xsensemon_backup_") as tmp_dir_str:
        tmp_dir = Path(tmp_dir_str)
        snapshot_path = tmp_dir / "xsensemon.db"

        with store._lock:  # noqa: SLF001
            raw_settings = store.get_raw_settings()
            cfg_ver = store.get_config_version()
            rules_ver = store.get_rules_version()
            with store._connect() as src_conn:  # noqa: SLF001
                dst_conn = sqlite3.connect(snapshot_path)
                try:
                    src_conn.backup(dst_conn)
                finally:
                    dst_conn.close()

        secrets_map = {
            spec.key: str(raw_settings.get(spec.key) or "")
            for spec in SETTINGS_SPECS
            if spec.is_secret and str(raw_settings.get(spec.key) or "")
        }

        snap_conn = sqlite3.connect(snapshot_path)
        try:
            snap_conn.execute("DELETE FROM sessions")
            snap_conn.execute("DELETE FROM manual_triggers")
            snap_conn.execute("UPDATE settings SET value = '' WHERE is_secret = 1")
            if mode == "config_only":
                for tbl in CONFIG_ONLY_CLEARED_TABLES:
                    snap_conn.execute(f"DELETE FROM {tbl}")  # noqa: S608

            counts = {
                "users": _table_count(snap_conn, "users"),
                "api_keys": _table_count(snap_conn, "api_keys"),
                "settings": _table_count(snap_conn, "settings"),
                "suppression_rules": _table_count(snap_conn, "suppression_rules"),
                "state_blobs": _table_count(snap_conn, "runtime_state_blobs"),
                "ai_reports": _table_count(snap_conn, "ai_reports"),
                "chat_sessions": _table_count(snap_conn, "chat_sessions"),
                "privacy_audit": _table_count(snap_conn, "llm_privacy_audit"),
                "audit_log": _table_count(snap_conn, "audit_log"),
            }
            snap_conn.commit()
            snap_conn.execute("PRAGMA journal_mode=DELETE")
            snap_conn.execute("VACUUM")
        finally:
            snap_conn.close()

        db_sha256 = _sha256_file(snapshot_path)
        manifest: dict[str, Any] = {
            "format_version": BACKUP_FORMAT_VERSION,
            "mode": mode,
            "created_at": created_at,
            "router_source": str(raw_settings.get("router_source") or "pfsense"),
            "config_version": cfg_ver,
            "rules_version": rules_ver,
            "db_sha256": db_sha256,
            "counts": counts,
        }

        tar_buf = io.BytesIO()
        with tarfile.open(fileobj=tar_buf, mode="w:gz") as tf:
            manifest_bytes = json.dumps(
                manifest, indent=2, ensure_ascii=False
            ).encode("utf-8")
            m_info = tarfile.TarInfo("manifest.json")
            m_info.size = len(manifest_bytes)
            m_info.mode = 0o600
            tf.addfile(m_info, io.BytesIO(manifest_bytes))

            secrets_bytes = json.dumps(
                secrets_map, ensure_ascii=False
            ).encode("utf-8")
            s_info = tarfile.TarInfo("secrets.json")
            s_info.size = len(secrets_bytes)
            s_info.mode = 0o600
            tf.addfile(s_info, io.BytesIO(secrets_bytes))

            db_bytes = snapshot_path.read_bytes()
            d_info = tarfile.TarInfo("xsensemon.db")
            d_info.size = len(db_bytes)
            d_info.mode = 0o600
            tf.addfile(d_info, io.BytesIO(db_bytes))

        salt = secrets.token_bytes(16)
        nonce = secrets.token_bytes(12)
        header = {
            "format_version": BACKUP_FORMAT_VERSION,
            "kdf": "scrypt",
            "scrypt": {
                "n": SCRYPT_N,
                "r": SCRYPT_R,
                "p": SCRYPT_P,
                "salt_b64": base64.b64encode(salt).decode("ascii"),
            },
            "cipher": "AES-256-GCM",
            "nonce_b64": base64.b64encode(nonce).decode("ascii"),
            "mode": mode,
            "created_at": created_at,
        }
        header_bytes = json.dumps(
            header, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        key = _derive_key(valid_passphrase, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)
        ciphertext = AESGCM(key).encrypt(nonce, tar_buf.getvalue(), header_bytes)

        archive_bytes = (
            BACKUP_MAGIC + struct.pack(">I", len(header_bytes)) + header_bytes + ciphertext
        )
        manifest["archive_size_bytes"] = len(archive_bytes)
        return archive_bytes, manifest


def _decrypt_and_stage(
    archive_bytes: bytes,
    passphrase: str,
    staging_dir: Path,
) -> tuple[dict[str, Any], Path, dict[str, str]]:
    if not passphrase:
        raise BackupAuthError("Passphrase is required to decrypt backup archive")
    if len(archive_bytes) > MAX_BACKUP_UPLOAD_BYTES:
        raise BackupError(
            f"Backup archive exceeds maximum size of {MAX_BACKUP_UPLOAD_BYTES // (1024 * 1024)} MB"
        )
    if len(archive_bytes) < 8 or archive_bytes[:4] != BACKUP_MAGIC:
        raise BackupError("Invalid backup file format (expected XSenseMon .xsb archive)")

    header_len = struct.unpack(">I", archive_bytes[4:8])[0]
    if header_len <= 0 or header_len > MAX_HEADER_BYTES or 8 + header_len >= len(archive_bytes):
        raise BackupError("Corrupted backup header")

    header_bytes = archive_bytes[8 : 8 + header_len]
    ciphertext = archive_bytes[8 + header_len :]

    try:
        header = json.loads(header_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BackupError("Malformed backup header metadata") from exc

    if not isinstance(header, dict) or header.get("format_version") != BACKUP_FORMAT_VERSION:
        raise BackupError("Unsupported backup archive version")
    if header.get("kdf") != "scrypt" or header.get("cipher") != "AES-256-GCM":
        raise BackupError("Unsupported backup encryption scheme")

    scrypt_cfg = header.get("scrypt")
    if not isinstance(scrypt_cfg, dict):
        raise BackupError("Missing scrypt KDF parameters")

    try:
        n = int(scrypt_cfg["n"])
        r = int(scrypt_cfg["r"])
        p = int(scrypt_cfg["p"])
        salt = base64.b64decode(str(scrypt_cfg["salt_b64"]), validate=True)
        nonce = base64.b64decode(str(header["nonce_b64"]), validate=True)
    except (KeyError, ValueError, TypeError) as exc:
        raise BackupError("Invalid cryptographic header fields") from exc

    if not (1024 <= n <= 262_144 and 1 <= r <= 16 and 1 <= p <= 4):
        raise BackupError("Backup KDF parameters out of safe bounds")
    if len(salt) < 16 or len(nonce) != 12:
        raise BackupError("Invalid salt or nonce length in backup header")

    key = _derive_key(passphrase, salt, n, r, p)
    try:
        tar_bytes = AESGCM(key).decrypt(nonce, ciphertext, header_bytes)
    except InvalidTag as exc:
        raise BackupAuthError("Invalid passphrase or corrupted backup archive") from exc

    extracted_members: dict[str, bytes] = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    raise BackupError(
                        f"Unsafe non-regular archive entry '{member.name}' rejected"
                    )
                if member.name not in ALLOWED_ARCHIVE_MEMBERS:
                    raise BackupError(f"Unexpected archive entry '{member.name}' rejected")
                if member.size < 0 or member.size > MAX_EXTRACTED_MEMBER_BYTES:
                    raise BackupError(f"Archive entry '{member.name}' exceeds size limit")
                stream = tf.extractfile(member)
                if stream is None:
                    raise BackupError(f"Unable to read archive entry '{member.name}'")
                extracted_members[member.name] = stream.read(MAX_EXTRACTED_MEMBER_BYTES + 1)
                if len(extracted_members[member.name]) > MAX_EXTRACTED_MEMBER_BYTES:
                    raise BackupError(f"Archive entry '{member.name}' exceeds size limit")
    except tarfile.TarError as exc:
        raise BackupError("Corrupted backup payload archive") from exc

    if set(extracted_members.keys()) != ALLOWED_ARCHIVE_MEMBERS:
        raise BackupError("Incomplete backup archive (missing required files)")

    try:
        manifest = json.loads(extracted_members["manifest.json"].decode("utf-8"))
        secrets_raw = json.loads(extracted_members["secrets.json"].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BackupError("Corrupted manifest or secrets metadata inside backup") from exc

    if not isinstance(manifest, dict) or not isinstance(secrets_raw, dict):
        raise BackupError("Invalid manifest or secrets structure inside backup")

    secrets_map: dict[str, str] = {
        str(k): str(v) for k, v in secrets_raw.items() if isinstance(k, str) and v is not None
    }

    staged_db_path = staging_dir / "xsensemon.db"
    staged_db_path.write_bytes(extracted_members["xsensemon.db"])

    expected_sha = str(manifest.get("db_sha256") or "")
    actual_sha = _sha256_file(staged_db_path)
    if not expected_sha or expected_sha != actual_sha:
        raise BackupError("Backup database integrity digest mismatch")

    conn = sqlite3.connect(f"file:{staged_db_path}?mode=ro", uri=True)
    try:
        check_row = conn.execute("PRAGMA integrity_check").fetchone()
        if not check_row or str(check_row[0]).lower() != "ok":
            raise BackupError("Staged backup SQLite database failed integrity_check")

        tables = {
            str(r[0])
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        missing_tables = REQUIRED_TABLES - tables
        if missing_tables:
            raise BackupError(
                f"Backup database missing required tables: {sorted(missing_tables)}"
            )

        admin_row = conn.execute(
            "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = 1"
        ).fetchone()
        if not admin_row or int(admin_row[0]) < 1:
            raise BackupError(
                "Backup contains no active administrator account and cannot be restored safely"
            )
    except sqlite3.DatabaseError as exc:
        raise BackupError(f"Invalid SQLite database inside backup: {exc}") from exc
    finally:
        conn.close()

    manifest["archive_size_bytes"] = len(archive_bytes)
    return manifest, staged_db_path, secrets_map


def inspect_encrypted_backup(archive_bytes: bytes, passphrase: str) -> dict[str, Any]:
    """Decrypt and validate a `.xsb` backup archive without modifying the live store."""
    with tempfile.TemporaryDirectory(prefix="xsensemon_inspect_") as tmp_dir_str:
        manifest, _, _ = _decrypt_and_stage(
            archive_bytes, passphrase, Path(tmp_dir_str)
        )
        return manifest


def restore_encrypted_backup(
    store: RuntimeStore,
    archive_bytes: bytes,
    passphrase: str,
    *,
    actor: str = "admin",
) -> dict[str, Any]:
    """Decrypt, validate, re-encrypt secrets for the local host, and atomically restore `store`."""
    with tempfile.TemporaryDirectory(prefix="xsensemon_restore_") as tmp_dir_str:
        tmp_dir = Path(tmp_dir_str)
        manifest, staged_db_path, secrets_map = _decrypt_and_stage(
            archive_bytes, passphrase, tmp_dir
        )

        with store._lock:  # noqa: SLF001
            current_cfg_ver = store.get_config_version()
            current_rules_ver = store.get_rules_version()

            staged_conn = sqlite3.connect(staged_db_path)
            try:
                staged_conn.execute("DELETE FROM sessions")
                staged_conn.execute("DELETE FROM manual_triggers")

                now_iso = datetime.now(tz=UTC).isoformat()
                for spec in SETTINGS_SPECS:
                    if not spec.is_secret:
                        continue
                    plain_val = secrets_map.get(spec.key, "")
                    encrypted_val = (
                        store.secret_box.encrypt(plain_val) if plain_val else ""
                    )
                    staged_conn.execute(
                        """
                        INSERT INTO settings (key, value, is_secret, updated_at)
                        VALUES (?, ?, 1, ?)
                        ON CONFLICT(key) DO UPDATE SET
                            value = excluded.value,
                            is_secret = 1,
                            updated_at = excluded.updated_at
                        """,
                        (spec.key, encrypted_val, now_iso),
                    )

                cfg_row = staged_conn.execute(
                    "SELECT value FROM meta WHERE key = 'config_version'"
                ).fetchone()
                rules_row = staged_conn.execute(
                    "SELECT value FROM meta WHERE key = 'rules_version'"
                ).fetchone()
                staged_cfg_ver = int(cfg_row[0]) if cfg_row else 1
                staged_rules_ver = int(rules_row[0]) if rules_row else 1
                next_cfg_ver = max(current_cfg_ver, staged_cfg_ver) + 1
                next_rules_ver = max(current_rules_ver, staged_rules_ver) + 1

                staged_conn.execute(
                    "INSERT OR REPLACE INTO meta (key, value) VALUES ('config_version', ?)",
                    (str(next_cfg_ver),),
                )
                staged_conn.execute(
                    "INSERT OR REPLACE INTO meta (key, value) VALUES ('rules_version', ?)",
                    (str(next_rules_ver),),
                )
                staged_conn.commit()
            finally:
                staged_conn.close()

            safety_path = store.db_path.parent / "pre_restore_backup.db"
            safety_tmp = store.db_path.parent / f".pre_restore_backup.tmp.{os.getpid()}"
            try:
                with store._connect() as live_conn:  # noqa: SLF001
                    safety_conn = sqlite3.connect(safety_tmp)
                    try:
                        live_conn.backup(safety_conn)
                    finally:
                        safety_conn.close()
                with contextlib.suppress(OSError):
                    os.chmod(safety_tmp, 0o600)
                safety_tmp.replace(safety_path)
            except Exception:
                safety_tmp.unlink(missing_ok=True)
                raise

            src_conn = sqlite3.connect(f"file:{staged_db_path}?mode=ro", uri=True)
            dst_conn = sqlite3.connect(
                store.db_path,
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

            store._init_schema()  # noqa: SLF001
            store.record_audit_event(
                actor=actor,
                action="system.backup_restored",
                detail=(
                    f"Restored encrypted {manifest.get('mode', 'full')} backup "
                    f"(created_at={manifest.get('created_at', 'unknown')})"
                ),
            )

        return {
            "manifest": manifest,
            "config_version": next_cfg_ver,
            "rules_version": next_rules_ver,
            "safety_snapshot": safety_path.name,
        }
