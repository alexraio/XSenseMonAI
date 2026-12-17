"""Symmetric secret encryption and masking helpers for the shared runtime store."""

from __future__ import annotations

import os
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

ENC_PREFIX = "enc:v1:"


class SecretBox:
    """Encrypts and decrypts configuration secrets at rest using Fernet."""

    def __init__(self, key_path: Path, master_key: str | None = None) -> None:
        self.key_path = key_path
        raw_key = (master_key or os.getenv("XSENSEMON_MASTER_KEY") or "").strip()
        key_bytes = (
            raw_key.encode("utf-8") if raw_key else self._load_or_create_key(key_path)
        )
        self._fernet = Fernet(key_bytes)

    @staticmethod
    def _load_or_create_key(key_path: Path) -> bytes:
        key_path.parent.mkdir(parents=True, exist_ok=True)
        if key_path.exists():
            data = key_path.read_bytes().strip()
            if data:
                return data

        generated = Fernet.generate_key()
        tmp_path = key_path.with_name(f".{key_path.name}.tmp.{os.getpid()}")
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(generated)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, key_path)
            os.chmod(key_path, 0o600)
        except OSError:
            tmp_path.unlink(missing_ok=True)
            raise
        return generated

    def encrypt(self, plaintext: str) -> str:
        """Encrypt a non-empty secret string; empty strings remain empty."""
        if not plaintext:
            return ""
        if plaintext.startswith(ENC_PREFIX):
            return plaintext
        token = self._fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")
        return f"{ENC_PREFIX}{token}"

    def decrypt(self, stored: str) -> str:
        """Decrypt an encrypted secret; returns plaintext or raises ValueError on corruption."""
        if not stored:
            return ""
        if not stored.startswith(ENC_PREFIX):
            return stored
        token = stored[len(ENC_PREFIX) :]
        try:
            return self._fernet.decrypt(token.encode("ascii")).decode("utf-8")
        except InvalidToken as exc:
            raise ValueError("Failed to decrypt stored secret with current master key") from exc


def mask_secret(value: str) -> str:
    """Return a non-reversible masked representation for UI display."""
    if not value:
        return ""
    if len(value) <= 6:
        return "******"
    return f"{value[:2]}{'*' * min(12, len(value) - 4)}{value[-2:]}"
