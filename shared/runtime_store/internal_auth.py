"""Internal API authentication helpers for Single-Writer SQLite communication."""

from __future__ import annotations

import logging
import os
import secrets
from pathlib import Path

logger = logging.getLogger(__name__)

DEFAULT_INTERNAL_TOKEN_PATH = Path("/app/internal_auth/token")
MIN_INTERNAL_TOKEN_LENGTH = 32


def ensure_internal_api_token(
    token_path: Path = DEFAULT_INTERNAL_TOKEN_PATH,
    *,
    env_token: str | None = None,
) -> str:
    """Return an explicit internal API token or auto-generate and persist one atomically.

    Priority:
    1. Explicit `env_token` (or `INTERNAL_API_TOKEN` env var if `env_token is None`).
    2. Existing token file at `token_path` when >= 32 chars.
    3. Newly generated `secrets.token_urlsafe(32)` persisted atomically with `0640` perms.
    """
    explicit = (
        env_token if env_token is not None else os.getenv("INTERNAL_API_TOKEN", "")
    ).strip()
    if explicit:
        return explicit

    resolved_path = Path(token_path)
    if resolved_path.is_file():
        try:
            existing = resolved_path.read_text(encoding="utf-8").strip()
            if len(existing) >= MIN_INTERNAL_TOKEN_LENGTH:
                return existing
        except OSError as exc:
            logger.warning("Could not read existing internal token %s: %s", resolved_path, exc)

    token = secrets.token_urlsafe(32)
    resolved_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = resolved_path.with_name(f".{resolved_path.name}.tmp")
    tmp_path.write_text(token + "\n", encoding="utf-8")
    try:
        os.chmod(tmp_path, 0o640)
    except OSError as exc:
        logger.debug("chmod 0640 on %s skipped: %s", tmp_path, exc)
    tmp_path.replace(resolved_path)
    return token


def load_internal_api_token(
    token_path: Path | None = None,
    *,
    env_token: str | None = None,
) -> str:
    """Load the internal API token fail-closed from env or shared volume file.

    Raises `RuntimeError` if no non-empty token is available.
    """
    explicit = (
        env_token if env_token is not None else os.getenv("INTERNAL_API_TOKEN", "")
    ).strip()
    if explicit:
        return explicit

    resolved_path = Path(
        token_path
        or os.getenv("INTERNAL_API_TOKEN_PATH", str(DEFAULT_INTERNAL_TOKEN_PATH))
    )
    try:
        token = resolved_path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise RuntimeError(
            f"Internal API token unavailable at {resolved_path} and INTERNAL_API_TOKEN is unset"
        ) from exc

    if not token:
        raise RuntimeError(
            f"Internal API token at {resolved_path} is empty and INTERNAL_API_TOKEN is unset"
        )
    return token
