"""Shared encrypted SQLite runtime store and Vector config renderer."""

from .crypto import SecretBox, mask_secret
from .db import RuntimeStore, hash_password, verify_password
from .settings_schema import (
    SETTINGS_SPECS,
    SPECS_BY_ENV,
    SPECS_BY_KEY,
    extract_legacy_env_from_mapping,
    has_meaningful_legacy_env,
    parse_legacy_env_file,
    validate_settings_updates,
)
from .vector_renderer import render_vector_runtime_config, render_vector_runtime_yaml

__all__ = [
    "SETTINGS_SPECS",
    "SPECS_BY_ENV",
    "SPECS_BY_KEY",
    "RuntimeStore",
    "SecretBox",
    "extract_legacy_env_from_mapping",
    "has_meaningful_legacy_env",
    "hash_password",
    "mask_secret",
    "parse_legacy_env_file",
    "render_vector_runtime_config",
    "render_vector_runtime_yaml",
    "validate_settings_updates",
    "verify_password",
]
