"""Shared encrypted SQLite runtime store and Vector config renderer."""

from .client import RuntimeStoreClient
from .crypto import SecretBox, mask_secret
from .db import (
    VALID_RULE_TYPES,
    VALID_STATE_NAMESPACES,
    RuntimeStore,
    hash_password,
    verify_password,
)
from .internal_auth import (
    DEFAULT_INTERNAL_TOKEN_PATH,
    ensure_internal_api_token,
    load_internal_api_token,
)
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
    "DEFAULT_INTERNAL_TOKEN_PATH",
    "SETTINGS_SPECS",
    "SPECS_BY_ENV",
    "SPECS_BY_KEY",
    "VALID_RULE_TYPES",
    "VALID_STATE_NAMESPACES",
    "RuntimeStore",
    "RuntimeStoreClient",
    "SecretBox",
    "ensure_internal_api_token",
    "extract_legacy_env_from_mapping",
    "has_meaningful_legacy_env",
    "hash_password",
    "load_internal_api_token",
    "mask_secret",
    "parse_legacy_env_file",
    "render_vector_runtime_config",
    "render_vector_runtime_yaml",
    "validate_settings_updates",
    "verify_password",
]
