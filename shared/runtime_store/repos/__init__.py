"""Domain repositories for `RuntimeStore`."""

from .auth_repo import (
    SCRYPT_DKLEN,
    SCRYPT_N,
    SCRYPT_P,
    SCRYPT_R,
    SESSION_TTL_HOURS,
    AuthRepository,
    hash_password,
    verify_password,
)
from .base import SQLiteStoreBackend, utc_now_iso
from .chat_privacy_repo import (
    MAX_PRIVACY_AUDIT_PAYLOAD_CHARS,
    MAX_PRIVACY_AUDIT_ROWS,
    ChatPrivacyRepository,
)
from .legacy_migration import migrate_legacy_json_state
from .reports_repo import ReportsRepository
from .state_rules_repo import (
    VALID_RULE_TYPES,
    VALID_STATE_NAMESPACES,
    StateRulesRepository,
)
from .watchdog_repo import MAX_WATCHDOG_INCIDENTS, WatchdogRepository

__all__ = [
    "MAX_PRIVACY_AUDIT_PAYLOAD_CHARS",
    "MAX_PRIVACY_AUDIT_ROWS",
    "MAX_WATCHDOG_INCIDENTS",
    "SCRYPT_DKLEN",
    "SCRYPT_N",
    "SCRYPT_P",
    "SCRYPT_R",
    "SESSION_TTL_HOURS",
    "VALID_RULE_TYPES",
    "VALID_STATE_NAMESPACES",
    "AuthRepository",
    "ChatPrivacyRepository",
    "ReportsRepository",
    "SQLiteStoreBackend",
    "StateRulesRepository",
    "WatchdogRepository",
    "hash_password",
    "migrate_legacy_json_state",
    "utc_now_iso",
    "verify_password",
]
