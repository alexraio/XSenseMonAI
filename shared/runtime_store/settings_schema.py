"""Canonical settings schema, validation, and legacy .env import mapping."""

from __future__ import annotations

import ipaddress
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from dotenv import dotenv_values


@dataclass(frozen=True, slots=True)
class SettingSpec:
    """Metadata describing a single runtime configuration setting."""

    key: str
    value_type: str  # "str" | "int" | "float" | "bool"
    default: Any
    section: str
    env_var: str
    is_secret: bool = False
    triggers_vector_reload: bool = False


SETTINGS_SPECS: tuple[SettingSpec, ...] = (
    # Bootstrap & General
    SettingSpec("setup_completed", "bool", False, "system", "SETUP_COMPLETED"),
    SettingSpec("web_https_enabled", "bool", True, "system", "WEB_HTTPS_ENABLED"),
    SettingSpec("web_public_host", "str", "", "system", "WEB_PUBLIC_HOST"),
    # Router & Network Topology
    SettingSpec("router_source", "str", "pfsense", "router", "ROUTER_SOURCE"),
    SettingSpec("pfsense_double_nat_dmz", "bool", False, "router", "PFSENSE_DOUBLE_NAT_DMZ"),
    SettingSpec("pfsense_dmz_subnet", "str", "", "router", "PFSENSE_DMZ_SUBNET"),
    SettingSpec(
        "pfsense_wan_interfaces",
        "str",
        "wan,igb0,em0,vtnet0,pppoe0,ix0,re0,igc0",
        "router",
        "PFSENSE_WAN_INTERFACES",
        triggers_vector_reload=True,
    ),
    SettingSpec("pfsense_interface_context", "str", "", "router", "PFSENSE_INTERFACE_CONTEXT"),
    SettingSpec("pfsense_gateway_ips", "str", "", "router", "PFSENSE_GATEWAY_IPS"),
    # AI Engine (LLM)
    SettingSpec("llm_provider", "str", "anthropic", "ai", "LLM_PROVIDER"),
    SettingSpec("anthropic_api_key", "str", "", "ai", "ANTHROPIC_API_KEY", is_secret=True),
    SettingSpec(
        "anthropic_base_url",
        "str",
        "https://api.minimax.io/anthropic",
        "ai",
        "ANTHROPIC_BASE_URL",
    ),
    SettingSpec("anthropic_model", "str", "MiniMax-M2.5", "ai", "ANTHROPIC_MODEL"),
    SettingSpec("llm_api_key", "str", "", "ai", "LLM_API_KEY", is_secret=True),
    SettingSpec("llm_base_url", "str", "", "ai", "LLM_BASE_URL"),
    SettingSpec("llm_model", "str", "", "ai", "LLM_MODEL"),
    SettingSpec("llm_timeout_seconds", "float", 90.0, "ai", "LLM_TIMEOUT_SECONDS"),
    SettingSpec("llm_max_tokens", "int", 2500, "ai", "LLM_MAX_TOKENS"),
    SettingSpec("llm_reasoning_effort", "str", "", "ai", "LLM_REASONING_EFFORT"),
    SettingSpec("llm_structured_output", "bool", True, "ai", "LLM_STRUCTURED_OUTPUT"),
    SettingSpec("ai_report_language", "str", "Italian", "ai", "AI_REPORT_LANGUAGE"),
    SettingSpec("enable_geoip", "bool", True, "ai", "ENABLE_GEOIP"),
    SettingSpec(
        "llm_anonymize_cloud_data",
        "bool",
        True,
        "ai",
        "LLM_ANONYMIZE_CLOUD_DATA",
    ),
    SettingSpec(
        "privacy_audit_retention_days",
        "int",
        90,
        "ai",
        "PRIVACY_AUDIT_RETENTION_DAYS",
    ),
    # AI Assistant (XSenseBot Web UI Chatbot)
    SettingSpec("chat_enabled", "bool", True, "ai", "CHAT_ENABLED"),
    SettingSpec("chat_allow_readonly", "bool", False, "ai", "CHAT_ALLOW_READONLY"),
    SettingSpec("chat_use_custom_llm", "bool", False, "ai", "CHAT_USE_CUSTOM_LLM"),
    SettingSpec("chat_llm_provider", "str", "anthropic", "ai", "CHAT_LLM_PROVIDER"),
    SettingSpec("chat_llm_base_url", "str", "", "ai", "CHAT_LLM_BASE_URL"),
    SettingSpec("chat_llm_api_key", "str", "", "ai", "CHAT_LLM_API_KEY", is_secret=True),
    SettingSpec("chat_llm_model", "str", "", "ai", "CHAT_LLM_MODEL"),
    # Notifications (Telegram & Email SMTP)
    SettingSpec("telegram_enabled", "bool", False, "notifications", "TELEGRAM_ENABLED"),
    SettingSpec(
        "telegram_bot_token",
        "str",
        "",
        "notifications",
        "TELEGRAM_BOT_TOKEN",
        is_secret=True,
    ),
    SettingSpec("telegram_chat_id", "str", "", "notifications", "TELEGRAM_CHAT_ID"),
    SettingSpec(
        "telegram_enable_raw_fallback",
        "bool",
        True,
        "notifications",
        "TELEGRAM_ENABLE_RAW_FALLBACK",
    ),
    SettingSpec("email_enabled", "bool", False, "notifications", "EMAIL_ENABLED"),
    SettingSpec("smtp_host", "str", "", "notifications", "SMTP_HOST"),
    SettingSpec("smtp_port", "int", 587, "notifications", "SMTP_PORT"),
    SettingSpec("smtp_security", "str", "starttls", "notifications", "SMTP_SECURITY"),
    SettingSpec("smtp_username", "str", "", "notifications", "SMTP_USERNAME"),
    SettingSpec(
        "smtp_password",
        "str",
        "",
        "notifications",
        "SMTP_PASSWORD",
        is_secret=True,
    ),
    SettingSpec("smtp_verify_tls", "bool", True, "notifications", "SMTP_VERIFY_TLS"),
    SettingSpec("email_from", "str", "", "notifications", "EMAIL_FROM"),
    SettingSpec("email_to", "str", "", "notifications", "EMAIL_TO"),
    SettingSpec("email_subject_prefix", "str", "", "notifications", "EMAIL_SUBJECT_PREFIX"),
    SettingSpec("email_min_severity", "str", "WARNING", "notifications", "EMAIL_MIN_SEVERITY"),
    SettingSpec(
        "email_enable_raw_fallback",
        "bool",
        True,
        "notifications",
        "EMAIL_ENABLE_RAW_FALLBACK",
    ),
    # Detection & Lifecycle
    SettingSpec("analysis_interval_minutes", "int", 15, "detection", "ANALYSIS_INTERVAL_MINUTES"),
    SettingSpec("max_catchup_minutes", "int", 1440, "detection", "MAX_CATCHUP_MINUTES"),
    SettingSpec("monitoring_mode", "str", "auto", "detection", "MONITORING_MODE"),
    SettingSpec("onboarding_duration_hours", "int", 48, "detection", "ONBOARDING_DURATION_HOURS"),
    SettingSpec("wan_block_hit_threshold", "int", 50, "detection", "WAN_BLOCK_HIT_THRESHOLD"),
    SettingSpec("wan_port_scan_threshold", "int", 8, "detection", "WAN_PORT_SCAN_THRESHOLD"),
    SettingSpec(
        "outbound_suspicious_threshold", "int", 1, "detection", "OUTBOUND_SUSPICIOUS_THRESHOLD"
    ),
    SettingSpec("auth_event_threshold", "int", 1, "detection", "AUTH_EVENT_THRESHOLD"),
    SettingSpec("alert_dedup_ttl_minutes", "int", 120, "detection", "ALERT_DEDUP_TTL_MINUTES"),
    SettingSpec("max_prompt_items_per_tier", "int", 25, "detection", "MAX_PROMPT_ITEMS_PER_TIER"),
    SettingSpec("whitelist_internal_ips", "str", "", "detection", "WHITELIST_INTERNAL_IPS"),
    SettingSpec("whitelist_external_ips", "str", "", "detection", "WHITELIST_EXTERNAL_IPS"),
    SettingSpec(
        "whitelist_outbound_ports",
        "str",
        "53,80,123,443,465,587,853,993,51820,1194",
        "detection",
        "WHITELIST_OUTBOUND_PORTS",
        triggers_vector_reload=True,
    ),
    SettingSpec("whitelist_flows", "str", "", "detection", "WHITELIST_FLOWS"),
    SettingSpec("dhcp_lease_ttl_hours", "int", 168, "detection", "DHCP_LEASE_TTL_HOURS"),
    SettingSpec("enable_ptr_fallback", "bool", True, "detection", "ENABLE_PTR_FALLBACK"),
    # Endpoint Audit & Correlation
    SettingSpec("enable_endpoint_audit", "bool", True, "endpoint", "ENABLE_ENDPOINT_AUDIT"),
    SettingSpec(
        "endpoint_auth_fail_threshold", "int", 3, "endpoint", "ENDPOINT_AUTH_FAIL_THRESHOLD"
    ),
    SettingSpec(
        "endpoint_correlation_window_seconds",
        "int",
        90,
        "endpoint",
        "ENDPOINT_CORRELATION_WINDOW_SECONDS",
    ),
    SettingSpec(
        "endpoint_ingest_token",
        "str",
        "",
        "endpoint",
        "ENDPOINT_INGEST_TOKEN",
        is_secret=True,
        triggers_vector_reload=True,
    ),
    SettingSpec(
        "endpoint_allow_unauthenticated",
        "bool",
        False,
        "endpoint",
        "ENDPOINT_ALLOW_UNAUTHENTICATED",
        triggers_vector_reload=True,
    ),
    # AVM FRITZ!Box TR-064
    SettingSpec("fritzbox_host", "str", "192.168.178.1", "fritzbox", "FRITZBOX_HOST"),
    SettingSpec("fritzbox_port", "int", 49443, "fritzbox", "FRITZBOX_PORT"),
    SettingSpec("fritzbox_use_tls", "bool", True, "fritzbox", "FRITZBOX_USE_TLS"),
    SettingSpec("fritzbox_user", "str", "pfsensemon", "fritzbox", "FRITZBOX_USER"),
    SettingSpec("fritzbox_password", "str", "", "fritzbox", "FRITZBOX_PASSWORD", is_secret=True),
    SettingSpec("fritzbox_router_name", "str", "fritzbox", "fritzbox", "FRITZBOX_ROUTER_NAME"),
    SettingSpec(
        "fritzbox_poll_interval_seconds",
        "int",
        60,
        "fritzbox",
        "FRITZBOX_POLL_INTERVAL_SECONDS",
    ),
    SettingSpec("fritzbox_upload_spike_mbps", "float", 0.0, "fritzbox", "FRITZBOX_UPLOAD_SPIKE_MBPS"),
    SettingSpec(
        "fritzbox_upload_spike_min_ratio",
        "float",
        0.80,
        "fritzbox",
        "FRITZBOX_UPLOAD_SPIKE_MIN_RATIO",
    ),
    SettingSpec(
        "fritzbox_download_spike_mbps", "float", 0.0, "fritzbox", "FRITZBOX_DOWNLOAD_SPIKE_MBPS"
    ),
    SettingSpec(
        "fritzbox_spike_consecutive_polls",
        "int",
        3,
        "fritzbox",
        "FRITZBOX_SPIKE_CONSECUTIVE_POLLS",
    ),
    SettingSpec(
        "fritzbox_ingest_token",
        "str",
        "",
        "fritzbox",
        "FRITZBOX_INGEST_TOKEN",
        is_secret=True,
        triggers_vector_reload=True,
    ),
    SettingSpec(
        "fritzbox_allow_unauthenticated",
        "bool",
        False,
        "fritzbox",
        "FRITZBOX_ALLOW_UNAUTHENTICATED",
        triggers_vector_reload=True,
    ),
    SettingSpec(
        "fritzbox_auth_fail_threshold", "int", 3, "fritzbox", "FRITZBOX_AUTH_FAIL_THRESHOLD"
    ),
    SettingSpec(
        "fritzbox_wan_reconnect_threshold",
        "int",
        3,
        "fritzbox",
        "FRITZBOX_WAN_RECONNECT_THRESHOLD",
    ),
    # --- Telemetry Silence Watchdog ("Dead Man's Switch") ---
    SettingSpec("watchdog_enabled", "bool", True, "watchdog", "WATCHDOG_ENABLED"),
    SettingSpec(
        "watchdog_router_silence_minutes",
        "int",
        30,
        "watchdog",
        "WATCHDOG_ROUTER_SILENCE_MINUTES",
    ),
    SettingSpec(
        "watchdog_pipeline_grace_minutes",
        "int",
        5,
        "watchdog",
        "WATCHDOG_PIPELINE_GRACE_MINUTES",
    ),
    SettingSpec(
        "watchdog_agent_silence_minutes",
        "int",
        30,
        "watchdog",
        "WATCHDOG_AGENT_SILENCE_MINUTES",
    ),
    SettingSpec(
        "watchdog_reminder_cooldown_minutes",
        "int",
        360,
        "watchdog",
        "WATCHDOG_REMINDER_COOLDOWN_MINUTES",
    ),
    SettingSpec(
        "watchdog_send_recovery",
        "bool",
        True,
        "watchdog",
        "WATCHDOG_SEND_RECOVERY",
    ),
    SettingSpec(
        "watchdog_watched_agents",
        "str",
        "",
        "watchdog",
        "WATCHDOG_WATCHED_AGENTS",
    ),
)

SPECS_BY_KEY: dict[str, SettingSpec] = {spec.key: spec for spec in SETTINGS_SPECS}
SPECS_BY_ENV: dict[str, SettingSpec] = {spec.env_var: spec for spec in SETTINGS_SPECS}

_PLACEHOLDER_SECRETS = {
    "",
    "your-minimax-or-anthropic-api-key",
    "sk-or-v1-replace-with-your-openrouter-key",
    "sk-optional-for-local-lm-studio",
    "1234567890:AAF-replace-with-your-botfather-token",
    "replace-with-random-bearer-token",
    "replace-with-random-fritzbox-token",
    "replace-with-fritzbox-user-password",
    "replace-with-smtp-password",
}


def coerce_setting_value(spec: SettingSpec, raw: Any) -> Any:
    """Coerce an arbitrary input value to the SettingSpec's declared Python type."""
    if raw is None:
        return spec.default
    if spec.value_type == "bool":
        if isinstance(raw, bool):
            return raw
        if isinstance(raw, (int, float)):
            return bool(raw)
        return str(raw).strip().lower() in {"1", "true", "yes", "on"}
    if spec.value_type == "int":
        try:
            return int(float(str(raw).strip()))
        except (ValueError, TypeError):
            return spec.default
    if spec.value_type == "float":
        try:
            return float(str(raw).strip())
        except (ValueError, TypeError):
            return spec.default
    return str(raw).strip()


def _normalize_csv_ports(raw: str) -> str:
    """Validate and normalize comma-separated TCP/UDP ports (1-65535)."""
    seen: set[str] = set()
    normalized: list[str] = []
    for part in raw.split(","):
        token = part.strip()
        if not token:
            continue
        if not token.isdigit():
            raise ValueError(
                f"Invalid port in whitelist_outbound_ports: '{token}' (must be 1-65535)"
            )
        port_num = int(token)
        if port_num < 1 or port_num > 65535:
            raise ValueError(
                f"Invalid port in whitelist_outbound_ports: '{token}' (must be 1-65535)"
            )
        canonical = str(port_num)
        if canonical not in seen:
            seen.add(canonical)
            normalized.append(canonical)
    return ",".join(normalized)


def _normalize_csv_ip_or_cidr(raw: str, *, setting_name: str) -> str:
    """Validate and normalize comma-separated IPv4/IPv6 addresses or CIDRs."""
    seen: set[str] = set()
    normalized: list[str] = []
    for part in raw.split(","):
        token = part.strip()
        if not token:
            continue
        try:
            ipaddress.ip_network(token, strict=False)
        except ValueError as exc:
            raise ValueError(
                f"Invalid IP or CIDR in {setting_name}: '{token}'"
            ) from exc
        if token not in seen:
            seen.add(token)
            normalized.append(token)
    return ",".join(normalized)


def _normalize_csv_tokens(raw: str) -> str:
    """Normalize comma-separated tokens preserving order (allows hostnames/MACs)."""
    seen: set[str] = set()
    normalized: list[str] = []
    for part in raw.split(","):
        token = part.strip()
        if not token or token in seen:
            continue
        seen.add(token)
        normalized.append(token)
    return ",".join(normalized)


def validate_settings_updates(updates: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and coerce incoming settings updates against SETTINGS_SPECS."""
    cleaned: dict[str, Any] = {}
    for key, value in updates.items():
        spec = SPECS_BY_KEY.get(key)
        if spec is None:
            raise ValueError(f"Unknown setting key: '{key}'")
        coerced = coerce_setting_value(spec, value)

        if key == "router_source" and coerced not in {"pfsense", "fritzbox"}:
            raise ValueError("router_source must be 'pfsense' or 'fritzbox'")
        if key == "llm_provider" and coerced not in {"anthropic", "ollama", "openai", "openrouter"}:
            raise ValueError("llm_provider must be one of anthropic, ollama, openai, openrouter")
        if key == "chat_llm_provider" and coerced not in {
            "anthropic",
            "ollama",
            "openai",
            "openrouter",
        }:
            raise ValueError(
                "chat_llm_provider must be one of anthropic, ollama, openai, openrouter"
            )
        if key == "monitoring_mode" and coerced not in {"auto", "onboarding", "steady"}:
            raise ValueError("monitoring_mode must be auto, onboarding, or steady")
        if key == "llm_reasoning_effort" and coerced not in {
            "",
            "low",
            "medium",
            "high",
            "xhigh",
            "max",
        }:
            raise ValueError("Invalid llm_reasoning_effort value")
        if key == "analysis_interval_minutes":
            coerced = max(1, int(coerced))
        if key == "fritzbox_poll_interval_seconds":
            coerced = max(15, int(coerced))
        if key == "llm_max_tokens":
            coerced = max(256, int(coerced))
        if key == "llm_timeout_seconds":
            coerced = max(5.0, float(coerced))
        if key == "privacy_audit_retention_days":
            coerced = max(1, min(int(coerced), 3650))
        if key == "watchdog_router_silence_minutes":
            coerced = max(5, min(int(coerced), 1440))
        if key == "watchdog_pipeline_grace_minutes":
            coerced = max(1, min(int(coerced), 120))
        if key == "watchdog_agent_silence_minutes":
            coerced = max(5, min(int(coerced), 1440))
        if key == "watchdog_reminder_cooldown_minutes":
            coerced = max(0, min(int(coerced), 10080))
        if key == "smtp_security":
            coerced = str(coerced).strip().lower() or "starttls"
            if coerced not in {"starttls", "ssl", "none"}:
                raise ValueError("smtp_security must be 'starttls', 'ssl', or 'none'")
        if key == "smtp_port":
            port_val = int(coerced)
            if port_val < 1 or port_val > 65535:
                raise ValueError("smtp_port must be between 1 and 65535")
            coerced = port_val
        if key == "email_min_severity":
            coerced = str(coerced).strip().upper() or "WARNING"
            if coerced not in {"INFO", "WARNING", "CRITICAL"}:
                raise ValueError("email_min_severity must be 'INFO', 'WARNING', or 'CRITICAL'")
        if key in {
            "smtp_host",
            "smtp_username",
            "email_from",
            "email_to",
            "email_subject_prefix",
        } and ("\r" in str(coerced) or "\n" in str(coerced)):
            raise ValueError(f"{key} must not contain newline characters")
        if key == "whitelist_outbound_ports":
            coerced = _normalize_csv_ports(str(coerced))
        if key == "whitelist_external_ips":
            coerced = _normalize_csv_ip_or_cidr(
                str(coerced), setting_name="whitelist_external_ips"
            )
        if key == "whitelist_internal_ips":
            coerced = _normalize_csv_tokens(str(coerced))

        cleaned[key] = coerced
    return cleaned


def extract_legacy_env_from_mapping(env_map: Mapping[str, str | None]) -> dict[str, Any]:
    """Extract non-placeholder runtime settings from a legacy .env key-value mapping."""
    extracted: dict[str, Any] = {}
    for env_var, raw_val in env_map.items():
        if raw_val is None:
            continue
        spec = SPECS_BY_ENV.get(env_var)
        if spec is None:
            continue
        val_str = str(raw_val).strip()
        if spec.is_secret and val_str in _PLACEHOLDER_SECRETS:
            continue
        if env_var == "TELEGRAM_CHAT_ID" and val_str == "123456789":
            continue
        extracted[spec.key] = coerce_setting_value(spec, val_str)

    # Support legacy provider-specific aliases
    provider = str(extracted.get("llm_provider", env_map.get("LLM_PROVIDER") or "")).strip().lower()
    if provider == "openrouter" and not extracted.get("llm_api_key"):
        openrouter_key = (env_map.get("OPENROUTER_API_KEY") or "").strip()
        if openrouter_key and openrouter_key not in _PLACEHOLDER_SECRETS:
            extracted["llm_api_key"] = openrouter_key
    elif provider == "openai" and not extracted.get("llm_api_key"):
        openai_key = (env_map.get("OPENAI_API_KEY") or "").strip()
        if openai_key and openai_key not in _PLACEHOLDER_SECRETS:
            extracted["llm_api_key"] = openai_key

    if not extracted.get("llm_reasoning_effort"):
        legacy_effort = (env_map.get("LLM_EFFORT") or "").strip().lower()
        if legacy_effort in {"low", "medium", "high", "xhigh", "max"}:
            extracted["llm_reasoning_effort"] = legacy_effort

    if extracted.get("telegram_bot_token") and extracted.get("telegram_chat_id"):
        extracted["telegram_enabled"] = True

    if (
        "EMAIL_ENABLED" not in env_map
        and extracted.get("smtp_host")
        and extracted.get("email_to")
    ):
        extracted["email_enabled"] = True

    return extracted


def has_meaningful_legacy_env(extracted: Mapping[str, Any]) -> bool:
    """Return True if extracted legacy values contain actual user configuration."""
    meaningful_keys = {
        "anthropic_api_key",
        "llm_api_key",
        "llm_base_url",
        "telegram_bot_token",
        "smtp_host",
        "smtp_password",
        "fritzbox_password",
        "pfsense_interface_context",
        "pfsense_gateway_ips",
        "endpoint_ingest_token",
    }
    for key in meaningful_keys:
        if extracted.get(key):
            return True
    return extracted.get("llm_provider") in {"ollama", "openai", "openrouter"}


def parse_legacy_env_file(env_path: Path) -> dict[str, Any]:
    """Parse a legacy .env file into validated runtime settings."""
    if not env_path.is_file():
        return {}
    raw_values = dotenv_values(env_path)
    return extract_legacy_env_from_mapping(raw_values)
