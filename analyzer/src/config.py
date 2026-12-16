"""Configuration management for the PfsenseMon AI Analyzer."""

from __future__ import annotations

import ipaddress
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from dotenv import load_dotenv

SUPPORTED_LLM_PROVIDERS = {"anthropic", "ollama", "openai", "openrouter"}
SUPPORTED_MONITORING_MODES = {"auto", "onboarding", "steady"}
SUPPORTED_REASONING_EFFORTS = {"low", "medium", "high", "xhigh", "max"}
SUPPORTED_ROUTER_SOURCES = {"pfsense", "fritzbox"}
SUPPORTED_SMTP_SECURITIES = {"starttls", "ssl", "none"}
SUPPORTED_EMAIL_MIN_SEVERITIES = {"INFO", "WARNING", "CRITICAL"}
DEFAULT_WAN_INTERFACES = "wan,igb0,em0,vtnet0,pppoe0,ix0,re0,igc0"


def _parse_csv_set(value: str | None) -> set[str]:
    """Parse a comma-separated environment variable into a normalized set of strings."""
    if not value:
        return set()
    return {item.strip() for item in value.split(",") if item.strip()}


def _parse_flow_set(value: str | None) -> set[str]:
    """Parse semicolon-separated compact flow rules (e.g. `172.16.0.10>192.168.1.50:443,8080`)."""
    if not value:
        return set()
    return {
        chunk.strip()
        for chunk in value.replace("\n", ";").split(";")
        if chunk.strip()
    }


def normalize_anthropic_base_url(url: str | None) -> str:
    """Normalize an Anthropic-compatible base URL (strips trailing /v1/messages or /v1)."""
    cleaned = (url or "").strip().rstrip("/")
    if not cleaned:
        return "https://api.anthropic.com"
    if cleaned.endswith("/v1/messages"):
        cleaned = cleaned[: -len("/v1/messages")].rstrip("/")
    elif cleaned.endswith("/v1"):
        cleaned = cleaned[: -len("/v1")].rstrip("/")
    return cleaned


def normalize_openai_base_url(url: str | None, provider: str = "openai") -> str:
    """Normalize an OpenAI-compatible base URL for Ollama, OpenAI, LM Studio, or OpenRouter."""
    cleaned = (url or "").strip().rstrip("/")
    if cleaned.endswith("/chat/completions"):
        cleaned = cleaned[: -len("/chat/completions")].rstrip("/")
    elif cleaned.endswith("/models"):
        cleaned = cleaned[: -len("/models")].rstrip("/")

    if not cleaned:
        if provider == "ollama":
            return "http://host.docker.internal:11434/v1"
        if provider == "openrouter":
            return "https://openrouter.ai/api/v1"
        return "https://api.openai.com/v1"

    if (provider == "ollama" and not cleaned.endswith("/v1")) or (
        provider == "openai" and urlparse(cleaned).path in {"", "/"}
    ):
        cleaned = f"{cleaned}/v1"
    return cleaned


_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")


def is_local_endpoint(url: str) -> bool:
    """Return True if the base URL points to localhost, Docker host, Tailscale CGNAT, or a private RFC1918 IP."""
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").strip().lower()
    except ValueError:
        return False

    if not host:
        return False
    if host in {"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"}:
        return True
    if host.endswith((".local", ".internal", ".lan", ".home.arpa")):
        return True
    try:
        addr = ipaddress.ip_address(host)
        return (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or (addr.version == 4 and addr in _CGNAT_NETWORK)
        )
    except ValueError:
        return False


def is_cloud_llm_endpoint(provider: str, base_url: str) -> bool:
    """Return True if the resolved provider/base URL targets a remote cloud LLM endpoint."""
    norm_provider = (provider or "anthropic").strip().lower()
    if norm_provider == "anthropic":
        resolved = normalize_anthropic_base_url(base_url)
    else:
        resolved = normalize_openai_base_url(base_url, provider=norm_provider)
    return not is_local_endpoint(resolved)


@dataclass(frozen=True, slots=True)
class AppConfig:
    """Immutable application settings loaded from environment variables."""

    # Anthropic / MiniMax API settings (retained for full backward compatibility)
    anthropic_api_key: str = ""
    anthropic_base_url: str = "https://api.minimax.io/anthropic"
    anthropic_model: str = "MiniMax-M2.5"
    ai_report_language: str = "Italian"

    # Multi-Provider & Local LLM settings ('anthropic' | 'ollama' | 'openai' | 'openrouter')
    llm_provider: str = "anthropic"
    llm_api_key: str = ""
    llm_base_url: str = ""
    llm_model: str = ""
    llm_timeout_seconds: float = 90.0
    llm_max_tokens: int = 2500
    llm_reasoning_effort: str = ""
    llm_structured_output: bool = True
    openrouter_site_url: str = "https://github.com/alexraio/XSenseMonAI"
    openrouter_app_name: str = "PfsenseMon"

    # Post-filter GeoIP & ASN enrichment toggle
    enable_geoip: bool = True
    # Cloud LLM data anonymization toggle & privacy audit retention
    llm_anonymize_cloud_data: bool = True
    privacy_audit_retention_days: int = 90

    # Dynamic Device Identity & DHCP Lease Resolution settings
    dhcp_lease_ttl_hours: int = 168
    enable_ptr_fallback: bool = False

    # Endpoint Auditing Agent & Cross-Layer Correlation settings
    enable_endpoint_audit: bool = True
    endpoint_auth_fail_threshold: int = 3
    endpoint_correlation_window_seconds: int = 90
    known_endpoint_rules_path: Path | None = None

    # Router telemetry source ('pfsense' | 'fritzbox') & FRITZ!Box thresholds
    router_source: str = "pfsense"
    known_fritzbox_rules_path: Path | None = None
    fritzbox_auth_fail_threshold: int = 3
    fritzbox_wan_reconnect_threshold: int = 3

    # Telegram Bot settings
    telegram_enabled: bool = True
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    telegram_enable_raw_fallback: bool = True

    # Email (SMTP) notification settings
    email_enabled: bool = False
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_security: str = "starttls"
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_verify_tls: bool = True
    email_from: str = ""
    email_to: str = ""
    email_subject_prefix: str = ""
    email_min_severity: str = "WARNING"
    email_enable_raw_fallback: bool = True
    web_public_host: str = ""
    web_https_enabled: bool = True

    # Loki connection
    loki_url: str = "http://loki:3100"

    # Scheduling & Zero-Token filter thresholds
    analysis_interval_minutes: int = 15
    # Maximum look-back used to backfill windows missed while the host was suspended/offline
    max_catchup_minutes: int = 1440
    # Monitoring lifecycle mode ('auto' | 'onboarding' | 'steady')
    monitoring_mode: str = "auto"
    onboarding_duration_hours: int = 48
    wan_block_hit_threshold: int = 50
    wan_port_scan_threshold: int = 8
    outbound_suspicious_threshold: int = 1
    auth_event_threshold: int = 1
    alert_dedup_ttl_minutes: int = 120
    max_prompt_items_per_tier: int = 25

    # Whitelists & Known Flows
    whitelist_internal_ips: set[str] = field(default_factory=set)
    whitelist_external_ips: set[str] = field(default_factory=set)
    whitelist_outbound_ports: set[str] = field(
        default_factory=lambda: {
            "53",
            "80",
            "123",
            "443",
            "465",
            "587",
            "853",
            "993",
            "51820",
            "1194",
        }
    )
    whitelist_flows: set[str] = field(default_factory=set)
    known_flows_path: Path | None = None
    pfsense_wan_interfaces: set[str] = field(
        default_factory=lambda: _parse_csv_set(DEFAULT_WAN_INTERFACES)
    )
    pfsense_interface_context: str = ""
    pfsense_gateway_ips: set[str] = field(default_factory=set)

    # State persistence path for deduplication cache
    state_file_path: Path = Path("/app/state/dedup_cache.json")

    @property
    def scheduler_state_path(self) -> Path:
        """Location of the scheduler cursor file (stored next to the deduplication cache)."""
        return self.state_file_path.with_name("scheduler_state.json")

    @property
    def dhcp_leases_path(self) -> Path:
        """Location of the persisted DHCP lease & device identity table."""
        return self.state_file_path.with_name("dhcp_leases.json")

    @property
    def is_cloud_llm(self) -> bool:
        """Return True when the configured LLM endpoint points to a cloud service."""
        return is_cloud_llm_endpoint(self.llm_provider, self.llm_base_url)

    @property
    def should_anonymize_cloud_data(self) -> bool:
        """Return True when cloud data anonymization is enabled and the endpoint is cloud."""
        return self.llm_anonymize_cloud_data and self.is_cloud_llm

    def __post_init__(self) -> None:
        provider = (self.llm_provider or "anthropic").strip().lower()
        if provider not in SUPPORTED_LLM_PROVIDERS:
            raise ValueError(
                f"Unsupported LLM_PROVIDER '{provider}'. Must be one of: {sorted(SUPPORTED_LLM_PROVIDERS)}"
            )
        object.__setattr__(self, "llm_provider", provider)

        raw_mode = (self.monitoring_mode or "auto").strip().lower()
        if raw_mode in {"standard", "quiet", "production"}:
            raw_mode = "steady"
        if raw_mode not in SUPPORTED_MONITORING_MODES:
            raise ValueError(
                f"Unsupported MONITORING_MODE '{raw_mode}'. Must be one of: {sorted(SUPPORTED_MONITORING_MODES)}"
            )
        object.__setattr__(self, "monitoring_mode", raw_mode)

        source = (self.router_source or "pfsense").strip().lower()
        if source not in SUPPORTED_ROUTER_SOURCES:
            raise ValueError(
                f"Unsupported ROUTER_SOURCE '{source}'. Must be one of: {sorted(SUPPORTED_ROUTER_SOURCES)}"
            )
        object.__setattr__(self, "router_source", source)

        effort = (self.llm_reasoning_effort or "").strip().lower()
        if effort and effort not in SUPPORTED_REASONING_EFFORTS:
            raise ValueError(
                f"Unsupported LLM_REASONING_EFFORT '{effort}'. "
                f"Must be empty or one of: {sorted(SUPPORTED_REASONING_EFFORTS)}"
            )
        object.__setattr__(self, "llm_reasoning_effort", effort)

        smtp_security = (self.smtp_security or "starttls").strip().lower()
        if smtp_security not in SUPPORTED_SMTP_SECURITIES:
            raise ValueError(
                f"Unsupported SMTP_SECURITY '{smtp_security}'. Must be one of: {sorted(SUPPORTED_SMTP_SECURITIES)}"
            )
        object.__setattr__(self, "smtp_security", smtp_security)

        if self.smtp_port < 1 or self.smtp_port > 65535:
            raise ValueError(f"Unsupported SMTP_PORT '{self.smtp_port}'. Must be between 1 and 65535")

        email_min_severity = (self.email_min_severity or "WARNING").strip().upper()
        if email_min_severity not in SUPPORTED_EMAIL_MIN_SEVERITIES:
            raise ValueError(
                f"Unsupported EMAIL_MIN_SEVERITY '{email_min_severity}'. "
                f"Must be one of: {sorted(SUPPORTED_EMAIL_MIN_SEVERITIES)}"
            )
        object.__setattr__(self, "email_min_severity", email_min_severity)

        if provider == "anthropic":
            effective_key = (self.anthropic_api_key or self.llm_api_key).strip()
            base_url = normalize_anthropic_base_url(self.anthropic_base_url or self.llm_base_url)
            effective_model = (self.anthropic_model or self.llm_model).strip() or "MiniMax-M2.5"
        else:
            effective_key = (self.llm_api_key or self.anthropic_api_key).strip()
            base_url = normalize_openai_base_url(self.llm_base_url, provider=provider)
            default_models = {
                "ollama": "qwen2.5:14b",
                "openai": "gpt-4o-mini",
                "openrouter": "google/gemini-2.5-flash",
            }
            default_model = default_models.get(provider, "gpt-4o-mini")
            effective_model = (self.llm_model or default_model).strip()

        object.__setattr__(self, "llm_api_key", effective_key)
        object.__setattr__(self, "llm_base_url", base_url)
        object.__setattr__(self, "llm_model", effective_model)
        object.__setattr__(
            self,
            "pfsense_wan_interfaces",
            {item.strip().lower() for item in self.pfsense_wan_interfaces if item.strip()},
        )

    @classmethod
    def from_env(cls, env_path: str | Path | None = None) -> AppConfig:
        """Load configuration from .env file and OS environment variables."""
        if env_path:
            load_dotenv(dotenv_path=env_path)
        else:
            load_dotenv()

        default_ports = "53,80,123,443,465,587,853,993,51820,1194"
        telegram_enabled = os.getenv("TELEGRAM_ENABLED", "true").lower() in {
            "1",
            "true",
            "yes",
        }
        raw_fallback = os.getenv("TELEGRAM_ENABLE_RAW_FALLBACK", "true").lower() in {
            "1",
            "true",
            "yes",
        }
        email_enabled = os.getenv("EMAIL_ENABLED", "false").lower() in {
            "1",
            "true",
            "yes",
        }
        smtp_verify_tls = os.getenv("SMTP_VERIFY_TLS", "true").lower() in {
            "1",
            "true",
            "yes",
        }
        email_raw_fallback = os.getenv("EMAIL_ENABLE_RAW_FALLBACK", "true").lower() in {
            "1",
            "true",
            "yes",
        }
        web_https_enabled = os.getenv("WEB_HTTPS_ENABLED", "true").lower() in {
            "1",
            "true",
            "yes",
        }
        enable_geoip = os.getenv("ENABLE_GEOIP", "true").lower() in {
            "1",
            "true",
            "yes",
        }
        llm_anonymize_cloud_data = os.getenv("LLM_ANONYMIZE_CLOUD_DATA", "true").lower() in {
            "1",
            "true",
            "yes",
        }
        privacy_audit_retention_days = max(
            1, min(int(os.getenv("PRIVACY_AUDIT_RETENTION_DAYS", "90")), 3650)
        )
        enable_ptr_fallback = os.getenv("ENABLE_PTR_FALLBACK", "true").lower() in {
            "1",
            "true",
            "yes",
        }
        structured_output = os.getenv("LLM_STRUCTURED_OUTPUT", "true").lower() in {
            "1",
            "true",
            "yes",
        }
        enable_endpoint_audit = os.getenv("ENABLE_ENDPOINT_AUDIT", "true").lower() in {
            "1",
            "true",
            "yes",
        }

        provider = os.getenv("LLM_PROVIDER", "anthropic").strip().lower() or "anthropic"
        anthropic_key = os.getenv("ANTHROPIC_API_KEY", "").strip()
        anthropic_base = normalize_anthropic_base_url(
            os.getenv("ANTHROPIC_BASE_URL", "https://api.minimax.io/anthropic")
        )
        anthropic_model = os.getenv("ANTHROPIC_MODEL", "MiniMax-M2.5").strip()

        # Resolve provider-aware API key, base URL, and model with backward compatibility
        llm_api_key = (
            os.getenv("LLM_API_KEY")
            or os.getenv("OPENROUTER_API_KEY")
            or os.getenv("OPENAI_API_KEY")
            or anthropic_key
            or ""
        ).strip()

        raw_llm_base = os.getenv("LLM_BASE_URL", "").strip()
        if not raw_llm_base:
            if provider == "ollama":
                raw_llm_base = os.getenv("OLLAMA_BASE_URL", "").strip()
            elif provider == "openrouter":
                raw_llm_base = os.getenv("OPENROUTER_BASE_URL", "").strip()
            elif provider == "openai":
                raw_llm_base = os.getenv("OPENAI_BASE_URL", "").strip()
            else:
                raw_llm_base = anthropic_base

        raw_llm_model = os.getenv("LLM_MODEL", "").strip()
        if not raw_llm_model:
            if provider == "ollama":
                raw_llm_model = os.getenv("OLLAMA_MODEL", "").strip()
            elif provider == "openrouter":
                raw_llm_model = os.getenv("OPENROUTER_MODEL", "").strip()
            elif provider == "openai":
                raw_llm_model = os.getenv("OPENAI_MODEL", "").strip()
            else:
                raw_llm_model = anthropic_model

        return cls(
            anthropic_api_key=anthropic_key,
            anthropic_base_url=anthropic_base,
            anthropic_model=anthropic_model,
            ai_report_language=os.getenv("AI_REPORT_LANGUAGE", "Italian").strip(),
            llm_provider=provider,
            llm_api_key=llm_api_key,
            llm_base_url=raw_llm_base,
            llm_model=raw_llm_model,
            llm_timeout_seconds=max(5.0, float(os.getenv("LLM_TIMEOUT_SECONDS", "90.0"))),
            llm_max_tokens=max(256, int(os.getenv("LLM_MAX_TOKENS", "2500"))),
            llm_reasoning_effort=(
                os.getenv("LLM_REASONING_EFFORT") or os.getenv("LLM_EFFORT") or ""
            ).strip().lower(),
            llm_structured_output=structured_output,
            openrouter_site_url=os.getenv(
                "OPENROUTER_SITE_URL", "https://github.com/alexraio/XSenseMonAI"
            ).strip(),
            openrouter_app_name=os.getenv("OPENROUTER_APP_NAME", "PfsenseMon").strip(),
            enable_geoip=enable_geoip,
            llm_anonymize_cloud_data=llm_anonymize_cloud_data,
            privacy_audit_retention_days=privacy_audit_retention_days,
            dhcp_lease_ttl_hours=max(1, int(os.getenv("DHCP_LEASE_TTL_HOURS", "168"))),
            enable_ptr_fallback=enable_ptr_fallback,
            enable_endpoint_audit=enable_endpoint_audit,
            endpoint_auth_fail_threshold=max(
                1, int(os.getenv("ENDPOINT_AUTH_FAIL_THRESHOLD", "3"))
            ),
            endpoint_correlation_window_seconds=max(
                10, int(os.getenv("ENDPOINT_CORRELATION_WINDOW_SECONDS", "90"))
            ),
            known_endpoint_rules_path=Path(
                os.getenv("KNOWN_ENDPOINT_RULES_PATH", "config/known_endpoint_rules.json")
            ),
            router_source=os.getenv("ROUTER_SOURCE", "pfsense").strip().lower() or "pfsense",
            known_fritzbox_rules_path=Path(
                os.getenv("KNOWN_FRITZBOX_RULES_PATH", "config/known_fritzbox_rules.json")
            ),
            fritzbox_auth_fail_threshold=max(
                1, int(os.getenv("FRITZBOX_AUTH_FAIL_THRESHOLD", "3"))
            ),
            fritzbox_wan_reconnect_threshold=max(
                1, int(os.getenv("FRITZBOX_WAN_RECONNECT_THRESHOLD", "3"))
            ),
            telegram_enabled=telegram_enabled,
            telegram_bot_token=os.getenv("TELEGRAM_BOT_TOKEN", "").strip(),
            telegram_chat_id=os.getenv("TELEGRAM_CHAT_ID", "").strip(),
            telegram_enable_raw_fallback=raw_fallback,
            email_enabled=email_enabled,
            smtp_host=os.getenv("SMTP_HOST", "").strip(),
            smtp_port=int(os.getenv("SMTP_PORT", "587")),
            smtp_security=os.getenv("SMTP_SECURITY", "starttls").strip().lower() or "starttls",
            smtp_username=os.getenv("SMTP_USERNAME", "").strip(),
            smtp_password=os.getenv("SMTP_PASSWORD", "").strip(),
            smtp_verify_tls=smtp_verify_tls,
            email_from=os.getenv("EMAIL_FROM", "").strip(),
            email_to=os.getenv("EMAIL_TO", "").strip(),
            email_subject_prefix=os.getenv("EMAIL_SUBJECT_PREFIX", "").strip(),
            email_min_severity=os.getenv("EMAIL_MIN_SEVERITY", "WARNING").strip().upper()
            or "WARNING",
            email_enable_raw_fallback=email_raw_fallback,
            web_public_host=os.getenv("WEB_PUBLIC_HOST", "").strip(),
            web_https_enabled=web_https_enabled,
            loki_url=os.getenv(
                "LOKI_INTERNAL_URL", os.getenv("LOKI_URL", "http://localhost:3100")
            ).rstrip("/"),
            analysis_interval_minutes=max(1, int(os.getenv("ANALYSIS_INTERVAL_MINUTES", "15"))),
            max_catchup_minutes=max(0, int(os.getenv("MAX_CATCHUP_MINUTES", "1440"))),
            monitoring_mode=os.getenv("MONITORING_MODE", "auto").strip().lower() or "auto",
            onboarding_duration_hours=max(
                0, int(os.getenv("ONBOARDING_DURATION_HOURS", "48"))
            ),
            wan_block_hit_threshold=max(1, int(os.getenv("WAN_BLOCK_HIT_THRESHOLD", "50"))),
            wan_port_scan_threshold=max(1, int(os.getenv("WAN_PORT_SCAN_THRESHOLD", "8"))),
            outbound_suspicious_threshold=max(
                1, int(os.getenv("OUTBOUND_SUSPICIOUS_THRESHOLD", "1"))
            ),
            auth_event_threshold=max(1, int(os.getenv("AUTH_EVENT_THRESHOLD", "1"))),
            alert_dedup_ttl_minutes=max(0, int(os.getenv("ALERT_DEDUP_TTL_MINUTES", "120"))),
            max_prompt_items_per_tier=max(5, int(os.getenv("MAX_PROMPT_ITEMS_PER_TIER", "25"))),
            whitelist_internal_ips=_parse_csv_set(os.getenv("WHITELIST_INTERNAL_IPS")),
            whitelist_external_ips=_parse_csv_set(os.getenv("WHITELIST_EXTERNAL_IPS")),
            whitelist_outbound_ports=_parse_csv_set(
                os.getenv("WHITELIST_OUTBOUND_PORTS", default_ports)
            ),
            whitelist_flows=_parse_flow_set(os.getenv("WHITELIST_FLOWS")),
            known_flows_path=Path(
                os.getenv("KNOWN_FLOWS_PATH", "config/known_flows.json")
            ),
            pfsense_wan_interfaces=_parse_csv_set(
                os.getenv("PFSENSE_WAN_INTERFACES", "").strip() or DEFAULT_WAN_INTERFACES
            ),
            pfsense_interface_context=os.getenv("PFSENSE_INTERFACE_CONTEXT", "").strip(),
            pfsense_gateway_ips=_parse_csv_set(os.getenv("PFSENSE_GATEWAY_IPS")),
            state_file_path=Path(
                os.getenv("STATE_FILE_PATH", "/tmp/pfsensemon_dedup_cache.json")
            ),
        )

    @classmethod
    def from_runtime_settings(
        cls,
        settings: Mapping[str, Any],
        loki_url_override: str | None = None,
    ) -> AppConfig:
        """Build AppConfig from decrypted RuntimeStore settings dictionary."""
        default_ports = "53,80,123,443,465,587,853,993,51820,1194"
        provider = str(settings.get("llm_provider") or "anthropic").strip().lower() or "anthropic"
        anthropic_key = str(settings.get("anthropic_api_key") or "").strip()
        anthropic_base = normalize_anthropic_base_url(
            str(settings.get("anthropic_base_url") or "https://api.minimax.io/anthropic")
        )
        anthropic_model = str(settings.get("anthropic_model") or "MiniMax-M2.5").strip()

        raw_llm_key = str(settings.get("llm_api_key") or "").strip()
        effective_input_key = raw_llm_key or anthropic_key
        raw_llm_base = str(settings.get("llm_base_url") or "").strip() or (
            anthropic_base if provider == "anthropic" else ""
        )
        raw_llm_model = str(settings.get("llm_model") or "").strip() or (
            anthropic_model if provider == "anthropic" else ""
        )

        loki_url = (
            loki_url_override
            or os.getenv("LOKI_INTERNAL_URL")
            or os.getenv("LOKI_URL")
            or "http://loki:3100"
        ).rstrip("/")

        return cls(
            anthropic_api_key=anthropic_key,
            anthropic_base_url=anthropic_base,
            anthropic_model=anthropic_model,
            ai_report_language=str(settings.get("ai_report_language") or "Italian").strip(),
            llm_provider=provider,
            llm_api_key=effective_input_key,
            llm_base_url=raw_llm_base,
            llm_model=raw_llm_model,
            llm_timeout_seconds=max(5.0, float(settings.get("llm_timeout_seconds") or 90.0)),
            llm_max_tokens=max(256, int(settings.get("llm_max_tokens") or 2500)),
            llm_reasoning_effort=str(settings.get("llm_reasoning_effort") or "").strip().lower(),
            llm_structured_output=bool(settings.get("llm_structured_output", True)),
            openrouter_site_url=os.getenv(
                "OPENROUTER_SITE_URL", "https://github.com/alexraio/XSenseMonAI"
            ).strip(),
            openrouter_app_name=os.getenv("OPENROUTER_APP_NAME", "XSenseMon").strip(),
            enable_geoip=bool(settings.get("enable_geoip", True)),
            llm_anonymize_cloud_data=bool(settings.get("llm_anonymize_cloud_data", True)),
            privacy_audit_retention_days=max(
                1, min(int(settings.get("privacy_audit_retention_days") or 90), 3650)
            ),
            dhcp_lease_ttl_hours=max(1, int(settings.get("dhcp_lease_ttl_hours") or 168)),
            enable_ptr_fallback=bool(settings.get("enable_ptr_fallback", True)),
            enable_endpoint_audit=bool(settings.get("enable_endpoint_audit", True)),
            endpoint_auth_fail_threshold=max(
                1, int(settings.get("endpoint_auth_fail_threshold") or 3)
            ),
            endpoint_correlation_window_seconds=max(
                10, int(settings.get("endpoint_correlation_window_seconds") or 90)
            ),
            known_endpoint_rules_path=Path(
                os.getenv("KNOWN_ENDPOINT_RULES_PATH", "/app/config/known_endpoint_rules.json")
            ),
            router_source=str(settings.get("router_source") or "pfsense").strip().lower()
            or "pfsense",
            known_fritzbox_rules_path=Path(
                os.getenv("KNOWN_FRITZBOX_RULES_PATH", "/app/config/known_fritzbox_rules.json")
            ),
            fritzbox_auth_fail_threshold=max(
                1, int(settings.get("fritzbox_auth_fail_threshold") or 3)
            ),
            fritzbox_wan_reconnect_threshold=max(
                1, int(settings.get("fritzbox_wan_reconnect_threshold") or 3)
            ),
            telegram_enabled=bool(settings.get("telegram_enabled", False)),
            telegram_bot_token=str(settings.get("telegram_bot_token") or "").strip(),
            telegram_chat_id=str(settings.get("telegram_chat_id") or "").strip(),
            telegram_enable_raw_fallback=bool(settings.get("telegram_enable_raw_fallback", True)),
            email_enabled=bool(settings.get("email_enabled", False)),
            smtp_host=str(settings.get("smtp_host") or "").strip(),
            smtp_port=int(settings.get("smtp_port") or 587),
            smtp_security=str(settings.get("smtp_security") or "starttls").strip().lower()
            or "starttls",
            smtp_username=str(settings.get("smtp_username") or "").strip(),
            smtp_password=str(settings.get("smtp_password") or "").strip(),
            smtp_verify_tls=bool(settings.get("smtp_verify_tls", True)),
            email_from=str(settings.get("email_from") or "").strip(),
            email_to=str(settings.get("email_to") or "").strip(),
            email_subject_prefix=str(settings.get("email_subject_prefix") or "").strip(),
            email_min_severity=str(settings.get("email_min_severity") or "WARNING")
            .strip()
            .upper()
            or "WARNING",
            email_enable_raw_fallback=bool(settings.get("email_enable_raw_fallback", True)),
            web_public_host=str(settings.get("web_public_host") or "").strip(),
            web_https_enabled=bool(settings.get("web_https_enabled", True)),
            loki_url=loki_url,
            analysis_interval_minutes=max(
                1, int(settings.get("analysis_interval_minutes") or 15)
            ),
            max_catchup_minutes=max(0, int(settings.get("max_catchup_minutes") or 1440)),
            monitoring_mode=str(settings.get("monitoring_mode") or "auto").strip().lower()
            or "auto",
            onboarding_duration_hours=max(
                0, int(settings.get("onboarding_duration_hours") or 48)
            ),
            wan_block_hit_threshold=max(1, int(settings.get("wan_block_hit_threshold") or 50)),
            wan_port_scan_threshold=max(1, int(settings.get("wan_port_scan_threshold") or 8)),
            outbound_suspicious_threshold=max(
                1, int(settings.get("outbound_suspicious_threshold") or 1)
            ),
            auth_event_threshold=max(1, int(settings.get("auth_event_threshold") or 1)),
            alert_dedup_ttl_minutes=max(0, int(settings.get("alert_dedup_ttl_minutes") or 120)),
            max_prompt_items_per_tier=max(5, int(settings.get("max_prompt_items_per_tier") or 25)),
            whitelist_internal_ips=_parse_csv_set(
                str(settings.get("whitelist_internal_ips") or "")
            ),
            whitelist_external_ips=_parse_csv_set(
                str(settings.get("whitelist_external_ips") or "")
            ),
            whitelist_outbound_ports=_parse_csv_set(
                str(settings.get("whitelist_outbound_ports") or default_ports)
            ),
            whitelist_flows=_parse_flow_set(str(settings.get("whitelist_flows") or "")),
            known_flows_path=Path(os.getenv("KNOWN_FLOWS_PATH", "/app/config/known_flows.json")),
            pfsense_wan_interfaces=_parse_csv_set(
                str(settings.get("pfsense_wan_interfaces") or "").strip() or DEFAULT_WAN_INTERFACES
            ),
            pfsense_interface_context=str(settings.get("pfsense_interface_context") or "").strip(),
            pfsense_gateway_ips=_parse_csv_set(str(settings.get("pfsense_gateway_ips") or "")),
            state_file_path=Path(
                os.getenv("STATE_FILE_PATH", "/app/state/dedup_cache.json")
            ),
        )
