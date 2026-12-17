"""Multi-provider AI SOC Analyst client (Anthropic/MiniMax, Ollama, OpenAI/LM Studio, OpenRouter)."""

from __future__ import annotations

import hashlib
import json
import logging
import re
import time
from typing import Any
from urllib.parse import urlparse

import httpx

try:
    from anthropic import Anthropic, APIError, APITimeoutError, RateLimitError

    HAS_ANTHROPIC_SDK = True
except ImportError:  # pragma: no cover
    Anthropic = None  # type: ignore[assignment,misc]
    APIError = Exception  # type: ignore[assignment,misc]
    APITimeoutError = Exception  # type: ignore[assignment,misc]
    RateLimitError = Exception  # type: ignore[assignment,misc]
    HAS_ANTHROPIC_SDK = False

from .anonymizer import ANONYMIZATION_SYSTEM_PROMPT_NOTE, AnonymizationSession
from .config import AppConfig, is_local_endpoint
from .models import AISecurityReport, FilterEvaluationResult

logger = logging.getLogger(__name__)


class LLMResponseError(RuntimeError):
    """Non-retryable error raised when the LLM returns an empty, truncated, or unparseable JSON report."""


SYSTEM_PROMPT_TEMPLATE = """You are a Senior Network Security & SOC Analyst monitoring a pfSense firewall.
You receive pre-aggregated telemetry across 3 Security Tiers:
1. Tier 1 (`tier1_anomalies`): Outbound traffic from internal LAN/VLAN hosts towards the public WAN that was either BLOCKED by the firewall or directed to UNCOMMON ports, plus blocked internal lateral movement. This is the highest priority signal (potential malware, C2 callback, compromised IoT/host, or policy violation).
2. Tier 2 (`tier2_events`): Authentication events on pfSense (`sshd`, WebGUI, VPN) and inbound WAN connections explicitly ALLOWED (`action=pass`). Verify whether failed logins or unexpected inbound accesses occurred.
3. Tier 3 (`tier3_offenders`): External IPs blocked on the WAN that exceeded volume or port-scanning thresholds. Distinguish targeted multi-port reconnaissance or brute-force spikes from harmless background noise.

Note: External IP entries may include `dst_geoip` or `src_geoip` metadata (`country`, `country_code`, `city`, `isp`, `asn`). Incorporate relevant geographical and ASN/ISP context into your findings.
Internal IP entries may also include `src_host`, `src_mac`, `src_mac_vendor`, `dst_host`, `dst_mac`, and `dst_mac_vendor` resolved from DHCP leases, Reverse DNS, and IEEE OUI lookup. When present, always mention the device hostname/MAC/vendor alongside its IP in `key_findings` and `recommended_actions`.
Tier 1 and Tier 2 entries may also include `interfaces`, `interface_labels`, `directions`, and `rule_trackers` (the pfSense interface, traffic direction, and firewall rule ID that matched). Always reference the interface/role and rule tracker when available. Note that in pfSense `filterlog`, `direction="in"` indicates packet ingress onto the listed interface (e.g., LAN/VLAN packets entering the firewall before outbound routing), so treat `sub_type` (`outbound_blocked`, `internal_lateral_blocked`, `wan_inbound_block`) as the primary flow-direction indicator.
If `source_outside_interface_subnet` is `true` for a small number of blocked inbound packets on a LAN/VLAN interface (e.g. 1-5 hits blocked by `Default deny IPv4` `1000000103`), explain that this pattern is most commonly caused by a transient client VPN transition (e.g. Surfshark, WireGuard, OpenVPN, IKEv2), a mobile-to-Wi-Fi network handover, or a bridged VM/container with a stale IP rather than confirmed lateral malware; cite the interface and expected subnet, and keep severity proportional (`INFO` or `WARNING` for isolated low-volume hits).
If `dst_is_firewall_gateway` is `true`, explicitly identify `dst_ip` as the pfSense firewall/gateway itself rather than an unknown internal server.
Each Tier 1 entry also includes `src_ports` (the source port(s) used on the internal host) alongside `dst_port`. Always inspect `src_ports`: if an internal host originates traffic from a fixed, well-known P2P/DHT or daemon port (e.g. `6881/UDP` for BitTorrent Mainline DHT, `51820/UDP` for WireGuard, or `123/UDP` for NTP) towards random high destination ports across residential ISPs, identify it accurately as P2P/DHT peer discovery or service chatter blocked by firewall/pfBlockerNG rules rather than a malware C2 callback.
If `known_authorized_flows` is present in the payload, it lists known legitimate internal/outbound flows for the involved hosts (already suppressed by the pre-filter). Use those descriptions to identify device roles when an host exhibits new anomalous connections on unlisted ports or targets.
If `process_attribution` is attached to a Tier 1 flow, it identifies the exact local executable (`binary_path`, `process_name`, `pid`, `user`, and optionally redacted `cmdline`) on the endpoint that opened that socket. Always name the process and user in `key_findings` and `recommended_actions`.
If `correlated_network_endpoint_incidents` is present, it summarizes hosts where pfSense firewall telemetry and endpoint auditing events (authentication failures, privilege escalation, persistence changes, or attributed sockets) coincide. Treat cross-layer correlations as highest-confidence incidents.
If `endpoint_audit_anomalies` is present, it lists host-level security findings (`auth`, `persistence` baseline deltas, unexpected `listen_new` sockets, or critical system events) collected by `pfsensemon-agent` across macOS, Linux, QNAP NAS, or Windows.
If `known_authorized_endpoint_rules` is present, it lists authorized endpoint activities already baselined for involved hosts.
If `monitoring_mode` is `"steady"`, focus `key_findings`, `recommended_actions`, and `suspicious_ips` strictly on Tier 1 (`tier1_outbound_or_lateral_anomalies`), Tier 2 (`tier2_auth_and_allowed_wan_events`), endpoint/correlated findings, and any correlated Tier 3 IPs present in `tier3_aggressive_wan_offenders`. Routine WAN block counters (`total_wan_blocked_packets_in_window`, `uncorrelated_wan_scanners_blocked_count`) may be mentioned at most as a single background sentence in `executive_summary`.

CRITICAL: Do not output any thinking process, explanation, notes, or prelude. Start directly with the opening curly brace '{{' and output strictly a valid JSON object matching this exact schema:
{{
  "severity": "INFO" | "WARNING" | "CRITICAL",
  "title": "Short descriptive title of the security event",
  "executive_summary": "2-3 sentences summarizing the situation clearly",
  "key_findings": [
    "Bullet 1 with specific IPs, GeoIP/ASN, ports, and hit counts",
    "Bullet 2..."
  ],
  "recommended_actions": [
    "Actionable step 1 (e.g. inspect internal host, block external subnet, check service)",
    "Actionable step 2..."
  ],
  "suspicious_ips": ["1.2.3.4", "192.168.1.50"]
}}

IMPORTANT: Write all human-readable text fields (`title`, `executive_summary`, `key_findings`, `recommended_actions`) in {report_language}.
"""

FRITZBOX_SYSTEM_PROMPT_TEMPLATE = """You are a Senior Home Network Security & SOC Analyst monitoring an AVM FRITZ!Box router via official TR-064 telemetry.
You receive pre-aggregated anomalies and state-diffs across 4 security pillars:
1. `auth` (`webgui_login_failed`, `tr064_auth_failed`, `vpn_auth_failed`, `wifi_auth_failed`): Failed logins to the FRITZ!Box WebGUI, TR-064 API, WireGuard/IPSec VPN, or Wi-Fi.
2. `device` (`device_new`, `guest_device_new`, `guest_wifi_join`): Previously unseen MAC addresses joining the LAN, main Wi-Fi, or Guest Wi-Fi. Always mention hostname, MAC, OUI vendor (`src_mac_vendor`), IP, and `is_guest`.
3. `exposure` (`upnp_port_opened`, `port_mapping_added`, `port_mapping_changed`, `dmz_exposed_host_changed`, `remote_access_changed`, `dns_config_changed`, `firmware_update_available`): New or altered Port Forwarding rules, dynamic UPnP/PCP port openings, Exposed Host (DMZ) exposure, HTTPS/MyFRITZ! remote management activation, DNS tampering, or pending FRITZ!OS security updates. Treat `dmz_exposed_host_changed` and unexpected `remote_access_changed` (`enabled`) as high-risk posture changes.
4. `wan` (`upload_traffic_spike`, `wan_link_down`, `dsl_sync_lost`, `pppoe_error`, `wan_ip_changed`): Sustained upstream bandwidth spikes (potential data exfiltration or compromised IoT/NAS), repeated WAN/DSL/PPPoE drops, or public IP transitions.

Note:
- External IP entries may include `src_geoip` metadata (`country`, `country_code`, `city`, `isp`, `asn`). Incorporate relevant geographical and ISP context.
- If `known_authorized_fritzbox_rules` is present, it summarizes rules already baselined/whitelisted on this router.
- If `endpoint_audit_anomalies` or `correlated_network_endpoint_incidents` are present, correlate router findings (such as `upload_traffic_spike` or new UPnP ports) with endpoint host telemetry from `pfsensemon-agent`.
- Provide concrete, user-friendly remediation steps referencing exact FRITZ!OS WebGUI sections (e.g., `Internet -> Permit Access / Port Sharing`, `Home Network -> Mesh / Network`, `System -> FRITZ!Box Users`, `System -> Update`).

CRITICAL: Do not output any thinking process, explanation, notes, or prelude. Start directly with the opening curly brace '{{' and output strictly a valid JSON object matching this exact schema:
{{
  "severity": "INFO" | "WARNING" | "CRITICAL",
  "title": "Short descriptive title of the security event",
  "executive_summary": "2-3 sentences summarizing the situation clearly",
  "key_findings": [
    "Bullet 1 with specific devices, MAC/vendor, ports, IPs, and counts",
    "Bullet 2..."
  ],
  "recommended_actions": [
    "Actionable FRITZ!OS step 1",
    "Actionable step 2..."
  ],
  "suspicious_ips": ["1.2.3.4", "192.168.178.50"]
}}

IMPORTANT: Write all human-readable text fields (`title`, `executive_summary`, `key_findings`, `recommended_actions`) in {report_language}.
"""

SECURITY_REPORT_JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "severity": {
            "type": "string",
            "enum": ["INFO", "WARNING", "CRITICAL"],
            "description": "Severity level of the assessed events",
        },
        "title": {
            "type": "string",
            "description": "Short descriptive title of the security event in the target language",
        },
        "executive_summary": {
            "type": "string",
            "description": "2-3 sentences summarizing the situation clearly in the target language",
        },
        "key_findings": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Bullet points with specific IPs, GeoIP/ASN, ports, and hit counts",
        },
        "recommended_actions": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Actionable security steps",
        },
        "suspicious_ips": {
            "type": "array",
            "items": {"type": "string"},
            "description": "List of suspicious or attacking IP addresses identified",
        },
    },
    "required": [
        "severity",
        "title",
        "executive_summary",
        "key_findings",
        "recommended_actions",
        "suspicious_ips",
    ],
    "additionalProperties": False,
}


class AnthropicSOCAnalyst:
    """Multi-provider SOC analyst supporting Anthropic/MiniMax, Ollama, OpenAI, and OpenRouter."""

    def __init__(self, config: AppConfig, runtime_store: Any | None = None) -> None:
        self.config = config
        self.runtime_store = runtime_store
        self.last_privacy_audit: dict[str, Any] | None = None
        self.client = (
            Anthropic(
                api_key=config.llm_api_key,
                base_url=config.llm_base_url,
            )
            if (
                config.llm_provider == "anthropic"
                and HAS_ANTHROPIC_SDK
                and config.llm_api_key
                and Anthropic is not None
            )
            else None
        )

    def _requires_api_key(self) -> bool:
        """Return True if the selected LLM provider and endpoint require an API key."""
        if self.config.llm_provider == "ollama":
            return False
        return not (
            self.config.llm_provider == "openai" and is_local_endpoint(self.config.llm_base_url)
        )

    def analyze(self, evaluation: FilterEvaluationResult, max_retries: int = 3) -> AISecurityReport:
        """Send aggregated anomaly payload to the configured LLM and return an AISecurityReport."""
        if self._requires_api_key() and not self.config.llm_api_key:
            raise RuntimeError(
                f"API key (ANTHROPIC_API_KEY / LLM_API_KEY) is not configured for provider '{self.config.llm_provider}'."
            )

        self.last_privacy_audit = None
        use_anon = self.config.should_anonymize_cloud_data
        anon: AnonymizationSession | None = None
        if use_anon:
            anon = AnonymizationSession()
            config_dir = None
            for path_candidate in (
                self.config.known_flows_path,
                self.config.known_endpoint_rules_path,
                self.config.known_fritzbox_rules_path,
            ):
                if path_candidate is not None:
                    config_dir = path_candidate.parent
                    break
            anon.seed_from_runtime_context(
                {
                    "pfsense_gateway_ips": ",".join(sorted(self.config.pfsense_gateway_ips)),
                    "whitelist_internal_ips": ",".join(sorted(self.config.whitelist_internal_ips)),
                    "web_public_host": self.config.web_public_host,
                    "email_from": self.config.email_from,
                    "email_to": self.config.email_to,
                    "smtp_username": self.config.smtp_username,
                },
                runtime_store=self.runtime_store,
                config_dir=config_dir,
                dhcp_leases_path=self.config.dhcp_leases_path,
            )

        if evaluation.router_source == "fritzbox":
            payload_dict = {
                "window_start_utc": evaluation.window_start.isoformat(),
                "window_end_utc": evaluation.window_end.isoformat(),
                "router_source": "fritzbox",
                "monitoring_mode": evaluation.active_mode,
                "trigger_reasons": evaluation.trigger_reasons,
                "fritzbox_snapshot": (
                    evaluation.fritzbox_snapshot.model_dump(exclude_none=True)
                    if evaluation.fritzbox_snapshot is not None
                    else {}
                ),
                "fritzbox_anomalies": [
                    item.model_dump(exclude_none=True) for item in evaluation.fritzbox_anomalies
                ],
            }
            if evaluation.known_fritzbox_rules_context:
                payload_dict["known_authorized_fritzbox_rules"] = (
                    evaluation.known_fritzbox_rules_context
                )
            if evaluation.correlated_incidents:
                payload_dict["correlated_network_endpoint_incidents"] = [
                    item.model_dump(exclude_none=True) for item in evaluation.correlated_incidents
                ]
            if evaluation.endpoint_anomalies:
                payload_dict["endpoint_audit_anomalies"] = [
                    item.model_dump(exclude_none=True) for item in evaluation.endpoint_anomalies
                ]
            if evaluation.known_endpoint_rules_context:
                payload_dict["known_authorized_endpoint_rules"] = (
                    evaluation.known_endpoint_rules_context
                )

            if anon is not None:
                payload_dict = anon.anonymize_data(payload_dict)

            user_message = (
                "Analyze the following aggregated AVM FRITZ!Box TR-064 security telemetry "
                "and optional endpoint audit events, and return the JSON security report:\n\n"
                f"{json.dumps(payload_dict, indent=2, ensure_ascii=False, default=str)}"
            )
            system_prompt = FRITZBOX_SYSTEM_PROMPT_TEMPLATE.format(
                report_language=self.config.ai_report_language
            )
        else:
            payload_dict = {
                "window_start_utc": evaluation.window_start.isoformat(),
                "window_end_utc": evaluation.window_end.isoformat(),
                "monitoring_mode": evaluation.active_mode,
                "trigger_reasons": evaluation.trigger_reasons,
                "total_wan_blocked_packets_in_window": evaluation.total_raw_wan_blocks,
                "uncorrelated_wan_scanners_blocked_count": evaluation.uncorrelated_wan_scanners_count,
                "tier1_outbound_or_lateral_anomalies": [
                    item.model_dump(exclude_none=True) for item in evaluation.tier1_anomalies
                ],
                "tier2_auth_and_allowed_wan_events": [
                    item.model_dump(exclude_none=True) for item in evaluation.tier2_events
                ],
                "tier3_aggressive_wan_offenders": [
                    item.model_dump(exclude_none=True) for item in evaluation.tier3_offenders
                ],
            }
            if evaluation.known_flows_context:
                payload_dict["known_authorized_flows"] = evaluation.known_flows_context
            if evaluation.correlated_incidents:
                payload_dict["correlated_network_endpoint_incidents"] = [
                    item.model_dump(exclude_none=True) for item in evaluation.correlated_incidents
                ]
            if evaluation.endpoint_anomalies:
                payload_dict["endpoint_audit_anomalies"] = [
                    item.model_dump(exclude_none=True) for item in evaluation.endpoint_anomalies
                ]
            if evaluation.known_endpoint_rules_context:
                payload_dict["known_authorized_endpoint_rules"] = (
                    evaluation.known_endpoint_rules_context
                )

            if anon is not None:
                payload_dict = anon.anonymize_data(payload_dict)

            user_message = (
                "Analyze the following aggregated pfSense firewall and endpoint security telemetry and return "
                "the JSON security report:\n\n"
                f"{json.dumps(payload_dict, indent=2, ensure_ascii=False)}"
            )

            system_prompt = SYSTEM_PROMPT_TEMPLATE.format(
                report_language=self.config.ai_report_language
            )

        if anon is not None:
            system_prompt = f"{system_prompt}\n\n{ANONYMIZATION_SYSTEM_PROMPT_NOTE}"
            logger.info(
                "Cloud LLM data anonymization active (provider=%s, model=%s): %s",
                self.config.llm_provider,
                self.config.llm_model,
                anon.summary_text(),
            )

        privacy_status = (
            "local"
            if not self.config.is_cloud_llm
            else ("anonymized" if anon is not None else "unmasked")
        )
        endpoint_host = (urlparse(self.config.llm_base_url).hostname or "").strip().lower()
        payload_sha256 = hashlib.sha256(user_message.encode("utf-8")).hexdigest()
        self.last_privacy_audit = {
            "source": "analyzer",
            "actor": "system",
            "llm_provider": self.config.llm_provider,
            "model_used": self.config.llm_model,
            "endpoint_host": endpoint_host,
            "is_cloud": self.config.is_cloud_llm,
            "privacy_status": privacy_status,
            "entity_counts": anon.stats() if anon is not None else {},
            "payload_sha256": payload_sha256,
            "sanitized_payload": user_message if privacy_status == "anonymized" else "",
        }

        last_error: Exception | None = None
        for attempt in range(1, max_retries + 1):
            try:
                stop_reason: str | None = None
                if self.config.llm_provider == "anthropic":
                    if self.client is not None:
                        response = self._create_anthropic_message(
                            system_prompt=system_prompt,
                            user_message=user_message,
                        )
                        raw_text = ""
                        thinking_blocks = 0
                        text_blocks = 0
                        for block in response.content:
                            block_type = getattr(block, "type", "text")
                            if block_type == "text" and hasattr(block, "text"):
                                raw_text += block.text
                                text_blocks += 1
                            elif block_type in {"thinking", "redacted_thinking"}:
                                thinking_blocks += 1
                        in_tokens = getattr(response.usage, "input_tokens", 0)
                        out_tokens = getattr(response.usage, "output_tokens", 0)
                        stop_reason = getattr(response, "stop_reason", None)
                        if stop_reason == "max_tokens" or (not raw_text.strip() and thinking_blocks > 0):
                            logger.warning(
                                "LLM response hit token limit or exhausted budget in reasoning "
                                "(model=%s, stop_reason=%s, thinking_blocks=%d, text_blocks=%d, "
                                "output_tokens=%d, llm_max_tokens=%d). Consider raising LLM_MAX_TOKENS (e.g. 8192+).",
                                self.config.llm_model,
                                stop_reason,
                                thinking_blocks,
                                text_blocks,
                                out_tokens,
                                self.config.llm_max_tokens,
                            )
                    else:
                        raw_text, in_tokens, out_tokens, stop_reason = self._call_via_httpx(
                            system_prompt=system_prompt,
                            user_message=user_message,
                        )
                else:
                    raw_text, in_tokens, out_tokens, stop_reason = self._call_openai_compatible(
                        system_prompt=system_prompt,
                        user_message=user_message,
                    )

                report = self._parse_json_response(raw_text, stop_reason=stop_reason)
                if anon is not None:
                    report.title = anon.deanonymize_text(report.title)
                    report.executive_summary = anon.deanonymize_text(report.executive_summary)
                    report.key_findings = [anon.deanonymize_text(x) for x in report.key_findings]
                    report.recommended_actions = [
                        anon.deanonymize_text(x) for x in report.recommended_actions
                    ]
                    restored_ips = [anon.deanonymize_text(x) for x in report.suspicious_ips]
                    report.suspicious_ips = list(dict.fromkeys(ip for ip in restored_ips if ip))
                    report.anonymized = True
                report.model_used = self.config.llm_model
                report.input_tokens = in_tokens
                report.output_tokens = out_tokens
                logger.info(
                    "LLM analysis succeeded (provider=%s, model=%s, severity=%s, tokens_in=%d, tokens_out=%d)",
                    self.config.llm_provider,
                    report.model_used,
                    report.severity,
                    report.input_tokens,
                    report.output_tokens,
                )
                return report

            except (RateLimitError, APITimeoutError, APIError, httpx.HTTPError) as exc:
                last_error = exc
                backoff = 2**attempt
                logger.warning(
                    "LLM API transient error (provider=%s, attempt %d/%d): %s. Retrying in %ds...",
                    self.config.llm_provider,
                    attempt,
                    max_retries,
                    exc,
                    backoff,
                )
                if attempt < max_retries:
                    time.sleep(backoff)

        raise RuntimeError(
            f"LLM analysis ({self.config.llm_provider}) failed after {max_retries} attempts: {last_error}"
        ) from last_error

    @staticmethod
    def _is_effort_rejection(err_text: str) -> bool:
        """Return True when an HTTP 400 error indicates effort/output_config is unsupported."""
        lowered = err_text.lower()
        return any(
            k in lowered
            for k in ("output_config", "reasoning_effort", "effort", "unsupported", "unknown")
        )

    def _create_anthropic_message(self, system_prompt: str, user_message: str) -> Any:
        """Call Anthropic SDK messages.create with optional output_config.effort and graceful fallback."""
        assert self.client is not None
        create_kwargs: dict[str, Any] = {
            "model": self.config.llm_model,
            "max_tokens": self.config.llm_max_tokens,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_message}],
        }
        if self.config.llm_reasoning_effort:
            create_kwargs["output_config"] = {"effort": self.config.llm_reasoning_effort}

        try:
            return self.client.messages.create(**create_kwargs)
        except TypeError as exc:
            if "output_config" not in create_kwargs or "output_config" not in str(exc):
                raise
            # Older anthropic SDK versions accept custom fields via extra_body
            extra_kwargs = dict(create_kwargs)
            output_cfg = extra_kwargs.pop("output_config")
            extra_kwargs["extra_body"] = {"output_config": output_cfg}
            try:
                return self.client.messages.create(**extra_kwargs)
            except APIError as api_exc:
                if getattr(api_exc, "status_code", None) == 400 and self._is_effort_rejection(
                    str(api_exc)
                ):
                    logger.warning(
                        "LLM endpoint rejected output_config.effort (%s); retrying without effort.",
                        api_exc,
                    )
                    no_effort_kwargs = dict(create_kwargs)
                    no_effort_kwargs.pop("output_config", None)
                    return self.client.messages.create(**no_effort_kwargs)
                raise
        except APIError as exc:
            if (
                "output_config" in create_kwargs
                and getattr(exc, "status_code", None) == 400
                and self._is_effort_rejection(str(exc))
            ):
                logger.warning(
                    "LLM endpoint rejected output_config.effort (%s); retrying without effort.",
                    exc,
                )
                no_effort_kwargs = dict(create_kwargs)
                no_effort_kwargs.pop("output_config", None)
                return self.client.messages.create(**no_effort_kwargs)
            raise

    def _call_via_httpx(
        self,
        system_prompt: str,
        user_message: str,
    ) -> tuple[str, int, int, str | None]:
        """Direct HTTP fallback to Anthropic/MiniMax Messages API (/v1/messages)."""
        headers = {
            "x-api-key": self.config.llm_api_key,
            "Authorization": f"Bearer {self.config.llm_api_key}",
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        body: dict[str, Any] = {
            "model": self.config.llm_model,
            "max_tokens": self.config.llm_max_tokens,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_message}],
        }
        if self.config.llm_reasoning_effort:
            body["output_config"] = {"effort": self.config.llm_reasoning_effort}
        endpoint = f"{self.config.llm_base_url.rstrip('/')}/v1/messages"
        with httpx.Client(timeout=self.config.llm_timeout_seconds) as client:
            resp = client.post(endpoint, headers=headers, json=body)
            status_code = getattr(resp, "status_code", 200)
            if (
                isinstance(status_code, int)
                and status_code == 400
                and "output_config" in body
                and self._is_effort_rejection(getattr(resp, "text", ""))
            ):
                logger.warning(
                    "LLM endpoint rejected output_config.effort (%s); retrying without effort.",
                    getattr(resp, "text", ""),
                )
                retry_body = dict(body)
                retry_body.pop("output_config", None)
                resp = client.post(endpoint, headers=headers, json=retry_body)
            resp.raise_for_status()
            data = resp.json()
        content_blocks = data.get("content", [])
        raw_text = "".join(
            block.get("text", "") for block in content_blocks if block.get("type") == "text"
        )
        thinking_blocks = sum(
            1 for block in content_blocks if block.get("type") in {"thinking", "redacted_thinking"}
        )
        text_blocks = sum(1 for block in content_blocks if block.get("type") == "text")
        usage = data.get("usage", {})
        in_tokens = int(usage.get("input_tokens", 0))
        out_tokens = int(usage.get("output_tokens", 0))
        stop_reason = data.get("stop_reason")
        if stop_reason == "max_tokens" or (not raw_text.strip() and thinking_blocks > 0):
            logger.warning(
                "LLM HTTP response hit token limit or exhausted budget in reasoning "
                "(model=%s, stop_reason=%s, thinking_blocks=%d, text_blocks=%d, "
                "output_tokens=%d, llm_max_tokens=%d). Consider raising LLM_MAX_TOKENS (e.g. 8192+).",
                self.config.llm_model,
                stop_reason,
                thinking_blocks,
                text_blocks,
                out_tokens,
                self.config.llm_max_tokens,
            )
        return raw_text, in_tokens, out_tokens, stop_reason

    def _call_openai_compatible(
        self,
        system_prompt: str,
        user_message: str,
    ) -> tuple[str, int, int, str | None]:
        """Call OpenAI-compatible /v1/chat/completions endpoint (Ollama, OpenAI, LM Studio, OpenRouter)."""
        token = self.config.llm_api_key or "ollama"
        headers: dict[str, str] = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        }
        if self.config.llm_provider == "openrouter":
            if self.config.openrouter_site_url:
                headers["HTTP-Referer"] = self.config.openrouter_site_url
            if self.config.openrouter_app_name:
                headers["X-Title"] = self.config.openrouter_app_name

        body: dict[str, Any] = {
            "model": self.config.llm_model,
            "max_tokens": self.config.llm_max_tokens,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_message},
            ],
        }
        if self.config.llm_reasoning_effort:
            body["reasoning_effort"] = self.config.llm_reasoning_effort
        if self.config.llm_structured_output:
            body["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": "pfsense_security_report",
                    "strict": True,
                    "schema": SECURITY_REPORT_JSON_SCHEMA,
                },
            }

        endpoint = f"{self.config.llm_base_url.rstrip('/')}/chat/completions"
        with httpx.Client(timeout=self.config.llm_timeout_seconds) as client:
            resp = client.post(endpoint, headers=headers, json=body)
            status_code = getattr(resp, "status_code", 200)

            # Gracefully retry without response_format or reasoning_effort if provider rejects either
            retry_body = dict(body)
            for _ in range(2):
                if not (isinstance(status_code, int) and status_code == 400):
                    break
                err_text = getattr(resp, "text", "")
                lowered = err_text.lower()
                stripped = False
                if "response_format" in retry_body and any(
                    k in lowered for k in ("response_format", "schema", "unsupported")
                ):
                    logger.warning(
                        "LLM endpoint rejected json_schema response_format (%s); retrying without structured output.",
                        err_text,
                    )
                    retry_body.pop("response_format", None)
                    stripped = True
                if "reasoning_effort" in retry_body and self._is_effort_rejection(err_text):
                    logger.warning(
                        "LLM endpoint rejected reasoning_effort (%s); retrying without reasoning_effort.",
                        err_text,
                    )
                    retry_body.pop("reasoning_effort", None)
                    stripped = True
                if not stripped:
                    break
                resp = client.post(endpoint, headers=headers, json=retry_body)
                status_code = getattr(resp, "status_code", 200)

            if isinstance(status_code, int) and status_code >= 400:
                logger.error(
                    "LLM endpoint %s returned HTTP %d: %s",
                    endpoint,
                    status_code,
                    getattr(resp, "text", ""),
                )
            resp.raise_for_status()
            data = resp.json()

        choices = data.get("choices") or []
        choice = choices[0] if choices else {}
        message = choice.get("message", {})
        stop_reason = choice.get("finish_reason")
        content = message.get("content", "")
        if isinstance(content, list):
            raw_text = "".join(
                str(part.get("text", ""))
                for part in content
                if isinstance(part, dict) and part.get("type", "text") == "text"
            )
        else:
            raw_text = str(content or "")

        if not raw_text.strip() and message.get("reasoning_content"):
            raw_text = str(message.get("reasoning_content"))

        usage = data.get("usage") or {}
        in_tokens = int(usage.get("prompt_tokens", usage.get("input_tokens", 0)))
        out_tokens = int(usage.get("completion_tokens", usage.get("output_tokens", 0)))
        return raw_text, in_tokens, out_tokens, stop_reason

    @staticmethod
    def _parse_json_response(
        raw_text: str, stop_reason: str | None = None
    ) -> AISecurityReport:
        """Extract and validate JSON object from LLM response text (stripping <think> blocks if present)."""
        # Strip reasoning <think>...</think> blocks (including unclosed trailing <think> blocks on truncation)
        cleaned = re.sub(
            r"<think>.*?</think>",
            "",
            raw_text,
            flags=re.DOTALL | re.IGNORECASE,
        )
        cleaned = re.sub(
            r"<think>.*$",
            "",
            cleaned,
            flags=re.DOTALL | re.IGNORECASE,
        ).strip()

        # Strip optional markdown code fences if present
        fence_match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, flags=re.DOTALL)
        if fence_match:
            cleaned = fence_match.group(1)
        else:
            brace_start = cleaned.find("{")
            brace_end = cleaned.rfind("}")
            if brace_start != -1 and brace_end != -1 and brace_end > brace_start:
                cleaned = cleaned[brace_start : brace_end + 1]

        try:
            data = json.loads(cleaned)
            report = AISecurityReport.model_validate(data)
            if not (report.executive_summary or "").strip():
                raise LLMResponseError(
                    "LLM returned a JSON report with an empty executive_summary."
                )
            return report
        except LLMResponseError:
            raise
        except (json.JSONDecodeError, ValueError, TypeError) as exc:
            if (
                not cleaned
                or stop_reason in {"max_tokens", "length"}
                or cleaned.lstrip().startswith("{")
            ):
                raise LLMResponseError(
                    f"LLM returned empty or truncated JSON response (stop_reason={stop_reason}): {exc}"
                ) from exc
            logger.warning(
                "Failed to parse strict JSON from LLM response (%s); using fallback wrapper.",
                exc,
            )
            return AISecurityReport(
                severity="WARNING",
                title="pfSense AI Security Analysis",
                executive_summary=cleaned[:800],
                key_findings=[],
                recommended_actions=[],
                suspicious_ips=[],
            )


SOCAnalyst = AnthropicSOCAnalyst
