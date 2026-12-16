"""Data models for normalized pfSense log events, aggregated summaries, and AI reports."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

SecurityTier = Literal[
    "tier_0_dhcp_identity",
    "tier_1_outbound_suspicious",
    "tier_2_access_and_auth",
    "tier_3_wan_blocked",
]

SeverityLevel = Literal["INFO", "WARNING", "CRITICAL"]
ActiveMonitoringMode = Literal["onboarding", "steady"]
RouterSource = Literal["pfsense", "fritzbox"]
EndpointCategory = Literal["auth", "persistence", "network_socket", "heartbeat", "system"]
EndpointSeverityHint = Literal["info", "low", "medium", "high", "critical"]


class NormalizedLogEvent(BaseModel):
    """Represents a single structured log entry retrieved from Grafana Loki."""

    timestamp: datetime
    security_tier: str
    sub_type: str = "unknown"
    src_ip: str = "unknown"
    dst_ip: str = "unknown"
    src_port: str = "0"
    dst_port: str = "0"
    proto: str = "unknown"
    action: str = "unknown"
    direction: str = "unknown"
    interface: str = "unknown"
    hit_count: int = 1
    tcp_flags: str = ""
    rule_tracker: str = ""
    firewall_host: str = ""
    raw_log: str = ""
    src_mac: str = ""
    src_host: str = ""
    dst_mac: str = ""
    dst_host: str = ""


class NormalizedEndpointEvent(BaseModel):
    """Represents a single structured endpoint audit event retrieved from Grafana Loki."""

    timestamp: datetime
    schema_version: str = "1.0"
    event_id: str = ""
    host: str
    host_os: str = "unknown"
    host_ips: list[str] = Field(default_factory=list)
    host_macs: list[str] = Field(default_factory=list)
    category: str = "system"
    sub_type: str = "unknown"
    severity_hint: str = "info"
    action: str = "unknown"
    user: str = ""
    process_name: str = ""
    binary_path: str = ""
    pid: int = 0
    ppid: int = 0
    cmdline: str = ""
    src_ip: str = ""
    src_port: str = "0"
    dst_ip: str = ""
    dst_port: str = "0"
    proto: str = ""
    persistence_kind: str = ""
    persistence_path: str = ""
    persistence_change: str = ""
    privacy_profile: str = "balanced"
    raw_log: str = ""
    hit_count: int = 1


class ProcessAttribution(BaseModel):
    """Endpoint process context deterministically linked to a pfSense network flow."""

    host: str
    host_os: str = "unknown"
    process_name: str = ""
    binary_path: str = ""
    pid: int = 0
    user: str = ""
    cmdline: str = ""
    privacy_profile: str = "balanced"
    observed_at: str = ""


class GeoIPInfo(BaseModel):
    """Geographical and ASN attribution metadata for an IP address."""

    country: str = "Unknown"
    country_code: str = ""
    city: str = ""
    isp: str = ""
    asn: str = ""

    def short_label(self) -> str:
        """Return a compact human-readable label (e.g., 'DE · Hetzner · AS24940')."""
        if self.country_code == "LAN":
            return "LAN"
        parts: list[str] = []
        if self.country_code:
            parts.append(self.country_code)
        elif self.country and self.country != "Unknown":
            parts.append(self.country)
        if self.isp:
            parts.append(self.isp)
        if self.asn:
            asn_token = self.asn.split()[0] if self.asn else ""
            if asn_token and asn_token not in self.isp:
                parts.append(asn_token)
        return " · ".join(parts)


class OutboundAnomalySummary(BaseModel):
    """Aggregated Tier 1 suspicious outbound or lateral traffic per internal source IP."""

    src_ip: str
    dst_ip: str
    dst_port: str
    proto: str
    action: str
    sub_type: str
    total_hits: int
    src_ports: list[str] = Field(default_factory=list)
    sample_tcp_flags: str = ""
    interfaces: list[str] = Field(default_factory=list)
    interface_labels: list[str] = Field(default_factory=list)
    directions: list[str] = Field(default_factory=list)
    rule_trackers: list[str] = Field(default_factory=list)
    dst_geoip: GeoIPInfo | None = None
    src_mac: str = ""
    src_host: str = ""
    src_mac_vendor: str = ""
    dst_mac: str = ""
    dst_host: str = ""
    dst_mac_vendor: str = ""
    source_outside_interface_subnet: bool = False
    dst_is_firewall_gateway: bool = False
    process_attribution: ProcessAttribution | None = None


class EndpointAnomalySummary(BaseModel):
    """Aggregated endpoint security anomaly promoted by the Zero-Token pre-filter."""

    host: str
    host_os: str = "unknown"
    host_ips: list[str] = Field(default_factory=list)
    category: str
    sub_type: str
    severity_hint: str = "medium"
    action: str = "unknown"
    total_hits: int = 1
    user: str = ""
    process_name: str = ""
    binary_path: str = ""
    pid: int = 0
    cmdline: str = ""
    src_ip: str = ""
    dst_ip: str = ""
    dst_port: str = "0"
    proto: str = ""
    persistence_kind: str = ""
    persistence_path: str = ""
    persistence_change: str = ""
    sample_raw_logs: list[str] = Field(default_factory=list)


class CorrelatedIncidentBundle(BaseModel):
    """Cross-layer security incident combining pfSense firewall events with endpoint telemetry."""

    host: str
    host_os: str = "unknown"
    host_ips: list[str] = Field(default_factory=list)
    summary: str
    firewall_findings: list[str] = Field(default_factory=list)
    endpoint_findings: list[str] = Field(default_factory=list)
    process_attributions: list[ProcessAttribution] = Field(default_factory=list)


class AuthOrAccessSummary(BaseModel):
    """Aggregated Tier 2 authentication daemon events or allowed inbound WAN traffic."""

    src_ip: str
    sub_type: str
    action: str
    dst_port: str
    proto: str
    total_hits: int
    interfaces: list[str] = Field(default_factory=list)
    sample_raw_logs: list[str] = Field(default_factory=list)
    src_geoip: GeoIPInfo | None = None
    src_mac: str = ""
    src_host: str = ""
    src_mac_vendor: str = ""


class WanOffenderSummary(BaseModel):
    """Aggregated Tier 3 inbound WAN blocked traffic per external attacker IP."""

    src_ip: str
    total_blocked_hits: int
    distinct_ports_count: int
    targeted_ports: list[str] = Field(default_factory=list)
    protocols: list[str] = Field(default_factory=list)
    is_port_scanner: bool = False
    is_high_volume: bool = False
    src_geoip: GeoIPInfo | None = None


class NormalizedFritzBoxEvent(BaseModel):
    """Represents a single normalized FRITZ!Box TR-064 event retrieved from Grafana Loki."""

    timestamp: datetime
    schema_version: str = "1.0"
    event_id: str = ""
    router_name: str = "fritzbox"
    router_model: str = "AVM FRITZ!Box"
    firmware_version: str = ""
    category: str = "system"
    sub_type: str = "unknown"
    severity_hint: str = "info"
    action: str = "unknown"
    src_ip: str = ""
    dst_ip: str = ""
    src_mac: str = ""
    src_host: str = ""
    interface_type: str = ""
    is_guest: bool = False
    port: int = 0
    internal_port: int = 0
    proto: str = ""
    mapping_description: str = ""
    user: str = ""
    public_ip: str = ""
    upload_mbps: float = 0.0
    download_mbps: float = 0.0
    wan_status: str = ""
    raw_log: str = ""
    hit_count: int = 1


class FritzBoxAnomalySummary(BaseModel):
    """Aggregated FRITZ!Box security anomaly promoted by the Zero-Token filter."""

    router_name: str = "fritzbox"
    router_model: str = "AVM FRITZ!Box"
    firmware_version: str = ""
    category: str
    sub_type: str
    severity_hint: str = "medium"
    action: str = "unknown"
    total_hits: int = 1
    src_ip: str = ""
    dst_ip: str = ""
    src_mac: str = ""
    src_host: str = ""
    src_mac_vendor: str = ""
    interface_type: str = ""
    is_guest: bool = False
    port: int = 0
    internal_port: int = 0
    proto: str = ""
    mapping_description: str = ""
    user: str = ""
    public_ip: str = ""
    upload_mbps: float = 0.0
    download_mbps: float = 0.0
    wan_status: str = ""
    src_geoip: GeoIPInfo | None = None
    sample_raw_logs: list[str] = Field(default_factory=list)
    first_seen: datetime | None = None
    last_seen: datetime | None = None


class FritzBoxTelemetrySnapshot(BaseModel):
    """Compact contextual telemetry summary for a FRITZ!Box evaluation window."""

    router_name: str = "fritzbox"
    router_model: str = "AVM FRITZ!Box"
    firmware_version: str = ""
    latest_public_ip: str = ""
    latest_wan_status: str = ""
    active_devices_observed: int = 0
    peak_upload_mbps: float = 0.0
    peak_download_mbps: float = 0.0
    baseline_or_info_events: int = 0


class FilterEvaluationResult(BaseModel):
    """Output of the Zero-Token Pre-Filter evaluation for a time window."""

    window_start: datetime
    window_end: datetime
    router_source: RouterSource = "pfsense"
    active_mode: ActiveMonitoringMode = "onboarding"
    should_invoke_ai: bool = False
    trigger_reasons: list[str] = Field(default_factory=list)
    tier1_anomalies: list[OutboundAnomalySummary] = Field(default_factory=list)
    tier2_events: list[AuthOrAccessSummary] = Field(default_factory=list)
    tier3_offenders: list[WanOffenderSummary] = Field(default_factory=list)
    total_raw_wan_blocks: int = 0
    uncorrelated_wan_scanners_count: int = 0
    suppressed_by_dedup_count: int = 0
    suppressed_by_known_flows_count: int = 0
    known_flows_context: list[dict[str, Any]] = Field(default_factory=list)
    ip_geoip_map: dict[str, GeoIPInfo] = Field(default_factory=dict)
    endpoint_anomalies: list[EndpointAnomalySummary] = Field(default_factory=list)
    correlated_incidents: list[CorrelatedIncidentBundle] = Field(default_factory=list)
    suppressed_endpoint_rules_count: int = 0
    known_endpoint_rules_context: list[dict[str, Any]] = Field(default_factory=list)
    fritzbox_anomalies: list[FritzBoxAnomalySummary] = Field(default_factory=list)
    fritzbox_snapshot: FritzBoxTelemetrySnapshot | None = None
    suppressed_fritzbox_rules_count: int = 0
    known_fritzbox_rules_context: list[dict[str, Any]] = Field(default_factory=list)


class AISecurityReport(BaseModel):
    """Structured security assessment returned by Claude (Anthropic API)."""

    severity: SeverityLevel = "INFO"
    title: str
    executive_summary: str
    key_findings: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    suspicious_ips: list[str] = Field(default_factory=list)
    model_used: str = ""
    input_tokens: int = 0
    output_tokens: int = 0
    anonymized: bool = False
