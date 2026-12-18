"""Chat tool context, schema definitions, DI protocols, and payload size guardrails."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from runtime_store import RuntimeStore

MAX_TOOL_OUTPUT_CHARS = 12_000


class FetchAgentsFn(Protocol):
    """Callable contract matching `fetch_endpoint_agents`."""

    def __call__(self, loki_url: str, *, hours: int = 168) -> dict[str, Any]: ...


class FetchDevicesFn(Protocol):
    """Callable contract matching `fetch_discovered_devices`."""

    def __call__(
        self,
        loki_url: str,
        analyzer_state_dir: Path,
        *,
        hours: int = 168,
        enable_ptr_fallback: bool = True,
        interface_context: str = "",
        store: RuntimeStore | None = None,
    ) -> dict[str, Any]: ...


@dataclass(slots=True)
class ChatToolContext:
    """Execution context passed to read-only SOC tools."""

    store: RuntimeStore
    loki_url: str
    config_dir: Path
    analyzer_state_dir: Path
    raw_settings: dict[str, Any]


@dataclass(frozen=True, slots=True)
class ToolDefinition:
    """Canonical schema definition for a read-only chat tool."""

    name: str
    description: str
    parameters: dict[str, Any]
    router_scope: str = "all"  # "all" | "pfsense" | "fritzbox"

    def to_spec_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "parameters": self.parameters,
        }


ALL_TOOL_DEFINITIONS: tuple[ToolDefinition, ...] = (
    ToolDefinition(
        name="get_pfsense_summary",
        router_scope="pfsense",
        description=(
            "Get an aggregated per-tier security summary for pfSense across Tier 1 "
            "(suspicious outbound/lateral), Tier 2 (auth & allowed WAN), Tier 3 "
            "(paginated top blocked WAN offenders with GeoIP/ASN), and recent AI reports."
        ),
        parameters={
            "type": "object",
            "properties": {
                "hours": {
                    "type": "integer",
                    "description": "Lookback window in hours (1 to 336). Default 24.",
                    "default": 24,
                },
                "max_tier3_pages": {
                    "type": "integer",
                    "description": "Max backward pagination pages for Tier 3 WAN blocks (1 to 10). Default 10.",
                    "default": 10,
                },
                "include_geoip": {
                    "type": "boolean",
                    "description": "Enrich public IPs with GeoIP/ASN metadata. Default true.",
                    "default": True,
                },
            },
        },
    ),
    ToolDefinition(
        name="inspect_ip",
        router_scope="pfsense",
        description=(
            "Deep-dive investigation of a specific IPv4/IPv6 address across pfSense logs: "
            "hit counts, targeted/source ports, interface labels, pfSense rule trackers, "
            "out-of-subnet or gateway flags, DHCP history, MAC vendor, GeoIP/ASN, and timeline."
        ),
        parameters={
            "type": "object",
            "properties": {
                "ip": {
                    "type": "string",
                    "description": "Valid IPv4 or IPv6 address to investigate.",
                },
                "hours": {
                    "type": "integer",
                    "description": "Lookback window in hours (1 to 336). Default 168 (7 days).",
                    "default": 168,
                },
                "include_geoip": {
                    "type": "boolean",
                    "description": "Enrich public IP with GeoIP/ASN metadata. Default true.",
                    "default": True,
                },
            },
            "required": ["ip"],
        },
    ),
    ToolDefinition(
        name="get_outbound_anomalies",
        router_scope="pfsense",
        description=(
            "List and group Tier 1 suspicious outbound and internal lateral movement flows "
            "with DHCP/PTR identity, MAC OUI vendor, source ports, rule trackers, and topology hints."
        ),
        parameters={
            "type": "object",
            "properties": {
                "hours": {
                    "type": "integer",
                    "description": "Lookback window in hours (1 to 336). Default 24.",
                    "default": 24,
                },
            },
        },
    ),
    ToolDefinition(
        name="get_fritzbox_summary",
        router_scope="fritzbox",
        description=(
            "Get a structured AVM FRITZ!Box TR-064 security summary covering auth anomalies, "
            "new/guest devices, port-forwarding/UPnP/DMZ exposure changes, WAN spikes, and AI reports."
        ),
        parameters={
            "type": "object",
            "properties": {
                "hours": {
                    "type": "integer",
                    "description": "Lookback window in hours (1 to 336). Default 24.",
                    "default": 24,
                },
                "include_geoip": {
                    "type": "boolean",
                    "description": "Enrich public IPs with GeoIP/ASN metadata. Default true.",
                    "default": True,
                },
            },
        },
    ),
    ToolDefinition(
        name="get_fritzbox_devices",
        router_scope="fritzbox",
        description="List observed LAN, Wi-Fi, and Guest devices seen on the AVM FRITZ!Box with OUI vendors.",
        parameters={
            "type": "object",
            "properties": {
                "hours": {
                    "type": "integer",
                    "description": "Lookback window in hours (1 to 336). Default 168.",
                    "default": 168,
                },
            },
        },
    ),
    ToolDefinition(
        name="get_fritzbox_exposure",
        router_scope="fritzbox",
        description="Inspect AVM FRITZ!Box port forwarding, UPnP openings, DMZ/Exposed Host, remote access, and firmware changes.",
        parameters={
            "type": "object",
            "properties": {
                "hours": {
                    "type": "integer",
                    "description": "Lookback window in hours (1 to 336). Default 168.",
                    "default": 168,
                },
            },
        },
    ),
    ToolDefinition(
        name="get_endpoint_agents",
        router_scope="all",
        description="List enrolled `pfsensemon-agent` endpoint hosts, OS, status (online/stale/offline), IPs, and last heartbeat.",
        parameters={
            "type": "object",
            "properties": {
                "hours": {
                    "type": "integer",
                    "description": "Lookback window in hours (1 to 336). Default 168.",
                    "default": 168,
                },
            },
        },
    ),
    ToolDefinition(
        name="get_endpoint_audit_summary",
        router_scope="all",
        description=(
            "Summarize non-baseline host security telemetry from `pfsensemon-agent` "
            "(auth failures, persistence diffs, new external listeners, process-to-socket attribution)."
        ),
        parameters={
            "type": "object",
            "properties": {
                "hours": {
                    "type": "integer",
                    "description": "Lookback window in hours (1 to 336). Default 24.",
                    "default": 24,
                },
                "host": {
                    "type": "string",
                    "description": "Optional hostname filter substring.",
                    "default": "",
                },
            },
        },
    ),
    ToolDefinition(
        name="list_network_devices",
        router_scope="all",
        description="List discovered LAN/VLAN devices enriched with DHCP leases, Reverse DNS (PTR), MAC OUI vendor, and interface.",
        parameters={
            "type": "object",
            "properties": {
                "hours": {
                    "type": "integer",
                    "description": "Lookback window in hours (1 to 336). Default 168.",
                    "default": 168,
                },
                "query": {
                    "type": "string",
                    "description": "Optional case-insensitive filter matching IP, hostname, MAC, vendor, or interface.",
                    "default": "",
                },
            },
        },
    ),
    ToolDefinition(
        name="list_active_suppression_rules",
        router_scope="all",
        description="List active Known Flows, Endpoint Rules, FRITZ!Box Rules, and global IP/port whitelists.",
        parameters={
            "type": "object",
            "properties": {
                "kind": {
                    "type": "string",
                    "enum": ["all", "flows", "endpoint", "fritzbox", "whitelists"],
                    "description": "Rule category to inspect. Default 'all'.",
                    "default": "all",
                },
            },
        },
    ),
    ToolDefinition(
        name="get_ai_reports",
        router_scope="all",
        description="Retrieve recent AI Security Reports persisted in XSenseMon SQLite storage with findings and recommended actions.",
        parameters={
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "description": "Number of reports to return (1 to 25). Default 10.",
                    "default": 10,
                },
                "severity": {
                    "type": "string",
                    "enum": ["", "INFO", "WARNING", "CRITICAL"],
                    "description": "Optional severity filter.",
                    "default": "",
                },
            },
        },
    ),
    ToolDefinition(
        name="get_system_status",
        router_scope="all",
        description="Get non-secret XSenseMon service health, config version, monitoring mode, router source, and configured network topology.",
        parameters={
            "type": "object",
            "properties": {},
        },
    ),
)

TOOLS_BY_NAME: dict[str, ToolDefinition] = {t.name: t for t in ALL_TOOL_DEFINITIONS}


def get_available_tools(router_source: str) -> list[ToolDefinition]:
    """Return read-only tools enabled for the active `router_source`."""
    normalized = (router_source or "pfsense").strip().lower()
    if normalized not in {"pfsense", "fritzbox"}:
        normalized = "pfsense"
    return [
        t
        for t in ALL_TOOL_DEFINITIONS
        if t.router_scope == "all" or t.router_scope == normalized
    ]


def clamp_int(value: Any, default: int, minimum: int, maximum: int) -> int:
    """Parse `value` as int and clamp within `[minimum, maximum]`, falling back to `default`."""
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    return max(minimum, min(parsed, maximum))


def truncate_tool_payload(
    payload: dict[str, Any], max_chars: int = MAX_TOOL_OUTPUT_CHARS
) -> dict[str, Any]:
    """Ensure serialized tool output stays within `max_chars` to protect local LLM contexts."""
    encoded = json.dumps(payload, ensure_ascii=False)
    if len(encoded) <= max_chars:
        return payload

    trimmed = dict(payload)
    trimmed["truncated"] = True

    # Iteratively shrink the largest list fields until serialized output fits
    for _ in range(12):
        encoded = json.dumps(trimmed, ensure_ascii=False)
        if len(encoded) <= max_chars:
            return trimmed
        list_keys = [
            (k, len(v))
            for k, v in trimmed.items()
            if isinstance(v, list) and len(v) > 1
        ]
        if not list_keys:
            break
        largest_key, largest_len = max(list_keys, key=lambda kv: kv[1])
        new_len = max(1, largest_len // 2)
        trimmed[largest_key] = trimmed[largest_key][:new_len]

    encoded = json.dumps(trimmed, ensure_ascii=False)
    if len(encoded) <= max_chars:
        return trimmed

    # Final hard fallback: keep scalar keys and a bounded preview string
    fallback: dict[str, Any] = {"truncated": True}
    for k, v in trimmed.items():
        if isinstance(v, (str, int, float, bool)) or v is None:
            fallback[k] = v
    fallback_json = json.dumps(fallback, ensure_ascii=False)
    if len(fallback_json) <= max_chars:
        return fallback
    return {
        "truncated": True,
        "preview": encoded[: max(200, max_chars - 100)],
    }
