"""Read-only SOC chat tool handler modules for XSenseBot."""

from __future__ import annotations

from .fritzbox import (
    build_fritzbox_devices,
    build_fritzbox_exposure,
    build_fritzbox_summary,
)
from .pfsense import (
    build_inspect_ip,
    build_outbound_anomalies,
    build_pfsense_summary,
)
from .platform import (
    build_active_suppression_rules,
    build_ai_reports,
    build_endpoint_agents_status,
    build_endpoint_audit_summary,
    build_network_devices,
    build_system_status,
)
from .types import (
    ALL_TOOL_DEFINITIONS,
    MAX_TOOL_OUTPUT_CHARS,
    TOOLS_BY_NAME,
    ChatToolContext,
    FetchAgentsFn,
    FetchDevicesFn,
    ToolDefinition,
    clamp_int,
    get_available_tools,
    truncate_tool_payload,
)

__all__ = [
    "ALL_TOOL_DEFINITIONS",
    "MAX_TOOL_OUTPUT_CHARS",
    "TOOLS_BY_NAME",
    "ChatToolContext",
    "FetchAgentsFn",
    "FetchDevicesFn",
    "ToolDefinition",
    "build_active_suppression_rules",
    "build_ai_reports",
    "build_endpoint_agents_status",
    "build_endpoint_audit_summary",
    "build_fritzbox_devices",
    "build_fritzbox_exposure",
    "build_fritzbox_summary",
    "build_inspect_ip",
    "build_network_devices",
    "build_outbound_anomalies",
    "build_pfsense_summary",
    "build_system_status",
    "clamp_int",
    "get_available_tools",
    "truncate_tool_payload",
]
