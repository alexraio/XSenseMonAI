"""Strictly read-only SOC Tool Layer facade for the XSenseBot Web UI Assistant.

Delegates tool schemas, domain builders, and Loki transport/enrichment to
`backend.chat_tool_handlers` and `backend.loki` while preserving stable
module-level symbols and monkeypatch seams.
"""

from __future__ import annotations

import logging
from typing import Any

from .chat_tool_handlers.fritzbox import (
    build_fritzbox_devices as _build_fritzbox_devices_impl,
)
from .chat_tool_handlers.fritzbox import (
    build_fritzbox_exposure as _build_fritzbox_exposure_impl,
)
from .chat_tool_handlers.fritzbox import (
    build_fritzbox_summary as _build_fritzbox_summary_impl,
)
from .chat_tool_handlers.pfsense import (
    build_inspect_ip as _build_inspect_ip_impl,
)
from .chat_tool_handlers.pfsense import (
    build_outbound_anomalies as _build_outbound_anomalies_impl,
)
from .chat_tool_handlers.pfsense import (
    build_pfsense_summary as _build_pfsense_summary_impl,
)
from .chat_tool_handlers.platform import (
    build_active_suppression_rules as _build_active_suppression_rules_impl,
)
from .chat_tool_handlers.platform import (
    build_ai_reports as _build_ai_reports_impl,
)
from .chat_tool_handlers.platform import (
    build_endpoint_agents_status as _build_endpoint_agents_status_impl,
)
from .chat_tool_handlers.platform import (
    build_endpoint_audit_summary as _build_endpoint_audit_summary_impl,
)
from .chat_tool_handlers.platform import (
    build_network_devices as _build_network_devices_impl,
)
from .chat_tool_handlers.platform import (
    build_system_status as _build_system_status_impl,
)
from .chat_tool_handlers.types import (
    ALL_TOOL_DEFINITIONS,
    MAX_TOOL_OUTPUT_CHARS,
    TOOLS_BY_NAME,
    ChatToolContext,
    ToolDefinition,
    get_available_tools,
    truncate_tool_payload,
)
from .chat_tool_handlers.types import clamp_int as _clamp_int
from .loki.client import (
    LokiQueryError,
    check_loki_ready,
    query_loki_records,
    query_loki_records_paginated,
)
from .loki.enrichment import resolve_geoip_batch
from .loki_reader import fetch_discovered_devices, fetch_endpoint_agents

logger = logging.getLogger("xsensemon.chat_tools")

_TOOLS_BY_NAME = TOOLS_BY_NAME

__all__ = [
    "ALL_TOOL_DEFINITIONS",
    "ChatToolContext",
    "LokiQueryError",
    "MAX_TOOL_OUTPUT_CHARS",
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
    "check_loki_ready",
    "execute_tool",
    "fetch_discovered_devices",
    "fetch_endpoint_agents",
    "get_available_tools",
    "query_loki",
    "query_loki_paginated",
    "resolve_geoip_batch",
    "truncate_tool_payload",
]


def query_loki(
    loki_url: str,
    logql: str,
    *,
    hours: int = 24,
    limit: int = 2000,
    start_ns: int | None = None,
    end_ns: int | None = None,
) -> list[dict[str, Any]]:
    """Execute a LogQL query_range request against Loki."""
    return query_loki_records(
        loki_url,
        logql,
        hours=hours,
        limit=limit,
        start_ns=start_ns,
        end_ns=end_ns,
    )


def query_loki_paginated(
    loki_url: str,
    logql: str,
    *,
    hours: int = 24,
    page_limit: int = 4000,
    max_pages: int = 10,
) -> tuple[list[dict[str, Any]], bool]:
    """Fetch records across multiple backward pages when a single Loki query hits `page_limit`."""
    return query_loki_records_paginated(
        loki_url,
        logql,
        hours=hours,
        page_limit=page_limit,
        max_pages=max_pages,
        query_fn=query_loki,
    )


def build_pfsense_summary(
    ctx: ChatToolContext,
    *,
    hours: int = 24,
    max_tier3_pages: int = 10,
    include_geoip: bool = True,
) -> dict[str, Any]:
    """Produce a per-tier pfSense security summary with paginated Tier 3 and GeoIP/ASN."""
    return _build_pfsense_summary_impl(
        ctx,
        hours=hours,
        max_tier3_pages=max_tier3_pages,
        include_geoip=include_geoip,
        query_fn=query_loki,
        paginated_query_fn=query_loki_paginated,
        geoip_fn=resolve_geoip_batch,
    )


def build_inspect_ip(
    ctx: ChatToolContext,
    *,
    ip: str,
    hours: int = 168,
    include_geoip: bool = True,
) -> dict[str, Any]:
    """Inspect all firewall, DHCP, and endpoint-correlated telemetry for a specific IP."""
    return _build_inspect_ip_impl(
        ctx,
        ip=ip,
        hours=hours,
        include_geoip=include_geoip,
        query_fn=query_loki,
        geoip_fn=resolve_geoip_batch,
    )


def build_outbound_anomalies(ctx: ChatToolContext, *, hours: int = 24) -> dict[str, Any]:
    """List and group Tier 1 suspicious outbound and internal lateral movement events."""
    return _build_outbound_anomalies_impl(ctx, hours=hours, query_fn=query_loki)


def build_fritzbox_summary(
    ctx: ChatToolContext,
    *,
    hours: int = 24,
    include_geoip: bool = True,
) -> dict[str, Any]:
    """Produce a structured AVM FRITZ!Box security summary from Loki `{app="fritzbox"}`."""
    return _build_fritzbox_summary_impl(
        ctx,
        hours=hours,
        include_geoip=include_geoip,
        query_fn=query_loki,
        geoip_fn=resolve_geoip_batch,
    )


def build_fritzbox_devices(ctx: ChatToolContext, *, hours: int = 168) -> dict[str, Any]:
    """List observed LAN, Wi-Fi, and Guest devices from `{app="fritzbox", category="device"}`."""
    return _build_fritzbox_devices_impl(ctx, hours=hours, query_fn=query_loki)


def build_fritzbox_exposure(ctx: ChatToolContext, *, hours: int = 168) -> dict[str, Any]:
    """Inspect FRITZ!Box port forwarding, UPnP, DMZ, remote access, and firmware events."""
    return _build_fritzbox_exposure_impl(ctx, hours=hours, query_fn=query_loki)


def build_endpoint_agents_status(ctx: ChatToolContext, *, hours: int = 168) -> dict[str, Any]:
    """Return enrolled endpoint agents status (online/stale/offline) and telemetry stats."""
    return _build_endpoint_agents_status_impl(
        ctx,
        hours=hours,
        fetch_agents_fn=fetch_endpoint_agents,
    )


def build_endpoint_audit_summary(
    ctx: ChatToolContext,
    *,
    hours: int = 24,
    host: str = "",
) -> dict[str, Any]:
    """Summarize endpoint security telemetry (`auth`, `persistence`, `network_socket`, `system`)."""
    return _build_endpoint_audit_summary_impl(
        ctx,
        hours=hours,
        host=host,
        query_fn=query_loki,
    )


def build_network_devices(
    ctx: ChatToolContext,
    *,
    hours: int = 168,
    query: str = "",
) -> dict[str, Any]:
    """List discovered LAN/VLAN devices enriched with DHCP, PTR, OUI vendor, and interface."""
    return _build_network_devices_impl(
        ctx,
        hours=hours,
        query=query,
        fetch_devices_fn=fetch_discovered_devices,
    )


def build_active_suppression_rules(
    ctx: ChatToolContext,
    *,
    kind: str = "all",
) -> dict[str, Any]:
    """List active Known Flows, Endpoint Rules, FRITZ!Box Rules, and global whitelists."""
    return _build_active_suppression_rules_impl(ctx, kind=kind)


def build_ai_reports(
    ctx: ChatToolContext,
    *,
    limit: int = 10,
    severity: str = "",
) -> dict[str, Any]:
    """Retrieve stored AI security assessments from SQLite RuntimeStore."""
    return _build_ai_reports_impl(ctx, limit=limit, severity=severity)


def build_system_status(ctx: ChatToolContext) -> dict[str, Any]:
    """Return a strictly non-secret operational status snapshot of XSenseMon."""
    return _build_system_status_impl(ctx, ready_fn=check_loki_ready)


def execute_tool(
    name: str,
    arguments: dict[str, Any] | None,
    ctx: ChatToolContext,
) -> dict[str, Any]:
    """Execute a read-only tool by name, validating scope, inputs, and payload size."""
    router_source = str(ctx.raw_settings.get("router_source") or "pfsense").strip().lower()
    allowed_names = {t.name for t in get_available_tools(router_source)}
    if name not in _TOOLS_BY_NAME or name not in allowed_names:
        return {"error": f"Tool '{name}' is not available for router_source='{router_source}'."}

    args = arguments if isinstance(arguments, dict) else {}

    try:
        if name == "get_pfsense_summary":
            res = build_pfsense_summary(
                ctx,
                hours=_clamp_int(args.get("hours"), 24, 1, 336),
                max_tier3_pages=_clamp_int(args.get("max_tier3_pages"), 10, 1, 10),
                include_geoip=bool(args.get("include_geoip", True)),
            )
        elif name == "inspect_ip":
            res = build_inspect_ip(
                ctx,
                ip=str(args.get("ip") or ""),
                hours=_clamp_int(args.get("hours"), 168, 1, 336),
                include_geoip=bool(args.get("include_geoip", True)),
            )
        elif name == "get_outbound_anomalies":
            res = build_outbound_anomalies(
                ctx,
                hours=_clamp_int(args.get("hours"), 24, 1, 336),
            )
        elif name == "get_fritzbox_summary":
            res = build_fritzbox_summary(
                ctx,
                hours=_clamp_int(args.get("hours"), 24, 1, 336),
                include_geoip=bool(args.get("include_geoip", True)),
            )
        elif name == "get_fritzbox_devices":
            res = build_fritzbox_devices(
                ctx,
                hours=_clamp_int(args.get("hours"), 168, 1, 336),
            )
        elif name == "get_fritzbox_exposure":
            res = build_fritzbox_exposure(
                ctx,
                hours=_clamp_int(args.get("hours"), 168, 1, 336),
            )
        elif name == "get_endpoint_agents":
            res = build_endpoint_agents_status(
                ctx,
                hours=_clamp_int(args.get("hours"), 168, 1, 336),
            )
        elif name == "get_endpoint_audit_summary":
            res = build_endpoint_audit_summary(
                ctx,
                hours=_clamp_int(args.get("hours"), 24, 1, 336),
                host=str(args.get("host") or ""),
            )
        elif name == "list_network_devices":
            res = build_network_devices(
                ctx,
                hours=_clamp_int(args.get("hours"), 168, 1, 336),
                query=str(args.get("query") or ""),
            )
        elif name == "list_active_suppression_rules":
            res = build_active_suppression_rules(
                ctx,
                kind=str(args.get("kind") or "all"),
            )
        elif name == "get_ai_reports":
            res = build_ai_reports(
                ctx,
                limit=_clamp_int(args.get("limit"), 10, 1, 25),
                severity=str(args.get("severity") or ""),
            )
        elif name == "get_system_status":
            res = build_system_status(ctx)
        else:  # pragma: no cover
            res = {"error": f"Unknown tool '{name}'"}
    except (LokiQueryError, ValueError) as exc:
        return {"error": str(exc)}
    except Exception as exc:  # pragma: no cover - defensive fail-safe
        logger.exception("Unexpected error executing tool '%s'", name)
        return {"error": f"Tool execution failed: {exc}"}

    return truncate_tool_payload(res, max_chars=MAX_TOOL_OUTPUT_CHARS)
