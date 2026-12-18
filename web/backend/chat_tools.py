"""Strictly read-only SOC Tool Layer for the XSenseBot Web UI Assistant.

Migrates and extends the Loki analytics originally in `hermes_skill/query_pfsense_loki.py`
with native full-stack access to Endpoint Agents, Network Inventory, Suppression Rules,
and SQLite AI Reports, enforcing zero mutations, zero secret exposure, and payload
truncation budgets safe for local 8k-16k LLMs.
"""

from __future__ import annotations

import logging
from collections import Counter, defaultdict
from typing import Any

from src.known_endpoint_rules import KnownEndpointRulesStore
from src.known_flows import KnownFlowsStore
from src.known_fritzbox_rules import KnownFritzBoxRulesStore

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
from .chat_tool_handlers.types import (
    ALL_TOOL_DEFINITIONS as ALL_TOOL_DEFINITIONS,
)
from .chat_tool_handlers.types import (
    MAX_TOOL_OUTPUT_CHARS,
    TOOLS_BY_NAME,
    ChatToolContext,
    get_available_tools,
    truncate_tool_payload,
)
from .chat_tool_handlers.types import (
    ToolDefinition as ToolDefinition,
)
from .chat_tool_handlers.types import (
    clamp_int as _clamp_int,
)
from .loki.client import (
    LokiQueryError,
    check_loki_ready,
    query_loki_records,
    query_loki_records_paginated,
)
from .loki.enrichment import resolve_geoip_batch
from .loki_reader import (
    fetch_discovered_devices,
    fetch_endpoint_agents,
)

logger = logging.getLogger("xsensemon.chat_tools")


# ---------------------------------------------------------------------------
# Loki query facades (delegated to backend.loki)
# ---------------------------------------------------------------------------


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


# ---------------------------------------------------------------------------
# Tool Implementations (strictly read-only)
# ---------------------------------------------------------------------------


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
    return fetch_endpoint_agents(ctx.loki_url, hours=hours)


def build_endpoint_audit_summary(
    ctx: ChatToolContext,
    *,
    hours: int = 24,
    host: str = "",
) -> dict[str, Any]:
    """Summarize endpoint security telemetry (`auth`, `persistence`, `network_socket`, `system`)."""
    clean_host = str(host or "").strip().replace('"', "").replace("\n", "").replace("\r", "")
    logql = '{app="endpoint_audit"}'
    if clean_host:
        logql = f'{{app="endpoint_audit"}} |= "{clean_host}"'

    records = query_loki(ctx.loki_url, logql, hours=hours, limit=2000)
    by_host: dict[str, Counter[str]] = defaultdict(Counter)
    by_category: Counter[str] = Counter()
    high_signal_events: list[dict[str, Any]] = []

    for rec in records:
        rec_host = str(rec.get("host") or "unknown")
        if clean_host and clean_host.lower() not in rec_host.lower():
            continue
        category = str(rec.get("category") or "unknown")
        sub_type = str(rec.get("sub_type") or "unknown")
        if sub_type in {"listen_baseline", "listen_loopback"}:
            continue
        by_host[rec_host][category] += 1
        by_category[category] += 1
        if len(high_signal_events) < 35:
            high_signal_events.append(
                {
                    "timestamp": rec.get("_timestamp_utc"),
                    "host": rec_host,
                    "os": rec.get("host_os") or rec.get("os") or "",
                    "category": category,
                    "sub_type": sub_type,
                    "severity": rec.get("severity") or rec.get("severity_hint") or "",
                    "process": rec.get("process_name") or "",
                    "binary_path": rec.get("binary_path") or "",
                    "user": rec.get("user") or "",
                    "dst_ip": rec.get("dst_ip") or "",
                    "dst_port": rec.get("dst_port") or "",
                    "persistence_path": rec.get("persistence_path") or "",
                    "summary": str(rec.get("message") or rec.get("raw_log") or "")[:180],
                }
            )

    host_summaries = [
        {"host": h, "total": sum(c.values()), "categories": dict(c)}
        for h, c in sorted(by_host.items(), key=lambda kv: sum(kv[1].values()), reverse=True)
    ]
    return {
        "window_hours": hours,
        "host_filter": clean_host,
        "total_non_baseline_events": sum(by_category.values()),
        "by_category": dict(by_category),
        "hosts": host_summaries[:25],
        "recent_events": high_signal_events,
    }


def build_network_devices(
    ctx: ChatToolContext,
    *,
    hours: int = 168,
    query: str = "",
) -> dict[str, Any]:
    """List discovered LAN/VLAN devices enriched with DHCP, PTR, OUI vendor, and interface."""
    result = fetch_discovered_devices(
        ctx.loki_url,
        ctx.analyzer_state_dir,
        hours=hours,
        enable_ptr_fallback=bool(ctx.raw_settings.get("enable_ptr_fallback", True)),
        interface_context=str(ctx.raw_settings.get("pfsense_interface_context") or ""),
        store=ctx.store,
    )
    devices = list(result.get("devices") or [])
    q = str(query or "").strip().lower()
    if q:
        devices = [
            d
            for d in devices
            if q in str(d.get("ip") or "").lower()
            or q in str(d.get("hostname") or "").lower()
            or q in str(d.get("mac") or "").lower()
            or q in str(d.get("mac_vendor") or "").lower()
            or q in str(d.get("interface") or "").lower()
        ]
    return {
        "loki_ready": result.get("loki_ready", False),
        "window_hours": hours,
        "query": query,
        "total_matching_devices": len(devices),
        "devices": devices[:60],
    }


def build_active_suppression_rules(
    ctx: ChatToolContext,
    *,
    kind: str = "all",
) -> dict[str, Any]:
    """List active Known Flows, Endpoint Rules, FRITZ!Box Rules, and global whitelists."""
    norm_kind = (kind or "all").strip().lower()
    if norm_kind not in {"all", "flows", "endpoint", "fritzbox", "whitelists"}:
        norm_kind = "all"

    payload: dict[str, Any] = {"kind": norm_kind}

    if norm_kind in {"all", "flows"}:
        raw_flows_csv = str(ctx.raw_settings.get("whitelist_flows") or "")
        inline = [
            chunk.strip()
            for chunk in raw_flows_csv.replace("\n", ";").split(";")
            if chunk.strip()
        ]
        file_flow_store = KnownFlowsStore(file_path=None, runtime_store=ctx.store)
        if not file_flow_store.list_rules() and (ctx.config_dir / "known_flows.json").is_file():
            file_flow_store = KnownFlowsStore(file_path=ctx.config_dir / "known_flows.json")
        inline_flow_store = KnownFlowsStore(file_path=None, inline_expressions=inline)
        file_rules = file_flow_store.list_rules()
        inline_rules = inline_flow_store.list_rules()
        payload["known_flows"] = {
            "file_rules_count": len(file_rules),
            "inline_rules_count": len(inline_rules),
            "rules": [
                {**r.to_file_dict(), "source": "file"} for r in file_rules[:40]
            ]
            + [{**r.to_file_dict(), "source": "inline"} for r in inline_rules[:20]],
        }

    if norm_kind in {"all", "endpoint"}:
        ep_store = KnownEndpointRulesStore(file_path=None, runtime_store=ctx.store)
        if not ep_store.list_rules() and (ctx.config_dir / "known_endpoint_rules.json").is_file():
            ep_store = KnownEndpointRulesStore(file_path=ctx.config_dir / "known_endpoint_rules.json")
        ep_rules = ep_store.list_rules()
        payload["endpoint_rules"] = {
            "count": len(ep_rules),
            "rules": [r.to_file_dict() for r in ep_rules[:40]],
        }

    if norm_kind in {"all", "fritzbox"}:
        fb_store = KnownFritzBoxRulesStore(file_path=None, runtime_store=ctx.store)
        if not fb_store.list_rules() and (ctx.config_dir / "known_fritzbox_rules.json").is_file():
            fb_store = KnownFritzBoxRulesStore(file_path=ctx.config_dir / "known_fritzbox_rules.json")
        fb_rules = fb_store.list_rules()
        payload["fritzbox_rules"] = {
            "count": len(fb_rules),
            "rules": [r.to_file_dict() for r in fb_rules[:40]],
        }

    if norm_kind in {"all", "whitelists"}:
        payload["global_whitelists"] = {
            "whitelist_internal_ips": str(ctx.raw_settings.get("whitelist_internal_ips") or ""),
            "whitelist_external_ips": str(ctx.raw_settings.get("whitelist_external_ips") or ""),
            "whitelist_outbound_ports": str(ctx.raw_settings.get("whitelist_outbound_ports") or ""),
        }

    return payload


def build_ai_reports(
    ctx: ChatToolContext,
    *,
    limit: int = 10,
    severity: str = "",
) -> dict[str, Any]:
    """Retrieve stored AI security assessments from SQLite RuntimeStore."""
    clamped_limit = max(1, min(int(limit), 25))
    sev = str(severity or "").strip().upper()
    if sev not in {"INFO", "WARNING", "CRITICAL"}:
        sev = ""
    reports = ctx.store.list_ai_reports(limit=clamped_limit, severity=sev or None)
    compact = [
        {
            "id": r["id"],
            "created_at": r["created_at"],
            "window_start": r["window_start"],
            "window_end": r["window_end"],
            "router_source": r["router_source"],
            "severity": r["severity"],
            "title": r["title"],
            "executive_summary": r["executive_summary"],
            "key_findings": (r.get("key_findings") or [])[:8],
            "recommended_actions": (r.get("recommended_actions") or [])[:6],
            "suspicious_ips": (r.get("suspicious_ips") or [])[:15],
            "trigger_reasons": r.get("trigger_reasons") or [],
            "suggested_rules_count": len(r.get("suggested_rules") or []),
            "model_used": r.get("model_used") or "",
            "is_read": bool(r.get("is_read", False)),
        }
        for r in reports
    ]
    return {
        "total_reports_in_store": ctx.store.count_all_reports(),
        "unread_reports": ctx.store.count_unread_reports(),
        "returned": len(compact),
        "reports": compact,
    }


def build_system_status(ctx: ChatToolContext) -> dict[str, Any]:
    """Return a strictly non-secret operational status snapshot of XSenseMon."""
    cfg_version = ctx.store.get_config_version()
    services = ctx.store.list_service_statuses()
    raw = ctx.raw_settings
    return {
        "config_version": cfg_version,
        "loki_ready": check_loki_ready(ctx.loki_url, timeout=2.5),
        "router_source": str(raw.get("router_source") or "pfsense"),
        "monitoring_mode": str(raw.get("monitoring_mode") or "auto"),
        "onboarding_duration_hours": int(raw.get("onboarding_duration_hours") or 48),
        "analysis_interval_minutes": int(raw.get("analysis_interval_minutes") or 15),
        "enable_geoip": bool(raw.get("enable_geoip", True)),
        "enable_ptr_fallback": bool(raw.get("enable_ptr_fallback", True)),
        "enable_endpoint_audit": bool(raw.get("enable_endpoint_audit", True)),
        "pfsense_double_nat_dmz": bool(raw.get("pfsense_double_nat_dmz", False)),
        "pfsense_dmz_subnet": str(raw.get("pfsense_dmz_subnet") or ""),
        "pfsense_wan_interfaces": str(raw.get("pfsense_wan_interfaces") or ""),
        "pfsense_interface_context": str(raw.get("pfsense_interface_context") or ""),
        "pfsense_gateway_ips": str(raw.get("pfsense_gateway_ips") or ""),
        "llm_provider": str(raw.get("llm_provider") or "anthropic"),
        "telegram_enabled": bool(raw.get("telegram_enabled", False)),
        "email_enabled": bool(raw.get("email_enabled", False)),
        "services": [
            {
                "service": s["service"],
                "status": s["status"],
                "applied_config_version": s["applied_config_version"],
                "in_sync": s["applied_config_version"] == cfg_version,
                "detail": s["detail"],
                "last_heartbeat": s["last_heartbeat"],
            }
            for s in services
        ],
    }


_TOOLS_BY_NAME = TOOLS_BY_NAME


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
