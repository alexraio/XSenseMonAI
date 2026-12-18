"""Read-only endpoint, network inventory, suppression rules, AI reports, and status tool builders."""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

from src.known_endpoint_rules import KnownEndpointRulesStore
from src.known_flows import KnownFlowsStore
from src.known_fritzbox_rules import KnownFritzBoxRulesStore

from ..loki.client import (
    LokiReadyFn,
    LokiRecordsQueryFn,
    check_loki_ready,
    query_loki_records,
)
from ..loki_reader import fetch_discovered_devices, fetch_endpoint_agents
from .types import ChatToolContext, FetchAgentsFn, FetchDevicesFn


def build_endpoint_agents_status(
    ctx: ChatToolContext,
    *,
    hours: int = 168,
    fetch_agents_fn: FetchAgentsFn = fetch_endpoint_agents,
) -> dict[str, Any]:
    """Return enrolled endpoint agents status (online/stale/offline) and telemetry stats."""
    return fetch_agents_fn(ctx.loki_url, hours=hours)


def build_endpoint_audit_summary(
    ctx: ChatToolContext,
    *,
    hours: int = 24,
    host: str = "",
    query_fn: LokiRecordsQueryFn = query_loki_records,
) -> dict[str, Any]:
    """Summarize endpoint security telemetry (`auth`, `persistence`, `network_socket`, `system`)."""
    clean_host = str(host or "").strip().replace('"', "").replace("\n", "").replace("\r", "")
    logql = '{app="endpoint_audit"}'
    if clean_host:
        logql = f'{{app="endpoint_audit"}} |= "{clean_host}"'

    records = query_fn(ctx.loki_url, logql, hours=hours, limit=2000)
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
    fetch_devices_fn: FetchDevicesFn = fetch_discovered_devices,
) -> dict[str, Any]:
    """List discovered LAN/VLAN devices enriched with DHCP, PTR, OUI vendor, and interface."""
    result = fetch_devices_fn(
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


def build_system_status(
    ctx: ChatToolContext,
    *,
    ready_fn: LokiReadyFn = check_loki_ready,
) -> dict[str, Any]:
    """Return a strictly non-secret operational status snapshot of XSenseMon."""
    cfg_version = ctx.store.get_config_version()
    services = ctx.store.list_service_statuses()
    raw = ctx.raw_settings
    return {
        "config_version": cfg_version,
        "loki_ready": ready_fn(ctx.loki_url, timeout=2.5),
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
