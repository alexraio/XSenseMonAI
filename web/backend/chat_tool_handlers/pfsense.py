"""Read-only pfSense SOC chat tool builders."""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from datetime import datetime
from typing import Any

from src.network_context import (
    format_rule_tracker,
    is_ip_outside_subnet,
    lookup_mac_vendor,
    parse_interface_context,
)

from ..loki.client import (
    LokiPaginatedRecordsQueryFn,
    LokiRecordsQueryFn,
    query_loki_records,
    query_loki_records_paginated,
)
from ..loki.enrichment import (
    GeoIPBatchFn,
    apply_ptr_to_identities,
    build_dhcp_identities,
    format_identity_label,
    parse_gateway_set,
    resolve_geoip_batch,
    resolve_ptr_batch,
    role_tuple,
)
from .types import ChatToolContext


def build_pfsense_summary(
    ctx: ChatToolContext,
    *,
    hours: int = 24,
    max_tier3_pages: int = 10,
    include_geoip: bool = True,
    query_fn: LokiRecordsQueryFn = query_loki_records,
    paginated_query_fn: LokiPaginatedRecordsQueryFn = query_loki_records_paginated,
    geoip_fn: GeoIPBatchFn = resolve_geoip_batch,
) -> dict[str, Any]:
    """Produce a per-tier pfSense security summary with paginated Tier 3 and GeoIP/ASN."""
    roles = parse_interface_context(str(ctx.raw_settings.get("pfsense_interface_context") or ""))
    gateways = parse_gateway_set(str(ctx.raw_settings.get("pfsense_gateway_ips") or ""))
    resolve_ptr = bool(ctx.raw_settings.get("enable_ptr_fallback", True))
    enrich_geoip = include_geoip and bool(ctx.raw_settings.get("enable_geoip", True))

    dhcp_records = query_fn(
        ctx.loki_url, '{app="pfsense", security_tier="tier_0_dhcp_identity"}', hours=hours, limit=1000
    )
    tier1_records = query_fn(
        ctx.loki_url,
        '{app="pfsense", security_tier="tier_1_outbound_suspicious"}',
        hours=hours,
        limit=3000,
    )
    tier2_records = query_fn(
        ctx.loki_url, '{app="pfsense", security_tier="tier_2_access_and_auth"}', hours=hours, limit=500
    )
    ai_records = query_fn(
        ctx.loki_url, '{app="pfsense", security_tier="ai_report"}', hours=hours, limit=50
    )
    tier3_records, tier3_truncated = paginated_query_fn(
        ctx.loki_url,
        '{app="pfsense", security_tier="tier_3_wan_blocked"}',
        hours=hours,
        page_limit=4000,
        max_pages=max(1, min(max_tier3_pages, 10)),
    )

    dhcp_identities = build_dhcp_identities(dhcp_records)
    apply_ptr_to_identities(
        dhcp_identities,
        [str(r.get("src_ip") or "") for r in tier1_records],
        resolve_ptr=resolve_ptr,
    )

    tier1_groups: dict[tuple[str, str, str, str, str, str, str, str], dict[str, Any]] = {}
    for r in tier1_records:
        hits = int(r.get("hit_count") or 1)
        src_ip = str(r.get("src_ip") or "unknown")
        dst_ip = str(r.get("dst_ip") or "unknown")
        dst_port = str(r.get("dst_port") or "0")
        proto = str(r.get("proto") or "unknown")
        sub_type = str(r.get("sub_type") or "unknown")
        iface = str(r.get("interface") or "unknown").strip().lower()
        direction = str(r.get("direction") or "unknown").strip().lower()
        tracker = format_rule_tracker(str(r.get("rule_tracker") or ""))
        src_port = str(r.get("src_port") or "0")
        fw_host = str(r.get("host") or "").strip()

        key = (src_ip, dst_ip, dst_port, proto, sub_type, iface, direction, tracker)
        bucket = tier1_groups.get(key)
        if bucket is None:
            ident = dhcp_identities.get(src_ip)
            id_label = format_identity_label(ident)
            src_label = f"{src_ip} ({id_label})" if id_label else src_ip
            iface_label, expected_role = role_tuple(roles, iface)
            outside_subnet = direction == "in" and is_ip_outside_subnet(src_ip, expected_role)
            dst_is_gw = dst_ip in gateways or (bool(fw_host) and dst_ip == fw_host)

            bucket = {
                "flow": f"{src_label} -> {dst_ip}:{dst_port}/{proto} ({sub_type})",
                "hits": 0,
                "interface": iface,
                "interface_label": iface_label,
                "direction": direction,
                "rule_tracker": tracker,
                "src_ports": [],
                "src_mac_vendor": ident[2] if ident else "",
                "source_outside_interface_subnet": outside_subnet,
                "dst_is_firewall_gateway": dst_is_gw,
            }
            tier1_groups[key] = bucket

        bucket["hits"] += hits
        if src_port != "0" and src_port not in bucket["src_ports"] and len(bucket["src_ports"]) < 5:
            bucket["src_ports"].append(src_port)

    tier2_events: dict[str, int] = defaultdict(int)
    for r in tier2_records:
        hits = int(r.get("hit_count") or 1)
        src_ip = str(r.get("src_ip") or "unknown")
        dst_port = str(r.get("dst_port") or "0")
        proto = str(r.get("proto") or "unknown")
        sub_type = str(r.get("sub_type") or "unknown")
        iface = str(r.get("interface") or "unknown")
        tier2_events[f"{src_ip} [{sub_type}] iface={iface} port={dst_port}/{proto}"] += hits

    tier3_ips: dict[str, int] = defaultdict(int)
    tier3_ports: dict[str, set[str]] = defaultdict(set)
    for r in tier3_records:
        hits = int(r.get("hit_count") or 1)
        src_ip = str(r.get("src_ip") or "unknown")
        dst_port = str(r.get("dst_port") or "0")
        tier3_ips[src_ip] += hits
        if dst_port != "0":
            tier3_ports[src_ip].add(dst_port)

    sorted_tier3 = sorted(tier3_ips.items(), key=lambda x: x[1], reverse=True)[:15]
    geoip_map = (
        geoip_fn([ip for ip, _ in sorted_tier3]) if enrich_geoip else {}
    )

    top_wan_attackers = [
        {
            "src_ip": ip,
            "country": geoip_map.get(ip, {}).get("country", "Unknown"),
            "country_code": geoip_map.get(ip, {}).get("country_code", ""),
            "city": geoip_map.get(ip, {}).get("city", ""),
            "isp": geoip_map.get(ip, {}).get("isp", ""),
            "asn": geoip_map.get(ip, {}).get("asn", ""),
            "blocked_hits": count,
            "distinct_ports_targeted": len(tier3_ports[ip]),
            "sample_ports": sorted(tier3_ports[ip])[:15],
        }
        for ip, count in sorted_tier3
    ]

    ai_reports = [
        {
            "timestamp": r.get("_timestamp_utc"),
            "severity": r.get("severity"),
            "title": r.get("title"),
            "summary": r.get("executive_summary"),
        }
        for r in ai_records
    ]

    ts_values = [str(r["_timestamp_utc"]) for r in tier3_records if r.get("_timestamp_utc")]
    from_ts = min(ts_values) if ts_values else None
    to_ts = max(ts_values) if ts_values else None
    hours_covered = 0.0
    if from_ts and to_ts:
        try:
            hours_covered = round(
                (datetime.fromisoformat(to_ts) - datetime.fromisoformat(from_ts)).total_seconds()
                / 3600.0,
                2,
            )
        except ValueError:
            hours_covered = 0.0

    total_inspected = (
        len(dhcp_records)
        + len(tier1_records)
        + len(tier2_records)
        + len(ai_records)
        + len(tier3_records)
    )

    return {
        "window_hours": hours,
        "total_records_inspected": total_inspected,
        "tier_1_suspicious_outbound": sorted(
            tier1_groups.values(), key=lambda x: x["hits"], reverse=True
        )[:25],
        "tier_2_auth_and_allowed_wan": [
            {"event": k, "hits": v}
            for k, v in sorted(tier2_events.items(), key=lambda x: x[1], reverse=True)[:20]
        ],
        "tier_3_window_covered_utc": {
            "from": from_ts,
            "to": to_ts,
            "hours_actually_covered": hours_covered,
            "records_fetched": len(tier3_records),
            "truncated_at_limit": tier3_truncated,
        },
        "tier_3_top_wan_offenders": top_wan_attackers,
        "recent_ai_reports": ai_reports[:10],
    }


def build_inspect_ip(
    ctx: ChatToolContext,
    *,
    ip: str,
    hours: int = 168,
    include_geoip: bool = True,
    query_fn: LokiRecordsQueryFn = query_loki_records,
    geoip_fn: GeoIPBatchFn = resolve_geoip_batch,
) -> dict[str, Any]:
    """Inspect all firewall, DHCP, and endpoint-correlated telemetry for a specific IP."""
    clean_ip = str(ip or "").strip()
    try:
        addr = ipaddress.ip_address(clean_ip)
        safe_ip = str(addr)
    except ValueError as exc:
        raise ValueError(f"Invalid IP address: '{ip}'") from exc

    roles = parse_interface_context(str(ctx.raw_settings.get("pfsense_interface_context") or ""))
    gateways = parse_gateway_set(str(ctx.raw_settings.get("pfsense_gateway_ips") or ""))
    resolve_ptr = bool(ctx.raw_settings.get("enable_ptr_fallback", True))
    enrich_geoip = include_geoip and bool(ctx.raw_settings.get("enable_geoip", True))

    logql = f'{{app="pfsense"}} |= "{safe_ip}"'
    records = query_fn(ctx.loki_url, logql, hours=hours, limit=1000)
    geoip_info = geoip_fn([safe_ip]).get(safe_ip, {}) if enrich_geoip else {}

    total_hits = sum(int(r.get("hit_count") or 1) for r in records)
    ports_targeted: set[str] = set()
    src_ports_seen: set[str] = set()
    tiers_seen: set[str] = set()
    interfaces_seen: set[str] = set()
    interface_labels_seen: set[str] = set()
    rule_trackers_seen: set[str] = set()
    outside_subnet_hits = 0
    dst_gateway_hits = 0
    known_hostname = ""
    known_mac = ""
    dhcp_history: list[dict[str, Any]] = []
    timeline: list[dict[str, Any]] = []

    for r in records:
        tier_str = str(r.get("security_tier", "unknown"))
        tiers_seen.add(tier_str)
        hits = int(r.get("hit_count") or 1)

        if tier_str == "tier_0_dhcp_identity":
            c_host = str(r.get("client_hostname") or "")
            c_mac = str(r.get("client_mac") or "").lower()
            if not known_hostname and c_host:
                known_hostname = c_host
            if not known_mac and c_mac:
                known_mac = c_mac
            if len(dhcp_history) < 10:
                dhcp_history.append(
                    {
                        "timestamp": r.get("_timestamp_utc"),
                        "action": r.get("action"),
                        "ip": r.get("src_ip"),
                        "mac": c_mac,
                        "mac_vendor": lookup_mac_vendor(c_mac),
                        "hostname": c_host,
                    }
                )

        iface = str(r.get("interface") or "unknown").strip().lower()
        direction = str(r.get("direction") or "unknown").strip().lower()
        tracker = format_rule_tracker(str(r.get("rule_tracker") or ""))
        tcp_flags = str(r.get("tcp_flags") or "")
        src_ip_rec = str(r.get("src_ip") or "")
        dst_ip_rec = str(r.get("dst_ip") or "")
        fw_host = str(r.get("host") or "").strip()

        if iface and iface not in {"unknown", "dhcp"}:
            interfaces_seen.add(iface)
            if iface in roles:
                interface_labels_seen.add(roles[iface].display_label())
        if tracker:
            rule_trackers_seen.add(tracker)

        if (
            tier_str != "tier_0_dhcp_identity"
            and direction == "in"
            and iface in roles
            and is_ip_outside_subnet(src_ip_rec, roles[iface])
        ):
            outside_subnet_hits += hits

        if dst_ip_rec and (dst_ip_rec in gateways or (fw_host and dst_ip_rec == fw_host)):
            dst_gateway_hits += hits

        src_port = str(r.get("src_port") or "0")
        dst_port = str(r.get("dst_port") or "0")
        proto = str(r.get("proto") or "unknown")
        if src_port != "0":
            src_ports_seen.add(f"{src_port}/{proto}")
        if dst_port != "0":
            ports_targeted.add(f"{dst_port}/{proto}")

        if len(timeline) < 25:
            timeline.append(
                {
                    "timestamp": r.get("_timestamp_utc"),
                    "tier": r.get("security_tier"),
                    "sub_type": r.get("sub_type"),
                    "interface": iface,
                    "direction": direction,
                    "rule_tracker": tracker,
                    "tcp_flags": tcp_flags,
                    "src_ip": r.get("src_ip"),
                    "src_port": src_port,
                    "dst_ip": r.get("dst_ip"),
                    "dst_port": dst_port,
                    "proto": r.get("proto"),
                    "action": r.get("action"),
                    "hit_count": r.get("hit_count", 1),
                    "raw_log": str(r.get("raw_log") or "")[:160],
                }
            )

    if not known_hostname and resolve_ptr:
        known_hostname = resolve_ptr_batch([safe_ip], wait_timeout=0.5).get(safe_ip, "")

    return {
        "inspected_ip": safe_ip,
        "known_hostname": known_hostname,
        "known_mac": known_mac,
        "mac_vendor": lookup_mac_vendor(known_mac),
        "geoip": geoip_info,
        "window_hours": hours,
        "matching_log_entries": len(records),
        "total_packet_hits": total_hits,
        "security_tiers_triggered": sorted(tiers_seen),
        "interfaces_involved": sorted(interfaces_seen),
        "interface_labels_involved": sorted(interface_labels_seen),
        "rule_trackers_involved": sorted(rule_trackers_seen),
        "source_outside_interface_subnet_hits": outside_subnet_hits,
        "dst_is_firewall_gateway_hits": dst_gateway_hits,
        "distinct_src_ports_involved": sorted(src_ports_seen)[:30],
        "distinct_ports_involved": sorted(ports_targeted)[:30],
        "dhcp_lease_history": dhcp_history,
        "recent_timeline": timeline,
    }


def build_outbound_anomalies(
    ctx: ChatToolContext,
    *,
    hours: int = 24,
    query_fn: LokiRecordsQueryFn = query_loki_records,
) -> dict[str, Any]:
    """List and group Tier 1 suspicious outbound and internal lateral movement events."""
    roles = parse_interface_context(str(ctx.raw_settings.get("pfsense_interface_context") or ""))
    gateways = parse_gateway_set(str(ctx.raw_settings.get("pfsense_gateway_ips") or ""))
    resolve_ptr = bool(ctx.raw_settings.get("enable_ptr_fallback", True))

    dhcp_records = query_fn(
        ctx.loki_url, '{app="pfsense", security_tier="tier_0_dhcp_identity"}', hours=hours, limit=1000
    )
    dhcp_identities = build_dhcp_identities(dhcp_records)

    records = query_fn(
        ctx.loki_url, '{app="pfsense", security_tier="tier_1_outbound_suspicious"}', hours=hours, limit=2000
    )
    apply_ptr_to_identities(
        dhcp_identities,
        [str(r.get("src_ip") or "") for r in records],
        resolve_ptr=resolve_ptr,
    )

    grouped: dict[tuple[str, str, str, str, str, str], dict[str, Any]] = {}
    for r in records:
        hits = int(r.get("hit_count") or 1)
        src_ip = str(r.get("src_ip") or "unknown")
        dst_ip = str(r.get("dst_ip") or "unknown")
        dst_port = str(r.get("dst_port") or "0")
        proto = str(r.get("proto") or "unknown")
        sub_type = str(r.get("sub_type") or "unknown")
        action = str(r.get("action") or "unknown")
        iface = str(r.get("interface") or "unknown").strip().lower()
        direction = str(r.get("direction") or "unknown").strip().lower()
        tracker = format_rule_tracker(str(r.get("rule_tracker") or ""))
        src_port = str(r.get("src_port") or "0")
        tcp_flags = str(r.get("tcp_flags") or "")
        fw_host = str(r.get("host") or "").strip()

        key = (src_ip, dst_ip, dst_port, iface, tracker, sub_type)
        bucket = grouped.get(key)
        if bucket is None:
            ident = dhcp_identities.get(src_ip)
            iface_label, expected_role = role_tuple(roles, iface)
            bucket = {
                "src_ip": src_ip,
                "src_identity": format_identity_label(ident),
                "src_mac_vendor": ident[2] if ident else "",
                "src_ports": [],
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "proto": proto,
                "sub_type": sub_type,
                "action": action,
                "interface": iface,
                "interface_label": iface_label,
                "direction": direction,
                "rule_tracker": tracker,
                "tcp_flags": tcp_flags,
                "total_hits": 0,
                "source_outside_interface_subnet": direction == "in"
                and is_ip_outside_subnet(src_ip, expected_role),
                "dst_is_firewall_gateway": dst_ip in gateways
                or (bool(fw_host) and dst_ip == fw_host),
            }
            grouped[key] = bucket

        bucket["total_hits"] += hits
        if src_port != "0" and src_port not in bucket["src_ports"] and len(bucket["src_ports"]) < 5:
            bucket["src_ports"].append(src_port)

    grouped_list = sorted(grouped.values(), key=lambda x: x["total_hits"], reverse=True)
    return {
        "window_hours": hours,
        "count": len(records),
        "grouped_flows": grouped_list[:40],
        "events": records[:20],
    }
