"""Strictly read-only SOC Tool Layer for the XSenseBot Web UI Assistant.

Migrates and extends the Loki analytics originally in `hermes_skill/query_pfsense_loki.py`
with native full-stack access to Endpoint Agents, Network Inventory, Suppression Rules,
and SQLite AI Reports, enforcing zero mutations, zero secret exposure, and payload
truncation budgets safe for local 8k-16k LLMs.
"""

from __future__ import annotations

import ipaddress
import json
import logging
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
from runtime_store import RuntimeStore
from src.geoip import resolve_geoip_batch as _analyzer_resolve_geoip_batch
from src.known_endpoint_rules import KnownEndpointRulesStore
from src.known_flows import KnownFlowsStore
from src.known_fritzbox_rules import KnownFritzBoxRulesStore
from src.network_context import (
    InterfaceRole,
    format_rule_tracker,
    is_ip_outside_subnet,
    lookup_mac_vendor,
    parse_interface_context,
)

from .loki_reader import (
    _resolve_ptr_batch,
    check_loki_ready,
    fetch_discovered_devices,
    fetch_endpoint_agents,
)

logger = logging.getLogger("xsensemon.chat_tools")

MAX_TOOL_OUTPUT_CHARS = 12_000


class LokiQueryError(RuntimeError):
    """Raised when Loki cannot be reached or returns an invalid response."""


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


# ---------------------------------------------------------------------------
# Helpers migrated & adapted from hermes_skill/query_pfsense_loki.py
# ---------------------------------------------------------------------------


def resolve_geoip_batch(ips: list[str], timeout: float = 5.0) -> dict[str, dict[str, str]]:
    """Resolve Country, City, ISP, and ASN dicts for a list of IP strings."""
    info_map = _analyzer_resolve_geoip_batch(ips, timeout=timeout)
    return {
        ip: {
            "country": info.country,
            "country_code": info.country_code,
            "city": info.city,
            "isp": info.isp,
            "asn": info.asn,
        }
        for ip, info in info_map.items()
    }


def _parse_gateway_set(raw: str | None) -> set[str]:
    if not raw:
        return set()
    return {item.strip() for item in raw.replace(";", ",").split(",") if item.strip()}


def _build_dhcp_identities(records: list[dict[str, Any]]) -> dict[str, tuple[str, str, str]]:
    """Map src_ip -> (hostname, mac, mac_vendor) from tier_0_dhcp_identity Loki records."""
    identities: dict[str, tuple[str, str, str]] = {}
    for rec in records:
        ip = str(rec.get("src_ip") or "").strip()
        if not ip or ip == "unknown":
            continue
        hostname = str(rec.get("client_hostname") or "").strip()
        mac = str(rec.get("client_mac") or "").strip().lower()
        vendor = lookup_mac_vendor(mac) if mac else ""
        if hostname or mac:
            identities[ip] = (hostname, mac, vendor)
    return identities


def _apply_ptr_to_identities(
    identities: dict[str, tuple[str, str, str]],
    candidate_ips: list[str],
    *,
    resolve_ptr: bool,
) -> None:
    if not resolve_ptr:
        return
    missing_ips = [
        ip
        for ip in dict.fromkeys(candidate_ips)
        if ip and ip != "unknown" and not (identities.get(ip) and identities[ip][0])
    ]
    if not missing_ips:
        return
    ptr_map = _resolve_ptr_batch(missing_ips[:32], wait_timeout=0.8)
    for ip, hostname in ptr_map.items():
        if not hostname:
            continue
        existing = identities.get(ip)
        if existing:
            identities[ip] = (hostname, existing[1], existing[2])
        else:
            identities[ip] = (hostname, "", "")


def _format_identity_label(identity: tuple[str, str, str] | None) -> str:
    if not identity:
        return ""
    host_v, mac_v, vendor_v = identity
    mac_part = f"{mac_v} · {vendor_v}" if (mac_v and vendor_v) else mac_v
    if host_v and mac_part:
        return f"{host_v} | {mac_part}"
    return host_v or mac_part


def _role_tuple(
    roles: dict[str, InterfaceRole], iface: str
) -> tuple[str, InterfaceRole | None]:
    role = roles.get(iface)
    if role is None:
        return iface, None
    return role.display_label(), role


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
    if start_ns is None or end_ns is None:
        end_dt = datetime.now(tz=UTC)
        start_dt = end_dt - timedelta(hours=max(1, hours))
        eff_start_ns = int(start_dt.timestamp() * 1e9)
        eff_end_ns = int(end_dt.timestamp() * 1e9)
    else:
        eff_start_ns = start_ns
        eff_end_ns = end_ns

    params = {
        "query": logql,
        "start": str(eff_start_ns),
        "end": str(eff_end_ns),
        "limit": str(limit),
        "direction": "backward",
    }
    url = f"{loki_url.rstrip('/')}/loki/api/v1/query_range"

    try:
        with httpx.Client(timeout=15.0) as client:
            resp = client.get(url, params=params, headers={"Accept": "application/json"})
            resp.raise_for_status()
            payload = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise LokiQueryError(f"Failed to query Loki at {loki_url}: {exc}") from exc

    records: list[dict[str, Any]] = []
    for stream in payload.get("data", {}).get("result", []):
        labels = stream.get("stream", {})
        for ts_ns, raw_line in stream.get("values", []):
            try:
                entry = json.loads(raw_line)
                if not isinstance(entry, dict):
                    entry = {"raw_log": str(raw_line)}
            except (json.JSONDecodeError, TypeError):
                entry = {"raw_log": str(raw_line)}

            entry["_timestamp_utc"] = datetime.fromtimestamp(
                int(ts_ns) / 1e9, tz=UTC
            ).isoformat()
            entry.setdefault("security_tier", labels.get("security_tier", "unknown"))
            records.append(entry)

    return records


def query_loki_paginated(
    loki_url: str,
    logql: str,
    *,
    hours: int = 24,
    page_limit: int = 4000,
    max_pages: int = 10,
) -> tuple[list[dict[str, Any]], bool]:
    """Fetch records across multiple backward pages when a single Loki query hits `page_limit`."""
    all_records: list[dict[str, Any]] = []
    first_page = query_loki(loki_url, logql, hours=hours, limit=page_limit)
    all_records.extend(first_page)

    if len(first_page) < page_limit or max_pages <= 1:
        return all_records, len(first_page) >= page_limit and max_pages <= 1

    end_dt = datetime.now(tz=UTC)
    window_start_ns = int((end_dt - timedelta(hours=max(1, hours))).timestamp() * 1e9)

    def _oldest_ts_ns(page: list[dict[str, Any]]) -> int | None:
        ts_ns_vals: list[int] = []
        for item in page:
            ts_str = item.get("_timestamp_utc")
            if not ts_str:
                continue
            try:
                ts_ns_vals.append(int(datetime.fromisoformat(str(ts_str)).timestamp() * 1e9))
            except ValueError:
                continue
        return min(ts_ns_vals) if ts_ns_vals else None

    prev_end_ns = int(end_dt.timestamp() * 1e9)
    last_page = first_page
    pages_fetched = 1

    while pages_fetched < max_pages and len(last_page) >= page_limit:
        oldest_ns = _oldest_ts_ns(last_page)
        if oldest_ns is None:
            return all_records, True
        next_end_ns = min(oldest_ns - 1, prev_end_ns - 1)
        if next_end_ns <= window_start_ns:
            return all_records, False

        page = query_loki(
            loki_url,
            logql,
            hours=hours,
            limit=page_limit,
            start_ns=window_start_ns,
            end_ns=next_end_ns,
        )
        if not page:
            return all_records, False
        all_records.extend(page)
        prev_end_ns = next_end_ns
        last_page = page
        pages_fetched += 1

    hit_cap = len(last_page) >= page_limit and pages_fetched >= max_pages
    return all_records, hit_cap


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
    roles = parse_interface_context(str(ctx.raw_settings.get("pfsense_interface_context") or ""))
    gateways = _parse_gateway_set(str(ctx.raw_settings.get("pfsense_gateway_ips") or ""))
    resolve_ptr = bool(ctx.raw_settings.get("enable_ptr_fallback", True))
    enrich_geoip = include_geoip and bool(ctx.raw_settings.get("enable_geoip", True))

    dhcp_records = query_loki(
        ctx.loki_url, '{app="pfsense", security_tier="tier_0_dhcp_identity"}', hours=hours, limit=1000
    )
    tier1_records = query_loki(
        ctx.loki_url,
        '{app="pfsense", security_tier="tier_1_outbound_suspicious"}',
        hours=hours,
        limit=3000,
    )
    tier2_records = query_loki(
        ctx.loki_url, '{app="pfsense", security_tier="tier_2_access_and_auth"}', hours=hours, limit=500
    )
    ai_records = query_loki(
        ctx.loki_url, '{app="pfsense", security_tier="ai_report"}', hours=hours, limit=50
    )
    tier3_records, tier3_truncated = query_loki_paginated(
        ctx.loki_url,
        '{app="pfsense", security_tier="tier_3_wan_blocked"}',
        hours=hours,
        page_limit=4000,
        max_pages=max(1, min(max_tier3_pages, 10)),
    )

    dhcp_identities = _build_dhcp_identities(dhcp_records)
    _apply_ptr_to_identities(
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
            id_label = _format_identity_label(ident)
            src_label = f"{src_ip} ({id_label})" if id_label else src_ip
            iface_label, expected_role = _role_tuple(roles, iface)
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
        resolve_geoip_batch([ip for ip, _ in sorted_tier3]) if enrich_geoip else {}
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
) -> dict[str, Any]:
    """Inspect all firewall, DHCP, and endpoint-correlated telemetry for a specific IP."""
    clean_ip = str(ip or "").strip()
    try:
        addr = ipaddress.ip_address(clean_ip)
        safe_ip = str(addr)
    except ValueError as exc:
        raise ValueError(f"Invalid IP address: '{ip}'") from exc

    roles = parse_interface_context(str(ctx.raw_settings.get("pfsense_interface_context") or ""))
    gateways = _parse_gateway_set(str(ctx.raw_settings.get("pfsense_gateway_ips") or ""))
    resolve_ptr = bool(ctx.raw_settings.get("enable_ptr_fallback", True))
    enrich_geoip = include_geoip and bool(ctx.raw_settings.get("enable_geoip", True))

    logql = f'{{app="pfsense"}} |= "{safe_ip}"'
    records = query_loki(ctx.loki_url, logql, hours=hours, limit=1000)
    geoip_info = resolve_geoip_batch([safe_ip]).get(safe_ip, {}) if enrich_geoip else {}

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
        known_hostname = _resolve_ptr_batch([safe_ip], wait_timeout=0.5).get(safe_ip, "")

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


def build_outbound_anomalies(ctx: ChatToolContext, *, hours: int = 24) -> dict[str, Any]:
    """List and group Tier 1 suspicious outbound and internal lateral movement events."""
    roles = parse_interface_context(str(ctx.raw_settings.get("pfsense_interface_context") or ""))
    gateways = _parse_gateway_set(str(ctx.raw_settings.get("pfsense_gateway_ips") or ""))
    resolve_ptr = bool(ctx.raw_settings.get("enable_ptr_fallback", True))

    dhcp_records = query_loki(
        ctx.loki_url, '{app="pfsense", security_tier="tier_0_dhcp_identity"}', hours=hours, limit=1000
    )
    dhcp_identities = _build_dhcp_identities(dhcp_records)

    records = query_loki(
        ctx.loki_url, '{app="pfsense", security_tier="tier_1_outbound_suspicious"}', hours=hours, limit=2000
    )
    _apply_ptr_to_identities(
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
            iface_label, expected_role = _role_tuple(roles, iface)
            bucket = {
                "src_ip": src_ip,
                "src_identity": _format_identity_label(ident),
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


def build_fritzbox_summary(
    ctx: ChatToolContext,
    *,
    hours: int = 24,
    include_geoip: bool = True,
) -> dict[str, Any]:
    """Produce a structured AVM FRITZ!Box security summary from Loki `{app="fritzbox"}`."""
    enrich_geoip = include_geoip and bool(ctx.raw_settings.get("enable_geoip", True))
    auth_records = query_loki(ctx.loki_url, '{app="fritzbox", category="auth"}', hours=hours, limit=1000)
    device_records = query_loki(ctx.loki_url, '{app="fritzbox", category="device"}', hours=hours, limit=2000)
    exposure_records = query_loki(ctx.loki_url, '{app="fritzbox", category="exposure"}', hours=hours, limit=1000)
    wan_records = query_loki(ctx.loki_url, '{app="fritzbox", category="wan"}', hours=hours, limit=2000)
    ai_records = query_loki(ctx.loki_url, '{app="fritzbox", security_tier="ai_report"}', hours=hours, limit=50)

    router_name = "fritzbox"
    router_model = "AVM FRITZ!Box"
    firmware = ""
    public_ip = ""
    wan_status = ""
    peak_up = 0.0
    peak_down = 0.0

    for r in wan_records + device_records + exposure_records + auth_records:
        if r.get("router_name"):
            router_name = str(r["router_name"])
        if r.get("router_model"):
            router_model = str(r["router_model"])
        if r.get("firmware_version"):
            firmware = str(r["firmware_version"])
        if r.get("public_ip"):
            public_ip = str(r["public_ip"])
        if r.get("wan_status"):
            wan_status = str(r["wan_status"])
        try:
            peak_up = max(peak_up, float(r.get("upload_mbps") or 0.0))
            peak_down = max(peak_down, float(r.get("download_mbps") or 0.0))
        except (TypeError, ValueError):
            pass

    auth_ips = sorted(
        {
            str(r.get("src_ip"))
            for r in auth_records
            if r.get("src_ip") and r.get("severity_hint") != "info"
        }
    )
    geo_candidates = list(auth_ips)
    if public_ip:
        geo_candidates.append(public_ip)
    geo_map = resolve_geoip_batch(geo_candidates) if (enrich_geoip and geo_candidates) else {}

    auth_findings = [
        {
            "timestamp": r.get("_timestamp_utc"),
            "sub_type": r.get("sub_type"),
            "src_ip": r.get("src_ip"),
            "geoip": geo_map.get(str(r.get("src_ip") or ""), {}),
            "user": r.get("user"),
            "hits": int(r.get("hit_count") or 1),
            "raw_log": r.get("raw_log"),
        }
        for r in auth_records
        if r.get("severity_hint") != "info"
    ]
    new_devices = [
        {
            "timestamp": r.get("_timestamp_utc"),
            "sub_type": r.get("sub_type"),
            "hostname": r.get("src_host"),
            "mac": r.get("src_mac"),
            "mac_vendor": lookup_mac_vendor(str(r.get("src_mac") or "")),
            "ip": r.get("src_ip"),
            "is_guest": bool(r.get("is_guest", False)),
            "interface_type": r.get("interface_type"),
        }
        for r in device_records
        if r.get("sub_type") in {"device_new", "guest_device_new", "guest_wifi_join"}
    ]
    exposure_changes = [
        {
            "timestamp": r.get("_timestamp_utc"),
            "sub_type": r.get("sub_type"),
            "action": r.get("action"),
            "dst_ip": r.get("dst_ip"),
            "port": r.get("port"),
            "internal_port": r.get("internal_port"),
            "proto": r.get("proto"),
            "description": r.get("mapping_description"),
            "raw_log": r.get("raw_log"),
        }
        for r in exposure_records
        if r.get("sub_type") not in {"port_mapping_baseline", "posture_baseline"}
    ]
    wan_anomalies = [
        {
            "timestamp": r.get("_timestamp_utc"),
            "sub_type": r.get("sub_type"),
            "severity_hint": r.get("severity_hint"),
            "public_ip": r.get("public_ip"),
            "upload_mbps": r.get("upload_mbps"),
            "download_mbps": r.get("download_mbps"),
            "raw_log": r.get("raw_log"),
        }
        for r in wan_records
        if r.get("sub_type")
        not in {"wan_baseline", "wan_telemetry", "wan_link_up", "wan_connected", "dsl_sync_ok"}
    ]

    return {
        "window_hours": hours,
        "router": {
            "router_name": router_name,
            "router_model": router_model,
            "firmware_version": firmware,
            "wan_status": wan_status,
            "latest_public_ip": public_ip,
            "public_ip_geoip": geo_map.get(public_ip, {}),
            "peak_upload_mbps": round(peak_up, 2),
            "peak_download_mbps": round(peak_down, 2),
        },
        "auth_anomalies": auth_findings[:30],
        "new_or_guest_devices": new_devices[:30],
        "exposure_changes": exposure_changes[:30],
        "wan_anomalies": wan_anomalies[:30],
        "recent_ai_reports": [
            {
                "timestamp": r.get("_timestamp_utc"),
                "severity": r.get("severity"),
                "title": r.get("title"),
                "summary": r.get("executive_summary"),
            }
            for r in ai_records[:10]
        ],
    }


def build_fritzbox_devices(ctx: ChatToolContext, *, hours: int = 168) -> dict[str, Any]:
    """List observed LAN, Wi-Fi, and Guest devices from `{app="fritzbox", category="device"}`."""
    records = query_loki(ctx.loki_url, '{app="fritzbox", category="device"}', hours=hours, limit=4000)
    by_mac: dict[str, dict[str, Any]] = {}
    for r in reversed(records):
        mac = str(r.get("src_mac") or "").strip().lower()
        key = mac or str(r.get("src_ip") or "unknown")
        by_mac[key] = {
            "mac": mac,
            "mac_vendor": lookup_mac_vendor(mac) if mac else "",
            "ip": str(r.get("src_ip") or ""),
            "hostname": str(r.get("src_host") or ""),
            "interface_type": str(r.get("interface_type") or ""),
            "is_guest": bool(r.get("is_guest", False)),
            "last_event": str(r.get("sub_type") or ""),
            "last_seen": r.get("_timestamp_utc"),
        }
    devices = sorted(by_mac.values(), key=lambda d: (d["is_guest"], d["hostname"] or d["ip"]))
    return {
        "window_hours": hours,
        "devices_count": len(devices),
        "devices": devices[:80],
    }


def build_fritzbox_exposure(ctx: ChatToolContext, *, hours: int = 168) -> dict[str, Any]:
    """Inspect FRITZ!Box port forwarding, UPnP, DMZ, remote access, and firmware events."""
    records = query_loki(ctx.loki_url, '{app="fritzbox", category="exposure"}', hours=hours, limit=2000)
    events = [
        {
            "timestamp": r.get("_timestamp_utc"),
            "sub_type": r.get("sub_type"),
            "severity_hint": r.get("severity_hint"),
            "action": r.get("action"),
            "dst_ip": r.get("dst_ip"),
            "port": r.get("port"),
            "internal_port": r.get("internal_port"),
            "proto": r.get("proto"),
            "mapping_description": r.get("mapping_description"),
            "raw_log": str(r.get("raw_log") or "")[:180],
        }
        for r in records
    ]
    return {
        "window_hours": hours,
        "events_count": len(events),
        "exposure_events": events[:60],
    }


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


# ---------------------------------------------------------------------------
# Tool Registry, Dynamic Filtering & Payload Budget Guardrails
# ---------------------------------------------------------------------------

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

_TOOLS_BY_NAME: dict[str, ToolDefinition] = {t.name: t for t in ALL_TOOL_DEFINITIONS}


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


def _clamp_int(value: Any, default: int, minimum: int, maximum: int) -> int:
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
