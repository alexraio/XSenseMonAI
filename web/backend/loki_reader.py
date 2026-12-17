"""Loki query helpers for dashboard KPIs, passive syslog discovery, and report backfill."""

from __future__ import annotations

import concurrent.futures
import hashlib
import ipaddress
import json
import logging
import re
import socket
import threading
import time
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any

import httpx
from runtime_store import RuntimeStore
from src.device_identity import (
    DeviceIdentityStore,
    is_private_ip,
    normalize_hostname,
    normalize_mac,
)
from src.known_endpoint_rules import (
    KnownEndpointRule,
    KnownEndpointRulesStore,
    build_endpoint_rule_suggestions,
)
from src.known_flows import (
    KnownFlowRule,
    KnownFlowsStore,
    build_flow_suggestions,
)
from src.known_fritzbox_rules import (
    KnownFritzBoxRule,
    KnownFritzBoxRulesStore,
    build_fritzbox_rule_suggestions,
)
from src.models import (
    EndpointAnomalySummary,
    FritzBoxAnomalySummary,
    NormalizedLogEvent,
    OutboundAnomalySummary,
)
from src.network_context import lookup_mac_vendor, parse_interface_context

logger = logging.getLogger("xsensemon.loki_reader")


_DOCKER_DESKTOP_NAT_NET = ipaddress.ip_network("192.168.65.0/24")
_RFC3164_HOST_RE = re.compile(
    r"^<\d{1,3}>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+(?P<host>[^\s:]+)"
)
_RFC5424_HOST_RE = re.compile(r"^<\d{1,3}>\d+\s+\S+\s+(?P<host>\S+)")


@lru_cache(maxsize=1)
def _get_container_bridge_gateways() -> frozenset[str]:
    """Read Linux container default gateway IP(s) from `/proc/net/route` if available."""
    gateways: set[str] = set()
    route_path = Path("/proc/net/route")
    if not route_path.is_file():
        return frozenset()
    try:
        for line in route_path.read_text(encoding="utf-8").splitlines()[1:]:
            cols = line.split()
            if len(cols) >= 3 and cols[1] == "00000000":
                gw_int = int(cols[2], 16)
                gw_ip = str(ipaddress.IPv4Address(socket.ntohl(gw_int)))
                if gw_ip != "0.0.0.0":
                    gateways.add(gw_ip)
    except (OSError, ValueError):
        return frozenset()
    return frozenset(gateways)


def _is_docker_nat_or_bridge_ip(ip_str: str) -> bool:
    """Return True for Docker Desktop NAT proxy (`192.168.65.0/24`), loopback, or bridge gateways."""
    cleaned = ip_str.strip()
    if not cleaned:
        return False
    if cleaned in _get_container_bridge_gateways():
        return True
    try:
        addr = ipaddress.ip_address(cleaned)
        if addr.is_loopback:
            return True
        return isinstance(addr, ipaddress.IPv4Address) and addr in _DOCKER_DESKTOP_NAT_NET
    except ValueError:
        return False


def _extract_syslog_header_host(raw_log: str) -> str:
    """Extract the originating host/IP from an RFC 3164 or RFC 5424 syslog header."""
    text = raw_log.strip()
    if not text:
        return ""
    for pattern in (_RFC5424_HOST_RE, _RFC3164_HOST_RE):
        match = pattern.match(text)
        if match:
            candidate = match.group("host").strip()
            if candidate not in {"-", "localhost", "unknown"}:
                return candidate
    return ""


def _is_private_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return addr.is_private or addr.is_loopback or addr.is_link_local
    except ValueError:
        return False


def _guess_slash24(ip_str: str) -> str:
    try:
        addr = ipaddress.ip_address(ip_str)
        if isinstance(addr, ipaddress.IPv4Address) and addr.is_private:
            net = ipaddress.ip_network(f"{addr}/24", strict=False)
            return str(net)
    except ValueError:
        pass
    return ""


def check_loki_ready(loki_url: str, timeout: float = 3.0) -> bool:
    """Return True when Loki `/ready` responds HTTP 200."""
    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.get(f"{loki_url.rstrip('/')}/ready")
            return resp.status_code == 200
    except httpx.HTTPError:
        return False


def _query_loki_range(
    loki_url: str,
    query: str,
    start: datetime,
    end: datetime,
    limit: int = 2000,
    timeout: float = 10.0,
) -> list[dict[str, Any]]:
    params = {
        "query": query,
        "start": str(int(start.timestamp() * 1e9)),
        "end": str(int(end.timestamp() * 1e9)),
        "limit": limit,
        "direction": "backward",
    }
    with httpx.Client(timeout=timeout) as client:
        resp = client.get(f"{loki_url.rstrip('/')}/loki/api/v1/query_range", params=params)
        resp.raise_for_status()
        data = resp.json()
    return list(data.get("data", {}).get("result", []))


def fetch_dashboard_overview(
    loki_url: str,
    *,
    router_source: str = "pfsense",
    hours: int = 24,
) -> dict[str, Any]:
    """Compute 24h KPIs and hourly bucket series from Loki without heavy log scans."""
    now = datetime.now(tz=UTC)
    start = now - timedelta(hours=max(1, hours))

    buckets: dict[str, dict[str, Any]] = {}
    cursor = start.replace(minute=0, second=0, microsecond=0)
    end_bucket = now.replace(minute=0, second=0, microsecond=0)
    while cursor <= end_bucket:
        key = cursor.isoformat()
        label = cursor.strftime("%H:00") if hours <= 24 else cursor.strftime("%m-%d %H:00")
        buckets[key] = {
            "bucket": label,
            "timestamp": key,
            "tier1": 0,
            "tier2": 0,
            "tier3": 0,
            "fritzbox": 0,
            "endpoint": 0,
        }
        cursor += timedelta(hours=1)

    loki_ready = check_loki_ready(loki_url)
    totals = {
        "total_events": 0,
        "tier1_events": 0,
        "tier2_events": 0,
        "tier3_blocks": 0,
        "fritzbox_events": 0,
        "endpoint_events": 0,
        "last_event_at": None,
    }

    if not loki_ready:
        return {
            "loki_ready": False,
            "router_source": router_source,
            "hours": hours,
            "kpis": totals,
            "hourly_series": list(buckets.values()),
        }

    latest_ts: datetime | None = None

    def _ingest_streams(streams: list[dict[str, Any]], stream_kind: str) -> None:
        nonlocal latest_ts
        for stream in streams:
            labels = stream.get("stream", {})
            tier = str(labels.get("security_tier", ""))
            for ts_ns_str, raw_line in stream.get("values", []):
                try:
                    ts_dt = datetime.fromtimestamp(int(ts_ns_str) / 1e9, tz=UTC)
                except (ValueError, TypeError):
                    continue
                if latest_ts is None or ts_dt > latest_ts:
                    latest_ts = ts_dt

                try:
                    parsed = json.loads(raw_line)
                    if not isinstance(parsed, dict):
                        parsed = {}
                except json.JSONDecodeError:
                    parsed = {}

                if parsed.get("event_type") == "ai_security_report" or tier == "ai_report":
                    continue

                hits = max(1, int(parsed.get("hit_count") or 1))
                bucket_key = ts_dt.replace(minute=0, second=0, microsecond=0).isoformat()
                totals["total_events"] += hits

                if stream_kind == "pfsense":
                    if tier == "tier_1_outbound_suspicious":
                        totals["tier1_events"] += hits
                        if bucket_key in buckets:
                            buckets[bucket_key]["tier1"] += hits
                    elif tier == "tier_2_access_and_auth":
                        totals["tier2_events"] += hits
                        if bucket_key in buckets:
                            buckets[bucket_key]["tier2"] += hits
                    elif tier == "tier_3_wan_blocked":
                        totals["tier3_blocks"] += hits
                        if bucket_key in buckets:
                            buckets[bucket_key]["tier3"] += hits
                elif stream_kind == "fritzbox":
                    totals["fritzbox_events"] += hits
                    if bucket_key in buckets:
                        buckets[bucket_key]["fritzbox"] += hits
                elif stream_kind == "endpoint":
                    totals["endpoint_events"] += hits
                    if bucket_key in buckets:
                        buckets[bucket_key]["endpoint"] += hits

    queries = [
        ('{app="pfsense", security_tier=~"tier_1_outbound_suspicious|tier_2_access_and_auth"}', "pfsense", 2000),
        ('{app="pfsense", security_tier="tier_3_wan_blocked"}', "pfsense", 3000),
        ('{app="fritzbox"}', "fritzbox", 1500),
        ('{app="endpoint_audit"}', "endpoint", 1500),
    ]
    for query, kind, limit in queries:
        try:
            streams = _query_loki_range(loki_url, query, start, now, limit=limit)
            _ingest_streams(streams, kind)
        except Exception as exc:  # noqa: BLE001
            logger.debug("Loki query '%s' failed: %s", query, exc)

    if latest_ts is not None:
        totals["last_event_at"] = latest_ts.isoformat()

    return {
        "loki_ready": True,
        "router_source": router_source,
        "hours": hours,
        "kpis": totals,
        "hourly_series": list(buckets.values()),
    }


_IGNORED_DISCOVERY_IFACES = {
    "unknown",
    "dhcp",
    "mgmt",
    "lo0",
    "pflog0",
    "pfsync0",
    "enc0",
}


def _parse_configured_interface_names(interface_context: str) -> set[str]:
    names: set[str] = set()
    for chunk in interface_context.replace("\n", ",").replace(";", ",").split(","):
        cleaned = chunk.strip()
        if not cleaned:
            continue
        iface = cleaned.split(":", 1)[0].strip().lower()
        if iface:
            names.add(iface)
    return names


def discover_pfsense_syslog(
    loki_url: str,
    *,
    lookback_minutes: int = 15,
    configured_interface_context: str = "",
) -> dict[str, Any]:
    """Inspect per-tier `{app="pfsense"}` streams to detect interfaces, gateways, and Double-NAT DMZ."""
    now = datetime.now(tz=UTC)
    start = now - timedelta(minutes=max(1, lookback_minutes))
    configured_ifaces = _parse_configured_interface_names(configured_interface_context)

    if not check_loki_ready(loki_url):
        return {
            "loki_ready": False,
            "events_seen": 0,
            "gateway_ips": [],
            "docker_nat_host_ignored": "",
            "wan_ip_candidates": [],
            "interfaces": [],
            "unconfigured_count": 0,
            "suggested_wan_interfaces": [],
            "suggested_interface_context": "",
            "double_nat_detected": False,
            "dmz_subnet_guess": "",
        }

    tier_queries = (
        '{app="pfsense", security_tier="tier_0_dhcp_identity"}',
        '{app="pfsense", security_tier="tier_1_outbound_suspicious"}',
        '{app="pfsense", security_tier="tier_2_access_and_auth"}',
        '{app="pfsense", security_tier="tier_3_wan_blocked"}',
    )
    streams: list[dict[str, Any]] = []
    any_query_ok = False
    last_error = ""
    for query in tier_queries:
        try:
            streams.extend(_query_loki_range(loki_url, query, start, now, limit=500))
            any_query_ok = True
        except Exception as exc:  # noqa: BLE001
            last_error = str(exc)
            logger.debug("Discovery query '%s' failed: %s", query, exc)

    if not any_query_ok:
        logger.warning("Passive pfSense discovery queries failed: %s", last_error)
        return {
            "loki_ready": False,
            "events_seen": 0,
            "gateway_ips": [],
            "docker_nat_host_ignored": "",
            "wan_ip_candidates": [],
            "interfaces": [],
            "unconfigured_count": 0,
            "suggested_wan_interfaces": [],
            "suggested_interface_context": "",
            "double_nat_detected": False,
            "dmz_subnet_guess": "",
            "error": last_error,
        }

    gateway_ips: set[str] = set()
    docker_nat_host_ignored = ""
    wan_ip_candidates: set[str] = set()
    iface_stats: dict[str, dict[str, Any]] = defaultdict(
        lambda: {
            "interface": "",
            "event_count": 0,
            "directions": set(),
            "actions": set(),
            "sample_src_ips": [],
            "sample_dst_ips": [],
            "inbound_public_to_private": False,
            "inbound_rfc1918_to_rfc1918_default_deny": False,
            "dmz_ip_candidates": [],
            "distinct_hosts": set(),
            "dhcp_subnets": Counter(),
            "lan_subnets": Counter(),
        }
    )

    events_seen = 0
    for stream in streams:
        labels = stream.get("stream", {})
        tier = str(labels.get("security_tier") or "")
        if tier == "ai_report":
            continue
        for _, raw_line in stream.get("values", []):
            try:
                parsed = json.loads(raw_line)
                if not isinstance(parsed, dict):
                    continue
            except json.JSONDecodeError:
                continue
            if parsed.get("event_type") == "ai_security_report":
                continue

            events_seen += 1
            host = str(parsed.get("host") or "").strip()
            if host and host not in {"unknown", "localhost"}:
                if _is_docker_nat_or_bridge_ip(host):
                    if not docker_nat_host_ignored:
                        docker_nat_host_ignored = host
                else:
                    try:
                        ipaddress.ip_address(host)
                        gateway_ips.add(host)
                    except ValueError:
                        pass

            header_host = _extract_syslog_header_host(str(parsed.get("raw_log") or ""))
            if header_host:
                try:
                    ipaddress.ip_address(header_host)
                    if not _is_docker_nat_or_bridge_ip(header_host):
                        gateway_ips.add(header_host)
                except ValueError:
                    try:
                        resolved_ip = socket.gethostbyname(header_host)
                        if _is_private_ip(resolved_ip) and not _is_docker_nat_or_bridge_ip(
                            resolved_ip
                        ):
                            gateway_ips.add(resolved_ip)
                    except OSError:
                        pass

            iface = str(parsed.get("interface") or "").strip().lower()
            if not iface or iface in _IGNORED_DISCOVERY_IFACES or iface.startswith("smoke"):
                continue

            stat = iface_stats[iface]
            stat["interface"] = iface
            stat["event_count"] += int(parsed.get("hit_count") or 1)
            direction = str(parsed.get("direction") or "").lower()
            action = str(parsed.get("action") or "").lower()
            src_ip = str(parsed.get("src_ip") or "")
            dst_ip = str(parsed.get("dst_ip") or "")
            rule_tracker = str(parsed.get("rule_tracker") or "")
            ev_tier = str(parsed.get("security_tier") or tier)

            if direction and direction != "unknown":
                stat["directions"].add(direction)
            if action and action != "unknown":
                stat["actions"].add(action)
            if (
                src_ip
                and src_ip != "unknown"
                and src_ip not in stat["sample_src_ips"]
                and len(stat["sample_src_ips"]) < 5
            ):
                stat["sample_src_ips"].append(src_ip)
            if (
                dst_ip
                and dst_ip != "unknown"
                and dst_ip not in stat["sample_dst_ips"]
                and len(stat["sample_dst_ips"]) < 5
            ):
                stat["sample_dst_ips"].append(dst_ip)

            src_priv = _is_private_ip(src_ip)
            dst_priv = _is_private_ip(dst_ip)

            if ev_tier == "tier_0_dhcp_identity" and src_priv:
                stat["distinct_hosts"].add(src_ip)
                subnet = _guess_slash24(src_ip)
                if subnet:
                    stat["dhcp_subnets"][subnet] += 1
            elif direction == "in" and not src_priv and dst_priv:
                stat["inbound_public_to_private"] = True
                stat["dmz_ip_candidates"].append(dst_ip)
            elif (
                direction == "in"
                and src_priv
                and dst_priv
                and action == "block"
                and rule_tracker == "1000000103"
            ):
                stat["inbound_rfc1918_to_rfc1918_default_deny"] = True
                stat["dmz_ip_candidates"].append(dst_ip)
            elif direction == "in" and src_priv:
                stat["distinct_hosts"].add(src_ip)
                subnet = _guess_slash24(src_ip)
                if subnet:
                    stat["lan_subnets"][subnet] += 1

    interfaces_out: list[dict[str, Any]] = []
    suggested_wan: list[str] = []
    context_entries: list[str] = []
    double_nat_detected = False
    dmz_subnet_guess = ""
    unconfigured_count = 0

    for iface, st in sorted(iface_stats.items(), key=lambda kv: kv[1]["event_count"], reverse=True):
        is_wan_candidate = (
            st["inbound_public_to_private"]
            or st["inbound_rfc1918_to_rfc1918_default_deny"]
            or iface in {"wan", "pppoe0", "igc0", "igb0", "em0", "vtnet0"}
        )
        if st["inbound_public_to_private"] or st["inbound_rfc1918_to_rfc1918_default_deny"]:
            double_nat_detected = True
            if iface not in suggested_wan:
                suggested_wan.append(iface)
            for cand_ip in st["dmz_ip_candidates"]:
                if _is_private_ip(cand_ip):
                    wan_ip_candidates.add(cand_ip)
                guess = _guess_slash24(cand_ip)
                if guess and not dmz_subnet_guess:
                    dmz_subnet_guess = guess

        distinct_count = len(st["distinct_hosts"])
        cidr_confidence = "none"
        if is_wan_candidate:
            role_label = "WAN"
            cidr = dmz_subnet_guess if st["dmz_ip_candidates"] else ""
            if cidr:
                cidr_confidence = "high"
            if iface not in suggested_wan and iface in {"wan", "pppoe0", "igc0", "igb0", "em0", "vtnet0"}:
                suggested_wan.append(iface)
        else:
            role_label = f"VLAN_{iface.split('.')[-1]}" if "." in iface else "LAN"
            if st["dhcp_subnets"]:
                cidr = st["dhcp_subnets"].most_common(1)[0][0]
                cidr_confidence = "dhcp"
            elif st["lan_subnets"]:
                cidr = st["lan_subnets"].most_common(1)[0][0]
                cidr_confidence = "high" if distinct_count >= 3 else "low"
            else:
                cidr = ""

        already_configured = iface in configured_ifaces
        if not already_configured:
            unconfigured_count += 1

        ctx_item = f"{iface}:{role_label}:{cidr}" if cidr else f"{iface}:{role_label}"
        context_entries.append(ctx_item)
        interfaces_out.append(
            {
                "interface": iface,
                "event_count": st["event_count"],
                "distinct_hosts": distinct_count,
                "directions": sorted(st["directions"]),
                "actions": sorted(st["actions"]),
                "sample_src_ips": st["sample_src_ips"],
                "sample_dst_ips": st["sample_dst_ips"],
                "suggested_role": role_label,
                "suggested_cidr": cidr,
                "cidr_confidence": cidr_confidence,
                "already_configured": already_configured,
                "double_nat_suspected": bool(
                    st["inbound_public_to_private"] or st["inbound_rfc1918_to_rfc1918_default_deny"]
                ),
            }
        )

    return {
        "loki_ready": True,
        "events_seen": events_seen,
        "gateway_ips": sorted(gateway_ips),
        "docker_nat_host_ignored": docker_nat_host_ignored,
        "wan_ip_candidates": sorted(wan_ip_candidates),
        "interfaces": interfaces_out,
        "unconfigured_count": unconfigured_count,
        "suggested_wan_interfaces": suggested_wan,
        "suggested_interface_context": ",".join(context_entries),
        "double_nat_detected": double_nat_detected,
        "dmz_subnet_guess": dmz_subnet_guess,
    }


def backfill_reports_from_loki(
    loki_url: str,
    store: RuntimeStore,
    *,
    hours: int = 168,
) -> int:
    """Import historical `{security_tier="ai_report"}` entries from Loki into SQLite if missing."""
    if not check_loki_ready(loki_url):
        return 0
    now = datetime.now(tz=UTC)
    start = now - timedelta(hours=max(1, hours))
    try:
        streams = _query_loki_range(loki_url, '{security_tier="ai_report"}', start, now, limit=200)
    except Exception as exc:  # noqa: BLE001
        logger.debug("Report backfill from Loki failed: %s", exc)
        return 0

    inserted = 0
    for stream in streams:
        labels = stream.get("stream", {})
        app_label = str(labels.get("app") or "pfsense")
        router_source = "fritzbox" if app_label == "fritzbox" else "pfsense"
        for ts_ns_str, raw_line in stream.get("values", []):
            try:
                parsed = json.loads(raw_line)
                if not isinstance(parsed, dict):
                    continue
            except json.JSONDecodeError:
                continue
            try:
                created_dt = datetime.fromtimestamp(int(ts_ns_str) / 1e9, tz=UTC)
            except (ValueError, TypeError):
                created_dt = now

            title = str(parsed.get("title") or "Security Report")
            rid = "loki_" + hashlib.sha1(f"{ts_ns_str}:{title}".encode()).hexdigest()[:12]
            if store.get_ai_report(rid) is not None:
                continue

            store.insert_ai_report(
                report_id=rid,
                created_at=created_dt.isoformat(),
                router_source=router_source,
                severity=str(parsed.get("severity") or "INFO"),
                title=title,
                executive_summary=str(parsed.get("executive_summary") or ""),
                key_findings=[str(x) for x in parsed.get("key_findings") or []],
                recommended_actions=[str(x) for x in parsed.get("recommended_actions") or []],
                suspicious_ips=[str(x) for x in parsed.get("suspicious_ips") or []],
                model_used=str(parsed.get("model_used") or ""),
                input_tokens=int(parsed.get("input_tokens") or 0),
                output_tokens=int(parsed.get("output_tokens") or 0),
                is_read=True,
            )
            inserted += 1
    return inserted


def _classify_agent_status(last_seen_iso: str, now: datetime) -> str:
    if not last_seen_iso:
        return "offline"
    try:
        dt = datetime.fromisoformat(last_seen_iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        age_sec = (now - dt).total_seconds()
        if age_sec <= 900:
            return "online"
        if age_sec <= 86400:
            return "stale"
    except ValueError:
        pass
    return "offline"


def _aggregate_endpoint_hosts(streams: list[dict[str, Any]], now: datetime) -> dict[str, dict[str, Any]]:
    hosts: dict[str, dict[str, Any]] = {}
    for stream in streams:
        labels = stream.get("stream", {})
        stream_host = normalize_hostname(str(labels.get("host") or ""))
        for ts_ns_str, raw_line in stream.get("values", []):
            try:
                parsed = json.loads(raw_line)
                if not isinstance(parsed, dict):
                    continue
            except json.JSONDecodeError:
                continue
            if parsed.get("event_type") == "ai_security_report":
                continue
            try:
                ts_dt = datetime.fromtimestamp(int(ts_ns_str) / 1e9, tz=UTC)
                ts_iso = ts_dt.isoformat()
            except (ValueError, TypeError):
                continue

            host = normalize_hostname(str(parsed.get("host") or stream_host))
            if not host:
                continue

            rec = hosts.get(host)
            if rec is None:
                rec = {
                    "host": host,
                    "host_os": str(parsed.get("host_os") or "unknown").lower(),
                    "host_ips": [],
                    "host_macs": [],
                    "privacy_profile": str(parsed.get("privacy_profile") or "balanced"),
                    "last_seen": ts_iso,
                    "last_heartbeat": "",
                    "event_count": 0,
                    "category_counts": Counter(),
                }
                hosts[host] = rec

            if ts_iso > rec["last_seen"]:
                rec["last_seen"] = ts_iso
                if parsed.get("host_os"):
                    rec["host_os"] = str(parsed["host_os"]).lower()
                if parsed.get("privacy_profile"):
                    rec["privacy_profile"] = str(parsed["privacy_profile"])

            category = str(parsed.get("category") or labels.get("category") or "system").lower()
            hits = max(1, int(parsed.get("hit_count") or 1))
            rec["event_count"] += hits
            rec["category_counts"][category] += hits
            if category == "heartbeat" and (not rec["last_heartbeat"] or ts_iso > rec["last_heartbeat"]):
                rec["last_heartbeat"] = ts_iso

            for ip_val in parsed.get("host_ips") or []:
                ip_str = str(ip_val).strip()
                if ip_str and ip_str not in rec["host_ips"] and is_private_ip(ip_str):
                    rec["host_ips"].append(ip_str)
            src_ip = str(parsed.get("src_ip") or "").strip()
            if src_ip and src_ip not in rec["host_ips"] and is_private_ip(src_ip):
                rec["host_ips"].append(src_ip)
            for mac_val in parsed.get("host_macs") or []:
                mac_str = normalize_mac(str(mac_val))
                if mac_str and mac_str not in rec["host_macs"]:
                    rec["host_macs"].append(mac_str)

    for rec in hosts.values():
        rec["category_counts"] = dict(rec["category_counts"])
        rec["status"] = _classify_agent_status(rec["last_seen"], now)
    return hosts


def fetch_endpoint_agents(loki_url: str, *, hours: int = 168) -> dict[str, Any]:
    """Aggregate connected endpoint audit agents (`{app='endpoint_audit'}`) from Loki."""
    now = datetime.now(tz=UTC)
    start = now - timedelta(hours=max(1, hours))
    if not check_loki_ready(loki_url):
        return {
            "loki_ready": False,
            "hours": hours,
            "summary": {"total": 0, "online": 0, "stale": 0, "offline": 0},
            "agents": [],
        }

    try:
        streams = _query_loki_range(loki_url, '{app="endpoint_audit"}', start, now, limit=2000)
    except Exception as exc:  # noqa: BLE001
        logger.debug("Endpoint agents query failed: %s", exc)
        streams = []

    hosts = _aggregate_endpoint_hosts(streams, now)
    agents = sorted(hosts.values(), key=lambda a: (a["last_seen"], a["host"]), reverse=True)
    summary = {
        "total": len(agents),
        "online": sum(1 for a in agents if a["status"] == "online"),
        "stale": sum(1 for a in agents if a["status"] == "stale"),
        "offline": sum(1 for a in agents if a["status"] == "offline"),
    }
    return {
        "loki_ready": True,
        "hours": hours,
        "summary": summary,
        "agents": agents,
    }


_PTR_EXECUTOR = concurrent.futures.ThreadPoolExecutor(
    max_workers=8, thread_name_prefix="xsm-ptr"
)
_PTR_CACHE: dict[str, tuple[float, str]] = {}
_PTR_CACHE_LOCK = threading.Lock()
_PTR_POSITIVE_TTL_SECONDS = 1800.0
_PTR_NEGATIVE_TTL_SECONDS = 300.0


def clear_ptr_cache() -> None:
    """Clear the in-memory reverse DNS cache (used in tests)."""
    with _PTR_CACHE_LOCK:
        _PTR_CACHE.clear()


def _lookup_single_ptr(ip: str) -> str:
    """Resolve PTR record for `ip` and store result in TTL cache."""
    now_m = time.monotonic()
    try:
        fqdn, _, _ = socket.gethostbyaddr(ip)
        host = normalize_hostname(fqdn)
    except (OSError, ValueError):
        host = ""

    ttl = _PTR_POSITIVE_TTL_SECONDS if host else _PTR_NEGATIVE_TTL_SECONDS
    with _PTR_CACHE_LOCK:
        _PTR_CACHE[ip] = (now_m + ttl, host)
    return host


def _resolve_ptr_batch(ips: list[str], *, wait_timeout: float = 0.5) -> dict[str, str]:
    """Resolve up to 32 private IPs concurrently with strict deadline and TTL caching."""
    results: dict[str, str] = {}
    to_query: list[str] = []
    now_m = time.monotonic()

    with _PTR_CACHE_LOCK:
        for ip in dict.fromkeys(ips):
            if not is_private_ip(ip):
                continue
            cached = _PTR_CACHE.get(ip)
            if cached is not None and cached[0] > now_m:
                if cached[1]:
                    results[ip] = cached[1]
            elif len(to_query) < 32:
                to_query.append(ip)

    if not to_query:
        return results

    futures = {
        _PTR_EXECUTOR.submit(_lookup_single_ptr, ip): ip
        for ip in to_query
    }
    done, _ = concurrent.futures.wait(futures.keys(), timeout=wait_timeout)
    for fut in done:
        ip = futures[fut]
        try:
            host = fut.result()
        except Exception:  # noqa: BLE001
            host = ""
        if host:
            results[ip] = host
    return results


def fetch_discovered_devices(
    loki_url: str,
    analyzer_state_dir: Path,
    *,
    hours: int = 168,
    enable_ptr_fallback: bool = True,
    interface_context: str = "",
    store: RuntimeStore | None = None,
) -> dict[str, Any]:
    """Merge persisted DHCP leases with live Loki DHCP, FRITZ!Box, Endpoint, OUI vendor, and PTR."""
    now = datetime.now(tz=UTC)
    start = now - timedelta(hours=max(1, hours))
    leases_path = analyzer_state_dir / "dhcp_leases.json"
    use_sql_leases = store is not None and store.get_state_blob("dhcp_leases") is not None
    identity_store = DeviceIdentityStore(
        file_path=None if use_sql_leases else leases_path,
        enable_ptr_fallback=False,
        runtime_store=store if use_sql_leases else None,
    )

    by_ip: dict[str, dict[str, Any]] = {}
    for lease in identity_store.list_leases():
        raw_iface = (lease.interface or "").strip().lower()
        by_ip[lease.ip] = {
            "ip": lease.ip,
            "hostname": lease.hostname,
            "mac": lease.mac,
            "interface": "" if raw_iface in {"unknown", "dhcp"} else lease.interface,
            "source": lease.source or "dhcp",
            "has_agent": lease.source == "endpoint_agent",
            "agent_os": "",
            "agent_status": "",
            "vendor": "",
            "last_seen": lease.updated_at,
        }

    loki_ready = check_loki_ready(loki_url)
    agents_by_host: dict[str, dict[str, Any]] = {}
    agents_by_ip: dict[str, dict[str, Any]] = {}

    if loki_ready:
        try:
            dhcp_streams = _query_loki_range(
                loki_url, '{app="pfsense", security_tier="tier_0_dhcp_identity"}', start, now, limit=1000
            )
            for stream in dhcp_streams:
                for ts_ns_str, raw_line in stream.get("values", []):
                    try:
                        parsed = json.loads(raw_line)
                        ts_iso = datetime.fromtimestamp(int(ts_ns_str) / 1e9, tz=UTC).isoformat()
                    except (json.JSONDecodeError, ValueError, TypeError):
                        continue
                    ip_str = str(parsed.get("src_ip") or "").strip()
                    if not ip_str or not is_private_ip(ip_str):
                        continue
                    host = normalize_hostname(str(parsed.get("client_hostname") or parsed.get("src_host") or ""))
                    mac = normalize_mac(str(parsed.get("client_mac") or parsed.get("src_mac") or ""))
                    iface = str(parsed.get("interface") or "")
                    existing = by_ip.get(ip_str)
                    if existing is None:
                        by_ip[ip_str] = {
                            "ip": ip_str,
                            "hostname": host,
                            "mac": mac,
                            "interface": "" if iface.lower() in {"unknown", "dhcp"} else iface,
                            "source": "dhcp",
                            "has_agent": False,
                            "agent_os": "",
                            "agent_status": "",
                            "vendor": "",
                            "last_seen": ts_iso,
                        }
                    else:
                        if existing["source"] == "ptr":
                            existing["source"] = "dhcp"
                        if not existing["interface"] and iface.lower() not in {"", "unknown", "dhcp"}:
                            existing["interface"] = iface
                        if host and not existing["hostname"]:
                            existing["hostname"] = host
                        if mac and not existing["mac"]:
                            existing["mac"] = mac
                        if ts_iso > (existing["last_seen"] or ""):
                            existing["last_seen"] = ts_iso
        except Exception as exc:  # noqa: BLE001
            logger.debug("DHCP device backfill failed: %s", exc)

        try:
            ep_streams = _query_loki_range(loki_url, '{app="endpoint_audit"}', start, now, limit=1500)
            agents_by_host = _aggregate_endpoint_hosts(ep_streams, now)
            for agent in agents_by_host.values():
                for ip_str in agent["host_ips"]:
                    agents_by_ip[ip_str] = agent
                    existing = by_ip.get(ip_str)
                    if existing is None:
                        by_ip[ip_str] = {
                            "ip": ip_str,
                            "hostname": agent["host"],
                            "mac": agent["host_macs"][0] if agent["host_macs"] else "",
                            "interface": "",
                            "source": "endpoint_agent",
                            "has_agent": True,
                            "agent_os": agent["host_os"],
                            "agent_status": agent["status"],
                            "vendor": "",
                            "last_seen": agent["last_seen"],
                        }
                    else:
                        if existing["source"] == "ptr":
                            existing["source"] = "endpoint_agent"
                        existing["has_agent"] = True
                        existing["agent_os"] = agent["host_os"]
                        existing["agent_status"] = agent["status"]
                        if not existing["hostname"]:
                            existing["hostname"] = agent["host"]
                        if not existing["mac"] and agent["host_macs"]:
                            existing["mac"] = agent["host_macs"][0]
                        if agent["last_seen"] > (existing["last_seen"] or ""):
                            existing["last_seen"] = agent["last_seen"]
        except Exception as exc:  # noqa: BLE001
            logger.debug("Endpoint device merge failed: %s", exc)

        try:
            fb_streams = _query_loki_range(loki_url, '{app="fritzbox"}', start, now, limit=1000)
            for stream in fb_streams:
                for ts_ns_str, raw_line in stream.get("values", []):
                    try:
                        parsed = json.loads(raw_line)
                        ts_iso = datetime.fromtimestamp(int(ts_ns_str) / 1e9, tz=UTC).isoformat()
                    except (json.JSONDecodeError, ValueError, TypeError):
                        continue
                    if parsed.get("event_type") == "ai_security_report":
                        continue
                    ip_str = str(parsed.get("src_ip") or "").strip()
                    if not ip_str or not is_private_ip(ip_str):
                        continue
                    host = normalize_hostname(str(parsed.get("src_host") or ""))
                    mac = normalize_mac(str(parsed.get("src_mac") or ""))
                    if not host and not mac:
                        continue
                    iface_type = str(parsed.get("interface_type") or "")
                    existing = by_ip.get(ip_str)
                    if existing is None:
                        by_ip[ip_str] = {
                            "ip": ip_str,
                            "hostname": host,
                            "mac": mac,
                            "interface": "guest" if parsed.get("is_guest") else iface_type.lower(),
                            "source": "fritzbox",
                            "has_agent": False,
                            "agent_os": "",
                            "agent_status": "",
                            "vendor": "",
                            "last_seen": ts_iso,
                        }
                    else:
                        if existing["source"] == "ptr":
                            existing["source"] = "fritzbox"
                        if not existing["interface"]:
                            existing["interface"] = "guest" if parsed.get("is_guest") else iface_type.lower()
                        if host and not existing["hostname"]:
                            existing["hostname"] = host
                        if mac and not existing["mac"]:
                            existing["mac"] = mac
                        if ts_iso > (existing["last_seen"] or ""):
                            existing["last_seen"] = ts_iso
        except Exception as exc:  # noqa: BLE001
            logger.debug("FRITZ!Box device merge failed: %s", exc)

    # Resolve missing hostnames via fast parallel cached PTR if enabled
    if enable_ptr_fallback:
        unresolved_ips = [ip_str for ip_str, dev in by_ip.items() if not dev["hostname"]]
        if unresolved_ips:
            ptr_map = _resolve_ptr_batch(unresolved_ips, wait_timeout=0.5)
            for ip_str, resolved_host in ptr_map.items():
                if ip_str in by_ip and not by_ip[ip_str]["hostname"]:
                    by_ip[ip_str]["hostname"] = resolved_host

    # Enrich interface context labels, MAC OUI vendor, and agent badges
    iface_roles = parse_interface_context(interface_context)
    cidr_roles = sorted(
        (r for r in iface_roles.values() if r.network is not None),
        key=lambda r: r.network.prefixlen,  # type: ignore[union-attr]
        reverse=True,
    )

    for dev in by_ip.values():
        if not dev["has_agent"] and dev["hostname"] and dev["hostname"] in agents_by_host:
            ag = agents_by_host[dev["hostname"]]
            dev["has_agent"] = True
            dev["agent_os"] = ag["host_os"]
            dev["agent_status"] = ag["status"]

        dev["vendor"] = lookup_mac_vendor(dev["mac"])

        raw_iface = (dev["interface"] or "").strip().lower()
        if raw_iface in {"unknown", "dhcp"}:
            raw_iface = ""
            dev["interface"] = ""
        if raw_iface and raw_iface in iface_roles:
            role = iface_roles[raw_iface]
            dev["interface"] = f"{role.label} ({role.interface})"
        elif not raw_iface and cidr_roles:
            try:
                addr = ipaddress.ip_address(dev["ip"])
                for role in cidr_roles:
                    if role.network is not None and addr.version == role.network.version and addr in role.network:
                        dev["interface"] = f"{role.label} ({role.interface})"
                        break
            except ValueError:
                pass

    def _ip_sort_key(item: dict[str, Any]) -> tuple[int, str, str]:
        try:
            packed = int(ipaddress.ip_address(item["ip"]))
            return (0, f"{packed:039d}", item["hostname"])
        except ValueError:
            return (1, item["ip"], item["hostname"])

    devices = sorted(by_ip.values(), key=_ip_sort_key)
    return {
        "loki_ready": loki_ready,
        "hours": hours,
        "lease_file_present": leases_path.is_file(),
        "total": len(devices),
        "devices": devices,
    }


_ALLOWED_EXPLORER_SOURCES = {"all", "pfsense", "endpoint_audit", "fritzbox"}
_ALLOWED_PFSENSE_TIERS = {
    "tier_0_dhcp_identity",
    "tier_1_outbound_suspicious",
    "tier_2_access_and_auth",
    "tier_3_wan_blocked",
}
_ALLOWED_SUB_CATEGORIES = {
    "auth",
    "persistence",
    "network_socket",
    "heartbeat",
    "system",
    "exposure",
    "wan",
    "device",
    "traffic",
}


def _build_explorer_logql(source: str, tier: str) -> str:
    clean_source = source if source in _ALLOWED_EXPLORER_SOURCES else "all"
    clean_tier = tier.strip().lower()

    if clean_source == "pfsense":
        if clean_tier in _ALLOWED_PFSENSE_TIERS:
            return f'{{app="pfsense", security_tier="{clean_tier}"}}'
        return '{app="pfsense", security_tier!="ai_report"}'

    if clean_source == "endpoint_audit":
        if clean_tier in _ALLOWED_SUB_CATEGORIES:
            return f'{{app="endpoint_audit", category="{clean_tier}"}}'
        return '{app="endpoint_audit"}'

    if clean_source == "fritzbox":
        if clean_tier in _ALLOWED_SUB_CATEGORIES:
            return f'{{app="fritzbox", category="{clean_tier}"}}'
        return '{app="fritzbox", security_tier!="ai_report"}'

    # source == "all"
    if clean_tier in _ALLOWED_PFSENSE_TIERS:
        return f'{{app="pfsense", security_tier="{clean_tier}"}}'
    if clean_tier in _ALLOWED_SUB_CATEGORIES:
        return f'{{app=~"endpoint_audit|fritzbox", category="{clean_tier}"}}'
    return '{app=~"pfsense|endpoint_audit|fritzbox", security_tier!="ai_report"}'


_RFC3164_PREFIX_RE = re.compile(r"^(?:<\d{1,3}>)?[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+(?:\S+\s+)?")
_RFC5424_PREFIX_RE = re.compile(r"^(?:<\d{1,3}>)?\d+\s+\S+\s+\S+\s+")


def _strip_syslog_header(raw_log: str) -> str:
    """Remove leading RFC 3164 / RFC 5424 syslog priority, timestamp, and host prefix."""
    text = raw_log.strip()
    if not text:
        return ""
    for pattern in (_RFC5424_PREFIX_RE, _RFC3164_PREFIX_RE):
        updated = pattern.sub("", text, count=1).strip()
        if updated != text:
            return updated
    return re.sub(r"^<\d{1,3}>", "", text).strip()


def _clean_placeholder(val: str) -> str:
    cleaned = val.strip()
    return "" if cleaned.lower() in {"unknown", "none", "-"} else cleaned


def _format_pfsense_explorer_summary(
    *,
    tier_or_cat: str,
    sub_type: str,
    action: str,
    src_ip: str,
    src_host: str,
    src_mac: str,
    dst_ip: str,
    dst_host: str,
    dst_port: str,
    proto: str,
    raw_log: str,
) -> str:
    """Format a human-readable Event Explorer summary without `unknown (unknown)` artifacts."""
    if sub_type == "dhcp_lease" or tier_or_cat == "tier_0_dhcp_identity":
        verb = "released" if "release" in action.lower() else "allocated"
        vendor = lookup_mac_vendor(src_mac)
        meta = [p for p in (src_host, src_mac, vendor) if p]
        target = src_ip or src_host or src_mac or "client"
        if meta:
            return f"DHCP lease {verb}: {target} ({' · '.join(meta)})"
        return f"DHCP lease {verb}: {target}"

    if sub_type == "pfsense_auth_daemon" or action == "auth":
        msg = _strip_syslog_header(raw_log)
        if msg:
            snippet = msg if len(msg) <= 160 else f"{msg[:157]}..."
            if src_ip and src_ip not in snippet:
                src_label = f"{src_host} ({src_ip})" if src_host else src_ip
                return f"auth [{src_label}]: {snippet}"
            return f"auth: {snippet}"
        src_label = src_host or src_ip or src_mac or "system"
        return f"pfsense_auth_daemon: {src_label}"

    src_tok = src_host or src_ip or src_mac or "?"
    dst_base = dst_host or dst_ip
    dst_tok = f"{dst_base}:{dst_port}" if dst_base and dst_port and dst_port != "0" else dst_base
    if dst_tok and proto:
        return f"{sub_type}: {src_tok} -> {dst_tok} ({proto})"
    if dst_tok:
        return f"{sub_type}: {src_tok} -> {dst_tok}"
    if proto:
        return f"{sub_type}: {src_tok} ({proto})"
    return f"{sub_type}: {src_tok}"


def query_event_explorer(
    loki_url: str,
    *,
    source: str = "all",
    tier: str = "",
    search: str = "",
    minutes: int = 60,
    limit: int = 100,
    analyzer_state_dir: Path | None = None,
    store: RuntimeStore | None = None,
) -> dict[str, Any]:
    """Query recent raw telemetry events from Loki with safe LogQL allowlists."""
    clamped_minutes = max(5, min(1440, int(minutes)))
    clamped_limit = max(10, min(500, int(limit)))
    clean_source = source if source in _ALLOWED_EXPLORER_SOURCES else "all"
    clean_tier = tier.strip().lower()
    needle = search.strip().lower()

    if not check_loki_ready(loki_url):
        return {
            "loki_ready": False,
            "source": clean_source,
            "tier": clean_tier,
            "minutes": clamped_minutes,
            "total": 0,
            "events": [],
        }

    now = datetime.now(tz=UTC)
    start = now - timedelta(minutes=clamped_minutes)
    logql = _build_explorer_logql(clean_source, clean_tier)
    fetch_limit = min(2000, clamped_limit * 4) if needle else clamped_limit

    try:
        streams = _query_loki_range(loki_url, logql, start, now, limit=fetch_limit)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Event explorer query failed: %s", exc)
        return {
            "loki_ready": True,
            "source": clean_source,
            "tier": clean_tier,
            "minutes": clamped_minutes,
            "total": 0,
            "events": [],
            "error": str(exc),
        }

    leases_by_ip: dict[str, Any] = {}
    if store is not None and store.get_state_blob("dhcp_leases") is not None:
        id_store = DeviceIdentityStore(runtime_store=store, enable_ptr_fallback=False)
        leases_by_ip = {lease.ip: lease for lease in id_store.list_leases()}
    elif analyzer_state_dir is not None:
        leases_path = analyzer_state_dir / "dhcp_leases.json"
        if leases_path.is_file():
            id_store = DeviceIdentityStore(file_path=leases_path, enable_ptr_fallback=False)
            leases_by_ip = {lease.ip: lease for lease in id_store.list_leases()}

    events: list[dict[str, Any]] = []
    for stream in streams:
        labels = stream.get("stream", {})
        app_label = str(labels.get("app") or "unknown")
        if str(labels.get("security_tier") or "") == "ai_report":
            continue
        for idx, (ts_ns_str, raw_line) in enumerate(stream.get("values", [])):
            try:
                parsed = json.loads(raw_line)
                if not isinstance(parsed, dict):
                    parsed = {"raw_log": str(raw_line)}
            except json.JSONDecodeError:
                parsed = {"raw_log": str(raw_line)}
            if parsed.get("event_type") == "ai_security_report":
                continue

            try:
                ts_ns = int(ts_ns_str)
                ts_iso = datetime.fromtimestamp(ts_ns / 1e9, tz=UTC).isoformat()
            except (ValueError, TypeError):
                ts_ns = 0
                ts_iso = now.isoformat()

            ev_source = str(parsed.get("app") or app_label)
            tier_or_cat = str(
                parsed.get("security_tier")
                or labels.get("security_tier")
                or parsed.get("category")
                or labels.get("category")
                or "unknown"
            )
            sub_type = str(parsed.get("sub_type") or "unknown")
            src_ip = _clean_placeholder(str(parsed.get("src_ip") or ""))
            src_host = _clean_placeholder(
                str(parsed.get("src_host") or parsed.get("client_hostname") or "")
            )
            src_mac = normalize_mac(
                str(parsed.get("src_mac") or parsed.get("client_mac") or "")
            )
            dst_ip = _clean_placeholder(str(parsed.get("dst_ip") or ""))
            dst_host = _clean_placeholder(str(parsed.get("dst_host") or ""))
            src_port = str(parsed.get("src_port") or "")
            dst_port = str(parsed.get("dst_port") or parsed.get("port") or "")
            proto = _clean_placeholder(str(parsed.get("proto") or ""))
            interface = _clean_placeholder(str(parsed.get("interface") or ""))
            host = str(parsed.get("host") or labels.get("host") or "")
            host_os = str(parsed.get("host_os") or "")
            process_name = str(parsed.get("process_name") or "")
            binary_path = str(parsed.get("binary_path") or "")
            persistence_path = str(parsed.get("persistence_path") or "")
            user = str(parsed.get("user") or "")
            action = str(parsed.get("action") or "")
            severity = str(parsed.get("severity_hint") or ("medium" if "suspicious" in tier_or_cat else "info"))
            hits = max(1, int(parsed.get("hit_count") or 1))
            raw_log = str(parsed.get("raw_log") or raw_line)

            if src_ip and src_ip in leases_by_ip:
                lease = leases_by_ip[src_ip]
                if not src_host and lease.hostname:
                    src_host = lease.hostname
                if not src_mac and lease.mac:
                    src_mac = lease.mac
            if dst_ip and dst_ip in leases_by_ip:
                lease = leases_by_ip[dst_ip]
                if not dst_host and lease.hostname:
                    dst_host = lease.hostname

            if ev_source == "endpoint_audit":
                summary_parts = [p for p in (host, process_name or binary_path or persistence_path, sub_type) if p]
                if dst_ip and dst_port:
                    summary_parts.append(f"-> {dst_ip}:{dst_port}")
                summary = " | ".join(summary_parts)
            elif ev_source == "fritzbox":
                summary = " | ".join(
                    p for p in (sub_type, src_host or src_ip or src_mac, dst_ip, parsed.get("mapping_description") or "") if p
                )
            else:
                summary = _format_pfsense_explorer_summary(
                    tier_or_cat=tier_or_cat,
                    sub_type=sub_type,
                    action=action,
                    src_ip=src_ip,
                    src_host=src_host,
                    src_mac=src_mac,
                    dst_ip=dst_ip,
                    dst_host=dst_host,
                    dst_port=dst_port,
                    proto=proto,
                    raw_log=raw_log,
                )

            if needle:
                haystack = " ".join(
                    [
                        ev_source,
                        tier_or_cat,
                        sub_type,
                        src_ip,
                        src_host,
                        src_mac,
                        dst_ip,
                        dst_host,
                        dst_port,
                        proto,
                        interface,
                        host,
                        process_name,
                        binary_path,
                        persistence_path,
                        user,
                        action,
                        raw_log,
                    ]
                ).lower()
                if needle not in haystack:
                    continue

            events.append(
                {
                    "id": f"{ts_ns_str}:{app_label}:{idx}",
                    "ts_ns": ts_ns,
                    "timestamp": ts_iso,
                    "source": ev_source,
                    "tier_or_category": tier_or_cat,
                    "sub_type": sub_type,
                    "severity": severity,
                    "action": action,
                    "src_ip": src_ip,
                    "src_host": src_host,
                    "src_mac": src_mac,
                    "dst_ip": dst_ip,
                    "dst_host": dst_host,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "proto": proto,
                    "interface": interface,
                    "host": host,
                    "host_os": host_os,
                    "process_name": process_name,
                    "binary_path": binary_path,
                    "persistence_path": persistence_path,
                    "user": user,
                    "hit_count": hits,
                    "summary": summary,
                    "raw_log": raw_log,
                    "fields": parsed,
                }
            )

    events.sort(key=lambda item: item["ts_ns"], reverse=True)
    limited = events[:clamped_limit]
    for ev in limited:
        ev.pop("ts_ns", None)

    return {
        "loki_ready": True,
        "source": clean_source,
        "tier": clean_tier,
        "minutes": clamped_minutes,
        "total": len(limited),
        "events": limited,
    }


def _enrich_ip_identity(
    ip_str: str,
    host: str,
    mac: str,
    leases_by_ip: dict[str, Any],
) -> tuple[str, str]:
    clean_ip = _clean_placeholder(ip_str)
    resolved_host = _clean_placeholder(host)
    resolved_mac = normalize_mac(mac)
    if clean_ip and clean_ip in leases_by_ip:
        lease = leases_by_ip[clean_ip]
        if not resolved_host and lease.hostname:
            resolved_host = lease.hostname
        if not resolved_mac and lease.mac:
            resolved_mac = lease.mac
    if not resolved_host and clean_ip:
        now_m = time.monotonic()
        with _PTR_CACHE_LOCK:
            cached = _PTR_CACHE.get(clean_ip)
            if cached is not None and cached[0] > now_m and cached[1]:
                resolved_host = cached[1]
    return resolved_host, resolved_mac


def _compute_flow_broad_warning(rule: KnownFlowRule) -> str:
    if rule.dst_ip == "*" and rule.dst_host == "*" and rule.dst_mac == "*":
        return "Broad destination wildcard (*): verify source port and protocol carefully before enabling."
    if not rule.ports:
        return "All destination ports (*): verify destination host/IP before enabling."
    return ""


def _suggest_flows_from_loki(
    loki_url: str,
    start: datetime,
    end: datetime,
    flows_store: KnownFlowsStore,
    leases_by_ip: dict[str, Any],
    max_per_type: int,
) -> list[dict[str, Any]]:
    try:
        streams = _query_loki_range(
            loki_url, '{app="pfsense", security_tier="tier_1_outbound_suspicious"}', start, end, limit=2000
        )
    except Exception as exc:  # noqa: BLE001
        logger.debug("Rule advisor pfSense query failed: %s", exc)
        return []

    grouped: dict[tuple[str, str, str, str, str], dict[str, Any]] = {}
    for stream in streams:
        for ts_ns_str, raw_line in stream.get("values", []):
            try:
                parsed = json.loads(raw_line)
                ts_dt = datetime.fromtimestamp(int(ts_ns_str) / 1e9, tz=UTC)
            except (json.JSONDecodeError, ValueError, TypeError):
                continue
            src_ip = _clean_placeholder(str(parsed.get("src_ip") or ""))
            dst_ip = _clean_placeholder(str(parsed.get("dst_ip") or ""))
            if not src_ip or not dst_ip:
                continue
            src_port = str(parsed.get("src_port") or "0")
            dst_port = str(parsed.get("dst_port") or "0")
            proto = _clean_placeholder(str(parsed.get("proto") or "")) or "unknown"
            action = _clean_placeholder(str(parsed.get("action") or "")) or "block"
            sub_type = _clean_placeholder(str(parsed.get("sub_type") or "")) or "outbound_blocked"
            iface = _clean_placeholder(str(parsed.get("interface") or "")) or "unknown"
            src_host, src_mac = _enrich_ip_identity(
                src_ip, str(parsed.get("src_host") or ""), str(parsed.get("src_mac") or ""), leases_by_ip
            )
            dst_host, dst_mac = _enrich_ip_identity(
                dst_ip, str(parsed.get("dst_host") or ""), str(parsed.get("dst_mac") or ""), leases_by_ip
            )
            ev = NormalizedLogEvent(
                timestamp=ts_dt,
                security_tier="tier_1_outbound_suspicious",
                sub_type=sub_type,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                proto=proto,
                action=action,
                interface=iface,
                hit_count=max(1, int(parsed.get("hit_count") or 1)),
                src_host=src_host,
                src_mac=src_mac,
                dst_host=dst_host,
                dst_mac=dst_mac,
            )
            if flows_store.match_event(ev) is not None:
                continue

            key = (sub_type, src_ip, dst_ip, dst_port, proto)
            rec = grouped.get(key)
            if rec is None:
                rec = {
                    "anomaly": OutboundAnomalySummary(
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        dst_port=dst_port,
                        proto=proto,
                        action=action,
                        sub_type=sub_type,
                        total_hits=ev.hit_count,
                        src_ports=[src_port] if src_port and src_port != "0" else [],
                        src_host=src_host,
                        src_mac=src_mac,
                        dst_host=dst_host,
                        dst_mac=dst_mac,
                    ),
                }
                grouped[key] = rec
            else:
                rec["anomaly"].total_hits += ev.hit_count
                if src_port and src_port != "0" and src_port not in rec["anomaly"].src_ports:
                    rec["anomaly"].src_ports.append(src_port)

    anomalies = [entry["anomaly"] for entry in grouped.values()]
    suggestions = build_flow_suggestions(anomalies, max_suggestions=max_per_type)
    results: list[dict[str, Any]] = []
    for s in suggestions:
        rule = KnownFlowRule(
            src_ip=s.src_ip,
            src_host=s.src_host,
            src_mac=s.src_mac,
            src_ports=list(s.src_ports),
            dst_ip=s.dst_ip,
            dst_host=s.dst_host,
            dst_mac=s.dst_mac,
            ports=list(s.ports),
            proto=s.proto,
            sub_types=[s.sub_type] if s.sub_type else [],
            description=s.description,
        )
        results.append(
            {
                "rule_type": "flow",
                "rule_id": rule.id,
                "summary": s.to_compact_expr(),
                "sub_type": s.sub_type,
                "total_hits": s.total_hits,
                "source": "telemetry",
                "broad_warning": _compute_flow_broad_warning(rule),
                "rule": rule.to_file_dict(),
            }
        )
    return results


_BENIGN_ENDPOINT_SUBTYPES = {"agent_heartbeat", "baseline_initialized", "listen_baseline", "listen_loopback"}


def _is_loopback_ip(ip_str: str) -> bool:
    cleaned = ip_str.strip()
    if not cleaned:
        return False
    if cleaned.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def _is_alertable_endpoint_event(
    *,
    category: str,
    sub_type: str,
    severity_hint: str,
    action: str,
    persistence_change: str,
    src_ip: str,
) -> bool:
    """Mirror `EndpointCorrelationEngine._evaluate_endpoint_anomalies` alertability rules."""
    if category == "heartbeat" or sub_type in _BENIGN_ENDPOINT_SUBTYPES:
        return False
    if category == "persistence":
        return persistence_change != "baseline_initialized"
    if category == "network_socket":
        if sub_type == "listen_new":
            return not _is_loopback_ip(src_ip) and severity_hint in {
                "medium",
                "high",
                "critical",
            }
        return severity_hint in {"high", "critical"}
    if category == "auth":
        return (
            severity_hint in {"high", "critical"}
            or any(tag in sub_type for tag in ("user_add", "user_mod", "priv", "sudo_fail", "fail"))
            or action in {"failed", "deny", "blocked"}
        )
    return severity_hint in {"high", "critical"}


def _suggest_endpoint_from_loki(
    loki_url: str,
    start: datetime,
    end: datetime,
    ep_store: KnownEndpointRulesStore,
    max_per_type: int,
) -> list[dict[str, Any]]:
    try:
        streams = _query_loki_range(loki_url, '{app="endpoint_audit"}', start, end, limit=2000)
    except Exception as exc:  # noqa: BLE001
        logger.debug("Rule advisor endpoint query failed: %s", exc)
        return []

    grouped: dict[tuple[str, str, str, str, str, str], EndpointAnomalySummary] = {}
    for stream in streams:
        labels = stream.get("stream", {})
        for _ts_ns_str, raw_line in stream.get("values", []):
            try:
                parsed = json.loads(raw_line)
                if not isinstance(parsed, dict):
                    continue
            except json.JSONDecodeError:
                continue
            category = str(parsed.get("category") or labels.get("category") or "system").lower()
            sub_type = str(parsed.get("sub_type") or "unknown").lower()
            severity_hint = str(
                parsed.get("severity_hint")
                or parsed.get("severity")
                or labels.get("severity_hint")
                or "info"
            ).strip().lower()
            action = str(parsed.get("action") or "unknown").strip().lower()
            persistence_change = str(parsed.get("persistence_change") or "").strip().lower()
            src_ip = str(parsed.get("src_ip") or "").strip()

            if not _is_alertable_endpoint_event(
                category=category,
                sub_type=sub_type,
                severity_hint=severity_hint,
                action=action,
                persistence_change=persistence_change,
                src_ip=src_ip,
            ):
                continue

            host = normalize_hostname(str(parsed.get("host") or labels.get("host") or ""))
            if not host:
                continue
            process_name = str(parsed.get("process_name") or "")
            binary_path = str(parsed.get("binary_path") or "")
            persistence_path = str(parsed.get("persistence_path") or "")
            user = str(parsed.get("user") or "")
            hits = max(1, int(parsed.get("hit_count") or 1))

            item = EndpointAnomalySummary(
                host=host,
                host_os=str(parsed.get("host_os") or "unknown").lower(),
                category=category,
                sub_type=sub_type,
                action=action,
                total_hits=hits,
                user=user,
                process_name=process_name,
                binary_path=binary_path,
                persistence_path=persistence_path,
            )
            if ep_store.match(item) is not None:
                continue

            key = (host, category, sub_type, process_name, binary_path, persistence_path)
            existing = grouped.get(key)
            if existing is None:
                grouped[key] = item
            else:
                existing.total_hits += hits

    suggestions = build_endpoint_rule_suggestions(list(grouped.values()), max_suggestions=max_per_type)
    results: list[dict[str, Any]] = []
    for s in suggestions:
        rule = KnownEndpointRule(
            host=s.host,
            category=s.category,
            sub_type=s.sub_type,
            process_name=s.process_name,
            binary_path=s.binary_path,
            persistence_path=s.persistence_path,
            user=s.user,
            description=s.description,
        )
        warning = ""
        if rule.host == "*" or (
            rule.process_name == "*" and rule.binary_path == "*" and rule.persistence_path == "*"
        ):
            warning = "Broad endpoint selector: add a binary path, process, or persistence path if possible."
        target = next(
            (v for v in (s.persistence_path, s.binary_path, s.process_name) if v and v != "*"),
            "*",
        )
        results.append(
            {
                "rule_type": "endpoint",
                "rule_id": rule.id,
                "summary": f"{s.host}: {s.category}/{s.sub_type} ({target})",
                "sub_type": s.sub_type,
                "total_hits": s.total_hits,
                "source": "telemetry",
                "broad_warning": warning,
                "rule": rule.to_file_dict(),
            }
        )
    return results


def _suggest_fritzbox_from_loki(
    loki_url: str,
    start: datetime,
    end: datetime,
    fb_store: KnownFritzBoxRulesStore,
    max_per_type: int,
) -> list[dict[str, Any]]:
    try:
        streams = _query_loki_range(
            loki_url, '{app="fritzbox", security_tier!="ai_report"}', start, end, limit=2000
        )
    except Exception as exc:  # noqa: BLE001
        logger.debug("Rule advisor fritzbox query failed: %s", exc)
        return []

    grouped: dict[tuple[str, str, str, str, str, int], FritzBoxAnomalySummary] = {}
    for stream in streams:
        for ts_ns_str, raw_line in stream.get("values", []):
            try:
                parsed = json.loads(raw_line)
                if not isinstance(parsed, dict) or parsed.get("event_type") == "ai_security_report":
                    continue
                ts_dt = datetime.fromtimestamp(int(ts_ns_str) / 1e9, tz=UTC)
            except (json.JSONDecodeError, ValueError, TypeError):
                continue
            category = str(parsed.get("category") or "system").lower()
            sub_type = str(parsed.get("sub_type") or "unknown").lower()
            if sub_type == "wan_telemetry" or sub_type.endswith("_baseline"):
                continue

            src_mac = normalize_mac(str(parsed.get("src_mac") or ""))
            src_host = normalize_hostname(str(parsed.get("src_host") or ""))
            src_ip = _clean_placeholder(str(parsed.get("src_ip") or ""))
            dst_ip = _clean_placeholder(str(parsed.get("dst_ip") or ""))
            port = int(parsed.get("port") or 0)
            proto = _clean_placeholder(str(parsed.get("proto") or "")).lower()
            hits = max(1, int(parsed.get("hit_count") or 1))

            item = FritzBoxAnomalySummary(
                category=category,
                sub_type=sub_type,
                action=str(parsed.get("action") or "unknown"),
                total_hits=hits,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_mac=src_mac,
                src_host=src_host,
                port=port,
                proto=proto,
                mapping_description=str(parsed.get("mapping_description") or ""),
                first_seen=ts_dt,
                last_seen=ts_dt,
            )
            if fb_store.match(item, ref_time=ts_dt) is not None:
                continue

            key = (category, sub_type, src_mac or src_host, src_ip, dst_ip, port)
            existing = grouped.get(key)
            if existing is None:
                grouped[key] = item
            else:
                existing.total_hits += hits
                existing.last_seen = ts_dt

    suggestions = build_fritzbox_rule_suggestions(list(grouped.values()), max_suggestions=max_per_type)
    hit_lookup: dict[tuple[str, str, str], int] = {}
    for item in grouped.values():
        ident_k = item.src_mac or item.src_host or item.dst_ip or item.src_ip or item.sub_type
        hit_lookup[(item.category, item.sub_type, ident_k)] = (
            hit_lookup.get((item.category, item.sub_type, ident_k), 0) + item.total_hits
        )

    results: list[dict[str, Any]] = []
    for s in suggestions:
        rule = KnownFritzBoxRule(
            category=s.category,
            sub_type=s.sub_type,
            mac=s.mac,
            hostname=s.hostname,
            dst_ip=s.dst_ip,
            ip=s.ip,
            port=s.port,
            proto=s.proto,
            mapping_description=s.mapping_description,
            description=s.description,
        )
        ident = s.hostname if s.hostname != "*" else (s.mac if s.mac != "*" else s.dst_ip)
        warning = ""
        if rule.hostname == "*" and rule.mac == "*" and rule.dst_ip == "*" and rule.ip == "*":
            warning = "Broad FRITZ!Box selector: narrow to a hostname, MAC, port, or UTC time window."
        ident_k = s.mac if s.mac != "*" else (s.hostname if s.hostname != "*" else (s.dst_ip if s.dst_ip != "*" else (s.ip if s.ip != "*" else s.sub_type)))
        results.append(
            {
                "rule_type": "fritzbox",
                "rule_id": rule.id,
                "summary": f"{s.category}/{s.sub_type} ({ident})",
                "sub_type": s.sub_type,
                "total_hits": hit_lookup.get((s.category, s.sub_type, ident_k), 1),
                "source": "telemetry",
                "broad_warning": warning,
                "rule": rule.to_file_dict(),
            }
        )
    return results


def fetch_rule_advisor_suggestions(
    loki_url: str,
    config_dir: Path,
    analyzer_state_dir: Path,
    raw_settings: dict[str, Any],
    store: RuntimeStore,
    *,
    hours: int = 24,
    max_per_type: int = 10,
) -> dict[str, Any]:
    """Generate Zero-Token rule candidates across Flows, Endpoint, and FRITZ!Box from Loki + AI reports."""
    clamped_hours = max(1, min(168, int(hours)))
    clamped_max = max(1, min(20, int(max_per_type)))
    now = datetime.now(tz=UTC)
    start = now - timedelta(hours=clamped_hours)

    raw_inline = str(raw_settings.get("whitelist_flows") or "")
    inline_exprs = [c.strip() for c in raw_inline.replace("\n", ";").split(";") if c.strip()]
    flows_store = KnownFlowsStore(
        file_path=None,
        inline_expressions=inline_exprs,
        runtime_store=store,
    )
    ep_store = KnownEndpointRulesStore(file_path=None, runtime_store=store)
    fb_store = KnownFritzBoxRulesStore(file_path=None, runtime_store=store)

    active_ids: set[str] = {r.id for r in flows_store.list_rules(include_disabled=False)}
    active_ids.update(r.id for r in ep_store.list_rules() if r.enabled)
    active_ids.update(r.id for r in fb_store.list_rules() if r.enabled)

    leases_path = analyzer_state_dir / "dhcp_leases.json"
    leases_by_ip: dict[str, Any] = {}
    if store.get_state_blob("dhcp_leases") is not None:
        id_store = DeviceIdentityStore(runtime_store=store, enable_ptr_fallback=False)
        leases_by_ip = {lease.ip: lease for lease in id_store.list_leases()}
    elif leases_path.is_file():
        id_store = DeviceIdentityStore(file_path=leases_path, enable_ptr_fallback=False)
        leases_by_ip = {lease.ip: lease for lease in id_store.list_leases()}

    loki_ready = check_loki_ready(loki_url)
    flow_candidates: list[dict[str, Any]] = []
    ep_candidates: list[dict[str, Any]] = []
    fb_candidates: list[dict[str, Any]] = []

    if loki_ready:
        flow_candidates = _suggest_flows_from_loki(
            loki_url, start, now, flows_store, leases_by_ip, clamped_max
        )
        ep_candidates = _suggest_endpoint_from_loki(loki_url, start, now, ep_store, clamped_max)
        fb_candidates = _suggest_fritzbox_from_loki(loki_url, start, now, fb_store, clamped_max)

    # Merge recent AI report suggestions not yet suppressed or discovered above
    by_type_map: dict[str, dict[str, dict[str, Any]]] = {
        "flow": {c["rule_id"]: c for c in flow_candidates if c["rule_id"] not in active_ids},
        "endpoint": {c["rule_id"]: c for c in ep_candidates if c["rule_id"] not in active_ids},
        "fritzbox": {c["rule_id"]: c for c in fb_candidates if c["rule_id"] not in active_ids},
    }

    for rep in store.list_ai_reports(limit=30):
        try:
            rep_dt = datetime.fromisoformat(str(rep["created_at"]))
            if rep_dt.tzinfo is None:
                rep_dt = rep_dt.replace(tzinfo=UTC)
            if rep_dt < start:
                continue
        except (ValueError, TypeError):
            pass

        for sug in rep.get("suggested_rules") or []:
            if not isinstance(sug, dict):
                continue
            rtype = str(sug.get("rule_type") or "")
            rid = str(sug.get("rule_id") or "")
            if rtype not in by_type_map or not rid or rid in active_ids or rid in by_type_map[rtype]:
                continue
            rule_dict = dict(sug.get("rule") or {})
            broad_warning = ""
            if rtype == "flow" and (rule_dict.get("dst_ip", "*") == "*" and rule_dict.get("dst_host", "*") == "*"):
                broad_warning = "Broad destination wildcard (*): verify source port before enabling."
            by_type_map[rtype][rid] = {
                "rule_type": rtype,
                "rule_id": rid,
                "summary": str(sug.get("summary") or rid),
                "sub_type": str(sug.get("sub_type") or ""),
                "total_hits": int(sug.get("total_hits") or 1),
                "source": "ai_report",
                "broad_warning": broad_warning,
                "rule": rule_dict,
            }

    def _top_sorted(items: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
        return sorted(items.values(), key=lambda x: x["total_hits"], reverse=True)[:clamped_max]

    return {
        "loki_ready": loki_ready,
        "hours": clamped_hours,
        "router_source": str(raw_settings.get("router_source") or "pfsense"),
        "flows": _top_sorted(by_type_map["flow"]),
        "endpoint_rules": _top_sorted(by_type_map["endpoint"]),
        "fritzbox_rules": _top_sorted(by_type_map["fritzbox"]),
    }
