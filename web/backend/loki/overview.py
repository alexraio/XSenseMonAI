"""Dashboard KPI overview, passive pfSense syslog discovery, and report backfill."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import re
import socket
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any

from runtime_store import RuntimeStore

from .client import (
    LokiMetricRangeQueryFn,
    LokiRangeQueryFn,
    LokiReadyFn,
    check_loki_ready,
    query_loki_metric_range,
    query_loki_range,
)

logger = logging.getLogger("xsensemon.loki_reader")

_DOCKER_DESKTOP_NAT_NET = ipaddress.ip_network("192.168.65.0/24")
_RFC3164_HOST_RE = re.compile(
    r"^<\d{1,3}>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+(?P<host>[^\s:]+)"
)
_RFC5424_HOST_RE = re.compile(r"^<\d{1,3}>\d+\s+\S+\s+(?P<host>\S+)")
_IGNORED_DISCOVERY_IFACES = {
    "unknown",
    "dhcp",
    "mgmt",
    "lo0",
    "pflog0",
    "pfsync0",
    "enc0",
}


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


def fetch_dashboard_overview(
    loki_url: str,
    *,
    router_source: str = "pfsense",
    hours: int = 24,
    ready_fn: LokiReadyFn = check_loki_ready,
    query_range_fn: LokiRangeQueryFn = query_loki_range,
    query_metric_range_fn: LokiMetricRangeQueryFn = query_loki_metric_range,
) -> dict[str, Any]:
    """Compute KPIs and hourly bucket series using Loki metric range queries."""
    now = datetime.now(tz=UTC)
    start = now - timedelta(hours=max(1, hours))

    buckets: dict[str, dict[str, Any]] = {}
    start_bucket = start.replace(minute=0, second=0, microsecond=0)
    end_bucket = now.replace(minute=0, second=0, microsecond=0)
    cursor = start_bucket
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

    loki_ready = ready_fn(loki_url)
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

    # Loki `sum_over_time(...[1h])` evaluated at step `T` covers `(T - 1h, T]`,
    # so query `[start_bucket + 1h, end_bucket + 1h]` and shift timestamps back 1h.
    metric_start = start_bucket + timedelta(hours=1)
    metric_end = end_bucket + timedelta(hours=1)

    def _ingest_metric_series(series_list: list[dict[str, Any]], stream_kind: str) -> None:
        for series in series_list:
            metric = series.get("metric", {})
            tier = str(metric.get("security_tier", "")) if isinstance(metric, dict) else ""
            for pair in series.get("values", []):
                if not isinstance(pair, (list, tuple)) or len(pair) < 2:
                    continue
                try:
                    ts_sec = float(pair[0])
                    hits = max(0, int(round(float(pair[1]))))
                except (ValueError, TypeError):
                    continue
                if hits <= 0:
                    continue

                bucket_dt = (
                    datetime.fromtimestamp(ts_sec, tz=UTC).replace(
                        minute=0, second=0, microsecond=0
                    )
                    - timedelta(hours=1)
                )
                bucket_key = bucket_dt.isoformat()
                if bucket_key not in buckets:
                    continue

                totals["total_events"] += hits
                if stream_kind == "pfsense":
                    if tier == "tier_1_outbound_suspicious":
                        totals["tier1_events"] += hits
                        buckets[bucket_key]["tier1"] += hits
                    elif tier == "tier_2_access_and_auth":
                        totals["tier2_events"] += hits
                        buckets[bucket_key]["tier2"] += hits
                    elif tier == "tier_3_wan_blocked":
                        totals["tier3_blocks"] += hits
                        buckets[bucket_key]["tier3"] += hits
                elif stream_kind == "fritzbox":
                    totals["fritzbox_events"] += hits
                    buckets[bucket_key]["fritzbox"] += hits
                elif stream_kind == "endpoint":
                    totals["endpoint_events"] += hits
                    buckets[bucket_key]["endpoint"] += hits

    metric_queries = [
        (
            'sum by (security_tier) (sum_over_time({app="pfsense", '
            'security_tier=~"tier_1_outbound_suspicious|tier_2_access_and_auth|tier_3_wan_blocked"} '
            '| json hit_count="hit_count" | unwrap hit_count | __error__="" [1h]))',
            "pfsense",
        ),
        (
            'sum(sum_over_time({app="fritzbox", security_tier!="ai_report"} '
            '| json hit_count="hit_count" | unwrap hit_count | __error__="" [1h]))',
            "fritzbox",
        ),
        (
            'sum(sum_over_time({app="endpoint_audit", security_tier!="ai_report"} '
            '| json hit_count="hit_count" | unwrap hit_count | __error__="" [1h]))',
            "endpoint",
        ),
    ]
    for query, kind in metric_queries:
        try:
            series_list = query_metric_range_fn(
                loki_url, query, metric_start, metric_end, step_seconds=3600
            )
            _ingest_metric_series(series_list, kind)
        except Exception as exc:  # noqa: BLE001
            logger.debug("Loki metric query '%s' failed: %s", query, exc)

    latest_ts: datetime | None = None
    try:
        latest_streams = query_range_fn(
            loki_url,
            '{app=~"pfsense|fritzbox|endpoint_audit", security_tier!~"ai_report|tier_0_dhcp_identity"}',
            start,
            now,
            limit=1,
        )
        for stream in latest_streams:
            for ts_ns_str, _raw_line in stream.get("values", []):
                try:
                    ts_dt = datetime.fromtimestamp(int(ts_ns_str) / 1e9, tz=UTC)
                except (ValueError, TypeError):
                    continue
                if latest_ts is None or ts_dt > latest_ts:
                    latest_ts = ts_dt
    except Exception as exc:  # noqa: BLE001
        logger.debug("Loki latest-event query failed: %s", exc)

    if latest_ts is not None:
        totals["last_event_at"] = latest_ts.isoformat()

    return {
        "loki_ready": True,
        "router_source": router_source,
        "hours": hours,
        "kpis": totals,
        "hourly_series": list(buckets.values()),
    }


def discover_pfsense_syslog(
    loki_url: str,
    *,
    lookback_minutes: int = 15,
    configured_interface_context: str = "",
    ready_fn: LokiReadyFn = check_loki_ready,
    query_range_fn: LokiRangeQueryFn = query_loki_range,
) -> dict[str, Any]:
    """Inspect per-tier `{app="pfsense"}` streams to detect interfaces, gateways, and Double-NAT DMZ."""
    now = datetime.now(tz=UTC)
    start = now - timedelta(minutes=max(1, lookback_minutes))
    configured_ifaces = _parse_configured_interface_names(configured_interface_context)

    if not ready_fn(loki_url):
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
            streams.extend(query_range_fn(loki_url, query, start, now, limit=500))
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
    ready_fn: LokiReadyFn = check_loki_ready,
    query_range_fn: LokiRangeQueryFn = query_loki_range,
) -> int:
    """Import historical `{security_tier="ai_report"}` entries from Loki into SQLite if missing."""
    if not ready_fn(loki_url):
        return 0
    now = datetime.now(tz=UTC)
    start = now - timedelta(hours=max(1, hours))
    try:
        streams = query_range_fn(loki_url, '{security_tier="ai_report"}', start, now, limit=200)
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
