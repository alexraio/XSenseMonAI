"""Allowlisted Event Explorer LogQL builder, syslog summary formatter, and query runner."""

from __future__ import annotations

import json
import logging
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from runtime_store import RuntimeStore
from src.device_identity import normalize_mac
from src.network_context import lookup_mac_vendor

from .client import LokiRangeQueryFn, LokiReadyFn, check_loki_ready, query_loki_range
from .enrichment import clean_placeholder, load_leases_by_ip

logger = logging.getLogger("xsensemon.loki_reader")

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

_RFC3164_PREFIX_RE = re.compile(
    r"^(?:<\d{1,3}>)?[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+(?:\S+\s+)?"
)
_RFC5424_PREFIX_RE = re.compile(r"^(?:<\d{1,3}>)?\d+\s+\S+\s+\S+\s+")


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
    ready_fn: LokiReadyFn = check_loki_ready,
    query_range_fn: LokiRangeQueryFn = query_loki_range,
) -> dict[str, Any]:
    """Query recent raw telemetry events from Loki with safe LogQL allowlists."""
    clamped_minutes = max(5, min(1440, int(minutes)))
    clamped_limit = max(10, min(500, int(limit)))
    clean_source = source if source in _ALLOWED_EXPLORER_SOURCES else "all"
    clean_tier = tier.strip().lower()
    needle = search.strip().lower()

    if not ready_fn(loki_url):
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
        streams = query_range_fn(loki_url, logql, start, now, limit=fetch_limit)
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

    leases_by_ip = load_leases_by_ip(analyzer_state_dir, store)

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
            src_ip = clean_placeholder(str(parsed.get("src_ip") or ""))
            src_host = clean_placeholder(
                str(parsed.get("src_host") or parsed.get("client_hostname") or "")
            )
            src_mac = normalize_mac(
                str(parsed.get("src_mac") or parsed.get("client_mac") or "")
            )
            dst_ip = clean_placeholder(str(parsed.get("dst_ip") or ""))
            dst_host = clean_placeholder(str(parsed.get("dst_host") or ""))
            src_port = str(parsed.get("src_port") or "")
            dst_port = str(parsed.get("dst_port") or parsed.get("port") or "")
            proto = clean_placeholder(str(parsed.get("proto") or ""))
            interface = clean_placeholder(str(parsed.get("interface") or ""))
            host = str(parsed.get("host") or labels.get("host") or "")
            host_os = str(parsed.get("host_os") or "")
            process_name = str(parsed.get("process_name") or "")
            binary_path = str(parsed.get("binary_path") or "")
            persistence_path = str(parsed.get("persistence_path") or "")
            user = str(parsed.get("user") or "")
            action = str(parsed.get("action") or "")
            severity = str(
                parsed.get("severity_hint") or ("medium" if "suspicious" in tier_or_cat else "info")
            )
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
                summary_parts = [
                    p for p in (host, process_name or binary_path or persistence_path, sub_type) if p
                ]
                if dst_ip and dst_port:
                    summary_parts.append(f"-> {dst_ip}:{dst_port}")
                summary = " | ".join(summary_parts)
            elif ev_source == "fritzbox":
                summary = " | ".join(
                    p
                    for p in (
                        sub_type,
                        src_host or src_ip or src_mac,
                        dst_ip,
                        parsed.get("mapping_description") or "",
                    )
                    if p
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
