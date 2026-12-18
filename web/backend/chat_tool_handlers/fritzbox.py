"""Read-only AVM FRITZ!Box SOC chat tool builders."""

from __future__ import annotations

from typing import Any

from src.network_context import lookup_mac_vendor

from ..loki.client import LokiRecordsQueryFn, query_loki_records
from ..loki.enrichment import GeoIPBatchFn, resolve_geoip_batch
from .types import ChatToolContext


def build_fritzbox_summary(
    ctx: ChatToolContext,
    *,
    hours: int = 24,
    include_geoip: bool = True,
    query_fn: LokiRecordsQueryFn = query_loki_records,
    geoip_fn: GeoIPBatchFn = resolve_geoip_batch,
) -> dict[str, Any]:
    """Produce a structured AVM FRITZ!Box security summary from Loki `{app="fritzbox"}`."""
    enrich_geoip = include_geoip and bool(ctx.raw_settings.get("enable_geoip", True))
    auth_records = query_fn(ctx.loki_url, '{app="fritzbox", category="auth"}', hours=hours, limit=1000)
    device_records = query_fn(ctx.loki_url, '{app="fritzbox", category="device"}', hours=hours, limit=2000)
    exposure_records = query_fn(ctx.loki_url, '{app="fritzbox", category="exposure"}', hours=hours, limit=1000)
    wan_records = query_fn(ctx.loki_url, '{app="fritzbox", category="wan"}', hours=hours, limit=2000)
    ai_records = query_fn(ctx.loki_url, '{app="fritzbox", security_tier="ai_report"}', hours=hours, limit=50)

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
    geo_map = geoip_fn(geo_candidates) if (enrich_geoip and geo_candidates) else {}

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


def build_fritzbox_devices(
    ctx: ChatToolContext,
    *,
    hours: int = 168,
    query_fn: LokiRecordsQueryFn = query_loki_records,
) -> dict[str, Any]:
    """List observed LAN, Wi-Fi, and Guest devices from `{app="fritzbox", category="device"}`."""
    records = query_fn(ctx.loki_url, '{app="fritzbox", category="device"}', hours=hours, limit=4000)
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


def build_fritzbox_exposure(
    ctx: ChatToolContext,
    *,
    hours: int = 168,
    query_fn: LokiRecordsQueryFn = query_loki_records,
) -> dict[str, Any]:
    """Inspect FRITZ!Box port forwarding, UPnP, DMZ, remote access, and firmware events."""
    records = query_fn(ctx.loki_url, '{app="fritzbox", category="exposure"}', hours=hours, limit=2000)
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
