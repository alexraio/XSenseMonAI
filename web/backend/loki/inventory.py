"""Endpoint agent aggregation and LAN/VLAN device inventory enrichment."""

from __future__ import annotations

import ipaddress
import json
import logging
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from runtime_store import RuntimeStore
from src.device_identity import (
    DeviceIdentityStore,
    is_private_ip,
    normalize_hostname,
    normalize_mac,
)
from src.network_context import lookup_mac_vendor, parse_interface_context

from .client import LokiRangeQueryFn, LokiReadyFn, check_loki_ready, query_loki_range
from .enrichment import resolve_ptr_batch

logger = logging.getLogger("xsensemon.loki_reader")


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


def _aggregate_endpoint_hosts(
    streams: list[dict[str, Any]], now: datetime
) -> dict[str, dict[str, Any]]:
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
            if category == "heartbeat" and (
                not rec["last_heartbeat"] or ts_iso > rec["last_heartbeat"]
            ):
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


def fetch_endpoint_agents(
    loki_url: str,
    *,
    hours: int = 168,
    ready_fn: LokiReadyFn = check_loki_ready,
    query_range_fn: LokiRangeQueryFn = query_loki_range,
) -> dict[str, Any]:
    """Aggregate connected endpoint audit agents (`{app='endpoint_audit'}`) from Loki."""
    now = datetime.now(tz=UTC)
    start = now - timedelta(hours=max(1, hours))
    if not ready_fn(loki_url):
        return {
            "loki_ready": False,
            "hours": hours,
            "summary": {"total": 0, "online": 0, "stale": 0, "offline": 0},
            "agents": [],
        }

    try:
        streams = query_range_fn(loki_url, '{app="endpoint_audit"}', start, now, limit=2000)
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


def fetch_discovered_devices(
    loki_url: str,
    analyzer_state_dir: Path,
    *,
    hours: int = 168,
    enable_ptr_fallback: bool = True,
    interface_context: str = "",
    store: RuntimeStore | None = None,
    ready_fn: LokiReadyFn = check_loki_ready,
    query_range_fn: LokiRangeQueryFn = query_loki_range,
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

    loki_ready = ready_fn(loki_url)
    agents_by_host: dict[str, dict[str, Any]] = {}
    agents_by_ip: dict[str, dict[str, Any]] = {}

    if loki_ready:
        try:
            dhcp_streams = query_range_fn(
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
            ep_streams = query_range_fn(loki_url, '{app="endpoint_audit"}', start, now, limit=1500)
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
            fb_streams = query_range_fn(loki_url, '{app="fritzbox"}', start, now, limit=1000)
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
            ptr_map = resolve_ptr_batch(unresolved_ips, wait_timeout=0.5)
            for ip_str, resolved_host in ptr_map.items():
                if ip_str in by_ip and not by_ip[ip_str]["hostname"]:
                    by_ip[ip_str]["hostname"] = resolved_host

    # Enrich interface context labels, MAC OUI vendor, and agent badges
    iface_roles = parse_interface_context(interface_context)
    cidr_roles = [
        r
        for _, r in sorted(
            ((r.network.prefixlen, r) for r in iface_roles.values() if r.network is not None),
            key=lambda pair: pair[0],
            reverse=True,
        )
    ]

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
