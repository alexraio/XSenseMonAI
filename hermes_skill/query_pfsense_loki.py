#!/usr/bin/env python3
"""Standalone zero-dependency CLI tool for Hermes Agent to query pfSense logs in Grafana Loki.

Runs with Python 3.10+ standard library only (no pip install required on the Hermes Ubuntu VM).
Set LOKI_URL environment variable (e.g. export LOKI_URL="http://192.168.1.10:3100") or pass --loki-url.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

GEOIP_BATCH_URL = (
    "http://ip-api.com/batch?fields=status,query,country,countryCode,city,isp,org,as"
)

BUILTIN_PFSENSE_RULE_TRACKERS: dict[str, str] = {
    "11000": "Block bogon networks (WAN)",
    "12000": "Block private networks (WAN)",
    "1000000101": "Built-in IPv4 scrub/invalid block",
    "1000000102": "Built-in IPv4 block rule",
    "1000000103": "Default deny IPv4",
    "1000000104": "Default deny IPv4 (egress)",
    "1000000105": "Default deny IPv6",
    "1000000106": "Default deny IPv6 (egress)",
}

KNOWN_OUI_VENDORS: dict[str, str] = {
    "02:42": "Docker Container",
    "52:54:00": "QEMU/KVM",
    "bc:24:11": "Proxmox VE",
    "00:50:56": "VMware",
    "00:0c:29": "VMware",
    "00:1c:14": "VMware",
    "08:00:27": "VirtualBox",
    "00:15:5d": "Microsoft Hyper-V",
    "b8:27:eb": "Raspberry Pi",
    "dc:a6:32": "Raspberry Pi",
    "e4:5f:01": "Raspberry Pi",
    "2c:cf:67": "Raspberry Pi",
    "d8:3a:dd": "Raspberry Pi",
    "24:5e:be": "QNAP",
    "00:08:9b": "QNAP",
    "00:11:32": "Synology",
    "90:09:d0": "Synology",
    "fc:ec:da": "Ubiquiti",
    "78:45:58": "Ubiquiti",
    "f4:e2:c6": "Ubiquiti",
    "b4:fb:e4": "Ubiquiti",
    "74:83:c2": "Ubiquiti",
    "24:5a:4c": "Ubiquiti",
    "80:2a:a8": "Ubiquiti",
    "c8:0e:14": "AVM Fritz!Box",
    "e0:28:6d": "AVM Fritz!Box",
    "3c:a6:2f": "AVM Fritz!Box",
    "9c:c7:a6": "AVM Fritz!Box",
    "00:1b:21": "Intel",
    "a0:36:9f": "Intel",
    "08:91:a3": "Amazon",
    "fc:65:de": "Amazon",
    "44:65:0d": "Amazon",
    "68:54:fd": "Amazon",
    "00:a0:de": "Yamaha",
    "d4:8a:fc": "Espressif (IoT)",
    "e4:65:b8": "Espressif (IoT)",
    "34:cd:b0": "Espressif (IoT)",
    "ac:15:18": "Espressif (IoT)",
    "d8:1f:12": "Tuya / Smart Home",
    "00:17:88": "Philips Hue",
    "ec:b5:fa": "Philips Hue",
    "00:0e:58": "Sonos",
    "b8:e9:37": "Sonos",
    "94:9f:3e": "Sonos",
    "e8:db:84": "Shelly / Espressif",
    "cc:50:e3": "Espressif (IoT)",
}

_MAC_CLEAN_RE = re.compile(r"^[0-9a-f]{12}$")


def _load_hermes_env_defaults(env_path: Path | None = None) -> dict[str, str]:
    """Read key=value settings from `~/.hermes/.env` (or `$HERMES_ENV_FILE`) using stdlib only."""
    target = (
        env_path
        if env_path is not None
        else Path(os.getenv("HERMES_ENV_FILE", "~/.hermes/.env")).expanduser()
    )
    if not target.is_file():
        return {}

    parsed: dict[str, str] = {}
    try:
        raw_lines = target.read_text(encoding="utf-8").splitlines()
    except OSError:
        return {}

    for raw_line in raw_lines:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if not key:
            continue
        if len(val) >= 2 and ((val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")):
            val = val[1:-1]
        parsed[key] = val
    return parsed


def _get_setting(
    name: str,
    default: str = "",
    hermes_env: dict[str, str] | None = None,
) -> str:
    """Resolve a setting from OS environment first, then Hermes `.env` fallback, then default."""
    env_val = os.getenv(name)
    if env_val is not None and env_val != "":
        return env_val
    if hermes_env:
        fallback_val = hermes_env.get(name, "")
        if fallback_val != "":
            return fallback_val
    return default


def resolve_ptr_batch(ips: list[str], timeout_seconds: float = 1.5) -> dict[str, str]:
    """Perform bounded-timeout Reverse DNS (PTR) lookups for private/RFC1918 IPs."""
    candidates: list[str] = []
    for raw_ip in dict.fromkeys(ips):
        cleaned = (raw_ip or "").strip()
        if not cleaned or cleaned == "unknown":
            continue
        try:
            addr = ipaddress.ip_address(cleaned)
            if (
                addr.is_private
                and not addr.is_loopback
                and not addr.is_link_local
                and not addr.is_multicast
            ):
                candidates.append(cleaned)
        except ValueError:
            continue

    if not candidates:
        return {}

    candidates = candidates[:25]
    results: dict[str, str] = {}
    lock = threading.Lock()

    def _lookup(ip_str: str) -> None:
        try:
            fqdn, _, _ = socket.gethostbyaddr(ip_str)
            short = fqdn.strip().rstrip(".").split(".", 1)[0].lower()
            if short and short != "localhost":
                with lock:
                    results[ip_str] = short
        except (OSError, ValueError):
            pass

    threads: list[threading.Thread] = []
    for ip_str in candidates:
        t = threading.Thread(target=_lookup, args=(ip_str,), daemon=True)
        t.start()
        threads.append(t)

    deadline = time.monotonic() + max(0.1, timeout_seconds)
    for t in threads:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        t.join(timeout=remaining)

    with lock:
        return dict(results)


def _apply_ptr_to_identities(
    identities: dict[str, tuple[str, str, str]],
    candidate_ips: list[str],
    resolve_ptr: bool,
) -> None:
    """Populate missing hostnames in `identities` via bounded PTR lookups when enabled."""
    if not resolve_ptr:
        return
    missing = [
        ip
        for ip in dict.fromkeys(candidate_ips)
        if ip and ip != "unknown" and (ip not in identities or not identities[ip][0])
    ]
    if not missing:
        return
    ptr_map = resolve_ptr_batch(missing)
    for ip, hostname in ptr_map.items():
        prev = identities.get(ip)
        if prev is not None:
            identities[ip] = (hostname, prev[1], prev[2])
        else:
            identities[ip] = (hostname, "", "")


def format_rule_tracker(tracker: str | None) -> str:
    """Format a pfSense `rule_tracker` ID with its built-in description when recognized."""
    cleaned = (tracker or "").strip()
    if not cleaned:
        return ""
    desc = BUILTIN_PFSENSE_RULE_TRACKERS.get(cleaned, "")
    return f"{cleaned} ({desc})" if desc else cleaned


def lookup_mac_vendor(mac: str | None) -> str:
    """Resolve an offline OUI vendor label or flag Locally Administered (randomized) MACs."""
    if not mac:
        return ""
    hex_only = re.sub(r"[:.\-\s]", "", mac.strip().lower())
    if not _MAC_CLEAN_RE.match(hex_only):
        return ""

    octets = [hex_only[i : i + 2] for i in range(0, 12, 2)]
    prefix_3 = ":".join(octets[:3])
    if prefix_3 in KNOWN_OUI_VENDORS:
        return KNOWN_OUI_VENDORS[prefix_3]

    prefix_2 = ":".join(octets[:2])
    if prefix_2 in KNOWN_OUI_VENDORS:
        return KNOWN_OUI_VENDORS[prefix_2]

    first_byte = int(octets[0], 16)
    if (first_byte & 0x02) and not (first_byte & 0x01):
        return "Randomized / Private MAC (LAA)"
    return ""


def parse_interface_context(
    raw: str | None,
) -> dict[str, tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network | None]]:
    """Parse `PFSENSE_INTERFACE_CONTEXT` (`iface:Label[:CIDR]`) using stdlib only."""
    if not raw or not raw.strip():
        return {}
    roles: dict[str, tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network | None]] = {}
    for token in re.split(r"[,;\n]+", raw):
        entry = token.strip()
        if not entry:
            continue
        parts = entry.split(":", 2)
        if len(parts) < 2:
            continue
        iface = parts[0].strip().lower()
        label = parts[1].strip()
        cidr_raw = parts[2].strip() if len(parts) == 3 else ""
        if not iface or not label:
            continue
        net: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None
        display = f"{iface} ({label})"
        if cidr_raw:
            try:
                net = ipaddress.ip_network(cidr_raw, strict=False)
                display = f"{iface} ({label} · {net})"
            except ValueError:
                net = None
        roles[iface] = (display, net)
    return roles


def is_ip_outside_subnet(
    ip_str: str | None,
    network: ipaddress.IPv4Network | ipaddress.IPv6Network | None,
) -> bool:
    """Return True if `ip_str` is a valid IP of the same family outside `network`."""
    if not ip_str or network is None:
        return False
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    if addr.version != network.version:
        return False
    return addr not in network


def _parse_gateway_set(raw: str | None) -> set[str]:
    if not raw:
        return set()
    return {item.strip() for item in raw.split(",") if item.strip()}


def _build_dhcp_identities(records: list[dict[str, Any]]) -> dict[str, tuple[str, str, str]]:
    """Extract latest `(hostname, mac, vendor)` per IP from `tier_0_dhcp_identity` records."""
    identities: dict[str, tuple[str, str, str]] = {}
    for r in records:
        if r.get("security_tier") == "tier_0_dhcp_identity" and r.get("action") == "lease_ack":
            ip_k = str(r.get("src_ip") or "").strip()
            host_v = str(r.get("client_hostname") or "").strip()
            mac_v = str(r.get("client_mac") or "").strip().lower()
            if ip_k and ip_k not in identities and (host_v or mac_v):
                identities[ip_k] = (host_v, mac_v, lookup_mac_vendor(mac_v))
    return identities


def _format_identity_label(identity: tuple[str, str, str] | None) -> str:
    if not identity:
        return ""
    host_v, mac_v, vendor_v = identity
    mac_part = f"{mac_v} · {vendor_v}" if (mac_v and vendor_v) else mac_v
    if host_v and mac_part:
        return f"{host_v} | {mac_part}"
    return host_v or mac_part


def resolve_geoip_batch(
    ips: list[str],
    timeout: float = 5.0,
) -> dict[str, dict[str, str]]:
    """Resolve country, city, ISP, and ASN for a list of IPs using standard library only.

    Private/RFC1918 addresses are classified locally without external network calls.
    """
    results: dict[str, dict[str, str]] = {}
    public_ips: list[str] = []

    for raw_ip in dict.fromkeys(ips):
        if not raw_ip or raw_ip == "unknown":
            continue
        try:
            addr = ipaddress.ip_address(raw_ip)
            if addr.is_private or addr.is_loopback or addr.is_link_local:
                results[raw_ip] = {
                    "country": "Private Network (RFC1918)",
                    "country_code": "LAN",
                    "city": "",
                    "isp": "Internal Network",
                    "asn": "",
                }
            else:
                public_ips.append(raw_ip)
        except ValueError:
            continue

    if not public_ips:
        return results

    for i in range(0, len(public_ips), 100):
        chunk = public_ips[i : i + 100]
        req = urllib.request.Request(
            GEOIP_BATCH_URL,
            data=json.dumps(chunk).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "User-Agent": "PfsenseMon-HermesSkill/1.0",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                batch_data = json.loads(resp.read().decode("utf-8"))
            if isinstance(batch_data, list):
                for item in batch_data:
                    if isinstance(item, dict) and item.get("status") == "success":
                        ip_key = str(item.get("query") or "")
                        results[ip_key] = {
                            "country": str(item.get("country") or "Unknown"),
                            "country_code": str(item.get("countryCode") or ""),
                            "city": str(item.get("city") or ""),
                            "isp": str(item.get("isp") or item.get("org") or ""),
                            "asn": str(item.get("as") or ""),
                        }
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
            # Fail open gracefully if the Hermes VM is offline or rate-limited
            break

    return results


def query_loki(
    loki_url: str,
    logql: str,
    hours: int = 24,
    limit: int = 2000,
    start_ns: int | None = None,
    end_ns: int | None = None,
) -> list[dict[str, Any]]:
    """Execute a LogQL query_range request against Loki using Python's standard library."""
    if start_ns is None or end_ns is None:
        end_dt = datetime.now(tz=UTC)
        start_dt = end_dt - timedelta(hours=max(1, hours))
        eff_start_ns = int(start_dt.timestamp() * 1e9)
        eff_end_ns = int(end_dt.timestamp() * 1e9)
    else:
        eff_start_ns = start_ns
        eff_end_ns = end_ns

    params = urllib.parse.urlencode(
        {
            "query": logql,
            "start": str(eff_start_ns),
            "end": str(eff_end_ns),
            "limit": str(limit),
            "direction": "backward",
        }
    )
    url = f"{loki_url.rstrip('/')}/loki/api/v1/query_range?{params}"

    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except urllib.error.URLError as exc:
        print(
            json.dumps(
                {
                    "error": f"Failed to reach Loki at {loki_url}: {exc}",
                    "hint": "Check that the pfSense firewall rule allows TCP 3100 from the Hermes VLAN to the Loki host.",
                },
                indent=2,
            )
        )
        sys.exit(1)

    records: list[dict[str, Any]] = []
    for stream in payload.get("data", {}).get("result", []):
        labels = stream.get("stream", {})
        for ts_ns, raw_line in stream.get("values", []):
            try:
                entry = json.loads(raw_line)
                if not isinstance(entry, dict):
                    entry = {"raw_log": str(raw_line)}
            except json.JSONDecodeError:
                entry = {"raw_log": raw_line}

            entry["_timestamp_utc"] = datetime.fromtimestamp(
                int(ts_ns) / 1e9, tz=UTC
            ).isoformat()
            entry.setdefault("security_tier", labels.get("security_tier", "unknown"))
            records.append(entry)

    return records


def query_loki_paginated(
    loki_url: str,
    logql: str,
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


def cmd_summary(
    loki_url: str,
    hours: int,
    enrich_geoip: bool = True,
    interface_context: str = "",
    gateway_ips: str = "",
    tier3_max_pages: int = 10,
    resolve_ptr: bool = False,
) -> None:
    """Print an aggregated security summary using per-tier LogQL queries with paginated Tier 3."""
    roles = parse_interface_context(interface_context)
    gateways = _parse_gateway_set(gateway_ips)

    dhcp_records = query_loki(
        loki_url, '{app="pfsense", security_tier="tier_0_dhcp_identity"}', hours=hours, limit=1000
    )
    tier1_records = query_loki(
        loki_url,
        '{app="pfsense", security_tier="tier_1_outbound_suspicious"}',
        hours=hours,
        limit=3000,
    )
    tier2_records = query_loki(
        loki_url, '{app="pfsense", security_tier="tier_2_access_and_auth"}', hours=hours, limit=500
    )
    ai_records = query_loki(
        loki_url, '{app="pfsense", security_tier="ai_report"}', hours=hours, limit=50
    )
    tier3_records, tier3_truncated = query_loki_paginated(
        loki_url,
        '{app="pfsense", security_tier="tier_3_wan_blocked"}',
        hours=hours,
        page_limit=4000,
        max_pages=max(1, tier3_max_pages),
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
            iface_info = roles.get(iface)
            iface_label = iface_info[0] if iface_info else iface
            expected_net = iface_info[1] if iface_info else None
            outside_subnet = direction == "in" and is_ip_outside_subnet(src_ip, expected_net)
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

    tier3_window = {
        "from": from_ts,
        "to": to_ts,
        "hours_actually_covered": hours_covered,
        "records_fetched": len(tier3_records),
        "truncated_at_limit": tier3_truncated,
    }

    total_inspected = (
        len(dhcp_records)
        + len(tier1_records)
        + len(tier2_records)
        + len(ai_records)
        + len(tier3_records)
    )

    output = {
        "window_hours": hours,
        "total_records_inspected": total_inspected,
        "tier_1_suspicious_outbound": sorted(
            tier1_groups.values(), key=lambda x: x["hits"], reverse=True
        )[:25],
        "tier_2_auth_and_allowed_wan": [
            {"event": k, "hits": v}
            for k, v in sorted(tier2_events.items(), key=lambda x: x[1], reverse=True)[:20]
        ],
        "tier_3_window_covered_utc": tier3_window,
        "tier_3_top_wan_offenders": top_wan_attackers,
        "recent_ai_reports": ai_reports[:10],
    }
    print(json.dumps(output, indent=2, ensure_ascii=False))


def cmd_inspect_ip(
    loki_url: str,
    ip_address: str,
    hours: int,
    enrich_geoip: bool = True,
    interface_context: str = "",
    gateway_ips: str = "",
    resolve_ptr: bool = False,
) -> None:
    """Inspect all firewall and authentication events involving a specific IP address."""
    roles = parse_interface_context(interface_context)
    gateways = _parse_gateway_set(gateway_ips)

    clean_ip = ip_address.strip()
    try:
        ipaddress.ip_address(clean_ip)
        safe_ip = clean_ip
    except ValueError:
        safe_ip = clean_ip.replace('"', "").replace("\n", "").replace("\r", "")

    logql = f'{{app="pfsense"}} |= "{safe_ip}"'
    records = query_loki(loki_url, logql, hours=hours, limit=1000)
    geoip_info = (
        resolve_geoip_batch([safe_ip]).get(safe_ip, {}) if enrich_geoip else {}
    )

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

        if iface and iface != "unknown" and iface != "dhcp":
            interfaces_seen.add(iface)
            if iface in roles:
                interface_labels_seen.add(roles[iface][0])
        if tracker:
            rule_trackers_seen.add(tracker)

        if (
            tier_str != "tier_0_dhcp_identity"
            and direction == "in"
            and iface in roles
            and is_ip_outside_subnet(src_ip_rec, roles[iface][1])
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

        if len(timeline) < 30:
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
                    "raw_log": r.get("raw_log", "")[:160],
                }
            )

    output = {
        "inspected_ip": ip_address,
        "known_hostname": known_hostname
        or (resolve_ptr_batch([safe_ip]).get(safe_ip, "") if resolve_ptr else ""),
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
    print(json.dumps(output, indent=2, ensure_ascii=False))


def cmd_outbound(
    loki_url: str,
    hours: int,
    interface_context: str = "",
    gateway_ips: str = "",
    resolve_ptr: bool = False,
) -> None:
    """List and group all Tier 1 suspicious outbound or lateral movement events."""
    roles = parse_interface_context(interface_context)
    gateways = _parse_gateway_set(gateway_ips)

    dhcp_records = query_loki(
        loki_url, '{app="pfsense", security_tier="tier_0_dhcp_identity"}', hours=hours, limit=1000
    )
    dhcp_identities = _build_dhcp_identities(dhcp_records)

    logql = '{app="pfsense", security_tier="tier_1_outbound_suspicious"}'
    records = query_loki(loki_url, logql, hours=hours, limit=2000)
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
            iface_info = roles.get(iface)
            iface_label = iface_info[0] if iface_info else iface
            expected_net = iface_info[1] if iface_info else None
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
                and is_ip_outside_subnet(src_ip, expected_net),
                "dst_is_firewall_gateway": dst_ip in gateways
                or (bool(fw_host) and dst_ip == fw_host),
            }
            grouped[key] = bucket

        bucket["total_hits"] += hits
        if src_port != "0" and src_port not in bucket["src_ports"] and len(bucket["src_ports"]) < 5:
            bucket["src_ports"].append(src_port)

    grouped_list = sorted(grouped.values(), key=lambda x: x["total_hits"], reverse=True)
    print(
        json.dumps(
            {
                "window_hours": hours,
                "count": len(records),
                "grouped_flows": grouped_list,
                "events": records[:50],
            },
            indent=2,
            ensure_ascii=False,
        )
    )


def cmd_ai_reports(loki_url: str, hours: int, source: str = "pfsense") -> None:
    """Retrieve historical AI security reports stored in Loki."""
    app_filter = "pfsense|fritzbox" if source == "all" else source
    logql = f'{{app=~"{app_filter}", security_tier="ai_report"}}'
    records = query_loki(loki_url, logql, hours=hours, limit=50)
    print(
        json.dumps(
            {
                "window_hours": hours,
                "source": source,
                "reports_count": len(records),
                "reports": records,
            },
            indent=2,
            ensure_ascii=False,
        )
    )


def cmd_fritzbox_summary(
    loki_url: str,
    hours: int,
    enrich_geoip: bool = True,
) -> None:
    """Produce a structured AVM FRITZ!Box security summary from Loki `{app="fritzbox"}`."""
    auth_records = query_loki(loki_url, '{app="fritzbox", category="auth"}', hours=hours, limit=1000)
    device_records = query_loki(loki_url, '{app="fritzbox", category="device"}', hours=hours, limit=2000)
    exposure_records = query_loki(loki_url, '{app="fritzbox", category="exposure"}', hours=hours, limit=1000)
    wan_records = query_loki(loki_url, '{app="fritzbox", category="wan"}', hours=hours, limit=2000)
    ai_records = query_loki(loki_url, '{app="fritzbox", security_tier="ai_report"}', hours=hours, limit=50)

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
        if r.get("sub_type") not in {"wan_baseline", "wan_telemetry", "wan_link_up", "wan_connected", "dsl_sync_ok"}
    ]

    output = {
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
    print(json.dumps(output, indent=2, ensure_ascii=False))


def cmd_fritzbox_devices(loki_url: str, hours: int) -> None:
    """List latest observed devices from FRITZ!Box `{app="fritzbox", category="device"}`."""
    records = query_loki(loki_url, '{app="fritzbox", category="device"}', hours=hours, limit=4000)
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
    print(
        json.dumps(
            {
                "window_hours": hours,
                "devices_count": len(devices),
                "devices": devices,
            },
            indent=2,
            ensure_ascii=False,
        )
    )


def cmd_fritzbox_exposure(loki_url: str, hours: int) -> None:
    """Inspect FRITZ!Box port forwarding, UPnP, DMZ, remote access, and firmware events."""
    records = query_loki(loki_url, '{app="fritzbox", category="exposure"}', hours=hours, limit=2000)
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
            "raw_log": r.get("raw_log"),
        }
        for r in records
    ]
    print(
        json.dumps(
            {
                "window_hours": hours,
                "events_count": len(events),
                "exposure_events": events[:100],
            },
            indent=2,
            ensure_ascii=False,
        )
    )


def main() -> None:
    hermes_env = _load_hermes_env_defaults()
    default_loki_url = _get_setting("LOKI_URL", "http://localhost:3100", hermes_env)
    default_iface_ctx = _get_setting("PFSENSE_INTERFACE_CONTEXT", "", hermes_env)
    default_gw_ips = _get_setting("PFSENSE_GATEWAY_IPS", "", hermes_env)
    default_resolve_ptr = _get_setting("PFSENSE_ENABLE_PTR", "false", hermes_env).strip().lower() in {
        "1",
        "true",
        "yes",
    }

    parser = argparse.ArgumentParser(
        description="Hermes Agent CLI tool for querying pfSense security telemetry in Grafana Loki."
    )
    parser.add_argument(
        "--loki-url",
        default=default_loki_url,
        help="Base URL of the Grafana Loki instance (default: $LOKI_URL, ~/.hermes/.env, or http://localhost:3100)",
    )
    parser.add_argument(
        "--interface-context",
        default=default_iface_ctx,
        help="Optional interface role/subnet mapping (iface:Label:CIDR,... or $PFSENSE_INTERFACE_CONTEXT)",
    )
    parser.add_argument(
        "--gateway-ips",
        default=default_gw_ips,
        help="Optional comma-separated pfSense gateway IPs (or $PFSENSE_GATEWAY_IPS)",
    )
    parser.add_argument(
        "--no-geoip",
        action="store_true",
        help="Disable external GeoIP/ASN batch enrichment",
    )
    parser.add_argument(
        "--resolve-ptr",
        action="store_true",
        default=default_resolve_ptr,
        help="Enable bounded-timeout Reverse DNS (PTR) fallback for internal IPs missing a DHCP hostname",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    p_sum = subparsers.add_parser("summary", help="Get a 3-Tier security summary")
    p_sum.add_argument("--hours", type=int, default=24, help="Lookback window in hours (default: 24)")
    p_sum.add_argument(
        "--tier3-max-pages",
        type=int,
        default=10,
        help="Maximum Loki pages (4000 records/page) to fetch for Tier 3 summary (default: 10)",
    )
    p_sum.add_argument(
        "--no-geoip",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Disable GeoIP/ASN enrichment",
    )
    p_sum.add_argument(
        "--resolve-ptr",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Enable bounded Reverse DNS (PTR) fallback for internal IPs",
    )

    p_ip = subparsers.add_parser("inspect-ip", help="Investigate a specific external or internal IP")
    p_ip.add_argument("ip", help="IPv4 or IPv6 address to investigate")
    p_ip.add_argument("--hours", type=int, default=168, help="Lookback window in hours (default: 168 / 7d)")
    p_ip.add_argument(
        "--no-geoip",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Disable GeoIP/ASN enrichment",
    )
    p_ip.add_argument(
        "--resolve-ptr",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Enable bounded Reverse DNS (PTR) fallback for internal IPs",
    )

    p_out = subparsers.add_parser("outbound", help="List Tier 1 suspicious outbound LAN->WAN traffic")
    p_out.add_argument("--hours", type=int, default=24, help="Lookback window in hours (default: 24)")
    p_out.add_argument(
        "--resolve-ptr",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Enable bounded Reverse DNS (PTR) fallback for internal IPs",
    )

    p_ai = subparsers.add_parser("ai-reports", help="List recent AI security assessments")
    p_ai.add_argument("--hours", type=int, default=72, help="Lookback window in hours (default: 72)")
    p_ai.add_argument(
        "--source",
        choices=["pfsense", "fritzbox", "all"],
        default="pfsense",
        help="Router telemetry source (default: pfsense)",
    )

    p_fb_sum = subparsers.add_parser(
        "fritzbox-summary", help="Get an AVM FRITZ!Box security & WAN summary"
    )
    p_fb_sum.add_argument("--hours", type=int, default=24, help="Lookback window in hours (default: 24)")
    p_fb_sum.add_argument(
        "--no-geoip",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Disable GeoIP/ASN enrichment",
    )

    p_fb_dev = subparsers.add_parser(
        "fritzbox-devices", help="List LAN/Wi-Fi/Guest devices observed on FRITZ!Box"
    )
    p_fb_dev.add_argument("--hours", type=int, default=168, help="Lookback window in hours (default: 168 / 7d)")

    p_fb_exp = subparsers.add_parser(
        "fritzbox-exposure", help="Inspect FRITZ!Box port forwarding, UPnP, DMZ, and posture events"
    )
    p_fb_exp.add_argument("--hours", type=int, default=168, help="Lookback window in hours (default: 168 / 7d)")

    args = parser.parse_args()
    enrich_geoip = not getattr(args, "no_geoip", False)
    resolve_ptr = bool(getattr(args, "resolve_ptr", False))

    if args.command == "summary":
        cmd_summary(
            args.loki_url,
            args.hours,
            enrich_geoip=enrich_geoip,
            interface_context=args.interface_context,
            gateway_ips=args.gateway_ips,
            tier3_max_pages=args.tier3_max_pages,
            resolve_ptr=resolve_ptr,
        )
    elif args.command == "inspect-ip":
        cmd_inspect_ip(
            args.loki_url,
            args.ip,
            args.hours,
            enrich_geoip=enrich_geoip,
            interface_context=args.interface_context,
            gateway_ips=args.gateway_ips,
            resolve_ptr=resolve_ptr,
        )
    elif args.command == "outbound":
        cmd_outbound(
            args.loki_url,
            args.hours,
            interface_context=args.interface_context,
            gateway_ips=args.gateway_ips,
            resolve_ptr=resolve_ptr,
        )
    elif args.command == "ai-reports":
        cmd_ai_reports(args.loki_url, args.hours, source=args.source)
    elif args.command == "fritzbox-summary":
        cmd_fritzbox_summary(args.loki_url, args.hours, enrich_geoip=enrich_geoip)
    elif args.command == "fritzbox-devices":
        cmd_fritzbox_devices(args.loki_url, args.hours)
    elif args.command == "fritzbox-exposure":
        cmd_fritzbox_exposure(args.loki_url, args.hours)


if __name__ == "__main__":
    main()
