#!/usr/bin/env python3
"""Synthetic AVM FRITZ!Box TR-064 event generator for end-to-end smoke tests.

Sends gzipped JSON event batches to Vector (`POST /v1/fritzbox`) using Bearer auth.
Uses strictly RFC 1918 and RFC 5737 documentation IPs.
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import sys
import urllib.error
import urllib.request
import uuid
from datetime import UTC, datetime


def _make_event(
    *,
    category: str,
    sub_type: str,
    severity_hint: str,
    action: str,
    router_name: str = "fritzbox-7530",
    src_ip: str = "",
    dst_ip: str = "",
    src_mac: str = "",
    src_host: str = "",
    interface_type: str = "",
    is_guest: bool = False,
    port: int = 0,
    internal_port: int = 0,
    proto: str = "",
    mapping_description: str = "",
    user: str = "",
    public_ip: str = "198.51.100.25",
    upload_mbps: float = 0.5,
    download_mbps: float = 12.4,
    wan_status: str = "connected",
    raw_log: str = "",
    hit_count: int = 1,
) -> dict[str, object]:
    return {
        "schema_version": "1.0",
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.now(tz=UTC).isoformat(),
        "router_name": router_name,
        "router_model": "FRITZ!Box 7530",
        "firmware_version": "164.08.02",
        "category": category,
        "sub_type": sub_type,
        "severity_hint": severity_hint,
        "action": action,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_mac": src_mac,
        "src_host": src_host,
        "interface_type": interface_type,
        "is_guest": is_guest,
        "port": port,
        "internal_port": internal_port,
        "proto": proto,
        "mapping_description": mapping_description,
        "user": user,
        "public_ip": public_ip,
        "upload_mbps": upload_mbps,
        "download_mbps": download_mbps,
        "wan_status": wan_status,
        "raw_log": raw_log,
        "hit_count": hit_count,
    }


def build_scenario_events(scenario: str) -> list[dict[str, object]]:
    """Build synthetic FRITZ!Box events for `baseline`, `attack`, or `all`."""
    baseline = [
        _make_event(
            category="device",
            sub_type="device_baseline",
            severity_hint="info",
            action="baseline",
            src_ip="192.168.178.10",
            src_mac="00:00:5e:00:53:10",
            src_host="nas-homelab",
            interface_type="Ethernet",
            raw_log="Baseline device nas-homelab (192.168.178.10)",
        ),
        _make_event(
            category="exposure",
            sub_type="port_mapping_baseline",
            severity_hint="info",
            action="baseline",
            dst_ip="192.168.178.2",
            port=0,
            internal_port=0,
            proto="tcp",
            mapping_description="Exposed Host (pfsense-wan)",
            raw_log="Baseline exposure TCP:0 -> 192.168.178.2:0",
        ),
        _make_event(
            category="wan",
            sub_type="wan_telemetry",
            severity_hint="info",
            action="sample",
            upload_mbps=1.2,
            download_mbps=24.5,
        ),
    ]

    attack = [
        _make_event(
            category="auth",
            sub_type="webgui_login_failed",
            severity_hint="high",
            action="failed",
            src_ip="203.0.113.77",
            user="admin",
            hit_count=4,
            raw_log="10.12.26 19:45:12 Accesso all'interfaccia utente del FRITZ!Box dall'indirizzo IP 203.0.113.77 non riuscito (password errata).",
        ),
        _make_event(
            category="device",
            sub_type="device_new",
            severity_hint="high",
            action="discovered",
            src_ip="192.168.178.144",
            src_mac="d4:8a:fc:11:22:33",
            src_host="esp-unknown-sensor",
            interface_type="802.11",
            raw_log="New device joined: host=esp-unknown-sensor mac=d4:8a:fc:11:22:33 ip=192.168.178.144",
        ),
        _make_event(
            category="exposure",
            sub_type="upnp_port_opened",
            severity_hint="high",
            action="opened",
            dst_ip="192.168.178.144",
            port=4444,
            internal_port=4444,
            proto="tcp",
            mapping_description="UPnP-Relay",
            raw_log="Exposure added (upnp_port_opened): TCP:4444 -> 192.168.178.144:4444 (UPnP-Relay)",
        ),
        _make_event(
            category="wan",
            sub_type="upload_traffic_spike",
            severity_hint="high",
            action="spike",
            upload_mbps=46.8,
            download_mbps=3.1,
            raw_log="Sustained upload traffic spike: 46.80 Mbps (threshold=16.00 Mbps, streak=3 polls)",
        ),
    ]

    if scenario == "baseline":
        return baseline
    if scenario == "attack":
        return attack
    return baseline + attack


def send_events(url: str, token: str, events: list[dict[str, object]]) -> int:
    payload = gzip.compress(json.dumps(events, ensure_ascii=False).encode("utf-8"))
    headers = {
        "Content-Type": "application/json",
        "Content-Encoding": "gzip",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(url, data=payload, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=15) as resp:
        return int(resp.status)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Send synthetic AVM FRITZ!Box events to Vector /v1/fritzbox."
    )
    parser.add_argument(
        "--url",
        default=os.getenv("VECTOR_FRITZBOX_URL", "http://localhost:5143/v1/fritzbox"),
        help="Target Vector FRITZ!Box HTTP URL (default: http://localhost:5143/v1/fritzbox)",
    )
    parser.add_argument(
        "--token",
        default=os.getenv("FRITZBOX_INGEST_TOKEN", ""),
        help="Bearer token for Vector FRITZ!Box ingestion",
    )
    parser.add_argument(
        "--scenario",
        choices=["baseline", "attack", "all"],
        default="all",
        help="Synthetic event scenario to send",
    )
    args = parser.parse_args()

    events = build_scenario_events(args.scenario)
    try:
        status = send_events(args.url, args.token, events)
    except urllib.error.URLError as exc:
        print(f"Failed to send synthetic FRITZ!Box events to {args.url}: {exc}", file=sys.stderr)
        return 1

    print(f"Sent {len(events)} synthetic FRITZ!Box event(s) to {args.url} (HTTP {status}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
