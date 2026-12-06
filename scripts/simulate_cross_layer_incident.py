#!/usr/bin/env python3
"""Synthetic Cross-Layer Incident Simulator (pfSense + Endpoint Agent).

Sends:
1. pfSense Tier 1 outbound uncommon-port syslog over UDP (default 127.0.0.1:5140).
2. Gzipped JSON endpoint audit batch over HTTP POST (default http://127.0.0.1:5142/v1/events)
   with Bearer Token authentication containing:
   - macbook-dev heartbeat
   - macbook-dev network_socket matching the pfSense Tier 1 C2 flow (/tmp/updater, pid=4123)
   - macbook-dev persistence LaunchAgent added
   - qnap-nas repeated qnap_auth_failed attempts from RFC 5737 external IP 203.0.113.88
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import socket
import urllib.request
from datetime import UTC, datetime


def send_udp_syslog(host: str, port: int, message: str) -> None:
    """Send a single RFC 3164 syslog line over UDP."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(message.encode("utf-8"), (host, port))


def build_pfsense_tier1_c2(src_ip: str, dst_ip: str, src_port: int, dst_port: int) -> str:
    """Build a synthetic pfSense filterlog CSV line for suspicious outbound traffic."""
    return (
        f"<134>Dec 04 12:00:00 pfSense.localdomain filterlog[41205]: "
        f"4,,,1000000105,igb1,match,pass,in,4,0x0,,64,12345,0,none,"
        f"6,tcp,60,{src_ip},{dst_ip},{src_port},{dst_port},0,S,123456,,65535,,mss"
    )


def post_endpoint_batch(url: str, token: str, events: list[dict[str, object]]) -> int:
    """Send a gzipped JSON array of endpoint events to Vector http_server."""
    payload = gzip.compress(json.dumps(events).encode("utf-8"))
    headers = {
        "Content-Type": "application/json",
        "Content-Encoding": "gzip",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(url=url, data=payload, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return int(resp.status)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Simulate a correlated pfSense + Endpoint security incident."
    )
    parser.add_argument("--syslog-host", default="127.0.0.1", help="Vector syslog host")
    parser.add_argument("--syslog-port", type=int, default=5140, help="Vector UDP syslog port")
    parser.add_argument(
        "--http-url",
        default="http://127.0.0.1:5142/v1/events",
        help="Vector HTTP endpoint ingest URL",
    )
    parser.add_argument(
        "--token",
        default=os.getenv("ENDPOINT_INGEST_TOKEN", ""),
        help="Bearer token matching ENDPOINT_INGEST_TOKEN",
    )
    args = parser.parse_args()

    now_iso = datetime.now(tz=UTC).isoformat()

    print("[1/2] Sending pfSense Tier 1 outbound flow (192.168.1.50:54321 -> 198.51.100.77:4444/tcp)...")
    for i in range(3):
        send_udp_syslog(
            args.syslog_host,
            args.syslog_port,
            build_pfsense_tier1_c2("192.168.1.50", "198.51.100.77", 54321 + i, 4444),
        )

    events: list[dict[str, object]] = [
        {
            "schema_version": "1.0",
            "event_id": "sim-hb-01",
            "timestamp": now_iso,
            "host": "macbook-dev",
            "host_os": "darwin",
            "host_ips": ["192.168.1.50"],
            "host_macs": ["00:00:5e:00:53:10"],
            "category": "heartbeat",
            "sub_type": "agent_heartbeat",
            "severity_hint": "info",
            "action": "alive",
            "privacy_profile": "balanced",
            "hit_count": 1,
        },
        {
            "schema_version": "1.0",
            "event_id": "sim-sock-01",
            "timestamp": now_iso,
            "host": "macbook-dev",
            "host_os": "darwin",
            "host_ips": ["192.168.1.50"],
            "host_macs": ["00:00:5e:00:53:10"],
            "category": "network_socket",
            "sub_type": "outbound_socket",
            "severity_hint": "info",
            "action": "connect",
            "user": "alice",
            "process_name": "updater",
            "binary_path": "/tmp/updater",
            "pid": 4123,
            "cmdline": "/tmp/updater --beacon 198.51.100.77:4444",
            "src_ip": "192.168.1.50",
            "src_port": "54321",
            "dst_ip": "198.51.100.77",
            "dst_port": "4444",
            "proto": "tcp",
            "privacy_profile": "balanced",
            "hit_count": 1,
        },
        {
            "schema_version": "1.0",
            "event_id": "sim-pers-01",
            "timestamp": now_iso,
            "host": "macbook-dev",
            "host_os": "darwin",
            "host_ips": ["192.168.1.50"],
            "host_macs": ["00:00:5e:00:53:10"],
            "category": "persistence",
            "sub_type": "launch_agent_change",
            "severity_hint": "high",
            "action": "added",
            "persistence_kind": "launch_agent",
            "persistence_path": "/Users/alice/Library/LaunchAgents/com.evil.updater.plist",
            "persistence_change": "added",
            "privacy_profile": "balanced",
            "raw_log": "Persistence added (launch_agent): /Users/alice/Library/LaunchAgents/com.evil.updater.plist",
            "hit_count": 1,
        },
        {
            "schema_version": "1.0",
            "event_id": "sim-qnap-auth-01",
            "timestamp": now_iso,
            "host": "qnap-nas",
            "host_os": "qnap",
            "host_ips": ["192.168.1.30"],
            "host_macs": ["00:00:5e:00:53:30"],
            "category": "auth",
            "sub_type": "qnap_auth_failed",
            "severity_hint": "medium",
            "action": "failed",
            "user": "admin",
            "src_ip": "203.0.113.88",
            "privacy_profile": "balanced",
            "raw_log": "qlogd: Login Fail user=admin from 203.0.113.88",
            "hit_count": 4,
        },
    ]

    print(f"[2/2] Posting {len(events)} gzipped endpoint events to {args.http_url}...")
    status = post_endpoint_batch(args.http_url, args.token, events)
    print(f"Vector responded with HTTP {status}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
