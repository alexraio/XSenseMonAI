"""Client for querying pfSense logs from Grafana Loki and pushing AI reports back."""

from __future__ import annotations

import json
import logging
import time
from datetime import UTC, datetime
from typing import Any

import httpx

from .models import (
    AISecurityReport,
    NormalizedEndpointEvent,
    NormalizedFritzBoxEvent,
    NormalizedLogEvent,
)

logger = logging.getLogger(__name__)


class LokiClient:
    """HTTP client for interacting with Grafana Loki's query_range and push APIs."""

    def __init__(self, base_url: str, timeout_seconds: float = 20.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout_seconds

    def is_ready(self) -> bool:
        """Check whether the Loki instance is ready to accept requests."""
        try:
            with httpx.Client(timeout=5.0) as client:
                response = client.get(f"{self.base_url}/ready")
                return response.status_code == 200
        except httpx.HTTPError as exc:
            logger.warning("Loki readiness check failed: %s", exc)
            return False

    def fetch_pfsense_events(
        self,
        start_time: datetime,
        end_time: datetime,
        limit: int = 5000,
    ) -> list[NormalizedLogEvent]:
        """Fetch all normalized pfSense log entries across the 3 security tiers and DHCP identity events."""
        query = '{app="pfsense", security_tier=~"tier_0_dhcp_identity|tier_1_outbound_suspicious|tier_2_access_and_auth|tier_3_wan_blocked"}'
        params: dict[str, Any] = {
            "query": query,
            "start": str(int(start_time.timestamp() * 1e9)),
            "end": str(int(end_time.timestamp() * 1e9)),
            "limit": limit,
            "direction": "backward",
        }

        url = f"{self.base_url}/loki/api/v1/query_range"
        events: list[NormalizedLogEvent] = []

        with httpx.Client(timeout=self.timeout) as client:
            response = client.get(url, params=params)
            response.raise_for_status()
            payload = response.json()

        streams = payload.get("data", {}).get("result", [])
        for stream in streams:
            stream_labels = stream.get("stream", {})
            default_tier = stream_labels.get("security_tier", "unknown")
            default_sub_type = stream_labels.get("sub_type", "unknown")
            default_action = stream_labels.get("action", "unknown")
            default_direction = stream_labels.get("direction", "unknown")

            for ts_ns_str, raw_line in stream.get("values", []):
                try:
                    ts_dt = datetime.fromtimestamp(int(ts_ns_str) / 1e9, tz=UTC)
                except (ValueError, TypeError):
                    ts_dt = datetime.now(tz=UTC)

                try:
                    parsed = json.loads(raw_line)
                    if not isinstance(parsed, dict):
                        parsed = {"raw_log": str(raw_line)}
                except json.JSONDecodeError:
                    parsed = {"raw_log": raw_line}

                events.append(
                    NormalizedLogEvent(
                        timestamp=ts_dt,
                        security_tier=str(parsed.get("security_tier") or default_tier),
                        sub_type=str(parsed.get("sub_type") or default_sub_type),
                        src_ip=str(parsed.get("src_ip") or "unknown"),
                        dst_ip=str(parsed.get("dst_ip") or "unknown"),
                        src_port=str(parsed.get("src_port") or "0"),
                        dst_port=str(parsed.get("dst_port") or "0"),
                        proto=str(parsed.get("proto") or "unknown"),
                        action=str(parsed.get("action") or default_action),
                        direction=str(parsed.get("direction") or default_direction),
                        interface=str(parsed.get("interface") or "unknown"),
                        hit_count=int(parsed.get("hit_count") or 1),
                        tcp_flags=str(parsed.get("tcp_flags") or ""),
                        rule_tracker=str(parsed.get("rule_tracker") or ""),
                        firewall_host=str(parsed.get("host") or ""),
                        raw_log=str(parsed.get("raw_log") or ""),
                        src_mac=str(parsed.get("client_mac") or parsed.get("src_mac") or ""),
                        src_host=str(parsed.get("client_hostname") or parsed.get("src_host") or ""),
                        dst_mac=str(parsed.get("dst_mac") or ""),
                        dst_host=str(parsed.get("dst_host") or ""),
                    )
                )

        logger.info(
            "Fetched %d normalized pfSense events from Loki between %s and %s",
            len(events),
            start_time.isoformat(),
            end_time.isoformat(),
        )
        return events

    def fetch_endpoint_events(
        self,
        start_time: datetime,
        end_time: datetime,
        limit: int = 5000,
    ) -> list[NormalizedEndpointEvent]:
        """Fetch structured endpoint audit events emitted by pfsensemon-agent from Loki."""
        query = '{app="endpoint_audit"}'
        params: dict[str, Any] = {
            "query": query,
            "start": str(int(start_time.timestamp() * 1e9)),
            "end": str(int(end_time.timestamp() * 1e9)),
            "limit": limit,
            "direction": "backward",
        }

        url = f"{self.base_url}/loki/api/v1/query_range"
        events: list[NormalizedEndpointEvent] = []

        with httpx.Client(timeout=self.timeout) as client:
            response = client.get(url, params=params)
            response.raise_for_status()
            payload = response.json()

        streams = payload.get("data", {}).get("result", [])
        for stream in streams:
            stream_labels = stream.get("stream", {})
            default_host = stream_labels.get("host", "unknown")
            default_os = stream_labels.get("host_os", "unknown")
            default_cat = stream_labels.get("category", "system")
            default_sev = stream_labels.get("severity_hint", "info")

            for ts_ns_str, raw_line in stream.get("values", []):
                try:
                    ts_dt = datetime.fromtimestamp(int(ts_ns_str) / 1e9, tz=UTC)
                except (ValueError, TypeError):
                    ts_dt = datetime.now(tz=UTC)

                try:
                    parsed = json.loads(raw_line)
                    if not isinstance(parsed, dict):
                        parsed = {"raw_log": str(raw_line)}
                except json.JSONDecodeError:
                    parsed = {"raw_log": raw_line}

                raw_ips = parsed.get("host_ips") or []
                raw_macs = parsed.get("host_macs") or []
                host_ips = [str(ip).strip() for ip in raw_ips if str(ip).strip()] if isinstance(raw_ips, list) else []
                host_macs = [str(m).strip() for m in raw_macs if str(m).strip()] if isinstance(raw_macs, list) else []

                events.append(
                    NormalizedEndpointEvent(
                        timestamp=ts_dt,
                        schema_version=str(parsed.get("schema_version") or "1.0"),
                        event_id=str(parsed.get("event_id") or ""),
                        host=str(parsed.get("host") or default_host),
                        host_os=str(parsed.get("host_os") or default_os),
                        host_ips=host_ips,
                        host_macs=host_macs,
                        category=str(parsed.get("category") or default_cat),
                        sub_type=str(parsed.get("sub_type") or "unknown"),
                        severity_hint=str(parsed.get("severity_hint") or default_sev),
                        action=str(parsed.get("action") or "unknown"),
                        user=str(parsed.get("user") or ""),
                        process_name=str(parsed.get("process_name") or ""),
                        binary_path=str(parsed.get("binary_path") or ""),
                        pid=int(parsed.get("pid") or 0),
                        ppid=int(parsed.get("ppid") or 0),
                        cmdline=str(parsed.get("cmdline") or ""),
                        src_ip=str(parsed.get("src_ip") or ""),
                        src_port=str(parsed.get("src_port") or "0"),
                        dst_ip=str(parsed.get("dst_ip") or ""),
                        dst_port=str(parsed.get("dst_port") or "0"),
                        proto=str(parsed.get("proto") or ""),
                        persistence_kind=str(parsed.get("persistence_kind") or ""),
                        persistence_path=str(parsed.get("persistence_path") or ""),
                        persistence_change=str(parsed.get("persistence_change") or ""),
                        privacy_profile=str(parsed.get("privacy_profile") or "balanced"),
                        raw_log=str(parsed.get("raw_log") or ""),
                        hit_count=int(parsed.get("hit_count") or 1),
                    )
                )

        logger.info(
            "Fetched %d normalized endpoint audit events from Loki between %s and %s",
            len(events),
            start_time.isoformat(),
            end_time.isoformat(),
        )
        return events

    def fetch_fritzbox_events(
        self,
        start_time: datetime,
        end_time: datetime,
        limit: int = 5000,
    ) -> list[NormalizedFritzBoxEvent]:
        """Fetch structured FRITZ!Box TR-064 telemetry events from Grafana Loki."""
        query = '{app="fritzbox", category!=""}'
        params: dict[str, Any] = {
            "query": query,
            "start": str(int(start_time.timestamp() * 1e9)),
            "end": str(int(end_time.timestamp() * 1e9)),
            "limit": limit,
            "direction": "backward",
        }

        url = f"{self.base_url}/loki/api/v1/query_range"
        events: list[NormalizedFritzBoxEvent] = []

        with httpx.Client(timeout=self.timeout) as client:
            response = client.get(url, params=params)
            response.raise_for_status()
            payload = response.json()

        streams = payload.get("data", {}).get("result", [])
        for stream in streams:
            stream_labels = stream.get("stream", {})
            if stream_labels.get("security_tier") == "ai_report":
                continue
            default_router = stream_labels.get("router_name", "fritzbox")
            default_cat = stream_labels.get("category", "system")
            default_sub = stream_labels.get("sub_type", "unknown")
            default_sev = stream_labels.get("severity_hint", "info")

            for ts_ns_str, raw_line in stream.get("values", []):
                try:
                    ts_dt = datetime.fromtimestamp(int(ts_ns_str) / 1e9, tz=UTC)
                except (ValueError, TypeError):
                    ts_dt = datetime.now(tz=UTC)

                try:
                    parsed = json.loads(raw_line)
                    if not isinstance(parsed, dict):
                        parsed = {"raw_log": str(raw_line)}
                except json.JSONDecodeError:
                    parsed = {"raw_log": raw_line}

                if parsed.get("event_type") == "ai_security_report":
                    continue

                events.append(
                    NormalizedFritzBoxEvent(
                        timestamp=ts_dt,
                        schema_version=str(parsed.get("schema_version") or "1.0"),
                        event_id=str(parsed.get("event_id") or ""),
                        router_name=str(parsed.get("router_name") or default_router),
                        router_model=str(parsed.get("router_model") or "AVM FRITZ!Box"),
                        firmware_version=str(parsed.get("firmware_version") or ""),
                        category=str(parsed.get("category") or default_cat),
                        sub_type=str(parsed.get("sub_type") or default_sub),
                        severity_hint=str(parsed.get("severity_hint") or default_sev),
                        action=str(parsed.get("action") or "unknown"),
                        src_ip=str(parsed.get("src_ip") or ""),
                        dst_ip=str(parsed.get("dst_ip") or ""),
                        src_mac=str(parsed.get("src_mac") or ""),
                        src_host=str(parsed.get("src_host") or ""),
                        interface_type=str(parsed.get("interface_type") or ""),
                        is_guest=bool(parsed.get("is_guest", False)),
                        port=int(parsed.get("port") or 0),
                        internal_port=int(parsed.get("internal_port") or 0),
                        proto=str(parsed.get("proto") or ""),
                        mapping_description=str(parsed.get("mapping_description") or ""),
                        user=str(parsed.get("user") or ""),
                        public_ip=str(parsed.get("public_ip") or ""),
                        upload_mbps=float(parsed.get("upload_mbps") or 0.0),
                        download_mbps=float(parsed.get("download_mbps") or 0.0),
                        wan_status=str(parsed.get("wan_status") or ""),
                        raw_log=str(parsed.get("raw_log") or ""),
                        hit_count=int(parsed.get("hit_count") or 1),
                    )
                )

        logger.info(
            "Fetched %d normalized FRITZ!Box events from Loki between %s and %s",
            len(events),
            start_time.isoformat(),
            end_time.isoformat(),
        )
        return events

    def push_ai_report(
        self,
        report: AISecurityReport,
        router_source: str = "pfsense",
    ) -> bool:
        """Push the structured AI security report back into Loki for Grafana visualization."""
        url = f"{self.base_url}/loki/api/v1/push"
        now_ns = str(int(time.time() * 1e9))
        log_payload = json.dumps(
            {
                "event_type": "ai_security_report",
                "severity": report.severity,
                "title": report.title,
                "executive_summary": report.executive_summary,
                "key_findings": report.key_findings,
                "recommended_actions": report.recommended_actions,
                "suspicious_ips": report.suspicious_ips,
                "model_used": report.model_used,
                "input_tokens": report.input_tokens,
                "output_tokens": report.output_tokens,
            },
            ensure_ascii=False,
        )

        app_label = "fritzbox" if router_source == "fritzbox" else "pfsense"
        body = {
            "streams": [
                {
                    "stream": {
                        "app": app_label,
                        "security_tier": "ai_report",
                        "severity": report.severity,
                    },
                    "values": [[now_ns, log_payload]],
                }
            ]
        }

        try:
            with httpx.Client(timeout=10.0) as client:
                response = client.post(url, json=body)
                response.raise_for_status()
            logger.info("Successfully stored AI security report in Loki (severity=%s)", report.severity)
            return True
        except httpx.HTTPError as exc:
            logger.error("Failed to push AI report to Loki: %s", exc)
            return False
