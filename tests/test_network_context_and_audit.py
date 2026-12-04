"""Tests for network topology context, pfSense rule decoding, OUI lookup, and multi-day Hermes audits."""

from __future__ import annotations

import importlib.util
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx
from src.config import AppConfig
from src.filter_engine import ZeroTokenFilterEngine
from src.loki_client import LokiClient
from src.models import AISecurityReport, NormalizedLogEvent
from src.network_context import (
    format_rule_tracker,
    is_gateway_ip,
    is_ip_outside_subnet,
    lookup_mac_vendor,
    parse_interface_context,
)
from src.notifier import TelegramNotifier

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_hermes_module() -> Any:
    skill_path = REPO_ROOT / "hermes_skill" / "query_pfsense_loki.py"
    spec = importlib.util.spec_from_file_location("query_pfsense_loki_ctx", skill_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_parse_interface_context_and_subnet_detection() -> None:
    """Verify PFSENSE_INTERFACE_CONTEXT parses IPv4, IPv6, label-only, and invalid CIDR entries safely."""
    raw = (
        "igb0:WAN:192.168.1.0/24, "
        "igb1:LAN:192.168.10.0/24; "
        "igb1.30:IoT:172.16.0.0/24\n"
        "opt3:DMZ; "
        "bad_entry; "
        "igb2:Lab6:2001:db8:10::/64; "
        "igb3:BrokenCIDR:not-a-cidr"
    )
    roles = parse_interface_context(raw)

    assert set(roles.keys()) == {"igb0", "igb1", "igb1.30", "opt3", "igb2", "igb3"}
    assert roles["igb1"].display_label() == "igb1 (LAN · 192.168.10.0/24)"
    assert roles["opt3"].display_label() == "opt3 (DMZ)"
    assert roles["igb2"].display_label() == "igb2 (Lab6 · 2001:db8:10::/64)"
    assert roles["igb3"].network is None
    assert roles["igb3"].display_label() == "igb3 (BrokenCIDR)"

    assert is_ip_outside_subnet("192.168.10.25", roles["igb1"]) is False
    assert is_ip_outside_subnet("10.0.0.99", roles["igb1"]) is True
    # Mismatched IP family (IPv6 against IPv4 subnet) should not raise or false-trigger
    assert is_ip_outside_subnet("2001:db8:10::5", roles["igb1"]) is False
    assert is_ip_outside_subnet("2001:db8:20::5", roles["igb2"]) is True
    assert is_ip_outside_subnet("10.0.0.99", roles["opt3"]) is False


def test_rule_tracker_formatting_and_mac_vendor_lookup() -> None:
    """Verify built-in pfSense rule tracker decoding and offline OUI/LAA MAC lookup."""
    assert format_rule_tracker("1000000103") == "1000000103 (Default deny IPv4)"
    assert format_rule_tracker("1000000102") == "1000000102 (Built-in IPv4 block rule)"
    assert format_rule_tracker("1700001234") == "1700001234"
    assert format_rule_tracker("") == ""

    assert lookup_mac_vendor("02:42:8a:a7:5f:f7") == "Docker Container"
    assert lookup_mac_vendor("bc:24:11:2c:40:7c") == "Proxmox VE"
    assert lookup_mac_vendor("24:5e:be:6e:1e:19") == "QNAP"
    assert lookup_mac_vendor("dc:a6:32:39:4b:b2") == "Raspberry Pi"
    assert lookup_mac_vendor("00:a0:de:9f:3b:21") == "Yamaha"
    # Unlisted LAA randomized MAC (second hex nibble has bit 0x02 set: e.g. x2, x6, xa, xe)
    assert lookup_mac_vendor("1e:f9:7d:1d:2f:d0") == "Randomized / Private MAC (LAA)"
    # Standard globally-unique unlisted MAC
    assert lookup_mac_vendor("00:11:22:33:44:55") == ""
    assert lookup_mac_vendor("not-a-mac") == ""

    assert is_gateway_ip("192.168.10.1", {"192.168.10.1"}, "") is True
    assert is_gateway_ip("192.168.10.1", set(), "192.168.10.1") is True
    assert is_gateway_ip("192.168.10.50", {"192.168.10.1"}, "192.168.10.1") is False


def test_loki_client_parses_rule_tracker_and_firewall_host() -> None:
    """Verify LokiClient extracts rule_tracker and syslog host (`firewall_host`)."""
    client = LokiClient("http://loki:3100")
    now = datetime.now(tz=UTC)

    fake_payload = {
        "status": "success",
        "data": {
            "result": [
                {
                    "stream": {
                        "app": "pfsense",
                        "security_tier": "tier_1_outbound_suspicious",
                        "sub_type": "internal_lateral_blocked",
                        "action": "block",
                        "direction": "in",
                    },
                    "values": [
                        [
                            "1796128420000000000",
                            json.dumps(
                                {
                                    "src_ip": "10.0.0.99",
                                    "dst_ip": "192.168.10.1",
                                    "src_port": "60682",
                                    "dst_port": "65000",
                                    "proto": "tcp",
                                    "interface": "igb1",
                                    "direction": "in",
                                    "action": "block",
                                    "tcp_flags": "S",
                                    "rule_tracker": "1000000103",
                                    "host": "192.168.10.1",
                                    "hit_count": 1,
                                }
                            ),
                        ]
                    ],
                }
            ]
        },
    }

    with patch.object(
        httpx.Client,
        "get",
        return_value=httpx.Response(
            200,
            json=fake_payload,
            request=httpx.Request("GET", "http://loki:3100/loki/api/v1/query_range"),
        ),
    ):
        events = client.fetch_pfsense_events(now, now)

    assert len(events) == 1
    assert events[0].rule_tracker == "1000000103"
    assert events[0].firewall_host == "192.168.10.1"
    assert events[0].interface == "igb1"


def test_filter_engine_enriches_interface_rule_out_of_subnet_and_gateway(tmp_path: Path) -> None:
    """Verify ZeroTokenFilterEngine populates interface labels, rule trackers, MAC vendors, and topology flags."""
    cfg = AppConfig(
        anthropic_api_key="sk-test",
        pfsense_interface_context="igb1:LAN:192.168.10.0/24,igb1.30:IoT:172.16.0.0/24",
        pfsense_gateway_ips={"192.168.10.1", "172.16.0.1"},
        state_file_path=tmp_path / "dedup.json",
    )
    engine = ZeroTokenFilterEngine(cfg)
    now = datetime.now(tz=UTC)

    events = [
        # DHCP lease so internal device has MAC + vendor
        NormalizedLogEvent(
            timestamp=now,
            security_tier="tier_0_dhcp_identity",
            sub_type="dhcp_lease",
            src_ip="172.16.0.19",
            src_mac="08:91:a3:37:87:35",
            action="lease_ack",
            interface="dhcp",
        ),
        # Out-of-subnet source hitting pfSense gateway on LAN interface
        NormalizedLogEvent(
            timestamp=now,
            security_tier="tier_1_outbound_suspicious",
            sub_type="internal_lateral_blocked",
            src_ip="10.0.0.99",
            dst_ip="192.168.10.1",
            src_port="60682",
            dst_port="65000",
            proto="tcp",
            action="block",
            direction="in",
            interface="igb1",
            tcp_flags="S",
            rule_tracker="1000000103",
            firewall_host="192.168.10.1",
            hit_count=2,
        ),
        # Genuine in-subnet VLAN block with known OUI vendor
        NormalizedLogEvent(
            timestamp=now,
            security_tier="tier_1_outbound_suspicious",
            sub_type="internal_lateral_blocked",
            src_ip="172.16.0.19",
            dst_ip="192.168.10.50",
            src_port="42670",
            dst_port="443",
            proto="tcp",
            action="block",
            direction="in",
            interface="igb1.30",
            tcp_flags="S",
            rule_tracker="1000000103",
            hit_count=4,
        ),
    ]

    result = engine.evaluate(events, now, now)
    assert result.should_invoke_ai is True
    assert len(result.tier1_anomalies) == 2

    by_src = {item.src_ip: item for item in result.tier1_anomalies}
    vpn_leak = by_src["10.0.0.99"]
    assert vpn_leak.interfaces == ["igb1"]
    assert vpn_leak.interface_labels == ["igb1 (LAN · 192.168.10.0/24)"]
    assert vpn_leak.directions == ["in"]
    assert vpn_leak.rule_trackers == ["1000000103 (Default deny IPv4)"]
    assert vpn_leak.source_outside_interface_subnet is True
    assert vpn_leak.dst_is_firewall_gateway is True

    iot_block = by_src["172.16.0.19"]
    assert iot_block.interfaces == ["igb1.30"]
    assert iot_block.interface_labels == ["igb1.30 (IoT · 172.16.0.0/24)"]
    assert iot_block.source_outside_interface_subnet is False
    assert iot_block.dst_is_firewall_gateway is False
    assert iot_block.src_mac == "08:91:a3:37:87:35"
    assert iot_block.src_mac_vendor == "Amazon"


def test_telegram_notifier_renders_flow_details_and_badges(tmp_path: Path) -> None:
    """Verify Telegram AI reports and raw fallback alerts include Flow Details, interface, and rule."""
    cfg = AppConfig(
        anthropic_api_key="sk-test",
        telegram_bot_token="123456:AAF_dummy_token",
        telegram_chat_id="123456789",
        pfsense_interface_context="igb1:LAN:192.168.10.0/24",
        pfsense_gateway_ips={"192.168.10.1"},
        state_file_path=tmp_path / "dedup.json",
    )
    engine = ZeroTokenFilterEngine(cfg)
    now = datetime.now(tz=UTC)

    ev = NormalizedLogEvent(
        timestamp=now,
        security_tier="tier_1_outbound_suspicious",
        sub_type="internal_lateral_blocked",
        src_ip="10.0.0.99",
        dst_ip="192.168.10.1",
        src_port="60682",
        dst_port="65000",
        proto="tcp",
        action="block",
        direction="in",
        interface="igb1",
        tcp_flags="S",
        rule_tracker="1000000103",
        firewall_host="192.168.10.1",
        hit_count=2,
    )
    evaluation = engine.evaluate([ev], now, now)

    notifier = TelegramNotifier(cfg)
    report = AISecurityReport(
        severity="WARNING",
        title="Out-of-subnet packet blocked on LAN",
        executive_summary="Two TCP SYN packets arrived from 10.0.0.99 on igb1.",
        key_findings=["Blocked by 1000000103"],
        recommended_actions=["Check VPN client on LAN"],
        suspicious_ips=["10.0.0.99", "192.168.10.1"],
        model_used="MiniMax-M3",
        input_tokens=100,
        output_tokens=50,
    )

    sent_messages: list[str] = []
    with patch.object(notifier, "_send_html_message", side_effect=lambda txt: sent_messages.append(txt) or True):
        assert notifier.send_ai_report(report, evaluation) is True
        assert notifier.send_raw_fallback_alert(evaluation, "Timeout") is True

    assert len(sent_messages) == 2
    ai_msg, raw_msg = sent_messages
    for expected in (
        "<b>📡 Flow Details:</b>",
        "igb1 (LAN · 192.168.10.0/24)",
        "1000000103 (Default deny IPv4)",
        "Source IP outside interface subnet",
        "[pfSense Gateway]",
    ):
        assert expected in ai_msg

    assert "igb1 (LAN · 192.168.10.0/24)" in raw_msg
    assert "1000000103 (Default deny IPv4)" in raw_msg
    assert "Source IP outside interface subnet" in raw_msg
    assert "Target=pfSense Gateway" in raw_msg


def test_hermes_skill_per_tier_summary_inspect_ip_and_grouped_outbound(capsys: Any) -> None:
    """Verify Hermes CLI issues per-tier queries in summary and enriches inspect-ip & outbound."""
    mod = _load_hermes_module()
    iface_ctx = "igb1:LAN:192.168.10.0/24,igb0:WAN:192.168.1.0/24"
    gw_ips = "192.168.10.1"

    dhcp_rec = {
        "security_tier": "tier_0_dhcp_identity",
        "action": "lease_ack",
        "src_ip": "192.168.10.25",
        "client_mac": "24:5e:be:6e:1e:19",
        "client_hostname": "",
        "_timestamp_utc": "2026-12-03T10:00:00+00:00",
    }
    t1_rec = {
        "security_tier": "tier_1_outbound_suspicious",
        "sub_type": "internal_lateral_blocked",
        "src_ip": "10.0.0.99",
        "src_port": "60682",
        "dst_ip": "192.168.10.1",
        "dst_port": "65000",
        "proto": "tcp",
        "action": "block",
        "direction": "in",
        "interface": "igb1",
        "tcp_flags": "S",
        "rule_tracker": "1000000103",
        "host": "192.168.10.1",
        "hit_count": 1,
        "_timestamp_utc": "2026-12-03T11:00:00+00:00",
    }
    t2_rec = {
        "security_tier": "tier_2_access_and_auth",
        "sub_type": "pfsense_auth_daemon",
        "src_ip": "192.168.10.50",
        "dst_port": "0",
        "proto": "unknown",
        "interface": "mgmt",
        "hit_count": 1,
        "_timestamp_utc": "2026-12-03T11:05:00+00:00",
    }
    t3_rec = {
        "security_tier": "tier_3_wan_blocked",
        "sub_type": "wan_inbound_block",
        "src_ip": "198.51.100.77",
        "dst_port": "22",
        "proto": "tcp",
        "interface": "igb0",
        "hit_count": 5,
        "_timestamp_utc": "2026-12-03T12:00:00+00:00",
    }
    ai_rec = {
        "security_tier": "ai_report",
        "severity": "WARNING",
        "title": "Out-of-subnet probe",
        "executive_summary": "Summary",
        "_timestamp_utc": "2026-12-03T11:15:00+00:00",
    }

    queries_seen: list[str] = []

    def fake_query_loki(_url: str, logql: str, hours: int = 24, limit: int = 2000) -> list[dict[str, Any]]:
        queries_seen.append(logql)
        if 'security_tier="tier_0_dhcp_identity"' in logql:
            return [dhcp_rec]
        if 'security_tier="tier_1_outbound_suspicious"' in logql:
            return [t1_rec, t1_rec]
        if 'security_tier="tier_2_access_and_auth"' in logql:
            return [t2_rec]
        if 'security_tier="ai_report"' in logql:
            return [ai_rec]
        if 'security_tier="tier_3_wan_blocked"' in logql:
            return [t3_rec]
        if '|= "10.0.0.99"' in logql:
            return [t1_rec]
        if '|= "192.168.10.25"' in logql:
            return [dhcp_rec]
        return []

    with patch.object(mod, "query_loki", side_effect=fake_query_loki):
        mod.cmd_summary(
            "http://loki:3100",
            hours=120,
            enrich_geoip=False,
            interface_context=iface_ctx,
            gateway_ips=gw_ips,
        )
        summary_out = json.loads(capsys.readouterr().out)

        mod.cmd_inspect_ip(
            "http://loki:3100",
            "10.0.0.99",
            hours=168,
            enrich_geoip=False,
            interface_context=iface_ctx,
            gateway_ips=gw_ips,
        )
        inspect_out = json.loads(capsys.readouterr().out)

        mod.cmd_inspect_ip(
            "http://loki:3100",
            "192.168.10.25",
            hours=168,
            enrich_geoip=False,
            interface_context=iface_ctx,
            gateway_ips=gw_ips,
        )
        inspect_nas_out = json.loads(capsys.readouterr().out)

        mod.cmd_outbound(
            "http://loki:3100",
            hours=120,
            interface_context=iface_ctx,
            gateway_ips=gw_ips,
        )
        outbound_out = json.loads(capsys.readouterr().out)

    # Verify per-tier queries in cmd_summary (no single unfiltered {app="pfsense"} call)
    assert len([q for q in queries_seen[:5] if "security_tier=" in q]) == 5
    assert summary_out["tier_3_window_covered_utc"]["from"] == "2026-12-03T12:00:00+00:00"
    assert summary_out["tier_3_window_covered_utc"]["truncated_at_limit"] is False
    t1_sum = summary_out["tier_1_suspicious_outbound"][0]
    assert t1_sum["hits"] == 2
    assert t1_sum["interface"] == "igb1"
    assert t1_sum["interface_label"] == "igb1 (LAN · 192.168.10.0/24)"
    assert t1_sum["rule_tracker"] == "1000000103 (Default deny IPv4)"
    assert t1_sum["source_outside_interface_subnet"] is True
    assert t1_sum["dst_is_firewall_gateway"] is True

    # Verify cmd_inspect_ip details
    assert inspect_out["interfaces_involved"] == ["igb1"]
    assert inspect_out["interface_labels_involved"] == ["igb1 (LAN · 192.168.10.0/24)"]
    assert inspect_out["rule_trackers_involved"] == ["1000000103 (Default deny IPv4)"]
    assert inspect_out["source_outside_interface_subnet_hits"] == 1
    assert inspect_out["dst_is_firewall_gateway_hits"] == 1
    assert inspect_out["recent_timeline"][0]["interface"] == "igb1"
    assert inspect_out["recent_timeline"][0]["rule_tracker"] == "1000000103 (Default deny IPv4)"
    assert inspect_out["recent_timeline"][0]["tcp_flags"] == "S"
    assert inspect_nas_out["mac_vendor"] == "QNAP"

    # Verify cmd_outbound grouped_flows
    assert len(outbound_out["grouped_flows"]) == 1
    gf = outbound_out["grouped_flows"][0]
    assert gf["total_hits"] == 2
    assert gf["interface_label"] == "igb1 (LAN · 192.168.10.0/24)"
    assert gf["source_outside_interface_subnet"] is True
    assert gf["dst_is_firewall_gateway"] is True
