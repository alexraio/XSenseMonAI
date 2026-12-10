"""Comprehensive unit and integration tests for AVM FRITZ!Box Standalone monitoring."""

from __future__ import annotations

import importlib.util
import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

from fritzbox_collector.config import CollectorConfig
from fritzbox_collector.log_parser import parse_device_log, parse_device_log_line
from fritzbox_collector.state_diff import (
    FritzBoxSnapshotInput,
    FritzBoxStateDiffEngine,
    HostEntry,
    PortMappingEntry,
)
from src.ai_analyst import AnthropicSOCAnalyst
from src.config import AppConfig
from src.correlation_engine import EndpointCorrelationEngine
from src.fritzbox_filter import FritzBoxFilterEngine
from src.geoip import enrich_evaluation_with_geoip
from src.known_fritzbox_rules import KnownFritzBoxRule, KnownFritzBoxRulesStore
from src.loki_client import LokiClient
from src.main import CycleOutcome, run_analysis_window
from src.models import (
    AISecurityReport,
    NormalizedEndpointEvent,
    NormalizedFritzBoxEvent,
)
from src.notifier import TelegramNotifier

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_analyzer_config(tmp_path: Path, **overrides: Any) -> AppConfig:
    defaults: dict[str, Any] = {
        "router_source": "fritzbox",
        "anthropic_api_key": "test-key",
        "llm_provider": "anthropic",
        "llm_model": "MiniMax-M3",
        "telegram_bot_token": "123456789:AAF_dummy_test_token_value",
        "telegram_chat_id": "123456789",
        "state_file_path": tmp_path / "dedup_cache.json",
        "known_fritzbox_rules_path": tmp_path / "known_fritzbox_rules.json",
        "known_endpoint_rules_path": tmp_path / "known_endpoint_rules.json",
        "monitoring_mode": "steady",
        "alert_dedup_ttl_minutes": 120,
        "fritzbox_auth_fail_threshold": 3,
        "fritzbox_wan_reconnect_threshold": 3,
    }
    defaults.update(overrides)
    return AppConfig(**defaults)


def _make_collector_config(tmp_path: Path, **overrides: Any) -> CollectorConfig:
    defaults: dict[str, Any] = {
        "fritzbox_host": "192.168.178.1",
        "fritzbox_port": 49443,
        "fritzbox_user": "fritzboxmon",
        "fritzbox_password": "secret-password",
        "fritzbox_router_name": "fritzbox-7530",
        "poll_interval_seconds": 60,
        "state_file_path": tmp_path / "collector_state.json",
        "spike_consecutive_polls": 3,
        "upload_spike_mbps": 0.0,
        "upload_spike_min_ratio": 0.80,
    }
    defaults.update(overrides)
    return CollectorConfig(**defaults)


def test_multilanguage_device_log_parser() -> None:
    """Verify DE, IT, and EN GetDeviceLog lines classify accurately with IP/MAC/user extraction."""
    raw_blob = "\n".join(
        [
            "10.12.26 19:01:00 Anmeldung an der FRITZ!Box-Benutzeroberfläche von IP-Adresse 203.0.113.44 gescheitert (falsches Kennwort).",
            "10.12.26 19:02:00 Accesso all'interfaccia utente del FRITZ!Box dall'indirizzo IP 203.0.113.45 non riuscito (password errata). Utente: admin",
            "10.12.26 19:03:00 Login to the FRITZ!Box user interface from IP address 192.168.178.20.",
            "10.12.26 19:04:00 WLAN-Anmeldung ist gescheitert (Autorisierung fehlgeschlagen): ungültiger WLAN-Schlüssel. MAC-Adresse: aa:bb:cc:dd:ee:01.",
            "10.12.26 19:05:00 Connessione VPN IPSec interrotta per utente remote1.",
            "10.12.26 19:06:00 Internet connection cleared.",
            "10.12.26 19:07:00 Portfreigabe TCP 4444 auf 192.168.178.80 (UPnP) eingerichtet.",
        ]
    )
    entries = parse_device_log(raw_blob)
    assert len(entries) == 7

    assert entries[0].sub_type == "webgui_login_failed"
    assert entries[0].severity_hint == "high"
    assert entries[0].src_ip == "203.0.113.44"

    assert entries[1].sub_type == "webgui_login_failed"
    assert entries[1].src_ip == "203.0.113.45"
    assert entries[1].user == "admin"

    assert entries[2].sub_type == "webgui_login_success"
    assert entries[2].severity_hint == "info"

    assert entries[3].sub_type == "wifi_auth_failed"
    assert entries[3].src_mac == "aa:bb:cc:dd:ee:01"

    assert entries[4].sub_type == "vpn_disconnected"
    assert entries[5].sub_type == "wan_disconnected"
    assert entries[6].sub_type == "port_forward_log"
    assert entries[6].severity_hint == "high"

    # Identical line yields identical dedup hash
    dup = parse_device_log_line(
        "10.12.26 19:01:00 Anmeldung an der FRITZ!Box-Benutzeroberfläche von IP-Adresse 203.0.113.44 gescheitert (falsches Kennwort)."
    )
    assert dup is not None and dup.entry_hash == entries[0].entry_hash


def test_state_diff_baseline_delta_and_upload_spike_wraparound(tmp_path: Path) -> None:
    """Verify silent baseline, device/exposure/WAN deltas, sustained upload spike, and counter reset safety."""
    cfg = _make_collector_config(tmp_path)
    engine = FritzBoxStateDiffEngine(cfg)
    t0 = datetime.now(tz=UTC) - timedelta(minutes=10)

    baseline_snap = FritzBoxSnapshotInput(
        router_model="FRITZ!Box 7530",
        firmware_version="164.08.02",
        wan_status="connected",
        public_ip="198.51.100.10",
        bytes_sent=1_000_000,
        bytes_received=5_000_000,
        max_upstream_mbps=20.0,
        max_downstream_mbps=100.0,
        remote_access_enabled=False,
        firmware_update_available=False,
        hosts=[
            HostEntry(
                mac="00:00:5e:00:53:10",
                ip="192.168.178.10",
                hostname="nas-homelab",
                active=True,
                interface_type="Ethernet",
            )
        ],
        port_mappings=[
            PortMappingEntry(
                proto="TCP",
                external_port=0,
                internal_client="192.168.178.2",
                internal_port=0,
                enabled=True,
                description="Exposed Host",
                is_dmz=True,
            )
        ],
        raw_device_log="01.01.26 00:00:00 Old historical log entry",
    )

    ev0 = engine.process(baseline_snap, now=t0)
    assert ev0
    assert all(e["severity_hint"] == "info" for e in ev0)
    assert {e["sub_type"] for e in ev0} == {
        "device_baseline",
        "port_mapping_baseline",
        "posture_baseline",
        "wan_baseline",
    }

    # Poll 1: New LAN + Guest devices, UPnP port opened, remote access enabled, WAN IP changed, high upload
    # 18 Mbps over 60s = 135,000,000 bytes (threshold = 80% of 20 Mbps = 16 Mbps)
    delta_bytes_18mbps = 135_000_000
    snap1 = FritzBoxSnapshotInput(
        router_model="FRITZ!Box 7530",
        firmware_version="164.08.02",
        wan_status="connected",
        public_ip="198.51.100.11",
        bytes_sent=1_000_000 + delta_bytes_18mbps,
        bytes_received=10_000_000,
        max_upstream_mbps=20.0,
        max_downstream_mbps=100.0,
        remote_access_enabled=True,
        firmware_update_available=True,
        hosts=[
            baseline_snap.hosts[0],
            HostEntry(
                mac="d4:8a:fc:11:22:33",
                ip="192.168.178.144",
                hostname="unknown-iot",
                active=True,
                interface_type="802.11",
                is_guest=False,
            ),
            HostEntry(
                mac="aa:bb:cc:11:22:44",
                ip="192.168.179.25",
                hostname="guest-phone",
                active=True,
                interface_type="802.11",
                is_guest=True,
            ),
        ],
        port_mappings=[
            baseline_snap.port_mappings[0],
            PortMappingEntry(
                proto="TCP",
                external_port=4444,
                internal_client="192.168.178.144",
                internal_port=4444,
                enabled=True,
                description="UPnP-Relay",
                lease_duration=3600,
            ),
        ],
        raw_device_log=(
            "01.01.26 00:00:00 Old historical log entry\n"
            "10.12.26 19:55:00 Accesso all'interfaccia utente del FRITZ!Box dall'indirizzo IP 203.0.113.77 non riuscito (password errata)."
        ),
    )

    ev1 = engine.process(snap1, now=t0 + timedelta(seconds=60))
    subs1 = {e["sub_type"] for e in ev1}
    assert "device_new" in subs1
    assert "guest_device_new" in subs1
    assert "upnp_port_opened" in subs1
    assert "remote_access_changed" in subs1
    assert "firmware_update_available" in subs1
    assert "wan_ip_changed" in subs1
    assert "webgui_login_failed" in subs1
    # Only 1 poll of high upload so far (requires 3 consecutive)
    assert "upload_traffic_spike" not in subs1

    # Poll 2 & Poll 3 sustain 18 Mbps upload -> emits upload_traffic_spike on poll 3
    snap2 = FritzBoxSnapshotInput(
        router_model="FRITZ!Box 7530",
        firmware_version="164.08.02",
        wan_status="connected",
        public_ip="198.51.100.11",
        bytes_sent=snap1.bytes_sent + delta_bytes_18mbps,
        bytes_received=15_000_000,
        max_upstream_mbps=20.0,
        remote_access_enabled=True,
        firmware_update_available=True,
        hosts=snap1.hosts,
        port_mappings=snap1.port_mappings,
    )
    ev2 = engine.process(snap2, now=t0 + timedelta(seconds=120))
    assert "upload_traffic_spike" not in {e["sub_type"] for e in ev2}

    snap3 = FritzBoxSnapshotInput(
        router_model="FRITZ!Box 7530",
        firmware_version="164.08.02",
        wan_status="connected",
        public_ip="198.51.100.11",
        bytes_sent=snap2.bytes_sent + delta_bytes_18mbps,
        bytes_received=20_000_000,
        max_upstream_mbps=20.0,
        remote_access_enabled=True,
        firmware_update_available=True,
        hosts=snap1.hosts,
        port_mappings=snap1.port_mappings,
    )
    ev3 = engine.process(snap3, now=t0 + timedelta(seconds=180))
    assert "upload_traffic_spike" in {e["sub_type"] for e in ev3}

    # Poll 4: Counter wraparound / reboot reset (bytes_sent drops below prev) must NOT crash or spike
    snap_reset = FritzBoxSnapshotInput(
        router_model="FRITZ!Box 7530",
        firmware_version="164.08.02",
        wan_status="connected",
        public_ip="198.51.100.11",
        bytes_sent=500,
        bytes_received=1000,
        max_upstream_mbps=20.0,
        remote_access_enabled=True,
        firmware_update_available=True,
        hosts=snap1.hosts,
        port_mappings=snap1.port_mappings,
    )
    ev4 = engine.process(snap_reset, now=t0 + timedelta(seconds=240))
    assert "upload_traffic_spike" not in {e["sub_type"] for e in ev4}
    assert engine.state["consecutive_upload_spikes"] == 0


def test_known_fritzbox_rules_store_and_time_window(tmp_path: Path) -> None:
    """Verify CRUD, hot-reload, MAC/UPnP matching, overnight UTC time window, and suggestions."""
    rules_path = tmp_path / "known_fritzbox_rules.json"
    store = KnownFritzBoxRulesStore(rules_path)

    upnp_rule = store.add_rule(
        KnownFritzBoxRule(
            category="exposure",
            sub_type="upnp_port_opened",
            dst_ip="192.168.178.40",
            port="3074",
            proto="udp",
            mapping_description="Xbox*",
            description="Xbox UPnP",
        )
    )
    wan_rule = store.add_rule(
        KnownFritzBoxRule(
            category="wan",
            sub_type="wan_link_down",
            time_window_utc="23:00-04:00",
            description="Nightly ISP reconnect",
        )
    )
    assert len(store.list_rules()) == 2

    from src.models import FritzBoxAnomalySummary

    xbox_ev = FritzBoxAnomalySummary(
        category="exposure",
        sub_type="upnp_port_opened",
        dst_ip="192.168.178.40",
        port=3074,
        proto="udp",
        mapping_description="XboxLive",
    )
    assert store.match(xbox_ev) is not None
    assert store.match(xbox_ev).id == upnp_rule.id  # type: ignore[union-attr]

    # Overnight window 23:00-04:00 matches 01:30 UTC, rejects 14:00 UTC
    wan_night = FritzBoxAnomalySummary(
        category="wan",
        sub_type="wan_link_down",
        last_seen=datetime(2026, 12, 10, 1, 30, tzinfo=UTC),
    )
    wan_day = FritzBoxAnomalySummary(
        category="wan",
        sub_type="wan_link_down",
        last_seen=datetime(2026, 12, 10, 14, 0, tzinfo=UTC),
    )
    assert store.match(wan_night) is not None
    assert store.match(wan_night).id == wan_rule.id  # type: ignore[union-attr]
    assert store.match(wan_day) is None

    assert store.set_rule_enabled(upnp_rule.id, False) is True
    assert store.match(xbox_ev) is None
    assert store.remove_rule(wan_rule.id) is True
    assert len(store.list_rules()) == 1


def test_fritzbox_filter_zero_token_and_thresholds(tmp_path: Path) -> None:
    """Verify 0-token silence on baseline/telemetry, steady mode suppression, and alert thresholds."""
    cfg = _make_analyzer_config(tmp_path, monitoring_mode="steady")
    engine = FritzBoxFilterEngine(cfg)
    now = datetime.now(tz=UTC)

    # 1. Baseline + telemetry + single auth fail + single WAN IP change -> 0 LLM tokens in steady mode
    quiet_events = [
        NormalizedFritzBoxEvent(
            timestamp=now - timedelta(minutes=5),
            category="device",
            sub_type="device_baseline",
            severity_hint="info",
            action="baseline",
            src_ip="192.168.178.10",
            src_mac="00:00:5e:00:53:10",
            src_host="nas-homelab",
        ),
        NormalizedFritzBoxEvent(
            timestamp=now - timedelta(minutes=3),
            category="wan",
            sub_type="wan_telemetry",
            severity_hint="info",
            action="sample",
            public_ip="198.51.100.10",
            upload_mbps=1.4,
            download_mbps=30.2,
            wan_status="connected",
        ),
        NormalizedFritzBoxEvent(
            timestamp=now - timedelta(minutes=2),
            category="wan",
            sub_type="wan_ip_changed",
            severity_hint="low",
            action="ip_changed",
            public_ip="198.51.100.11",
        ),
        NormalizedFritzBoxEvent(
            timestamp=now - timedelta(minutes=1),
            category="auth",
            sub_type="webgui_login_failed",
            severity_hint="high",
            action="failed",
            src_ip="203.0.113.55",
            hit_count=1,
        ),
    ]
    res_quiet = engine.evaluate(quiet_events, now - timedelta(minutes=15), now, active_mode="steady")
    assert res_quiet.should_invoke_ai is False
    assert res_quiet.fritzbox_anomalies == []
    assert res_quiet.fritzbox_snapshot is not None
    assert res_quiet.fritzbox_snapshot.latest_public_ip == "198.51.100.11"
    # Identity store learned nas-homelab
    ident = engine.identity_store.get_identity("192.168.178.10", allow_ptr=False)
    assert ident is not None and ident.hostname == "nas-homelab"

    # 2. High-signal events exceed thresholds & trigger AI
    alert_events = [
        NormalizedFritzBoxEvent(
            timestamp=now - timedelta(minutes=4),
            category="auth",
            sub_type="webgui_login_failed",
            severity_hint="high",
            action="failed",
            src_ip="203.0.113.99",
            user="admin",
            hit_count=4,
            raw_log="Login failed from 203.0.113.99",
        ),
        NormalizedFritzBoxEvent(
            timestamp=now - timedelta(minutes=3),
            category="device",
            sub_type="device_new",
            severity_hint="high",
            action="discovered",
            src_ip="192.168.178.99",
            src_mac="d4:8a:fc:11:22:33",
            src_host="esp-rogue",
        ),
        NormalizedFritzBoxEvent(
            timestamp=now - timedelta(minutes=2),
            category="exposure",
            sub_type="upnp_port_opened",
            severity_hint="high",
            action="opened",
            dst_ip="192.168.178.99",
            port=4444,
            internal_port=4444,
            proto="tcp",
            mapping_description="Backdoor",
        ),
    ]
    res_alert = engine.evaluate(alert_events, now - timedelta(minutes=15), now, active_mode="steady")
    assert res_alert.should_invoke_ai is True
    assert len(res_alert.fritzbox_anomalies) == 3
    dev_anomaly = next(a for a in res_alert.fritzbox_anomalies if a.sub_type == "device_new")
    assert dev_anomaly.src_mac_vendor == "Espressif (IoT)"


def test_fritzbox_e2e_loki_correlation_geoip_ai_and_telegram(tmp_path: Path) -> None:
    """Verify full FRITZ!Box pipeline: Loki fetch -> Filter -> Endpoint Correlation -> GeoIP -> AI -> Telegram."""
    cfg = _make_analyzer_config(tmp_path, monitoring_mode="steady", enable_geoip=True)
    now = datetime.now(tz=UTC)
    ts_ns = str(int(now.timestamp() * 1e9))

    loki_fb_payload = {
        "data": {
            "result": [
                {
                    "stream": {"app": "fritzbox", "router_name": "fritzbox-7530", "category": "wan", "sub_type": "upload_traffic_spike", "severity_hint": "high"},
                    "values": [
                        [
                            ts_ns,
                            json.dumps(
                                {
                                    "router_name": "fritzbox-7530",
                                    "router_model": "FRITZ!Box 7530",
                                    "firmware_version": "164.08.02",
                                    "category": "wan",
                                    "sub_type": "upload_traffic_spike",
                                    "severity_hint": "high",
                                    "action": "spike",
                                    "public_ip": "185.220.101.42",
                                    "upload_mbps": 44.5,
                                    "raw_log": "Sustained upload traffic spike: 44.5 Mbps",
                                }
                            ),
                        ]
                    ],
                },
                {
                    "stream": {"app": "fritzbox", "security_tier": "ai_report"},
                    "values": [[ts_ns, json.dumps({"event_type": "ai_security_report", "title": "old"})]],
                },
            ]
        }
    }

    loki = LokiClient("http://loki:3100")
    mock_get = MagicMock()
    mock_get.raise_for_status.return_value = None
    mock_get.json.return_value = loki_fb_payload

    with patch("httpx.Client.get", return_value=mock_get):
        fetched = loki.fetch_fritzbox_events(now - timedelta(minutes=15), now)
    assert len(fetched) == 1
    assert fetched[0].sub_type == "upload_traffic_spike"

    # Cross-layer correlation + GeoIP + AI + Telegram
    fb_engine = FritzBoxFilterEngine(cfg)
    evaluation = fb_engine.evaluate(fetched, now - timedelta(minutes=15), now, active_mode="steady")
    ep_events = [
        NormalizedEndpointEvent(
            timestamp=now,
            host="workstation-lan",
            host_os="linux",
            host_ips=["192.168.178.50"],
            category="persistence",
            sub_type="cron_modified",
            severity_hint="high",
            action="added",
            persistence_kind="cron",
            persistence_path="/etc/cron.d/exfil",
            persistence_change="added",
        )
    ]
    correlator = EndpointCorrelationEngine(cfg, dedup_cache=fb_engine.dedup, identity_store=fb_engine.identity_store)
    correlator.correlate(evaluation, ep_events, record_dedup=False)
    assert len(evaluation.correlated_incidents) == 1
    assert "FRITZ!Box WAN" in evaluation.correlated_incidents[0].firewall_findings[0]

    mock_geo_resp = MagicMock()
    mock_geo_resp.raise_for_status.return_value = None
    mock_geo_resp.json.return_value = [
        {
            "status": "success",
            "query": "185.220.101.42",
            "country": "Italy",
            "countryCode": "IT",
            "city": "Milan",
            "isp": "Demo ISP",
            "as": "AS64512 Demo",
        }
    ]
    with patch("httpx.Client.post", return_value=mock_geo_resp):
        enrich_evaluation_with_geoip(evaluation)
    assert evaluation.fritzbox_anomalies[0].src_geoip is not None
    assert evaluation.fritzbox_anomalies[0].src_geoip.country_code == "IT"

    # AI Analyst uses FRITZ!Box prompt
    analyst = AnthropicSOCAnalyst(cfg)
    fake_msg = MagicMock()
    fake_msg.content = [
        MagicMock(
            type="text",
            text=json.dumps(
                {
                    "severity": "CRITICAL",
                    "title": "Picco Upload + Persistenza Linux",
                    "executive_summary": "Rilevato picco upload su FRITZ!Box correlato a cron su workstation-lan.",
                    "key_findings": ["Upload 44.5 Mbps", "Nuovo cron /etc/cron.d/exfil"],
                    "recommended_actions": ["Isolare workstation-lan", "Verificare UPnP su FRITZ!Box"],
                    "suspicious_ips": ["192.168.178.50"],
                }
            ),
        )
    ]
    fake_msg.usage = MagicMock(input_tokens=400, output_tokens=150)
    fake_msg.stop_reason = "end_turn"
    with patch.object(analyst, "_create_anthropic_message", return_value=fake_msg) as mock_llm:
        report = analyst.analyze(evaluation)
    assert "AVM FRITZ!Box" in mock_llm.call_args.kwargs["system_prompt"]
    assert report.severity == "CRITICAL"

    # Telegram Notifier formats [FritzBoxMon - CRITICAL] + suppression snippet
    notifier = TelegramNotifier(cfg)
    sent_texts: list[str] = []
    with patch.object(notifier, "_send_html_message", side_effect=lambda t: sent_texts.append(t) or True):
        assert notifier.send_ai_report(report, evaluation) is True
    assert "[FritzBoxMon - CRITICAL]" in sent_texts[0]
    assert "Known FRITZ!Box Suppression" in sent_texts[0]

    # Full run_analysis_window E2E
    mock_loki = MagicMock(spec=LokiClient)
    mock_loki.fetch_fritzbox_events.return_value = fetched
    mock_loki.fetch_endpoint_events.return_value = []
    mock_loki.push_ai_report.return_value = True
    mock_analyst = MagicMock(spec=AnthropicSOCAnalyst)
    mock_analyst.analyze.return_value = AISecurityReport(
        severity="WARNING",
        title="Spike Test",
        executive_summary="Test summary",
        model_used="MiniMax-M3",
    )
    mock_notifier = MagicMock(spec=TelegramNotifier)
    cfg_nodup = _make_analyzer_config(tmp_path, enable_geoip=False, state_file_path=tmp_path / "d2.json")
    outcome = run_analysis_window(
        config=cfg_nodup,
        loki=mock_loki,
        filter_engine=FritzBoxFilterEngine(cfg_nodup),
        analyst=mock_analyst,
        notifier=mock_notifier,
        window_start=now - timedelta(minutes=15),
        window_end=now,
        active_mode="steady",
    )
    assert outcome is CycleOutcome.COMPLETED
    mock_loki.push_ai_report.assert_called_once()
    assert mock_loki.push_ai_report.call_args.kwargs["router_source"] == "fritzbox"


def test_fritzbox_dashboard_hermes_cli_compose_and_simulator(
    capsys: Any,
    monkeypatch: Any,
) -> None:
    """Verify Grafana FRITZ!Box dashboard, Hermes FRITZ!Box commands, Compose/env templates, and simulator."""
    # 1. Grafana Dashboard
    dash_path = REPO_ROOT / "config" / "grafana" / "dashboard-fritzbox.json"
    dash = json.loads(dash_path.read_text(encoding="utf-8"))
    assert dash["uid"] == "pfsensemon-fritzbox-security"
    var_names = [v["name"] for v in dash["templating"]["list"]]
    assert "router_name" in var_names
    panel_exprs = [t["expr"] for p in dash["panels"] for t in p.get("targets", [])]
    assert any('app="fritzbox"' in expr for expr in panel_exprs)

    # 2. Hermes CLI FRITZ!Box commands
    skill_path = REPO_ROOT / "hermes_skill" / "query_pfsense_loki.py"
    spec = importlib.util.spec_from_file_location("query_pfsense_loki_fb_test", skill_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    now_iso = datetime.now(tz=UTC).isoformat()

    def fake_query(_url: str, logql: str, hours: int = 24, limit: int = 2000) -> list[dict[str, Any]]:
        if 'category="auth"' in logql:
            return [
                {
                    "_timestamp_utc": now_iso,
                    "router_name": "fritzbox-7530",
                    "router_model": "FRITZ!Box 7530",
                    "sub_type": "webgui_login_failed",
                    "severity_hint": "high",
                    "src_ip": "203.0.113.44",
                    "user": "admin",
                    "hit_count": 3,
                }
            ]
        if 'category="device"' in logql:
            return [
                {
                    "_timestamp_utc": now_iso,
                    "sub_type": "device_new",
                    "src_mac": "d4:8a:fc:11:22:33",
                    "src_ip": "192.168.178.144",
                    "src_host": "esp-test",
                    "is_guest": False,
                }
            ]
        if 'category="exposure"' in logql:
            return [
                {
                    "_timestamp_utc": now_iso,
                    "sub_type": "upnp_port_opened",
                    "severity_hint": "high",
                    "action": "opened",
                    "dst_ip": "192.168.178.144",
                    "port": 4444,
                    "proto": "tcp",
                }
            ]
        if 'category="wan"' in logql:
            return [
                {
                    "_timestamp_utc": now_iso,
                    "sub_type": "wan_telemetry",
                    "public_ip": "198.51.100.25",
                    "wan_status": "connected",
                    "upload_mbps": 18.5,
                    "download_mbps": 90.0,
                }
            ]
        return []

    with patch.object(mod, "query_loki", side_effect=fake_query):
        monkeypatch.setattr(sys, "argv", ["query_pfsense_loki.py", "--no-geoip", "fritzbox-summary", "--hours", "24"])
        mod.main()
        sum_out = json.loads(capsys.readouterr().out)
        assert sum_out["router"]["router_model"] == "FRITZ!Box 7530"
        assert len(sum_out["auth_anomalies"]) == 1
        assert sum_out["new_or_guest_devices"][0]["mac_vendor"] == "Espressif (IoT)"

        monkeypatch.setattr(sys, "argv", ["query_pfsense_loki.py", "fritzbox-devices", "--hours", "168"])
        mod.main()
        dev_out = json.loads(capsys.readouterr().out)
        assert dev_out["devices_count"] == 1

        monkeypatch.setattr(sys, "argv", ["query_pfsense_loki.py", "fritzbox-exposure", "--hours", "168"])
        mod.main()
        exp_out = json.loads(capsys.readouterr().out)
        assert exp_out["events_count"] == 1

    # 3. Compose & Env template & Simulator
    fb_compose = (REPO_ROOT / "docker-compose.fritzbox.yml").read_text(encoding="utf-8")
    assert "ROUTER_SOURCE=fritzbox" in fb_compose
    assert "3101" in fb_compose
    fb_env = (REPO_ROOT / ".env.fritzbox.example").read_text(encoding="utf-8")
    assert "ROUTER_SOURCE=fritzbox" in fb_env
    assert "FRITZBOX_HOST=192.168.178.1" in fb_env

    sim_path = REPO_ROOT / "scripts" / "simulate_fritzbox_events.py"
    sim_spec = importlib.util.spec_from_file_location("simulate_fritzbox_events", sim_path)
    assert sim_spec is not None and sim_spec.loader is not None
    sim_mod = importlib.util.module_from_spec(sim_spec)
    sim_spec.loader.exec_module(sim_mod)
    events = sim_mod.build_scenario_events("all")
    assert len(events) >= 6
