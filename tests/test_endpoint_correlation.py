"""Unit and integration tests for Endpoint Auditing, Known Endpoint Rules, and Cross-Layer Correlation."""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

REPO_ROOT = Path(__file__).resolve().parents[1]
ANALYZER_DIR = REPO_ROOT / "analyzer"
if str(ANALYZER_DIR) not in sys.path:
    sys.path.insert(0, str(ANALYZER_DIR))

from src.ai_analyst import AnthropicSOCAnalyst  # noqa: E402
from src.config import AppConfig  # noqa: E402
from src.correlation_engine import EndpointCorrelationEngine  # noqa: E402
from src.device_identity import DeviceIdentityStore  # noqa: E402
from src.filter_engine import DeduplicationCache, ZeroTokenFilterEngine  # noqa: E402
from src.known_endpoint_rules import (  # noqa: E402
    KnownEndpointRule,
    KnownEndpointRulesStore,
    build_endpoint_rule_suggestions,
)
from src.loki_client import LokiClient  # noqa: E402
from src.main import CycleOutcome, run_analysis_window  # noqa: E402
from src.models import (  # noqa: E402
    AISecurityReport,
    EndpointAnomalySummary,
    FilterEvaluationResult,
    NormalizedEndpointEvent,
    NormalizedLogEvent,
)
from src.notifier import TelegramNotifier  # noqa: E402


def _make_config(tmp_path: Path) -> AppConfig:
    return AppConfig(
        anthropic_api_key="test-key-not-real",
        telegram_bot_token="000000:TEST-TOKEN-NOT-REAL",
        telegram_chat_id="123456789",
        monitoring_mode="steady",
        alert_dedup_ttl_minutes=120,
        state_file_path=tmp_path / "dedup_cache.json",
        known_flows_path=tmp_path / "known_flows.json",
        known_endpoint_rules_path=tmp_path / "known_endpoint_rules.json",
        enable_ptr_fallback=False,
        enable_geoip=False,
        enable_endpoint_audit=True,
        endpoint_auth_fail_threshold=3,
        endpoint_correlation_window_seconds=90,
    )


def test_loki_client_fetch_endpoint_events(tmp_path: Path) -> None:
    now = datetime(2026, 12, 4, 12, 0, 0, tzinfo=UTC)
    ns = str(int(now.timestamp() * 1e9))
    fake_loki_payload = {
        "status": "success",
        "data": {
            "result": [
                {
                    "stream": {
                        "app": "endpoint_audit",
                        "host": "macbook-dev",
                        "host_os": "darwin",
                        "category": "persistence",
                        "severity_hint": "high",
                    },
                    "values": [
                        [
                            ns,
                            json.dumps(
                                {
                                    "schema_version": "1.0",
                                    "event_id": "ev-1",
                                    "host": "macbook-dev",
                                    "host_os": "darwin",
                                    "host_ips": ["192.168.1.50"],
                                    "host_macs": ["00:00:5e:00:53:10"],
                                    "category": "persistence",
                                    "sub_type": "launch_agent_change",
                                    "severity_hint": "high",
                                    "action": "added",
                                    "persistence_kind": "launch_agent",
                                    "persistence_path": "/Users/alice/Library/LaunchAgents/com.evil.plist",
                                    "persistence_change": "added",
                                }
                            ),
                        ]
                    ],
                }
            ]
        },
    }

    fake_resp = MagicMock()
    fake_resp.json.return_value = fake_loki_payload
    fake_resp.raise_for_status.return_value = None

    with patch("src.loki_client.httpx.Client") as mock_client_cls:
        mock_client_cls.return_value.__enter__.return_value.get.return_value = fake_resp
        client = LokiClient("http://localhost:3100")
        events = client.fetch_endpoint_events(now - timedelta(minutes=15), now)

    assert len(events) == 1
    assert events[0].host == "macbook-dev"
    assert events[0].persistence_change == "added"
    assert events[0].host_ips == ["192.168.1.50"]


def test_device_identity_ingests_multi_homed_endpoint(tmp_path: Path) -> None:
    store = DeviceIdentityStore(
        file_path=tmp_path / "dhcp_leases.json",
        enable_ptr_fallback=False,
    )
    now = datetime(2026, 12, 4, 12, 0, 0, tzinfo=UTC)
    events = [
        NormalizedEndpointEvent(
            timestamp=now,
            host="Workstation-Mac.local",
            host_os="darwin",
            host_ips=["192.168.1.50", "172.16.0.50"],
            host_macs=["00:00:5e:00:53:10", "00:00:5e:00:53:11"],
            category="heartbeat",
            sub_type="agent_heartbeat",
        )
    ]
    updated = store.ingest_endpoint_identities(events, now=now)
    assert updated == 2
    id1 = store.get_identity("192.168.1.50", allow_ptr=False)
    id2 = store.get_identity("172.16.0.50", allow_ptr=False)
    assert id1 is not None and id1.hostname == "workstation-mac"
    assert id2 is not None and id2.hostname == "workstation-mac"


def test_known_endpoint_rules_crud_matching_and_suggestions(tmp_path: Path) -> None:
    rules_path = tmp_path / "known_endpoint_rules.json"
    store = KnownEndpointRulesStore(file_path=rules_path)
    rule = KnownEndpointRule(
        host="qnap-*",
        category="persistence",
        sub_type="qnap_crontab_change",
        persistence_path="/etc/config/crontab",
        description="Nightly backup cron maintenance",
    )
    saved = store.add_rule(rule)
    assert saved.id.startswith("eprule-")
    assert len(store.list_rules()) == 1

    anomaly = EndpointAnomalySummary(
        host="qnap-nas",
        host_os="qnap",
        category="persistence",
        sub_type="qnap_crontab_change",
        action="modified",
        persistence_path="/etc/config/crontab",
        total_hits=1,
    )
    assert store.match(anomaly) is not None

    assert store.set_rule_enabled(saved.id, False) is True
    assert store.match(anomaly) is None

    suggestions = build_endpoint_rule_suggestions([anomaly], max_suggestions=3)
    assert len(suggestions) == 1
    assert "/etc/config/crontab" in suggestions[0].to_json_snippet()

    assert store.remove_rule(saved.id) is True
    assert store.list_rules() == []


def test_correlation_engine_zero_token_silence_when_healthy(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    now = datetime(2026, 12, 4, 12, 0, 0, tzinfo=UTC)

    rules = KnownEndpointRulesStore(file_path=cfg.known_endpoint_rules_path)
    rules.add_rule(
        KnownEndpointRule(
            host="qnap-nas",
            category="persistence",
            sub_type="qnap_crontab_change",
            persistence_path="/etc/config/crontab",
            description="Authorized QNAP backup cron",
        )
    )

    filter_engine = ZeroTokenFilterEngine(config=cfg)
    correlator = EndpointCorrelationEngine(
        config=cfg,
        dedup_cache=filter_engine.dedup,
        known_rules=rules,
        identity_store=filter_engine.identity_store,
    )

    evaluation = filter_engine.evaluate([], now - timedelta(minutes=15), now, active_mode="steady")
    healthy_events = [
        NormalizedEndpointEvent(
            timestamp=now,
            host="macbook-dev",
            host_os="darwin",
            host_ips=["192.168.1.50"],
            category="heartbeat",
            sub_type="agent_heartbeat",
            severity_hint="info",
            action="alive",
        ),
        NormalizedEndpointEvent(
            timestamp=now,
            host="macbook-dev",
            host_os="darwin",
            category="persistence",
            sub_type="persistence_baseline",
            severity_hint="info",
            action="baseline_initialized",
            persistence_change="baseline_initialized",
        ),
        NormalizedEndpointEvent(
            timestamp=now,
            host="macbook-dev",
            host_os="darwin",
            category="network_socket",
            sub_type="outbound_socket",
            severity_hint="info",
            action="connect",
            dst_ip="192.0.2.10",
            dst_port="443",
            proto="tcp",
        ),
        # Auth failure below threshold (1 < 3)
        NormalizedEndpointEvent(
            timestamp=now,
            host="qnap-nas",
            host_os="qnap",
            category="auth",
            sub_type="qnap_auth_failed",
            severity_hint="medium",
            action="failed",
            user="admin",
            src_ip="203.0.113.88",
            hit_count=1,
        ),
        # Suppressed by known_endpoint_rules.json
        NormalizedEndpointEvent(
            timestamp=now,
            host="qnap-nas",
            host_os="qnap",
            category="persistence",
            sub_type="qnap_crontab_change",
            severity_hint="high",
            action="modified",
            persistence_path="/etc/config/crontab",
            persistence_change="modified",
        ),
    ]

    correlator.correlate(evaluation, healthy_events, record_dedup=True)
    assert evaluation.should_invoke_ai is False
    assert evaluation.endpoint_anomalies == []
    assert evaluation.correlated_incidents == []
    assert evaluation.suppressed_endpoint_rules_count == 1


def test_cross_layer_flow_to_process_attribution_and_incident_bundle(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    now = datetime(2026, 12, 4, 12, 0, 0, tzinfo=UTC)
    filter_engine = ZeroTokenFilterEngine(config=cfg)
    correlator = EndpointCorrelationEngine(
        config=cfg,
        dedup_cache=filter_engine.dedup,
        identity_store=filter_engine.identity_store,
    )

    pfsense_events = [
        NormalizedLogEvent(
            timestamp=now - timedelta(seconds=10),
            security_tier="tier_1_outbound_suspicious",
            sub_type="outbound_uncommon_port",
            src_ip="192.168.1.50",
            dst_ip="198.51.100.77",
            src_port="54321",
            dst_port="4444",
            proto="tcp",
            action="pass",
            direction="in",
            interface="igb1",
        )
    ]
    evaluation = filter_engine.evaluate(
        pfsense_events, now - timedelta(minutes=15), now, active_mode="steady"
    )

    endpoint_events = [
        NormalizedEndpointEvent(
            timestamp=now - timedelta(seconds=5),
            host="macbook-dev",
            host_os="darwin",
            host_ips=["192.168.1.50"],
            host_macs=["00:00:5e:00:53:10"],
            category="network_socket",
            sub_type="outbound_socket",
            severity_hint="info",
            action="connect",
            user="alice",
            process_name="updater",
            binary_path="/tmp/updater",
            pid=4123,
            cmdline="/tmp/updater --beacon 198.51.100.77:4444",
            src_ip="192.168.1.50",
            src_port="54321",
            dst_ip="198.51.100.77",
            dst_port="4444",
            proto="tcp",
            privacy_profile="balanced",
        ),
        NormalizedEndpointEvent(
            timestamp=now - timedelta(seconds=3),
            host="macbook-dev",
            host_os="darwin",
            host_ips=["192.168.1.50"],
            category="persistence",
            sub_type="launch_agent_change",
            severity_hint="high",
            action="added",
            persistence_kind="launch_agent",
            persistence_path="/Users/alice/Library/LaunchAgents/com.evil.plist",
            persistence_change="added",
        ),
    ]

    correlator.correlate(evaluation, endpoint_events, record_dedup=True)
    assert evaluation.should_invoke_ai is True
    assert len(evaluation.tier1_anomalies) == 1
    t1 = evaluation.tier1_anomalies[0]
    assert t1.src_host == "macbook-dev"
    assert t1.process_attribution is not None
    assert t1.process_attribution.binary_path == "/tmp/updater"
    assert t1.process_attribution.pid == 4123
    assert t1.process_attribution.user == "alice"

    assert len(evaluation.endpoint_anomalies) == 1
    assert len(evaluation.correlated_incidents) == 1
    bundle = evaluation.correlated_incidents[0]
    assert bundle.host == "macbook-dev"
    assert len(bundle.firewall_findings) == 1
    assert len(bundle.endpoint_findings) == 1
    assert len(bundle.process_attributions) == 1


def test_standalone_endpoint_alert_triggers_ai_without_pfsense_events(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    now = datetime(2026, 12, 4, 12, 0, 0, tzinfo=UTC)

    fake_loki = MagicMock()
    fake_loki.fetch_pfsense_events.return_value = []
    fake_loki.fetch_endpoint_events.return_value = [
        NormalizedEndpointEvent(
            timestamp=now,
            host="qnap-nas",
            host_os="qnap",
            host_ips=["192.168.1.30"],
            category="auth",
            sub_type="qnap_auth_failed",
            severity_hint="medium",
            action="failed",
            user="admin",
            src_ip="203.0.113.88",
            hit_count=5,
        )
    ]

    fake_report = AISecurityReport(
        severity="WARNING",
        title="Brute-force su QNAP NAS",
        executive_summary="Rilevati tentativi di accesso falliti su qnap-nas.",
        key_findings=["5 tentativi falliti su qnap-nas da 203.0.113.88"],
        recommended_actions=["Verificare blocco IP su pfSense"],
        suspicious_ips=["203.0.113.88"],
        model_used="mock-model",
    )
    fake_analyst = MagicMock()
    fake_analyst.analyze.return_value = fake_report
    fake_notifier = MagicMock()

    filter_engine = ZeroTokenFilterEngine(config=cfg)
    outcome = run_analysis_window(
        config=cfg,
        loki=fake_loki,
        filter_engine=filter_engine,
        analyst=fake_analyst,
        notifier=fake_notifier,
        window_start=now - timedelta(minutes=15),
        window_end=now,
        active_mode="steady",
    )
    assert outcome is CycleOutcome.COMPLETED
    fake_analyst.analyze.assert_called_once()
    fake_notifier.send_ai_report.assert_called_once()
    eval_arg = fake_analyst.analyze.call_args[0][0]
    assert len(eval_arg.endpoint_anomalies) == 1
    assert eval_arg.endpoint_anomalies[0].host == "qnap-nas"
    assert eval_arg.endpoint_anomalies[0].total_hits == 5


def test_ai_payload_and_telegram_notifier_include_endpoint_context(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    cfg = AppConfig(
        llm_provider="openai",
        llm_base_url="http://127.0.0.1:1234/v1",
        llm_model="test-model",
        telegram_bot_token="000000:TEST-TOKEN-NOT-REAL",
        telegram_chat_id="123456789",
        monitoring_mode="steady",
        state_file_path=tmp_path / "dedup.json",
        known_flows_path=tmp_path / "known_flows.json",
        known_endpoint_rules_path=tmp_path / "known_endpoint_rules.json",
        enable_ptr_fallback=False,
        enable_geoip=False,
    )
    now = datetime(2026, 12, 4, 12, 0, 0, tzinfo=UTC)
    filter_engine = ZeroTokenFilterEngine(config=cfg, dedup_cache=DeduplicationCache(60))
    correlator = EndpointCorrelationEngine(
        config=cfg,
        dedup_cache=filter_engine.dedup,
        identity_store=filter_engine.identity_store,
    )

    evaluation = filter_engine.evaluate(
        [
            NormalizedLogEvent(
                timestamp=now,
                security_tier="tier_1_outbound_suspicious",
                sub_type="outbound_uncommon_port",
                src_ip="192.168.1.50",
                dst_ip="198.51.100.77",
                src_port="54321",
                dst_port="4444",
                proto="tcp",
                action="pass",
                direction="in",
                interface="igb1",
            )
        ],
        now - timedelta(minutes=15),
        now,
        active_mode="steady",
    )
    correlator.correlate(
        evaluation,
        [
            NormalizedEndpointEvent(
                timestamp=now,
                host="macbook-dev",
                host_os="darwin",
                host_ips=["192.168.1.50"],
                category="network_socket",
                sub_type="outbound_socket",
                action="connect",
                user="alice",
                process_name="updater",
                binary_path="/tmp/updater",
                pid=4123,
                src_ip="192.168.1.50",
                src_port="54321",
                dst_ip="198.51.100.77",
                dst_port="4444",
                proto="tcp",
            ),
            NormalizedEndpointEvent(
                timestamp=now,
                host="macbook-dev",
                host_os="darwin",
                host_ips=["192.168.1.50"],
                category="persistence",
                sub_type="launch_agent_change",
                severity_hint="high",
                action="added",
                persistence_kind="launch_agent",
                persistence_path="/Users/alice/Library/LaunchAgents/com.evil.plist",
                persistence_change="added",
            ),
        ],
    )

    captured_payload: dict[str, Any] = {}

    def fake_openai_call(*_args: Any, **kwargs: Any) -> Any:
        captured_payload["body"] = kwargs.get("json", {})
        resp = MagicMock()
        resp.status_code = 200
        resp.raise_for_status.return_value = None
        resp.json.return_value = {
            "choices": [
                {
                    "message": {
                        "content": json.dumps(
                            {
                                "severity": "CRITICAL",
                                "title": "Processo sospetto correlato su macbook-dev",
                                "executive_summary": "Correlazione tra /tmp/updater e traffico verso 198.51.100.77.",
                                "key_findings": ["Processo /tmp/updater (pid 4123) ha aperto TCP 4444"],
                                "recommended_actions": ["Terminare /tmp/updater e rimuovere il LaunchAgent"],
                                "suspicious_ips": ["198.51.100.77"],
                            }
                        )
                    }
                }
            ],
            "usage": {"prompt_tokens": 100, "completion_tokens": 50},
        }
        return resp

    analyst = AnthropicSOCAnalyst(cfg)
    with patch("src.ai_analyst.httpx.Client") as mock_client_cls:
        mock_client_cls.return_value.__enter__.return_value.post.side_effect = fake_openai_call
        report = analyst.analyze(evaluation)

    user_content = captured_payload["body"]["messages"][1]["content"]
    assert "correlated_network_endpoint_incidents" in user_content
    assert "endpoint_audit_anomalies" in user_content
    assert "/tmp/updater" in user_content

    notifier = TelegramNotifier(cfg)
    sent_messages: list[str] = []
    with patch.object(notifier, "_send_html_message", side_effect=lambda txt: sent_messages.append(txt) or True):
        notifier.send_ai_report(report, evaluation)

    assert len(sent_messages) == 1
    msg = sent_messages[0]
    assert "/tmp/updater" in msg
    assert "Cross-Layer Correlations" in msg
    assert "Endpoint Audit Findings" in msg
    assert "Known Endpoint Suppression" in msg


def test_vector_yaml_contains_authenticated_endpoint_pipeline() -> None:
    vector_yaml = (REPO_ROOT / "config" / "vector" / "vector.yaml").read_text(encoding="utf-8")
    assert "endpoint_http:" in vector_yaml
    assert "parse_endpoint_events:" in vector_yaml
    assert "del(.authorization)" in vector_yaml
    assert 'get_env_var("ENDPOINT_INGEST_TOKEN")' in vector_yaml
    assert "loki_endpoint_sink:" in vector_yaml
    assert 'app: "endpoint_audit"' in vector_yaml



def test_correlation_engine_silences_baseline_and_loopback_listeners_but_alerts_new_wildcard(
    tmp_path: Path,
) -> None:
    """Startup listen_baseline and loopback listeners stay 0-token; new exposed listeners alert."""
    cfg = _make_config(tmp_path)
    now = datetime(2026, 12, 4, 13, 0, 0, tzinfo=UTC)
    correlator = EndpointCorrelationEngine(
        config=cfg,
        dedup_cache=DeduplicationCache(ttl_minutes=120, state_path=cfg.state_file_path),
        known_rules=KnownEndpointRulesStore(file_path=cfg.known_endpoint_rules_path),
        identity_store=DeviceIdentityStore(
            file_path=cfg.dhcp_leases_path, enable_ptr_fallback=False
        ),
    )

    quiet_eval = FilterEvaluationResult(
        window_start=now - timedelta(minutes=15),
        window_end=now,
        active_mode="steady",
        should_invoke_ai=False,
    )
    quiet_listeners = [
        NormalizedEndpointEvent(
            timestamp=now,
            host="macbook-dev",
            host_os="darwin",
            host_ips=["192.168.1.50"],
            category="network_socket",
            sub_type="listen_baseline",
            severity_hint="info",
            action="listen",
            process_name="Docker",
            src_ip="0.0.0.0",
            src_port="8080",
            proto="tcp",
        ),
        NormalizedEndpointEvent(
            timestamp=now,
            host="macbook-dev",
            host_os="darwin",
            host_ips=["192.168.1.50"],
            category="network_socket",
            sub_type="listen_loopback",
            severity_hint="info",
            action="listen",
            process_name="localdev",
            src_ip="127.0.0.1",
            src_port="9000",
            proto="tcp",
        ),
        NormalizedEndpointEvent(
            timestamp=now,
            host="macbook-dev",
            host_os="darwin",
            host_ips=["192.168.1.50"],
            category="network_socket",
            sub_type="listen_new",
            severity_hint="medium",
            action="listen",
            process_name="localdev2",
            src_ip="127.0.0.1",
            src_port="9001",
            proto="tcp",
        ),
    ]
    correlator.correlate(quiet_eval, quiet_listeners, record_dedup=True)
    assert quiet_eval.should_invoke_ai is False
    assert quiet_eval.endpoint_anomalies == []

    # Now a genuinely new network-exposed listener appears -> promotes immediately
    alert_eval = FilterEvaluationResult(
        window_start=now - timedelta(minutes=15),
        window_end=now,
        active_mode="steady",
        should_invoke_ai=False,
    )
    exposed = [
        NormalizedEndpointEvent(
            timestamp=now,
            host="macbook-dev",
            host_os="darwin",
            host_ips=["192.168.1.50"],
            category="network_socket",
            sub_type="listen_new",
            severity_hint="high",
            action="listen",
            process_name="nc",
            binary_path="/usr/bin/nc",
            src_ip="0.0.0.0",
            src_port="9999",
            proto="tcp",
        )
    ]
    correlator.correlate(alert_eval, exposed, record_dedup=True)
    assert alert_eval.should_invoke_ai is True
    assert len(alert_eval.endpoint_anomalies) == 1
    assert alert_eval.endpoint_anomalies[0].sub_type == "listen_new"



def test_windows_endpoint_events_correlate_with_pfsense_and_trigger_alerts(
    tmp_path: Path,
) -> None:
    """Windows Event Log alerts + Windows process-to-socket attribution correlate with pfSense."""
    cfg = _make_config(tmp_path)
    now = datetime(2026, 12, 4, 13, 15, 0, tzinfo=UTC)
    filter_engine = ZeroTokenFilterEngine(config=cfg)
    correlator = EndpointCorrelationEngine(
        config=cfg,
        dedup_cache=filter_engine.dedup,
        identity_store=filter_engine.identity_store,
    )

    fw_events = [
        NormalizedLogEvent(
            timestamp=now - timedelta(seconds=10),
            security_tier="tier_1_outbound_suspicious",
            sub_type="outbound_uncommon_port",
            src_ip="192.168.1.75",
            dst_ip="198.51.100.77",
            src_port="51234",
            dst_port="4444",
            proto="tcp",
            action="pass",
            direction="in",
            interface="igb1",
        )
    ]
    evaluation = filter_engine.evaluate(
        fw_events, now - timedelta(minutes=15), now, active_mode="steady"
    )

    win_events = [
        NormalizedEndpointEvent(
            timestamp=now - timedelta(seconds=5),
            host="win-workstation",
            host_os="windows",
            host_ips=["192.168.1.75"],
            host_macs=["00:00:5e:00:53:75"],
            category="network_socket",
            sub_type="outbound_socket",
            severity_hint="info",
            action="connect",
            process_name="beacon.exe",
            binary_path=r"C:\Users\alice\AppData\Local\Temp\beacon.exe",
            pid=4512,
            cmdline="beacon.exe --c2 198.51.100.77:4444",
            src_ip="192.168.1.75",
            src_port="51234",
            dst_ip="198.51.100.77",
            dst_port="4444",
            proto="tcp",
        ),
        NormalizedEndpointEvent(
            timestamp=now - timedelta(seconds=4),
            host="win-workstation",
            host_os="windows",
            host_ips=["192.168.1.75"],
            category="auth",
            sub_type="windows_powershell_suspicious",
            severity_hint="high",
            action="exec",
            process_name="powershell.exe",
            cmdline="powershell -ExecutionPolicy Bypass -EncodedCommand SQBFAFgA",
        ),
        NormalizedEndpointEvent(
            timestamp=now - timedelta(seconds=3),
            host="win-workstation",
            host_os="windows",
            host_ips=["192.168.1.75"],
            category="persistence",
            sub_type="windows_service_installed",
            severity_hint="high",
            action="added",
            persistence_kind="windows_service",
            persistence_path=r"C:\ProgramData\evil\svc.exe",
            persistence_change="added",
        ),
    ]
    for idx in range(3):
        win_events.append(
            NormalizedEndpointEvent(
                timestamp=now - timedelta(seconds=20 + idx),
                host="win-workstation",
                host_os="windows",
                host_ips=["192.168.1.75"],
                category="auth",
                sub_type="windows_logon_failed",
                severity_hint="medium",
                action="failed",
                user="alice",
                src_ip="203.0.113.55",
            )
        )

    correlator.correlate(evaluation, win_events, record_dedup=True)
    assert evaluation.should_invoke_ai is True
    assert evaluation.tier1_anomalies[0].process_attribution is not None
    assert (
        evaluation.tier1_anomalies[0].process_attribution.binary_path
        == r"C:\Users\alice\AppData\Local\Temp\beacon.exe"
    )
    assert len(evaluation.endpoint_anomalies) == 3
    assert len(evaluation.correlated_incidents) == 1
    assert evaluation.correlated_incidents[0].host == "win-workstation"


def test_agent_install_scripts_syntax_and_templates_valid() -> None:
    """Validate shell installers (`bash -n`), plist XML, systemd unit, QNAP compose, and ps1."""
    import plistlib
    import subprocess

    install_dir = REPO_ROOT / "agent" / "install"
    for sh_rel in ("../build.sh", "macos/install.sh", "linux/install.sh", "qnap/install-native.sh"):
        sh_path = install_dir / sh_rel
        assert sh_path.exists()
        proc = subprocess.run(["bash", "-n", str(sh_path)], capture_output=True, text=True)
        assert proc.returncode == 0, f"bash -n failed for {sh_rel}: {proc.stderr}"

    plist_bytes = (install_dir / "macos" / "com.pfsensemon.agent.plist").read_bytes()
    plist_data = plistlib.loads(plist_bytes)
    assert plist_data["Label"] == "com.pfsensemon.agent"
    assert plist_data["KeepAlive"] is True

    unit_text = (install_dir / "linux" / "pfsensemon-agent.service").read_text(encoding="utf-8")
    assert "ProtectSystem=strict" in unit_text
    assert "NoNewPrivileges=true" in unit_text

    qnap_compose = (install_dir / "qnap" / "docker-compose.qnap.yml").read_text(encoding="utf-8")
    assert "network_mode: host" in qnap_compose
    assert "pid: host" in qnap_compose

    qnap_native_path = install_dir / "qnap" / "install-native.sh"
    qnap_native = qnap_native_path.read_text(encoding="utf-8")
    assert "nohup" not in qnap_native
    assert "trap '' HUP" in qnap_native
    assert "kill -0" in qnap_native

    dir_proc = subprocess.run(
        ["bash", str(qnap_native_path), "--binary", str(install_dir)],
        capture_output=True,
        text=True,
    )
    assert dir_proc.returncode != 0
    assert "is a directory" in dir_proc.stderr

    missing_proc = subprocess.run(
        ["bash", str(qnap_native_path), "--binary", str(install_dir / "nonexistent-agent-binary")],
        capture_output=True,
        text=True,
    )
    assert missing_proc.returncode != 0
    assert "file not found" in missing_proc.stderr

    ps1_text = (install_dir / "windows" / "install.ps1").read_text(encoding="utf-8")
    assert "#Requires -RunAsAdministrator" in ps1_text
    assert r"NT AUTHORITY\SYSTEM" in ps1_text


def test_qnap_native_installer_entware_lifecycle(tmp_path: Path) -> None:
    """Validate QNAP native installer Entware init script lifecycle, upgrade, fallback, and uninstall."""
    import contextlib
    import os
    import signal
    import subprocess
    import time

    script_path = REPO_ROOT / "agent" / "install" / "qnap" / "install-native.sh"
    mock_bin = tmp_path / "pfsensemon-agent-linux-amd64"
    mock_bin.write_text("#!/bin/sh\nsleep 30\n", encoding="utf-8")
    mock_bin.chmod(0o755)

    entware_dir = tmp_path / "entware-init"
    entware_dir.mkdir()
    rc_unslung = entware_dir / "rc.unslung"
    rc_unslung.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    rc_unslung.chmod(0o755)

    install_dir = tmp_path / "agent-install"
    pid_file = install_dir / "pfsensemon-agent.pid"
    svc_path = entware_dir / "S99pfsensemon-agent"
    env = {**os.environ, "PFSENSEMON_ENTWARE_INIT_DIR": str(entware_dir)}

    def _cleanup_pid(pf: Path) -> None:
        if pf.exists():
            raw = pf.read_text(encoding="utf-8").strip()
            if raw.isdigit():
                with contextlib.suppress(OSError):
                    os.kill(int(raw), signal.SIGKILL)

    def _is_alive(pid: int) -> bool:
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False

    try:
        # 1. Install with Entware present
        proc = subprocess.run(
            [
                "bash",
                str(script_path),
                "--binary",
                str(mock_bin),
                "--dir",
                str(install_dir),
                "--vector-url",
                "http://192.0.2.10:5142/v1/events",
                "--token",
                "test-token",
                "--profile",
                "balanced",
            ],
            env=env,
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 0, proc.stderr + proc.stdout
        assert svc_path.exists()
        assert os.access(svc_path, os.X_OK)
        svc_text = svc_path.read_text(encoding="utf-8")
        assert "nohup" not in svc_text

        sh_check = subprocess.run(["sh", "-n", str(svc_path)], capture_output=True, text=True)
        assert sh_check.returncode == 0, sh_check.stderr

        # 2. Check status & record pid1
        status1 = subprocess.run([str(svc_path), "status"], capture_output=True, text=True)
        assert status1.returncode == 0, status1.stdout + status1.stderr
        assert "is running" in status1.stdout
        pid1 = int(pid_file.read_text(encoding="utf-8").strip())
        assert _is_alive(pid1)

        # 3. Idempotent start keeps pid1
        start_again = subprocess.run([str(svc_path), "start"], capture_output=True, text=True)
        assert start_again.returncode == 0, start_again.stdout + start_again.stderr
        assert "already running" in start_again.stdout
        assert int(pid_file.read_text(encoding="utf-8").strip()) == pid1

        # 4. Restart replaces pid1 with pid2
        restart = subprocess.run([str(svc_path), "restart"], capture_output=True, text=True)
        assert restart.returncode == 0, restart.stdout + restart.stderr
        status2 = subprocess.run([str(svc_path), "status"], capture_output=True, text=True)
        assert status2.returncode == 0
        pid2 = int(pid_file.read_text(encoding="utf-8").strip())
        assert pid2 != pid1
        assert _is_alive(pid2)

        # 5. Uninstall removes service & binary while preserving agent.yaml
        uninstall = subprocess.run(
            ["bash", str(script_path), "--uninstall", "--dir", str(install_dir)],
            env=env,
            capture_output=True,
            text=True,
        )
        assert uninstall.returncode == 0, uninstall.stderr + uninstall.stdout
        assert not svc_path.exists()
        assert not (install_dir / "pfsensemon-agent").exists()
        assert (install_dir / "agent.yaml").exists()
        for _ in range(10):
            if not _is_alive(pid2):
                break
            time.sleep(0.1)
        assert not _is_alive(pid2)
    finally:
        _cleanup_pid(pid_file)

    # 6. Non-Entware fallback starts detached, writes PID file, prints autorun hint, and uninstalls cleanly
    fallback_dir = tmp_path / "fallback-install"
    fallback_pid_file = fallback_dir / "pfsensemon-agent.pid"
    missing_entware_env = {**os.environ, "PFSENSEMON_ENTWARE_INIT_DIR": str(tmp_path / "no-entware")}
    try:
        fb_install = subprocess.run(
            [
                "bash",
                str(script_path),
                "--binary",
                str(mock_bin),
                "--dir",
                str(fallback_dir),
                "--vector-url",
                "http://192.0.2.10:5142/v1/events",
                "--token",
                "test-token",
            ],
            env=missing_entware_env,
            capture_output=True,
            text=True,
        )
        assert fb_install.returncode == 0, fb_install.stderr + fb_install.stdout
        assert "autorun.sh" in fb_install.stdout
        fb_pid = int(fallback_pid_file.read_text(encoding="utf-8").strip())
        assert _is_alive(fb_pid)

        fb_uninstall = subprocess.run(
            ["bash", str(script_path), "--uninstall", "--dir", str(fallback_dir)],
            env=missing_entware_env,
            capture_output=True,
            text=True,
        )
        assert fb_uninstall.returncode == 0, fb_uninstall.stderr + fb_uninstall.stdout
        assert not fallback_pid_file.exists()
        assert not (fallback_dir / "pfsensemon-agent").exists()
        assert (fallback_dir / "agent.yaml").exists()
        for _ in range(10):
            if not _is_alive(fb_pid):
                break
            time.sleep(0.1)
        assert not _is_alive(fb_pid)
    finally:
        _cleanup_pid(fallback_pid_file)



def test_grafana_endpoint_dashboard_json_and_queries() -> None:
    """Validate config/grafana/dashboard-endpoints.json structure, variables, and Loki queries."""
    dash_path = REPO_ROOT / "config" / "grafana" / "dashboard-endpoints.json"
    assert dash_path.exists()
    data = json.loads(dash_path.read_text(encoding="utf-8"))
    assert data["uid"] == "pfsensemon-endpoint-audit"
    var_names = {v["name"] for v in data["templating"]["list"]}
    assert {"DS_LOKI", "host_os", "host"}.issubset(var_names)
    panels = data["panels"]
    assert len(panels) >= 8
    exprs = [t["expr"] for p in panels for t in p.get("targets", [])]
    assert any('app="endpoint_audit"' in e for e in exprs)
    assert any('security_tier="ai_report"' in e for e in exprs)
