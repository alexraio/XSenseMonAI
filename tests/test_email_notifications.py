"""Unit and Web API integration tests for SMTP Email notifications and multi-channel dispatching."""

from __future__ import annotations

import logging
import smtplib
from contextlib import ExitStack
from datetime import UTC, datetime
from email import message_from_string
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from backend.app import create_app
from fastapi.testclient import TestClient
from runtime_store import (
    RuntimeStore,
    extract_legacy_env_from_mapping,
    validate_settings_updates,
)
from src.config import AppConfig
from src.email_notifier import (
    EmailNotifier,
    parse_recipient_list,
    render_ai_report_email,
    validate_email_address,
)
from src.log_redaction import configure_logging
from src.models import (
    AISecurityReport,
    FilterEvaluationResult,
    FritzBoxAnomalySummary,
    OutboundAnomalySummary,
)
from src.notifier import NotificationDispatcher

REPO_ROOT = Path(__file__).resolve().parents[1]


def _sample_evaluation(*, router_source: str = "pfsense") -> FilterEvaluationResult:
    now = datetime(2026, 12, 16, 10, 0, tzinfo=UTC)
    return FilterEvaluationResult(
        window_start=now,
        window_end=now,
        router_source=router_source,
        should_invoke_ai=True,
        trigger_reasons=["1 suspicious outbound connection(s)"],
        tier1_anomalies=[
            OutboundAnomalySummary(
                sub_type="outbound_blocked",
                src_ip="192.168.10.25",
                dst_ip="198.51.100.77",
                dst_port="4444",
                proto="tcp",
                action="block",
                total_hits=5,
                interfaces=["igc1"],
                interface_labels=["LAN"],
            )
        ],
    )


def _sample_report(severity: str = "WARNING") -> AISecurityReport:
    return AISecurityReport(
        severity=severity,
        title="Suspicious outbound connection <script>alert(1)</script>",
        executive_summary="Blocked outbound attempt from LAN host 192.168.10.25.",
        key_findings=["Outbound TCP 4444 blocked on LAN"],
        recommended_actions=["Inspect host 192.168.10.25"],
        suspicious_ips=["192.168.10.25", "198.51.100.77"],
        model_used="MiniMax-M2.5",
        input_tokens=400,
        output_tokens=150,
    )


def _setup_clients(tmp_path: Path, stack: ExitStack) -> tuple[TestClient, TestClient, RuntimeStore]:
    db_path = tmp_path / "xsensemon.db"
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    state_dir = tmp_path / "analyzer_state"
    state_dir.mkdir(parents=True, exist_ok=True)

    app = create_app(
        db_path=db_path,
        loki_url="http://127.0.0.1:3100",
        vector_template_path=REPO_ROOT / "config" / "vector" / "vector.yaml",
        vector_runtime_path=tmp_path / "runtime" / "vector.yaml",
        cert_dir=tmp_path / "certs",
        config_dir=cfg_dir,
        analyzer_state_dir=state_dir,
    )
    admin_client = stack.enter_context(TestClient(app))
    res = admin_client.post(
        "/api/auth/bootstrap",
        json={
            "username": "admin",
            "password": "AdminPassword123!",
            "email": "admin@example.com",
            "timezone": "UTC",
            "theme": "dark",
        },
    )
    assert res.status_code == 200

    res = admin_client.post(
        "/api/users",
        json={
            "username": "viewer",
            "password": "ViewerPassword123!",
            "email": "viewer@example.com",
            "role": "readonly",
            "timezone": "UTC",
            "theme": "dark",
        },
    )
    assert res.status_code == 200

    ro_client = stack.enter_context(TestClient(app))
    res = ro_client.post(
        "/api/auth/login",
        json={"username": "viewer", "password": "ViewerPassword123!"},
    )
    assert res.status_code == 200
    return admin_client, ro_client, app.state.store


def test_email_validation_and_header_injection_rejection() -> None:
    assert validate_email_address("Admin <admin@example.com>") == "admin@example.com"
    assert parse_recipient_list("a@example.com, b@example.com; A@example.com") == [
        "a@example.com",
        "b@example.com",
    ]
    with pytest.raises(ValueError):
        validate_email_address("evil@example.com\r\nBcc: victim@example.com")
    with pytest.raises(ValueError):
        parse_recipient_list("not-an-email")
    with pytest.raises(ValueError):
        validate_settings_updates({"smtp_security": "invalid"})
    with pytest.raises(ValueError):
        validate_settings_updates({"smtp_port": 70000})
    with pytest.raises(ValueError):
        validate_settings_updates({"email_min_severity": "DEBUG"})
    with pytest.raises(ValueError):
        validate_settings_updates({"email_subject_prefix": "[Test]\r\nBcc: x@example.com"})


def test_email_notifier_starttls_html_escaping_and_severity_filter(monkeypatch: pytest.MonkeyPatch) -> None:
    sent_messages: list[tuple[str, list[str], str]] = []
    mock_server = MagicMock()
    mock_server.__enter__.return_value = mock_server

    def _capture_send_message(msg: object, from_addr: str = "", to_addrs: list[str] | None = None) -> None:
        sent_messages.append((from_addr, list(to_addrs or []), str(msg)))

    mock_server.send_message.side_effect = _capture_send_message
    smtp_ctor = MagicMock(return_value=mock_server)
    monkeypatch.setattr(smtplib, "SMTP", smtp_ctor)

    cfg = AppConfig(
        email_enabled=True,
        smtp_host="smtp.example.com",
        smtp_port=587,
        smtp_security="starttls",
        smtp_username="alerts@example.com",
        smtp_password="super-secret-smtp-password",
        smtp_verify_tls=True,
        email_from="alerts@example.com",
        email_to="soc1@example.com, soc2@example.com",
        email_subject_prefix="[Lab]",
        email_min_severity="WARNING",
        web_public_host="192.168.1.10:8443",
        web_https_enabled=True,
    )
    notifier = EmailNotifier(cfg)
    assert notifier.is_configured

    # INFO is skipped when email_min_severity=WARNING
    assert notifier.send_ai_report(_sample_report("INFO"), _sample_evaluation()) is False
    assert len(sent_messages) == 0

    # WARNING is sent with escaped HTML and multipart plain+html
    assert notifier.send_ai_report(_sample_report("WARNING"), _sample_evaluation()) is True
    assert len(sent_messages) == 1
    smtp_ctor.assert_called_once_with("smtp.example.com", 587, timeout=15.0)
    mock_server.starttls.assert_called_once()
    mock_server.login.assert_called_once_with("alerts@example.com", "super-secret-smtp-password")

    from_addr, to_addrs, raw_msg = sent_messages[0]
    assert from_addr == "alerts@example.com"
    assert to_addrs == ["soc1@example.com", "soc2@example.com"]
    parsed = message_from_string(raw_msg)
    assert "[Lab] [PfsenseMon - WARNING]" in parsed["Subject"]
    html_part = next(p for p in parsed.walk() if p.get_content_type() == "text/html")
    html_payload = html_part.get_payload(decode=True).decode("utf-8")
    assert "<script>alert(1)</script>" not in html_payload
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_payload
    assert "https://192.168.1.10:8443/reports" in html_payload


def test_email_notifier_ssl_and_unauthenticated_lan_relay(monkeypatch: pytest.MonkeyPatch) -> None:
    mock_ssl_server = MagicMock()
    mock_ssl_server.__enter__.return_value = mock_ssl_server
    ssl_ctor = MagicMock(return_value=mock_ssl_server)
    monkeypatch.setattr(smtplib, "SMTP_SSL", ssl_ctor)

    ssl_cfg = AppConfig(
        email_enabled=True,
        smtp_host="smtp.example.com",
        smtp_port=465,
        smtp_security="ssl",
        smtp_username="alerts@example.com",
        smtp_password="secret-password-1234",
        smtp_verify_tls=False,
        email_from="alerts@example.com",
        email_to="admin@example.com",
        email_min_severity="INFO",
    )
    notifier_ssl = EmailNotifier(ssl_cfg)
    assert notifier_ssl.send_onboarding_graduation_notice(48) is True
    ssl_ctor.assert_called_once()
    ctx = ssl_ctor.call_args.kwargs["context"]
    assert ctx.check_hostname is False
    mock_ssl_server.login.assert_called_once()

    # Unauthenticated LAN relay (security="none")
    mock_plain_server = MagicMock()
    mock_plain_server.__enter__.return_value = mock_plain_server
    plain_ctor = MagicMock(return_value=mock_plain_server)
    monkeypatch.setattr(smtplib, "SMTP", plain_ctor)

    lan_cfg = AppConfig(
        email_enabled=True,
        smtp_host="192.168.1.2",
        smtp_port=25,
        smtp_security="none",
        email_from="pfsensemon@example.com",
        email_to="admin@example.com",
        email_enable_raw_fallback=True,
    )
    notifier_lan = EmailNotifier(lan_cfg)
    assert notifier_lan.send_raw_fallback_alert(_sample_evaluation(), "LLM timeout") is True
    mock_plain_server.starttls.assert_not_called()
    mock_plain_server.login.assert_not_called()
    mock_plain_server.send_message.assert_called_once()


def test_dispatcher_channel_isolation_and_secret_redaction(caplog: pytest.LogCaptureFixture) -> None:
    secret = "smtp-secret-token-998877"
    configure_logging(secrets=[secret])

    failing_channel = MagicMock()
    failing_channel.is_configured = True
    failing_channel.send_ai_report.side_effect = RuntimeError(f"boom {secret}")

    succeeding_channel = MagicMock()
    succeeding_channel.is_configured = True
    succeeding_channel.send_ai_report.return_value = True

    dispatcher = NotificationDispatcher([failing_channel, succeeding_channel])
    assert dispatcher.is_configured is True
    with caplog.at_level(logging.ERROR):
        result = dispatcher.send_ai_report(_sample_report("CRITICAL"), _sample_evaluation())
    assert result is True
    succeeding_channel.send_ai_report.assert_called_once()
    assert secret not in caplog.text


def test_app_config_and_legacy_env_email_extraction() -> None:
    extracted = extract_legacy_env_from_mapping(
        {
            "SMTP_HOST": "smtp.example.com",
            "SMTP_PORT": "587",
            "SMTP_SECURITY": "starttls",
            "SMTP_USERNAME": "alerts@example.com",
            "SMTP_PASSWORD": "real-smtp-password",
            "EMAIL_FROM": "alerts@example.com",
            "EMAIL_TO": "admin@example.com",
            "EMAIL_MIN_SEVERITY": "CRITICAL",
        }
    )
    assert extracted["email_enabled"] is True
    assert extracted["email_min_severity"] == "CRITICAL"

    cfg = AppConfig.from_runtime_settings(extracted)
    assert cfg.email_enabled is True
    assert cfg.smtp_host == "smtp.example.com"
    assert cfg.email_min_severity == "CRITICAL"


def test_web_api_email_test_and_on_demand_report_delivery(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[tuple[str, list[str], str]] = []
    mock_server = MagicMock()
    mock_server.__enter__.return_value = mock_server
    mock_server.send_message.side_effect = lambda msg, from_addr="", to_addrs=None: sent.append(
        (from_addr, list(to_addrs or []), str(msg))
    )
    monkeypatch.setattr(smtplib, "SMTP", MagicMock(return_value=mock_server))

    with ExitStack() as stack:
        admin_client, ro_client, store = _setup_clients(tmp_path, stack)

        # Insert a stored AI report
        report_id = store.insert_ai_report(
            severity="CRITICAL",
            title="Blocked C2 Beacon",
            executive_summary="Detected outbound connection to 198.51.100.77:4444.",
            key_findings=["TCP 4444 blocked by pfSense"],
            recommended_actions=["Isolate host"],
            suspicious_ips=["192.168.10.25", "198.51.100.77"],
            trigger_reasons=["1 suspicious outbound"],
            router_source="pfsense",
            llm_provider="anthropic",
            model_used="MiniMax-M2.5",
            input_tokens=300,
            output_tokens=120,
            window_start="2026-12-16T09:45:00+00:00",
            window_end="2026-12-16T10:00:00+00:00",
        )

        # Unconfigured SMTP returns 400 on on-demand send and email_configured=False
        res = admin_client.get("/api/reports")
        assert res.status_code == 200
        assert res.json()["email_configured"] is False

        res = admin_client.post(f"/api/reports/{report_id}/email", json={"recipients": "soc@example.com"})
        assert res.status_code == 400

        # Readonly user cannot trigger test email or send report email
        res = ro_client.post("/api/discovery/email/test", json={"smtp_host": "smtp.example.com"})
        assert res.status_code == 403
        res = ro_client.post(f"/api/reports/{report_id}/email", json={"recipients": "soc@example.com"})
        assert res.status_code == 403

        # Configure SMTP settings via /api/settings
        res = admin_client.put(
            "/api/settings",
            json={
                "settings": {
                    "email_enabled": True,
                    "smtp_host": "smtp.example.com",
                    "smtp_port": 587,
                    "smtp_security": "starttls",
                    "smtp_username": "alerts@example.com",
                    "smtp_password": "app-password-xyz123",
                    "smtp_verify_tls": True,
                    "email_from": "alerts@example.com",
                    "email_to": "admin@example.com",
                    "email_subject_prefix": "[XSense]",
                    "email_min_severity": "WARNING",
                }
            },
        )
        assert res.status_code == 200
        public_settings = res.json()["settings"]
        assert public_settings["has_smtp_password"] is True
        assert "app-password-xyz123" not in str(public_settings["smtp_password"])

        # Dashboard overview exposes email_enabled
        res = admin_client.get("/api/dashboard/overview")
        assert res.status_code == 200
        assert res.json()["email_enabled"] is True

        # Reports list now reports email_configured=True
        res = admin_client.get("/api/reports")
        assert res.status_code == 200
        assert res.json()["email_configured"] is True
        assert res.json()["email_default_recipients"] == "admin@example.com"

        # Test SMTP endpoint uses stored decrypted password when masked/blank
        res = admin_client.post(
            "/api/discovery/email/test",
            json={
                "smtp_host": "smtp.example.com",
                "smtp_port": 587,
                "smtp_security": "starttls",
                "smtp_username": "alerts@example.com",
                "smtp_password": "****",
                "smtp_verify_tls": True,
                "email_from": "alerts@example.com",
                "email_to": "admin@example.com",
            },
        )
        assert res.status_code == 200
        assert res.json()["ok"] is True
        mock_server.login.assert_called_with("alerts@example.com", "app-password-xyz123")

        # On-demand send report email with custom recipients + audit log
        res = admin_client.post(
            f"/api/reports/{report_id}/email",
            json={"recipients": "soc@example.com, secops@example.com"},
        )
        assert res.status_code == 200
        assert res.json()["ok"] is True
        assert res.json()["recipients"] == ["soc@example.com", "secops@example.com"]
        assert len(sent) == 2
        assert sent[1][1] == ["soc@example.com", "secops@example.com"]
        audit_entries = store.list_audit_log(limit=10)
        assert any(e["action"] == "report.send_email" for e in audit_entries)


def test_render_ai_report_email_fritzbox_fallback_target_uses_src_host() -> None:
    now = datetime(2026, 12, 16, 10, 0, tzinfo=UTC)
    evaluation = FilterEvaluationResult(
        window_start=now,
        window_end=now,
        router_source="fritzbox",
        should_invoke_ai=True,
        trigger_reasons=["FRITZ!Box host event"],
        fritzbox_anomalies=[
            FritzBoxAnomalySummary(
                category="wifi",
                sub_type="new_device",
                action="observed",
                total_hits=2,
                dst_ip="",
                src_ip="",
                public_ip="",
                src_host="fritz-device-1",
            )
        ],
    )
    report = AISecurityReport(
        severity="WARNING",
        title="FRITZ!Box New Device",
        executive_summary="Observed a new host on WLAN.",
        key_findings=["fritz-device-1 joined WLAN"],
        recommended_actions=["Verify device identity"],
        suspicious_ips=[],
    )
    subject, plain_body, html_body = render_ai_report_email(
        report=report,
        evaluation=evaluation,
        subject_prefix="[XSenseMon]",
    )
    assert subject == "[XSenseMon] [FritzBoxMon - WARNING] FRITZ!Box New Device"
    assert "fritz-device-1" in plain_body
    assert "FRITZ!Box Telemetry Findings" in html_body
