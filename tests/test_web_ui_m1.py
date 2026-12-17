"""Unit and API integration tests for XSenseMon Web UI Milestone 1 & Hot-Reload."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from backend import loki_reader
from backend.app import create_app
from backend.tls import ensure_tls_certificate, inspect_tls_certificate
from fastapi.testclient import TestClient
from fritzbox_collector.config import CollectorConfig
from runtime_store import (
    RuntimeStore,
    SecretBox,
    extract_legacy_env_from_mapping,
    mask_secret,
    render_vector_runtime_config,
)
from src.config import AppConfig
from src.models import AISecurityReport, FilterEvaluationResult
from src.notifier import TelegramNotifier

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_secret_box_encrypts_at_rest_and_masks(tmp_path: Path) -> None:
    key_path = tmp_path / ".secret.key"
    box = SecretBox(key_path)
    assert key_path.is_file()
    assert (key_path.stat().st_mode & 0o777) == 0o600

    enc = box.encrypt("super-secret-token-123")
    assert enc.startswith("enc:v1:")
    assert "super-secret-token-123" not in enc
    assert box.decrypt(enc) == "super-secret-token-123"
    assert mask_secret("super-secret-token-123").startswith("su")
    assert "super-secret" not in mask_secret("super-secret-token-123")


def test_runtime_store_settings_auth_and_triggers(tmp_path: Path) -> None:
    db_path = tmp_path / "pfsensemon.db"
    store = RuntimeStore(db_path)

    assert store.has_any_user() is False
    assert store.get_config_version() == 1

    admin = store.create_user(username="admin", password="Password123!", role="admin")
    assert admin["role"] == "admin"
    assert store.has_any_user() is True

    # Cannot delete or demote the last active admin
    with pytest.raises(ValueError, match="last active admin"):
        store.update_user_profile(admin["id"], role="readonly")
    with pytest.raises(ValueError, match="last active admin"):
        store.delete_user(admin["id"])

    next_ver = store.update_settings(
        {"anthropic_api_key": "sk-test-secret-999", "pfsense_double_nat_dmz": True},
        actor="admin",
    )
    assert next_ver == 2
    public = store.get_public_settings()
    assert public["has_anthropic_api_key"] is True
    assert "sk-test-secret-999" not in str(public["anthropic_api_key"])
    assert store.get_raw_settings()["anthropic_api_key"] == "sk-test-secret-999"

    # Manual trigger FIFO claim and completion
    trig = store.enqueue_manual_trigger("admin")
    claimed = store.claim_pending_trigger()
    assert claimed is not None and claimed["id"] == trig["id"]
    assert claimed["status"] == "running"
    store.complete_manual_trigger(trig["id"], status="completed", detail="Done")
    done = store.get_trigger(trig["id"])
    assert done is not None and done["status"] == "completed"


def test_vector_runtime_renderer_substitutes_env_calls_safely(tmp_path: Path) -> None:
    template = REPO_ROOT / "config" / "vector" / "vector.yaml"
    out = tmp_path / "runtime" / "vector.yaml"
    render_vector_runtime_config(
        template,
        out,
        {
            "pfsense_wan_interfaces": "wan,igc0",
            "whitelist_outbound_ports": "53,80,443",
            "endpoint_ingest_token": 'tok"quote',
            "endpoint_allow_unauthenticated": False,
            "fritzbox_ingest_token": "fb_tok_123",
            "fritzbox_allow_unauthenticated": False,
        },
    )
    rendered = out.read_text(encoding="utf-8")
    assert "get_env_var(" not in rendered
    assert 'env_wan = "wan,igc0"' in rendered
    assert 'env_token = "tok\\"quote"' in rendered
    assert 'env_unauth = "false"' in rendered


def test_runtime_configs_and_webui_only_telegram_disabled() -> None:
    raw = {
        "router_source": "pfsense",
        "llm_provider": "ollama",
        "llm_base_url": "http://host.docker.internal:11434/v1",
        "llm_model": "qwen2.5:14b",
        "telegram_enabled": False,
        "telegram_bot_token": "1234567890:AAF-dummy-token",
        "telegram_chat_id": "123456789",
        "fritzbox_host": "192.168.178.1",
        "fritzbox_port": 49443,
        "fritzbox_use_tls": True,
        "fritzbox_user": "pfsensemon",
        "fritzbox_password": "secret",
    }
    app_cfg = AppConfig.from_runtime_settings(raw, loki_url_override="http://loki:3100")
    assert app_cfg.llm_provider == "ollama"
    assert app_cfg.telegram_enabled is False

    notifier = TelegramNotifier(app_cfg)
    assert notifier.is_configured is False
    now = datetime.now(tz=UTC)
    report = AISecurityReport(
        severity="INFO",
        title="Test Report",
        executive_summary="Summary",
    )
    evaluation = FilterEvaluationResult(window_start=now, window_end=now)
    assert notifier.send_ai_report(report, evaluation) is False

    fb_cfg = CollectorConfig.from_runtime_settings(raw, vector_url_override="http://vector:5143/v1/fritzbox")
    assert fb_cfg.fritzbox_host == "192.168.178.1"
    assert fb_cfg.fritzbox_port == 49443


def test_legacy_env_extraction_ignores_placeholders() -> None:
    extracted = extract_legacy_env_from_mapping(
        {
            "LLM_PROVIDER": "anthropic",
            "ANTHROPIC_API_KEY": "your-minimax-or-anthropic-api-key",
            "TELEGRAM_BOT_TOKEN": "1234567890:AAF-replace-with-your-botfather-token",
            "TELEGRAM_CHAT_ID": "123456789",
            "PFSENSE_WAN_INTERFACES": "wan,igc0",
            "LLM_EFFORT": "MEDIUM",
        }
    )
    assert "anthropic_api_key" not in extracted
    assert "telegram_bot_token" not in extracted
    assert extracted["pfsense_wan_interfaces"] == "wan,igc0"
    assert extracted["llm_reasoning_effort"] == "medium"


def test_tls_self_signed_certificate_generation_and_inspection(tmp_path: Path) -> None:
    cert_dir = tmp_path / "certs"
    cert_path, key_path = ensure_tls_certificate(cert_dir, public_host="192.168.1.50")
    assert cert_path.is_file()
    assert key_path.is_file()
    assert (key_path.stat().st_mode & 0o777) == 0o600

    info = inspect_tls_certificate(cert_path)
    assert info["exists"] is True
    assert info["is_self_signed"] is True
    assert "192.168.1.50" in info["sans"]


def test_web_api_bootstrap_wizard_double_nat_rbac_and_hot_reload(tmp_path: Path) -> None:
    db_path = tmp_path / "pfsensemon.db"
    vector_runtime = tmp_path / "runtime" / "vector.yaml"
    cert_dir = tmp_path / "certs"
    static_dir = tmp_path / "static"
    static_dir.mkdir(parents=True, exist_ok=True)
    (static_dir / "index.html").write_text("<html><body>XSenseMon</body></html>", encoding="utf-8")

    app = create_app(
        db_path=db_path,
        loki_url="http://127.0.0.1:19999",
        vector_template_path=REPO_ROOT / "config" / "vector" / "vector.yaml",
        vector_runtime_path=vector_runtime,
        cert_dir=cert_dir,
        static_dir=static_dir,
    )

    with TestClient(app) as client:
        # 1. Bootstrap status before any user
        bs = client.get("/api/bootstrap/status").json()
        assert bs["needs_bootstrap"] is True
        assert bs["setup_completed"] is False

        # Unauthenticated access rejected
        assert client.get("/api/settings").status_code == 401

        # 2. Bootstrap initial admin
        boot_resp = client.post(
            "/api/auth/bootstrap",
            json={
                "username": "admin",
                "password": "AdminPassword123!",
                "email": "admin@example.local",
                "timezone": "Europe/Rome",
                "theme": "dark",
            },
        )
        assert boot_resp.status_code == 200
        assert boot_resp.json()["user"]["role"] == "admin"

        # Duplicate bootstrap rejected
        assert (
            client.post(
                "/api/auth/bootstrap",
                json={"username": "admin2", "password": "Password123!"},
            ).status_code
            == 409
        )

        # 3. Complete wizard in pfSense + Upstream FRITZ!Box DMZ (Double-NAT) mode without Telegram
        wiz_resp = client.post(
            "/api/wizard/complete",
            json={
                "settings": {
                    "router_source": "pfsense",
                    "pfsense_double_nat_dmz": True,
                    "pfsense_dmz_subnet": "192.168.178.0/24",
                    "pfsense_wan_interfaces": "igc0,wan",
                    "llm_provider": "ollama",
                    "llm_base_url": "http://host.docker.internal:11434/v1",
                    "llm_model": "qwen2.5:14b",
                    "llm_reasoning_effort": "medium",
                    "telegram_enabled": False,
                }
            },
        )
        assert wiz_resp.status_code == 200
        wiz_data = wiz_resp.json()
        assert wiz_data["settings"]["llm_reasoning_effort"] == "medium"
        assert wiz_data["vector_reloaded"] is True
        assert wiz_data["settings"]["setup_completed"] is True
        assert wiz_data["settings"]["router_source"] == "pfsense"
        assert wiz_data["settings"]["pfsense_double_nat_dmz"] is True
        assert "igc0:WAN:192.168.178.0/24" in wiz_data["settings"]["pfsense_interface_context"]
        assert wiz_data["settings"]["has_endpoint_ingest_token"] is True
        assert 'env_wan = "igc0,wan"' in vector_runtime.read_text(encoding="utf-8")

        # 4. Cross-origin cookie mutation rejected by CSRF origin check
        csrf_resp = client.put(
            "/api/settings",
            headers={"Origin": "https://evil.example.com"},
            json={"settings": {"analysis_interval_minutes": 5}},
        )
        assert csrf_resp.status_code == 403

        # 5. Settings update bumps config_version and preserves masked secret
        client.put(
            "/api/settings",
            json={"settings": {"anthropic_api_key": "sk-real-secret-value"}},
        )
        upd_resp = client.put(
            "/api/settings",
            json={
                "settings": {
                    "anthropic_api_key": "sk**************ue",
                    "analysis_interval_minutes": 10,
                }
            },
        )
        assert upd_resp.status_code == 200
        assert app.state.store.get_raw_settings()["anthropic_api_key"] == "sk-real-secret-value"

        # 6. Create API key & Readonly user, verify RBAC
        key_resp = client.post("/api/auth/api-keys", json={"name": "ci-test"})
        assert key_resp.status_code == 200
        raw_api_key = key_resp.json()["api_key"]["api_key"]
        assert raw_api_key.startswith("xsm_")

        ro_create = client.post(
            "/api/users",
            json={
                "username": "viewer",
                "password": "ViewerPassword123!",
                "role": "readonly",
            },
        )
        assert ro_create.status_code == 200

        # Logout and log in as readonly
        client.post("/api/auth/logout")
        assert (
            client.post(
                "/api/auth/login",
                json={"username": "viewer", "password": "ViewerPassword123!"},
            ).status_code
            == 200
        )
        assert client.get("/api/settings").status_code == 403
        assert client.get("/api/users").status_code == 403
        assert client.post("/api/dashboard/run-analysis").status_code == 403
        assert client.get("/api/dashboard/overview").status_code == 200

        # API key belonging to admin works even when cookie session is readonly? No: Bearer takes precedence
        me_bearer = client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {raw_api_key}"},
        )
        assert me_bearer.status_code == 200
        assert me_bearer.json()["user"]["username"] == "admin"


def test_pfsense_syslog_discovery_ignores_docker_desktop_nat_and_extracts_header_host(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(loki_reader, "check_loki_ready", lambda _url: True)
    tier_streams = {
        "tier_0_dhcp_identity": [
            {
                "stream": {"app": "pfsense", "security_tier": "tier_0_dhcp_identity"},
                "values": [
                    [
                        "1797331106000000000",
                        json.dumps(
                            {
                                "host": "192.168.65.1",
                                "interface": "igc1.30",
                                "direction": "in",
                                "action": "lease_ack",
                                "src_ip": "172.16.30.15",
                                "hit_count": 1,
                            }
                        ),
                    ],
                    [
                        "1797331107000000000",
                        json.dumps(
                            {
                                "host": "192.168.65.1",
                                "interface": "smoke0",
                                "direction": "in",
                                "action": "lease_ack",
                                "src_ip": "192.0.2.254",
                                "hit_count": 1,
                            }
                        ),
                    ],
                ],
            }
        ],
        "tier_1_outbound_suspicious": [
            {
                "stream": {"app": "pfsense", "security_tier": "tier_1_outbound_suspicious"},
                "values": [
                    [
                        "1797331105000000000",
                        json.dumps(
                            {
                                "host": "192.168.65.1",
                                "interface": "igc1",
                                "direction": "in",
                                "action": "pass",
                                "src_ip": "192.168.10.25",
                                "dst_ip": "198.51.100.88",
                                "raw_log": "<134>Dec 15 11:38:00 192.168.10.1 filterlog[41205]: ...",
                                "hit_count": 1,
                            }
                        ),
                    ]
                ],
            }
        ],
        "tier_2_access_and_auth": [],
        "tier_3_wan_blocked": [
            {
                "stream": {"app": "pfsense", "security_tier": "tier_3_wan_blocked"},
                "values": [
                    [
                        "1797331100000000000",
                        json.dumps(
                            {
                                "host": "192.168.65.1",
                                "interface": "igc0",
                                "direction": "in",
                                "action": "block",
                                "src_ip": "198.51.100.23",
                                "dst_ip": "192.168.178.116",
                                "rule_tracker": "1000000103",
                                "hit_count": 10,
                            }
                        ),
                    ]
                ],
            }
        ],
    }

    def _fake_query(_url: str, query: str, *_args, **_kwargs):
        for tier_name, data in tier_streams.items():
            if tier_name in query:
                return data
        return []

    monkeypatch.setattr(loki_reader, "_query_loki_range", _fake_query)

    res = loki_reader.discover_pfsense_syslog(
        "http://loki:3100",
        lookback_minutes=30,
        configured_interface_context="igc0:WAN:192.168.178.0/24",
    )
    assert res["docker_nat_host_ignored"] == "192.168.65.1"
    assert res["gateway_ips"] == ["192.168.10.1"]
    assert res["wan_ip_candidates"] == ["192.168.178.116"]
    assert res["double_nat_detected"] is True
    assert res["dmz_subnet_guess"] == "192.168.178.0/24"
    by_iface = {item["interface"]: item for item in res["interfaces"]}
    assert "smoke0" not in by_iface
    assert by_iface["igc0"]["already_configured"] is True
    assert by_iface["igc1.30"]["already_configured"] is False
    assert by_iface["igc1.30"]["cidr_confidence"] == "dhcp"
    assert by_iface["igc1"]["cidr_confidence"] == "low"
    assert res["unconfigured_count"] == 2

    # Verify GET /api/discovery/pfsense/interfaces RBAC
    static_dir = tmp_path / "static"
    static_dir.mkdir(parents=True, exist_ok=True)
    (static_dir / "index.html").write_text("<html></html>", encoding="utf-8")
    app = create_app(
        db_path=tmp_path / "pfsensemon.db",
        loki_url="http://loki:3100",
        cert_dir=tmp_path / "certs",
        static_dir=static_dir,
    )
    with TestClient(app) as client:
        client.post(
            "/api/auth/bootstrap",
            json={"username": "admin", "password": "AdminPassword123!"},
        )
        client.put(
            "/api/settings",
            json={"settings": {"pfsense_interface_context": "igc0:WAN:192.168.178.0/24"}},
        )
        adm_res = client.get("/api/discovery/pfsense/interfaces?hours=24")
        assert adm_res.status_code == 200
        assert adm_res.json()["unconfigured_count"] == 2

        client.post(
            "/api/users",
            json={"username": "viewer", "password": "ViewerPassword123!", "role": "readonly"},
        )
        client.post("/api/auth/logout")
        client.post(
            "/api/auth/login",
            json={"username": "viewer", "password": "ViewerPassword123!"},
        )
        assert client.get("/api/discovery/pfsense/interfaces").status_code == 403
