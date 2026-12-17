"""Unit and integration tests for portable AEAD-encrypted backup & restore."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from backend.app import create_app
from fastapi.testclient import TestClient
from runtime_store import (
    BackupAuthError,
    BackupError,
    RuntimeStore,
    create_encrypted_backup,
    inspect_encrypted_backup,
    restore_encrypted_backup,
)

VALID_PASSPHRASE = "xsensemon-strong-passphrase-2026"


def _seed_rich_store(db_path: Path, secret_key_path: Path) -> tuple[RuntimeStore, str]:
    store = RuntimeStore(db_path, secret_key_path=secret_key_path)
    admin = store.create_user(
        username="alice",
        password="AdminPassword123!",
        role="admin",
        email="alice@example.local",
    )
    api_key_obj = store.create_api_key(admin["id"], "cli-token")
    session_token = store.create_session(admin["id"])
    assert store.get_user_by_session(session_token) is not None

    store.update_settings(
        {
            "setup_completed": True,
            "router_source": "pfsense",
            "llm_provider": "openai",
            "llm_api_key": "sk-super-secret-llm-key-9999",
            "telegram_enabled": True,
            "telegram_bot_token": "123456:ABC-DEF-secret-telegram-token",
            "telegram_chat_id": "123456789",
            "smtp_password": "smtp-secret-password-42",
        },
        actor="alice",
    )
    store.replace_suppression_rules(
        "flow",
        [
            {
                "id": "flow-11223344",
                "src_host": "nas-1",
                "dst_ip": "198.51.100.10",
                "ports": ["443"],
                "enabled": True,
                "description": "NAS HTTPS",
            }
        ],
    )
    store.set_state_blob(
        "dhcp_leases",
        {"version": 1, "leases": [{"ip": "192.168.1.50", "hostname": "nas-1"}]},
    )
    store.insert_ai_report(
        severity="WARNING",
        title="Test Finding",
        executive_summary="Summary text",
        key_findings=["Outbound 4444"],
        recommended_actions=["Inspect host"],
        suspicious_ips=["198.51.100.77"],
    )
    sess = store.create_chat_session(admin["id"], title="Incident review")
    store.append_chat_message(sess["id"], admin["id"], role="user", content="Check 198.51.100.77")
    store.record_llm_privacy_audit(
        source="analyzer",
        llm_provider="openai",
        model_used="gpt-4o-mini",
        is_cloud=True,
        privacy_status="anonymized",
        entity_counts={"LAN-IP": 1},
        payload_sha256="deadbeef",
        sanitized_payload='{"ip":"LAN-IP-1"}',
    )
    return store, api_key_obj["api_key"]


def test_encrypted_backup_roundtrip_crypto_and_tamper_checks(tmp_path: Path) -> None:
    store, _ = _seed_rich_store(
        tmp_path / "host_a" / "xsensemon.db",
        tmp_path / "host_a" / ".secret.key",
    )

    with pytest.raises(BackupError, match="at least 12"):
        create_encrypted_backup(store, "short-pass")

    archive_bytes, manifest = create_encrypted_backup(
        store, VALID_PASSPHRASE, mode="full"
    )
    assert archive_bytes[:4] == b"XSB1"
    assert manifest["mode"] == "full"
    assert manifest["counts"]["users"] == 1
    assert manifest["counts"]["suppression_rules"] == 1
    assert manifest["counts"]["ai_reports"] == 1
    assert manifest["counts"]["chat_sessions"] == 1
    assert manifest["counts"]["privacy_audit"] == 1

    # Inspect with valid passphrase
    inspected = inspect_encrypted_backup(archive_bytes, VALID_PASSPHRASE)
    assert inspected["db_sha256"] == manifest["db_sha256"]

    # Wrong passphrase rejected
    with pytest.raises(BackupAuthError, match="Invalid passphrase"):
        inspect_encrypted_backup(archive_bytes, "wrong-passphrase-123456")

    # Tampered AAD header rejected
    tampered_header = bytearray(archive_bytes)
    tampered_header[15] ^= 0x01
    with pytest.raises(BackupError):
        inspect_encrypted_backup(bytes(tampered_header), VALID_PASSPHRASE)

    # Tampered ciphertext rejected
    tampered_ct = bytearray(archive_bytes)
    tampered_ct[-10] ^= 0xFF
    with pytest.raises(BackupAuthError):
        inspect_encrypted_backup(bytes(tampered_ct), VALID_PASSPHRASE)


def test_cross_host_portability_and_config_only_clean_reset(tmp_path: Path) -> None:
    # Host A creates backup with Host A's .secret.key
    store_a, raw_api_key = _seed_rich_store(
        tmp_path / "host_a" / "xsensemon.db",
        tmp_path / "host_a" / ".secret.key",
    )
    full_archive, _ = create_encrypted_backup(store_a, VALID_PASSPHRASE, mode="full")
    cfg_only_archive, cfg_manifest = create_encrypted_backup(
        store_a, VALID_PASSPHRASE, mode="config_only"
    )
    assert cfg_manifest["mode"] == "config_only"
    assert cfg_manifest["counts"]["ai_reports"] == 0
    assert cfg_manifest["counts"]["chat_sessions"] == 0
    assert cfg_manifest["counts"]["privacy_audit"] == 0
    assert cfg_manifest["counts"]["suppression_rules"] == 1

    # Host B has a completely different .secret.key and prior data
    host_b_dir = tmp_path / "host_b"
    store_b = RuntimeStore(
        host_b_dir / "xsensemon.db",
        secret_key_path=host_b_dir / ".secret.key",
    )
    assert (host_a_key := (tmp_path / "host_a" / ".secret.key").read_bytes()) != (
        host_b_dir / ".secret.key"
    ).read_bytes()
    assert host_a_key

    # Pre-populate Host B with higher config_version & stale report
    for _ in range(4):
        store_b.update_settings({"analysis_interval_minutes": 30}, actor="old_admin")
    store_b.insert_ai_report(
        severity="INFO",
        title="Old Host B Report",
        executive_summary="Should be wiped",
        key_findings=[],
        recommended_actions=[],
        suspicious_ips=[],
    )
    prev_cfg_ver = store_b.get_config_version()

    # Restore full archive onto Host B
    res_full = restore_encrypted_backup(
        store_b, full_archive, VALID_PASSPHRASE, actor="alice"
    )
    assert res_full["config_version"] > prev_cfg_ver
    assert (host_b_dir / "pre_restore_backup.db").is_file()

    # Secrets decrypt cleanly under Host B's local .secret.key
    raw_b = store_b.get_raw_settings()
    assert raw_b["llm_api_key"] == "sk-super-secret-llm-key-9999"
    assert raw_b["telegram_bot_token"] == "123456:ABC-DEF-secret-telegram-token"
    assert raw_b["smtp_password"] == "smtp-secret-password-42"
    assert store_b.authenticate_api_key(raw_api_key) is not None
    assert len(store_b.list_suppression_rules("flow")) == 1
    assert store_b.get_state_blob("dhcp_leases")["leases"][0]["hostname"] == "nas-1"
    assert store_b.count_all_reports() == 1
    assert store_b.list_ai_reports()[0]["title"] == "Test Finding"

    # Active sessions were cleared during export/restore
    with sqlite3.connect(host_b_dir / "xsensemon.db") as conn:
        sess_cnt = conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
    assert sess_cnt == 0

    # Restoring config_only backup onto populated Host B wipes reports/chats/privacy_audit cleanly
    restore_encrypted_backup(store_b, cfg_only_archive, VALID_PASSPHRASE, actor="alice")
    assert store_b.count_all_reports() == 0
    assert store_b.get_llm_privacy_audit_summary()["total_calls"] == 0
    assert store_b.get_raw_settings()["llm_api_key"] == "sk-super-secret-llm-key-9999"
    assert len(store_b.list_suppression_rules("flow")) == 1


def test_backup_rejects_archive_without_active_admin(tmp_path: Path) -> None:
    store = RuntimeStore(tmp_path / "xsensemon.db")
    store.create_user(username="viewer", password="Password123!", role="readonly")
    archive_bytes, _ = create_encrypted_backup(store, VALID_PASSPHRASE, mode="full")

    target = RuntimeStore(tmp_path / "target" / "xsensemon.db")
    with pytest.raises(BackupError, match="no active administrator"):
        restore_encrypted_backup(target, archive_bytes, VALID_PASSPHRASE)


def test_web_api_backup_rbac_and_bootstrap_disaster_recovery(tmp_path: Path) -> None:
    # 1. Source instance creates encrypted backup via admin API
    src_dir = tmp_path / "src"
    vec_tpl = src_dir / "vector_tpl.yaml"
    vec_tpl.parent.mkdir(parents=True)
    vec_tpl.write_text((Path(__file__).resolve().parents[1] / "config/vector/vector.yaml").read_text(encoding="utf-8"), encoding="utf-8")

    src_app = create_app(
        db_path=src_dir / "xsensemon.db",
        cert_dir=src_dir / "certs",
        config_dir=src_dir / "config",
        analyzer_state_dir=src_dir / "state",
        static_dir=src_dir / "static_missing",
        vector_template_path=vec_tpl,
        vector_runtime_path=src_dir / "runtime_vector.yaml",
    )
    with TestClient(src_app) as admin_client:
        assert (
            admin_client.post(
                "/api/auth/bootstrap",
                json={"username": "admin", "password": "AdminPassword123!"},
            ).status_code
            == 200
        )
        src_store: RuntimeStore = src_app.state.store
        src_store.create_user(username="viewer", password="ViewerPassword123!", role="readonly")
        src_store.update_settings(
            {
                "setup_completed": True,
                "llm_api_key": "sk-portable-api-key",
                "whitelist_outbound_ports": "53,80,443,8443",
            },
            actor="admin",
        )
        src_store.replace_suppression_rules(
            "flow",
            [{"src_host": "nas-1", "dst_ip": "198.51.100.10", "ports": ["443"], "description": "ok"}],
        )

        viewer_client = TestClient(src_app)
        assert (
            viewer_client.post(
                "/api/auth/login",
                json={"username": "viewer", "password": "ViewerPassword123!"},
            ).status_code
            == 200
        )

        # Readonly forbidden on export/inspect/restore
        assert (
            viewer_client.post(
                "/api/system/backup/encrypted/export",
                json={"passphrase": VALID_PASSPHRASE, "mode": "full"},
            ).status_code
            == 403
        )

        # Admin exports .xsb
        exp = admin_client.post(
            "/api/system/backup/encrypted/export",
            json={"passphrase": VALID_PASSPHRASE, "mode": "full"},
        )
        assert exp.status_code == 200
        assert exp.content[:4] == b"XSB1"
        assert ".xsb" in exp.headers.get("content-disposition", "")
        archive_bytes = exp.content

        # Readonly forbidden on inspect/restore
        assert (
            viewer_client.post(
                "/api/system/backup/encrypted/inspect",
                files={"file": ("backup.xsb", archive_bytes, "application/octet-stream")},
                data={"passphrase": VALID_PASSPHRASE},
            ).status_code
            == 403
        )

    # 2. Fresh host (0 users) restores via Bootstrap DR endpoints
    dst_dir = tmp_path / "dst"
    dst_dir.mkdir()
    dst_vec_out = dst_dir / "runtime_vector.yaml"
    dst_app = create_app(
        db_path=dst_dir / "xsensemon.db",
        cert_dir=dst_dir / "certs",
        config_dir=dst_dir / "config",
        analyzer_state_dir=dst_dir / "state",
        static_dir=dst_dir / "static_missing",
        vector_template_path=vec_tpl,
        vector_runtime_path=dst_vec_out,
    )
    with TestClient(dst_app) as fresh_client:
        assert fresh_client.get("/api/bootstrap/status").json()["needs_bootstrap"] is True

        # Wrong passphrase on bootstrap inspect returns 400
        bad_insp = fresh_client.post(
            "/api/bootstrap/backup/inspect",
            files={"file": ("backup.xsb", archive_bytes, "application/octet-stream")},
            data={"passphrase": "wrong-passphrase-999"},
        )
        assert bad_insp.status_code == 400

        # Valid bootstrap inspect returns manifest without mutating DB
        good_insp = fresh_client.post(
            "/api/bootstrap/backup/inspect",
            files={"file": ("backup.xsb", archive_bytes, "application/octet-stream")},
            data={"passphrase": VALID_PASSPHRASE},
        )
        assert good_insp.status_code == 200
        assert good_insp.json()["manifest"]["counts"]["suppression_rules"] == 1
        assert fresh_client.get("/api/bootstrap/status").json()["needs_bootstrap"] is True

        # Restore via bootstrap endpoint
        rest = fresh_client.post(
            "/api/bootstrap/backup/restore",
            files={"file": ("backup.xsb", archive_bytes, "application/octet-stream")},
            data={"passphrase": VALID_PASSPHRASE},
        )
        assert rest.status_code == 200
        body = rest.json()
        assert body["relogin_required"] is True
        assert body["vector_reloaded"] is True
        assert "8443" in dst_vec_out.read_text(encoding="utf-8")

        # Bootstrap endpoints now locked with 409 Conflict
        assert fresh_client.get("/api/bootstrap/status").json()["needs_bootstrap"] is False
        assert (
            fresh_client.post(
                "/api/bootstrap/backup/inspect",
                files={"file": ("backup.xsb", archive_bytes, "application/octet-stream")},
                data={"passphrase": VALID_PASSPHRASE},
            ).status_code
            == 409
        )
        assert (
            fresh_client.post(
                "/api/bootstrap/backup/restore",
                files={"file": ("backup.xsb", archive_bytes, "application/octet-stream")},
                data={"passphrase": VALID_PASSPHRASE},
            ).status_code
            == 409
        )

        # Login with restored admin credentials works immediately
        login_res = fresh_client.post(
            "/api/auth/login",
            json={"username": "admin", "password": "AdminPassword123!"},
        )
        assert login_res.status_code == 200

        # System inspect & restore also work for authenticated admin and invalidate session cookie
        sys_insp = fresh_client.post(
            "/api/system/backup/encrypted/inspect",
            files={"file": ("backup.xsb", archive_bytes, "application/octet-stream")},
            data={"passphrase": VALID_PASSPHRASE},
        )
        assert sys_insp.status_code == 200

        sys_rest = fresh_client.post(
            "/api/system/backup/encrypted/restore",
            files={"file": ("backup.xsb", archive_bytes, "application/octet-stream")},
            data={"passphrase": VALID_PASSPHRASE},
        )
        assert sys_rest.status_code == 200
        assert fresh_client.get("/api/auth/me").status_code == 401

        # Verify restored secret via destination store
        dst_store: RuntimeStore = dst_app.state.store
        assert dst_store.get_raw_settings()["llm_api_key"] == "sk-portable-api-key"
        assert json.loads(json.dumps(dst_store.list_suppression_rules("flow")))[0]["src_host"] == "nas-1"
