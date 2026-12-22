"""Comprehensive tests for SQLite Single-Writer API, state consolidation, and migration."""

from __future__ import annotations

import inspect
import json
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
import yaml
from backend.app import create_app
from backend.internal_app import create_internal_app
from fastapi.testclient import TestClient
from runtime_store import (
    RuntimeStore,
    RuntimeStoreClient,
    WorkerRuntimeStoreProtocol,
    ensure_internal_api_token,
    load_internal_api_token,
)
from src.config import AppConfig
from src.device_identity import DeviceIdentityStore
from src.filter_engine import DeduplicationCache
from src.known_endpoint_rules import KnownEndpointRule, KnownEndpointRulesStore
from src.known_flows import KnownFlowRule, KnownFlowsStore
from src.known_fritzbox_rules import KnownFritzBoxRule, KnownFritzBoxRulesStore
from src.scheduler import SchedulerState

_COLLECTOR_ROOT = str(Path(__file__).resolve().parents[1] / "fritzbox-collector")
if _COLLECTOR_ROOT not in sys.path:
    sys.path.insert(0, _COLLECTOR_ROOT)

from fritzbox_collector.config import CollectorConfig  # noqa: E402
from fritzbox_collector.state_diff import FritzBoxStateDiffEngine  # noqa: E402


def test_runtime_store_state_blobs_and_suppression_rules_crud(tmp_path: Path) -> None:
    store = RuntimeStore(tmp_path / "xsensemon.db")

    assert store.get_state_blob("dhcp_leases") is None
    store.set_state_blob("dhcp_leases", {"version": 1, "leases": [{"ip": "192.168.1.50"}]})
    assert store.get_state_blob("dhcp_leases") == {
        "version": 1,
        "leases": [{"ip": "192.168.1.50"}],
    }

    store.set_state_blob("scheduler_state", {"last_window_end": "2026-12-17T12:00:00+00:00"})
    assert store.get_state_blob("scheduler_state")["last_window_end"] == "2026-12-17T12:00:00+00:00"

    with pytest.raises(ValueError, match="Invalid state namespace"):
        store.get_state_blob("arbitrary_blob")
    with pytest.raises(ValueError, match="Invalid state namespace"):
        store.set_state_blob("arbitrary_blob", {"x": 1})

    v0 = store.get_rules_version()
    assert v0 == 1
    assert store.list_suppression_rules("flow") == []

    v1 = store.replace_suppression_rules(
        "flow",
        [
            {
                "id": "flow-11112222",
                "src_host": "nas-1",
                "dst_ip": "198.51.100.10",
                "ports": ["443"],
                "enabled": True,
                "description": "NAS backup",
            }
        ],
    )
    assert v1 == v0 + 1
    assert store.get_rules_version() == v1
    flows = store.list_suppression_rules("flow")
    assert len(flows) == 1
    assert flows[0]["id"] == "flow-11112222"

    with pytest.raises(ValueError, match="Invalid rule_type"):
        store.list_suppression_rules("unknown")


def test_legacy_json_migration_is_one_shot_and_non_destructive(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "config"
    legacy_analyzer = tmp_path / "legacy_analyzer"
    legacy_fritzbox = tmp_path / "legacy_fritzbox"
    cfg_dir.mkdir()
    legacy_analyzer.mkdir()
    legacy_fritzbox.mkdir()

    (legacy_analyzer / "dhcp_leases.json").write_text(
        json.dumps(
            {
                "leases": [
                    {
                        "ip": "192.168.1.40",
                        "mac": "00:00:5e:00:53:40",
                        "hostname": "media-box",
                        "source": "dhcp",
                        "updated_at": datetime.now(tz=UTC).isoformat(),
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (legacy_analyzer / "scheduler_state.json").write_text(
        json.dumps({"last_window_end": "2026-12-16T20:00:00+00:00", "graduation_notified": True}),
        encoding="utf-8",
    )
    (legacy_analyzer / "dedup_cache.json").write_text(
        json.dumps({"198.51.100.42": 1700000000.0}),
        encoding="utf-8",
    )
    (legacy_fritzbox / "fritzbox_collector_state.json").write_text(
        json.dumps({"baseline_initialized": True, "wan_status": "Connected"}),
        encoding="utf-8",
    )

    (cfg_dir / "known_flows.json").write_text(
        json.dumps(
            [
                {
                    "id": "flow-aaaa1111",
                    "src_host": "nas-1",
                    "dst_ip": "198.51.100.20",
                    "ports": ["8443"],
                    "description": "Legacy flow",
                }
            ]
        ),
        encoding="utf-8",
    )
    (cfg_dir / "known_endpoint_rules.json").write_text(
        json.dumps(
            {
                "version": 1,
                "rules": [
                    {
                        "id": "ep-bbbb2222",
                        "host": "workstation-1",
                        "category": "network_socket",
                        "process_name": "curl",
                        "description": "Legacy endpoint rule",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    (cfg_dir / "known_fritzbox_rules.json").write_text(
        json.dumps(
            {
                "version": 1,
                "rules": [
                    {
                        "id": "fb-cccc3333",
                        "category": "wan",
                        "sub_type": "wan_reconnect",
                        "time_window_utc": "02:00-04:00",
                        "description": "Legacy FRITZ!Box rule",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    store = RuntimeStore(tmp_path / "xsensemon.db")
    summary = store.migrate_legacy_json_state(
        config_dir=cfg_dir,
        legacy_analyzer_state_dir=legacy_analyzer,
        legacy_fritzbox_state_dir=legacy_fritzbox,
        rename_migrated_rules=True,
    )

    assert set(summary["migrated_blobs"]) == {
        "dhcp_leases",
        "scheduler_state",
        "dedup_cache",
        "fritzbox_collector_state",
    }
    assert summary["migrated_rules"] == {"flow": 1, "endpoint": 1, "fritzbox": 1}

    # Legacy RO state files are untouched
    assert (legacy_analyzer / "dhcp_leases.json").is_file()
    assert (legacy_fritzbox / "fritzbox_collector_state.json").is_file()

    # Legacy config/known_*.json files are non-destructively renamed
    assert not (cfg_dir / "known_flows.json").exists()
    assert (cfg_dir / "known_flows.json.migrated").is_file()
    assert (cfg_dir / "known_endpoint_rules.json.migrated").is_file()
    assert (cfg_dir / "known_fritzbox_rules.json.migrated").is_file()

    # Verify imported contents
    assert store.get_state_blob("dhcp_leases")["leases"][0]["hostname"] == "media-box"
    assert store.get_state_blob("fritzbox_collector_state")["baseline_initialized"] is True
    assert len(store.list_suppression_rules("flow")) == 1
    assert len(store.list_suppression_rules("endpoint")) == 1
    assert len(store.list_suppression_rules("fritzbox")) == 1

    # Even if admin clears all flow rules and re-places a file, one-shot marker prevents re-import
    store.replace_suppression_rules("flow", [])
    (cfg_dir / "known_flows.json").write_text(
        json.dumps([{"src_ip": "192.168.1.10", "dst_ip": "198.51.100.99", "ports": ["9999"]}]),
        encoding="utf-8",
    )
    second = store.migrate_legacy_json_state(
        config_dir=cfg_dir,
        legacy_analyzer_state_dir=legacy_analyzer,
        legacy_fritzbox_state_dir=legacy_fritzbox,
        rename_migrated_rules=True,
    )
    assert second["migrated_blobs"] == []
    assert second["migrated_rules"] == {}
    assert store.list_suppression_rules("flow") == []


def test_internal_api_token_lifecycle_and_fail_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("INTERNAL_API_TOKEN", raising=False)
    token_path = tmp_path / "internal_auth" / "token"

    with pytest.raises(RuntimeError, match="Internal API token unavailable"):
        load_internal_api_token(token_path, env_token="")

    generated = ensure_internal_api_token(token_path, env_token="")
    assert len(generated) >= 32
    assert token_path.is_file()
    assert load_internal_api_token(token_path, env_token="") == generated
    assert ensure_internal_api_token(token_path, env_token="") == generated

    assert ensure_internal_api_token(token_path, env_token="explicit-override-token") == "explicit-override-token"
    assert load_internal_api_token(token_path, env_token="explicit-override-token") == "explicit-override-token"


def test_internal_app_auth_and_remote_runtime_store_client_e2e(tmp_path: Path) -> None:
    store = RuntimeStore(tmp_path / "xsensemon.db")
    store.update_settings({"router_source": "pfsense", "setup_completed": True}, actor="admin")
    token = "unit-test-internal-secret-token-1234567890"
    internal_app = create_internal_app(store=store, internal_token=token)

    with TestClient(internal_app) as http_client:
        # Health is unauthenticated; all /internal/* data routes are fail-closed
        assert http_client.get("/internal/health").status_code == 200
        assert http_client.get("/internal/config-version").status_code == 401
        assert (
            http_client.get(
                "/internal/config-version",
                headers={"Authorization": "Bearer wrong-token"},
            ).status_code
            == 401
        )
        assert http_client.get(
            "/internal/state/not_allowed",
            headers={"Authorization": f"Bearer {token}"},
        ).status_code == 400

        remote = RuntimeStoreClient(
            "http://testserver",
            token=token,
            http_client=http_client,
        )

        # Settings, heartbeat, triggers, reports, privacy audit
        assert remote.get_config_version() >= 2
        raw = remote.get_raw_settings()
        assert raw["setup_completed"] is True

        remote.upsert_service_status(
            service="analyzer",
            status="running",
            applied_config_version=remote.get_config_version(),
            detail="Remote heartbeat ok",
        )
        statuses = {s["service"]: s for s in store.list_service_statuses()}
        assert statuses["analyzer"]["detail"] == "Remote heartbeat ok"

        trig = store.enqueue_manual_trigger("admin")
        claimed = remote.claim_pending_trigger()
        assert claimed is not None and claimed["id"] == trig["id"]
        remote.complete_manual_trigger(trig["id"], status="completed", detail="Done")
        assert store.get_trigger(trig["id"])["status"] == "completed"

        audit_id = remote.record_llm_privacy_audit(
            source="analyzer",
            llm_provider="anthropic",
            model_used="MiniMax-M3",
            is_cloud=True,
            privacy_status="anonymized",
            entity_counts={"LAN-IP": 1},
            payload_sha256="abc123",
            sanitized_payload='{"host":"HOST-1"}',
        )
        rep_id = remote.insert_ai_report(
            severity="WARNING",
            title="Remote test report",
            executive_summary="Summary",
            key_findings=["Finding 1"],
            recommended_actions=["Action 1"],
            suspicious_ips=["198.51.100.42"],
            privacy_audit_id=audit_id,
        )
        assert store.get_ai_report(rep_id)["title"] == "Remote test report"

        # State blobs via adapter classes (zero JSON files created on disk)
        json_dir = tmp_path / "should_stay_empty"
        id_store = DeviceIdentityStore(
            file_path=json_dir / "dhcp_leases.json",
            enable_ptr_fallback=False,
            runtime_store=remote,
        )
        id_store.update_lease("192.168.1.55", "00:00:5e:00:53:55", "nas-1", persist=True)
        id_store_reloaded = DeviceIdentityStore(
            file_path=json_dir / "dhcp_leases.json",
            enable_ptr_fallback=False,
            runtime_store=remote,
        )
        assert id_store_reloaded.get_identity("192.168.1.55", allow_ptr=False).hostname == "nas-1"

        sched = SchedulerState(json_dir / "scheduler_state.json", runtime_store=remote)
        now = datetime.now(tz=UTC)
        sched.save_last_window_end(now)
        assert sched.load_last_window_end() == now

        now_epoch = time.time()
        dedup = DeduplicationCache(ttl_minutes=60, state_path=json_dir / "dedup_cache.json", runtime_store=remote)
        dedup.mark_alerted(["198.51.100.77"], now=now_epoch)
        dedup2 = DeduplicationCache(ttl_minutes=60, state_path=json_dir / "dedup_cache.json", runtime_store=remote)
        assert dedup2.is_suppressed("198.51.100.77", now=now_epoch + 100.0) is True

        # Suppression rules via adapter stores (hot reload on rules_version change)
        flow_store_a = KnownFlowsStore(file_path=json_dir / "known_flows.json", runtime_store=remote)
        flow_store_b = KnownFlowsStore(file_path=json_dir / "known_flows.json", runtime_store=remote)
        flow_store_a.add_rule(
            KnownFlowRule(src_host="nas-1", dst_ip="198.51.100.30", ports=["443"], description="test")
        )
        assert flow_store_b.reload_if_changed() is True
        assert len(flow_store_b.list_rules()) == 1

        ep_store_a = KnownEndpointRulesStore(file_path=json_dir / "known_endpoint_rules.json", runtime_store=remote)
        ep_store_b = KnownEndpointRulesStore(file_path=json_dir / "known_endpoint_rules.json", runtime_store=remote)
        ep_store_a.add_rule(
            KnownEndpointRule(host="macbook", category="network_socket", process_name="ssh", description="ssh")
        )
        assert len(ep_store_b.list_rules()) == 1

        fb_store_a = KnownFritzBoxRulesStore(file_path=json_dir / "known_fritzbox_rules.json", runtime_store=remote)
        fb_store_b = KnownFritzBoxRulesStore(file_path=json_dir / "known_fritzbox_rules.json", runtime_store=remote)
        fb_store_a.add_rule(
            KnownFritzBoxRule(category="wan", sub_type="wan_reconnect", time_window_utc="02:00-04:00")
        )
        assert len(fb_store_b.list_rules()) == 1

        # FRITZ!Box collector state via remote runtime store
        fb_cfg = CollectorConfig(state_file_path=json_dir / "fritzbox_collector_state.json")
        diff_a = FritzBoxStateDiffEngine(fb_cfg, runtime_store=remote)
        diff_a.state["baseline_initialized"] = True
        diff_a.state["wan_status"] = "Connected"
        diff_a.save_state()
        diff_b = FritzBoxStateDiffEngine(fb_cfg, runtime_store=remote)
        assert diff_b.state["baseline_initialized"] is True
        assert diff_b.state["wan_status"] == "Connected"

        assert not json_dir.exists()

        # Verify AppConfig / scheduler resolve_active_mode works with remote dedup
        mode_res = sched.resolve_active_mode(
            configured_mode="auto",
            duration_hours=48,
            now=now + timedelta(minutes=5),
            dedup_state_path=AppConfig().state_file_path,
        )
        assert mode_res.active_mode == "steady"


def test_runtime_store_client_retries_transient_503(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("runtime_store.client.time.sleep", lambda _s: None)
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            return httpx.Response(503, json={"detail": "restarting"})
        return httpx.Response(200, json={"config_version": 7, "rules_version": 3})

    transport = httpx.MockTransport(handler)
    http_client = httpx.Client(base_url="http://web:8081", transport=transport)
    client = RuntimeStoreClient("http://web:8081", token="test-token", http_client=http_client)
    assert client.get_config_version() == 7
    assert attempts == 3


def test_rules_export_and_import_endpoints(tmp_path: Path) -> None:
    db_path = tmp_path / "xsensemon.db"
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    app = create_app(
        db_path=db_path,
        cert_dir=tmp_path / "certs",
        config_dir=cfg_dir,
        analyzer_state_dir=tmp_path / "state",
        static_dir=tmp_path / "static_missing",
    )

    with TestClient(app) as client:
        assert client.post("/api/auth/bootstrap", json={"username": "admin", "password": "Password123!"}).status_code == 200
        store: RuntimeStore = app.state.store
        store.create_user(username="viewer", password="Password123!", role="readonly")

        viewer = TestClient(app)
        assert viewer.post("/api/auth/login", json={"username": "viewer", "password": "Password123!"}).status_code == 200

        # Seed initial rule
        assert (
            client.post(
                "/api/rules/flows",
                json={"src_host": "nas-1", "dst_ip": "198.51.100.10", "ports": ["443"], "description": "Initial"},
            ).status_code
            == 201
        )

        # Readonly can export, cannot import
        exp_resp = viewer.get("/api/rules/export?rule_type=all")
        assert exp_resp.status_code == 200
        assert "attachment;" in exp_resp.headers.get("content-disposition", "")
        exported = exp_resp.json()
        assert len(exported["flows"]) == 1

        assert (
            viewer.post(
                "/api/rules/import",
                json={"mode": "merge", "flows": exported["flows"]},
            ).status_code
            == 403
        )

        # Catch-all rule in import bundle is rejected atomically (400) without mutating DB
        bad_import = client.post(
            "/api/rules/import",
            json={
                "mode": "replace",
                "flows": [
                    {"src_ip": "*", "dst_ip": "*", "ports": [], "description": "catchall"},
                ],
            },
        )
        assert bad_import.status_code == 400
        assert len(store.list_suppression_rules("flow")) == 1

        # Merge adds new rules while preserving initial rule
        merge_resp = client.post(
            "/api/rules/import",
            json={
                "mode": "merge",
                "flows": [
                    {"src_host": "workstation-1", "dst_ip": "203.0.113.5", "ports": ["8443"], "description": "Merged flow"},
                ],
                "endpoint_rules": [
                    {"host": "workstation-1", "category": "network_socket", "process_name": "curl", "description": "Curl"},
                ],
            },
        )
        assert merge_resp.status_code == 200
        assert merge_resp.json()["imported"] == {"flows": 1, "endpoint_rules": 1, "fritzbox_rules": 0}
        assert len(store.list_suppression_rules("flow")) == 2
        assert len(store.list_suppression_rules("endpoint")) == 1

        # Replace overwrites the included category
        replace_resp = client.post(
            "/api/rules/import",
            json={
                "mode": "replace",
                "rule_type": "flow",
                "rules": [
                    {"src_host": "iot-cam", "dst_ip": "198.51.100.77", "ports": ["8883"], "description": "Replaced only"},
                ],
            },
        )
        assert replace_resp.status_code == 200
        flows_after = store.list_suppression_rules("flow")
        assert len(flows_after) == 1
        assert flows_after[0]["src_host"] == "iot-cam"
        assert any(ev["action"] == "rules.import_json" for ev in store.list_audit_log(limit=10))


def test_docker_compose_single_writer_security_invariants() -> None:
    compose_path = Path(__file__).resolve().parents[1] / "docker-compose.yml"
    text = compose_path.read_text(encoding="utf-8")

    # Internal port 8081 must never be published on host
    assert "8081:8081" not in text
    assert ":8081\"" not in text
    assert "WEB_INTERNAL_PORT=8081" in text

    # Split per-service blocks simply by top-level service headers
    assert text.count("app_data:/app/data") == 1
    assert "RUNTIME_API_URL=http://web:8081" in text

    # Vector and Loki must never receive internal_auth
    loki_section = text.split("  web:", 1)[0]
    vector_section = text.split("  vector:", 1)[1].split("  analyzer:", 1)[0]
    analyzer_section = text.split("  analyzer:", 1)[1].split("  fritzbox-collector:", 1)[0]
    fritz_section = text.split("  fritzbox-collector:", 1)[1].split("\nvolumes:\n", 1)[0]

    assert "internal_auth" not in loki_section
    assert "internal_auth" not in vector_section
    assert "internal_auth:/app/internal_auth:ro" in analyzer_section
    assert "internal_auth:/app/internal_auth:ro" in fritz_section
    assert "RUNTIME_DB_PATH" not in analyzer_section
    assert "RUNTIME_DB_PATH" not in fritz_section


def test_worker_runtime_store_protocol_parity(tmp_path: Path) -> None:
    store = RuntimeStore(tmp_path / "xsensemon.db")
    client = RuntimeStoreClient("http://web:8081", token="test-internal-token")
    try:
        assert isinstance(store, WorkerRuntimeStoreProtocol)
        assert isinstance(client, WorkerRuntimeStoreProtocol)

        protocol_methods = [
            name
            for name in WorkerRuntimeStoreProtocol.__dict__
            if not name.startswith("_")
            and callable(getattr(WorkerRuntimeStoreProtocol, name))
        ]
        assert len(protocol_methods) == 12

        for name in protocol_methods:
            proto_sig = inspect.signature(getattr(WorkerRuntimeStoreProtocol, name))
            store_sig = inspect.signature(getattr(RuntimeStore, name))
            client_sig = inspect.signature(getattr(RuntimeStoreClient, name))

            for sig_name, other_sig in (("RuntimeStore", store_sig), ("RuntimeStoreClient", client_sig)):
                proto_params = list(proto_sig.parameters.values())[1:]
                other_params = list(other_sig.parameters.values())[1:]
                assert [p.name for p in other_params] == [p.name for p in proto_params], (
                    f"{sig_name}.{name} parameter names drifted"
                )
                assert [p.kind for p in other_params] == [p.kind for p in proto_params], (
                    f"{sig_name}.{name} parameter kinds drifted"
                )
                assert [p.default for p in other_params] == [p.default for p in proto_params], (
                    f"{sig_name}.{name} parameter defaults drifted"
                )
    finally:
        client.close()


def test_docker_compose_standalone_and_dev_split_invariants() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    standalone = (repo_root / "docker-compose.yml").read_text(encoding="utf-8")
    dev_override = (repo_root / "docker-compose.dev.yml").read_text(encoding="utf-8")
    loki_dockerfile = (repo_root / "config" / "loki" / "Dockerfile").read_text(encoding="utf-8")
    web_dockerfile = (repo_root / "web" / "Dockerfile").read_text(encoding="utf-8")

    # Standalone compose invariants
    assert "name: xsensemon" in standalone
    assert "\n    build:" not in standalone
    assert "\n    env_file:" not in standalone
    assert "      - ./" not in standalone
    for svc in ("loki", "web", "analyzer", "fritzbox-collector"):
        assert f"image: ghcr.io/alexraio/xsensemon-{svc}:${{XSENSEMON_VERSION:-latest}}" in standalone
    assert '"${LOKI_BIND:-127.0.0.1}:${LOKI_HTTP_PORT:-3100}:3100"' in standalone
    assert "analyzer_state" not in standalone
    assert "fritzbox_state" not in standalone
    assert "LEGACY_ANALYZER_STATE_DIR" not in standalone
    assert "LEGACY_FRITZBOX_STATE_DIR" not in standalone

    # Dev override invariants
    for svc in ("loki", "web", "analyzer", "fritzbox-collector"):
        assert f"\n  {svc}:\n" in dev_override
    assert dev_override.count("\n    build:") == 4
    assert dev_override.count("\n    env_file:") == 3
    for mount in (
        "./config:/app/config",
        "./analyzer/src:/app/src:ro",
        "./shared/runtime_store:/app/shared/runtime_store:ro",
        "./scripts:/app/scripts:ro",
    ):
        assert mount in dev_override

    # Dockerfile invariants
    assert "FROM grafana/loki:3.6.24" in loki_dockerfile
    assert "COPY --from=healthcheck-builder /healthcheck /usr/local/bin/healthcheck" in loki_dockerfile
    assert "COPY loki-config.yaml /etc/loki/local-config.yaml" in loki_dockerfile
    assert "FROM --platform=$BUILDPLATFORM node:22-alpine AS frontend-builder" in web_dockerfile
    assert '"/usr/local/bin/healthcheck"' in standalone
    assert "wget" not in standalone


def test_release_workflow_invariants() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    ci_doc = yaml.safe_load((repo_root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    rel_doc = yaml.safe_load((repo_root / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8"))

    # PyYAML parses unquoted `on:` as boolean True.
    ci_on = ci_doc.get("on") if "on" in ci_doc else ci_doc.get(True)
    assert isinstance(ci_on, dict) and "workflow_call" in ci_on

    rel_on = rel_doc.get("on") if "on" in rel_doc else rel_doc.get(True)
    assert rel_on["push"]["tags"] == ["v*.*.*"]

    jobs = rel_doc["jobs"]
    assert jobs["ci"]["uses"] == "./.github/workflows/ci.yml"

    images_job = jobs["images"]
    assert images_job["needs"] == ["ci"]
    matrix_entries = {e["name"]: e for e in images_job["strategy"]["matrix"]["include"]}
    assert set(matrix_entries) == {"web", "analyzer", "fritzbox-collector", "loki"}
    assert matrix_entries["loki"] == {
        "name": "loki",
        "context": "config/loki",
        "dockerfile": "config/loki/Dockerfile",
    }

    steps = images_job["steps"]
    meta_step = next(s for s in steps if s.get("uses", "").startswith("docker/metadata-action@"))
    tags_block = meta_step["with"]["tags"]
    assert "type=semver,pattern={{version}}" in tags_block
    assert "type=semver,pattern={{major}}.{{minor}}" in tags_block
    assert "type=raw,value=latest" in tags_block
    assert "pattern={{major}}\n" not in tags_block
    assert not tags_block.strip().endswith("pattern={{major}}")

    trivy_step = next(s for s in steps if s.get("uses", "").startswith("aquasecurity/trivy-action@"))
    assert trivy_step["with"]["severity"] == "CRITICAL"
    assert str(trivy_step["with"]["exit-code"]) == "1"
    assert trivy_step["with"]["ignore-unfixed"] is True

    push_step = next(
        s for s in steps if s.get("uses", "").startswith("docker/build-push-action@") and s.get("with", {}).get("push")
    )
    assert push_step["with"]["platforms"] == "linux/amd64,linux/arm64"
    assert push_step["with"]["sbom"] is True
    assert push_step["with"]["provenance"] == "mode=max"

    release_step = next(s for s in jobs["release"]["steps"] if s.get("uses", "").startswith("softprops/action-gh-release@"))
    attached = {line.strip() for line in release_step["with"]["files"].splitlines() if line.strip()}
    assert attached == {
        "release-assets/docker-compose.yml",
        "release-assets/dashboard-pfsense.json",
        "release-assets/xsensemon-agent-darwin-arm64",
        "release-assets/xsensemon-agent-darwin-amd64",
        "release-assets/xsensemon-agent-linux-amd64",
        "release-assets/xsensemon-agent-linux-arm64",
        "release-assets/xsensemon-agent-windows-amd64.exe",
        "release-assets/SHA256SUMS",
    }
