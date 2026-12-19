"""Unit and API integration tests for XSenseMon Web UI Milestone 2."""

from __future__ import annotations

import json
import sqlite3
from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from backend import loki_reader
from backend.app import create_app
from fastapi.testclient import TestClient
from runtime_store import RuntimeStore
from src.main import _build_report_suggested_rules
from src.models import (
    EndpointAnomalySummary,
    FilterEvaluationResult,
    FritzBoxAnomalySummary,
    OutboundAnomalySummary,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def _setup_app_with_admin_and_readonly(
    tmp_path: Path,
    stack: ExitStack,
) -> tuple[TestClient, TestClient, RuntimeStore, Path, Path]:
    db_path = tmp_path / "xsensemon.db"
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    state_dir = tmp_path / "analyzer_state"
    state_dir.mkdir(parents=True, exist_ok=True)
    vec_tpl = REPO_ROOT / "config" / "vector" / "vector.yaml"
    vec_out = tmp_path / "runtime" / "vector.yaml"

    app = create_app(
        db_path=db_path,
        loki_url="http://127.0.0.1:3100",
        vector_template_path=vec_tpl,
        vector_runtime_path=vec_out,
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

    readonly_create = admin_client.post(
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
    assert readonly_create.status_code in {200, 201}

    viewer_client = stack.enter_context(TestClient(app))
    login_res = viewer_client.post(
        "/api/auth/login",
        json={"username": "viewer", "password": "ViewerPassword123!"},
    )
    assert login_res.status_code == 200

    return admin_client, viewer_client, app.state.store, cfg_dir, state_dir


def test_sqlite_migration_adds_suggested_rules_column(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE ai_reports (
            id TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            window_start TEXT DEFAULT NULL,
            window_end TEXT DEFAULT NULL,
            router_source TEXT NOT NULL DEFAULT 'pfsense',
            severity TEXT NOT NULL,
            title TEXT NOT NULL,
            executive_summary TEXT NOT NULL,
            key_findings_json TEXT NOT NULL DEFAULT '[]',
            recommended_actions_json TEXT NOT NULL DEFAULT '[]',
            suspicious_ips_json TEXT NOT NULL DEFAULT '[]',
            trigger_reasons_json TEXT NOT NULL DEFAULT '[]',
            llm_provider TEXT NOT NULL DEFAULT '',
            model_used TEXT NOT NULL DEFAULT '',
            input_tokens INTEGER NOT NULL DEFAULT 0,
            output_tokens INTEGER NOT NULL DEFAULT 0,
            is_read INTEGER NOT NULL DEFAULT 0
        );
        INSERT INTO ai_reports (id, created_at, severity, title, executive_summary)
        VALUES ('old-1', '2026-12-01T00:00:00+00:00', 'INFO', 'Legacy Report', 'Summary');
        """
    )
    conn.close()

    store = RuntimeStore(db_path)
    legacy = store.get_ai_report("old-1")
    assert legacy is not None
    assert legacy["suggested_rules"] == []

    new_id = store.insert_ai_report(
        severity="WARNING",
        title="New Report",
        executive_summary="Detected flow",
        key_findings=[],
        recommended_actions=[],
        suspicious_ips=["198.51.100.10"],
        suggested_rules=[{"rule_type": "flow", "rule_id": "flow-deadbeef", "summary": "nas>198.51.100.10:8080"}],
    )
    loaded = store.get_ai_report(new_id)
    assert loaded is not None
    assert len(loaded["suggested_rules"]) == 1
    assert loaded["suggested_rules"][0]["rule_id"] == "flow-deadbeef"


def test_build_report_suggested_rules_covers_all_three_sources() -> None:
    now = datetime.now(tz=UTC)
    evaluation = FilterEvaluationResult(
        window_start=now - timedelta(minutes=15),
        window_end=now,
        tier1_anomalies=[
            OutboundAnomalySummary(
                src_ip="192.168.1.50",
                src_host="workstation-1",
                src_mac="00:00:5e:00:53:10",
                dst_ip="198.51.100.42",
                dst_port="8443",
                proto="tcp",
                action="block",
                sub_type="outbound_blocked",
                total_hits=12,
            )
        ],
        endpoint_anomalies=[
            EndpointAnomalySummary(
                host="laptop-dev",
                host_os="darwin",
                category="persistence",
                sub_type="launchd_plist_created",
                process_name="launchd",
                persistence_path="/Library/LaunchDaemons/com.example.plist",
                user="root",
                total_hits=2,
            )
        ],
        fritzbox_anomalies=[
            FritzBoxAnomalySummary(
                category="exposure",
                sub_type="upnp_port_mapping",
                src_host="nas-home",
                src_mac="00:00:5e:00:53:20",
                dst_ip="203.0.113.5",
                port=32400,
                proto="tcp",
                total_hits=3,
            )
        ],
        should_invoke_ai=True,
    )

    suggestions = _build_report_suggested_rules(evaluation)
    by_type = {s["rule_type"]: s for s in suggestions}
    assert set(by_type.keys()) == {"flow", "endpoint", "fritzbox"}
    assert by_type["flow"]["rule_id"].startswith("flow-")
    assert by_type["endpoint"]["rule_id"].startswith("eprule-")
    assert by_type["fritzbox"]["rule_id"].startswith("fbrule-")


def test_rules_crud_rbac_and_whitelists(tmp_path: Path) -> None:
    with ExitStack() as stack:
        admin, viewer, store, cfg_dir, _ = _setup_app_with_admin_and_readonly(tmp_path / "run", stack)
        _run_rules_crud_assertions(admin, viewer, store, cfg_dir)


def _run_rules_crud_assertions(
    admin: TestClient, viewer: TestClient, store: RuntimeStore, cfg_dir: Path
) -> None:

    # Seed inline whitelist_flows
    assert (
        admin.put(
            "/api/rules/whitelists",
            json={
                "whitelist_internal_ips": "192.168.1.99",
                "whitelist_external_ips": "198.51.100.1",
                "whitelist_outbound_ports": "53,80,443,8443",
                "whitelist_flows": "nas>198.51.100.2:443/tcp",
            },
        ).status_code
        == 200
    )

    # Catch-all rules rejected
    assert (
        admin.post(
            "/api/rules/flows",
            json={"src_ip": "*", "dst_ip": "*", "ports": [], "description": "bad"},
        ).status_code
        == 400
    )
    assert (
        admin.post(
            "/api/rules/endpoint",
            json={"host": "*", "category": "*", "description": "bad"},
        ).status_code
        == 400
    )
    assert (
        admin.post(
            "/api/rules/fritzbox",
            json={"category": "*", "sub_type": "*", "description": "bad"},
        ).status_code
        == 400
    )

    # Readonly cannot mutate
    assert (
        viewer.post(
            "/api/rules/flows",
            json={"src_host": "nas", "dst_ip": "198.51.100.10", "ports": ["8080"], "description": "ok"},
        ).status_code
        == 403
    )
    assert viewer.put("/api/rules/whitelists", json={"whitelist_internal_ips": "10.0.0.1"}).status_code == 403

    # Create, toggle, delete across all 3 rule types
    flow_res = admin.post(
        "/api/rules/flows",
        json={
            "src_host": "apple-tv",
            "dst_ip": "198.51.100.25",
            "ports": ["8443"],
            "proto": "tcp",
            "description": "Apple TV telemetry",
        },
    )
    assert flow_res.status_code == 201
    flow_id = flow_res.json()["rule"]["id"]

    ep_res = admin.post(
        "/api/rules/endpoint",
        json={
            "host": "macbook-pro",
            "category": "persistence",
            "persistence_path": "/Library/LaunchDaemons/com.vendor.helper.plist",
            "description": "Authorized daemon",
        },
    )
    assert ep_res.status_code == 201
    ep_id = ep_res.json()["rule"]["id"]

    fb_res = admin.post(
        "/api/rules/fritzbox",
        json={
            "category": "wan",
            "sub_type": "wan_reconnect",
            "time_window_utc": "02:00-04:00",
            "description": "Nightly Zwangstrennung",
        },
    )
    assert fb_res.status_code == 201
    fb_id = fb_res.json()["rule"]["id"]

    # List & inspect
    listing = viewer.get("/api/rules")
    assert listing.status_code == 200
    body = listing.json()
    assert body["counts"] == {"flows": 2, "endpoint_rules": 1, "fritzbox_rules": 1}
    inline_items = [f for f in body["flows"] if f["source"] == "inline"]
    assert len(inline_items) == 1
    assert inline_items[0]["editable"] is False

    # Toggle disabled then delete
    assert admin.patch(f"/api/rules/flows/{flow_id}", json={"enabled": False}).json()["rule"]["enabled"] is False
    assert admin.patch(f"/api/rules/endpoint/{ep_id}", json={"enabled": False}).json()["rule"]["enabled"] is False
    assert admin.patch(f"/api/rules/fritzbox/{fb_id}", json={"enabled": False}).json()["rule"]["enabled"] is False

    assert admin.delete(f"/api/rules/flows/{flow_id}").status_code == 200
    assert admin.delete(f"/api/rules/endpoint/{ep_id}").status_code == 200
    assert admin.delete(f"/api/rules/fritzbox/{fb_id}").status_code == 200

    assert not (cfg_dir / "known_flows.json").exists()
    assert store.get_rules_version() > 1
    assert store.list_audit_log(limit=20)


def test_report_suppress_rule_and_already_suppressed_flag(tmp_path: Path) -> None:
    with ExitStack() as stack:
        admin, viewer, store, cfg_dir, _ = _setup_app_with_admin_and_readonly(tmp_path, stack)
        _run_report_suppress_assertions(admin, viewer, store, cfg_dir)


def _run_report_suppress_assertions(
    admin: TestClient, viewer: TestClient, store: RuntimeStore, cfg_dir: Path
) -> None:
    evaluation = FilterEvaluationResult(
        window_start=datetime.now(tz=UTC) - timedelta(minutes=15),
        window_end=datetime.now(tz=UTC),
        tier1_anomalies=[
            OutboundAnomalySummary(
                src_ip="192.168.1.40",
                src_host="media-box",
                dst_ip="203.0.113.77",
                dst_port="8883",
                proto="tcp",
                action="block",
                sub_type="outbound_blocked",
                total_hits=5,
            )
        ],
        should_invoke_ai=True,
    )
    suggested = _build_report_suggested_rules(evaluation)
    rep_id = store.insert_ai_report(
        severity="INFO",
        title="Benign MQTT outbound",
        executive_summary="Blocked MQTT test",
        key_findings=["media-box tried 203.0.113.77:8883"],
        recommended_actions=["Suppress if expected"],
        suspicious_ips=["203.0.113.77"],
        suggested_rules=suggested,
    )

    rep_before = viewer.get(f"/api/reports/{rep_id}").json()["report"]
    assert len(rep_before["suggested_rules"]) == 1
    assert rep_before["suggested_rules"][0]["already_suppressed"] is False

    # Readonly cannot suppress
    sug = rep_before["suggested_rules"][0]
    assert (
        viewer.post(
            f"/api/reports/{rep_id}/suppress",
            json={"rule_type": sug["rule_type"], "rule": sug["rule"]},
        ).status_code
        == 403
    )

    # Admin suppresses 1-click
    sup_res = admin.post(
        f"/api/reports/{rep_id}/suppress",
        json={"rule_type": sug["rule_type"], "rule": sug["rule"]},
    )
    assert sup_res.status_code == 200
    saved_id = sup_res.json()["rule"]["id"]
    assert saved_id == sug["rule_id"]

    rep_after = admin.get(f"/api/reports/{rep_id}").json()["report"]
    assert rep_after["suggested_rules"][0]["already_suppressed"] is True

    # Disabling the rule flips already_suppressed back to False
    assert admin.patch(f"/api/rules/flows/{saved_id}", json={"enabled": False}).status_code == 200
    rep_disabled = admin.get("/api/reports").json()["reports"][0]
    assert rep_disabled["suggested_rules"][0]["already_suppressed"] is False
    assert len(store.list_suppression_rules("flow")) == 1
    assert not (cfg_dir / "known_flows.json").exists()


def test_network_devices_agents_enrollment_and_explorer(
    tmp_path: Path, monkeypatch: Any
) -> None:
    with ExitStack() as stack:
        admin, viewer, store, _, state_dir = _setup_app_with_admin_and_readonly(tmp_path, stack)
        _run_network_assertions(admin, viewer, store, state_dir, monkeypatch)


def _run_network_assertions(
    admin: TestClient,
    viewer: TestClient,
    store: RuntimeStore,
    state_dir: Path,
    monkeypatch: Any,
) -> None:

    # Seed persisted dhcp_leases.json
    (state_dir / "dhcp_leases.json").write_text(
        json.dumps(
            {
                "leases": [
                    {
                        "ip": "192.168.1.50",
                        "mac": "00:00:5e:00:53:11",
                        "hostname": "printer-office",
                        "interface": "igc1",
                        "source": "dhcp",
                        "updated_at": datetime.now(tz=UTC).isoformat(),
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    now = datetime.now(tz=UTC)
    ns_recent = str(int((now - timedelta(minutes=2)).timestamp() * 1e9))
    ns_stale = str(int((now - timedelta(hours=4)).timestamp() * 1e9))
    ns_old = str(int((now - timedelta(hours=48)).timestamp() * 1e9))

    def fake_ready(_url: str) -> bool:
        return True

    def fake_query(_url: str, query: str, *_args: Any, **_kwargs: Any) -> list[dict[str, Any]]:
        if "tier_0_dhcp_identity" in query:
            return [
                {
                    "stream": {"app": "pfsense", "security_tier": "tier_0_dhcp_identity"},
                    "values": [
                        [
                            ns_recent,
                            json.dumps(
                                {
                                    "app": "pfsense",
                                    "security_tier": "tier_0_dhcp_identity",
                                    "sub_type": "dhcp_lease",
                                    "src_ip": "192.168.1.60",
                                    "client_hostname": "workstation-1",
                                    "client_mac": "00:00:5e:00:53:22",
                                    "interface": "igc1",
                                }
                            ),
                        ]
                    ],
                }
            ]
        if 'app="endpoint_audit"' in query:
            return [
                {
                    "stream": {"app": "endpoint_audit", "host": "workstation-1", "category": "heartbeat"},
                    "values": [
                        [
                            ns_recent,
                            json.dumps(
                                {
                                    "app": "endpoint_audit",
                                    "host": "workstation-1",
                                    "host_os": "darwin",
                                    "host_ips": ["192.168.1.60"],
                                    "host_macs": ["00:00:5e:00:53:22"],
                                    "category": "heartbeat",
                                    "sub_type": "agent_heartbeat",
                                    "privacy_profile": "balanced",
                                    "hit_count": 1,
                                }
                            ),
                        ],
                        [
                            ns_stale,
                            json.dumps(
                                {
                                    "app": "endpoint_audit",
                                    "host": "server-linux",
                                    "host_os": "linux",
                                    "host_ips": ["192.168.1.70"],
                                    "category": "auth",
                                    "sub_type": "ssh_failed",
                                    "privacy_profile": "minimal",
                                    "user": "ops",
                                    "hit_count": 3,
                                }
                            ),
                        ],
                        [
                            ns_old,
                            json.dumps(
                                {
                                    "app": "endpoint_audit",
                                    "host": "qnap-nas",
                                    "host_os": "qnap",
                                    "host_ips": ["192.168.1.80"],
                                    "category": "system",
                                    "sub_type": "boot",
                                    "hit_count": 1,
                                }
                            ),
                        ],
                    ],
                }
            ]
        if 'app="fritzbox"' in query:
            return [
                {
                    "stream": {"app": "fritzbox"},
                    "values": [
                        [
                            ns_recent,
                            json.dumps(
                                {
                                    "app": "fritzbox",
                                    "category": "device",
                                    "sub_type": "guest_device",
                                    "src_ip": "192.168.179.20",
                                    "src_host": "guest-phone",
                                    "src_mac": "00:00:5e:00:53:33",
                                    "is_guest": True,
                                }
                            ),
                        ]
                    ],
                }
            ]
        # Event explorer query
        return [
            {
                "stream": {"app": "pfsense", "security_tier": "tier_1_outbound_suspicious"},
                "values": [
                    [
                        ns_recent,
                        json.dumps(
                            {
                                "app": "pfsense",
                                "security_tier": "tier_1_outbound_suspicious",
                                "sub_type": "outbound_blocked",
                                "src_ip": "192.168.1.60",
                                "dst_ip": "203.0.113.99",
                                "dst_port": "4444",
                                "proto": "tcp",
                                "raw_log": "filterlog: block out on igc0",
                            }
                        ),
                    ]
                ],
            },
            {
                "stream": {"app": "pfsense", "security_tier": "ai_report"},
                "values": [
                    [
                        ns_recent,
                        json.dumps({"event_type": "ai_security_report", "title": "Should be excluded"}),
                    ]
                ],
            },
        ]

    monkeypatch.setattr(loki_reader, "check_loki_ready", fake_ready)
    monkeypatch.setattr(loki_reader, "_query_loki_range", fake_query)
    monkeypatch.setattr(
        loki_reader.socket,
        "gethostbyaddr",
        lambda _ip: (_ for _ in ()).throw(OSError("no PTR in test")),
    )
    loki_reader.clear_ptr_cache()

    # Devices
    dev_res = viewer.get("/api/network/devices")
    assert dev_res.status_code == 200
    devices = {d["ip"]: d for d in dev_res.json()["devices"]}
    assert "192.168.1.50" in devices
    assert devices["192.168.1.60"]["has_agent"] is True
    assert devices["192.168.1.60"]["agent_status"] == "online"
    assert devices["192.168.179.20"]["interface"] == "guest"

    # Agents
    ag_res = viewer.get("/api/network/agents")
    assert ag_res.status_code == 200
    assert ag_res.json()["summary"] == {"total": 3, "online": 1, "stale": 1, "offline": 1}

    # Enrollment + RBAC
    store.update_settings({"endpoint_ingest_token": "tok_secret_value_abc123456"}, actor="test")
    enroll_res = viewer.get("/api/network/enrollment").json()
    assert enroll_res["token_configured"] is True
    assert "tok_secret_value_abc123456" not in json.dumps(enroll_res)
    assert viewer.post("/api/network/enrollment/reveal").status_code == 403
    assert viewer.post("/api/network/enrollment/rotate").status_code == 403

    reveal = admin.post("/api/network/enrollment/reveal")
    assert reveal.status_code == 200
    assert reveal.json()["token"] == "tok_secret_value_abc123456"

    rotate = admin.post("/api/network/enrollment/rotate")
    assert rotate.status_code == 200
    assert rotate.json()["vector_reloaded"] is True
    assert rotate.json()["token"] != "tok_secret_value_abc123456"

    # Event explorer excludes ai_report & filters search safely
    ev_res = viewer.get(
        "/api/network/events",
        params={"source": "pfsense", "tier": 'ignored"injection}', "search": "203.0.113.99"},
    )
    assert ev_res.status_code == 200
    events = ev_res.json()["events"]
    assert len(events) == 1
    assert events[0]["dst_ip"] == "203.0.113.99"


def test_devices_ptr_fallback_vendor_and_interface_context(
    tmp_path: Path, monkeypatch: Any
) -> None:
    loki_reader.clear_ptr_cache()
    with ExitStack() as stack:
        _admin, viewer, store, _, _ = _setup_app_with_admin_and_readonly(tmp_path, stack)
        store.update_settings(
            {
                "enable_ptr_fallback": True,
                "pfsense_interface_context": "igc1:LAN:192.168.1.0/24,igc1.30:IoT:172.16.0.0/24",
            },
            actor="test",
        )

        ns_now = str(int(datetime.now(tz=UTC).timestamp() * 1e9))

        def fake_query(_url: str, query: str, *_args: Any, **_kwargs: Any) -> list[dict[str, Any]]:
            if "tier_0_dhcp_identity" in query:
                return [
                    {
                        "stream": {"app": "pfsense", "security_tier": "tier_0_dhcp_identity"},
                        "values": [
                            [
                                ns_now,
                                json.dumps(
                                    {
                                        "app": "pfsense",
                                        "security_tier": "tier_0_dhcp_identity",
                                        "sub_type": "dhcp_lease",
                                        "src_ip": "192.168.1.50",
                                        "client_hostname": "",
                                        "client_mac": "bc:24:11:00:00:01",
                                        "interface": "dhcp",
                                    }
                                ),
                            ],
                            [
                                ns_now,
                                json.dumps(
                                    {
                                        "app": "pfsense",
                                        "security_tier": "tier_0_dhcp_identity",
                                        "sub_type": "dhcp_lease",
                                        "src_ip": "172.16.0.12",
                                        "client_hostname": "",
                                        "client_mac": "d8:1f:12:00:00:02",
                                        "interface": "dhcp",
                                    }
                                ),
                            ],
                        ],
                    }
                ]
            return []

        ptr_calls: list[str] = []

        def fake_gethostbyaddr(ip: str) -> tuple[str, list[str], list[str]]:
            ptr_calls.append(ip)
            if ip == "192.168.1.50":
                return ("internal-host-1.home.arpa", [], [ip])
            raise OSError("NXDOMAIN")

        monkeypatch.setattr(loki_reader, "check_loki_ready", lambda _u: True)
        monkeypatch.setattr(loki_reader, "_query_loki_range", fake_query)
        monkeypatch.setattr(loki_reader.socket, "gethostbyaddr", fake_gethostbyaddr)

        res1 = viewer.get("/api/network/devices")
        assert res1.status_code == 200
        devs = {d["ip"]: d for d in res1.json()["devices"]}

        assert devs["192.168.1.50"]["hostname"] == "internal-host-1"
        assert devs["192.168.1.50"]["vendor"] == "Proxmox VE"
        assert devs["192.168.1.50"]["interface"] == "LAN (igc1)"

        assert devs["172.16.0.12"]["hostname"] == ""
        assert devs["172.16.0.12"]["vendor"] == "Tuya / Smart Home"
        assert devs["172.16.0.12"]["interface"] == "IoT (igc1.30)"

        first_call_count = len(ptr_calls)
        assert first_call_count == 2

        # Second call hits TTL cache with 0 additional PTR lookups
        res2 = viewer.get("/api/network/devices")
        assert res2.status_code == 200
        assert len(ptr_calls) == first_call_count


def test_event_explorer_formats_dhcp_and_auth_without_unknown(
    tmp_path: Path, monkeypatch: Any
) -> None:
    with ExitStack() as stack:
        _admin, viewer, _store, _, state_dir = _setup_app_with_admin_and_readonly(tmp_path, stack)
        (state_dir / "dhcp_leases.json").write_text(
            json.dumps(
                {
                    "leases": [
                        {
                            "ip": "10.0.0.10",
                            "mac": "bc:24:11:00:00:01",
                            "hostname": "internal-host-1",
                            "interface": "dhcp",
                            "source": "dhcp",
                            "updated_at": datetime.now(tz=UTC).isoformat(),
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )

        ns_now = str(int(datetime.now(tz=UTC).timestamp() * 1e9))

        def fake_query(_url: str, *_args: Any, **_kwargs: Any) -> list[dict[str, Any]]:
            return [
                {
                    "stream": {"app": "pfsense", "security_tier": "tier_0_dhcp_identity"},
                    "values": [
                        [
                            ns_now,
                            json.dumps(
                                {
                                    "app": "pfsense",
                                    "security_tier": "tier_0_dhcp_identity",
                                    "sub_type": "dhcp_lease",
                                    "action": "lease_ack",
                                    "src_ip": "10.0.0.10",
                                    "dst_ip": "unknown",
                                    "proto": "unknown",
                                    "client_mac": "bc:24:11:00:00:01",
                                    "client_hostname": "",
                                }
                            ),
                        ]
                    ],
                },
                {
                    "stream": {"app": "pfsense", "security_tier": "tier_2_access_and_auth"},
                    "values": [
                        [
                            ns_now,
                            json.dumps(
                                {
                                    "app": "pfsense",
                                    "security_tier": "tier_2_access_and_auth",
                                    "sub_type": "pfsense_auth_daemon",
                                    "action": "auth",
                                    "src_ip": "192.168.1.158",
                                    "dst_ip": "unknown",
                                    "proto": "unknown",
                                    "raw_log": "<32>Dec 15 12:24:15 php[55214]: /index.php: Successful login for user 'admin' from: 192.168.1.158 (Local Database)",
                                }
                            ),
                        ]
                    ],
                },
            ]

        monkeypatch.setattr(loki_reader, "check_loki_ready", lambda _u: True)
        monkeypatch.setattr(loki_reader, "_query_loki_range", fake_query)

        res = viewer.get("/api/network/events", params={"source": "pfsense"})
        assert res.status_code == 200
        events = res.json()["events"]
        assert len(events) == 2

        by_sub = {ev["sub_type"]: ev for ev in events}
        dhcp_ev = by_sub["dhcp_lease"]
        assert "unknown" not in dhcp_ev["summary"].lower()
        assert "10.0.0.10" in dhcp_ev["summary"]
        assert "internal-host-1" in dhcp_ev["summary"]
        assert "Proxmox VE" in dhcp_ev["summary"]

        auth_ev = by_sub["pfsense_auth_daemon"]
        assert "unknown" not in auth_ev["summary"].lower()
        assert "Successful login" in auth_ev["summary"]
        assert "192.168.1.158" in auth_ev["summary"]


def test_rules_edit_put_replaces_rule_atomically_and_rejects_catchall(tmp_path: Path) -> None:
    with ExitStack() as stack:
        admin, viewer, store, _, _ = _setup_app_with_admin_and_readonly(tmp_path, stack)

        # Inline flow cannot be edited individually
        store.update_settings({"whitelist_flows": "nas>198.51.100.10:443/tcp"}, actor="test")
        inline_id = next(
            r["id"] for r in admin.get("/api/rules").json()["flows"] if r["source"] == "inline"
        )
        assert (
            admin.put(
                f"/api/rules/flows/{inline_id}",
                json={"src_host": "nas", "dst_ip": "198.51.100.10", "ports": ["8443"], "description": "edit"},
            ).status_code
            == 400
        )

        # Create flow, endpoint, and FRITZ!Box rules
        flow_old = admin.post(
            "/api/rules/flows",
            json={"src_host": "nas", "dst_ip": "198.51.100.10", "ports": ["8080"], "proto": "tcp", "description": "Old flow"},
        ).json()["rule"]
        ep_old = admin.post(
            "/api/rules/endpoint",
            json={"host": "laptop-1", "category": "persistence", "persistence_path": "/Library/LaunchDaemons/a.plist", "description": "Old ep"},
        ).json()["rule"]
        fb_old = admin.post(
            "/api/rules/fritzbox",
            json={"category": "wan", "sub_type": "wan_reconnect", "time_window_utc": "02:00-03:00", "description": "Old fb"},
        ).json()["rule"]

        # Readonly forbidden
        assert (
            viewer.put(
                f"/api/rules/flows/{flow_old['id']}",
                json={"src_host": "nas", "dst_ip": "198.51.100.10", "ports": ["8443"], "description": "no"},
            ).status_code
            == 403
        )

        # Catch-all edit rejected without deleting existing rule
        assert (
            admin.put(
                f"/api/rules/flows/{flow_old['id']}",
                json={"src_ip": "*", "dst_ip": "*", "ports": [], "description": "catchall"},
            ).status_code
            == 400
        )

        # Edit selectors & save as disabled draft (enabled=False)
        flow_new_res = admin.put(
            f"/api/rules/flows/{flow_old['id']}",
            json={
                "enabled": False,
                "src_host": "nas",
                "dst_ip": "198.51.100.10",
                "ports": ["8080", "8443"],
                "proto": "tcp",
                "description": "Updated flow draft",
            },
        )
        assert flow_new_res.status_code == 200
        flow_new = flow_new_res.json()["rule"]
        assert flow_new["id"] != flow_old["id"]
        assert flow_new["enabled"] is False
        assert flow_new["created_at"] == flow_old["created_at"]

        ep_new_res = admin.put(
            f"/api/rules/endpoint/{ep_old['id']}",
            json={
                "enabled": False,
                "host": "laptop-1",
                "category": "persistence",
                "persistence_path": "/Library/LaunchDaemons/b.plist",
                "description": "Updated ep",
            },
        )
        assert ep_new_res.status_code == 200
        assert ep_new_res.json()["rule"]["id"] != ep_old["id"]
        assert ep_new_res.json()["rule"]["enabled"] is False

        fb_new_res = admin.put(
            f"/api/rules/fritzbox/{fb_old['id']}",
            json={
                "enabled": True,
                "category": "wan",
                "sub_type": "wan_reconnect",
                "time_window_utc": "02:00-04:00",
                "description": "Updated fb",
            },
        )
        assert fb_new_res.status_code == 200
        assert fb_new_res.json()["rule"]["id"] != fb_old["id"]

        # Old IDs removed; no duplicates left
        listing = admin.get("/api/rules").json()
        file_flows = [f for f in listing["flows"] if f["source"] == "file"]
        assert len(file_flows) == 1
        assert file_flows[0]["id"] == flow_new["id"]
        assert len(listing["endpoint_rules"]) == 1
        assert len(listing["fritzbox_rules"]) == 1


def test_rule_advisor_suggestions_across_all_three_types(
    tmp_path: Path, monkeypatch: Any
) -> None:
    loki_reader.clear_ptr_cache()
    with ExitStack() as stack:
        admin, viewer, _store, _, state_dir = _setup_app_with_admin_and_readonly(tmp_path, stack)
        (state_dir / "dhcp_leases.json").write_text(
            json.dumps(
                {
                    "leases": [
                        {
                            "ip": "192.168.1.25",
                            "mac": "00:00:5e:00:53:40",
                            "hostname": "nas-box",
                            "interface": "igc1",
                            "source": "dhcp",
                            "updated_at": datetime.now(tz=UTC).isoformat(),
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )

        ns_now = str(int(datetime.now(tz=UTC).timestamp() * 1e9))

        def fake_query(_url: str, query: str, *_args: Any, **_kwargs: Any) -> list[dict[str, Any]]:
            if "tier_1_outbound_suspicious" in query:
                return [
                    {
                        "stream": {"app": "pfsense", "security_tier": "tier_1_outbound_suspicious"},
                        "values": [
                            [
                                ns_now,
                                json.dumps(
                                    {
                                        "sub_type": "outbound_uncommon_port",
                                        "src_ip": "192.168.1.25",
                                        "dst_ip": "198.51.100.11",
                                        "src_port": "6881",
                                        "dst_port": "51413",
                                        "proto": "udp",
                                        "action": "pass",
                                        "hit_count": 4,
                                    }
                                ),
                            ],
                            [
                                ns_now,
                                json.dumps(
                                    {
                                        "sub_type": "outbound_uncommon_port",
                                        "src_ip": "192.168.1.25",
                                        "dst_ip": "203.0.113.12",
                                        "src_port": "6881",
                                        "dst_port": "51414",
                                        "proto": "udp",
                                        "action": "pass",
                                        "hit_count": 6,
                                    }
                                ),
                            ],
                            [
                                ns_now,
                                json.dumps(
                                    {
                                        "sub_type": "outbound_blocked",
                                        "src_ip": "192.168.1.25",
                                        "dst_ip": "198.51.100.99",
                                        "src_port": "51234",
                                        "dst_port": "8443",
                                        "proto": "tcp",
                                        "action": "block",
                                        "hit_count": 3,
                                    }
                                ),
                            ],
                        ],
                    }
                ]
            if 'app="endpoint_audit"' in query:
                return [
                    {
                        "stream": {"app": "endpoint_audit", "host": "workstation-1"},
                        "values": [
                            [
                                ns_now,
                                json.dumps(
                                    {
                                        "host": "workstation-1",
                                        "host_os": "darwin",
                                        "category": "heartbeat",
                                        "sub_type": "agent_heartbeat",
                                        "hit_count": 10,
                                    }
                                ),
                            ],
                            [
                                ns_now,
                                json.dumps(
                                    {
                                        "host": "workstation-1",
                                        "host_os": "darwin",
                                        "category": "persistence",
                                        "sub_type": "launchd_plist_created",
                                        "process_name": "launchd",
                                        "persistence_path": "/Library/LaunchDaemons/com.vendor.agent.plist",
                                        "hit_count": 2,
                                    }
                                ),
                            ],
                        ],
                    }
                ]
            if 'app="fritzbox"' in query:
                return [
                    {
                        "stream": {"app": "fritzbox"},
                        "values": [
                            [
                                ns_now,
                                json.dumps(
                                    {
                                        "category": "wan",
                                        "sub_type": "wan_telemetry",
                                        "hit_count": 20,
                                    }
                                ),
                            ],
                            [
                                ns_now,
                                json.dumps(
                                    {
                                        "category": "exposure",
                                        "sub_type": "upnp_port_mapping",
                                        "src_host": "nas-box",
                                        "src_mac": "00:00:5e:00:53:40",
                                        "dst_ip": "203.0.113.5",
                                        "port": 32400,
                                        "proto": "tcp",
                                        "hit_count": 2,
                                    }
                                ),
                            ],
                        ],
                    }
                ]
            return []

        monkeypatch.setattr(loki_reader, "check_loki_ready", lambda _u: True)
        monkeypatch.setattr(loki_reader, "_query_loki_range", fake_query)

        res = viewer.get("/api/rules/suggestions", params={"hours": 24, "max_per_type": 10})
        assert res.status_code == 200
        body = res.json()
        assert len(body["flows"]) == 2
        assert any(f["broad_warning"] for f in body["flows"])
        assert all(f["rule"]["src_host"] == "nas-box" for f in body["flows"])

        assert len(body["endpoint_rules"]) == 1
        assert body["endpoint_rules"][0]["rule"]["persistence_path"].endswith("com.vendor.agent.plist")

        assert len(body["fritzbox_rules"]) == 1
        assert body["fritzbox_rules"][0]["rule"]["port"] == "32400"

        # Applying the endpoint rule removes it from future suggestions
        ep_rule = body["endpoint_rules"][0]["rule"]
        assert admin.post("/api/rules/endpoint", json=ep_rule).status_code == 201
        res_after = viewer.get("/api/rules/suggestions")
        assert res_after.json()["endpoint_rules"] == []


def test_dashboard_overview_hourly_buckets_no_wraparound_24h_and_72h(monkeypatch: Any) -> None:
    now = datetime.now(tz=UTC)
    cur_hour_dt = now.replace(minute=0, second=0, microsecond=0)
    prev_12h_dt = cur_hour_dt - timedelta(hours=12)
    prev_24h_dt = cur_hour_dt - timedelta(hours=24)
    prev_72h_dt = cur_hour_dt - timedelta(hours=72)
    latest_event_dt = cur_hour_dt + timedelta(minutes=15, seconds=30)

    # Loki `sum_over_time(...[1h])` evaluates at T covering `(T - 1h, T]`, so step timestamps
    # are bucket + 1h.
    step_cur = int((cur_hour_dt + timedelta(hours=1)).timestamp())
    step_12h = int((prev_12h_dt + timedelta(hours=1)).timestamp())
    step_24h = int((prev_24h_dt + timedelta(hours=1)).timestamp())
    step_72h = int((prev_72h_dt + timedelta(hours=1)).timestamp())
    ns_latest = str(int(latest_event_dt.timestamp() * 1e9))

    metric_calls: list[tuple[str, datetime, datetime, int]] = []
    range_calls: list[tuple[str, int]] = []

    def fake_metric_query(
        _url: str,
        query: str,
        start: datetime,
        end: datetime,
        step_seconds: int = 3600,
        **_kwargs: Any,
    ) -> list[dict[str, Any]]:
        metric_calls.append((query, start, end, step_seconds))
        if '{app="pfsense"' in query:
            return [
                {
                    "metric": {"security_tier": "tier_3_wan_blocked"},
                    "values": [
                        [step_72h, "1100"],
                        [step_24h, "4200"],
                        [step_12h, "5300"],
                        [step_cur, "2400"],
                    ],
                },
                {
                    "metric": {"security_tier": "tier_1_outbound_suspicious"},
                    "values": [
                        [step_12h, "15"],
                        [step_cur, "4"],
                    ],
                },
            ]
        if '{app="fritzbox"' in query:
            return [
                {
                    "metric": {},
                    "values": [
                        [step_12h, "8"],
                    ],
                }
            ]
        if '{app="endpoint_audit"' in query:
            return [
                {
                    "metric": {},
                    "values": [
                        [step_24h, "120"],
                        [step_cur, "300"],
                    ],
                }
            ]
        return []

    def fake_range_query(
        _url: str,
        query: str,
        *_args: Any,
        limit: int = 2000,
        **_kwargs: Any,
    ) -> list[dict[str, Any]]:
        range_calls.append((query, limit))
        return [
            {
                "stream": {"app": "pfsense", "security_tier": "tier_3_wan_blocked"},
                "values": [[ns_latest, json.dumps({"hit_count": 1})]],
            }
        ]

    monkeypatch.setattr(loki_reader, "check_loki_ready", lambda _u: True)
    monkeypatch.setattr(loki_reader, "_query_loki_metric_range", fake_metric_query)
    monkeypatch.setattr(loki_reader, "_query_loki_range", fake_range_query)

    ov_24 = loki_reader.fetch_dashboard_overview("http://127.0.0.1:3100", hours=24)
    series_24 = ov_24["hourly_series"]
    assert len(series_24) == 25
    timestamps_24 = [b["timestamp"] for b in series_24]
    assert timestamps_24 == sorted(timestamps_24)
    assert len(set(timestamps_24)) == 25
    assert series_24[0]["tier3"] == 4200
    assert series_24[0]["endpoint"] == 120
    assert series_24[12]["tier3"] == 5300
    assert series_24[12]["tier1"] == 15
    assert series_24[12]["fritzbox"] == 8
    assert series_24[-1]["tier3"] == 2400
    assert series_24[-1]["tier1"] == 4
    assert series_24[-1]["endpoint"] == 300
    assert ov_24["kpis"]["tier3_blocks"] == sum(b["tier3"] for b in series_24) == 11900
    assert ov_24["kpis"]["tier1_events"] == 19
    assert ov_24["kpis"]["fritzbox_events"] == 8
    assert ov_24["kpis"]["endpoint_events"] == 420
    assert ov_24["kpis"]["total_events"] == 11900 + 19 + 8 + 420
    assert ov_24["kpis"]["last_event_at"] == latest_event_dt.isoformat()
    assert all(step == 3600 for *_rest, step in metric_calls)
    assert len(range_calls) == 1 and range_calls[0][1] == 1

    ov_72 = loki_reader.fetch_dashboard_overview("http://127.0.0.1:3100", hours=72)
    series_72 = ov_72["hourly_series"]
    assert len(series_72) == 73
    timestamps_72 = [b["timestamp"] for b in series_72]
    assert timestamps_72 == sorted(timestamps_72)
    assert len(set(timestamps_72)) == 73
    assert series_72[0]["tier3"] == 1100
    assert series_72[-1]["tier3"] == 2400
    assert ov_72["kpis"]["tier3_blocks"] == sum(b["tier3"] for b in series_72) == 13000


def test_discovered_devices_upgrades_ptr_source_on_dhcp_and_agent(
    tmp_path: Path, monkeypatch: Any
) -> None:
    state_dir = tmp_path / "state"
    state_dir.mkdir(parents=True, exist_ok=True)
    leases_file = state_dir / "dhcp_leases.json"
    now = datetime.now(tz=UTC)
    ns_now = str(int(now.timestamp() * 1e9))

    leases_file.write_text(
        json.dumps(
            {
                "updated_at": now.isoformat(),
                "leases": [
                    {
                        "ip": "192.168.1.50",
                        "mac": "",
                        "hostname": "host-a",
                        "interface": "",
                        "source": "ptr",
                        "updated_at": (now - timedelta(hours=1)).isoformat(),
                    },
                    {
                        "ip": "192.168.1.51",
                        "mac": "",
                        "hostname": "host-b",
                        "interface": "",
                        "source": "ptr",
                        "updated_at": (now - timedelta(hours=1)).isoformat(),
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    def fake_query(_url: str, query: str, *_args: Any, **_kwargs: Any) -> list[dict[str, Any]]:
        if 'security_tier="tier_0_dhcp_identity"' in query:
            return [
                {
                    "stream": {"app": "pfsense", "security_tier": "tier_0_dhcp_identity"},
                    "values": [
                        [
                            ns_now,
                            json.dumps(
                                {
                                    "src_ip": "192.168.1.50",
                                    "client_hostname": "host-a",
                                    "client_mac": "00:00:5e:00:53:50",
                                    "interface": "igc1",
                                }
                            ),
                        ]
                    ],
                }
            ]
        if 'app="endpoint_audit"' in query:
            return [
                {
                    "stream": {"app": "endpoint_audit", "host": "host-b"},
                    "values": [
                        [
                            ns_now,
                            json.dumps(
                                {
                                    "host": "host-b",
                                    "host_os": "darwin",
                                    "host_ips": ["192.168.1.51"],
                                    "host_macs": ["00:00:5e:00:53:51"],
                                    "category": "heartbeat",
                                    "sub_type": "agent_heartbeat",
                                }
                            ),
                        ]
                    ],
                }
            ]
        return []

    monkeypatch.setattr(loki_reader, "check_loki_ready", lambda _u: True)
    monkeypatch.setattr(loki_reader, "_query_loki_range", fake_query)

    result = loki_reader.fetch_discovered_devices(
        "http://127.0.0.1:3100",
        state_dir,
        hours=24,
        enable_ptr_fallback=False,
    )
    by_ip = {d["ip"]: d for d in result["devices"]}
    assert by_ip["192.168.1.50"]["source"] == "dhcp"
    assert by_ip["192.168.1.50"]["mac"] == "00:00:5e:00:53:50"
    assert by_ip["192.168.1.50"]["interface"] == "igc1"

    assert by_ip["192.168.1.51"]["source"] == "endpoint_agent"
    assert by_ip["192.168.1.51"]["has_agent"] is True
    assert by_ip["192.168.1.51"]["mac"] == "00:00:5e:00:53:51"



def test_endpoint_rule_advisor_filters_routine_outbound_and_shows_target(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Verify Endpoint Rule Advisor excludes non-alertable routine sockets and skips `*` in summary."""
    with ExitStack() as stack:
        _admin, viewer, _store, _, _state_dir = _setup_app_with_admin_and_readonly(tmp_path, stack)
        ns_now = str(int(datetime.now(tz=UTC).timestamp() * 1e9))

        def fake_query(_url: str, query: str, *_args: Any, **_kwargs: Any) -> list[dict[str, Any]]:
            if 'app="endpoint_audit"' not in query:
                return []
            return [
                {
                    "stream": {"app": "endpoint_audit", "host": "workstation-1"},
                    "values": [
                        [
                            ns_now,
                            json.dumps(
                                {
                                    "host": "workstation-1",
                                    "host_os": "darwin",
                                    "category": "network_socket",
                                    "sub_type": "outbound_socket",
                                    "severity_hint": "info",
                                    "process_name": "Safari",
                                    "binary_path": "/Applications/Safari.app/Contents/MacOS/Safari",
                                    "hit_count": 53,
                                }
                            ),
                        ],
                        [
                            ns_now,
                            json.dumps(
                                {
                                    "host": "workstation-1",
                                    "host_os": "darwin",
                                    "category": "persistence",
                                    "sub_type": "launchd_plist_created",
                                    "persistence_change": "baseline_initialized",
                                    "persistence_path": "/Library/LaunchDaemons/com.apple.test.plist",
                                    "hit_count": 1,
                                }
                            ),
                        ],
                        [
                            ns_now,
                            json.dumps(
                                {
                                    "host": "workstation-1",
                                    "host_os": "darwin",
                                    "category": "network_socket",
                                    "sub_type": "listen_new",
                                    "severity_hint": "high",
                                    "src_ip": "127.0.0.1",
                                    "process_name": "local-dev",
                                    "hit_count": 1,
                                }
                            ),
                        ],
                        [
                            ns_now,
                            json.dumps(
                                {
                                    "host": "workstation-1",
                                    "host_os": "darwin",
                                    "category": "network_socket",
                                    "sub_type": "listen_new",
                                    "severity_hint": "high",
                                    "src_ip": "0.0.0.0",
                                    "process_name": "python3",
                                    "binary_path": "/usr/local/bin/python3",
                                    "hit_count": 4,
                                }
                            ),
                        ],
                    ],
                }
            ]

        monkeypatch.setattr(loki_reader, "check_loki_ready", lambda _u: True)
        monkeypatch.setattr(loki_reader, "_query_loki_range", fake_query)

        res = viewer.get("/api/rules/suggestions", params={"hours": 24, "max_per_type": 10})
        assert res.status_code == 200
        ep = res.json()["endpoint_rules"]
        assert len(ep) == 1
        assert ep[0]["sub_type"] == "listen_new"
        assert "/usr/local/bin/python3" in ep[0]["summary"]
        assert "(*)" not in ep[0]["summary"]
