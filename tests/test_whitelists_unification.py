"""Regression tests for unified whitelist settings, CIDR filtering, port normalization, and inline flow migration."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from backend.app import create_app
from backend.routers.rules import migrate_inline_whitelist_flows_to_store
from fastapi.testclient import TestClient
from runtime_store import RuntimeStore, validate_settings_updates
from src.config import AppConfig
from src.filter_engine import DeduplicationCache, ZeroTokenFilterEngine
from src.known_flows import KnownFlowsStore
from src.models import NormalizedLogEvent

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_event(
    *,
    security_tier: str,
    sub_type: str,
    src_ip: str,
    dst_ip: str,
    action: str = "pass",
    dst_port: str = "8443",
    proto: str = "tcp",
    hit_count: int = 1,
) -> NormalizedLogEvent:
    return NormalizedLogEvent(
        timestamp=datetime.now(tz=UTC),
        security_tier=security_tier,
        sub_type=sub_type,
        action=action,
        proto=proto,
        src_ip=src_ip,
        dst_ip=dst_ip,
        dst_port=dst_port,
        hit_count=hit_count,
    )


def test_cidr_filtering_for_external_and_internal_whitelists(tmp_path: Path) -> None:
    cfg = AppConfig(
        state_file_path=tmp_path / "dedup.json",
        known_flows_path=tmp_path / "known_flows.json",
        enable_ptr_fallback=False,
        wan_block_hit_threshold=10,
        wan_port_scan_threshold=5,
        outbound_suspicious_threshold=1,
        auth_event_threshold=1,
        whitelist_external_ips={"203.0.113.0/24", "198.51.100.10"},
        whitelist_internal_ips={"10.20.0.0/24"},
    )
    engine = ZeroTokenFilterEngine(
        config=cfg,
        dedup_cache=DeduplicationCache(ttl_minutes=0, state_path=tmp_path / "dedup.json"),
        known_flows=KnownFlowsStore(file_path=tmp_path / "known_flows.json"),
    )

    events = [
        # Suppressed by whitelist_external_ips (CIDR + exact) across Tier 1, Tier 2, Tier 3
        _make_event(
            security_tier="tier_1_outbound_suspicious",
            sub_type="outbound_uncommon_port",
            src_ip="192.168.1.50",
            dst_ip="203.0.113.42",
            dst_port="8443",
        ),
        _make_event(
            security_tier="tier_2_access_and_auth",
            sub_type="wan_inbound_pass",
            src_ip="203.0.113.99",
            dst_ip="192.168.1.1",
            dst_port="51820",
            proto="udp",
        ),
        _make_event(
            security_tier="tier_3_wan_blocked",
            sub_type="wan_inbound_block",
            src_ip="203.0.113.5",
            dst_ip="192.0.2.10",
            action="block",
            dst_port="22",
            hit_count=200,
        ),
        # Non-matching external IPs must NOT be suppressed
        _make_event(
            security_tier="tier_1_outbound_suspicious",
            sub_type="outbound_uncommon_port",
            src_ip="192.168.1.50",
            dst_ip="203.0.114.5",
            dst_port="8443",
        ),
        _make_event(
            security_tier="tier_3_wan_blocked",
            sub_type="wan_inbound_block",
            src_ip="198.51.100.11",
            dst_ip="192.0.2.10",
            action="block",
            dst_port="22",
            hit_count=50,
        ),
        # whitelist_internal_ips CIDR suppresses outbound_uncommon_port (pass) only
        _make_event(
            security_tier="tier_1_outbound_suspicious",
            sub_type="outbound_uncommon_port",
            src_ip="10.20.0.55",
            dst_ip="198.51.100.90",
            action="pass",
            dst_port="9443",
        ),
        # Blocked lateral & blocked outbound from 10.20.0.55 MUST still trigger alerts
        _make_event(
            security_tier="tier_1_outbound_suspicious",
            sub_type="internal_lateral_blocked",
            src_ip="10.20.0.55",
            dst_ip="192.168.50.10",
            action="block",
            dst_port="445",
        ),
        _make_event(
            security_tier="tier_1_outbound_suspicious",
            sub_type="outbound_blocked",
            src_ip="10.20.0.55",
            dst_ip="198.51.100.91",
            action="block",
            dst_port="4444",
        ),
    ]

    now = datetime.now(tz=UTC)
    result = engine.evaluate(
        events,
        window_start=now - timedelta(minutes=15),
        window_end=now,
        active_mode="onboarding",
        record_dedup=False,
    )

    tier1_pairs = {(item.src_ip, item.dst_ip, item.sub_type) for item in result.tier1_anomalies}
    assert tier1_pairs == {
        ("192.168.1.50", "203.0.114.5", "outbound_uncommon_port"),
        ("10.20.0.55", "192.168.50.10", "internal_lateral_blocked"),
        ("10.20.0.55", "198.51.100.91", "outbound_blocked"),
    }
    assert result.tier2_events == []
    assert [off.src_ip for off in result.tier3_offenders] == ["198.51.100.11"]


def test_settings_validation_normalizes_ports_and_external_ips() -> None:
    cleaned = validate_settings_updates(
        {
            "whitelist_outbound_ports": " 53, 80 , 443, 80, ",
            "whitelist_external_ips": " 198.51.100.10 , 203.0.113.0/24 , 198.51.100.10 ",
            "whitelist_internal_ips": " nas-1 , 10.0.0.0/24 , aa:bb:cc:dd:ee:ff , nas-1 ",
        }
    )
    assert cleaned["whitelist_outbound_ports"] == "53,80,443"
    assert cleaned["whitelist_external_ips"] == "198.51.100.10,203.0.113.0/24"
    assert cleaned["whitelist_internal_ips"] == "nas-1,10.0.0.0/24,aa:bb:cc:dd:ee:ff"

    assert validate_settings_updates({"whitelist_outbound_ports": "  "})[
        "whitelist_outbound_ports"
    ] == ""
    assert validate_settings_updates({"whitelist_external_ips": " , "})[
        "whitelist_external_ips"
    ] == ""

    for bad_port in ("0", "65536", "abc", "-1", "80-443"):
        with pytest.raises(ValueError, match="whitelist_outbound_ports"):
            validate_settings_updates({"whitelist_outbound_ports": f"443,{bad_port}"})

    for bad_ip in ("not-an-ip", "198.51.100.1/99", "host-name"):
        with pytest.raises(ValueError, match="whitelist_external_ips"):
            validate_settings_updates({"whitelist_external_ips": f"198.51.100.10,{bad_ip}"})


def test_inline_whitelist_flows_one_shot_migration_and_lifespan(tmp_path: Path) -> None:
    db_path = tmp_path / "xsensemon.db"
    store = RuntimeStore(db_path)
    store.update_settings(
        {
            "whitelist_flows": (
                "nas>198.51.100.2:443/tcp; "
                "app-srv>203.0.113.10:8443/tcp; "
                "*>*:*; "
                "malformed-entry"
            )
        },
        actor="test",
    )

    migrated = migrate_inline_whitelist_flows_to_store(store, actor="system")
    assert migrated == 2

    flows_store = KnownFlowsStore(file_path=None, runtime_store=store)
    rules = flows_store.list_rules(include_disabled=True)
    assert len(rules) == 2
    assert {r.src_host for r in rules} == {"nas", "app-srv"}
    assert all(r.description == "Migrated from WHITELIST_FLOWS" for r in rules)

    # Unparseable / catch-all expressions remain safely without crashing; valid ones cleared
    remaining = store.get_raw_settings()["whitelist_flows"]
    assert remaining == "*>*:*;malformed-entry"

    # Second run is idempotent
    assert migrate_inline_whitelist_flows_to_store(store, actor="system") == 0

    # Clean valid-only store migrates to empty string during app lifespan startup
    db2 = tmp_path / "xsensemon_clean.db"
    s2 = RuntimeStore(db2)
    s2.update_settings({"whitelist_flows": "media>198.51.100.5:8080/tcp"}, actor="test")
    app = create_app(
        db_path=db2,
        loki_url="http://127.0.0.1:3100",
        cert_dir=tmp_path / "certs",
        config_dir=tmp_path / "cfg",
        analyzer_state_dir=tmp_path / "state",
        enable_watchdog_loop=False,
    )
    with TestClient(app) as client:
        assert client.get("/api/health").status_code == 200
    assert s2.get_raw_settings()["whitelist_flows"] == ""
    assert len(KnownFlowsStore(file_path=None, runtime_store=s2).list_rules(include_disabled=True)) == 1


def test_vector_vrl_strips_whitespace_from_outbound_ports() -> None:
    vector_yaml = (REPO_ROOT / "config" / "vector" / "vector.yaml").read_text(encoding="utf-8")
    assert 'get_env_var("WHITELIST_OUTBOUND_PORTS")' in vector_yaml
    assert 'wl_clean = replace(strip_whitespace(wl_raw), " ", "")' in vector_yaml
