"""Unit and integration tests for bidirectional Cloud LLM Data Anonymization."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from collections.abc import AsyncIterator
from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

from backend import chat_engine, chat_tools
from backend.app import create_app
from backend.routers.chat import chat_rate_limiter
from fastapi.testclient import TestClient
from runtime_store import RuntimeStore
from src.ai_analyst import AnthropicSOCAnalyst
from src.anonymizer import AnonymizationSession, StreamingDeanonymizer
from src.config import AppConfig, is_cloud_llm_endpoint, is_local_endpoint
from src.models import (
    EndpointAnomalySummary,
    FilterEvaluationResult,
    FritzBoxAnomalySummary,
    FritzBoxTelemetrySnapshot,
    GeoIPInfo,
    OutboundAnomalySummary,
    ProcessAttribution,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


class _FakeAsyncStreamResponse:
    def __init__(self, status_code: int, lines: list[str], body_text: str = "") -> None:
        self.status_code = status_code
        self._lines = lines
        self._body_text = body_text

    async def __aenter__(self) -> _FakeAsyncStreamResponse:
        return self

    async def __aexit__(self, *_args: object) -> None:
        return None

    async def aread(self) -> bytes:
        return self._body_text.encode("utf-8")

    async def aiter_lines(self) -> AsyncIterator[str]:
        for ln in self._lines:
            yield ln


# ---------------------------------------------------------------------------
# 1. Endpoint Classification & Config Plumbing
# ---------------------------------------------------------------------------


def test_is_local_and_cloud_llm_endpoint() -> None:
    assert is_local_endpoint("http://localhost:11434/v1") is True
    assert is_local_endpoint("http://host.docker.internal:1234/v1") is True
    assert is_local_endpoint("http://192.168.1.50:11434/v1") is True
    assert is_local_endpoint("http://100.100.50.10:11434/v1") is True  # Tailscale CGNAT
    assert is_local_endpoint("http://llm-box.home.arpa:1234/v1") is True
    assert is_local_endpoint("https://api.minimax.io/anthropic") is False

    assert is_cloud_llm_endpoint("ollama", "") is False
    assert is_cloud_llm_endpoint("anthropic", "") is True
    assert is_cloud_llm_endpoint("openrouter", "") is True
    assert is_cloud_llm_endpoint("openai", "") is True
    assert is_cloud_llm_endpoint("openai", "http://host.docker.internal:1234/v1") is False

    cfg_cloud = AppConfig(
        llm_provider="anthropic",
        anthropic_base_url="https://api.minimax.io/anthropic",
        anthropic_api_key="sk-test",
    )
    assert cfg_cloud.llm_anonymize_cloud_data is True
    assert cfg_cloud.is_cloud_llm is True
    assert cfg_cloud.should_anonymize_cloud_data is True

    cfg_local = AppConfig(
        llm_provider="ollama",
        llm_base_url="http://host.docker.internal:11434/v1",
    )
    assert cfg_local.is_cloud_llm is False
    assert cfg_local.should_anonymize_cloud_data is False

    cfg_disabled = AppConfig(
        llm_provider="openrouter",
        llm_api_key="sk-or-test",
        llm_anonymize_cloud_data=False,
    )
    assert cfg_disabled.is_cloud_llm is True
    assert cfg_disabled.should_anonymize_cloud_data is False


# ---------------------------------------------------------------------------
# 2. Core AnonymizationSession & StreamingDeanonymizer
# ---------------------------------------------------------------------------


def test_anonymizer_entities_preservation_and_restoration() -> None:
    session = AnonymizationSession()
    session.seed_entity("WAN-IP", "198.51.100.200")
    # Pre-seed an unused DHCP device to verify lazy sequential numbering starts at 1
    session.seed_entity("HOST", "unused-printer")
    session.seed_entity("LAN-IP", "192.168.50.99")

    payload = {
        "monitoring_mode": "steady",
        "interface_labels": ["igc1:IoT (192.168.50.0/24)", "igc0:WAN"],
        "tier1_outbound_or_lateral_anomalies": [
            {
                "src_ip": "192.168.50.14",
                "src_host": "nas-casa.lan",
                "src_mac": "AA-BB-CC-DD-EE-FF",
                "src_mac_vendor": "Synology Incorporated",
                "dst_ip": "203.0.113.42",
                "dst_port": "4444",
                "proto": "tcp",
                "dst_geoip": {
                    "country": "Germany",
                    "country_code": "DE",
                    "city": "Frankfurt",
                    "isp": "Hetzner",
                    "asn": "AS24940",
                },
                "process_attribution": {
                    "host": "workstation-mac",
                    "host_os": "darwin",
                    "binary_path": "/Users/mario.rossi/bin/sync-tool",
                    "user": "mario.rossi",
                    "cmdline": "/Users/mario.rossi/bin/sync-tool --mail ops@example-corp.org --wwn 50:00:c5:00:12:34:56:78",
                },
            }
        ],
        "endpoint_audit_anomalies": [
            {
                "host": "nas-casa.lan",
                "user": "root",
                "persistence_path": "/home/bob_admin/.config/autostart/run.sh",
                "sample_raw_logs": [
                    "Connection from 192.168.50.14 (aa:bb:cc:dd:ee:ff) via WAN 198.51.100.200; naa.5000c50012345678; subnet 192.168.50.0/24; tcp pass lan wan 127.0.0.1 8.8.8.8"
                ],
            }
        ],
    }

    masked = session.anonymize_data(payload)
    masked_json = json.dumps(masked)

    # Sensitive local identifiers must be absent
    for secret_str in (
        "192.168.50.14",
        "192.168.50.0/24",
        "198.51.100.200",
        "nas-casa.lan",
        "workstation-mac",
        "aa:bb:cc:dd:ee:ff",
        "AA-BB-CC-DD-EE-FF",
        "mario.rossi",
        "bob_admin",
        "ops@example-corp.org",
        "50:00:c5:00:12:34:56:78",
        "naa.5000c50012345678",
    ):
        assert secret_str not in masked_json

    # Unused pre-seeded entities must NOT have consumed counter #1
    assert "unused-printer" not in masked_json
    assert "192.168.50.99" not in masked_json

    # External public IPs, GeoIP, MAC vendor, interface role, system user, loopback, and network words preserved
    assert "203.0.113.42" in masked_json
    assert "8.8.8.8" in masked_json
    assert "127.0.0.1" in masked_json
    assert "Synology Incorporated" in masked_json
    assert "Hetzner" in masked_json
    assert "igc1:IoT (SUBNET-1)" in masked_json
    assert '"user": "root"' in masked_json
    assert "tcp pass lan wan" in masked_json

    # Check lazy 1-based semantic stand-ins and MAC format normalization
    t1 = masked["tier1_outbound_or_lateral_anomalies"][0]
    assert t1["src_ip"] == "LAN-IP-1"
    assert t1["src_host"] == "HOST-1"
    assert t1["src_mac"] == "MAC-1"
    assert t1["process_attribution"]["host"] == "HOST-2"
    assert t1["process_attribution"]["user"] == "USER-1"
    assert "EMAIL-1" in t1["process_attribution"]["cmdline"]
    assert "WWN-1" in t1["process_attribution"]["cmdline"]

    ep_log = masked["endpoint_audit_anomalies"][0]["sample_raw_logs"][0]
    assert "LAN-IP-1 (MAC-1)" in ep_log
    assert "WAN-IP-1" in ep_log
    assert "WWN-2" in ep_log
    assert "SUBNET-1" in ep_log

    # Case-insensitive restoration back to real values
    llm_reply = (
        "Alert on host-1 (lan-ip-1, MAC-1) in subnet-1 reaching 203.0.113.42 "
        "from /Users/user-1/bin; WAN is wan-ip-1; WWN wwn-1 and mail email-1."
    )
    restored = session.deanonymize_text(llm_reply)
    assert "nas-casa.lan" in restored
    assert "192.168.50.14" in restored
    assert "AA-BB-CC-DD-EE-FF" in restored
    assert "192.168.50.0/24" in restored
    assert "/Users/mario.rossi/bin" in restored
    assert "198.51.100.200" in restored
    assert "50:00:c5:00:12:34:56:78" in restored
    assert "ops@example-corp.org" in restored


def test_streaming_deanonymizer_handles_split_chunks_and_digit_boundaries() -> None:
    session = AnonymizationSession()
    for i in range(1, 13):
        session.get_or_create_token("HOST", f"device-{i}.lan")
    ip_tok = session.get_or_create_token("LAN-IP", "10.0.0.55")
    assert ip_tok == "LAN-IP-1"

    deanon = StreamingDeanonymizer(session)
    chunks = [
        "Traffic from ",
        "HO",
        "ST-1",
        "2 on ",
        "LAN-",
        "IP-1 and LAN-side interface to ",
        "HOST-1",
    ]
    out_parts = [deanon.feed(c) for c in chunks]
    out_parts.append(deanon.flush())
    combined = "".join(out_parts)

    assert combined == (
        "Traffic from device-12.lan on 10.0.0.55 and LAN-side interface to device-1.lan"
    )


# ---------------------------------------------------------------------------
# 3. Analyzer Integration & SQLite Report Migration
# ---------------------------------------------------------------------------


def test_analyzer_cloud_anonymization_roundtrip_and_local_bypass(tmp_path: Path) -> None:
    now = datetime.now(tz=UTC)
    leases_path = tmp_path / "dhcp_leases.json"
    leases_path.write_text(
        json.dumps(
            {
                "leases": [
                    {
                        "ip": "192.168.10.25",
                        "mac": "00:11:22:33:44:55",
                        "hostname": "office-mac",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    evaluation = FilterEvaluationResult(
        window_start=now - timedelta(minutes=15),
        window_end=now,
        router_source="pfsense",
        active_mode="steady",
        should_invoke_ai=True,
        trigger_reasons=["Tier 1 outbound blocked"],
        tier1_anomalies=[
            OutboundAnomalySummary(
                src_ip="192.168.10.25",
                src_host="office-mac",
                src_mac="00:11:22:33:44:55",
                src_mac_vendor="Apple, Inc.",
                dst_ip="198.51.100.77",
                dst_port="4444",
                proto="tcp",
                action="block",
                sub_type="outbound_blocked",
                total_hits=4,
                interface_labels=["igc1:LAN (192.168.10.0/24)"],
                dst_geoip=GeoIPInfo(
                    country="Netherlands",
                    country_code="NL",
                    city="Amsterdam",
                    isp="Example Hosting",
                    asn="AS64512",
                ),
                process_attribution=ProcessAttribution(
                    host="office-mac",
                    host_os="darwin",
                    binary_path="/Users/giulia/Downloads/agent",
                    user="giulia",
                ),
            )
        ],
        endpoint_anomalies=[
            EndpointAnomalySummary(
                host="office-mac",
                category="auth",
                sub_type="auth_failed",
                user="giulia",
                src_ip="192.168.10.25",
            )
        ],
    )

    # 3a. Cloud endpoint with anonymization enabled (default)
    cloud_cfg = AppConfig(
        llm_provider="openrouter",
        llm_api_key="sk-or-test-key",
        llm_base_url="https://openrouter.ai/api/v1",
        llm_model="google/gemini-2.5-flash",
        state_file_path=tmp_path / "dedup_cache.json",
    )
    analyst_cloud = AnthropicSOCAnalyst(cloud_cfg)

    captured_payloads: list[dict[str, Any]] = []

    def fake_post(_self: Any, _url: str, **kwargs: Any) -> MagicMock:
        body = kwargs["json"]
        captured_payloads.append(body)
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {
            "choices": [
                {
                    "finish_reason": "stop",
                    "message": {
                        "content": json.dumps(
                            {
                                "severity": "CRITICAL",
                                "title": "Suspicious outbound flow from HOST-1",
                                "executive_summary": "Host HOST-1 (LAN-IP-1, MAC-1) in SUBNET-1 user USER-1 attempted connection to 198.51.100.77.",
                                "key_findings": [
                                    "HOST-1 (LAN-IP-1) contacted 198.51.100.77 via /Users/USER-1/Downloads/agent"
                                ],
                                "recommended_actions": [
                                    "Isolate HOST-1 (LAN-IP-1) and inspect account USER-1"
                                ],
                                "suspicious_ips": ["LAN-IP-1", "198.51.100.77"],
                            }
                        )
                    },
                }
            ],
            "usage": {"prompt_tokens": 100, "completion_tokens": 50},
        }
        return resp

    with patch("src.ai_analyst.httpx.Client.post", fake_post):
        report = analyst_cloud.analyze(evaluation)

    assert len(captured_payloads) == 1
    sent_str = json.dumps(captured_payloads[0])
    for sensitive in ("192.168.10.25", "192.168.10.0/24", "office-mac", "00:11:22:33:44:55", "giulia"):
        assert sensitive not in sent_str
    assert "198.51.100.77" in sent_str
    assert "Apple, Inc." in sent_str
    assert "igc1:LAN (SUBNET-1)" in sent_str
    assert "Data Privacy Stand-Ins" in captured_payloads[0]["messages"][0]["content"]

    # Returned report is fully restored
    assert report.anonymized is True
    assert "office-mac" in report.title
    assert "192.168.10.25" in report.executive_summary
    assert "00:11:22:33:44:55" in report.executive_summary
    assert "192.168.10.0/24" in report.executive_summary
    assert "giulia" in report.executive_summary
    assert "/Users/giulia/Downloads/agent" in report.key_findings[0]
    assert report.suspicious_ips == ["192.168.10.25", "198.51.100.77"]

    # 3b. Local Ollama endpoint bypasses anonymization automatically
    local_cfg = AppConfig(
        llm_provider="ollama",
        llm_base_url="http://host.docker.internal:11434/v1",
        llm_model="qwen2.5:14b",
        state_file_path=tmp_path / "dedup_cache.json",
    )
    analyst_local = AnthropicSOCAnalyst(local_cfg)
    captured_payloads.clear()

    def fake_local_post(_self: Any, _url: str, **kwargs: Any) -> MagicMock:
        captured_payloads.append(kwargs["json"])
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {
            "choices": [
                {
                    "finish_reason": "stop",
                    "message": {
                        "content": json.dumps(
                            {
                                "severity": "WARNING",
                                "title": "Local check for office-mac",
                                "executive_summary": "192.168.10.25 contacted 198.51.100.77.",
                                "key_findings": ["office-mac ok"],
                                "recommended_actions": ["Review"],
                                "suspicious_ips": ["192.168.10.25"],
                            }
                        )
                    },
                }
            ],
            "usage": {"prompt_tokens": 50, "completion_tokens": 20},
        }
        return resp

    with patch("src.ai_analyst.httpx.Client.post", fake_local_post):
        local_report = analyst_local.analyze(evaluation)

    assert local_report.anonymized is False
    local_sent = json.dumps(captured_payloads[0])
    assert "192.168.10.25" in local_sent
    assert "office-mac" in local_sent


def test_analyzer_fritzbox_own_wan_ip_anonymization(tmp_path: Path) -> None:
    now = datetime.now(tz=UTC)
    evaluation = FilterEvaluationResult(
        window_start=now - timedelta(minutes=15),
        window_end=now,
        router_source="fritzbox",
        active_mode="steady",
        should_invoke_ai=True,
        trigger_reasons=["New device joined"],
        fritzbox_snapshot=FritzBoxTelemetrySnapshot(
            router_name="fritz-home",
            latest_public_ip="203.0.113.88",
        ),
        fritzbox_anomalies=[
            FritzBoxAnomalySummary(
                router_name="fritz-home",
                category="device",
                sub_type="device_new",
                src_ip="192.168.178.44",
                src_mac="11:22:33:44:55:66",
                src_host="guest-phone",
                public_ip="203.0.113.88",
                sample_raw_logs=["WAN IP 203.0.113.88 assigned; LAN host guest-phone at 192.168.178.44"],
            )
        ],
    )
    cfg = AppConfig(
        llm_provider="anthropic",
        anthropic_base_url="https://api.minimax.io/anthropic",
        anthropic_api_key="sk-mm-test",
        router_source="fritzbox",
        state_file_path=tmp_path / "dedup.json",
    )
    captured: list[dict[str, Any]] = []

    def fake_post(_self: Any, _url: str, **kwargs: Any) -> MagicMock:
        captured.append(kwargs["json"])
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {
            "content": [
                {
                    "type": "text",
                    "text": json.dumps(
                        {
                            "severity": "INFO",
                            "title": "New device HOST-2 on HOST-1",
                            "executive_summary": "Device HOST-2 (LAN-IP-1) joined router with WAN WAN-IP-1.",
                            "key_findings": ["WAN-IP-1 active"],
                            "recommended_actions": ["Verify HOST-2"],
                            "suspicious_ips": ["LAN-IP-1"],
                        }
                    ),
                }
            ],
            "usage": {"input_tokens": 80, "output_tokens": 40},
            "stop_reason": "end_turn",
        }
        return resp

    with patch("src.ai_analyst.Anthropic", None), patch("src.ai_analyst.httpx.Client.post", fake_post):
        analyst = AnthropicSOCAnalyst(cfg)
        rep = analyst.analyze(evaluation)

    sent_text = json.dumps(captured[0])
    assert "203.0.113.88" not in sent_text
    assert "192.168.178.44" not in sent_text
    assert "guest-phone" not in sent_text
    assert "fritz-home" not in sent_text
    assert "WAN-IP-1" in sent_text

    assert rep.anonymized is True
    assert "203.0.113.88" in rep.executive_summary
    assert "192.168.178.44" in rep.executive_summary
    assert "guest-phone" in rep.executive_summary
    assert "fritz-home" in rep.title


def test_sqlite_ai_reports_anonymized_migration_and_roundtrip(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    # Create legacy ai_reports table WITHOUT anonymized column
    with sqlite3.connect(db_path) as conn:
        conn.execute(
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
            )
            """
        )
        conn.execute(
            "INSERT INTO ai_reports (id, created_at, severity, title, executive_summary) VALUES (?, ?, ?, ?, ?)",
            ("legacy1", "2026-12-01T00:00:00+00:00", "INFO", "Old report", "Summary"),
        )

    store = RuntimeStore(db_path)
    legacy = store.get_ai_report("legacy1")
    assert legacy is not None
    assert legacy["anonymized"] is False

    new_id = store.insert_ai_report(
        severity="WARNING",
        title="Cloud Report",
        executive_summary="Restored summary",
        key_findings=[],
        recommended_actions=[],
        suspicious_ips=[],
        anonymized=True,
    )
    fetched = store.get_ai_report(new_id)
    assert fetched is not None
    assert fetched["anonymized"] is True


# ---------------------------------------------------------------------------
# 4. XSenseBot Bidirectional Proxy, Tool Loop & Web API Integration
# ---------------------------------------------------------------------------


def test_chat_engine_cloud_bidirectional_proxy_anthropic_and_openai(tmp_path: Path) -> None:
    store = RuntimeStore(tmp_path / "chat_anon.db")
    state_dir = tmp_path / "state"
    state_dir.mkdir(parents=True, exist_ok=True)
    (state_dir / "dhcp_leases.json").write_text(
        json.dumps(
            {
                "leases": [
                    {
                        "ip": "192.168.50.14",
                        "mac": "aa:bb:cc:dd:ee:ff",
                        "hostname": "nas-casa",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    ctx = chat_tools.ChatToolContext(
        store=store,
        loki_url="http://127.0.0.1:3100",
        config_dir=tmp_path,
        analyzer_state_dir=state_dir,
        raw_settings={
            "router_source": "pfsense",
            "ai_report_language": "English",
            "llm_anonymize_cloud_data": True,
        },
    )

    # 4a. Anthropic cloud loop with tool call + split placeholder streaming
    ant_cfg = chat_engine.ChatLlmConfig(
        provider="anthropic",
        base_url="https://api.minimax.io/anthropic",
        api_key="sk-mm-test",
        model="MiniMax-M2.5",
        timeout_seconds=30.0,
        max_tokens=2500,
        is_cloud=True,
        anonymize_active=True,
    )
    ant_bodies: list[dict[str, Any]] = []
    inspected_ips: list[str] = []

    def fake_inspect_ip(_ctx: Any, *, ip: str, hours: int = 168, include_geoip: bool = True) -> dict[str, Any]:
        inspected_ips.append(ip)
        return {
            "ip": ip,
            "hostname": "nas-casa",
            "mac": "aa:bb:cc:dd:ee:ff",
            "mac_vendor": "Synology Incorporated",
            "total_packet_hits": 7,
            "flows": [{"src_ip": ip, "dst_ip": "198.51.100.42", "dst_port": "4444"}],
        }

    ant_round1 = [
        'data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"tu_1","name":"inspect_ip","input":{"ip":"LAN-IP-1"}}}',
        'data: {"type":"message_delta","delta":{"stop_reason":"tool_use"}}',
    ]
    ant_round2 = [
        'data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}',
        'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Device HO"}}',
        'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ST-1 ("}}',
        'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"LAN-IP-1, MAC-1) hit 198.51.100.42."}}',
        'data: {"type":"message_delta","delta":{"stop_reason":"end_turn"}}',
    ]

    def fake_ant_stream(_self: Any, _method: str, _url: str, **kwargs: Any) -> _FakeAsyncStreamResponse:
        ant_bodies.append(kwargs["json"])
        if len(ant_bodies) == 1:
            return _FakeAsyncStreamResponse(200, ant_round1)
        return _FakeAsyncStreamResponse(200, ant_round2)

    history = [
        {
            "role": "user",
            "content": "Inspect nas-casa (192.168.50.14)",
            "attached_objects": [
                {
                    "kind": "device",
                    "id": "192.168.50.14",
                    "label": "nas-casa (192.168.50.14)",
                    "meta": {"ip": "192.168.50.14", "hostname": "nas-casa", "mac": "aa:bb:cc:dd:ee:ff"},
                }
            ],
        }
    ]

    async def _run_ant() -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        with (
            patch.object(chat_engine.httpx.AsyncClient, "stream", fake_ant_stream),
            patch.object(chat_tools, "build_inspect_ip", fake_inspect_ip),
        ):
            async for ev in chat_engine.stream_chat_turn(history=history, ctx=ctx, llm_cfg=ant_cfg):
                out.append(ev)
        return out

    ant_events = asyncio.run(_run_ant())
    assert len(ant_bodies) == 2

    # Outbound bodies (round 1 & round 2 tool_result) must NEVER contain real local data
    for sent in ant_bodies:
        serialized = json.dumps(sent)
        assert "192.168.50.14" not in serialized
        assert "nas-casa" not in serialized
        assert "aa:bb:cc:dd:ee:ff" not in serialized

    assert "Synology Incorporated" in json.dumps(ant_bodies[1])
    assert "198.51.100.42" in json.dumps(ant_bodies[1])

    # Local tool execution & UI tool traces receive real IP
    assert inspected_ips == ["192.168.50.14"]
    tool_done = next(e for e in ant_events if e["type"] == "tool_done")
    assert tool_done["arguments"] == {"ip": "192.168.50.14"}

    # Streamed final response is restored cleanly
    done_ev = ant_events[-1]
    assert done_ev["type"] == "done"
    assert done_ev["content"] == "Device nas-casa (192.168.50.14, aa:bb:cc:dd:ee:ff) hit 198.51.100.42."

    # 4b. OpenAI cloud loop with tool call + round-2 anonymization
    oai_cfg = chat_engine.ChatLlmConfig(
        provider="openrouter",
        base_url="https://openrouter.ai/api/v1",
        api_key="sk-or-test",
        model="google/gemini-2.5-flash",
        timeout_seconds=30.0,
        max_tokens=2500,
        is_cloud=True,
        anonymize_active=True,
    )
    oai_bodies: list[dict[str, Any]] = []
    inspected_ips.clear()

    def fake_oai_stream(_self: Any, _method: str, _url: str, **kwargs: Any) -> _FakeAsyncStreamResponse:
        oai_bodies.append(kwargs["json"])
        if len(oai_bodies) == 1:
            return _FakeAsyncStreamResponse(
                200,
                [
                    'data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c1","function":{"name":"inspect_ip","arguments":"{\\"ip\\":\\"LAN-IP-1\\"}"}}]}}]}',
                    'data: {"choices":[{"delta":{},"finish_reason":"tool_calls"}]}',
                    "data: [DONE]",
                ],
            )
        return _FakeAsyncStreamResponse(
            200,
            [
                'data: {"choices":[{"delta":{"content":"<think>check LAN-IP-1</think>Confirmed HOST-1 "}}]}',
                'data: {"choices":[{"delta":{"content":"at LAN-IP-1."}}]}',
                'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}',
                "data: [DONE]",
            ],
        )

    async def _run_oai() -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        with (
            patch.object(chat_engine.httpx.AsyncClient, "stream", fake_oai_stream),
            patch.object(chat_tools, "build_inspect_ip", fake_inspect_ip),
        ):
            async for ev in chat_engine.stream_chat_turn(
                history=[{"role": "user", "content": "Check 192.168.50.14"}],
                ctx=ctx,
                llm_cfg=oai_cfg,
            ):
                out.append(ev)
        return out

    oai_events = asyncio.run(_run_oai())
    assert inspected_ips == ["192.168.50.14"]
    for sent in oai_bodies:
        serialized = json.dumps(sent)
        assert "192.168.50.14" not in serialized
        assert "nas-casa" not in serialized
    assert oai_events[-1]["content"] == "Confirmed nas-casa at 192.168.50.14."


def test_chat_api_hybrid_cloud_local_status_and_settings_toggle(tmp_path: Path) -> None:
    chat_rate_limiter.reset()
    with ExitStack() as stack:
        app = create_app(
            db_path=tmp_path / "xsensemon.db",
            loki_url="http://127.0.0.1:3100",
            vector_template_path=REPO_ROOT / "config" / "vector" / "vector.yaml",
            vector_runtime_path=tmp_path / "runtime" / "vector.yaml",
            cert_dir=tmp_path / "certs",
            config_dir=tmp_path / "config",
            analyzer_state_dir=tmp_path / "state",
        )
        client = stack.enter_context(TestClient(app))
        boot = client.post(
            "/api/auth/bootstrap",
            json={
                "username": "admin",
                "password": "AdminPassword123!",
                "email": "admin@example.com",
                "timezone": "UTC",
                "theme": "dark",
            },
        )
        assert boot.status_code == 200

        # Default: Anthropic cloud + anonymize enabled
        cfg_res = client.get("/api/chat/config")
        assert cfg_res.status_code == 200
        data = cfg_res.json()
        assert data["is_cloud_llm"] is True
        assert data["anonymize_enabled"] is True
        assert data["anonymize_active"] is True

        # Hybrid: Analyzer remains cloud, Chatbot switches to local Ollama -> bypassed
        upd = client.put(
            "/api/settings",
            json={
                "settings": {
                    "chat_use_custom_llm": True,
                    "chat_llm_provider": "ollama",
                    "chat_llm_base_url": "http://host.docker.internal:11434/v1",
                    "chat_llm_model": "qwen2.5:14b",
                }
            },
        )
        assert upd.status_code == 200
        cfg_local = client.get("/api/chat/config").json()
        assert cfg_local["is_cloud_llm"] is False
        assert cfg_local["anonymize_enabled"] is True
        assert cfg_local["anonymize_active"] is False

        # Switch chat back to inherited cloud and disable global toggle -> inactive
        upd2 = client.put(
            "/api/settings",
            json={
                "settings": {
                    "chat_use_custom_llm": False,
                    "llm_anonymize_cloud_data": False,
                }
            },
        )
        assert upd2.status_code == 200
        cfg_off = client.get("/api/chat/config").json()
        assert cfg_off["is_cloud_llm"] is True
        assert cfg_off["anonymize_enabled"] is False
        assert cfg_off["anonymize_active"] is False


# ---------------------------------------------------------------------------
# 5. Security Auditing Privacy Log, Retention & Per-Message Chat Indicators
# ---------------------------------------------------------------------------


def test_privacy_audit_store_invariant_migrations_truncation_and_retention(tmp_path: Path) -> None:
    db_path = tmp_path / "audit_legacy.db"
    # Simulate legacy DB lacking privacy_audit_id on ai_reports and privacy_* columns on chat_messages
    with sqlite3.connect(db_path) as conn:
        conn.execute(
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
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE chat_sessions (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                title TEXT NOT NULL DEFAULT 'New chat',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE chat_messages (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                role TEXT NOT NULL,
                content TEXT NOT NULL,
                tool_calls_json TEXT NOT NULL DEFAULT '[]',
                attached_objects_json TEXT NOT NULL DEFAULT '[]',
                model_used TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            )
            """
        )

    store = RuntimeStore(db_path)
    # Hard privacy invariant: NEVER store payload for local or unmasked calls
    local_id = store.record_llm_privacy_audit(
        source="analyzer",
        actor="system",
        llm_provider="ollama",
        model_used="qwen2.5:14b",
        endpoint_host="host.docker.internal",
        is_cloud=False,
        privacy_status="local",
        entity_counts={},
        payload_sha256="a" * 64,
        sanitized_payload="SHOULD_NOT_BE_STORED_LOCAL",
    )
    unmasked_id = store.record_llm_privacy_audit(
        source="xsensebot",
        actor="admin",
        llm_provider="anthropic",
        model_used="MiniMax-M2.5",
        endpoint_host="api.minimax.io",
        is_cloud=True,
        privacy_status="unmasked",
        entity_counts={},
        payload_sha256="b" * 64,
        sanitized_payload="SHOULD_NOT_BE_STORED_UNMASKED",
    )
    oversized = "LAN-IP-1 " * 6000  # > 32 KB
    anon_id = store.record_llm_privacy_audit(
        source="xsensebot",
        actor="admin",
        llm_provider="anthropic",
        model_used="MiniMax-M2.5",
        endpoint_host="api.minimax.io",
        is_cloud=True,
        privacy_status="anonymized",
        entity_counts={"LAN-IP": 2, "HOST": 1},
        payload_sha256="c" * 64,
        sanitized_payload=oversized,
        reference_id="sess1",
    )
    expired_id = store.record_llm_privacy_audit(
        source="analyzer",
        actor="system",
        llm_provider="openrouter",
        model_used="google/gemini-2.5-flash",
        endpoint_host="openrouter.ai",
        is_cloud=True,
        privacy_status="anonymized",
        entity_counts={"HOST": 1},
        payload_sha256="d" * 64,
        sanitized_payload="HOST-1 outbound",
        timestamp=(datetime.now(tz=UTC) - timedelta(days=40)).isoformat(),
        retention_days=90,
    )

    local_rec = store.get_llm_privacy_audit(local_id)
    unmasked_rec = store.get_llm_privacy_audit(unmasked_id)
    anon_rec = store.get_llm_privacy_audit(anon_id)
    assert local_rec is not None and local_rec["sanitized_payload"] == "" and local_rec["has_payload"] is False
    assert unmasked_rec is not None and unmasked_rec["sanitized_payload"] == "" and unmasked_rec["has_payload"] is False
    assert anon_rec is not None
    assert anon_rec["has_payload"] is True
    assert anon_rec["payload_truncated"] is True
    assert len(anon_rec["sanitized_payload"]) == 32_768

    summary = store.get_llm_privacy_audit_summary()
    assert summary["total_calls"] == 4
    assert summary["cloud_anonymized"] == 2
    assert summary["cloud_unmasked"] == 1
    assert summary["local_calls"] == 1
    assert summary["total_entities_masked"] == 4

    deleted = store.prune_llm_privacy_audit(retention_days=30)
    assert deleted == 1
    assert store.get_llm_privacy_audit(expired_id) is None


def test_analyzer_run_window_records_privacy_audit_and_links_report(tmp_path: Path) -> None:
    from src import main as analyzer_main
    from src.filter_engine import ZeroTokenFilterEngine
    from src.models import NormalizedLogEvent

    store = RuntimeStore(tmp_path / "analyzer_audit.db")
    cfg = AppConfig(
        llm_provider="anthropic",
        anthropic_base_url="https://api.minimax.io/anthropic",
        anthropic_api_key="sk-mm-test",
        enable_geoip=False,
        enable_endpoint_audit=False,
        outbound_suspicious_threshold=1,
        state_file_path=tmp_path / "dedup_cache.json",
    )

    now = datetime.now(tz=UTC)
    ev = NormalizedLogEvent(
        timestamp=now - timedelta(minutes=2),
        security_tier="tier_1_outbound_suspicious",
        sub_type="outbound_blocked",
        src_ip="192.168.50.14",
        src_host="nas-casa",
        src_mac="aa:bb:cc:dd:ee:ff",
        dst_ip="198.51.100.42",
        dst_port="4444",
        proto="tcp",
        action="block",
        direction="in",
        interface="igc1",
        hit_count=3,
    )

    loki = MagicMock()
    loki.fetch_pfsense_events.return_value = [ev]
    pushed_reports: list[Any] = []
    loki.push_ai_report.side_effect = lambda rep, **_kw: pushed_reports.append(rep)
    notifier = MagicMock()

    def fake_post(_self: Any, _url: str, **_kwargs: Any) -> MagicMock:
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {
            "content": [
                {
                    "type": "text",
                    "text": json.dumps(
                        {
                            "severity": "CRITICAL",
                            "title": "Blocked outbound flow from HOST-1",
                            "executive_summary": "HOST-1 (LAN-IP-1, MAC-1) attempted 198.51.100.42.",
                            "key_findings": ["HOST-1 blocked"],
                            "recommended_actions": ["Check HOST-1"],
                            "suspicious_ips": ["LAN-IP-1", "198.51.100.42"],
                        }
                    ),
                }
            ],
            "usage": {"input_tokens": 90, "output_tokens": 45},
            "stop_reason": "end_turn",
        }
        return resp

    with patch("src.ai_analyst.Anthropic", None), patch("src.ai_analyst.httpx.Client.post", fake_post):
        analyst = AnthropicSOCAnalyst(cfg)
        engine = ZeroTokenFilterEngine(cfg)
        outcome = analyzer_main.run_analysis_window(
            config=cfg,
            loki=loki,
            filter_engine=engine,
            analyst=analyst,
            notifier=notifier,
            window_start=now - timedelta(minutes=15),
            window_end=now,
            runtime_store=store,
        )

    assert outcome is analyzer_main.CycleOutcome.COMPLETED
    reports = store.list_ai_reports(limit=10)
    assert len(reports) == 1
    rep = reports[0]
    assert rep["anonymized"] is True
    assert rep["privacy_audit_id"]
    assert "nas-casa" in rep["title"]
    assert "192.168.50.14" in rep["executive_summary"]

    audit = store.get_llm_privacy_audit(rep["privacy_audit_id"])
    assert audit is not None
    assert audit["source"] == "analyzer"
    assert audit["privacy_status"] == "anonymized"
    assert audit["reference_id"] == rep["id"]
    assert "192.168.50.14" not in audit["sanitized_payload"]
    assert "nas-casa" not in audit["sanitized_payload"]
    assert "LAN-IP-1" in audit["sanitized_payload"]
    assert "HOST-1" in audit["sanitized_payload"]
    assert len(pushed_reports) == 1


def test_privacy_audit_api_chat_history_export_csv_formula_and_rbac(tmp_path: Path) -> None:
    chat_rate_limiter.reset()
    with ExitStack() as stack:
        state_dir = tmp_path / "state"
        state_dir.mkdir(parents=True, exist_ok=True)
        (state_dir / "dhcp_leases.json").write_text(
            json.dumps(
                {
                    "leases": [
                        {
                            "ip": "192.168.50.14",
                            "mac": "aa:bb:cc:dd:ee:ff",
                            "hostname": "nas-casa",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        app = create_app(
            db_path=tmp_path / "xsensemon.db",
            loki_url="http://127.0.0.1:3100",
            vector_template_path=REPO_ROOT / "config" / "vector" / "vector.yaml",
            vector_runtime_path=tmp_path / "runtime" / "vector.yaml",
            cert_dir=tmp_path / "certs",
            config_dir=tmp_path / "config",
            analyzer_state_dir=state_dir,
        )
        admin_client = stack.enter_context(TestClient(app))
        assert (
            admin_client.post(
                "/api/auth/bootstrap",
                json={
                    "username": "admin",
                    "password": "AdminPassword123!",
                    "email": "admin@example.com",
                    "timezone": "UTC",
                    "theme": "dark",
                },
            ).status_code
            == 200
        )
        assert (
            admin_client.post(
                "/api/users",
                json={
                    "username": "auditor_ro",
                    "password": "ViewerPassword123!",
                    "email": "viewer@example.com",
                    "role": "readonly",
                    "timezone": "UTC",
                    "theme": "dark",
                },
            ).status_code
            in {200, 201}
        )
        viewer_client = stack.enter_context(TestClient(app))
        assert (
            viewer_client.post(
                "/api/auth/login",
                json={"username": "auditor_ro", "password": "ViewerPassword123!"},
            ).status_code
            == 200
        )

        # Configure cloud key + retention policy via Settings API
        upd = admin_client.put(
            "/api/settings",
            json={
                "settings": {
                    "llm_provider": "anthropic",
                    "anthropic_api_key": "sk-mm-test-key",
                    "privacy_audit_retention_days": 5000,  # clamped to 3650
                }
            },
        )
        assert upd.status_code == 200
        assert upd.json()["settings"]["privacy_audit_retention_days"] == 3650

        # Run a live XSenseBot chat turn over SSE and verify per-message metadata + audit entry
        sess_res = admin_client.post("/api/chat/sessions", json={"title": "Audit Check"})
        assert sess_res.status_code == 201
        sess_id = sess_res.json()["session"]["id"]

        def fake_ant_stream(_self: Any, _method: str, _url: str, **_kwargs: Any) -> _FakeAsyncStreamResponse:
            return _FakeAsyncStreamResponse(
                200,
                [
                    'data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}',
                    'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"HOST-1 (LAN-IP-1) looks normal."}}',
                    'data: {"type":"message_delta","delta":{"stop_reason":"end_turn"}}',
                ],
            )

        with patch.object(chat_engine.httpx.AsyncClient, "stream", fake_ant_stream):
            msg_res = admin_client.post(
                f"/api/chat/sessions/{sess_id}/messages",
                json={"content": "Check nas-casa (192.168.50.14)"},
            )
            assert msg_res.status_code == 200
            sse_body = msg_res.text

        assert "event: done" in sse_body
        sess_detail = admin_client.get(f"/api/chat/sessions/{sess_id}").json()["session"]
        assistant_msg = sess_detail["messages"][-1]
        assert assistant_msg["role"] == "assistant"
        assert assistant_msg["content"] == "nas-casa (192.168.50.14) looks normal."
        assert assistant_msg["privacy_status"] == "anonymized"
        assert "1 LAN-IP" in assistant_msg["anonymization_summary"]
        assert "1 HOST" in assistant_msg["anonymization_summary"]
        audit_id = assistant_msg["privacy_audit_id"]
        assert audit_id

        # Admin inspects Privacy Audit API
        list_res = admin_client.get("/api/privacy-audit?source=xsensebot&privacy_status=anonymized")
        assert list_res.status_code == 200
        list_data = list_res.json()
        assert list_data["retention_days"] == 3650
        assert list_data["summary"]["cloud_anonymized"] >= 1
        assert any(item["id"] == audit_id for item in list_data["items"])

        detail_res = admin_client.get(f"/api/privacy-audit/{audit_id}")
        assert detail_res.status_code == 200
        detail = detail_res.json()["item"]
        assert "192.168.50.14" not in detail["sanitized_payload"]
        assert "nas-casa" not in detail["sanitized_payload"]
        assert "LAN-IP-1" in detail["sanitized_payload"]
        assert "HOST-1" in detail["sanitized_payload"]

        # Formula-injection cell test in CSV export + JSON export
        app.state.store.record_llm_privacy_audit(
            source="analyzer",
            actor="=CMD|'/C calc'!A0",
            llm_provider="ollama",
            model_used="=local",
            endpoint_host="localhost",
            is_cloud=False,
            privacy_status="local",
            payload_sha256="e" * 64,
        )
        csv_res = admin_client.get("/api/privacy-audit/export?format=csv")
        assert csv_res.status_code == 200
        assert "text/csv" in csv_res.headers["content-type"]
        assert "'=CMD|'/C calc'!A0" in csv_res.text

        json_res = admin_client.get("/api/privacy-audit/export?format=json")
        assert json_res.status_code == 200
        exported = json.loads(json_res.text)
        assert exported["retention_days"] == 3650
        assert len(exported["records"]) >= 2

        prune_res = admin_client.post("/api/privacy-audit/prune")
        assert prune_res.status_code == 200
        assert prune_res.json()["ok"] is True

        # Readonly user MUST be blocked (403) from all Privacy Audit endpoints
        assert viewer_client.get("/api/privacy-audit").status_code == 403
        assert viewer_client.get("/api/privacy-audit/export?format=json").status_code == 403
        assert viewer_client.get(f"/api/privacy-audit/{audit_id}").status_code == 403
        assert viewer_client.post("/api/privacy-audit/prune").status_code == 403
