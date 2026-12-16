"""Unit and integration tests for the XSenseBot Web UI AI Assistant & SOC Tool Layer."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from contextlib import ExitStack
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from backend import chat_engine, chat_tools
from backend.app import create_app
from backend.routers.chat import chat_rate_limiter
from fastapi.testclient import TestClient
from runtime_store import RuntimeStore
from src.known_endpoint_rules import KnownEndpointRule, KnownEndpointRulesStore
from src.known_flows import KnownFlowRule, KnownFlowsStore
from src.known_fritzbox_rules import KnownFritzBoxRule, KnownFritzBoxRulesStore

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


# ---------------------------------------------------------------------------
# 1. Settings Schema, Validation & Fernet Encryption
# ---------------------------------------------------------------------------


def test_chat_settings_defaults_validation_and_fernet_encryption(tmp_path: Path) -> None:
    store = RuntimeStore(tmp_path / "settings.db")
    raw = store.get_raw_settings()
    assert raw["chat_enabled"] is True
    assert raw["chat_allow_readonly"] is False
    assert raw["chat_use_custom_llm"] is False
    assert raw["chat_llm_provider"] == "anthropic"

    with pytest.raises(ValueError, match="chat_llm_provider"):
        store.update_settings({"chat_llm_provider": "invalid-provider"}, actor="admin")

    secret_token = "sk-chat-secret-value-98765"
    store.update_settings(
        {
            "chat_use_custom_llm": True,
            "chat_llm_provider": "openrouter",
            "chat_llm_api_key": secret_token,
            "chat_llm_model": "qwen/qwen-2.5-72b-instruct",
        },
        actor="admin",
    )

    pub = store.get_public_settings()
    assert pub["has_chat_llm_api_key"] is True
    assert pub["chat_llm_api_key"] != secret_token
    assert "*" in pub["chat_llm_api_key"]
    assert store.get_raw_settings()["chat_llm_api_key"] == secret_token


# ---------------------------------------------------------------------------
# 2. SQLite Chat Sessions, Ownership Isolation & Auto-Pruning
# ---------------------------------------------------------------------------


def test_sqlite_chat_sessions_isolation_and_pruning(tmp_path: Path) -> None:
    store = RuntimeStore(tmp_path / "chat.db")
    admin = store.create_user(
        username="admin", password="AdminPassword123!", role="admin"
    )
    viewer = store.create_user(
        username="viewer", password="ViewerPassword123!", role="readonly"
    )

    # Create 32 sessions for admin -> auto-prunes to 30
    created_ids: list[str] = []
    for idx in range(32):
        sess = store.create_chat_session(admin["id"], title=f"Chat {idx}")
        created_ids.append(sess["id"])

    admin_sessions = store.list_chat_sessions(admin["id"], limit=50)
    assert len(admin_sessions) == 30
    remaining_ids = {s["id"] for s in admin_sessions}
    assert created_ids[0] not in remaining_ids
    assert created_ids[1] not in remaining_ids
    assert created_ids[-1] in remaining_ids

    # Cross-user ownership isolation
    latest_id = created_ids[-1]
    assert store.get_chat_session(latest_id, viewer["id"]) is None
    assert store.delete_chat_session(latest_id, viewer["id"]) is False

    # Append messages & auto-title update
    fresh = store.create_chat_session(admin["id"], title="New chat")
    u_msg = store.append_chat_message(
        fresh["id"],
        admin["id"],
        role="user",
        content="Investigate suspicious outbound traffic on 192.168.10.50",
        attached_objects=[{"kind": "device", "id": "192.168.10.50", "label": "nas (192.168.10.50)"}],
        auto_title="Investigate suspicious outbound traffic on 192.168.10.50",
    )
    assert u_msg["session_title"].startswith("Investigate suspicious outbound")
    store.append_chat_message(
        fresh["id"],
        admin["id"],
        role="assistant",
        content="Summary ready.",
        tool_calls=[{"call_id": "c1", "name": "inspect_ip", "ok": True, "duration_ms": 12}],
        model_used="MiniMax-M2.5",
    )

    loaded = store.get_chat_session(fresh["id"], admin["id"])
    assert loaded is not None
    assert loaded["message_count"] == 2
    assert loaded["messages"][0]["attached_objects"][0]["id"] == "192.168.10.50"
    assert loaded["messages"][1]["tool_calls"][0]["name"] == "inspect_ip"
    assert loaded["messages"][1]["model_used"] == "MiniMax-M2.5"


# ---------------------------------------------------------------------------
# 3. RBAC & Rate Limiting
# ---------------------------------------------------------------------------


def test_chat_rbac_and_rate_limiter(tmp_path: Path) -> None:
    chat_rate_limiter.reset()
    try:
        with ExitStack() as stack:
            admin_client, viewer_client, store, _, _ = _setup_app_with_admin_and_readonly(
                tmp_path, stack
            )
            store.update_settings(
                {
                    "llm_provider": "anthropic",
                    "anthropic_api_key": "sk-ant-test-key",
                    "anthropic_model": "MiniMax-M2.5",
                },
                actor="admin",
            )

            # Default: chat_enabled=True, chat_allow_readonly=False
            adm_cfg = admin_client.get("/api/chat/config").json()
            assert adm_cfg["enabled"] is True
            assert adm_cfg["allowed"] is True
            assert adm_cfg["llm_configured"] is True

            vw_cfg = viewer_client.get("/api/chat/config").json()
            assert vw_cfg["enabled"] is True
            assert vw_cfg["allowed"] is False
            assert viewer_client.get("/api/chat/sessions").status_code == 403

            # Allow readonly
            store.update_settings({"chat_allow_readonly": True}, actor="admin")
            assert viewer_client.get("/api/chat/config").json()["allowed"] is True
            assert viewer_client.get("/api/chat/sessions").status_code == 200

            # Disable globally -> blocks both admin and readonly
            store.update_settings({"chat_enabled": False}, actor="admin")
            assert admin_client.get("/api/chat/config").json()["allowed"] is False
            assert admin_client.post("/api/chat/sessions", json={"title": "t"}).status_code == 403
            assert viewer_client.get("/api/chat/sessions").status_code == 403

            # Re-enable and verify sliding-window rate limiter returns 429 after 20 requests
            store.update_settings({"chat_enabled": True}, actor="admin")
            sess_id = admin_client.post("/api/chat/sessions", json={"title": "RL"}).json()["session"]["id"]

            async def _fake_stream(**_kwargs: Any):
                yield {"type": "delta", "text": "ok"}
                yield {"type": "done", "content": "ok", "tool_calls": [], "model_used": "MiniMax-M2.5"}

            with patch("backend.routers.chat.stream_chat_turn", side_effect=_fake_stream):
                for _ in range(20):
                    r = admin_client.post(
                        f"/api/chat/sessions/{sess_id}/messages",
                        json={"content": "status?"},
                    )
                    assert r.status_code == 200

                r_limited = admin_client.post(
                    f"/api/chat/sessions/{sess_id}/messages",
                    json={"content": "one too many"},
                )
                assert r_limited.status_code == 429
    finally:
        chat_rate_limiter.reset()


# ---------------------------------------------------------------------------
# 4. Read-Only SOC Tool Layer, Dynamic Scope, Secret Isolation & Truncation
# ---------------------------------------------------------------------------


def test_chat_tools_dynamic_scope_secret_safety_and_truncation(tmp_path: Path) -> None:
    store = RuntimeStore(tmp_path / "tools.db")
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir(parents=True, exist_ok=True)

    store.update_settings(
        {
            "router_source": "pfsense",
            "anthropic_api_key": "TOP_SECRET_ANTHROPIC_KEY_XYZ",
            "llm_api_key": "TOP_SECRET_LLM_KEY_XYZ",
            "chat_llm_api_key": "TOP_SECRET_CHAT_KEY_XYZ",
            "telegram_bot_token": "999999999:SECRET_TELEGRAM_TOKEN",
            "smtp_password": "TOP_SECRET_SMTP_PASSWORD",
            "fritzbox_password": "TOP_SECRET_FRITZ_PASSWORD",
            "endpoint_ingest_token": "TOP_SECRET_ENDPOINT_TOKEN",
            "pfsense_interface_context": "igb0:WAN:192.168.1.0/24,igb1:LAN:192.168.10.0/24",
            "whitelist_internal_ips": "192.168.10.5",
        },
        actor="admin",
    )

    pfsense_names = {t.name for t in chat_tools.get_available_tools("pfsense")}
    assert {"get_pfsense_summary", "inspect_ip", "get_outbound_anomalies", "get_system_status"} <= pfsense_names
    assert "get_fritzbox_summary" not in pfsense_names

    fritzbox_names = {t.name for t in chat_tools.get_available_tools("fritzbox")}
    assert {"get_fritzbox_summary", "get_fritzbox_devices", "get_fritzbox_exposure", "get_system_status"} <= fritzbox_names
    assert "get_pfsense_summary" not in fritzbox_names

    # Populate suppression rules and an AI report
    KnownFlowsStore(file_path=cfg_dir / "known_flows.json").add_rule(
        KnownFlowRule(src_ip="192.168.10.20", dst_ip="198.51.100.10", ports=["443"], description="Backup")
    )
    KnownEndpointRulesStore(file_path=cfg_dir / "known_endpoint_rules.json").add_rule(
        KnownEndpointRule(host="nas-1", category="auth", sub_type="ssh_ok", description="Admin SSH")
    )
    KnownFritzBoxRulesStore(file_path=cfg_dir / "known_fritzbox_rules.json").add_rule(
        KnownFritzBoxRule(category="device", sub_type="device_new", mac="aa:bb:cc:dd:ee:ff", description="TV")
    )
    store.insert_ai_report(
        severity="WARNING",
        title="Test Outbound Spike",
        executive_summary="Detected outbound probe.",
        key_findings=["192.168.10.50 -> 203.0.113.5:4444"],
        recommended_actions=["Inspect host"],
        suspicious_ips=["203.0.113.5"],
        window_start=datetime.now(tz=UTC).isoformat(),
        window_end=datetime.now(tz=UTC).isoformat(),
        router_source="pfsense",
        trigger_reasons=["tier1"],
        llm_provider="anthropic",
        model_used="MiniMax-M2.5",
    )

    ctx = chat_tools.ChatToolContext(
        store=store,
        loki_url="http://127.0.0.1:3100",
        config_dir=cfg_dir,
        analyzer_state_dir=tmp_path,
        raw_settings=store.get_raw_settings(),
    )

    # Cross-scope execution is blocked safely
    blocked_res = chat_tools.execute_tool("get_fritzbox_summary", {}, ctx)
    assert "error" in blocked_res

    # Suppression rules + AI reports
    rules_res = chat_tools.execute_tool("list_active_suppression_rules", {"kind": "all"}, ctx)
    assert rules_res["known_flows"]["file_rules_count"] == 1
    assert rules_res["endpoint_rules"]["count"] == 1
    assert rules_res["fritzbox_rules"]["count"] == 1
    assert rules_res["global_whitelists"]["whitelist_internal_ips"] == "192.168.10.5"

    rep_res = chat_tools.execute_tool("get_ai_reports", {"limit": 5}, ctx)
    assert rep_res["returned"] == 1
    assert rep_res["reports"][0]["title"] == "Test Outbound Spike"

    # get_system_status must NEVER leak secrets
    with patch.object(chat_tools, "check_loki_ready", return_value=True):
        status_res = chat_tools.execute_tool("get_system_status", {}, ctx)
    serialized = json.dumps(status_res)
    for secret_str in (
        "TOP_SECRET_ANTHROPIC_KEY_XYZ",
        "TOP_SECRET_LLM_KEY_XYZ",
        "TOP_SECRET_CHAT_KEY_XYZ",
        "SECRET_TELEGRAM_TOKEN",
        "TOP_SECRET_SMTP_PASSWORD",
        "TOP_SECRET_FRITZ_PASSWORD",
        "TOP_SECRET_ENDPOINT_TOKEN",
    ):
        assert secret_str not in serialized

    # Endpoint audit summary + agents + network devices
    ep_records = [
        {
            "_timestamp_utc": datetime.now(tz=UTC).isoformat(),
            "host": "workstation-1",
            "host_os": "darwin",
            "category": "network_socket",
            "sub_type": "listen_baseline",
            "process_name": "ControlCenter",
        },
        {
            "_timestamp_utc": datetime.now(tz=UTC).isoformat(),
            "host": "workstation-1",
            "host_os": "darwin",
            "category": "auth",
            "sub_type": "ssh_failed",
            "severity": "high",
            "user": "alessio",
            "message": "Failed password",
        },
    ]
    with patch.object(chat_tools, "query_loki", return_value=ep_records):
        ep_res = chat_tools.execute_tool("get_endpoint_audit_summary", {"hours": 24}, ctx)
    assert ep_res["total_non_baseline_events"] == 1
    assert ep_res["recent_events"][0]["sub_type"] == "ssh_failed"

    with patch.object(
        chat_tools,
        "fetch_endpoint_agents",
        return_value={"loki_ready": True, "summary": {"total": 1}, "agents": [{"host": "workstation-1"}]},
    ):
        agents_res = chat_tools.execute_tool("get_endpoint_agents", {}, ctx)
        assert agents_res["agents"][0]["host"] == "workstation-1"

    with patch.object(
        chat_tools,
        "fetch_discovered_devices",
        return_value={
            "loki_ready": True,
            "devices": [
                {"ip": "192.168.10.25", "hostname": "nas-1", "mac": "24:5e:be:11:22:33", "mac_vendor": "QNAP"},
                {"ip": "192.168.10.30", "hostname": "printer", "mac": "00:11:22:33:44:55", "mac_vendor": ""},
            ],
        },
    ):
        dev_res = chat_tools.execute_tool("list_network_devices", {"query": "qnap"}, ctx)
        assert dev_res["total_matching_devices"] == 1
        assert dev_res["devices"][0]["hostname"] == "nas-1"

    # Payload truncation at 12 KB
    huge = {"items": [{"idx": i, "pad": "x" * 200} for i in range(150)]}
    truncated = chat_tools.truncate_tool_payload(huge, max_chars=12_000)
    assert truncated.get("truncated") is True
    assert len(json.dumps(truncated)) <= 12_000


# ---------------------------------------------------------------------------
# 5. Multi-Provider Chat Engine (Anthropic, OpenAI/Ollama, <think>, 400 fallback)
# ---------------------------------------------------------------------------


class _FakeAsyncStreamResponse:
    def __init__(self, status_code: int, lines: list[str], body_text: str = "") -> None:
        self.status_code = status_code
        self._lines = lines
        self._body_text = body_text

    async def __aenter__(self) -> _FakeAsyncStreamResponse:
        return self

    async def __aexit__(self, *_args: Any) -> None:
        return None

    async def aread(self) -> bytes:
        return self._body_text.encode("utf-8")

    async def aiter_lines(self) -> AsyncIterator[str]:
        for ln in self._lines:
            yield ln


def test_resolve_chat_llm_config_and_think_stripper() -> None:
    inherited = chat_engine.resolve_chat_llm_config(
        {
            "llm_provider": "ollama",
            "llm_base_url": "http://host.docker.internal:11434",
            "llm_model": "qwen2.5:14b",
            "chat_use_custom_llm": False,
        }
    )
    assert inherited.provider == "ollama"
    assert inherited.base_url == "http://host.docker.internal:11434/v1"
    assert inherited.is_custom is False
    assert chat_engine.is_chat_llm_configured(inherited) is True

    custom = chat_engine.resolve_chat_llm_config(
        {
            "llm_provider": "ollama",
            "llm_base_url": "http://host.docker.internal:11434",
            "llm_model": "qwen2.5:14b",
            "chat_use_custom_llm": True,
            "chat_llm_provider": "anthropic",
            "chat_llm_base_url": "https://api.minimax.io/anthropic/v1",
            "chat_llm_api_key": "sk-mm-key",
            "chat_llm_model": "MiniMax-M2.5",
        }
    )
    assert custom.provider == "anthropic"
    assert custom.base_url == "https://api.minimax.io/anthropic"
    assert custom.is_custom is True
    assert chat_engine.is_chat_llm_configured(custom) is True

    stripper = chat_engine.ThinkTagStripper()
    parts = ["<thi", "nk>secret internal", " reasoning</thin", "k>Hello ", "world!"]
    cleaned = "".join(stripper.feed(p) for p in parts) + stripper.flush()
    assert cleaned == "Hello world!"


def test_chat_engine_anthropic_tool_use_minimax_and_thinking_drop(tmp_path: Path) -> None:
    store = RuntimeStore(tmp_path / "ant.db")
    ctx = chat_tools.ChatToolContext(
        store=store,
        loki_url="http://127.0.0.1:3100",
        config_dir=tmp_path,
        analyzer_state_dir=tmp_path,
        raw_settings={"router_source": "pfsense", "ai_report_language": "English"},
    )
    cfg = chat_engine.ChatLlmConfig(
        provider="anthropic",
        base_url="https://api.minimax.io/anthropic",
        api_key="sk-mm-test",
        model="MiniMax-M2.5",
        timeout_seconds=30.0,
        max_tokens=2500,
    )

    seen_bodies: list[dict[str, Any]] = []

    round1_lines = [
        'data: {"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}',
        'data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"hidden"}}',
        'data: {"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"tu_1","name":"get_system_status","input":{}}}',
        'data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{}"}}',
        'data: {"type":"message_delta","delta":{"stop_reason":"tool_use"}}',
    ]
    round2_lines = [
        'data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}',
        'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"All systems "}}',
        'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"healthy."}}',
        'data: {"type":"message_delta","delta":{"stop_reason":"end_turn"}}',
    ]

    def fake_stream(_self: Any, _method: str, _url: str, **kwargs: Any) -> _FakeAsyncStreamResponse:
        seen_bodies.append(kwargs["json"])
        if len(seen_bodies) == 1:
            return _FakeAsyncStreamResponse(200, round1_lines)
        return _FakeAsyncStreamResponse(200, round2_lines)

    async def _collect() -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        with (
            patch.object(chat_engine.httpx.AsyncClient, "stream", fake_stream),
            patch.object(chat_tools, "check_loki_ready", return_value=True),
        ):
            async for ev in chat_engine.stream_chat_turn(
                history=[{"role": "user", "content": "System status?"}],
                ctx=ctx,
                llm_cfg=cfg,
            ):
                events.append(ev)
        return events

    events = asyncio.run(_collect())
    assert len(seen_bodies) == 2
    # MiniMax must NOT receive `temperature`
    assert "temperature" not in seen_bodies[0]
    assert [e["type"] for e in events] == ["tool_start", "tool_done", "delta", "delta", "done"]
    done_ev = events[-1]
    assert done_ev["content"] == "All systems healthy."
    assert "hidden" not in done_ev["content"]
    assert done_ev["tool_calls"][0]["name"] == "get_system_status"


def test_chat_engine_openai_tool_calls_unsupported_error_and_round_cap(tmp_path: Path) -> None:
    store = RuntimeStore(tmp_path / "oai.db")
    ctx = chat_tools.ChatToolContext(
        store=store,
        loki_url="http://127.0.0.1:3100",
        config_dir=tmp_path,
        analyzer_state_dir=tmp_path,
        raw_settings={"router_source": "pfsense"},
    )
    cfg = chat_engine.ChatLlmConfig(
        provider="ollama",
        base_url="http://host.docker.internal:11434/v1",
        api_key="",
        model="qwen3:8b",
        timeout_seconds=30.0,
        max_tokens=2500,
    )

    # 1. Tool call -> <think> stripped -> final answer
    calls = 0

    def fake_oai_stream(_self: Any, _method: str, _url: str, **_kwargs: Any) -> _FakeAsyncStreamResponse:
        nonlocal calls
        calls += 1
        if calls == 1:
            return _FakeAsyncStreamResponse(
                200,
                [
                    'data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c_1","function":{"name":"get_ai_reports","arguments":"{\\"limit\\":2}"}}]}}]}',
                    'data: {"choices":[{"delta":{},"finish_reason":"tool_calls"}]}',
                    "data: [DONE]",
                ],
            )
        return _FakeAsyncStreamResponse(
            200,
            [
                'data: {"choices":[{"delta":{"content":"<think>reasoning</think>No critical alerts."}}]}',
                'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}',
                "data: [DONE]",
            ],
        )

    async def _run_oai() -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        with patch.object(chat_engine.httpx.AsyncClient, "stream", fake_oai_stream):
            async for ev in chat_engine.stream_chat_turn(
                history=[{"role": "user", "content": "Any alerts?"}],
                ctx=ctx,
                llm_cfg=cfg,
            ):
                out.append(ev)
        return out

    oai_events = asyncio.run(_run_oai())
    assert oai_events[-1]["type"] == "done"
    assert oai_events[-1]["content"] == "No critical alerts."

    # 2. HTTP 400 unsupported tools error
    def fake_unsupported(_self: Any, _method: str, _url: str, **_kwargs: Any) -> _FakeAsyncStreamResponse:
        return _FakeAsyncStreamResponse(
            400, [], body_text='{"error":"registry.ollama.ai/library/tiny:latest does not support tools"}'
        )

    async def _run_unsupported() -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        with patch.object(chat_engine.httpx.AsyncClient, "stream", fake_unsupported):
            async for ev in chat_engine.stream_chat_turn(
                history=[{"role": "user", "content": "hi"}],
                ctx=ctx,
                llm_cfg=cfg,
            ):
                out.append(ev)
        return out

    err_events = asyncio.run(_run_unsupported())
    assert err_events[0]["type"] == "error"
    assert "does not support tool calling" in err_events[0]["message"]

    # 3. MAX_TOOL_ROUNDS cap + final synthesis pass + round paragraph separator
    cap_bodies: list[dict[str, Any]] = []

    def fake_infinite_tools(
        _self: Any, _method: str, _url: str, **kwargs: Any
    ) -> _FakeAsyncStreamResponse:
        cap_bodies.append(kwargs["json"])
        if kwargs["json"].get("tool_choice") == "none":
            return _FakeAsyncStreamResponse(
                200,
                [
                    'data: {"choices":[{"delta":{"content":"Final synthesized summary."}}]}',
                    'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}',
                    "data: [DONE]",
                ],
            )
        if len(cap_bodies) == 1:
            return _FakeAsyncStreamResponse(
                200,
                [
                    'data: {"choices":[{"delta":{"content":"Checking status."}}]}',
                    'data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c_loop_0","function":{"name":"get_system_status","arguments":"{}"}}]}}]}',
                    'data: {"choices":[{"delta":{},"finish_reason":"tool_calls"}]}',
                    "data: [DONE]",
                ],
            )
        return _FakeAsyncStreamResponse(
            200,
            [
                'data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c_loop","function":{"name":"get_system_status","arguments":"{}"}}]}}]}',
                'data: {"choices":[{"delta":{},"finish_reason":"tool_calls"}]}',
                "data: [DONE]",
            ],
        )

    async def _run_cap() -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        with (
            patch.object(chat_engine.httpx.AsyncClient, "stream", fake_infinite_tools),
            patch.object(chat_tools, "check_loki_ready", return_value=True),
        ):
            async for ev in chat_engine.stream_chat_turn(
                history=[{"role": "user", "content": "loop"}],
                ctx=ctx,
                llm_cfg=cfg,
            ):
                out.append(ev)
        return out

    cap_events = asyncio.run(_run_cap())
    assert cap_events[-1]["type"] == "done"
    assert len(cap_events[-1]["tool_calls"]) == chat_engine.MAX_TOOL_ROUNDS
    assert len(cap_bodies) == chat_engine.MAX_TOOL_ROUNDS + 1
    assert cap_bodies[-1]["tool_choice"] == "none"
    assert "Reached maximum tool lookup depth" not in cap_events[-1]["content"]
    assert cap_events[-1]["content"] == "Checking status.\n\nFinal synthesized summary."


# ---------------------------------------------------------------------------
# 6. End-to-End FastAPI Routes (/objects, SSE /messages, /chat-llm/test)
# ---------------------------------------------------------------------------


def test_fastapi_chat_objects_sse_stream_and_chat_llm_test(tmp_path: Path) -> None:
    chat_rate_limiter.reset()
    try:
        with ExitStack() as stack:
            admin_client, _viewer, store, _, _ = _setup_app_with_admin_and_readonly(
                tmp_path, stack
            )
            store.update_settings(
                {
                    "llm_provider": "anthropic",
                    "anthropic_api_key": "sk-ant-valid",
                    "anthropic_model": "MiniMax-M2.5",
                },
                actor="admin",
            )
            store.insert_ai_report(
                severity="CRITICAL",
                title="Lateral SSH Attempt",
                executive_summary="Blocked SSH.",
                key_findings=["192.168.10.40 -> 192.168.10.1:22"],
                recommended_actions=["Isolate host"],
                suspicious_ips=["192.168.10.40"],
                window_start=datetime.now(tz=UTC).isoformat(),
                window_end=datetime.now(tz=UTC).isoformat(),
                router_source="pfsense",
                trigger_reasons=["tier1"],
                llm_provider="anthropic",
                model_used="MiniMax-M2.5",
            )

            with (
                patch(
                    "backend.routers.chat.fetch_discovered_devices",
                    return_value={
                        "devices": [
                            {"ip": "192.168.10.40", "hostname": "dev-laptop", "mac": "02:42:ac:11:00:02", "mac_vendor": "Docker Container"}
                        ]
                    },
                ),
                patch(
                    "backend.routers.chat.fetch_endpoint_agents",
                    return_value={
                        "agents": [
                            {"host": "macbook-pro", "os": "darwin", "status": "online", "ips": ["192.168.10.45"]}
                        ]
                    },
                ),
            ):
                obj_resp = admin_client.get("/api/chat/objects?q=dev-laptop")
                assert obj_resp.status_code == 200
                objs = obj_resp.json()["objects"]
                assert len(objs) == 1
                assert objs[0]["kind"] == "device"

                all_objs = admin_client.get("/api/chat/objects").json()["objects"]
                assert {o["kind"] for o in all_objs} == {"device", "endpoint", "report"}

            sess = admin_client.post("/api/chat/sessions", json={"title": "New chat"}).json()["session"]

            async def _mock_stream(**_kwargs: Any):
                yield {"type": "tool_start", "call_id": "t1", "name": "inspect_ip", "arguments": {"ip": "192.168.10.40"}}
                yield {"type": "tool_done", "call_id": "t1", "name": "inspect_ip", "arguments": {"ip": "192.168.10.40"}, "duration_ms": 15, "ok": True, "summary": "4 hits"}
                yield {"type": "delta", "text": "Host dev-laptop had 4 hits."}
                yield {
                    "type": "done",
                    "content": "Host dev-laptop had 4 hits.",
                    "tool_calls": [{"call_id": "t1", "name": "inspect_ip", "arguments": {"ip": "192.168.10.40"}, "duration_ms": 15, "ok": True, "summary": "4 hits"}],
                    "model_used": "MiniMax-M2.5",
                }

            with patch("backend.routers.chat.stream_chat_turn", side_effect=_mock_stream):
                sse_resp = admin_client.post(
                    f"/api/chat/sessions/{sess['id']}/messages",
                    json={
                        "content": "Check dev-laptop",
                        "attached_objects": [{"kind": "device", "id": "192.168.10.40", "label": "dev-laptop (192.168.10.40)"}],
                    },
                )
            assert sse_resp.status_code == 200
            assert "text/event-stream" in sse_resp.headers["content-type"]
            body = sse_resp.text
            assert "event: session" in body
            assert "event: tool_start" in body
            assert "event: tool_done" in body
            assert "event: delta" in body
            assert "event: done" in body

            detail = admin_client.get(f"/api/chat/sessions/{sess['id']}").json()["session"]
            assert detail["title"] == "Check dev-laptop"
            assert detail["message_count"] == 2
            assert detail["messages"][1]["content"] == "Host dev-laptop had 4 hits."

            # Test /api/discovery/chat-llm/test uses stored chat_llm_api_key when masked
            store.update_settings({"chat_llm_api_key": "sk-stored-chat-key"}, actor="admin")
            with patch(
                "backend.routers.discovery.test_llm_connection",
                return_value={"ok": True, "message": "Connected", "models": []},
            ) as mock_test:
                test_resp = admin_client.post(
                    "/api/discovery/chat-llm/test",
                    json={
                        "provider": "openrouter",
                        "base_url": "https://openrouter.ai/api/v1",
                        "api_key": "",
                        "model": "qwen/qwen-2.5-72b-instruct",
                        "max_tokens": 2500,
                    },
                )
            assert test_resp.status_code == 200
            assert test_resp.json()["ok"] is True
            assert mock_test.call_args.kwargs["api_key"] == "sk-stored-chat-key"
    finally:
        chat_rate_limiter.reset()


def test_openai_base_url_normalization_and_lm_studio_error_guard() -> None:
    from unittest.mock import MagicMock

    from backend.discovery_service import test_llm_connection
    from src.config import normalize_openai_base_url

    assert (
        normalize_openai_base_url("http://192.168.1.50:1234", provider="openai")
        == "http://192.168.1.50:1234/v1"
    )
    assert (
        normalize_openai_base_url("http://192.168.1.50:1234/models", provider="openai")
        == "http://192.168.1.50:1234/v1"
    )
    assert (
        normalize_openai_base_url("https://proxy.example.com/custom/api", provider="openai")
        == "https://proxy.example.com/custom/api"
    )

    seen_urls: list[str] = []

    def fake_get_ok(url: str, **_kwargs: Any) -> MagicMock:
        seen_urls.append(url)
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {"data": [{"id": "google/gemma-4-12b"}]}
        return resp

    mock_client = MagicMock()
    mock_client.__enter__.return_value.get.side_effect = fake_get_ok
    with patch("backend.discovery_service.httpx.Client", return_value=mock_client):
        res = test_llm_connection(
            provider="openai",
            base_url="http://192.168.1.50:1234",
            api_key="",
            model="google/gemma-4-12b",
        )
    assert seen_urls == ["http://192.168.1.50:1234/v1/models"]
    assert res["ok"] is True
    assert res["models"] == ["google/gemma-4-12b"]

    # Guard against LM Studio HTTP 200 with JSON error payload
    def fake_get_err_200(_url: str, **_kwargs: Any) -> MagicMock:
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {"error": "Unexpected endpoint or method."}
        return resp

    mock_client_err = MagicMock()
    mock_client_err.__enter__.return_value.get.side_effect = fake_get_err_200
    with patch("backend.discovery_service.httpx.Client", return_value=mock_client_err):
        err_res = test_llm_connection(
            provider="openai",
            base_url="http://192.168.1.50:1234",
            api_key="",
            model="google/gemma-4-12b",
        )
    assert err_res["ok"] is False
    assert "Unexpected endpoint or method" in err_res["message"]
