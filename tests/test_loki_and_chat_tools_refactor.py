"""Characterization tests locking Loki transport, backfill, and chat_tools facade contracts."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import httpx
import pytest
from backend import chat_tools, loki_reader
from runtime_store import RuntimeStore


def test_loki_reader_check_loki_ready_status_and_errors() -> None:
    """Verify check_loki_ready handles HTTP 200, non-200, and httpx transport errors."""
    ok_resp = MagicMock(status_code=200)
    ok_client = MagicMock()
    ok_client.__enter__.return_value.get.return_value = ok_resp

    with patch("httpx.Client", return_value=ok_client):
        assert loki_reader.check_loki_ready("http://127.0.0.1:3100/") is True
        ok_client.__enter__.return_value.get.assert_called_once_with("http://127.0.0.1:3100/ready")

    fail_resp = MagicMock(status_code=503)
    fail_client = MagicMock()
    fail_client.__enter__.return_value.get.return_value = fail_resp

    with patch("httpx.Client", return_value=fail_client):
        assert loki_reader.check_loki_ready("http://127.0.0.1:3100") is False

    err_client = MagicMock()
    err_client.__enter__.return_value.get.side_effect = httpx.ConnectError("connection refused")

    with patch("httpx.Client", return_value=err_client):
        assert loki_reader.check_loki_ready("http://127.0.0.1:3100") is False


def test_loki_reader_query_loki_range_params_and_result() -> None:
    """Verify _query_loki_range forwards nanosecond bounds, backward direction, and returns result."""
    start = datetime(2026, 12, 18, 10, 0, tzinfo=UTC)
    end = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
    expected_streams = [{"stream": {"app": "pfsense"}, "values": [["1797595200000000000", "{}"]]}]

    resp = MagicMock()
    resp.raise_for_status.return_value = None
    resp.json.return_value = {"status": "success", "data": {"result": expected_streams}}
    client = MagicMock()
    client.__enter__.return_value.get.return_value = resp

    with patch("httpx.Client", return_value=client):
        result = loki_reader._query_loki_range(
            "http://127.0.0.1:3100/",
            '{app="pfsense"}',
            start,
            end,
            limit=250,
            timeout=7.5,
        )

    assert result == expected_streams
    client.__enter__.return_value.get.assert_called_once_with(
        "http://127.0.0.1:3100/loki/api/v1/query_range",
        params={
            "query": '{app="pfsense"}',
            "start": str(int(start.timestamp() * 1e9)),
            "end": str(int(end.timestamp() * 1e9)),
            "limit": 250,
            "direction": "backward",
        },
    )


def test_loki_reader_backfill_reports_from_loki_idempotent_and_safe(
    tmp_path: Path,
    monkeypatch: Any,
) -> None:
    """Verify backfill_reports_from_loki handles unready Loki, malformed JSON, and idempotency."""
    store = RuntimeStore(db_path=tmp_path / "xsensemon.db")

    monkeypatch.setattr(loki_reader, "check_loki_ready", lambda _url: False)
    assert loki_reader.backfill_reports_from_loki("http://127.0.0.1:3100", store) == 0

    ts_pf = "1797595200000000000"
    ts_fb = "1797595500000000000"
    streams = [
        {
            "stream": {"app": "pfsense", "security_tier": "ai_report"},
            "values": [
                [
                    ts_pf,
                    json.dumps(
                        {
                            "title": "Outbound Spike from host-1",
                            "severity": "WARNING",
                            "executive_summary": "Traffic observed from 192.168.10.25",
                            "key_findings": ["192.168.10.25 -> 198.51.100.10:8443"],
                            "recommended_actions": ["Review flow on host-1"],
                            "suspicious_ips": ["198.51.100.10"],
                            "model_used": "test-model",
                            "input_tokens": 120,
                            "output_tokens": 45,
                        }
                    ),
                ],
                ["1797595260000000000", "not-valid-json"],
            ],
        },
        {
            "stream": {"app": "fritzbox", "security_tier": "ai_report"},
            "values": [
                [
                    ts_fb,
                    json.dumps(
                        {
                            "title": "New Guest Device",
                            "severity": "INFO",
                            "executive_summary": "Guest joined 192.168.178.44",
                            "suspicious_ips": ["203.0.113.15"],
                        }
                    ),
                ]
            ],
        },
    ]

    monkeypatch.setattr(loki_reader, "check_loki_ready", lambda _url: True)
    monkeypatch.setattr(loki_reader, "_query_loki_range", lambda *_args, **_kwargs: streams)

    inserted_first = loki_reader.backfill_reports_from_loki("http://127.0.0.1:3100", store, hours=24)
    assert inserted_first == 2

    pf_id = "loki_" + hashlib.sha1(f"{ts_pf}:Outbound Spike from host-1".encode()).hexdigest()[:12]
    fb_id = "loki_" + hashlib.sha1(f"{ts_fb}:New Guest Device".encode()).hexdigest()[:12]
    pf_rep = store.get_ai_report(pf_id)
    fb_rep = store.get_ai_report(fb_id)
    assert pf_rep is not None
    assert pf_rep["router_source"] == "pfsense"
    assert pf_rep["severity"] == "WARNING"
    assert pf_rep["is_read"] is True
    assert fb_rep is not None
    assert fb_rep["router_source"] == "fritzbox"

    inserted_second = loki_reader.backfill_reports_from_loki("http://127.0.0.1:3100", store, hours=24)
    assert inserted_second == 0


def test_chat_tools_query_loki_flattens_and_raises_on_http_error() -> None:
    """Verify chat_tools.query_loki sends Accept header, flattens lines, and wraps HTTP errors."""
    ts_ns = str(int(datetime(2026, 12, 18, 11, 0, tzinfo=UTC).timestamp() * 1e9))
    resp = MagicMock()
    resp.raise_for_status.return_value = None
    resp.json.return_value = {
        "data": {
            "result": [
                {
                    "stream": {"app": "pfsense", "security_tier": "tier_1_outbound_suspicious"},
                    "values": [
                        [ts_ns, json.dumps({"src_ip": "192.168.10.25", "dst_ip": "198.51.100.20"})],
                        [ts_ns, "plain-syslog-line"],
                    ],
                }
            ]
        }
    }
    client = MagicMock()
    client.__enter__.return_value.get.return_value = resp

    with patch("httpx.Client", return_value=client):
        rows = chat_tools.query_loki(
            "http://127.0.0.1:3100/",
            '{app="pfsense"}',
            hours=12,
            limit=50,
        )

    call_kwargs = client.__enter__.return_value.get.call_args.kwargs
    assert call_kwargs["headers"] == {"Accept": "application/json"}
    assert len(rows) == 2
    assert rows[0]["src_ip"] == "192.168.10.25"
    assert rows[0]["security_tier"] == "tier_1_outbound_suspicious"
    assert rows[0]["_timestamp_utc"].startswith("2026-12-18T11:00:00")
    assert rows[1]["raw_log"] == "plain-syslog-line"
    assert rows[1]["security_tier"] == "tier_1_outbound_suspicious"

    err_client = MagicMock()
    err_client.__enter__.return_value.get.side_effect = httpx.ConnectError("boom")
    with patch("httpx.Client", return_value=err_client), pytest.raises(chat_tools.LokiQueryError):
        chat_tools.query_loki("http://127.0.0.1:3100", '{app="pfsense"}')


def test_chat_tools_query_loki_paginated_respects_patch_and_steps_backward() -> None:
    """Verify query_loki_paginated hits cap on max_pages=1 and steps end_ns backward across pages."""
    now = datetime.now(tz=UTC)
    page1 = [
        {"_timestamp_utc": (now - timedelta(minutes=10)).isoformat(), "id": 1},
        {"_timestamp_utc": (now - timedelta(minutes=20)).isoformat(), "id": 2},
    ]
    page2 = [
        {"_timestamp_utc": (now - timedelta(minutes=30)).isoformat(), "id": 3},
    ]

    with patch.object(chat_tools, "query_loki", return_value=page1):
        recs_capped, hit_cap = chat_tools.query_loki_paginated(
            "http://127.0.0.1:3100",
            '{app="pfsense"}',
            hours=2,
            page_limit=2,
            max_pages=1,
        )
    assert len(recs_capped) == 2
    assert hit_cap is True

    calls: list[dict[str, Any]] = []

    def fake_query(_url: str, _logql: str, **kwargs: Any) -> list[dict[str, Any]]:
        calls.append(kwargs)
        return page1 if len(calls) == 1 else page2

    with patch.object(chat_tools, "query_loki", side_effect=fake_query):
        recs_full, hit_cap_full = chat_tools.query_loki_paginated(
            "http://127.0.0.1:3100",
            '{app="pfsense"}',
            hours=2,
            page_limit=2,
            max_pages=4,
        )

    assert len(recs_full) == 3
    assert hit_cap_full is False
    assert len(calls) == 2
    expected_oldest_ns = int(datetime.fromisoformat(page1[1]["_timestamp_utc"]).timestamp() * 1e9)
    assert calls[1]["end_ns"] <= expected_oldest_ns - 1

    with patch.object(chat_tools, "query_loki", side_effect=[page1, []]):
        recs_empty_stop, hit_cap_empty = chat_tools.query_loki_paginated(
            "http://127.0.0.1:3100",
            '{app="pfsense"}',
            hours=2,
            page_limit=2,
            max_pages=4,
        )
    assert len(recs_empty_stop) == 2
    assert hit_cap_empty is False


def test_chat_tools_execute_tool_error_paths(tmp_path: Path) -> None:
    """Verify execute_tool returns structured error payloads for scope, validation, and Loki errors."""
    store = RuntimeStore(db_path=tmp_path / "xsensemon.db")
    ctx = chat_tools.ChatToolContext(
        store=store,
        loki_url="http://127.0.0.1:3100",
        config_dir=tmp_path / "cfg",
        analyzer_state_dir=tmp_path / "state",
        raw_settings={"router_source": "pfsense"},
    )

    unknown = chat_tools.execute_tool("nonexistent_tool", {}, ctx)
    assert "error" in unknown

    out_of_scope = chat_tools.execute_tool("get_fritzbox_summary", {}, ctx)
    assert "not available" in out_of_scope["error"]

    bad_ip = chat_tools.execute_tool("inspect_ip", {"ip": "not-an-ip"}, ctx)
    assert "Invalid IP address" in bad_ip["error"]

    with patch.object(
        chat_tools, "query_loki", side_effect=chat_tools.LokiQueryError("loki unreachable")
    ):
        loki_err = chat_tools.execute_tool("inspect_ip", {"ip": "198.51.100.10"}, ctx)
    assert loki_err == {"error": "loki unreachable"}
