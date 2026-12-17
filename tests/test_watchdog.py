"""Tests for Zero-Token Telemetry Silence Watchdog ("Dead Man's Switch")."""

from __future__ import annotations

import asyncio
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from backend.app import create_app
from backend.watchdog import TelemetryWatchdog
from fastapi.testclient import TestClient
from runtime_store import RuntimeStore
from src.config import AppConfig
from src.notifier import NotificationDispatcher


class _FakeDispatcher:
    def __init__(self) -> None:
        self.is_configured = True
        self.events: list[dict[str, Any]] = []

    def send_watchdog_alert(
        self,
        *,
        event_type: str,
        severity: str,
        title: str,
        detail: str,
        target: str,
        downtime_seconds: int | None = None,
    ) -> bool:
        self.events.append(
            {
                "event_type": event_type,
                "severity": severity,
                "title": title,
                "detail": detail,
                "target": target,
                "downtime_seconds": downtime_seconds,
            }
        )
        return True


def _setup_watchdog_store(tmp_path: Path) -> RuntimeStore:
    store = RuntimeStore(tmp_path / "xsensemon.db")
    store.update_settings(
        {
            "setup_completed": True,
            "router_source": "pfsense",
            "watchdog_enabled": True,
            "watchdog_router_silence_minutes": 30,
            "watchdog_pipeline_grace_minutes": 5,
            "watchdog_agent_silence_minutes": 30,
            "watchdog_reminder_cooldown_minutes": 360,
            "watchdog_send_recovery": True,
        },
        actor="admin",
    )
    return store


def test_watchdog_router_silence_lifecycle_and_recovery(tmp_path: Path) -> None:
    store = _setup_watchdog_store(tmp_path)
    t0 = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
    store.upsert_service_status(
        service="analyzer", status="running", applied_config_version=2, detail="ok"
    )
    # Force analyzer heartbeat timestamp to t0 via direct SQL so test clock is deterministic
    with store._connect() as conn:  # noqa: SLF001
        conn.execute(
            "UPDATE service_status SET last_heartbeat = ? WHERE service = 'analyzer'",
            (t0.isoformat(),),
        )

    dispatcher = _FakeDispatcher()
    latest_router_ts: list[datetime | None] = [None]

    wd = TelemetryWatchdog(
        store=store,
        loki_url="http://loki:3100",
        vector_url="http://vector:8686",
        loki_ready_probe=lambda: (True, "Loki ok"),
        vector_health_probe=lambda: (True, "Vector ok"),
        loki_latest_ts_probe=lambda logql, _now: (
            latest_router_ts[0] if "pfsense" in logql else None
        ),
        dispatcher_factory=lambda _raw: dispatcher,
        started_at=t0,
    )

    # 1. Cold start: no router events seen yet -> unarmed, 0 alerts
    st0 = wd.run_once(now=t0)
    assert st0["active_incidents"] == []
    assert dispatcher.events == []
    router_chk = next(c for c in st0["checks"] if c["key"] == "router_telemetry")
    assert router_chk["status"] == "unarmed"

    # 2. First router event arrives -> armed and healthy
    latest_router_ts[0] = t0 + timedelta(minutes=2)
    st1 = wd.run_once(now=t0 + timedelta(minutes=3))
    assert st1["active_incidents"] == []
    assert next(c for c in st1["checks"] if c["key"] == "router_telemetry")["status"] == "ok"

    # 3. 35 minutes pass without new router events -> fires CRITICAL alert
    with store._connect() as conn:  # noqa: SLF001
        conn.execute(
            "UPDATE service_status SET last_heartbeat = ? WHERE service = 'analyzer'",
            ((t0 + timedelta(minutes=37)).isoformat(),),
        )
    st2 = wd.run_once(now=t0 + timedelta(minutes=38))
    assert len(st2["active_incidents"]) == 1
    assert st2["active_incidents"][0]["check_key"] == "router_telemetry"
    assert st2["active_incidents"][0]["severity"] == "CRITICAL"
    assert len(dispatcher.events) == 1
    assert dispatcher.events[0]["event_type"] == "firing"

    # 4. 60 minutes later (< 360m cooldown) -> still firing, NO duplicate alert
    with store._connect() as conn:  # noqa: SLF001
        conn.execute(
            "UPDATE service_status SET last_heartbeat = ? WHERE service = 'analyzer'",
            ((t0 + timedelta(minutes=98)).isoformat(),),
        )
    wd.run_once(now=t0 + timedelta(minutes=98))
    assert len(dispatcher.events) == 1

    # 5. 361 minutes after firing -> reminder emitted
    with store._connect() as conn:  # noqa: SLF001
        conn.execute(
            "UPDATE service_status SET last_heartbeat = ? WHERE service = 'analyzer'",
            ((t0 + timedelta(minutes=400)).isoformat(),),
        )
    wd.run_once(now=t0 + timedelta(minutes=400))
    assert len(dispatcher.events) == 2
    assert dispatcher.events[1]["event_type"] == "reminder"

    # 6. Router resumes sending events -> resolved + recovery notification with downtime
    latest_router_ts[0] = t0 + timedelta(minutes=405)
    with store._connect() as conn:  # noqa: SLF001
        conn.execute(
            "UPDATE service_status SET last_heartbeat = ? WHERE service = 'analyzer'",
            ((t0 + timedelta(minutes=406)).isoformat(),),
        )
    st3 = wd.run_once(now=t0 + timedelta(minutes=406))
    assert st3["active_incidents"] == []
    assert len(dispatcher.events) == 3
    assert dispatcher.events[2]["event_type"] == "recovered"
    assert dispatcher.events[2]["downtime_seconds"] == (406 - 38) * 60
    assert st3["incidents"][0]["status"] == "resolved"


def test_watchdog_cascade_suppression_and_pipeline_grace(tmp_path: Path) -> None:
    store = _setup_watchdog_store(tmp_path)
    store.update_settings({"watchdog_watched_agents": "nas-1"}, actor="admin")
    t0 = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
    with store._connect() as conn:  # noqa: SLF001
        conn.execute(
            "INSERT INTO service_status (service, status, applied_config_version, detail, last_heartbeat) "
            "VALUES ('analyzer', 'running', 2, 'ok', ?)",
            (t0.isoformat(),),
        )

    dispatcher = _FakeDispatcher()
    loki_up = [True]

    wd = TelemetryWatchdog(
        store=store,
        loki_url="http://loki:3100",
        vector_url="http://vector:8686",
        loki_ready_probe=lambda: (loki_up[0], "Loki down" if not loki_up[0] else "Loki ok"),
        vector_health_probe=lambda: (True, "Vector ok"),
        loki_latest_ts_probe=lambda _logql, now: now,
        dispatcher_factory=lambda _raw: dispatcher,
        started_at=t0,
    )

    # Seed router and agent as healthy first
    wd.run_once(now=t0)
    assert dispatcher.events == []

    # Loki drops at t0+2m -> within 5m grace, NO alert yet
    loki_up[0] = False
    with store._connect() as conn:  # noqa: SLF001
        conn.execute(
            "UPDATE service_status SET last_heartbeat = ? WHERE service = 'analyzer'",
            ((t0 + timedelta(minutes=2)).isoformat(),),
        )
    st_grace = wd.run_once(now=t0 + timedelta(minutes=2))
    assert st_grace["active_incidents"] == []
    assert next(c for c in st_grace["checks"] if c["key"] == "loki_health")["status"] == "grace"

    # At t0+8m (6m outage >= 5m grace) -> ONLY loki_health fires; router & agent suppressed!
    with store._connect() as conn:  # noqa: SLF001
        conn.execute(
            "UPDATE service_status SET last_heartbeat = ? WHERE service = 'analyzer'",
            ((t0 + timedelta(minutes=8)).isoformat(),),
        )
    st_fire = wd.run_once(now=t0 + timedelta(minutes=8))
    assert len(st_fire["active_incidents"]) == 1
    assert st_fire["active_incidents"][0]["check_key"] == "loki_health"
    assert len(dispatcher.events) == 1


def test_watchdog_ack_mutes_reminders_and_opt_in_agent_unwatch_cleans_up(
    tmp_path: Path,
) -> None:
    store = _setup_watchdog_store(tmp_path)
    store.update_settings(
        {"watchdog_watched_agents": "nas-1", "watchdog_reminder_cooldown_minutes": 60},
        actor="admin",
    )
    t0 = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
    with store._connect() as conn:  # noqa: SLF001
        conn.execute(
            "INSERT INTO service_status (service, status, applied_config_version, detail, last_heartbeat) "
            "VALUES ('analyzer', 'running', 2, 'ok', ?)",
            ((t0 + timedelta(minutes=120)).isoformat(),),
        )

    dispatcher = _FakeDispatcher()
    agent_ts: list[datetime | None] = [t0]

    wd = TelemetryWatchdog(
        store=store,
        loki_url="http://loki:3100",
        vector_url="",
        loki_ready_probe=lambda: (True, "ok"),
        loki_latest_ts_probe=lambda logql, _now: (
            agent_ts[0] if "nas-1" in logql else t0 + timedelta(minutes=120)
        ),
        dispatcher_factory=lambda _raw: dispatcher,
        started_at=t0,
    )

    wd.run_once(now=t0 + timedelta(minutes=5))
    st_fire = wd.run_once(now=t0 + timedelta(minutes=35))
    assert len(st_fire["active_incidents"]) == 1
    inc_id = st_fire["active_incidents"][0]["id"]
    assert st_fire["active_incidents"][0]["severity"] == "WARNING"
    assert len(dispatcher.events) == 1

    # Acknowledge incident -> reminder at +110m is muted
    assert store.acknowledge_watchdog_incident(inc_id, actor="admin") is True
    wd.run_once(now=t0 + timedelta(minutes=110))
    assert len(dispatcher.events) == 1

    # Unwatching agent closes open incident and removes check
    wd.clear_unwatched_agent("nas-1")
    st_after = wd.get_status()
    assert st_after["active_incidents"] == []


def test_watchdog_telegram_and_email_delivery(monkeypatch: pytest.MonkeyPatch) -> None:
    sent_tg: list[dict[str, Any]] = []
    sent_email: list[dict[str, Any]] = []

    cfg = AppConfig(
        telegram_enabled=True,
        telegram_bot_token="123456:ABC-DEF-test-token",
        telegram_chat_id="123456789",
        email_enabled=True,
        smtp_host="smtp.example.local",
        smtp_port=25,
        smtp_security="none",
        email_from="xsensemon@example.local",
        email_to="soc@example.local",
        email_min_severity="CRITICAL",
    )

    dispatcher = NotificationDispatcher.from_config(cfg)

    def fake_tg_send(self: Any, text: str) -> bool:
        sent_tg.append({"text": text})
        return True

    def fake_email_deliver(
        self: Any, *, subject: str, plain_body: str, html_body: str
    ) -> bool:
        sent_email.append({"subject": subject, "plain": plain_body, "html": html_body})
        return True

    monkeypatch.setattr("src.notifier.TelegramNotifier._send_html_message", fake_tg_send)
    monkeypatch.setattr("src.email_notifier.EmailNotifier._deliver", fake_email_deliver)

    # WARNING suppressed for email (min=CRITICAL), delivered on Telegram
    ok_warn = dispatcher.send_watchdog_alert(
        event_type="firing",
        severity="WARNING",
        title="Endpoint Agent (nas-1) alert",
        detail="Silent for 35m",
        target="nas-1",
    )
    assert ok_warn is True
    assert len(sent_tg) == 1
    assert len(sent_email) == 0

    # Recovered always delivered on both channels
    ok_rec = dispatcher.send_watchdog_alert(
        event_type="recovered",
        severity="WARNING",
        title="Endpoint Agent (nas-1) recovered",
        detail="Last event 10s ago",
        target="nas-1",
        downtime_seconds=185,
    )
    assert ok_rec is True
    assert len(sent_tg) == 2
    assert "3m 5s" in sent_tg[1]["text"]
    assert len(sent_email) == 1
    assert "RECOVERED" in sent_email[0]["subject"]


def test_watchdog_web_api_endpoints_and_rbac(tmp_path: Path) -> None:
    app = create_app(
        db_path=tmp_path / "xsensemon.db",
        cert_dir=tmp_path / "certs",
        config_dir=tmp_path / "config",
        analyzer_state_dir=tmp_path / "state",
        static_dir=tmp_path / "static_missing",
        enable_watchdog_loop=False,
    )

    with TestClient(app) as admin:
        assert (
            admin.post(
                "/api/auth/bootstrap",
                json={"username": "admin", "password": "AdminPassword123!"},
            ).status_code
            == 200
        )
        store: RuntimeStore = app.state.store
        store.create_user(username="viewer", password="ViewerPassword123!", role="readonly")

        viewer = TestClient(app)
        assert (
            viewer.post(
                "/api/auth/login",
                json={"username": "viewer", "password": "ViewerPassword123!"},
            ).status_code
            == 200
        )

        # Viewer can read status, cannot mutate/trigger/ack
        assert viewer.get("/api/watchdog/status").status_code == 200
        assert viewer.post("/api/watchdog/check").status_code == 403
        assert (
            viewer.put("/api/watchdog/agents/nas-1", json={"watched": True}).status_code
            == 403
        )

        # Invalid hostname rejected
        assert (
            admin.put("/api/watchdog/agents/bad host!", json={"watched": True}).status_code
            == 400
        )

        # Admin toggles watched agent on & off
        res_on = admin.put("/api/watchdog/agents/NAS-1", json={"watched": True})
        assert res_on.status_code == 200
        assert res_on.json()["watched_agents"] == ["nas-1"]

        # Seed and ack an incident via API
        inc_id = store.open_watchdog_incident(
            check_key="router_telemetry",
            target="pfsense",
            severity="CRITICAL",
            title="pfSense silent",
            detail="No logs for 35m",
        )
        assert viewer.post(f"/api/watchdog/incidents/{inc_id}/ack").status_code == 403
        ack_res = admin.post(f"/api/watchdog/incidents/{inc_id}/ack")
        assert ack_res.status_code == 200
        assert store.get_open_watchdog_incidents()[0]["acknowledged_by"] == "admin"

        res_off = admin.put("/api/watchdog/agents/nas-1", json={"watched": False})
        assert res_off.status_code == 200
        assert res_off.json()["watched_agents"] == []

        # Manual check endpoint runs cleanly
        chk = admin.post("/api/watchdog/check")
        assert chk.status_code == 200
        assert "checks" in chk.json()


def test_watchdog_incident_dedup_and_self_healing(tmp_path: Path) -> None:
    store = RuntimeStore(tmp_path / "xsensemon.db")
    store.update_settings({"setup_completed": True}, actor="admin")

    first_id = store.open_watchdog_incident(
        check_key="vector_health",
        target="vector",
        severity="CRITICAL",
        title="Vector Log Pipeline alert",
        detail="Connection refused #1",
        opened_at="2026-12-17T15:21:28+00:00",
    )
    second_id = store.open_watchdog_incident(
        check_key="vector_health",
        target="vector",
        severity="CRITICAL",
        title="Vector Log Pipeline alert",
        detail="Connection refused #2",
        opened_at="2026-12-17T15:21:29+00:00",
    )
    assert second_id == first_id
    assert len(store.get_open_watchdog_incidents()) == 1
    assert store.get_open_watchdog_incidents()[0]["detail"] == "Connection refused #2"

    # Simulate pre-existing legacy duplicate row in SQLite
    with sqlite3.connect(tmp_path / "xsensemon.db") as conn:
        conn.execute(
            """
            INSERT INTO watchdog_incidents (
                id, check_key, target, severity, status, title, detail, opened_at
            ) VALUES (?, ?, ?, ?, 'firing', ?, ?, ?)
            """,
            (
                "legacydup0001",
                "vector_health",
                "vector",
                "CRITICAL",
                "Vector Log Pipeline alert",
                "Legacy duplicate",
                "2026-12-17T15:21:28+00:00",
            ),
        )
        conn.commit()
    assert len(store.get_open_watchdog_incidents()) == 2

    dispatcher = _FakeDispatcher()
    now = datetime(2026, 12, 17, 15, 30, 0, tzinfo=UTC)
    wd = TelemetryWatchdog(
        store=store,
        loki_url="http://loki:3100",
        vector_url="http://vector:8686",
        loki_ready_probe=lambda: (True, "OK"),
        vector_health_probe=lambda: (True, "Vector /health 200 OK"),
        loki_latest_ts_probe=lambda _q, _n: now,
        dispatcher_factory=lambda _raw: dispatcher,
        started_at=now - timedelta(minutes=1),
    )

    res = wd.run_once(now=now)
    assert res["active_incidents"] == []
    assert store.get_open_watchdog_incidents() == []
    resolved = [i for i in store.list_watchdog_incidents() if i["check_key"] == "vector_health"]
    assert len(resolved) == 2
    assert all(inc["status"] == "resolved" for inc in resolved)
    recovered_events = [e for e in dispatcher.events if e["event_type"] == "recovered"]
    assert len(recovered_events) == 1
    assert recovered_events[0]["target"] == "vector"


def test_dual_lifespan_guard_and_server_config(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    server_src = (repo_root / "web/backend/server.py").read_text(encoding="utf-8")
    assert 'lifespan="off"' in server_src

    app = create_app(
        db_path=tmp_path / "xsensemon.db",
        cert_dir=tmp_path / "certs",
        config_dir=tmp_path / "config",
        analyzer_state_dir=tmp_path / "state",
        static_dir=tmp_path / "static_missing",
        enable_watchdog_loop=False,
    )

    async def _exercise_nested_lifespans() -> tuple[int, int]:
        async with app.router.lifespan_context(app):
            wd1 = id(app.state.watchdog)
            async with app.router.lifespan_context(app):
                wd2 = id(app.state.watchdog)
                return wd1, wd2

    first_wd_id, second_wd_id = asyncio.run(_exercise_nested_lifespans())
    assert first_wd_id == second_wd_id


def test_docker_compose_vector_api_env() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    compose_text = (repo_root / "docker-compose.yml").read_text(encoding="utf-8")
    assert "VECTOR_API_ENABLED=true" in compose_text
    assert "VECTOR_API_ADDRESS=0.0.0.0:8686" in compose_text
