"""Zero-Token Telemetry Silence Watchdog ("Dead Man's Switch") engine."""

from __future__ import annotations

import logging
import re
import threading
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from runtime_store import RuntimeStore
from src.config import AppConfig
from src.notifier import NotificationDispatcher, format_duration_compact

logger = logging.getLogger(__name__)

AGENT_HOST_RE = re.compile(r"^[a-zA-Z0-9._-]{1,128}$")
DEFAULT_WATCHDOG_INTERVAL_SECONDS = 60


def parse_watched_agents(raw_csv: str) -> list[str]:
    """Parse and deduplicate comma-separated opt-in agent hostnames."""
    seen: set[str] = set()
    result: list[str] = []
    for chunk in str(raw_csv or "").split(","):
        host = chunk.strip().lower()
        if not host or not AGENT_HOST_RE.match(host) or host in seen:
            continue
        seen.add(host)
        result.append(host)
    return result


def validate_agent_hostname(host: str) -> str:
    """Normalize and validate an endpoint agent hostname for Watchdog tracking."""
    clean = str(host or "").strip().lower()
    if not clean or not AGENT_HOST_RE.match(clean):
        raise ValueError(
            "Invalid agent hostname (expected 1-128 chars of a-z, 0-9, '.', '_', '-')"
        )
    return clean


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(str(ts))
        return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
    except ValueError:
        return None


def _escape_logql_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


class TelemetryWatchdog:
    """Evaluates pipeline health and telemetry silence at 0 LLM tokens."""

    def __init__(
        self,
        store: RuntimeStore,
        loki_url: str,
        vector_url: str = "",
        *,
        loki_ready_probe: Callable[[], tuple[bool, str]] | None = None,
        vector_health_probe: Callable[[], tuple[bool, str]] | None = None,
        loki_latest_ts_probe: Callable[[str, datetime], datetime | None] | None = None,
        dispatcher_factory: Callable[[dict[str, Any]], Any] | None = None,
        started_at: datetime | None = None,
    ) -> None:
        self.store = store
        self.loki_url = loki_url.rstrip("/")
        self.vector_url = vector_url.rstrip("/")
        self._loki_ready_probe = loki_ready_probe or self._default_probe_loki_ready
        self._vector_health_probe = (
            vector_health_probe or self._default_probe_vector_health
        )
        self._loki_latest_ts_probe = (
            loki_latest_ts_probe or self._default_probe_latest_loki_timestamp
        )
        self._dispatcher_factory = (
            dispatcher_factory or self._default_dispatcher_factory
        )
        self._started_at = (started_at or datetime.now(tz=UTC)).astimezone(UTC)
        self._run_lock = threading.Lock()

    @staticmethod
    def _default_dispatcher_factory(raw_settings: dict[str, Any]) -> NotificationDispatcher:
        cfg = AppConfig.from_runtime_settings(raw_settings)
        return NotificationDispatcher.from_config(cfg)

    def _default_probe_loki_ready(self) -> tuple[bool, str]:
        try:
            resp = httpx.get(f"{self.loki_url}/ready", timeout=3.5)
            if resp.status_code == 200:
                return True, "Loki /ready 200 OK"
            return False, f"Loki /ready returned HTTP {resp.status_code}"
        except httpx.HTTPError as exc:
            return False, f"Loki unreachable: {exc}"

    def _default_probe_vector_health(self) -> tuple[bool, str]:
        if not self.vector_url:
            return True, "Vector health endpoint not configured"
        try:
            resp = httpx.get(f"{self.vector_url}/health", timeout=3.5)
            if resp.status_code == 200:
                return True, "Vector /health 200 OK"
            return False, f"Vector /health returned HTTP {resp.status_code}"
        except httpx.HTTPError as exc:
            return False, f"Vector API unreachable: {exc}"

    def _default_probe_latest_loki_timestamp(
        self, logql: str, now: datetime
    ) -> datetime | None:
        start = now - timedelta(hours=24)
        params = {
            "query": logql,
            "start": str(int(start.timestamp() * 1e9)),
            "end": str(int(now.timestamp() * 1e9)),
            "limit": 1,
            "direction": "backward",
        }
        try:
            resp = httpx.get(
                f"{self.loki_url}/loki/api/v1/query_range",
                params=params,
                timeout=5.0,
            )
            if resp.status_code != 200:
                return None
            payload = resp.json()
        except (httpx.HTTPError, ValueError):
            return None

        latest_ns: int | None = None
        for stream in payload.get("data", {}).get("result", []):
            for ts_ns_str, _ in stream.get("values", []):
                try:
                    ns = int(ts_ns_str)
                except (TypeError, ValueError):
                    continue
                if latest_ns is None or ns > latest_ns:
                    latest_ns = ns
        if latest_ns is None:
            return None
        return datetime.fromtimestamp(latest_ns / 1e9, tz=UTC)

    def _send_notification(
        self,
        raw_settings: dict[str, Any],
        *,
        event_type: str,
        severity: str,
        title: str,
        detail: str,
        target: str,
        downtime_seconds: int | None = None,
    ) -> None:
        try:
            dispatcher = self._dispatcher_factory(raw_settings)
            if dispatcher is not None and getattr(dispatcher, "is_configured", False):
                dispatcher.send_watchdog_alert(
                    event_type=event_type,
                    severity=severity,
                    title=title,
                    detail=detail,
                    target=target,
                    downtime_seconds=downtime_seconds,
                )
        except Exception as exc:  # noqa: BLE001
            logger.warning("Watchdog notification delivery error: %s", exc)

    def _apply_check_transition(
        self,
        *,
        entry: dict[str, Any],
        key: str,
        label: str,
        target: str,
        severity: str,
        healthy: bool | None,
        detail: str,
        grace_seconds: int,
        reminder_cooldown_seconds: int,
        send_recovery: bool,
        now: datetime,
        raw_settings: dict[str, Any],
        open_by_id: dict[str, dict[str, Any]],
        open_by_key: dict[str, list[dict[str, Any]]] | None = None,
    ) -> dict[str, Any]:
        """Update state machine for one check and dispatch alerts/recovery if needed."""
        now_iso = now.isoformat()
        entry["key"] = key
        entry["label"] = label
        entry["target"] = target
        entry["severity"] = severity
        entry["detail"] = detail

        # `healthy is None` means skipped/unarmed (e.g. cold-start or Loki down)
        if healthy is None:
            if entry.get("status") not in {"firing"}:
                entry["status"] = "skipped" if "Loki" in detail else "unarmed"
            return entry

        incident_id = str(entry.get("incident_id") or "")
        key_open = (open_by_key or {}).get(key, [])
        open_inc = (
            (open_by_id.get(incident_id) if incident_id else None)
            or (key_open[0] if key_open else None)
        )

        if healthy:
            entry["first_unhealthy_at"] = None
            if open_inc is not None or key_open:
                opened_dt = (
                    _parse_iso(open_inc.get("opened_at") if open_inc else None)
                    or _parse_iso(entry.get("opened_at"))
                    or now
                )
                downtime_sec = max(0, int((now - opened_dt).total_seconds()))
                self.store.resolve_watchdog_incidents_by_check_key(
                    key,
                    detail=detail,
                    resolved_at=now_iso,
                    downtime_seconds=downtime_sec,
                )
                if send_recovery:
                    self._send_notification(
                        raw_settings,
                        event_type="recovered",
                        severity=severity,
                        title=f"{label} recovered",
                        detail=detail,
                        target=target,
                        downtime_seconds=downtime_sec,
                    )
            entry["status"] = "ok"
            entry["incident_id"] = None
            entry["opened_at"] = None
            entry["last_notified_at"] = None
            return entry

        # Unhealthy path
        if open_inc is None:
            first_bad = _parse_iso(entry.get("first_unhealthy_at"))
            if first_bad is None:
                entry["first_unhealthy_at"] = now_iso
                first_bad = now
            unhealthy_for = (now - first_bad).total_seconds()
            if unhealthy_for < grace_seconds:
                entry["status"] = "grace"
                return entry

            title = f"{label} alert"
            new_id = self.store.open_watchdog_incident(
                check_key=key,
                target=target,
                severity=severity,
                title=title,
                detail=detail,
                opened_at=now_iso,
            )
            entry["status"] = "firing"
            entry["incident_id"] = new_id
            entry["opened_at"] = now_iso
            entry["last_notified_at"] = now_iso
            self._send_notification(
                raw_settings,
                event_type="firing",
                severity=severity,
                title=title,
                detail=detail,
                target=target,
            )
            return entry

        # Already firing: adopt incident_id/opened_at in case it originated from another check/duplicate
        entry["status"] = "firing"
        entry["incident_id"] = open_inc["id"]
        entry["opened_at"] = open_inc.get("opened_at") or entry.get("opened_at")
        if open_inc.get("acknowledged_at"):
            return entry
        if reminder_cooldown_seconds > 0:
            last_notif = _parse_iso(entry.get("last_notified_at")) or _parse_iso(
                open_inc.get("opened_at")
            )
            if (
                last_notif is not None
                and (now - last_notif).total_seconds() >= reminder_cooldown_seconds
            ):
                self.store.update_watchdog_incident_reminder(open_inc["id"], detail=detail)
                entry["last_notified_at"] = now_iso
                self._send_notification(
                    raw_settings,
                    event_type="reminder",
                    severity=severity,
                    title=f"{label} still unhealthy",
                    detail=detail,
                    target=target,
                )
        return entry

    def run_once(self, *, now: datetime | None = None) -> dict[str, Any]:
        """Run one deterministic Watchdog evaluation pass and persist state/incidents."""
        with self._run_lock:
            current_now = (now or datetime.now(tz=UTC)).astimezone(UTC)
            raw = self.store.get_raw_settings()
            state = self.store.get_state_blob("watchdog_state") or {}
            checks_state: dict[str, dict[str, Any]] = (
                dict(state.get("checks") or {})
                if isinstance(state.get("checks"), dict)
                else {}
            )

            enabled = bool(raw.get("watchdog_enabled", True))
            setup_done = bool(raw.get("setup_completed", False))
            watched_agents = parse_watched_agents(
                str(raw.get("watchdog_watched_agents") or "")
            )

            if not enabled or not setup_done:
                return self.get_status()

            pipeline_grace_sec = max(
                60, int(raw.get("watchdog_pipeline_grace_minutes", 5)) * 60
            )
            router_silence_sec = max(
                300, int(raw.get("watchdog_router_silence_minutes", 30)) * 60
            )
            agent_silence_sec = max(
                300, int(raw.get("watchdog_agent_silence_minutes", 30)) * 60
            )
            reminder_cooldown_sec = (
                max(0, int(raw.get("watchdog_reminder_cooldown_minutes", 360))) * 60
            )
            send_recovery = bool(raw.get("watchdog_send_recovery", True))
            router_source = str(raw.get("router_source") or "pfsense").strip().lower()

            open_incidents = self.store.get_open_watchdog_incidents()
            open_by_id = {inc["id"]: inc for inc in open_incidents}
            open_by_key: dict[str, list[dict[str, Any]]] = {}
            for inc in open_incidents:
                open_by_key.setdefault(inc["check_key"], []).append(inc)

            # 1. Loki readiness
            loki_ok, loki_detail = self._loki_ready_probe()
            checks_state["loki_health"] = self._apply_check_transition(
                entry=dict(checks_state.get("loki_health") or {}),
                key="loki_health",
                label="Grafana Loki TSDB",
                target="loki",
                severity="CRITICAL",
                healthy=loki_ok,
                detail=loki_detail,
                grace_seconds=pipeline_grace_sec,
                reminder_cooldown_seconds=reminder_cooldown_sec,
                send_recovery=send_recovery,
                now=current_now,
                raw_settings=raw,
                open_by_id=open_by_id,
                open_by_key=open_by_key,
            )

            # 2. Vector internal health
            if self.vector_url:
                vec_ok, vec_detail = self._vector_health_probe()
                checks_state["vector_health"] = self._apply_check_transition(
                    entry=dict(checks_state.get("vector_health") or {}),
                    key="vector_health",
                    label="Vector Log Pipeline",
                    target="vector",
                    severity="CRITICAL",
                    healthy=vec_ok,
                    detail=vec_detail,
                    grace_seconds=pipeline_grace_sec,
                    reminder_cooldown_seconds=reminder_cooldown_sec,
                    send_recovery=send_recovery,
                    now=current_now,
                    raw_settings=raw,
                    open_by_id=open_by_id,
                    open_by_key=open_by_key,
                )

            # 3. Analyzer heartbeat
            services_db = {
                s["service"]: s for s in self.store.list_service_statuses()
            }
            an_rec = services_db.get("analyzer")
            an_hb = _parse_iso(an_rec.get("last_heartbeat")) if an_rec else None
            if an_hb is None:
                uptime_sec = (current_now - self._started_at).total_seconds()
                an_healthy: bool | None = uptime_sec < pipeline_grace_sec
                an_detail = (
                    "Waiting for initial analyzer heartbeat"
                    if an_healthy
                    else "Analyzer has not reported a heartbeat"
                )
            else:
                an_age = max(0, int((current_now - an_hb).total_seconds()))
                an_healthy = an_age <= pipeline_grace_sec
                an_detail = (
                    f"Heartbeat {format_duration_compact(an_age)} ago"
                    if an_healthy
                    else f"Analyzer heartbeat stale ({format_duration_compact(an_age)} ago)"
                )
            checks_state["service_analyzer"] = self._apply_check_transition(
                entry=dict(checks_state.get("service_analyzer") or {}),
                key="service_analyzer",
                label="Python AI Analyzer",
                target="analyzer",
                severity="CRITICAL",
                healthy=an_healthy,
                detail=an_detail,
                grace_seconds=pipeline_grace_sec,
                reminder_cooldown_seconds=reminder_cooldown_sec,
                send_recovery=send_recovery,
                now=current_now,
                raw_settings=raw,
                open_by_id=open_by_id,
                open_by_key=open_by_key,
            )

            # 4. FRITZ!Box Collector heartbeat (only when primary router is fritzbox)
            if router_source == "fritzbox":
                fb_rec = services_db.get("fritzbox-collector")
                fb_hb = _parse_iso(fb_rec.get("last_heartbeat")) if fb_rec else None
                if fb_hb is None:
                    uptime_sec = (current_now - self._started_at).total_seconds()
                    fb_healthy: bool | None = uptime_sec < pipeline_grace_sec
                    fb_detail = (
                        "Waiting for initial FRITZ!Box collector heartbeat"
                        if fb_healthy
                        else "FRITZ!Box collector has not reported a heartbeat"
                    )
                else:
                    fb_age = max(0, int((current_now - fb_hb).total_seconds()))
                    fb_healthy = fb_age <= pipeline_grace_sec
                    fb_detail = (
                        f"Heartbeat {format_duration_compact(fb_age)} ago"
                        if fb_healthy
                        else f"FRITZ!Box collector heartbeat stale ({format_duration_compact(fb_age)} ago)"
                    )
                checks_state["service_fritzbox_collector"] = self._apply_check_transition(
                    entry=dict(checks_state.get("service_fritzbox_collector") or {}),
                    key="service_fritzbox_collector",
                    label="FRITZ!Box TR-064 Collector",
                    target="fritzbox-collector",
                    severity="CRITICAL",
                    healthy=fb_healthy,
                    detail=fb_detail,
                    grace_seconds=pipeline_grace_sec,
                    reminder_cooldown_seconds=reminder_cooldown_sec,
                    send_recovery=send_recovery,
                    now=current_now,
                    raw_settings=raw,
                    open_by_id=open_by_id,
                    open_by_key=open_by_key,
                )
            elif "service_fritzbox_collector" in checks_state:
                checks_state.pop("service_fritzbox_collector")
                self.store.resolve_watchdog_incidents_by_check_key(
                    "service_fritzbox_collector",
                    detail="Router source switched to pfSense",
                    resolved_at=current_now.isoformat(),
                    downtime_seconds=0,
                )

            # 5. Router telemetry silence (suppressed when Loki itself is down)
            router_entry = dict(checks_state.get("router_telemetry") or {})
            router_label = (
                "FRITZ!Box Telemetry Stream"
                if router_source == "fritzbox"
                else "pfSense Syslog Stream"
            )
            if not loki_ok:
                checks_state["router_telemetry"] = self._apply_check_transition(
                    entry=router_entry,
                    key="router_telemetry",
                    label=router_label,
                    target=router_source,
                    severity="CRITICAL",
                    healthy=None,
                    detail="Skipped while Loki TSDB is unreachable",
                    grace_seconds=0,
                    reminder_cooldown_seconds=reminder_cooldown_sec,
                    send_recovery=send_recovery,
                    now=current_now,
                    raw_settings=raw,
                    open_by_id=open_by_id,
                    open_by_key=open_by_key,
                )
            else:
                r_logql = (
                    '{app="fritzbox"}'
                    if router_source == "fritzbox"
                    else '{app="pfsense"}'
                )
                latest_r = self._loki_latest_ts_probe(r_logql, current_now)
                prev_r = _parse_iso(router_entry.get("last_seen_at"))
                if latest_r is not None and (prev_r is None or latest_r > prev_r):
                    router_entry["last_seen_at"] = latest_r.isoformat()
                    prev_r = latest_r

                if prev_r is None:
                    checks_state["router_telemetry"] = self._apply_check_transition(
                        entry=router_entry,
                        key="router_telemetry",
                        label=router_label,
                        target=router_source,
                        severity="CRITICAL",
                        healthy=None,
                        detail="Waiting for first router telemetry event",
                        grace_seconds=0,
                        reminder_cooldown_seconds=reminder_cooldown_sec,
                        send_recovery=send_recovery,
                        now=current_now,
                        raw_settings=raw,
                        open_by_id=open_by_id,
                        open_by_key=open_by_key,
                    )
                else:
                    silence_sec = max(0, int((current_now - prev_r).total_seconds()))
                    r_healthy = silence_sec <= router_silence_sec
                    r_detail = (
                        f"Last event {format_duration_compact(silence_sec)} ago"
                        if r_healthy
                        else f"No {router_source} telemetry received for {format_duration_compact(silence_sec)} (threshold {raw.get('watchdog_router_silence_minutes', 30)}m)"
                    )
                    checks_state["router_telemetry"] = self._apply_check_transition(
                        entry=router_entry,
                        key="router_telemetry",
                        label=router_label,
                        target=router_source,
                        severity="CRITICAL",
                        healthy=r_healthy,
                        detail=r_detail,
                        grace_seconds=0,
                        reminder_cooldown_seconds=reminder_cooldown_sec,
                        send_recovery=send_recovery,
                        now=current_now,
                        raw_settings=raw,
                        open_by_id=open_by_id,
                        open_by_key=open_by_key,
                    )

            # 6. Opt-in Endpoint Agents
            active_agent_keys = {f"agent:{h}" for h in watched_agents}
            for existing_key in list(checks_state.keys()):
                if existing_key.startswith("agent:") and existing_key not in active_agent_keys:
                    checks_state.pop(existing_key)
                    self.store.resolve_watchdog_incidents_by_check_key(
                        existing_key,
                        detail="Endpoint agent removed from Watchdog",
                        resolved_at=current_now.isoformat(),
                        downtime_seconds=0,
                    )

            for host in watched_agents:
                akey = f"agent:{host}"
                a_entry = dict(checks_state.get(akey) or {})
                if not a_entry.get("armed_at"):
                    a_entry["armed_at"] = current_now.isoformat()

                if not loki_ok:
                    checks_state[akey] = self._apply_check_transition(
                        entry=a_entry,
                        key=akey,
                        label=f"Endpoint Agent ({host})",
                        target=host,
                        severity="WARNING",
                        healthy=None,
                        detail="Skipped while Loki TSDB is unreachable",
                        grace_seconds=0,
                        reminder_cooldown_seconds=reminder_cooldown_sec,
                        send_recovery=send_recovery,
                        now=current_now,
                        raw_settings=raw,
                        open_by_id=open_by_id,
                        open_by_key=open_by_key,
                    )
                    continue

                a_logql = f'{{app="endpoint_audit", host="{_escape_logql_label(host)}"}}'
                latest_a = self._loki_latest_ts_probe(a_logql, current_now)
                prev_a = _parse_iso(a_entry.get("last_seen_at"))
                if latest_a is not None and (prev_a is None or latest_a > prev_a):
                    a_entry["last_seen_at"] = latest_a.isoformat()
                    prev_a = latest_a

                ref_dt = prev_a or _parse_iso(a_entry.get("armed_at")) or current_now
                silence_sec = max(0, int((current_now - ref_dt).total_seconds()))
                a_healthy = silence_sec <= agent_silence_sec
                if prev_a is None:
                    a_detail = (
                        f"Waiting for telemetry from {host} ({format_duration_compact(silence_sec)} elapsed)"
                        if a_healthy
                        else f"Endpoint agent '{host}' silent since opt-in ({format_duration_compact(silence_sec)})"
                    )
                else:
                    a_detail = (
                        f"Last event {format_duration_compact(silence_sec)} ago"
                        if a_healthy
                        else f"Endpoint agent '{host}' silent for {format_duration_compact(silence_sec)} (threshold {raw.get('watchdog_agent_silence_minutes', 30)}m)"
                    )
                checks_state[akey] = self._apply_check_transition(
                    entry=a_entry,
                    key=akey,
                    label=f"Endpoint Agent ({host})",
                    target=host,
                    severity="WARNING",
                    healthy=a_healthy,
                    detail=a_detail,
                    grace_seconds=0,
                    reminder_cooldown_seconds=reminder_cooldown_sec,
                    send_recovery=send_recovery,
                    now=current_now,
                    raw_settings=raw,
                    open_by_id=open_by_id,
                    open_by_key=open_by_key,
                )

            self.store.set_state_blob(
                "watchdog_state",
                {
                    "last_checked_at": current_now.isoformat(),
                    "checks": checks_state,
                },
            )
            return self.get_status()

    def clear_unwatched_agent(self, host: str) -> None:
        """Remove a host from persisted watchdog state and close any open incident."""
        clean = validate_agent_hostname(host)
        akey = f"agent:{clean}"
        with self._run_lock:
            state = self.store.get_state_blob("watchdog_state") or {}
            checks = state.get("checks")
            if isinstance(checks, dict) and akey in checks:
                checks.pop(akey, None)
                self.store.set_state_blob("watchdog_state", state)
            self.store.resolve_watchdog_incidents_by_check_key(
                akey,
                detail="Endpoint agent unwatched by administrator",
                downtime_seconds=0,
            )

    def get_status(self) -> dict[str, Any]:
        """Return persisted Watchdog status, active incidents, recent history, and config."""
        raw = self.store.get_raw_settings()
        state = self.store.get_state_blob("watchdog_state") or {}
        checks_map = state.get("checks")
        checks_list = (
            list(checks_map.values()) if isinstance(checks_map, dict) else []
        )
        open_incidents = self.store.get_open_watchdog_incidents()
        recent_incidents = self.store.list_watchdog_incidents(limit=30)
        watched_agents = parse_watched_agents(
            str(raw.get("watchdog_watched_agents") or "")
        )
        return {
            "enabled": bool(raw.get("watchdog_enabled", True)),
            "setup_completed": bool(raw.get("setup_completed", False)),
            "last_checked_at": state.get("last_checked_at"),
            "checks": checks_list,
            "active_incidents": open_incidents,
            "incidents": recent_incidents,
            "watched_agents": watched_agents,
            "config": {
                "router_silence_minutes": int(
                    raw.get("watchdog_router_silence_minutes", 30)
                ),
                "pipeline_grace_minutes": int(
                    raw.get("watchdog_pipeline_grace_minutes", 5)
                ),
                "agent_silence_minutes": int(
                    raw.get("watchdog_agent_silence_minutes", 30)
                ),
                "reminder_cooldown_minutes": int(
                    raw.get("watchdog_reminder_cooldown_minutes", 360)
                ),
                "send_recovery": bool(raw.get("watchdog_send_recovery", True)),
            },
        }
