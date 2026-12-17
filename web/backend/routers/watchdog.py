"""Watchdog status, manual check trigger, incident acknowledgment, and opt-in agent routes."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Request, status
from pydantic import BaseModel

from ..deps import AdminUserDep, CurrentUserDep, StoreDep
from ..watchdog import TelemetryWatchdog, parse_watched_agents, validate_agent_hostname

router = APIRouter(prefix="/api/watchdog", tags=["watchdog"])


class ToggleWatchedAgentPayload(BaseModel):
    watched: bool


def _get_watchdog(request: Request, store: StoreDep) -> TelemetryWatchdog:
    wd = getattr(request.app.state, "watchdog", None)
    if wd is None:
        loki_url = str(getattr(request.app.state, "loki_url", "http://loki:3100"))
        vector_url = str(getattr(request.app.state, "vector_url", ""))
        wd = TelemetryWatchdog(store=store, loki_url=loki_url, vector_url=vector_url)
        request.app.state.watchdog = wd
    return wd


@router.get("/status")
def get_watchdog_status(
    request: Request,
    _user: CurrentUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    return _get_watchdog(request, store).get_status()


@router.post("/check")
def run_watchdog_check_now(
    request: Request,
    admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    wd = _get_watchdog(request, store)
    result = wd.run_once()
    store.record_audit_event(
        actor=admin["username"],
        action="watchdog.manual_check",
        detail=f"Manual Watchdog check executed (active_incidents={len(result.get('active_incidents', []))})",
    )
    return result


@router.post("/incidents/{incident_id}/ack")
def acknowledge_incident(
    incident_id: str,
    admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    ok = store.acknowledge_watchdog_incident(incident_id, actor=admin["username"])
    if not ok:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Active watchdog incident not found",
        )
    store.record_audit_event(
        actor=admin["username"],
        action="watchdog.ack_incident",
        detail=f"Acknowledged watchdog incident {incident_id}",
    )
    return {"ok": True, "incident_id": incident_id}


@router.put("/agents/{host}")
def set_watched_agent(
    host: str,
    payload: ToggleWatchedAgentPayload,
    request: Request,
    admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    try:
        clean_host = validate_agent_hostname(host)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    raw = store.get_raw_settings()
    current = parse_watched_agents(str(raw.get("watchdog_watched_agents") or ""))
    if payload.watched:
        if clean_host not in current:
            current.append(clean_host)
    else:
        current = [h for h in current if h != clean_host]

    store.update_settings(
        {"watchdog_watched_agents": ",".join(current)},
        actor=admin["username"],
    )
    wd = _get_watchdog(request, store)
    if not payload.watched:
        wd.clear_unwatched_agent(clean_host)

    store.record_audit_event(
        actor=admin["username"],
        action="watchdog.agent_toggle",
        detail=f"Endpoint agent '{clean_host}' watchdog={'enabled' if payload.watched else 'disabled'}",
    )
    return {
        "ok": True,
        "host": clean_host,
        "watched": payload.watched,
        "watched_agents": current,
    }
