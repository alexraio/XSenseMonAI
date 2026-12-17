"""Network inventory, Endpoint Agent status, Agent Enrollment, and Event Explorer routes."""

from __future__ import annotations

import secrets
from typing import Any

from fastapi import APIRouter, Query, Request
from runtime_store import mask_secret

from ..deps import (
    AdminUserDep,
    CurrentUserDep,
    StoreDep,
    get_analyzer_state_dir,
    get_loki_url,
    sync_vector_runtime_config,
)
from ..loki_reader import (
    fetch_discovered_devices,
    fetch_endpoint_agents,
    query_event_explorer,
)

router = APIRouter(prefix="/api/network", tags=["network"])


@router.get("/devices")
def list_devices(
    request: Request,
    _user: CurrentUserDep,
    store: StoreDep,
    hours: int = Query(default=168, ge=1, le=720),
) -> dict[str, Any]:
    raw = store.get_raw_settings()
    return fetch_discovered_devices(
        get_loki_url(request),
        get_analyzer_state_dir(request),
        hours=hours,
        enable_ptr_fallback=bool(raw.get("enable_ptr_fallback", True)),
        interface_context=str(raw.get("pfsense_interface_context") or ""),
        store=store,
    )


@router.get("/agents")
def list_endpoint_agents(
    request: Request,
    _user: CurrentUserDep,
    hours: int = Query(default=168, ge=1, le=720),
) -> dict[str, Any]:
    return fetch_endpoint_agents(get_loki_url(request), hours=hours)


@router.get("/enrollment")
def get_enrollment_info(
    request: Request,
    user: CurrentUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    raw = store.get_raw_settings()
    public_host = str(raw.get("web_public_host") or "").strip()
    if public_host:
        host_part = public_host.split(":")[0]
    elif request.url.hostname and request.url.hostname not in {"testserver", "localhost", "127.0.0.1"}:
        host_part = request.url.hostname
    else:
        host_part = "192.168.1.10"

    ingest_token = str(raw.get("endpoint_ingest_token") or "")
    return {
        "ingest_url": f"http://{host_part}:5142/v1/events",
        "suggested_host": host_part,
        "endpoint_audit_enabled": bool(raw.get("enable_endpoint_audit", True)),
        "allow_unauthenticated": bool(raw.get("endpoint_allow_unauthenticated", False)),
        "token_configured": bool(ingest_token),
        "token_masked": mask_secret(ingest_token) if ingest_token else "",
        "is_admin": user.get("role") == "admin",
    }


@router.post("/enrollment/reveal")
def reveal_enrollment_token(
    admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    raw = store.get_raw_settings()
    token = str(raw.get("endpoint_ingest_token") or "")
    store.record_audit_event(
        actor=admin["username"],
        action="endpoint_token.reveal",
        detail="Administrator revealed endpoint ingest bearer token",
    )
    return {
        "token": token,
        "token_configured": bool(token),
    }


@router.post("/enrollment/rotate")
def rotate_enrollment_token(
    request: Request,
    admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    new_token = secrets.token_hex(24)
    version = store.update_settings(
        {
            "endpoint_ingest_token": new_token,
            "endpoint_allow_unauthenticated": False,
        },
        actor=admin["username"],
    )
    vector_reloaded = sync_vector_runtime_config(request, store)
    store.record_audit_event(
        actor=admin["username"],
        action="endpoint_token.rotate",
        detail=f"Rotated endpoint ingest token (config_version={version}, vector_reloaded={vector_reloaded})",
    )
    return {
        "ok": True,
        "token": new_token,
        "token_masked": mask_secret(new_token),
        "config_version": version,
        "vector_reloaded": vector_reloaded,
    }


@router.get("/events")
def explore_events(
    request: Request,
    _user: CurrentUserDep,
    store: StoreDep,
    source: str = Query(default="all"),
    tier: str = Query(default=""),
    search: str = Query(default=""),
    minutes: int = Query(default=60, ge=5, le=1440),
    limit: int = Query(default=100, ge=10, le=500),
) -> dict[str, Any]:
    return query_event_explorer(
        get_loki_url(request),
        source=source,
        tier=tier,
        search=search,
        minutes=minutes,
        limit=limit,
        analyzer_state_dir=get_analyzer_state_dir(request),
        store=store,
    )
