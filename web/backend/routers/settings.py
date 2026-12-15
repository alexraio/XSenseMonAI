"""Settings, Setup Wizard completion, System Health, TLS, and Backup routes."""

from __future__ import annotations

import secrets
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, HTTPException, Request, status
from pydantic import BaseModel
from runtime_store import SPECS_BY_KEY

from ..deps import (
    AdminUserDep,
    CurrentUserDep,
    StoreDep,
    get_cert_dir,
    get_loki_url,
    get_vector_paths,
    sync_vector_runtime_config,
)
from ..loki_reader import check_loki_ready
from ..tls import ensure_tls_certificate, inspect_tls_certificate

router = APIRouter(prefix="/api", tags=["settings"])


class SettingsUpdatePayload(BaseModel):
    settings: dict[str, Any]


def _normalize_double_nat_settings(updates: dict[str, Any], current: dict[str, Any]) -> None:
    """Ensure pfSense Double-NAT DMZ WAN interface & subnet context are consistently mapped."""
    router_src = str(updates.get("router_source") or current.get("router_source") or "pfsense")
    if router_src != "pfsense":
        return

    dmz_enabled = bool(
        updates.get("pfsense_double_nat_dmz")
        if "pfsense_double_nat_dmz" in updates
        else current.get("pfsense_double_nat_dmz", False)
    )
    dmz_subnet = str(
        updates.get("pfsense_dmz_subnet")
        if "pfsense_dmz_subnet" in updates
        else current.get("pfsense_dmz_subnet", "")
    ).strip()

    if not dmz_enabled or not dmz_subnet:
        return

    wan_csv = str(
        updates.get("pfsense_wan_interfaces")
        if "pfsense_wan_interfaces" in updates
        else current.get("pfsense_wan_interfaces", "wan,igb0,em0,vtnet0,pppoe0,ix0,re0,igc0")
    )
    wan_list = [w.strip().lower() for w in wan_csv.split(",") if w.strip()]
    primary_wan = wan_list[0] if wan_list else "wan"

    iface_ctx = str(
        updates.get("pfsense_interface_context")
        if "pfsense_interface_context" in updates
        else current.get("pfsense_interface_context", "")
    ).strip()
    entries = [e.strip() for e in iface_ctx.split(",") if e.strip()]
    has_wan_ctx = any(
        e.split(":")[0].strip().lower() in wan_list
        or (len(e.split(":")) >= 2 and e.split(":")[1].strip().upper() == "WAN")
        for e in entries
    )
    if not has_wan_ctx:
        entries.insert(0, f"{primary_wan}:WAN:{dmz_subnet}")
        updates["pfsense_interface_context"] = ",".join(entries)


def _strip_masked_secrets(updates: dict[str, Any]) -> dict[str, Any]:
    cleaned: dict[str, Any] = {}
    for key, val in updates.items():
        if key.startswith("clear_"):
            continue
        spec = SPECS_BY_KEY.get(key)
        if spec is None:
            raise ValueError(f"Unknown setting key: '{key}'")
        if spec.is_secret:
            if val is None:
                continue
            val_str = str(val)
            if "*" in val_str or val_str == "":
                continue
        cleaned[key] = val
    return cleaned


@router.get("/settings")
def get_settings(
    _admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    return {
        "config_version": store.get_config_version(),
        "settings": store.get_public_settings(),
    }


@router.put("/settings")
def update_settings(
    payload: SettingsUpdatePayload,
    request: Request,
    admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    current = store.get_raw_settings()
    try:
        cleaned = _strip_masked_secrets(payload.settings)
        for key, val in payload.settings.items():
            if key.startswith("clear_") and val is True:
                target_key = key[len("clear_") :]
                if target_key in SPECS_BY_KEY and SPECS_BY_KEY[target_key].is_secret:
                    cleaned[target_key] = ""
        _normalize_double_nat_settings(cleaned, current)
        version = store.update_settings(cleaned, actor=admin["username"])
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    vector_reloaded = sync_vector_runtime_config(request, store)
    return {
        "config_version": version,
        "vector_reloaded": vector_reloaded,
        "settings": store.get_public_settings(),
    }


@router.post("/wizard/complete")
def complete_wizard(
    payload: SettingsUpdatePayload,
    request: Request,
    admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    current = store.get_raw_settings()
    try:
        cleaned = _strip_masked_secrets(payload.settings)
        _normalize_double_nat_settings(cleaned, current)
        merged = {**current, **cleaned}

        if not merged.get("endpoint_ingest_token"):
            cleaned["endpoint_ingest_token"] = secrets.token_hex(24)
        if not merged.get("fritzbox_ingest_token"):
            cleaned["fritzbox_ingest_token"] = secrets.token_hex(24)

        cleaned["setup_completed"] = True
        version = store.update_settings(cleaned, actor=admin["username"])
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    vector_reloaded = sync_vector_runtime_config(request, store)
    return {
        "ok": True,
        "config_version": version,
        "vector_reloaded": vector_reloaded,
        "settings": store.get_public_settings(),
    }


@router.get("/system/status")
def get_system_status(
    request: Request,
    _user: CurrentUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    loki_url = get_loki_url(request)
    loki_ready = check_loki_ready(loki_url)
    cfg_ver = store.get_config_version()
    raw = store.get_raw_settings()
    _, vector_runtime = get_vector_paths(request)
    vector_ready = bool(vector_runtime and vector_runtime.is_file())

    services_db = {item["service"]: item for item in store.list_service_statuses()}
    now = datetime.now(tz=UTC)

    def _service_entry(name: str, fallback_status: str, fallback_detail: str) -> dict[str, Any]:
        rec = services_db.get(name)
        if rec is None:
            return {
                "service": name,
                "status": fallback_status,
                "applied_config_version": 0,
                "in_sync": False,
                "detail": fallback_detail,
                "last_heartbeat": None,
            }
        hb_str = rec.get("last_heartbeat")
        stale = False
        if hb_str:
            try:
                hb_dt = datetime.fromisoformat(hb_str)
                stale = (now - hb_dt).total_seconds() > 60
            except ValueError:
                stale = True
        applied_ver = int(rec.get("applied_config_version") or 0)
        return {
            "service": name,
            "status": "stale" if stale else rec["status"],
            "applied_config_version": applied_ver,
            "in_sync": applied_ver == cfg_ver,
            "detail": rec.get("detail") or "",
            "last_heartbeat": hb_str,
        }

    services = [
        {
            "service": "web",
            "status": "running",
            "applied_config_version": cfg_ver,
            "in_sync": True,
            "detail": f"HTTP 8080{' + HTTPS 8443' if raw.get('web_https_enabled', True) else ''}",
            "last_heartbeat": now.isoformat(),
        },
        {
            "service": "loki",
            "status": "running" if loki_ready else "offline",
            "applied_config_version": cfg_ver,
            "in_sync": loki_ready,
            "detail": "Ready (TSDB store)" if loki_ready else "Waiting for Loki /ready",
            "last_heartbeat": now.isoformat() if loki_ready else None,
        },
        {
            "service": "vector",
            "status": "running" if vector_ready else "pending",
            "applied_config_version": cfg_ver if vector_ready else 0,
            "in_sync": vector_ready,
            "detail": "Auto-reload (--watch-config)" if vector_ready else "Runtime config pending",
            "last_heartbeat": now.isoformat() if vector_ready else None,
        },
        _service_entry("analyzer", "starting", "Waiting for analyzer heartbeat"),
        _service_entry("fritzbox-collector", "standby", "Standby / waiting for heartbeat"),
    ]

    cert_dir = get_cert_dir(request)
    tls_info = inspect_tls_certificate(cert_dir / "cert.pem")
    return {
        "config_version": cfg_ver,
        "setup_completed": bool(raw.get("setup_completed", False)),
        "router_source": raw.get("router_source", "pfsense"),
        "pfsense_double_nat_dmz": bool(raw.get("pfsense_double_nat_dmz", False)),
        "loki_ready": loki_ready,
        "services": services,
        "tls": tls_info,
    }


@router.post("/system/tls/regenerate")
def regenerate_tls_cert(
    request: Request,
    _admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    raw = store.get_raw_settings()
    cert_dir = get_cert_dir(request)
    cert_path, _ = ensure_tls_certificate(
        cert_dir,
        public_host=str(raw.get("web_public_host") or ""),
        force_regenerate=True,
    )
    return {
        "ok": True,
        "message": "Self-signed TLS certificate regenerated.",
        "tls": inspect_tls_certificate(cert_path),
    }


@router.get("/system/backup/export")
def export_backup(
    _admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    return {
        "exported_at": datetime.now(tz=UTC).isoformat(),
        "config_version": store.get_config_version(),
        "note": "Secrets are masked in this export for safety.",
        "settings": store.get_public_settings(),
        "audit_log": store.list_audit_log(limit=100),
    }
