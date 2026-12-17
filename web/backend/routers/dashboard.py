"""Dashboard overview and manual analysis trigger routes."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request, status

from ..deps import AdminUserDep, CurrentUserDep, StoreDep, get_loki_url
from ..loki_reader import backfill_reports_from_loki, fetch_dashboard_overview
from .settings import get_system_status

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


@router.get("/overview")
def dashboard_overview(
    request: Request,
    user: CurrentUserDep,
    store: StoreDep,
    hours: int = Query(default=24, ge=1, le=168),
) -> dict[str, Any]:
    loki_url = get_loki_url(request)
    raw = store.get_raw_settings()
    router_source = str(raw.get("router_source") or "pfsense")

    if store.count_all_reports() == 0:
        backfill_reports_from_loki(loki_url, store, hours=168)

    telemetry = fetch_dashboard_overview(loki_url, router_source=router_source, hours=hours)
    sys_status = get_system_status(request, user, store)
    recent_reports = store.list_ai_reports(limit=6)
    unread_count = store.count_unread_reports()

    return {
        "setup_completed": bool(raw.get("setup_completed", False)),
        "router_source": router_source,
        "pfsense_double_nat_dmz": bool(raw.get("pfsense_double_nat_dmz", False)),
        "monitoring_mode": str(raw.get("monitoring_mode") or "auto"),
        "llm_provider": str(raw.get("llm_provider") or "anthropic"),
        "llm_model": str(
            raw.get("anthropic_model")
            if raw.get("llm_provider") == "anthropic"
            else raw.get("llm_model")
        ),
        "telegram_enabled": bool(raw.get("telegram_enabled", False)),
        "email_enabled": bool(raw.get("email_enabled", False)),
        "config_version": sys_status["config_version"],
        "services": sys_status["services"],
        "loki_ready": telemetry["loki_ready"],
        "kpis": telemetry["kpis"],
        "hourly_series": telemetry["hourly_series"],
        "unread_reports": unread_count,
        "recent_reports": recent_reports,
    }


@router.post("/run-analysis")
def trigger_manual_analysis(
    admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    trigger = store.enqueue_manual_trigger(requested_by=admin["username"])
    return {"trigger": trigger}


@router.get("/triggers/{trigger_id}")
def get_trigger_status(
    trigger_id: str,
    _user: CurrentUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    trig = store.get_trigger(trigger_id)
    if trig is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Trigger not found")
    return {"trigger": trig}
