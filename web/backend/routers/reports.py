"""AI security reports listing, detail view, and read-state routes."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Query, Request, status
from pydantic import BaseModel

from ..deps import AdminUserDep, CurrentUserDep, StoreDep, get_config_dir, get_loki_url
from ..loki_reader import backfill_reports_from_loki
from .rules import apply_suppression_rule, get_active_rule_ids

router = APIRouter(prefix="/api/reports", tags=["reports"])


class MarkReadRequest(BaseModel):
    is_read: bool = True


class SuppressReportRuleRequest(BaseModel):
    rule_type: Literal["flow", "endpoint", "fritzbox"]
    rule: dict[str, Any]


def _annotate_suppressed_suggestions(
    report: dict[str, Any], active_rule_ids: set[str]
) -> dict[str, Any]:
    annotated: list[dict[str, Any]] = []
    for item in report.get("suggested_rules") or []:
        if not isinstance(item, dict):
            continue
        copy_item = dict(item)
        rid = str(copy_item.get("rule_id") or "")
        copy_item["already_suppressed"] = bool(rid and rid in active_rule_ids)
        annotated.append(copy_item)
    report["suggested_rules"] = annotated
    return report


@router.get("")
def list_reports(
    request: Request,
    _user: CurrentUserDep,
    store: StoreDep,
    severity: str | None = Query(default=None),
    unread_only: bool = Query(default=False),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    if store.count_all_reports() == 0:
        backfill_reports_from_loki(get_loki_url(request), store, hours=168)

    active_ids = get_active_rule_ids(get_config_dir(request), store.get_raw_settings())
    reports = [
        _annotate_suppressed_suggestions(rep, active_ids)
        for rep in store.list_ai_reports(
            limit=limit,
            offset=offset,
            severity=severity,
            unread_only=unread_only,
        )
    ]
    return {
        "reports": reports,
        "unread_count": store.count_unread_reports(),
        "total_count": store.count_all_reports(),
    }


@router.get("/{report_id}")
def get_report(
    report_id: str,
    request: Request,
    _user: CurrentUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    report = store.get_ai_report(report_id)
    if report is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")
    active_ids = get_active_rule_ids(get_config_dir(request), store.get_raw_settings())
    return {"report": _annotate_suppressed_suggestions(report, active_ids)}


@router.post("/{report_id}/suppress")
def suppress_report_finding(
    report_id: str,
    payload: SuppressReportRuleRequest,
    request: Request,
    admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    report = store.get_ai_report(report_id)
    if report is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")
    saved = apply_suppression_rule(get_config_dir(request), payload.rule_type, payload.rule)
    store.record_audit_event(
        actor=admin["username"],
        action="report.suppress_rule",
        detail=f"Suppressed {payload.rule_type} rule {saved.get('id', '')} from report {report_id}",
    )
    return {"ok": True, "rule_type": payload.rule_type, "rule": saved}


@router.patch("/{report_id}/read")
def set_report_read_state(
    report_id: str,
    payload: MarkReadRequest,
    _user: CurrentUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    updated = store.set_report_read(report_id, is_read=payload.is_read)
    if not updated:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")
    return {"ok": True, "unread_count": store.count_unread_reports()}


@router.post("/mark-all-read")
def mark_all_read(
    _user: CurrentUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    count = store.mark_all_reports_read()
    return {"marked_count": count, "unread_count": 0}
