"""AI security reports listing, detail view, and read-state routes."""

from __future__ import annotations

import smtplib
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Query, Request, status
from pydantic import BaseModel
from src.email_notifier import (
    SMTPSettings,
    build_web_report_url,
    mask_email_address,
    parse_recipient_list,
    render_stored_report_email,
    send_smtp_message,
)

from ..deps import AdminUserDep, CurrentUserDep, StoreDep, get_config_dir, get_loki_url
from ..loki_reader import backfill_reports_from_loki
from .rules import apply_suppression_rule, get_active_rule_ids

router = APIRouter(prefix="/api/reports", tags=["reports"])


class MarkReadRequest(BaseModel):
    is_read: bool = True


class SuppressReportRuleRequest(BaseModel):
    rule_type: Literal["flow", "endpoint", "fritzbox"]
    rule: dict[str, Any]


class SendReportEmailRequest(BaseModel):
    recipients: str = ""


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

    raw_settings = store.get_raw_settings()
    active_ids = get_active_rule_ids(get_config_dir(request), raw_settings)
    smtp = SMTPSettings.from_runtime_settings(raw_settings)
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
        "email_configured": smtp.is_transport_ready,
        "email_default_recipients": str(raw_settings.get("email_to") or ""),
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


@router.post("/{report_id}/email")
def send_report_via_email(
    report_id: str,
    payload: SendReportEmailRequest,
    admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    report = store.get_ai_report(report_id)
    if report is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")

    raw_settings = store.get_raw_settings()
    smtp = SMTPSettings.from_runtime_settings(raw_settings)
    if not smtp.is_transport_ready:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="SMTP transport is not configured. Configure SMTP settings under Settings -> Notifications first.",
        )

    raw_recipients = (
        payload.recipients.strip()
        or str(raw_settings.get("email_to") or "").strip()
        or str(admin.get("email") or "").strip()
    )
    try:
        recipients = parse_recipient_list(raw_recipients)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    if not recipients:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="At least one valid recipient email address is required.",
        )

    web_url = build_web_report_url(
        str(raw_settings.get("web_public_host") or ""),
        bool(raw_settings.get("web_https_enabled", True)),
        report_id=report_id,
    )
    subject, plain_body, html_body = render_stored_report_email(
        report,
        subject_prefix=smtp.subject_prefix,
        web_url=web_url,
    )

    try:
        delivered = send_smtp_message(
            smtp,
            subject=subject,
            plain_body=plain_body,
            html_body=html_body,
            recipients=recipients,
        )
    except (smtplib.SMTPException, OSError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Failed to deliver report via SMTP ({smtp.host}:{smtp.port}): {exc}",
        ) from exc

    masked_list = ", ".join(mask_email_address(r) for r in delivered)
    store.record_audit_event(
        actor=admin["username"],
        action="report.send_email",
        detail=f"Sent report {report_id} via email to {masked_list}",
    )
    return {
        "ok": True,
        "recipients": delivered,
        "message": f"Report sent via email to {masked_list}.",
    }
