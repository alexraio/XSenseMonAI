"""Admin-only LLM Privacy Audit & compliance export REST API routes."""

from __future__ import annotations

import csv
import io
import json
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Response, status

from ..deps import AdminUserDep, StoreDep

router = APIRouter(prefix="/api/privacy-audit", tags=["privacy-audit"])


def _csv_safe(value: Any) -> str:
    """Neutralize spreadsheet formula injection when exporting CSV cells."""
    text = str(value if value is not None else "")
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{text}"
    return text


@router.get("")
def list_privacy_audit(
    _admin: AdminUserDep,
    store: StoreDep,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    source: str = Query(default=""),
    privacy_status: str = Query(default=""),
) -> dict[str, Any]:
    raw = store.get_raw_settings()
    retention_days = int(raw.get("privacy_audit_retention_days") or 90)
    return {
        "retention_days": retention_days,
        "summary": store.get_llm_privacy_audit_summary(),
        "items": store.list_llm_privacy_audit(
            limit=limit,
            offset=offset,
            source=source,
            privacy_status=privacy_status,
            include_payload=False,
        ),
    }


@router.get("/export")
def export_privacy_audit(
    admin: AdminUserDep,
    store: StoreDep,
    format: str = Query(default="json"),
    source: str = Query(default=""),
    privacy_status: str = Query(default=""),
    limit: int = Query(default=1000, ge=1, le=2000),
) -> Response:
    fmt = (format or "json").strip().lower()
    if fmt not in {"json", "csv"}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported export format. Use 'json' or 'csv'.",
        )

    raw = store.get_raw_settings()
    retention_days = int(raw.get("privacy_audit_retention_days") or 90)
    summary = store.get_llm_privacy_audit_summary()
    items = store.list_llm_privacy_audit(
        limit=limit,
        offset=0,
        source=source,
        privacy_status=privacy_status,
        include_payload=True,
    )
    store.record_audit_event(
        actor=str(admin["username"]),
        action="privacy_audit.export",
        detail=f"format={fmt}, count={len(items)}, source={source or 'all'}, status={privacy_status or 'all'}",
    )

    date_tag = datetime.now(tz=UTC).strftime("%Y%m%d")
    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "id",
                "timestamp",
                "source",
                "actor",
                "llm_provider",
                "model_used",
                "endpoint_host",
                "is_cloud",
                "privacy_status",
                "total_masked_entities",
                "entity_counts",
                "payload_sha256",
                "has_payload",
                "payload_truncated",
                "payload_note",
                "reference_id",
            ]
        )
        for item in items:
            writer.writerow(
                [
                    _csv_safe(item["id"]),
                    _csv_safe(item["timestamp"]),
                    _csv_safe(item["source"]),
                    _csv_safe(item["actor"]),
                    _csv_safe(item["llm_provider"]),
                    _csv_safe(item["model_used"]),
                    _csv_safe(item["endpoint_host"]),
                    "true" if item["is_cloud"] else "false",
                    _csv_safe(item["privacy_status"]),
                    str(item["total_masked_entities"]),
                    _csv_safe(json.dumps(item["entity_counts"], ensure_ascii=False)),
                    _csv_safe(item["payload_sha256"]),
                    "true" if item["has_payload"] else "false",
                    "true" if item["payload_truncated"] else "false",
                    _csv_safe(item["payload_note"]),
                    _csv_safe(item["reference_id"]),
                ]
            )
        return Response(
            content=buf.getvalue(),
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="xsensemon-privacy-audit-{date_tag}.csv"'
            },
        )

    payload = {
        "exported_at": datetime.now(tz=UTC).isoformat(),
        "retention_days": retention_days,
        "filters": {
            "source": source or "all",
            "privacy_status": privacy_status or "all",
        },
        "summary": summary,
        "records": items,
    }
    return Response(
        content=json.dumps(payload, indent=2, ensure_ascii=False),
        media_type="application/json; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="xsensemon-privacy-audit-{date_tag}.json"'
        },
    )


@router.get("/{audit_id}")
def get_privacy_audit_detail(
    audit_id: str,
    _admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    item = store.get_llm_privacy_audit(audit_id)
    if item is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Privacy audit entry not found",
        )
    return {"item": item}


@router.post("/prune")
def prune_privacy_audit(
    admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    raw = store.get_raw_settings()
    retention_days = int(raw.get("privacy_audit_retention_days") or 90)
    deleted = store.prune_llm_privacy_audit(retention_days=retention_days)
    store.record_audit_event(
        actor=str(admin["username"]),
        action="privacy_audit.prune",
        detail=f"retention_days={retention_days}, deleted={deleted}",
    )
    return {
        "ok": True,
        "retention_days": retention_days,
        "deleted": deleted,
    }
