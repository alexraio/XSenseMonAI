"""Internal-only FastAPI application exposing SQLite Single-Writer endpoints."""

from __future__ import annotations

import hmac
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, status
from pydantic import BaseModel, Field
from runtime_store import VALID_RULE_TYPES, VALID_STATE_NAMESPACES, RuntimeStore


class ServiceStatusPayload(BaseModel):
    status: str
    applied_config_version: int = 0
    detail: str = ""


class CompleteTriggerPayload(BaseModel):
    status: str
    detail: str = ""


class AIReportPayload(BaseModel):
    severity: str
    title: str
    executive_summary: str
    key_findings: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    suspicious_ips: list[str] = Field(default_factory=list)
    trigger_reasons: list[str] = Field(default_factory=list)
    suggested_rules: list[dict[str, Any]] = Field(default_factory=list)
    router_source: str = "pfsense"
    llm_provider: str = ""
    model_used: str = ""
    input_tokens: int = 0
    output_tokens: int = 0
    anonymized: bool = False
    privacy_audit_id: str = ""
    window_start: str | None = None
    window_end: str | None = None
    created_at: str | None = None
    report_id: str | None = None
    is_read: bool = False


class PrivacyAuditPayload(BaseModel):
    source: str
    actor: str = "system"
    llm_provider: str = ""
    model_used: str = ""
    endpoint_host: str = ""
    is_cloud: bool = False
    privacy_status: str = "local"
    entity_counts: dict[str, int] = Field(default_factory=dict)
    payload_sha256: str = ""
    sanitized_payload: str = ""
    payload_note: str = ""
    reference_id: str = ""
    timestamp: str | None = None
    retention_days: int = 90
    max_rows: int = 2000


class StateBlobPayload(BaseModel):
    payload: dict[str, Any]


class SuppressionRulesPayload(BaseModel):
    rules: list[dict[str, Any]]


def create_internal_app(*, store: RuntimeStore, internal_token: str) -> FastAPI:
    """Create the internal-only Single-Writer API app bound to `store`."""
    expected_token = (internal_token or "").strip()
    if not expected_token:
        raise ValueError("internal_token must be non-empty for internal Single-Writer API")

    def require_internal_auth(
        authorization: str | None = Header(default=None),
    ) -> None:
        raw = (authorization or "").strip()
        if not raw.lower().startswith("bearer "):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing internal Bearer token",
            )
        provided = raw[7:].strip()
        if not hmac.compare_digest(provided.encode("utf-8"), expected_token.encode("utf-8")):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid internal Bearer token",
            )

    app = FastAPI(
        title="XSenseMon Internal RuntimeStore API",
        version="1.0.0",
        docs_url=None,
        redoc_url=None,
    )

    @app.get("/internal/health")
    def internal_health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get(
        "/internal/config-version",
        dependencies=[Depends(require_internal_auth)],
    )
    def get_config_version() -> dict[str, int]:
        return {
            "config_version": store.get_config_version(),
            "rules_version": store.get_rules_version(),
        }

    @app.get(
        "/internal/settings/raw",
        dependencies=[Depends(require_internal_auth)],
    )
    def get_raw_settings() -> dict[str, Any]:
        return {
            "config_version": store.get_config_version(),
            "settings": store.get_raw_settings(),
        }

    @app.put(
        "/internal/service-status/{service}",
        dependencies=[Depends(require_internal_auth)],
    )
    def upsert_service_status(
        service: str,
        body: ServiceStatusPayload,
    ) -> dict[str, bool]:
        store.upsert_service_status(
            service=service,
            status=body.status,
            applied_config_version=body.applied_config_version,
            detail=body.detail,
        )
        return {"ok": True}

    @app.post(
        "/internal/triggers/claim",
        dependencies=[Depends(require_internal_auth)],
    )
    def claim_pending_trigger() -> dict[str, Any]:
        return {"trigger": store.claim_pending_trigger()}

    @app.post(
        "/internal/triggers/{trigger_id}/complete",
        dependencies=[Depends(require_internal_auth)],
    )
    def complete_manual_trigger(
        trigger_id: str,
        body: CompleteTriggerPayload,
    ) -> dict[str, bool]:
        store.complete_manual_trigger(
            trigger_id,
            status=body.status,
            detail=body.detail,
        )
        return {"ok": True}

    @app.post(
        "/internal/ai-reports",
        dependencies=[Depends(require_internal_auth)],
    )
    def insert_ai_report(body: AIReportPayload) -> dict[str, str]:
        rid = store.insert_ai_report(**body.model_dump())
        return {"report_id": rid}

    @app.post(
        "/internal/privacy-audit",
        dependencies=[Depends(require_internal_auth)],
    )
    def record_llm_privacy_audit(body: PrivacyAuditPayload) -> dict[str, str]:
        try:
            audit_id = store.record_llm_privacy_audit(**body.model_dump())
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            ) from exc
        return {"audit_id": audit_id}

    @app.get(
        "/internal/state/{namespace}",
        dependencies=[Depends(require_internal_auth)],
    )
    def get_state_blob(namespace: str) -> dict[str, Any]:
        if namespace not in VALID_STATE_NAMESPACES:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid state namespace '{namespace}'",
            )
        return {"namespace": namespace, "payload": store.get_state_blob(namespace)}

    @app.put(
        "/internal/state/{namespace}",
        dependencies=[Depends(require_internal_auth)],
    )
    def set_state_blob(namespace: str, body: StateBlobPayload) -> dict[str, bool]:
        if namespace not in VALID_STATE_NAMESPACES:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid state namespace '{namespace}'",
            )
        store.set_state_blob(namespace, body.payload)
        return {"ok": True}

    @app.get(
        "/internal/rules/{rule_type}",
        dependencies=[Depends(require_internal_auth)],
    )
    def list_suppression_rules(rule_type: str) -> dict[str, Any]:
        clean = rule_type.strip().lower()
        if clean not in VALID_RULE_TYPES:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid rule_type '{rule_type}'",
            )
        return {
            "rule_type": clean,
            "rules_version": store.get_rules_version(),
            "rules": store.list_suppression_rules(clean),
        }

    @app.put(
        "/internal/rules/{rule_type}",
        dependencies=[Depends(require_internal_auth)],
    )
    def replace_suppression_rules(
        rule_type: str,
        body: SuppressionRulesPayload,
    ) -> dict[str, Any]:
        clean = rule_type.strip().lower()
        if clean not in VALID_RULE_TYPES:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid rule_type '{rule_type}'",
            )
        next_ver = store.replace_suppression_rules(clean, body.rules)
        return {"ok": True, "rule_type": clean, "rules_version": next_ver}

    return app
