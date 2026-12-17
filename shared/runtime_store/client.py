"""HTTP client drop-in for `RuntimeStore` targeting the internal Web SQLite API."""

from __future__ import annotations

import logging
import time
from pathlib import Path
from typing import Any

import httpx

from .db import VALID_RULE_TYPES, VALID_STATE_NAMESPACES
from .internal_auth import DEFAULT_INTERNAL_TOKEN_PATH, load_internal_api_token

logger = logging.getLogger(__name__)

_RETRY_BACKOFFS = (0.3, 0.8, 1.8)
_TRANSIENT_STATUS_CODES = frozenset({502, 503, 504})


class RuntimeStoreClient:
    """Thread-safe HTTP client implementing the `RuntimeStore` interface for remote services."""

    is_remote = True

    def __init__(
        self,
        base_url: str,
        *,
        token_path: Path | None = None,
        token: str | None = None,
        timeout: float = 15.0,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._token_path = token_path or DEFAULT_INTERNAL_TOKEN_PATH
        self._explicit_token = token
        self._token = (
            token.strip()
            if token and token.strip()
            else load_internal_api_token(self._token_path)
        )
        self._owns_client = http_client is None
        self._client = http_client or httpx.Client(
            base_url=self.base_url,
            timeout=timeout,
        )

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._token}",
            "X-XSenseMon-Internal": "1",
        }

    def _refresh_token_once(self) -> bool:
        if self._explicit_token:
            return False
        try:
            new_token = load_internal_api_token(self._token_path)
        except RuntimeError:
            return False
        if new_token and new_token != self._token:
            self._token = new_token
            return True
        return False

    def _request(
        self,
        method: str,
        path: str,
        *,
        json: dict[str, Any] | None = None,
    ) -> httpx.Response:
        refreshed_auth = False
        max_attempts = len(_RETRY_BACKOFFS) + 1
        last_exc: Exception | None = None

        for attempt in range(max_attempts):
            try:
                resp = self._client.request(
                    method,
                    path,
                    json=json,
                    headers=self._headers(),
                )
            except httpx.TransportError as exc:
                last_exc = exc
                if attempt < len(_RETRY_BACKOFFS):
                    delay = _RETRY_BACKOFFS[attempt]
                    logger.debug(
                        "Internal API %s %s transport error (%s), retrying in %.1fs",
                        method,
                        path,
                        exc,
                        delay,
                    )
                    time.sleep(delay)
                    continue
                raise

            if resp.status_code == 401 and not refreshed_auth:
                refreshed_auth = True
                if self._refresh_token_once():
                    continue

            if resp.status_code in _TRANSIENT_STATUS_CODES and attempt < len(_RETRY_BACKOFFS):
                delay = _RETRY_BACKOFFS[attempt]
                logger.debug(
                    "Internal API %s %s returned %d, retrying in %.1fs",
                    method,
                    path,
                    resp.status_code,
                    delay,
                )
                time.sleep(delay)
                continue

            resp.raise_for_status()
            return resp

        assert last_exc is not None
        raise last_exc

    # ------------------------------------------------------------------
    # Settings & Config Versioning
    # ------------------------------------------------------------------
    def get_config_version(self) -> int:
        data = self._request("GET", "/internal/config-version").json()
        return int(data["config_version"])

    def get_rules_version(self) -> int:
        data = self._request("GET", "/internal/config-version").json()
        return int(data["rules_version"])

    def get_raw_settings(self) -> dict[str, Any]:
        data = self._request("GET", "/internal/settings/raw").json()
        settings = data.get("settings")
        return settings if isinstance(settings, dict) else {}

    # ------------------------------------------------------------------
    # Service Heartbeats
    # ------------------------------------------------------------------
    def upsert_service_status(
        self,
        *,
        service: str,
        status: str,
        applied_config_version: int,
        detail: str = "",
    ) -> None:
        self._request(
            "PUT",
            f"/internal/service-status/{service}",
            json={
                "status": status,
                "applied_config_version": int(applied_config_version),
                "detail": detail,
            },
        )

    # ------------------------------------------------------------------
    # Manual Analysis Trigger Queue
    # ------------------------------------------------------------------
    def claim_pending_trigger(self) -> dict[str, Any] | None:
        data = self._request("POST", "/internal/triggers/claim").json()
        trigger = data.get("trigger")
        return trigger if isinstance(trigger, dict) else None

    def complete_manual_trigger(
        self,
        trigger_id: str,
        *,
        status: str,
        detail: str = "",
    ) -> None:
        self._request(
            "POST",
            f"/internal/triggers/{trigger_id}/complete",
            json={"status": status, "detail": detail},
        )

    # ------------------------------------------------------------------
    # AI Reports & LLM Privacy Audit
    # ------------------------------------------------------------------
    def insert_ai_report(
        self,
        *,
        severity: str,
        title: str,
        executive_summary: str,
        key_findings: list[str],
        recommended_actions: list[str],
        suspicious_ips: list[str],
        trigger_reasons: list[str] | None = None,
        suggested_rules: list[dict[str, Any]] | None = None,
        router_source: str = "pfsense",
        llm_provider: str = "",
        model_used: str = "",
        input_tokens: int = 0,
        output_tokens: int = 0,
        anonymized: bool = False,
        privacy_audit_id: str = "",
        window_start: str | None = None,
        window_end: str | None = None,
        created_at: str | None = None,
        report_id: str | None = None,
        is_read: bool = False,
    ) -> str:
        payload = {
            "severity": severity,
            "title": title,
            "executive_summary": executive_summary,
            "key_findings": key_findings,
            "recommended_actions": recommended_actions,
            "suspicious_ips": suspicious_ips,
            "trigger_reasons": trigger_reasons or [],
            "suggested_rules": suggested_rules or [],
            "router_source": router_source,
            "llm_provider": llm_provider,
            "model_used": model_used,
            "input_tokens": int(input_tokens),
            "output_tokens": int(output_tokens),
            "anonymized": bool(anonymized),
            "privacy_audit_id": str(privacy_audit_id or ""),
            "window_start": window_start,
            "window_end": window_end,
            "created_at": created_at,
            "report_id": report_id,
            "is_read": bool(is_read),
        }
        data = self._request("POST", "/internal/ai-reports", json=payload).json()
        return str(data["report_id"])

    def record_llm_privacy_audit(
        self,
        *,
        source: str,
        actor: str = "system",
        llm_provider: str = "",
        model_used: str = "",
        endpoint_host: str = "",
        is_cloud: bool = False,
        privacy_status: str = "local",
        entity_counts: dict[str, int] | None = None,
        payload_sha256: str = "",
        sanitized_payload: str = "",
        payload_note: str = "",
        reference_id: str = "",
        timestamp: str | None = None,
        retention_days: int = 90,
        max_rows: int = 2000,
    ) -> str:
        payload = {
            "source": source,
            "actor": actor,
            "llm_provider": llm_provider,
            "model_used": model_used,
            "endpoint_host": endpoint_host,
            "is_cloud": bool(is_cloud),
            "privacy_status": privacy_status,
            "entity_counts": entity_counts or {},
            "payload_sha256": payload_sha256,
            "sanitized_payload": sanitized_payload,
            "payload_note": payload_note,
            "reference_id": reference_id,
            "timestamp": timestamp,
            "retention_days": int(retention_days),
            "max_rows": int(max_rows),
        }
        data = self._request("POST", "/internal/privacy-audit", json=payload).json()
        return str(data["audit_id"])

    # ------------------------------------------------------------------
    # State Blobs & Suppression Rules
    # ------------------------------------------------------------------
    def get_state_blob(self, namespace: str) -> dict[str, Any] | None:
        clean_ns = str(namespace or "").strip()
        if clean_ns not in VALID_STATE_NAMESPACES:
            raise ValueError(
                f"Invalid state namespace '{namespace}'. Expected one of: {sorted(VALID_STATE_NAMESPACES)}"
            )
        data = self._request("GET", f"/internal/state/{clean_ns}").json()
        payload = data.get("payload")
        return payload if isinstance(payload, dict) else None

    def set_state_blob(self, namespace: str, payload: dict[str, Any]) -> None:
        clean_ns = str(namespace or "").strip()
        if clean_ns not in VALID_STATE_NAMESPACES:
            raise ValueError(
                f"Invalid state namespace '{namespace}'. Expected one of: {sorted(VALID_STATE_NAMESPACES)}"
            )
        if not isinstance(payload, dict):
            raise ValueError(f"State blob for '{clean_ns}' must be a JSON object")
        self._request("PUT", f"/internal/state/{clean_ns}", json={"payload": payload})

    def list_suppression_rules(self, rule_type: str) -> list[dict[str, Any]]:
        clean_type = str(rule_type or "").strip().lower()
        if clean_type not in VALID_RULE_TYPES:
            raise ValueError(
                f"Invalid rule_type '{rule_type}'. Expected one of: {sorted(VALID_RULE_TYPES)}"
            )
        data = self._request("GET", f"/internal/rules/{clean_type}").json()
        rules = data.get("rules")
        return [r for r in rules if isinstance(r, dict)] if isinstance(rules, list) else []

    def replace_suppression_rules(
        self, rule_type: str, rules: list[dict[str, Any]]
    ) -> int:
        clean_type = str(rule_type or "").strip().lower()
        if clean_type not in VALID_RULE_TYPES:
            raise ValueError(
                f"Invalid rule_type '{rule_type}'. Expected one of: {sorted(VALID_RULE_TYPES)}"
            )
        data = self._request(
            "PUT",
            f"/internal/rules/{clean_type}",
            json={"rules": rules},
        ).json()
        return int(data["rules_version"])
