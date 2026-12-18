"""Typed structural contract shared by `RuntimeStore` and `RuntimeStoreClient`."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable


@runtime_checkable
class WorkerRuntimeStoreProtocol(Protocol):
    """Worker-facing persistence interface implemented by `RuntimeStore` and `RuntimeStoreClient`."""

    def get_config_version(self) -> int: ...

    def get_rules_version(self) -> int: ...

    def get_raw_settings(self) -> dict[str, Any]: ...

    def upsert_service_status(
        self,
        *,
        service: str,
        status: str,
        applied_config_version: int,
        detail: str = "",
    ) -> None: ...

    def claim_pending_trigger(self) -> dict[str, Any] | None: ...

    def complete_manual_trigger(
        self,
        trigger_id: str,
        *,
        status: str,
        detail: str = "",
    ) -> None: ...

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
    ) -> str: ...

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
    ) -> str: ...

    def get_state_blob(self, namespace: str) -> dict[str, Any] | None: ...

    def set_state_blob(self, namespace: str, payload: dict[str, Any]) -> None: ...

    def list_suppression_rules(self, rule_type: str) -> list[dict[str, Any]]: ...

    def replace_suppression_rules(
        self, rule_type: str, rules: list[dict[str, Any]]
    ) -> int: ...


if TYPE_CHECKING:
    from .client import RuntimeStoreClient
    from .db import RuntimeStore

    def _assert_protocol_conformance(
        store: RuntimeStore, client: RuntimeStoreClient
    ) -> tuple[WorkerRuntimeStoreProtocol, WorkerRuntimeStoreProtocol]:
        return store, client
