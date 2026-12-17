"""Suppression rules CRUD (Known Flows, Endpoint Rules, FRITZ!Box Rules) & Global Whitelists."""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ValidationError
from runtime_store import RuntimeStore
from src.known_endpoint_rules import KnownEndpointRule, KnownEndpointRulesStore
from src.known_flows import KnownFlowRule, KnownFlowsStore, parse_compact_flow_rule
from src.known_fritzbox_rules import KnownFritzBoxRule, KnownFritzBoxRulesStore

from ..deps import (
    AdminUserDep,
    CurrentUserDep,
    StoreDep,
    get_analyzer_state_dir,
    get_config_dir,
    get_loki_url,
    sync_vector_runtime_config,
)
from ..loki_reader import fetch_rule_advisor_suggestions

router = APIRouter(prefix="/api/rules", tags=["rules"])
logger = logging.getLogger("xsensemon.rules")

_WHITELIST_KEYS = (
    "whitelist_internal_ips",
    "whitelist_external_ips",
    "whitelist_outbound_ports",
    "whitelist_flows",
)


class ToggleRulePayload(BaseModel):
    enabled: bool = True


class WhitelistsUpdatePayload(BaseModel):
    whitelist_internal_ips: str | None = None
    whitelist_external_ips: str | None = None
    whitelist_outbound_ports: str | None = None
    whitelist_flows: str | None = None


class RulesImportPayload(BaseModel):
    mode: Literal["merge", "replace"] = "merge"
    rule_type: Literal["flow", "endpoint", "fritzbox"] | None = None
    flows: list[dict[str, Any]] | None = None
    endpoint_rules: list[dict[str, Any]] | None = None
    fritzbox_rules: list[dict[str, Any]] | None = None
    rules: list[dict[str, Any]] | None = None


def _parse_inline_flows(raw_settings: dict[str, Any]) -> list[str]:
    raw_csv = str(raw_settings.get("whitelist_flows") or "")
    return [chunk.strip() for chunk in raw_csv.replace("\n", ";").split(";") if chunk.strip()]


def _build_flows_store(
    store: RuntimeStore, raw_settings: dict[str, Any] | None = None
) -> KnownFlowsStore:
    inline = _parse_inline_flows(raw_settings) if raw_settings is not None else None
    return KnownFlowsStore(
        file_path=None,
        inline_expressions=inline,
        runtime_store=store,
    )


def _build_endpoint_store(store: RuntimeStore) -> KnownEndpointRulesStore:
    return KnownEndpointRulesStore(file_path=None, runtime_store=store)


def _build_fritzbox_store(store: RuntimeStore) -> KnownFritzBoxRulesStore:
    return KnownFritzBoxRulesStore(file_path=None, runtime_store=store)


def _is_catchall_flow_rule(rule: KnownFlowRule) -> bool:
    return (
        rule.src_ip == "*"
        and rule.src_host == "*"
        and rule.src_mac == "*"
        and rule.dst_ip == "*"
        and rule.dst_host == "*"
        and rule.dst_mac == "*"
        and not rule.ports
        and not rule.src_ports
    )


def _validate_flow_rule_not_catchall(rule: KnownFlowRule) -> None:
    if _is_catchall_flow_rule(rule):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "Catch-all flow rules with every endpoint and port set to '*' are rejected. "
                "Specify at least one source, destination, or port."
            ),
        )


def migrate_inline_whitelist_flows_to_store(
    store: RuntimeStore,
    actor: str = "system",
) -> int:
    """One-shot migration of inline `whitelist_flows` into editable Known Flows rules."""
    raw = store.get_raw_settings()
    raw_csv = str(raw.get("whitelist_flows") or "").strip()
    if not raw_csv:
        return 0

    flows_store = KnownFlowsStore(file_path=None, runtime_store=store)
    migrated = 0
    remaining: list[str] = []

    for chunk in raw_csv.replace("\n", ";").split(";"):
        expr = chunk.strip()
        if not expr:
            continue
        try:
            rule = parse_compact_flow_rule(expr, description="Migrated from WHITELIST_FLOWS")
            if _is_catchall_flow_rule(rule):
                logger.warning("Skipping catch-all inline whitelist_flows expression '%s'", expr)
                remaining.append(expr)
                continue
            flows_store.add_rule(rule)
            migrated += 1
        except (ValueError, ValidationError) as exc:
            logger.warning("Skipping invalid inline whitelist_flows expression '%s': %s", expr, exc)
            remaining.append(expr)

    new_csv = ";".join(remaining)
    if new_csv != raw_csv:
        store.update_settings({"whitelist_flows": new_csv}, actor=actor)

    if migrated > 0:
        store.record_audit_event(
            actor=actor,
            action="rule.flow.migrate_inline",
            detail=f"Migrated {migrated} inline WHITELIST_FLOWS rule(s) to Known Flows",
        )
    return migrated


def _validate_endpoint_rule_not_catchall(rule: KnownEndpointRule) -> None:
    if (
        rule.host == "*"
        and rule.category == "*"
        and rule.sub_type == "*"
        and rule.process_name == "*"
        and rule.binary_path == "*"
        and rule.persistence_path == "*"
        and rule.user == "*"
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "Catch-all endpoint rules with all selectors set to '*' are rejected. "
                "Specify at least a category, host, process, binary, or persistence path."
            ),
        )


def _validate_fritzbox_rule_not_catchall(rule: KnownFritzBoxRule) -> None:
    if (
        rule.category == "*"
        and rule.sub_type == "*"
        and rule.mac == "*"
        and rule.hostname == "*"
        and rule.ip == "*"
        and rule.dst_ip == "*"
        and rule.port == "*"
        and rule.mapping_description == "*"
        and rule.raw_log_pattern == "*"
        and not rule.time_window_utc
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "Catch-all FRITZ!Box rules with all selectors set to '*' are rejected. "
                "Specify at least one category, sub-type, device, port, or UTC time window."
            ),
        )


def _handle_store_io_error(exc: OSError, filename: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail=(
            f"Unable to persist rule file {filename} in ./config: {exc}. "
            "Verify host ./config directory permissions allow writes by UID 10001."
        ),
    )


def _serialize_flow_rule(
    rule: KnownFlowRule, *, source: str = "file", editable: bool = True
) -> dict[str, Any]:
    data = rule.to_file_dict()
    data["source"] = source
    data["editable"] = editable
    return data


def _serialize_endpoint_rule(rule: KnownEndpointRule) -> dict[str, Any]:
    data = rule.to_file_dict()
    data.setdefault("sub_type", rule.sub_type)
    data.setdefault("process_name", rule.process_name)
    data.setdefault("binary_path", rule.binary_path)
    data.setdefault("persistence_path", rule.persistence_path)
    data.setdefault("user", rule.user)
    return data


def _serialize_fritzbox_rule(rule: KnownFritzBoxRule) -> dict[str, Any]:
    data = rule.to_file_dict()
    data.setdefault("mac", rule.mac)
    data.setdefault("hostname", rule.hostname)
    data.setdefault("ip", rule.ip)
    data.setdefault("dst_ip", rule.dst_ip)
    data.setdefault("port", rule.port)
    data.setdefault("proto", rule.proto)
    data.setdefault("mapping_description", rule.mapping_description)
    data.setdefault("raw_log_pattern", rule.raw_log_pattern)
    data.setdefault("time_window_utc", rule.time_window_utc)
    return data


def get_active_rule_ids(
    store: RuntimeStore, raw_settings: dict[str, Any] | None = None
) -> set[str]:
    """Return rule IDs of all enabled suppression rules across flows, endpoint, and FRITZ!Box."""
    active: set[str] = set()
    flows_store = _build_flows_store(store, raw_settings)
    for r in flows_store.list_rules(include_disabled=False):
        active.add(r.id)
    ep_store = _build_endpoint_store(store)
    for r in ep_store.list_rules():
        if r.enabled:
            active.add(r.id)
    fb_store = _build_fritzbox_store(store)
    for r in fb_store.list_rules():
        if r.enabled:
            active.add(r.id)
    return active


def apply_suppression_rule(
    store: RuntimeStore, rule_type: str, rule_data: dict[str, Any]
) -> dict[str, Any]:
    """Validate and persist a flow, endpoint, or FRITZ!Box suppression rule to SQLite."""
    kind = rule_type.strip().lower()
    if kind == "flow":
        try:
            rule = KnownFlowRule.model_validate(rule_data)
        except (ValidationError, ValueError) as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail=f"Invalid flow rule: {exc}"
            ) from exc
        _validate_flow_rule_not_catchall(rule)
        flows_store = _build_flows_store(store)
        try:
            saved = flows_store.add_rule(rule)
        except OSError as exc:
            raise _handle_store_io_error(exc, "known_flows") from exc
        return _serialize_flow_rule(saved, source="file", editable=True)

    if kind == "endpoint":
        try:
            rule_ep = KnownEndpointRule.model_validate(rule_data)
        except (ValidationError, ValueError) as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail=f"Invalid endpoint rule: {exc}"
            ) from exc
        _validate_endpoint_rule_not_catchall(rule_ep)
        ep_store = _build_endpoint_store(store)
        try:
            saved_ep = ep_store.add_rule(rule_ep)
        except OSError as exc:
            raise _handle_store_io_error(exc, "known_endpoint_rules") from exc
        return _serialize_endpoint_rule(saved_ep)

    if kind == "fritzbox":
        try:
            rule_fb = KnownFritzBoxRule.model_validate(rule_data)
        except (ValidationError, ValueError) as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail=f"Invalid FRITZ!Box rule: {exc}"
            ) from exc
        _validate_fritzbox_rule_not_catchall(rule_fb)
        fb_store = _build_fritzbox_store(store)
        try:
            saved_fb = fb_store.add_rule(rule_fb)
        except OSError as exc:
            raise _handle_store_io_error(exc, "known_fritzbox_rules") from exc
        return _serialize_fritzbox_rule(saved_fb)

    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="rule_type must be one of: flow, endpoint, fritzbox",
    )


def _replace_rule_in_store(
    store: RuntimeStore,
    raw_settings: dict[str, Any],
    rule_type: str,
    old_rule_id: str,
    rule_data: dict[str, Any],
) -> dict[str, Any]:
    """Validate and atomically replace an existing persisted rule (recomputing canonical ID)."""
    clean_payload = dict(rule_data)
    clean_payload.pop("id", None)
    clean_payload.pop("source", None)
    clean_payload.pop("editable", None)

    kind = rule_type.strip().lower()
    if kind == "flow":
        try:
            new_rule = KnownFlowRule.model_validate(clean_payload)
        except (ValidationError, ValueError) as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail=f"Invalid flow rule: {exc}"
            ) from exc
        _validate_flow_rule_not_catchall(new_rule)
        flows_store = _build_flows_store(store, raw_settings)
        existing_file = next((r for r in flows_store._file_rules if r.id == old_rule_id), None)  # noqa: SLF001
        if existing_file is None:
            inline_hit = next((r for r in flows_store._inline_rules if r.id == old_rule_id), None)  # noqa: SLF001
            if inline_hit is not None:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Inline WHITELIST_FLOWS rules cannot be edited individually; edit them under Global Whitelists.",
                )
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Flow rule not found")
        if existing_file.created_at and not new_rule.created_at:
            new_rule = new_rule.model_copy(update={"created_at": existing_file.created_at})
        try:
            if new_rule.id != old_rule_id:
                flows_store.remove_rule(old_rule_id)
            saved = flows_store.add_rule(new_rule)
        except OSError as exc:
            raise _handle_store_io_error(exc, "known_flows") from exc
        return _serialize_flow_rule(saved, source="file", editable=True)

    if kind == "endpoint":
        try:
            new_ep = KnownEndpointRule.model_validate(clean_payload)
        except (ValidationError, ValueError) as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail=f"Invalid endpoint rule: {exc}"
            ) from exc
        _validate_endpoint_rule_not_catchall(new_ep)
        ep_store = _build_endpoint_store(store)
        existing_ep = next((r for r in ep_store.list_rules() if r.id == old_rule_id), None)
        if existing_ep is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Endpoint rule not found")
        if existing_ep.created_at and not new_ep.created_at:
            new_ep.created_at = existing_ep.created_at
        try:
            if new_ep.id != old_rule_id:
                ep_store.remove_rule(old_rule_id)
            saved_ep = ep_store.add_rule(new_ep)
        except OSError as exc:
            raise _handle_store_io_error(exc, "known_endpoint_rules") from exc
        return _serialize_endpoint_rule(saved_ep)

    if kind == "fritzbox":
        try:
            new_fb = KnownFritzBoxRule.model_validate(clean_payload)
        except (ValidationError, ValueError) as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail=f"Invalid FRITZ!Box rule: {exc}"
            ) from exc
        _validate_fritzbox_rule_not_catchall(new_fb)
        fb_store = _build_fritzbox_store(store)
        existing_fb = next((r for r in fb_store.list_rules() if r.id == old_rule_id), None)
        if existing_fb is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="FRITZ!Box rule not found"
            )
        if existing_fb.created_at and not new_fb.created_at:
            new_fb.created_at = existing_fb.created_at
        try:
            if new_fb.id != old_rule_id:
                fb_store.remove_rule(old_rule_id)
            saved_fb = fb_store.add_rule(new_fb)
        except OSError as exc:
            raise _handle_store_io_error(exc, "known_fritzbox_rules") from exc
        return _serialize_fritzbox_rule(saved_fb)

    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="rule_type must be one of: flow, endpoint, fritzbox",
    )


@router.get("")
def list_all_rules(
    _user: CurrentUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    raw = store.get_raw_settings()

    flows_store = _build_flows_store(store, raw)
    file_flow_ids = {r.id for r in flows_store._file_rules}  # noqa: SLF001
    flows = []
    for r in flows_store.list_rules(include_disabled=True):
        is_file = r.id in file_flow_ids
        flows.append(
            _serialize_flow_rule(
                r,
                source="file" if is_file else "inline",
                editable=is_file,
            )
        )

    ep_rules = [_serialize_endpoint_rule(r) for r in _build_endpoint_store(store).list_rules()]
    fb_rules = [_serialize_fritzbox_rule(r) for r in _build_fritzbox_store(store).list_rules()]

    whitelists = {key: str(raw.get(key) or "") for key in _WHITELIST_KEYS}
    return {
        "flows": flows,
        "endpoint_rules": ep_rules,
        "fritzbox_rules": fb_rules,
        "whitelists": whitelists,
        "counts": {
            "flows": len(flows),
            "endpoint_rules": len(ep_rules),
            "fritzbox_rules": len(fb_rules),
        },
    }


@router.get("/export")
def export_rules_json(
    _user: CurrentUserDep,
    store: StoreDep,
    rule_type: Literal["all", "flow", "endpoint", "fritzbox"] = Query(default="all"),
) -> JSONResponse:
    exported_at = datetime.now(tz=UTC).isoformat()
    payload: dict[str, Any] = {
        "version": 1,
        "exported_at": exported_at,
        "rule_type": rule_type,
    }
    if rule_type in {"all", "flow"}:
        flows_store = _build_flows_store(store)
        payload["flows"] = [r.to_file_dict() for r in flows_store._file_rules]  # noqa: SLF001
    if rule_type in {"all", "endpoint"}:
        payload["endpoint_rules"] = [
            r.to_file_dict() for r in _build_endpoint_store(store).list_rules()
        ]
    if rule_type in {"all", "fritzbox"}:
        payload["fritzbox_rules"] = [
            r.to_file_dict() for r in _build_fritzbox_store(store).list_rules()
        ]

    stamp = datetime.now(tz=UTC).strftime("%Y%m%d-%H%M%S")
    filename = f"xsensemon-rules-{rule_type}-{stamp}.json"
    return JSONResponse(
        content=payload,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
        },
    )


@router.post("/import")
def import_rules_json(
    payload: RulesImportPayload,
    admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    raw_sections: dict[str, list[dict[str, Any]]] = {}
    if payload.flows is not None:
        raw_sections["flow"] = payload.flows
    if payload.endpoint_rules is not None:
        raw_sections["endpoint"] = payload.endpoint_rules
    if payload.fritzbox_rules is not None:
        raw_sections["fritzbox"] = payload.fritzbox_rules
    if payload.rules is not None:
        target_type = payload.rule_type
        if target_type is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Specify 'rule_type' ('flow', 'endpoint', or 'fritzbox') when importing a generic 'rules' array.",
            )
        if target_type in raw_sections:
            raw_sections[target_type].extend(payload.rules)
        else:
            raw_sections[target_type] = list(payload.rules)

    if not raw_sections:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No rule arrays found. Provide 'flows', 'endpoint_rules', 'fritzbox_rules', or 'rules' + 'rule_type'.",
        )

    validated_flows: list[KnownFlowRule] = []
    validated_endpoints: list[KnownEndpointRule] = []
    validated_fritzbox: list[KnownFritzBoxRule] = []

    if "flow" in raw_sections:
        for idx, item in enumerate(raw_sections["flow"]):
            try:
                rule = KnownFlowRule.model_validate(item)
            except (ValidationError, ValueError) as exc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Invalid flow rule at index {idx}: {exc}",
                ) from exc
            _validate_flow_rule_not_catchall(rule)
            validated_flows.append(rule)

    if "endpoint" in raw_sections:
        for idx, item in enumerate(raw_sections["endpoint"]):
            try:
                ep_rule = KnownEndpointRule.model_validate(item)
            except (ValidationError, ValueError) as exc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Invalid endpoint rule at index {idx}: {exc}",
                ) from exc
            _validate_endpoint_rule_not_catchall(ep_rule)
            validated_endpoints.append(ep_rule)

    if "fritzbox" in raw_sections:
        for idx, item in enumerate(raw_sections["fritzbox"]):
            try:
                fb_rule = KnownFritzBoxRule.model_validate(item)
            except (ValidationError, ValueError) as exc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Invalid FRITZ!Box rule at index {idx}: {exc}",
                ) from exc
            _validate_fritzbox_rule_not_catchall(fb_rule)
            validated_fritzbox.append(fb_rule)

    imported_counts = {"flows": 0, "endpoint_rules": 0, "fritzbox_rules": 0}
    if "flow" in raw_sections:
        if payload.mode == "replace":
            store.replace_suppression_rules(
                "flow", [r.to_file_dict() for r in validated_flows]
            )
        else:
            flows_store = _build_flows_store(store)
            for r in validated_flows:
                flows_store.add_rule(r)
        imported_counts["flows"] = len(validated_flows)

    if "endpoint" in raw_sections:
        if payload.mode == "replace":
            store.replace_suppression_rules(
                "endpoint", [r.to_file_dict() for r in validated_endpoints]
            )
        else:
            ep_store = _build_endpoint_store(store)
            for r in validated_endpoints:
                ep_store.add_rule(r)
        imported_counts["endpoint_rules"] = len(validated_endpoints)

    if "fritzbox" in raw_sections:
        if payload.mode == "replace":
            store.replace_suppression_rules(
                "fritzbox", [r.to_file_dict() for r in validated_fritzbox]
            )
        else:
            fb_store = _build_fritzbox_store(store)
            for r in validated_fritzbox:
                fb_store.add_rule(r)
        imported_counts["fritzbox_rules"] = len(validated_fritzbox)

    store.record_audit_event(
        actor=admin["username"],
        action="rules.import_json",
        detail=(
            f"Imported rules (mode={payload.mode}): "
            f"flows={imported_counts['flows']}, "
            f"endpoint={imported_counts['endpoint_rules']}, "
            f"fritzbox={imported_counts['fritzbox_rules']}"
        ),
    )
    return {
        "ok": True,
        "mode": payload.mode,
        "rules_version": store.get_rules_version(),
        "imported": imported_counts,
    }


@router.get("/suggestions")
def get_rule_suggestions(
    request: Request,
    _user: CurrentUserDep,
    store: StoreDep,
    hours: int = Query(default=24, ge=1, le=168),
    max_per_type: int = Query(default=10, ge=1, le=20),
) -> dict[str, Any]:
    return fetch_rule_advisor_suggestions(
        get_loki_url(request),
        get_config_dir(request),
        get_analyzer_state_dir(request),
        store.get_raw_settings(),
        store,
        hours=hours,
        max_per_type=max_per_type,
    )


@router.post("/flows", status_code=status.HTTP_201_CREATED)
def create_flow_rule(
    payload: dict[str, Any],
    admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    saved = apply_suppression_rule(store, "flow", payload)
    store.record_audit_event(
        actor=admin["username"],
        action="rule.flow.upsert",
        detail=f"Saved flow rule {saved['id']}: {saved.get('description') or ''}",
    )
    return {"rule": saved}


@router.put("/flows/{rule_id}")
def update_flow_rule(
    rule_id: str,
    payload: dict[str, Any],
    admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    saved = _replace_rule_in_store(
        store, store.get_raw_settings(), "flow", rule_id, payload
    )
    store.record_audit_event(
        actor=admin["username"],
        action="rule.flow.update",
        detail=f"Updated flow rule {rule_id} -> {saved['id']}: {saved.get('description') or ''}",
    )
    return {"rule": saved}


@router.patch("/flows/{rule_id}")
def toggle_flow_rule(
    rule_id: str,
    payload: ToggleRulePayload,
    admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    flows_store = _build_flows_store(store)
    try:
        updated = flows_store.set_rule_enabled(rule_id, payload.enabled)
    except OSError as exc:
        raise _handle_store_io_error(exc, "known_flows") from exc
    if updated is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Flow rule not found")
    store.record_audit_event(
        actor=admin["username"],
        action="rule.flow.toggle",
        detail=f"Flow rule {rule_id} enabled={payload.enabled}",
    )
    return {"rule": _serialize_flow_rule(updated, source="file", editable=True)}


@router.delete("/flows/{rule_id}")
def delete_flow_rule(
    rule_id: str,
    admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    flows_store = _build_flows_store(store)
    try:
        removed = flows_store.remove_rule(rule_id)
    except OSError as exc:
        raise _handle_store_io_error(exc, "known_flows") from exc
    if not removed:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Flow rule not found")
    store.record_audit_event(
        actor=admin["username"],
        action="rule.flow.delete",
        detail=f"Deleted flow rule {rule_id}",
    )
    return {"ok": True}


@router.post("/endpoint", status_code=status.HTTP_201_CREATED)
def create_endpoint_rule(
    payload: dict[str, Any],
    admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    saved = apply_suppression_rule(store, "endpoint", payload)
    store.record_audit_event(
        actor=admin["username"],
        action="rule.endpoint.upsert",
        detail=f"Saved endpoint rule {saved['id']}: {saved.get('description') or ''}",
    )
    return {"rule": saved}


@router.put("/endpoint/{rule_id}")
def update_endpoint_rule(
    rule_id: str,
    payload: dict[str, Any],
    admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    saved = _replace_rule_in_store(
        store, store.get_raw_settings(), "endpoint", rule_id, payload
    )
    store.record_audit_event(
        actor=admin["username"],
        action="rule.endpoint.update",
        detail=f"Updated endpoint rule {rule_id} -> {saved['id']}: {saved.get('description') or ''}",
    )
    return {"rule": saved}


@router.patch("/endpoint/{rule_id}")
def toggle_endpoint_rule(
    rule_id: str,
    payload: ToggleRulePayload,
    admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    ep_store = _build_endpoint_store(store)
    try:
        ok = ep_store.set_rule_enabled(rule_id, payload.enabled)
    except OSError as exc:
        raise _handle_store_io_error(exc, "known_endpoint_rules") from exc
    if not ok:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Endpoint rule not found")
    updated = next((r for r in ep_store.list_rules() if r.id == rule_id), None)
    store.record_audit_event(
        actor=admin["username"],
        action="rule.endpoint.toggle",
        detail=f"Endpoint rule {rule_id} enabled={payload.enabled}",
    )
    return {"rule": _serialize_endpoint_rule(updated) if updated else {"id": rule_id, "enabled": payload.enabled}}


@router.delete("/endpoint/{rule_id}")
def delete_endpoint_rule(
    rule_id: str,
    admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    ep_store = _build_endpoint_store(store)
    try:
        removed = ep_store.remove_rule(rule_id)
    except OSError as exc:
        raise _handle_store_io_error(exc, "known_endpoint_rules") from exc
    if not removed:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Endpoint rule not found")
    store.record_audit_event(
        actor=admin["username"],
        action="rule.endpoint.delete",
        detail=f"Deleted endpoint rule {rule_id}",
    )
    return {"ok": True}


@router.post("/fritzbox", status_code=status.HTTP_201_CREATED)
def create_fritzbox_rule(
    payload: dict[str, Any],
    admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    saved = apply_suppression_rule(store, "fritzbox", payload)
    store.record_audit_event(
        actor=admin["username"],
        action="rule.fritzbox.upsert",
        detail=f"Saved FRITZ!Box rule {saved['id']}: {saved.get('description') or ''}",
    )
    return {"rule": saved}


@router.put("/fritzbox/{rule_id}")
def update_fritzbox_rule(
    rule_id: str,
    payload: dict[str, Any],
    admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    saved = _replace_rule_in_store(
        store, store.get_raw_settings(), "fritzbox", rule_id, payload
    )
    store.record_audit_event(
        actor=admin["username"],
        action="rule.fritzbox.update",
        detail=f"Updated FRITZ!Box rule {rule_id} -> {saved['id']}: {saved.get('description') or ''}",
    )
    return {"rule": saved}


@router.patch("/fritzbox/{rule_id}")
def toggle_fritzbox_rule(
    rule_id: str,
    payload: ToggleRulePayload,
    admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    fb_store = _build_fritzbox_store(store)
    try:
        ok = fb_store.set_rule_enabled(rule_id, payload.enabled)
    except OSError as exc:
        raise _handle_store_io_error(exc, "known_fritzbox_rules") from exc
    if not ok:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="FRITZ!Box rule not found"
        )
    updated = next((r for r in fb_store.list_rules() if r.id == rule_id), None)
    store.record_audit_event(
        actor=admin["username"],
        action="rule.fritzbox.toggle",
        detail=f"FRITZ!Box rule {rule_id} enabled={payload.enabled}",
    )
    return {"rule": _serialize_fritzbox_rule(updated) if updated else {"id": rule_id, "enabled": payload.enabled}}


@router.delete("/fritzbox/{rule_id}")
def delete_fritzbox_rule(
    rule_id: str,
    admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    fb_store = _build_fritzbox_store(store)
    try:
        removed = fb_store.remove_rule(rule_id)
    except OSError as exc:
        raise _handle_store_io_error(exc, "known_fritzbox_rules") from exc
    if not removed:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="FRITZ!Box rule not found"
        )
    store.record_audit_event(
        actor=admin["username"],
        action="rule.fritzbox.delete",
        detail=f"Deleted FRITZ!Box rule {rule_id}",
    )
    return {"ok": True}


@router.put("/whitelists")
def update_global_whitelists(
    payload: WhitelistsUpdatePayload,
    request: Request,
    admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    updates: dict[str, Any] = {}
    for key in _WHITELIST_KEYS:
        val = getattr(payload, key)
        if val is not None:
            updates[key] = val.strip()

    try:
        version = store.update_settings(updates, actor=admin["username"]) if updates else store.get_config_version()
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    vector_reloaded = sync_vector_runtime_config(request, store)
    raw = store.get_raw_settings()
    return {
        "ok": True,
        "config_version": version,
        "vector_reloaded": vector_reloaded,
        "whitelists": {key: str(raw.get(key) or "") for key in _WHITELIST_KEYS},
    }
