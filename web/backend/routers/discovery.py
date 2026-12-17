"""Auto-discovery and live connection test API routes."""

from __future__ import annotations

import secrets
from typing import Any

from fastapi import APIRouter, Query, Request
from pydantic import BaseModel, Field

from ..deps import AdminUserDep, StoreDep, get_loki_url, sync_vector_runtime_config
from ..discovery_service import (
    detect_legacy_env,
    discover_telegram_chat_id,
    probe_fritzbox_tr064,
    probe_local_llm_endpoints,
    run_pipeline_smoke_test,
    send_email_test_message,
    send_telegram_test_message,
    test_llm_connection,
    verify_telegram_bot,
)
from ..loki_reader import discover_pfsense_syslog
from .rules import migrate_inline_whitelist_flows_to_store

router = APIRouter(prefix="/api/discovery", tags=["discovery"])


class LocalLlmProbeRequest(BaseModel):
    custom_url: str = Field(default="", max_length=256)


class LlmTestRequest(BaseModel):
    provider: str = Field(default="anthropic")
    base_url: str = Field(default="")
    api_key: str = Field(default="")
    model: str = Field(default="")
    max_tokens: int = Field(default=2500)


class TelegramVerifyRequest(BaseModel):
    bot_token: str = Field(default="")


class TelegramTestRequest(BaseModel):
    bot_token: str = Field(default="")
    chat_id: str = Field(default="")


class EmailTestRequest(BaseModel):
    smtp_host: str = Field(default="")
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_security: str = Field(default="starttls")
    smtp_username: str = Field(default="")
    smtp_password: str = Field(default="")
    smtp_verify_tls: bool = Field(default=True)
    email_from: str = Field(default="")
    email_to: str = Field(default="")
    email_subject_prefix: str = Field(default="")


class PfSenseDiscoveryRequest(BaseModel):
    lookback_minutes: int = Field(default=15, ge=1, le=10080)
    check_upstream_fritzbox: bool = Field(default=True)
    upstream_fritzbox_host: str = Field(default="192.168.178.1", max_length=128)


class FritzBoxProbeRequest(BaseModel):
    host: str = Field(default="192.168.178.1", max_length=128)
    port: int = Field(default=49443, ge=1, le=65535)
    use_tls: bool = Field(default=True)
    username: str = Field(default="pfsensemon", max_length=128)
    password: str = Field(default="", max_length=256)


class SmokeTestRequest(BaseModel):
    router_source: str = Field(default="pfsense")


@router.get("/legacy-env")
def get_legacy_env_preview(_admin: AdminUserDep) -> dict[str, Any]:
    info = detect_legacy_env()
    return {
        "available": info["available"],
        "source": info["source"],
        "preview": info["preview"],
    }


@router.post("/import-env")
def import_legacy_env(
    request: Request,
    admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    info = detect_legacy_env()
    if not info["available"]:
        return {"imported": False, "imported_keys": [], "settings": store.get_public_settings()}

    imported = dict(info["settings"])
    if not imported.get("endpoint_ingest_token"):
        imported["endpoint_ingest_token"] = secrets.token_hex(24)
    if not imported.get("fritzbox_ingest_token"):
        imported["fritzbox_ingest_token"] = secrets.token_hex(24)

    iface_ctx = str(imported.get("pfsense_interface_context") or "")
    wan_ifaces = {
        x.strip().lower()
        for x in str(imported.get("pfsense_wan_interfaces") or "").split(",")
        if x.strip()
    }
    for entry in iface_ctx.split(","):
        parts = [p.strip() for p in entry.split(":")]
        if len(parts) >= 3 and (parts[0].lower() in wan_ifaces or parts[1].upper() == "WAN"):
            cidr = parts[2]
            if cidr.startswith(("192.168.", "10.", "172.")):
                imported.setdefault("pfsense_double_nat_dmz", True)
                imported.setdefault("pfsense_dmz_subnet", cidr)

    version = store.update_settings(imported, actor=admin["username"], skip_empty_secrets=False)
    migrate_inline_whitelist_flows_to_store(store, actor=admin["username"])
    sync_vector_runtime_config(request, store)
    return {
        "imported": True,
        "config_version": version,
        "imported_keys": sorted(imported.keys()),
        "settings": store.get_public_settings(),
    }


@router.post("/llm/local")
def discover_local_llms(
    payload: LocalLlmProbeRequest,
    _admin: AdminUserDep,
) -> dict[str, Any]:
    return {"endpoints": probe_local_llm_endpoints(custom_url=payload.custom_url)}


@router.post("/llm/test")
def test_llm(
    payload: LlmTestRequest,
    _admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    raw = store.get_raw_settings()
    api_key = payload.api_key.strip()
    if not api_key or "*" in api_key:
        if payload.provider == "anthropic":
            api_key = str(raw.get("anthropic_api_key") or raw.get("llm_api_key") or "")
        else:
            api_key = str(raw.get("llm_api_key") or "")
    return test_llm_connection(
        provider=payload.provider,
        base_url=payload.base_url,
        api_key=api_key,
        model=payload.model,
        max_tokens=payload.max_tokens,
    )


@router.post("/chat-llm/test")
def test_chat_llm(
    payload: LlmTestRequest,
    _admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    raw = store.get_raw_settings()
    api_key = payload.api_key.strip()
    if not api_key or "*" in api_key:
        api_key = str(raw.get("chat_llm_api_key") or "")
    return test_llm_connection(
        provider=payload.provider,
        base_url=payload.base_url,
        api_key=api_key,
        model=payload.model,
        max_tokens=payload.max_tokens,
    )


@router.post("/telegram/verify")
def telegram_verify(
    payload: TelegramVerifyRequest,
    _admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    token = payload.bot_token.strip()
    if not token or "*" in token:
        token = str(store.get_raw_settings().get("telegram_bot_token") or "")
    return verify_telegram_bot(token)


@router.post("/telegram/chat-id")
def telegram_chat_id(
    payload: TelegramVerifyRequest,
    _admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    token = payload.bot_token.strip()
    if not token or "*" in token:
        token = str(store.get_raw_settings().get("telegram_bot_token") or "")
    return discover_telegram_chat_id(token)


@router.post("/telegram/test")
def telegram_test(
    payload: TelegramTestRequest,
    _admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    raw = store.get_raw_settings()
    token = payload.bot_token.strip()
    if not token or "*" in token:
        token = str(raw.get("telegram_bot_token") or "")
    chat_id = payload.chat_id.strip() or str(raw.get("telegram_chat_id") or "")
    return send_telegram_test_message(token, chat_id)


@router.post("/email/test")
def email_test(
    payload: EmailTestRequest,
    _admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    raw = store.get_raw_settings()
    password = payload.smtp_password
    if not password or "*" in password:
        password = str(raw.get("smtp_password") or "")
    return send_email_test_message(
        smtp_host=payload.smtp_host.strip() or str(raw.get("smtp_host") or ""),
        smtp_port=payload.smtp_port or int(raw.get("smtp_port") or 587),
        smtp_security=payload.smtp_security.strip() or str(raw.get("smtp_security") or "starttls"),
        smtp_username=payload.smtp_username.strip() or str(raw.get("smtp_username") or ""),
        smtp_password=password,
        smtp_verify_tls=payload.smtp_verify_tls,
        email_from=payload.email_from.strip() or str(raw.get("email_from") or ""),
        email_to=payload.email_to.strip() or str(raw.get("email_to") or ""),
        email_subject_prefix=payload.email_subject_prefix.strip()
        or str(raw.get("email_subject_prefix") or ""),
    )


@router.post("/pfsense/syslog")
def pfsense_syslog_discovery(
    payload: PfSenseDiscoveryRequest,
    request: Request,
    _admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    loki_url = get_loki_url(request)
    raw = store.get_raw_settings()
    result = discover_pfsense_syslog(
        loki_url,
        lookback_minutes=payload.lookback_minutes,
        configured_interface_context=str(raw.get("pfsense_interface_context") or ""),
    )

    upstream_fritz: dict[str, Any] | None = None
    if payload.check_upstream_fritzbox:
        probe_res = probe_fritzbox_tr064(
            host=payload.upstream_fritzbox_host,
            port=49443,
            use_tls=True,
            username="",
            password="",
        )
        if probe_res.get("reachable"):
            upstream_fritz = {
                "reachable": True,
                "host": payload.upstream_fritzbox_host,
                "message": (
                    f"Upstream AVM FRITZ!Box detected at {payload.upstream_fritzbox_host}. "
                    "If pfSense sits in FRITZ!Box DMZ (Exposed Host), keep Primary Router = pfSense "
                    "and enable Double-NAT DMZ mode."
                ),
            }
        else:
            upstream_fritz = {"reachable": False, "host": payload.upstream_fritzbox_host}

    result["upstream_fritzbox"] = upstream_fritz
    return result


@router.get("/pfsense/interfaces")
def get_discovered_pfsense_interfaces(
    request: Request,
    _admin: AdminUserDep,
    store: StoreDep,
    hours: int = Query(default=24, ge=1, le=168),
) -> dict[str, Any]:
    raw = store.get_raw_settings()
    return discover_pfsense_syslog(
        get_loki_url(request),
        lookback_minutes=hours * 60,
        configured_interface_context=str(raw.get("pfsense_interface_context") or ""),
    )


@router.post("/fritzbox/probe")
def fritzbox_probe(
    payload: FritzBoxProbeRequest,
    _admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    pw = payload.password
    if not pw or "*" in pw:
        pw = str(store.get_raw_settings().get("fritzbox_password") or "")
    return probe_fritzbox_tr064(
        host=payload.host,
        port=payload.port,
        use_tls=payload.use_tls,
        username=payload.username,
        password=pw,
    )


@router.post("/smoke-test")
def smoke_test(
    payload: SmokeTestRequest,
    request: Request,
    _admin: AdminUserDep,
) -> dict[str, Any]:
    return run_pipeline_smoke_test(
        loki_url=get_loki_url(request),
        router_source=payload.router_source,
    )
