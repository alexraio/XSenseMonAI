"""XSenseBot AI Assistant REST and SSE streaming API routes."""

from __future__ import annotations

import asyncio
import json
import threading
import time
from collections import defaultdict, deque
from collections.abc import AsyncGenerator
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from ..chat_engine import (
    is_chat_llm_configured,
    resolve_chat_llm_config,
    stream_chat_turn,
)
from ..chat_tools import ChatToolContext, get_available_tools
from ..deps import (
    CurrentUserDep,
    StoreDep,
    get_analyzer_state_dir,
    get_config_dir,
    get_loki_url,
)
from ..loki_reader import fetch_discovered_devices, fetch_endpoint_agents

router = APIRouter(prefix="/api/chat", tags=["chat"])


class ChatRateLimiter:
    """In-memory sliding-window rate limiter per user for chat queries."""

    def __init__(self, max_requests: int = 20, window_seconds: int = 300) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check_and_record(self, user_id: str) -> None:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            dq = self._hits[user_id]
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= self.max_requests:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Chat rate limit exceeded. Please wait a few minutes before sending more queries.",
                )
            dq.append(now)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


chat_rate_limiter = ChatRateLimiter()


class CreateSessionRequest(BaseModel):
    title: str = Field(default="New chat", max_length=120)


class AttachedObjectItem(BaseModel):
    kind: str = Field(..., max_length=32)
    id: str = Field(..., max_length=120)
    label: str = Field(default="", max_length=160)
    meta: dict[str, Any] = Field(default_factory=dict)


class SendMessageRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=4000)
    attached_objects: list[AttachedObjectItem] = Field(default_factory=list, max_length=4)


def _check_chat_permission(
    user: dict[str, Any], raw_settings: dict[str, Any]
) -> tuple[bool, str]:
    if not bool(raw_settings.get("chat_enabled", True)):
        return False, "AI Assistant is disabled in Settings."
    if user.get("role") != "admin" and not bool(raw_settings.get("chat_allow_readonly", False)):
        return False, "AI Assistant access is restricted to administrators."
    return True, ""


def _require_chat_access(
    user: dict[str, Any], raw_settings: dict[str, Any]
) -> None:
    allowed, reason = _check_chat_permission(user, raw_settings)
    if not allowed:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=reason)


def _suggested_prompts_for_router(router_source: str) -> list[str]:
    if router_source == "fritzbox":
        return [
            "Summarize FRITZ!Box security posture over the last 24 hours",
            "List new or guest devices that joined the network recently",
            "Check port forwarding, UPnP, DMZ, and remote access changes",
            "Check enrolled endpoint agents and recent AI security reports",
        ]
    return [
        "Summarize pfSense security activity over the last 24 hours",
        "Show suspicious outbound or internal lateral flows (Tier 1)",
        "Which WAN attackers were blocked most frequently today?",
        "Check enrolled endpoint agents and recent AI security reports",
    ]


@router.get("/config")
def get_chat_config(
    user: CurrentUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    raw = store.get_raw_settings()
    allowed, reason = _check_chat_permission(user, raw)
    llm_cfg = resolve_chat_llm_config(raw)
    router_source = str(raw.get("router_source") or "pfsense").strip().lower()
    if router_source not in {"pfsense", "fritzbox"}:
        router_source = "pfsense"

    tools = get_available_tools(router_source) if allowed else []
    return {
        "enabled": bool(raw.get("chat_enabled", True)),
        "allowed": allowed,
        "reason": reason,
        "llm_configured": is_chat_llm_configured(llm_cfg),
        "llm_provider": llm_cfg.provider,
        "model": llm_cfg.model,
        "is_custom_llm": llm_cfg.is_custom,
        "is_cloud_llm": llm_cfg.is_cloud,
        "anonymize_enabled": bool(raw.get("llm_anonymize_cloud_data", True)),
        "anonymize_active": llm_cfg.anonymize_active,
        "router_source": router_source,
        "tools": [{"name": t.name, "description": t.description} for t in tools],
        "suggested_prompts": _suggested_prompts_for_router(router_source),
    }


@router.get("/objects")
def list_selectable_objects(
    request: Request,
    user: CurrentUserDep,
    store: StoreDep,
    q: str = Query(default="", max_length=120),
) -> dict[str, Any]:
    raw = store.get_raw_settings()
    _require_chat_access(user, raw)

    loki_url = get_loki_url(request)
    state_dir = get_analyzer_state_dir(request)
    needle = q.strip().lower()

    objects: list[dict[str, Any]] = []

    # 1. Discovered network devices
    try:
        dev_res = fetch_discovered_devices(
            loki_url,
            state_dir,
            hours=168,
            enable_ptr_fallback=False,
            interface_context=str(raw.get("pfsense_interface_context") or ""),
            store=store,
        )
        for dev in (dev_res.get("devices") or [])[:40]:
            ip = str(dev.get("ip") or "")
            hostname = str(dev.get("hostname") or "")
            vendor = str(dev.get("mac_vendor") or "")
            iface = str(dev.get("interface") or "")
            label = f"{hostname} ({ip})" if hostname else ip
            subtitle = " · ".join(p for p in (iface, vendor, str(dev.get("mac") or "")) if p)
            objects.append(
                {
                    "kind": "device",
                    "id": ip,
                    "label": label,
                    "subtitle": subtitle,
                    "meta": {
                        "ip": ip,
                        "hostname": hostname,
                        "mac": dev.get("mac") or "",
                        "interface": iface,
                    },
                }
            )
    except Exception:  # noqa: BLE001
        pass

    # 2. Enrolled endpoint agents
    try:
        ep_res = fetch_endpoint_agents(loki_url, hours=168)
        for ag in (ep_res.get("agents") or [])[:20]:
            host = str(ag.get("host") or "")
            ips = ", ".join(ag.get("ips") or [])
            os_name = str(ag.get("os") or "")
            status_val = str(ag.get("status") or "")
            objects.append(
                {
                    "kind": "endpoint",
                    "id": host,
                    "label": host,
                    "subtitle": " · ".join(p for p in (os_name, status_val, ips) if p),
                    "meta": {
                        "host": host,
                        "os": os_name,
                        "status": status_val,
                        "ips": ag.get("ips") or [],
                    },
                }
            )
    except Exception:  # noqa: BLE001
        pass

    # 3. Recent AI reports from SQLite
    for rep in store.list_ai_reports(limit=15):
        objects.append(
            {
                "kind": "report",
                "id": str(rep["id"]),
                "label": f"[{rep['severity']}] {rep['title']}"[:90],
                "subtitle": f"{rep['router_source']} · {rep['created_at'][:16].replace('T', ' ')}",
                "meta": {
                    "report_id": rep["id"],
                    "severity": rep["severity"],
                    "created_at": rep["created_at"],
                },
            }
        )

    if needle:
        objects = [
            obj
            for obj in objects
            if needle in obj["label"].lower()
            or needle in obj["subtitle"].lower()
            or needle in obj["id"].lower()
        ]

    return {"objects": objects[:60]}


@router.get("/sessions")
def list_sessions(
    user: CurrentUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    raw = store.get_raw_settings()
    _require_chat_access(user, raw)
    return {"sessions": store.list_chat_sessions(user["id"], limit=30)}


@router.post("/sessions", status_code=status.HTTP_201_CREATED)
def create_session(
    payload: CreateSessionRequest,
    user: CurrentUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    raw = store.get_raw_settings()
    _require_chat_access(user, raw)
    session = store.create_chat_session(user["id"], title=payload.title, max_sessions_per_user=30)
    return {"session": {**session, "messages": []}}


@router.get("/sessions/{session_id}")
def get_session(
    session_id: str,
    user: CurrentUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    raw = store.get_raw_settings()
    _require_chat_access(user, raw)
    session = store.get_chat_session(session_id, user["id"])
    if session is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Chat session not found")
    return {"session": session}


@router.delete("/sessions/{session_id}")
def delete_session(
    session_id: str,
    user: CurrentUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    raw = store.get_raw_settings()
    _require_chat_access(user, raw)
    deleted = store.delete_chat_session(session_id, user["id"])
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Chat session not found")
    return {"ok": True}


def _sse_frame(event_type: str, data: dict[str, Any]) -> str:
    return f"event: {event_type}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"


@router.post("/sessions/{session_id}/messages")
async def send_chat_message(
    session_id: str,
    payload: SendMessageRequest,
    request: Request,
    user: CurrentUserDep,
    store: StoreDep,
) -> StreamingResponse:
    raw = store.get_raw_settings()
    _require_chat_access(user, raw)

    existing = store.get_chat_session(session_id, user["id"])
    if existing is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Chat session not found")

    chat_rate_limiter.check_and_record(str(user["id"]))

    clean_content = payload.content.strip()
    if not clean_content:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Message cannot be empty")

    attached_dicts = [obj.model_dump() for obj in payload.attached_objects]
    user_msg = store.append_chat_message(
        session_id,
        user["id"],
        role="user",
        content=clean_content,
        attached_objects=attached_dicts,
        auto_title=clean_content,
    )
    store.record_audit_event(
        actor=str(user["username"]),
        action="chat.query",
        detail=f"session={session_id}, chars={len(clean_content)}, objects={len(attached_dicts)}",
    )

    refreshed = store.get_chat_session(session_id, user["id"])
    history = refreshed["messages"] if refreshed else [user_msg]
    llm_cfg = resolve_chat_llm_config(raw)
    ctx = ChatToolContext(
        store=store,
        loki_url=get_loki_url(request),
        config_dir=get_config_dir(request),
        analyzer_state_dir=get_analyzer_state_dir(request),
        raw_settings=raw,
    )

    async def event_stream() -> AsyncGenerator[str, None]:
        partial_chunks: list[str] = []
        tool_traces: list[dict[str, Any]] = []
        saved_final = False

        yield _sse_frame(
            "session",
            {
                "session_id": session_id,
                "session_title": user_msg.get("session_title", existing["title"]),
                "user_message_id": user_msg["id"],
                "anonymize_active": llm_cfg.anonymize_active,
            },
        )

        try:
            async for ev in stream_chat_turn(history=history, ctx=ctx, llm_cfg=llm_cfg):
                ev_type = ev.get("type")
                if ev_type == "delta":
                    partial_chunks.append(str(ev.get("text") or ""))
                    yield _sse_frame("delta", {"text": ev.get("text", "")})
                elif ev_type == "tool_start":
                    yield _sse_frame(
                        "tool_start",
                        {
                            "call_id": ev.get("call_id"),
                            "name": ev.get("name"),
                            "arguments": ev.get("arguments") or {},
                        },
                    )
                elif ev_type == "tool_done":
                    trace = {
                        "call_id": ev.get("call_id"),
                        "name": ev.get("name"),
                        "arguments": ev.get("arguments") or {},
                        "duration_ms": ev.get("duration_ms", 0),
                        "ok": ev.get("ok", True),
                        "summary": ev.get("summary", ""),
                    }
                    tool_traces.append(trace)
                    yield _sse_frame("tool_done", trace)
                elif ev_type == "done":
                    final_text = str(ev.get("content") or "".join(partial_chunks)).strip()
                    traces = ev.get("tool_calls") or tool_traces
                    pa = ev.get("privacy_audit") or {}
                    p_status = str(
                        pa.get("privacy_status")
                        or (
                            "anonymized"
                            if llm_cfg.anonymize_active
                            else ("unmasked" if llm_cfg.is_cloud else "local")
                        )
                    )
                    anon_summary = str(pa.get("anonymization_summary") or "")
                    audit_id = store.record_llm_privacy_audit(
                        source="xsensebot",
                        actor=str(user["username"]),
                        llm_provider=llm_cfg.provider,
                        model_used=str(ev.get("model_used") or llm_cfg.model),
                        endpoint_host=str(pa.get("endpoint_host") or ""),
                        is_cloud=bool(pa.get("is_cloud", llm_cfg.is_cloud)),
                        privacy_status=p_status,
                        entity_counts=pa.get("entity_counts") or {},
                        payload_sha256=str(pa.get("payload_sha256") or ""),
                        sanitized_payload=str(pa.get("sanitized_payload") or ""),
                        reference_id=session_id,
                        retention_days=int(raw.get("privacy_audit_retention_days") or 90),
                    )
                    saved_msg = store.append_chat_message(
                        session_id,
                        user["id"],
                        role="assistant",
                        content=final_text or "No response content returned by the model.",
                        tool_calls=traces,
                        model_used=str(ev.get("model_used") or llm_cfg.model),
                        privacy_status=p_status,
                        anonymization_summary=anon_summary,
                        privacy_audit_id=audit_id,
                    )
                    saved_final = True
                    yield _sse_frame(
                        "done",
                        {
                            "message": saved_msg,
                            "session_title": saved_msg.get("session_title", existing["title"]),
                        },
                    )
                elif ev_type == "error":
                    partial = str(ev.get("partial_content") or "".join(partial_chunks)).strip()
                    if partial and not saved_final:
                        store.append_chat_message(
                            session_id,
                            user["id"],
                            role="assistant",
                            content=partial,
                            tool_calls=tool_traces,
                            model_used=llm_cfg.model,
                        )
                        saved_final = True
                    yield _sse_frame(
                        "error",
                        {"message": str(ev.get("message") or "Assistant request failed")},
                    )
        except asyncio.CancelledError:
            partial = "".join(partial_chunks).strip()
            if (partial or tool_traces) and not saved_final:
                store.append_chat_message(
                    session_id,
                    user["id"],
                    role="assistant",
                    content=partial or "*(Generation stopped by user.)*",
                    tool_calls=tool_traces,
                    model_used=llm_cfg.model,
                )
            raise

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
