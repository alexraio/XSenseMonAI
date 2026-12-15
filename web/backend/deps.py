"""FastAPI dependencies for authentication, RBAC, CSRF checks, and rate limiting."""

from __future__ import annotations

import os
import threading
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlparse

from fastapi import Depends, HTTPException, Request, Response, status
from runtime_store import RuntimeStore, render_vector_runtime_config

SESSION_COOKIE_NAME = "xsensemon_session"


class LoginRateLimiter:
    """In-memory sliding-window rate limiter for authentication endpoints."""

    def __init__(self, max_attempts: int = 12, window_seconds: int = 300) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._attempts: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, client_ip: str) -> None:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            dq = self._attempts[client_ip]
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= self.max_attempts:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Too many failed login attempts. Please wait a few minutes.",
                )

    def record_failure(self, client_ip: str) -> None:
        now = time.monotonic()
        with self._lock:
            self._attempts[client_ip].append(now)

    def reset(self, client_ip: str) -> None:
        with self._lock:
            self._attempts.pop(client_ip, None)


def get_store(request: Request) -> RuntimeStore:
    store = getattr(request.app.state, "store", None)
    if store is None:
        raise HTTPException(status_code=500, detail="Runtime store is not initialized")
    return store


def get_loki_url(request: Request) -> str:
    return str(getattr(request.app.state, "loki_url", "http://loki:3100")).rstrip("/")


def get_vector_paths(request: Request) -> tuple[Path | None, Path | None]:
    tpl = getattr(request.app.state, "vector_template_path", None)
    out = getattr(request.app.state, "vector_runtime_path", None)
    return tpl, out


def sync_vector_runtime_config(request: Request, store: RuntimeStore) -> bool:
    """Render the runtime Vector config when paths are configured; returns True if rendered."""
    tpl, out = get_vector_paths(request)
    if tpl is None or out is None or not tpl.is_file():
        return False
    raw = store.get_raw_settings()
    render_vector_runtime_config(tpl, out, raw)
    return True


def is_https_request(request: Request) -> bool:
    proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    if proto:
        return proto == "https"
    return request.url.scheme == "https"


def set_session_cookie(response: Response, request: Request, token: str) -> None:
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        secure=is_https_request(request),
        path="/",
        max_age=60 * 60 * 24 * 7,
    )


def clear_session_cookie(response: Response, request: Request) -> None:
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        httponly=True,
        samesite="lax",
        secure=is_https_request(request),
        path="/",
    )


def enforce_same_origin(request: Request) -> None:
    """Reject cross-origin cookie-authenticated state-changing requests (CSRF defense)."""
    if request.method in {"GET", "HEAD", "OPTIONS"}:
        return
    # Bearer API-key requests are not vulnerable to ambient browser cookie CSRF
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        return

    origin = request.headers.get("origin")
    referer = request.headers.get("referer")
    host = request.headers.get("host", "")
    if not origin and not referer:
        return

    candidate = origin or referer or ""
    parsed = urlparse(candidate)
    if not parsed.netloc:
        return
    if host and parsed.netloc.lower() != host.lower():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cross-origin state-changing request rejected",
        )


def get_current_user(
    request: Request,
    store: Annotated[RuntimeStore, Depends(get_store)],
) -> dict[str, Any]:
    """Authenticate via HttpOnly session cookie or Authorization Bearer API key."""
    auth_header = request.headers.get("authorization", "").strip()
    if auth_header.lower().startswith("bearer "):
        raw_key = auth_header[7:].strip()
        user = store.authenticate_api_key(raw_key)
        if user is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid API key",
            )
        return user

    enforce_same_origin(request)
    session_token = request.cookies.get(SESSION_COOKIE_NAME, "")
    user = store.get_user_by_session(session_token)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
        )
    return user


def require_admin(user: Annotated[dict[str, Any], Depends(get_current_user)]) -> dict[str, Any]:
    if user.get("role") != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator role required",
        )
    return user


StoreDep = Annotated[RuntimeStore, Depends(get_store)]
CurrentUserDep = Annotated[dict[str, Any], Depends(get_current_user)]
AdminUserDep = Annotated[dict[str, Any], Depends(require_admin)]


def get_cert_dir(request: Request) -> Path:
    return Path(
        getattr(
            request.app.state,
            "cert_dir",
            os.getenv("WEB_CERT_DIR", "/app/data/certs"),
        )
    )


def get_config_dir(request: Request) -> Path:
    default_cfg = Path(os.getenv("KNOWN_FLOWS_PATH", "/app/config/known_flows.json")).parent
    return Path(getattr(request.app.state, "config_dir", default_cfg))


def get_analyzer_state_dir(request: Request) -> Path:
    return Path(
        getattr(
            request.app.state,
            "analyzer_state_dir",
            os.getenv("ANALYZER_STATE_DIR", "/app/analyzer_state"),
        )
    )
