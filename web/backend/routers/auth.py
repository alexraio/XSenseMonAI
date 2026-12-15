"""Authentication, bootstrap, user profile, API keys, and RBAC user management routes."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Request, Response, status
from pydantic import BaseModel, Field

from ..deps import (
    AdminUserDep,
    CurrentUserDep,
    LoginRateLimiter,
    StoreDep,
    clear_session_cookie,
    enforce_same_origin,
    set_session_cookie,
)
from ..discovery_service import detect_legacy_env

router = APIRouter(prefix="/api", tags=["auth"])
_rate_limiter = LoginRateLimiter(max_attempts=12, window_seconds=300)


class BootstrapRequest(BaseModel):
    username: str = Field(min_length=2, max_length=64)
    password: str = Field(min_length=8, max_length=128)
    email: str = Field(default="", max_length=160)
    timezone: str = Field(default="UTC", max_length=64)
    theme: str = Field(default="dark", pattern="^(dark|light|system)$")


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class ProfilePatchRequest(BaseModel):
    email: str | None = Field(default=None, max_length=160)
    timezone: str | None = Field(default=None, max_length=64)
    theme: str | None = Field(default=None, pattern="^(dark|light|system)$")


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=8, max_length=128)


class ApiKeyCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=80)


class AdminCreateUserRequest(BaseModel):
    username: str = Field(min_length=2, max_length=64)
    password: str = Field(min_length=8, max_length=128)
    email: str = Field(default="", max_length=160)
    role: str = Field(default="readonly", pattern="^(admin|readonly)$")
    timezone: str = Field(default="UTC", max_length=64)
    theme: str = Field(default="dark", pattern="^(dark|light|system)$")


class AdminPatchUserRequest(BaseModel):
    email: str | None = Field(default=None, max_length=160)
    role: str | None = Field(default=None, pattern="^(admin|readonly)$")
    is_active: bool | None = None
    timezone: str | None = Field(default=None, max_length=64)
    theme: str | None = Field(default=None, pattern="^(dark|light|system)$")


@router.get("/bootstrap/status")
def bootstrap_status(store: StoreDep) -> dict[str, Any]:
    raw = store.get_raw_settings()
    legacy = detect_legacy_env()
    return {
        "needs_bootstrap": not store.has_any_user(),
        "setup_completed": bool(raw.get("setup_completed", False)),
        "has_legacy_env": bool(legacy.get("available", False)),
        "https_enabled": bool(raw.get("web_https_enabled", True)),
    }


@router.post("/auth/bootstrap")
def bootstrap_admin(
    payload: BootstrapRequest,
    request: Request,
    response: Response,
    store: StoreDep,
) -> dict[str, Any]:
    enforce_same_origin(request)
    if store.has_any_user():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Initial administrator account has already been created",
        )
    try:
        user = store.create_user(
            username=payload.username,
            password=payload.password,
            role="admin",
            email=payload.email,
            timezone=payload.timezone,
            theme=payload.theme,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    token = store.create_session(user["id"])
    set_session_cookie(response, request, token)
    return {"user": user}


@router.post("/auth/login")
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    store: StoreDep,
) -> dict[str, Any]:
    enforce_same_origin(request)
    client_ip = request.client.host if request.client else "unknown"
    _rate_limiter.check(client_ip)

    user = store.authenticate_user(payload.username, payload.password)
    if user is None:
        _rate_limiter.record_failure(client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    _rate_limiter.reset(client_ip)
    token = store.create_session(user["id"])
    set_session_cookie(response, request, token)
    return {"user": user}


@router.post("/auth/logout")
def logout(
    request: Request,
    response: Response,
    store: StoreDep,
) -> dict[str, bool]:
    enforce_same_origin(request)
    session_token = request.cookies.get("xsensemon_session", "")
    store.revoke_session(session_token)
    clear_session_cookie(response, request)
    return {"ok": True}


@router.get("/auth/me")
def get_me(user: CurrentUserDep) -> dict[str, Any]:
    return {"user": user}


@router.patch("/auth/me")
def patch_me(
    payload: ProfilePatchRequest,
    user: CurrentUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    try:
        updated = store.update_user_profile(
            user["id"],
            email=payload.email,
            timezone=payload.timezone,
            theme=payload.theme,
        )
        return {"user": updated}
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/auth/me/password")
def change_my_password(
    payload: PasswordChangeRequest,
    user: CurrentUserDep,
    store: StoreDep,
) -> dict[str, bool]:
    if not store.verify_user_password(user["id"], payload.current_password):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect",
        )
    try:
        store.change_user_password(user["id"], payload.new_password)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return {"ok": True}


@router.get("/auth/api-keys")
def list_my_api_keys(
    user: CurrentUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    return {"api_keys": store.list_api_keys(user["id"])}


@router.post("/auth/api-keys")
def create_my_api_key(
    payload: ApiKeyCreateRequest,
    user: CurrentUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    created = store.create_api_key(user["id"], payload.name)
    return {"api_key": created}


@router.delete("/auth/api-keys/{key_id}")
def revoke_my_api_key(
    key_id: str,
    user: CurrentUserDep,
    store: StoreDep,
) -> dict[str, bool]:
    ok = store.revoke_api_key(user["id"], key_id)
    if not ok:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="API key not found")
    return {"ok": True}


@router.get("/users")
def list_users(
    _admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    return {"users": store.list_users()}


@router.post("/users")
def create_user(
    payload: AdminCreateUserRequest,
    _admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    try:
        user = store.create_user(
            username=payload.username,
            password=payload.password,
            role=payload.role,
            email=payload.email,
            timezone=payload.timezone,
            theme=payload.theme,
        )
        return {"user": user}
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.patch("/users/{user_id}")
def update_user(
    user_id: str,
    payload: AdminPatchUserRequest,
    _admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, Any]:
    try:
        user = store.update_user_profile(
            user_id,
            email=payload.email,
            role=payload.role,
            is_active=payload.is_active,
            timezone=payload.timezone,
            theme=payload.theme,
        )
        return {"user": user}
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.delete("/users/{user_id}")
def delete_user(
    user_id: str,
    admin: AdminUserDep,
    store: StoreDep,
) -> dict[str, bool]:
    if user_id == admin["id"]:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="You cannot delete your own active admin account",
        )
    try:
        deleted = store.delete_user(user_id)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    return {"ok": True}
