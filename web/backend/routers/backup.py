"""Encrypted backup export, pre-restore inspection, and atomic disaster-recovery restore routes."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import (
    APIRouter,
    File,
    Form,
    HTTPException,
    Request,
    Response,
    UploadFile,
    status,
)
from pydantic import BaseModel
from runtime_store import (
    BackupError,
    create_encrypted_backup,
    inspect_encrypted_backup,
    restore_encrypted_backup,
)
from runtime_store.backup import MAX_BACKUP_UPLOAD_BYTES

from ..deps import (
    AdminUserDep,
    LoginRateLimiter,
    StoreDep,
    clear_session_cookie,
    enforce_same_origin,
    get_cert_dir,
    sync_vector_runtime_config,
)
from ..tls import ensure_tls_certificate

router = APIRouter(prefix="/api", tags=["backup"])
_bootstrap_restore_limiter = LoginRateLimiter(max_attempts=10, window_seconds=300)


class EncryptedBackupExportRequest(BaseModel):
    passphrase: str
    mode: Literal["full", "config_only"] = "full"


async def _read_upload_bounded(upload: UploadFile) -> bytes:
    data = await upload.read(MAX_BACKUP_UPLOAD_BYTES + 1)
    if not data:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded backup file is empty",
        )
    if len(data) > MAX_BACKUP_UPLOAD_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=(
                f"Backup file exceeds maximum allowed size of "
                f"{MAX_BACKUP_UPLOAD_BYTES // (1024 * 1024)} MB"
            ),
        )
    return data


def _post_restore_side_effects(
    request: Request, response: Response, store: StoreDep
) -> bool:
    raw = store.get_raw_settings()
    if raw.get("web_https_enabled", True):
        ensure_tls_certificate(
            get_cert_dir(request),
            public_host=str(raw.get("web_public_host") or ""),
        )
    vector_reloaded = sync_vector_runtime_config(request, store)
    clear_session_cookie(response, request)
    return vector_reloaded


@router.post("/system/backup/encrypted/export")
def export_encrypted_backup(
    payload: EncryptedBackupExportRequest,
    admin: AdminUserDep,
    store: StoreDep,
) -> Response:
    try:
        archive_bytes, manifest = create_encrypted_backup(
            store,
            payload.passphrase,
            mode=payload.mode,
        )
    except BackupError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    counts = manifest.get("counts", {})
    store.record_audit_event(
        actor=admin["username"],
        action="system.backup_exported",
        detail=(
            f"Exported encrypted {payload.mode} backup "
            f"(users={counts.get('users', 0)}, rules={counts.get('suppression_rules', 0)}, "
            f"reports={counts.get('ai_reports', 0)})"
        ),
    )

    stamp = datetime.now(tz=UTC).strftime("%Y%m%d-%H%M%S")
    filename = f"xsensemon-backup-{payload.mode}-{stamp}.xsb"
    return Response(
        content=archive_bytes,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
        },
    )


@router.post("/system/backup/encrypted/inspect")
async def inspect_system_encrypted_backup(
    _admin: AdminUserDep,
    file: Annotated[UploadFile, File(...)],
    passphrase: Annotated[str, Form(...)],
) -> dict[str, Any]:
    data = await _read_upload_bounded(file)
    try:
        manifest = inspect_encrypted_backup(data, passphrase)
    except BackupError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return {"ok": True, "manifest": manifest}


@router.post("/system/backup/encrypted/restore")
async def restore_system_encrypted_backup(
    request: Request,
    response: Response,
    admin: AdminUserDep,
    store: StoreDep,
    file: Annotated[UploadFile, File(...)],
    passphrase: Annotated[str, Form(...)],
) -> dict[str, Any]:
    data = await _read_upload_bounded(file)
    try:
        result = restore_encrypted_backup(
            store,
            data,
            passphrase,
            actor=admin["username"],
        )
    except BackupError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    vector_reloaded = _post_restore_side_effects(request, response, store)
    return {
        "ok": True,
        "relogin_required": True,
        "vector_reloaded": vector_reloaded,
        **result,
    }


@router.post("/bootstrap/backup/inspect")
async def inspect_bootstrap_encrypted_backup(
    request: Request,
    store: StoreDep,
    file: Annotated[UploadFile, File(...)],
    passphrase: Annotated[str, Form(...)],
) -> dict[str, Any]:
    enforce_same_origin(request)
    if store.has_any_user():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Initial administrator account has already been created",
        )
    client_ip = request.client.host if request.client else "unknown"
    _bootstrap_restore_limiter.check(client_ip)

    data = await _read_upload_bounded(file)
    try:
        manifest = inspect_encrypted_backup(data, passphrase)
    except BackupError as exc:
        _bootstrap_restore_limiter.record_failure(client_ip)
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    _bootstrap_restore_limiter.reset(client_ip)
    return {"ok": True, "manifest": manifest}


@router.post("/bootstrap/backup/restore")
async def restore_bootstrap_encrypted_backup(
    request: Request,
    response: Response,
    store: StoreDep,
    file: Annotated[UploadFile, File(...)],
    passphrase: Annotated[str, Form(...)],
) -> dict[str, Any]:
    enforce_same_origin(request)
    if store.has_any_user():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Initial administrator account has already been created",
        )
    client_ip = request.client.host if request.client else "unknown"
    _bootstrap_restore_limiter.check(client_ip)

    data = await _read_upload_bounded(file)
    try:
        result = restore_encrypted_backup(
            store,
            data,
            passphrase,
            actor="bootstrap_restore",
        )
    except BackupError as exc:
        _bootstrap_restore_limiter.record_failure(client_ip)
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    _bootstrap_restore_limiter.reset(client_ip)
    vector_reloaded = _post_restore_side_effects(request, response, store)
    return {
        "ok": True,
        "relogin_required": True,
        "vector_reloaded": vector_reloaded,
        **result,
    }
