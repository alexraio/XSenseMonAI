"""FastAPI application factory, security headers middleware, and static SPA server."""

from __future__ import annotations

import asyncio
import contextlib
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from runtime_store import RuntimeStore, render_vector_runtime_config

from .routers import (
    auth,
    backup,
    chat,
    dashboard,
    discovery,
    network,
    privacy_audit,
    reports,
    rules,
    settings,
    watchdog,
)
from .tls import ensure_tls_certificate
from .watchdog import DEFAULT_WATCHDOG_INTERVAL_SECONDS, TelemetryWatchdog


def create_app(
    *,
    store: RuntimeStore | None = None,
    db_path: Path | None = None,
    loki_url: str | None = None,
    vector_template_path: Path | None = None,
    vector_runtime_path: Path | None = None,
    cert_dir: Path | None = None,
    static_dir: Path | None = None,
    config_dir: Path | None = None,
    analyzer_state_dir: Path | None = None,
    legacy_analyzer_state_dir: Path | None = None,
    legacy_fritzbox_state_dir: Path | None = None,
    vector_url: str | None = None,
    enable_watchdog_loop: bool | None = None,
) -> FastAPI:
    """Create and configure the XSenseMon FastAPI application."""
    resolved_db = Path(
        db_path or os.getenv("RUNTIME_DB_PATH", "/app/data/pfsensemon.db")
    )
    resolved_loki = (
        loki_url or os.getenv("LOKI_INTERNAL_URL") or "http://loki:3100"
    ).rstrip("/")
    resolved_vector_url = (
        vector_url
        if vector_url is not None
        else os.getenv("VECTOR_INTERNAL_URL", "")
    ).rstrip("/")
    resolved_watchdog_loop = (
        enable_watchdog_loop
        if enable_watchdog_loop is not None
        else os.getenv("XSENSEMON_DISABLE_WATCHDOG_LOOP", "").strip() != "1"
    )
    resolved_tpl = vector_template_path or (
        Path(os.getenv("VECTOR_TEMPLATE_PATH"))
        if os.getenv("VECTOR_TEMPLATE_PATH")
        else None
    )
    resolved_vec = vector_runtime_path or (
        Path(os.getenv("VECTOR_RUNTIME_PATH"))
        if os.getenv("VECTOR_RUNTIME_PATH")
        else None
    )
    resolved_certs = Path(cert_dir or os.getenv("WEB_CERT_DIR", "/app/data/certs"))
    resolved_static = Path(static_dir or os.getenv("STATIC_DIR", "/app/static"))
    resolved_config_dir = Path(
        config_dir
        or Path(os.getenv("KNOWN_FLOWS_PATH", "/app/config/known_flows.json")).parent
    )
    resolved_analyzer_state_dir = Path(
        analyzer_state_dir or os.getenv("ANALYZER_STATE_DIR", "/app/analyzer_state")
    )
    env_legacy_analyzer = os.getenv("LEGACY_ANALYZER_STATE_DIR", "").strip()
    resolved_legacy_analyzer = legacy_analyzer_state_dir or (
        Path(env_legacy_analyzer) if env_legacy_analyzer else resolved_analyzer_state_dir
    )
    env_legacy_fritzbox = os.getenv("LEGACY_FRITZBOX_STATE_DIR", "").strip()
    resolved_legacy_fritzbox = legacy_fritzbox_state_dir or (
        Path(env_legacy_fritzbox) if env_legacy_fritzbox else None
    )

    lifespan_lock = asyncio.Lock()
    lifespan_refs = 0
    stop_event: asyncio.Event | None = None
    watchdog_task: asyncio.Task[None] | None = None

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        nonlocal lifespan_refs, stop_event, watchdog_task
        async with lifespan_lock:
            lifespan_refs += 1
            if lifespan_refs == 1:
                active_store = store if store is not None else RuntimeStore(resolved_db)
                active_store.migrate_legacy_json_state(
                    config_dir=resolved_config_dir,
                    legacy_analyzer_state_dir=resolved_legacy_analyzer,
                    legacy_fritzbox_state_dir=resolved_legacy_fritzbox,
                    rename_migrated_rules=True,
                )
                rules.migrate_inline_whitelist_flows_to_store(active_store, actor="system")
                app.state.store = active_store
                app.state.loki_url = resolved_loki
                app.state.vector_url = resolved_vector_url
                app.state.vector_template_path = resolved_tpl
                app.state.vector_runtime_path = resolved_vec
                app.state.cert_dir = resolved_certs
                app.state.config_dir = resolved_config_dir
                app.state.analyzer_state_dir = resolved_analyzer_state_dir

                wd = TelemetryWatchdog(
                    store=active_store,
                    loki_url=resolved_loki,
                    vector_url=resolved_vector_url,
                )
                app.state.watchdog = wd

                raw = active_store.get_raw_settings()
                if raw.get("web_https_enabled", True):
                    ensure_tls_certificate(
                        resolved_certs,
                        public_host=str(raw.get("web_public_host") or ""),
                    )

                if resolved_tpl is not None and resolved_vec is not None and resolved_tpl.is_file():
                    render_vector_runtime_config(resolved_tpl, resolved_vec, raw)

                active_store.upsert_service_status(
                    service="web",
                    status="running",
                    applied_config_version=active_store.get_config_version(),
                    detail="Web Control Plane ready",
                )

                stop_event = asyncio.Event()
                local_stop = stop_event

                async def _watchdog_loop() -> None:
                    # Delay initial probe slightly to let sibling containers finish booting
                    with contextlib.suppress(TimeoutError):
                        await asyncio.wait_for(local_stop.wait(), timeout=10.0)
                    while not local_stop.is_set():
                        try:
                            await asyncio.to_thread(wd.run_once)
                        except Exception as exc:  # noqa: BLE001
                            import logging

                            logging.getLogger("xsensemon.watchdog").warning(
                                "Watchdog background pass error: %s", exc
                            )
                        with contextlib.suppress(TimeoutError):
                            await asyncio.wait_for(
                                local_stop.wait(),
                                timeout=float(DEFAULT_WATCHDOG_INTERVAL_SECONDS),
                            )

                if resolved_watchdog_loop:
                    watchdog_task = asyncio.create_task(_watchdog_loop())

        try:
            yield
        finally:
            task_to_cancel: asyncio.Task[None] | None = None
            async with lifespan_lock:
                lifespan_refs = max(0, lifespan_refs - 1)
                if lifespan_refs == 0:
                    if stop_event is not None:
                        stop_event.set()
                    task_to_cancel = watchdog_task
                    watchdog_task = None
                    stop_event = None
            if task_to_cancel is not None:
                task_to_cancel.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task_to_cancel

    app = FastAPI(
        title="XSenseMon Control Plane API",
        version="1.0.0",
        docs_url=None,
        redoc_url=None,
        lifespan=lifespan,
    )

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next: Any) -> Response:
        response: Response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.get("/api/health", tags=["health"])
    def health() -> dict[str, Any]:
        return {"status": "ok"}

    app.include_router(auth.router)
    app.include_router(backup.router)
    app.include_router(discovery.router)
    app.include_router(settings.router)
    app.include_router(dashboard.router)
    app.include_router(reports.router)
    app.include_router(rules.router)
    app.include_router(network.router)
    app.include_router(chat.router)
    app.include_router(privacy_audit.router)
    app.include_router(watchdog.router)

    assets_dir = resolved_static / "assets"
    if assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=assets_dir), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    def serve_spa(full_path: str) -> Response:
        if full_path.startswith("api/"):
            return JSONResponse(status_code=404, content={"detail": "Not found"})
        if not resolved_static.is_dir():
            return JSONResponse(
                status_code=200,
                content={"service": "xsensemon-web", "ui_built": False},
            )
        static_root = resolved_static.resolve()
        candidate = (static_root / full_path).resolve()
        if full_path and candidate.is_relative_to(static_root) and candidate.is_file():
            return FileResponse(candidate)
        index_html = static_root / "index.html"
        if index_html.is_file():
            return FileResponse(index_html)
        raise HTTPException(status_code=404, detail="Frontend index.html not found")

    return app


app = create_app()
