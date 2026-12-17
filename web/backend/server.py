"""Dual HTTP (8080) + optional self-signed HTTPS (8443) Uvicorn launcher."""

from __future__ import annotations

import asyncio
import logging
import os
from pathlib import Path

import uvicorn
from runtime_store import RuntimeStore

from .tls import ensure_tls_certificate

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("xsensemon.server")


async def _serve_dual() -> None:
    db_path = Path(os.getenv("RUNTIME_DB_PATH", "/app/data/pfsensemon.db"))
    cert_dir = Path(os.getenv("WEB_CERT_DIR", "/app/data/certs"))
    http_port = int(os.getenv("WEB_HTTP_PORT", "8080"))
    https_port = int(os.getenv("WEB_HTTPS_PORT", "8443"))

    store = RuntimeStore(db_path)
    raw = store.get_raw_settings()
    https_enabled = bool(raw.get("web_https_enabled", True))

    servers: list[uvicorn.Server] = []
    http_cfg = uvicorn.Config(
        "backend.app:app",
        host="0.0.0.0",
        port=http_port,
        log_level="info",
        proxy_headers=True,
    )
    servers.append(uvicorn.Server(http_cfg))

    if https_enabled:
        cert_path, key_path = ensure_tls_certificate(
            cert_dir,
            public_host=str(raw.get("web_public_host") or ""),
        )
        https_cfg = uvicorn.Config(
            "backend.app:app",
            host="0.0.0.0",
            port=https_port,
            ssl_certfile=str(cert_path),
            ssl_keyfile=str(key_path),
            log_level="info",
            proxy_headers=True,
        )
        servers.append(uvicorn.Server(https_cfg))
        logger.info("Starting XSenseMon Web UI on HTTP :%d and HTTPS :%d", http_port, https_port)
    else:
        logger.info("Starting XSenseMon Web UI on HTTP :%d (HTTPS disabled)", http_port)

    await asyncio.gather(*(srv.serve() for srv in servers))


def main() -> None:
    asyncio.run(_serve_dual())


if __name__ == "__main__":
    main()
