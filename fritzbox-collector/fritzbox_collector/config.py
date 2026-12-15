"""Configuration management for the AVM FRITZ!Box TR-064 collector."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from dotenv import load_dotenv


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True, slots=True)
class CollectorConfig:
    """Immutable configuration settings for the FRITZ!Box TR-064 polling daemon."""

    fritzbox_host: str = "192.168.178.1"
    fritzbox_port: int = 49443
    fritzbox_user: str = ""
    fritzbox_password: str = ""
    fritzbox_use_tls: bool = True
    fritzbox_router_name: str = "fritzbox"
    poll_interval_seconds: int = 60
    vector_url: str = "http://vector:5143/v1/fritzbox"
    ingest_token: str = ""
    http_timeout_seconds: float = 15.0
    state_file_path: Path = Path("/app/state/fritzbox_collector_state.json")
    upload_spike_mbps: float = 0.0
    upload_spike_min_ratio: float = 0.80
    download_spike_mbps: float = 0.0
    spike_consecutive_polls: int = 3

    def __post_init__(self) -> None:
        host = (self.fritzbox_host or "192.168.178.1").strip()
        object.__setattr__(self, "fritzbox_host", host)
        router_name = (self.fritzbox_router_name or "fritzbox").strip().lower() or "fritzbox"
        object.__setattr__(self, "fritzbox_router_name", router_name)
        object.__setattr__(self, "poll_interval_seconds", max(15, int(self.poll_interval_seconds)))
        object.__setattr__(self, "http_timeout_seconds", max(3.0, float(self.http_timeout_seconds)))
        object.__setattr__(self, "spike_consecutive_polls", max(1, int(self.spike_consecutive_polls)))
        object.__setattr__(
            self,
            "upload_spike_min_ratio",
            min(1.0, max(0.05, float(self.upload_spike_min_ratio))),
        )
        object.__setattr__(self, "upload_spike_mbps", max(0.0, float(self.upload_spike_mbps)))
        object.__setattr__(self, "download_spike_mbps", max(0.0, float(self.download_spike_mbps)))
        object.__setattr__(self, "vector_url", (self.vector_url or "").strip().rstrip("/"))

    @classmethod
    def from_env(cls, env_path: str | Path | None = None) -> CollectorConfig:
        """Load collector configuration from `.env` and environment variables."""
        if env_path:
            load_dotenv(dotenv_path=env_path)
        else:
            load_dotenv()

        use_tls = _env_bool("FRITZBOX_USE_TLS", True)
        default_port = "49443" if use_tls else "49000"
        raw_port = os.getenv("FRITZBOX_PORT", "").strip() or default_port

        return cls(
            fritzbox_host=os.getenv("FRITZBOX_HOST", "192.168.178.1").strip(),
            fritzbox_port=int(raw_port),
            fritzbox_user=os.getenv("FRITZBOX_USER", "").strip(),
            fritzbox_password=os.getenv("FRITZBOX_PASSWORD", "").strip(),
            fritzbox_use_tls=use_tls,
            fritzbox_router_name=os.getenv("FRITZBOX_ROUTER_NAME", "fritzbox").strip(),
            poll_interval_seconds=int(os.getenv("FRITZBOX_POLL_INTERVAL_SECONDS", "60")),
            vector_url=os.getenv("VECTOR_FRITZBOX_URL", "http://vector:5143/v1/fritzbox").strip(),
            ingest_token=os.getenv("FRITZBOX_INGEST_TOKEN", "").strip(),
            http_timeout_seconds=float(os.getenv("FRITZBOX_HTTP_TIMEOUT_SECONDS", "15.0")),
            state_file_path=Path(
                os.getenv("FRITZBOX_STATE_FILE", "/app/state/fritzbox_collector_state.json")
            ),
            upload_spike_mbps=float(os.getenv("FRITZBOX_UPLOAD_SPIKE_MBPS", "0.0")),
            upload_spike_min_ratio=float(os.getenv("FRITZBOX_UPLOAD_SPIKE_MIN_RATIO", "0.80")),
            download_spike_mbps=float(os.getenv("FRITZBOX_DOWNLOAD_SPIKE_MBPS", "0.0")),
            spike_consecutive_polls=int(os.getenv("FRITZBOX_SPIKE_CONSECUTIVE_POLLS", "3")),
        )

    @classmethod
    def from_runtime_settings(
        cls,
        settings: Mapping[str, Any],
        vector_url_override: str | None = None,
    ) -> CollectorConfig:
        """Build CollectorConfig from decrypted RuntimeStore settings dictionary."""
        use_tls = bool(settings.get("fritzbox_use_tls", True))
        default_port = 49443 if use_tls else 49000
        raw_port = settings.get("fritzbox_port")
        port = int(raw_port) if raw_port else default_port
        vector_url = (
            vector_url_override
            or os.getenv("VECTOR_FRITZBOX_URL")
            or "http://vector:5143/v1/fritzbox"
        ).strip()

        return cls(
            fritzbox_host=str(settings.get("fritzbox_host") or "192.168.178.1").strip(),
            fritzbox_port=port,
            fritzbox_user=str(settings.get("fritzbox_user") or "").strip(),
            fritzbox_password=str(settings.get("fritzbox_password") or "").strip(),
            fritzbox_use_tls=use_tls,
            fritzbox_router_name=str(settings.get("fritzbox_router_name") or "fritzbox").strip(),
            poll_interval_seconds=max(
                15, int(settings.get("fritzbox_poll_interval_seconds") or 60)
            ),
            vector_url=vector_url,
            ingest_token=str(settings.get("fritzbox_ingest_token") or "").strip(),
            http_timeout_seconds=float(os.getenv("FRITZBOX_HTTP_TIMEOUT_SECONDS", "15.0")),
            state_file_path=Path(
                os.getenv("FRITZBOX_STATE_FILE", "/app/state/fritzbox_collector_state.json")
            ),
            upload_spike_mbps=float(settings.get("fritzbox_upload_spike_mbps") or 0.0),
            upload_spike_min_ratio=float(settings.get("fritzbox_upload_spike_min_ratio") or 0.80),
            download_spike_mbps=float(settings.get("fritzbox_download_spike_mbps") or 0.0),
            spike_consecutive_polls=max(
                1, int(settings.get("fritzbox_spike_consecutive_polls") or 3)
            ),
        )
