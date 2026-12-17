"""Main CLI and daemon entrypoint for the AVM FRITZ!Box TR-064 collector."""

from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sys
import time
from collections.abc import Iterable
from pathlib import Path
from types import FrameType
from typing import Any

from .config import CollectorConfig
from .shipper import VectorFritzBoxShipper
from .state_diff import FritzBoxStateDiffEngine
from .tr064_client import FritzBoxTR064Client

REDACTED = "<REDACTED>"
MIN_SECRET_LENGTH = 6
LOG_FORMAT = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
LOG_DATEFMT = "%Y-%m-%dT%H:%M:%SZ"

logger = logging.getLogger("fritzbox_collector.main")


class _SecretRedactingFilter(logging.Filter):
    def __init__(self, secrets: Iterable[str] = ()) -> None:
        super().__init__()
        self.secrets = {s.strip() for s in secrets if s and len(s.strip()) >= MIN_SECRET_LENGTH}

    def update_secrets(self, secrets: Iterable[str]) -> None:
        self.secrets |= {s.strip() for s in secrets if s and len(s.strip()) >= MIN_SECRET_LENGTH}

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except (TypeError, ValueError):
            msg = str(record.msg)
        for sec in self.secrets:
            if sec in msg:
                msg = msg.replace(sec, REDACTED)
        record.msg = msg
        record.args = None
        if record.exc_info and not record.exc_text:
            record.exc_text = logging.Formatter().formatException(record.exc_info)
        if record.exc_text:
            for sec in self.secrets:
                if sec in record.exc_text:
                    record.exc_text = record.exc_text.replace(sec, REDACTED)
        return True


def _configure_logging(secrets: Iterable[str] = ()) -> None:
    logging.basicConfig(level=logging.INFO, format=LOG_FORMAT, datefmt=LOG_DATEFMT)
    root = logging.getLogger()
    sec_list = list(secrets)
    for handler in root.handlers:
        existing = next((f for f in handler.filters if isinstance(f, _SecretRedactingFilter)), None)
        if existing is None:
            existing = _SecretRedactingFilter(sec_list)
            handler.addFilter(existing)
        else:
            existing.update_secrets(sec_list)
    for noisy in ("httpx", "httpcore", "urllib3"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


class _GracefulKiller:
    def __init__(self) -> None:
        self.stop_requested = False
        signal.signal(signal.SIGINT, self._handle)
        signal.signal(signal.SIGTERM, self._handle)

    def _handle(self, signum: int, _frame: FrameType | None) -> None:
        logger.info("Received signal %d, stopping FRITZ!Box collector...", signum)
        self.stop_requested = True


def run_poll_once(
    client: FritzBoxTR064Client,
    diff_engine: FritzBoxStateDiffEngine,
    shipper: VectorFritzBoxShipper,
    *,
    dry_run: bool = False,
) -> list[dict[str, object]]:
    """Execute one TR-064 poll, state-diff evaluation, and Vector delivery cycle."""
    snapshot = client.collect_snapshot()
    events = diff_engine.process(snapshot, persist=not dry_run)
    if dry_run:
        logger.info("[DRY-RUN] Collected %d FRITZ!Box event(s) (not shipped to Vector).", len(events))
        return events

    shipped = shipper.ship(events, dry_run=False)
    logger.info(
        "Polled FRITZ!Box (%s): %d host(s), %d mapping(s), shipped %d event(s) to Vector.",
        snapshot.router_model,
        len(snapshot.hosts),
        len(snapshot.port_mappings),
        shipped,
    )
    return events


def main() -> int:
    parser = argparse.ArgumentParser(description="AVM FRITZ!Box TR-064 Telemetry Collector")
    parser.add_argument(
        "--probe",
        action="store_true",
        help="Run a read-only TR-064 capability check and print sanitized JSON summary.",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Poll once, compute state-diff, ship to Vector, and exit.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Poll and print generated events as JSON without persisting state or shipping to Vector.",
    )
    parser.add_argument(
        "--reset-state",
        action="store_true",
        help="Clear persisted collector baseline/state before running.",
    )
    args = parser.parse_args()

    runtime_api_url = os.getenv("RUNTIME_API_URL", "").strip()
    runtime_db_path = os.getenv("RUNTIME_DB_PATH", "").strip()
    runtime_store: Any | None = None
    loaded_version = 0
    is_cli_mode = bool(args.probe or args.once or args.dry_run)

    if runtime_api_url:
        from runtime_store import DEFAULT_INTERNAL_TOKEN_PATH, RuntimeStoreClient

        token_path = Path(
            os.getenv("INTERNAL_API_TOKEN_PATH", str(DEFAULT_INTERNAL_TOKEN_PATH))
        )
        runtime_store = RuntimeStoreClient(runtime_api_url, token_path=token_path)
    elif runtime_db_path and not is_cli_mode:
        from runtime_store import RuntimeStore

        runtime_store = RuntimeStore(Path(runtime_db_path))

    if runtime_store is not None:
        raw_settings = runtime_store.get_raw_settings()
        loaded_version = runtime_store.get_config_version()
        if is_cli_mode and not bool(raw_settings.get("setup_completed", False)):
            config = CollectorConfig.from_env()
        else:
            config = CollectorConfig.from_runtime_settings(raw_settings)
    else:
        raw_settings = {}
        config = CollectorConfig.from_env()

    _configure_logging(
        secrets=[
            config.fritzbox_password,
            config.ingest_token,
            os.getenv("INTERNAL_API_TOKEN", ""),
        ]
    )

    client = FritzBoxTR064Client(config=config)
    if args.probe:
        try:
            summary = client.probe_capabilities()
            print(json.dumps(summary, indent=2, ensure_ascii=False))
            return 0
        except Exception as exc:  # noqa: BLE001
            logger.error("FRITZ!Box TR-064 probe failed: %s", exc)
            return 1

    diff_engine = FritzBoxStateDiffEngine(config=config, runtime_store=runtime_store)
    if args.reset_state:
        diff_engine.reset_state()
        logger.info("Cleared FRITZ!Box collector state at %s", config.state_file_path)

    shipper = VectorFritzBoxShipper(config=config)

    if args.once or args.dry_run:
        try:
            events = run_poll_once(client, diff_engine, shipper, dry_run=args.dry_run)
            if args.dry_run:
                print(json.dumps(events, indent=2, ensure_ascii=False))
            return 0
        except Exception as exc:  # noqa: BLE001
            logger.error("FRITZ!Box poll cycle failed: %s", exc)
            return 1

    killer = _GracefulKiller()
    logger.info(
        "FRITZ!Box TR-064 collector daemon started (runtime_db=%s, host=%s:%d, tls=%s, interval=%ds, vector=%s)",
        bool(runtime_store),
        config.fritzbox_host,
        config.fritzbox_port,
        config.fritzbox_use_tls,
        config.poll_interval_seconds,
        config.vector_url,
    )

    def _reload_if_needed() -> tuple[bool, dict[str, Any]]:
        nonlocal config, client, diff_engine, shipper, loaded_version, raw_settings
        if runtime_store is None:
            return False, raw_settings
        try:
            current_ver = runtime_store.get_config_version()
            if current_ver != loaded_version:
                raw_settings = runtime_store.get_raw_settings()
                loaded_version = current_ver
                config = CollectorConfig.from_runtime_settings(raw_settings)
                _configure_logging(
                    secrets=[
                        config.fritzbox_password,
                        config.ingest_token,
                        os.getenv("INTERNAL_API_TOKEN", ""),
                    ]
                )
                client = FritzBoxTR064Client(config=config)
                diff_engine = FritzBoxStateDiffEngine(
                    config=config, runtime_store=runtime_store
                )
                shipper = VectorFritzBoxShipper(config=config)
                logger.info(
                    "Hot-reloaded FRITZ!Box collector config (version=%d, source=%s, host=%s)",
                    loaded_version,
                    raw_settings.get("router_source"),
                    config.fritzbox_host,
                )
                return True, raw_settings
        except Exception as exc:  # noqa: BLE001
            logger.warning("Runtime store temporarily unavailable during config check: %s", exc)
        return False, raw_settings

    def _report_heartbeat(status: str, detail: str) -> None:
        if runtime_store is None:
            return
        try:
            runtime_store.upsert_service_status(
                service="fritzbox-collector",
                status=status,
                applied_config_version=loaded_version,
                detail=detail,
            )
        except Exception as hb_exc:  # noqa: BLE001
            logger.debug("Heartbeat update skipped: %s", hb_exc)

    while not killer.stop_requested:
        if runtime_store is not None:
            _, raw_settings = _reload_if_needed()
            if not raw_settings:
                try:
                    raw_settings = runtime_store.get_raw_settings()
                except Exception as exc:  # noqa: BLE001
                    logger.warning("Runtime store unavailable (%s); retrying shortly.", exc)
                    for _ in range(3):
                        if killer.stop_requested:
                            break
                        time.sleep(1)
                    continue
            setup_done = bool(raw_settings.get("setup_completed", False))
            router_src = str(raw_settings.get("router_source") or "pfsense")
            if not setup_done:
                _report_heartbeat("waiting_setup", "Waiting for initial setup wizard completion")
                for _ in range(3):
                    if killer.stop_requested:
                        break
                    time.sleep(1)
                continue
            if router_src != "fritzbox":
                dmz = bool(raw_settings.get("pfsense_double_nat_dmz", False))
                detail = (
                    "Standby (primary router: pfSense behind upstream FRITZ!Box DMZ)"
                    if dmz
                    else "Standby (primary router: pfSense)"
                )
                _report_heartbeat("standby", detail)
                for _ in range(3):
                    if killer.stop_requested:
                        break
                    time.sleep(1)
                continue
            if not config.fritzbox_password:
                _report_heartbeat("standby", "FRITZ!Box mode selected, waiting for TR-064 credentials")
                for _ in range(3):
                    if killer.stop_requested:
                        break
                    time.sleep(1)
                continue

        next_poll_at = time.time() + config.poll_interval_seconds
        try:
            run_poll_once(client, diff_engine, shipper, dry_run=False)
            _report_heartbeat(
                "running",
                f"Polling {config.fritzbox_host}:{config.fritzbox_port} every {config.poll_interval_seconds}s",
            )
        except Exception as exc:  # noqa: BLE001
            logger.error("FRITZ!Box poll cycle error (will retry next interval): %s", exc)
            _report_heartbeat("degraded", f"TR-064 poll error: {str(exc)[:180]}")

        last_poll_at = time.time()
        while not killer.stop_requested and time.time() < next_poll_at:
            if runtime_store is not None and (time.time() - last_poll_at) >= 3.0:
                last_poll_at = time.time()
                reloaded, raw_settings = _reload_if_needed()
                if reloaded or str(raw_settings.get("router_source") or "pfsense") != "fritzbox":
                    break
                _report_heartbeat(
                    "running",
                    f"Polling {config.fritzbox_host}:{config.fritzbox_port} every {config.poll_interval_seconds}s",
                )
            time.sleep(1)

    logger.info("FRITZ!Box TR-064 collector stopped cleanly.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
