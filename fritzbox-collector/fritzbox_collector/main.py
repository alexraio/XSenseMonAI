"""Main CLI and daemon entrypoint for the AVM FRITZ!Box TR-064 collector."""

from __future__ import annotations

import argparse
import json
import logging
import signal
import sys
import time
from collections.abc import Iterable
from types import FrameType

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

    config = CollectorConfig.from_env()
    _configure_logging(secrets=[config.fritzbox_password, config.ingest_token])

    client = FritzBoxTR064Client(config=config)
    if args.probe:
        try:
            summary = client.probe_capabilities()
            print(json.dumps(summary, indent=2, ensure_ascii=False))
            return 0
        except Exception as exc:  # noqa: BLE001
            logger.error("FRITZ!Box TR-064 probe failed: %s", exc)
            return 1

    diff_engine = FritzBoxStateDiffEngine(config=config)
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
        "FRITZ!Box TR-064 collector started (router=%s, host=%s:%d, tls=%s, interval=%ds, vector=%s)",
        config.fritzbox_router_name,
        config.fritzbox_host,
        config.fritzbox_port,
        config.fritzbox_use_tls,
        config.poll_interval_seconds,
        config.vector_url,
    )

    while not killer.stop_requested:
        next_poll_at = time.time() + config.poll_interval_seconds
        try:
            run_poll_once(client, diff_engine, shipper, dry_run=False)
        except Exception as exc:  # noqa: BLE001
            logger.error("FRITZ!Box poll cycle error (will retry next interval): %s", exc)
        while not killer.stop_requested and time.time() < next_poll_at:
            time.sleep(1)

    logger.info("FRITZ!Box TR-064 collector stopped cleanly.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
