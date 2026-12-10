"""Gzipped JSON HTTP shipper for delivering FRITZ!Box events to Vector (`/v1/fritzbox`)."""

from __future__ import annotations

import gzip
import json
import logging
import time
from collections import deque
from typing import Any

import httpx

from .config import CollectorConfig

logger = logging.getLogger(__name__)

MAX_BUFFERED_EVENTS = 2000
DEFAULT_BATCH_SIZE = 200


class VectorFritzBoxShipper:
    """Delivers normalized FRITZ!Box event batches to Vector `http_server` with Bearer auth."""

    def __init__(self, config: CollectorConfig) -> None:
        self.config = config
        self._buffer: deque[dict[str, Any]] = deque(maxlen=MAX_BUFFERED_EVENTS)

    def _post_batch(self, events: list[dict[str, Any]], max_retries: int = 2) -> None:
        if not events:
            return
        payload = json.dumps(events, ensure_ascii=False).encode("utf-8")
        compressed = gzip.compress(payload)
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Content-Encoding": "gzip",
        }
        if self.config.ingest_token:
            headers["Authorization"] = f"Bearer {self.config.ingest_token}"

        last_exc: Exception | None = None
        for attempt in range(1, max_retries + 2):
            try:
                with httpx.Client(timeout=self.config.http_timeout_seconds) as client:
                    resp = client.post(self.config.vector_url, content=compressed, headers=headers)
                    resp.raise_for_status()
                return
            except (httpx.HTTPError, OSError) as exc:
                last_exc = exc
                if attempt <= max_retries:
                    time.sleep(min(4.0, 1.5 * attempt))
        raise RuntimeError(f"Failed to ship FRITZ!Box batch to Vector ({self.config.vector_url}): {last_exc}") from last_exc

    def ship(self, fresh_events: list[dict[str, Any]], *, dry_run: bool = False) -> int:
        """Flush buffered + fresh events to Vector; buffers on transient errors. Returns shipped count."""
        if dry_run:
            return 0

        combined = list(self._buffer) + list(fresh_events)
        if not combined:
            return 0

        self._buffer.clear()
        shipped = 0
        for start in range(0, len(combined), DEFAULT_BATCH_SIZE):
            chunk = combined[start : start + DEFAULT_BATCH_SIZE]
            try:
                self._post_batch(chunk)
                shipped += len(chunk)
            except RuntimeError as exc:
                logger.warning("%s (buffering %d event(s) in memory)", exc, len(combined) - shipped)
                for ev in combined[start:]:
                    self._buffer.append(ev)
                raise
        return shipped
