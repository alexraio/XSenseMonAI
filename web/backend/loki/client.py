"""Consolidated HTTP transport, stream parsing, and backward pagination for Grafana Loki."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

import httpx


class LokiQueryError(RuntimeError):
    """Raised when Loki cannot be reached or returns an invalid response."""


class LokiReadyFn(Protocol):
    """Callable contract matching `check_loki_ready`."""

    def __call__(self, loki_url: str, timeout: float = 3.0) -> bool: ...


class LokiRangeQueryFn(Protocol):
    """Callable contract matching `query_loki_range`."""

    def __call__(
        self,
        loki_url: str,
        query: str,
        start: datetime,
        end: datetime,
        limit: int = 2000,
        timeout: float = 10.0,
    ) -> list[dict[str, Any]]: ...


class LokiMetricRangeQueryFn(Protocol):
    """Callable contract matching `query_loki_metric_range`."""

    def __call__(
        self,
        loki_url: str,
        query: str,
        start: datetime,
        end: datetime,
        step_seconds: int = 3600,
        timeout: float = 15.0,
    ) -> list[dict[str, Any]]: ...


class LokiRecordsQueryFn(Protocol):
    """Callable contract matching `query_loki_records` / `chat_tools.query_loki`."""

    def __call__(
        self,
        loki_url: str,
        logql: str,
        *,
        hours: int = 24,
        limit: int = 2000,
        start_ns: int | None = None,
        end_ns: int | None = None,
    ) -> list[dict[str, Any]]: ...


class LokiPaginatedRecordsQueryFn(Protocol):
    """Callable contract matching `query_loki_records_paginated`."""

    def __call__(
        self,
        loki_url: str,
        logql: str,
        *,
        hours: int = 24,
        page_limit: int = 4000,
        max_pages: int = 10,
    ) -> tuple[list[dict[str, Any]], bool]: ...


def check_loki_ready(loki_url: str, timeout: float = 3.0) -> bool:
    """Return True when Loki `/ready` responds HTTP 200."""
    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.get(f"{loki_url.rstrip('/')}/ready")
            return resp.status_code == 200
    except httpx.HTTPError:
        return False


def query_loki_range_ns(
    loki_url: str,
    query: str,
    start_ns: int,
    end_ns: int,
    *,
    limit: int | str = 2000,
    timeout: float = 10.0,
    headers: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Execute a `/loki/api/v1/query_range` request with nanosecond bounds."""
    params: dict[str, Any] = {
        "query": query,
        "start": str(start_ns),
        "end": str(end_ns),
        "limit": limit,
        "direction": "backward",
    }
    url = f"{loki_url.rstrip('/')}/loki/api/v1/query_range"
    with httpx.Client(timeout=timeout) as client:
        if headers is not None:
            resp = client.get(url, params=params, headers=headers)
        else:
            resp = client.get(url, params=params)
        resp.raise_for_status()
        data = resp.json()
    return list(data.get("data", {}).get("result", []))


def query_loki_range(
    loki_url: str,
    query: str,
    start: datetime,
    end: datetime,
    limit: int = 2000,
    timeout: float = 10.0,
) -> list[dict[str, Any]]:
    """Execute a Loki range query using `datetime` bounds and return raw stream objects."""
    return query_loki_range_ns(
        loki_url,
        query,
        int(start.timestamp() * 1e9),
        int(end.timestamp() * 1e9),
        limit=limit,
        timeout=timeout,
    )


def query_loki_metric_range(
    loki_url: str,
    query: str,
    start: datetime,
    end: datetime,
    step_seconds: int = 3600,
    timeout: float = 15.0,
) -> list[dict[str, Any]]:
    """Execute a LogQL metric `/loki/api/v1/query_range` request and return matrix series."""
    params: dict[str, Any] = {
        "query": query,
        "start": str(int(start.timestamp())),
        "end": str(int(end.timestamp())),
        "step": str(max(1, int(step_seconds))),
    }
    url = f"{loki_url.rstrip('/')}/loki/api/v1/query_range"
    with httpx.Client(timeout=timeout) as client:
        resp = client.get(url, params=params)
        resp.raise_for_status()
        data = resp.json()
    return list(data.get("data", {}).get("result", []))


def parse_loki_streams(streams: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Flatten Loki stream payloads into normalized log entry dictionaries."""
    records: list[dict[str, Any]] = []
    for stream in streams:
        labels = stream.get("stream", {})
        for ts_ns, raw_line in stream.get("values", []):
            try:
                entry = json.loads(raw_line)
                if not isinstance(entry, dict):
                    entry = {"raw_log": str(raw_line)}
            except (json.JSONDecodeError, TypeError):
                entry = {"raw_log": str(raw_line)}

            entry["_timestamp_utc"] = datetime.fromtimestamp(
                int(ts_ns) / 1e9, tz=UTC
            ).isoformat()
            entry.setdefault("security_tier", labels.get("security_tier", "unknown"))
            records.append(entry)
    return records


def query_loki_records(
    loki_url: str,
    logql: str,
    *,
    hours: int = 24,
    limit: int = 2000,
    start_ns: int | None = None,
    end_ns: int | None = None,
    timeout: float = 15.0,
) -> list[dict[str, Any]]:
    """Execute a LogQL query_range request against Loki and return flattened records."""
    if start_ns is None or end_ns is None:
        end_dt = datetime.now(tz=UTC)
        start_dt = end_dt - timedelta(hours=max(1, hours))
        eff_start_ns = int(start_dt.timestamp() * 1e9)
        eff_end_ns = int(end_dt.timestamp() * 1e9)
    else:
        eff_start_ns = start_ns
        eff_end_ns = end_ns

    try:
        streams = query_loki_range_ns(
            loki_url,
            logql,
            eff_start_ns,
            eff_end_ns,
            limit=str(limit),
            timeout=timeout,
            headers={"Accept": "application/json"},
        )
    except (httpx.HTTPError, ValueError) as exc:
        raise LokiQueryError(f"Failed to query Loki at {loki_url}: {exc}") from exc

    return parse_loki_streams(streams)


def query_loki_records_paginated(
    loki_url: str,
    logql: str,
    *,
    hours: int = 24,
    page_limit: int = 4000,
    max_pages: int = 10,
    query_fn: LokiRecordsQueryFn = query_loki_records,
) -> tuple[list[dict[str, Any]], bool]:
    """Fetch records across multiple backward pages when a single Loki query hits `page_limit`."""
    all_records: list[dict[str, Any]] = []
    first_page = query_fn(loki_url, logql, hours=hours, limit=page_limit)
    all_records.extend(first_page)

    if len(first_page) < page_limit or max_pages <= 1:
        return all_records, len(first_page) >= page_limit and max_pages <= 1

    end_dt = datetime.now(tz=UTC)
    window_start_ns = int((end_dt - timedelta(hours=max(1, hours))).timestamp() * 1e9)

    def _oldest_ts_ns(page: list[dict[str, Any]]) -> int | None:
        ts_ns_vals: list[int] = []
        for item in page:
            ts_str = item.get("_timestamp_utc")
            if not ts_str:
                continue
            try:
                ts_ns_vals.append(int(datetime.fromisoformat(str(ts_str)).timestamp() * 1e9))
            except ValueError:
                continue
        return min(ts_ns_vals) if ts_ns_vals else None

    prev_end_ns = int(end_dt.timestamp() * 1e9)
    last_page = first_page
    pages_fetched = 1

    while pages_fetched < max_pages and len(last_page) >= page_limit:
        oldest_ns = _oldest_ts_ns(last_page)
        if oldest_ns is None:
            return all_records, True
        next_end_ns = min(oldest_ns - 1, prev_end_ns - 1)
        if next_end_ns <= window_start_ns:
            return all_records, False

        page = query_fn(
            loki_url,
            logql,
            hours=hours,
            limit=page_limit,
            start_ns=window_start_ns,
            end_ns=next_end_ns,
        )
        if not page:
            return all_records, False
        all_records.extend(page)
        prev_end_ns = next_end_ns
        last_page = page
        pages_fetched += 1

    hit_cap = len(last_page) >= page_limit and pages_fetched >= max_pages
    return all_records, hit_cap
