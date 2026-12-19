"""Backwards-compatible facade over `backend.loki` domain modules."""

from __future__ import annotations

import socket
from datetime import datetime
from pathlib import Path
from typing import Any

from runtime_store import RuntimeStore

from .loki.client import check_loki_ready as check_loki_ready
from .loki.client import query_loki_metric_range, query_loki_range
from .loki.enrichment import clear_ptr_cache as clear_ptr_cache
from .loki.enrichment import resolve_ptr_batch as _resolve_ptr_batch
from .loki.explorer import query_event_explorer as _query_event_explorer_impl
from .loki.inventory import fetch_discovered_devices as _fetch_discovered_devices_impl
from .loki.inventory import fetch_endpoint_agents as _fetch_endpoint_agents_impl
from .loki.overview import backfill_reports_from_loki as _backfill_reports_from_loki_impl
from .loki.overview import discover_pfsense_syslog as _discover_pfsense_syslog_impl
from .loki.overview import fetch_dashboard_overview as _fetch_dashboard_overview_impl
from .loki.rule_advisor import fetch_rule_advisor_suggestions as _fetch_rule_advisor_impl

__all__ = [
    "socket",
    "check_loki_ready",
    "_query_loki_range",
    "_query_loki_metric_range",
    "clear_ptr_cache",
    "_resolve_ptr_batch",
    "fetch_dashboard_overview",
    "discover_pfsense_syslog",
    "backfill_reports_from_loki",
    "fetch_endpoint_agents",
    "fetch_discovered_devices",
    "query_event_explorer",
    "fetch_rule_advisor_suggestions",
]


def _query_loki_range(
    loki_url: str,
    query: str,
    start: datetime,
    end: datetime,
    limit: int = 2000,
    timeout: float = 10.0,
) -> list[dict[str, Any]]:
    return query_loki_range(loki_url, query, start, end, limit=limit, timeout=timeout)


def _query_loki_metric_range(
    loki_url: str,
    query: str,
    start: datetime,
    end: datetime,
    step_seconds: int = 3600,
    timeout: float = 15.0,
) -> list[dict[str, Any]]:
    return query_loki_metric_range(
        loki_url,
        query,
        start,
        end,
        step_seconds=step_seconds,
        timeout=timeout,
    )


def fetch_dashboard_overview(
    loki_url: str,
    *,
    router_source: str = "pfsense",
    hours: int = 24,
) -> dict[str, Any]:
    """Compute 24h KPIs and hourly bucket series from Loki without heavy log scans."""
    return _fetch_dashboard_overview_impl(
        loki_url,
        router_source=router_source,
        hours=hours,
        ready_fn=check_loki_ready,
        query_range_fn=_query_loki_range,
        query_metric_range_fn=_query_loki_metric_range,
    )


def discover_pfsense_syslog(
    loki_url: str,
    *,
    lookback_minutes: int = 15,
    configured_interface_context: str = "",
) -> dict[str, Any]:
    """Inspect per-tier `{app="pfsense"}` streams to detect interfaces, gateways, and Double-NAT DMZ."""
    return _discover_pfsense_syslog_impl(
        loki_url,
        lookback_minutes=lookback_minutes,
        configured_interface_context=configured_interface_context,
        ready_fn=check_loki_ready,
        query_range_fn=_query_loki_range,
    )


def backfill_reports_from_loki(
    loki_url: str,
    store: RuntimeStore,
    *,
    hours: int = 168,
) -> int:
    """Import historical `{security_tier="ai_report"}` entries from Loki into SQLite if missing."""
    return _backfill_reports_from_loki_impl(
        loki_url,
        store,
        hours=hours,
        ready_fn=check_loki_ready,
        query_range_fn=_query_loki_range,
    )


def fetch_endpoint_agents(loki_url: str, *, hours: int = 168) -> dict[str, Any]:
    """Aggregate connected endpoint audit agents (`{app='endpoint_audit'}`) from Loki."""
    return _fetch_endpoint_agents_impl(
        loki_url,
        hours=hours,
        ready_fn=check_loki_ready,
        query_range_fn=_query_loki_range,
    )


def fetch_discovered_devices(
    loki_url: str,
    analyzer_state_dir: Path,
    *,
    hours: int = 168,
    enable_ptr_fallback: bool = True,
    interface_context: str = "",
    store: RuntimeStore | None = None,
) -> dict[str, Any]:
    """Merge persisted DHCP leases with live Loki DHCP, FRITZ!Box, Endpoint, OUI vendor, and PTR."""
    return _fetch_discovered_devices_impl(
        loki_url,
        analyzer_state_dir,
        hours=hours,
        enable_ptr_fallback=enable_ptr_fallback,
        interface_context=interface_context,
        store=store,
        ready_fn=check_loki_ready,
        query_range_fn=_query_loki_range,
    )


def query_event_explorer(
    loki_url: str,
    *,
    source: str = "all",
    tier: str = "",
    search: str = "",
    minutes: int = 60,
    limit: int = 100,
    analyzer_state_dir: Path | None = None,
    store: RuntimeStore | None = None,
) -> dict[str, Any]:
    """Query recent raw telemetry events from Loki with safe LogQL allowlists."""
    return _query_event_explorer_impl(
        loki_url,
        source=source,
        tier=tier,
        search=search,
        minutes=minutes,
        limit=limit,
        analyzer_state_dir=analyzer_state_dir,
        store=store,
        ready_fn=check_loki_ready,
        query_range_fn=_query_loki_range,
    )


def fetch_rule_advisor_suggestions(
    loki_url: str,
    config_dir: Path,
    analyzer_state_dir: Path,
    raw_settings: dict[str, Any],
    store: RuntimeStore,
    *,
    hours: int = 24,
    max_per_type: int = 10,
) -> dict[str, Any]:
    """Generate Zero-Token rule candidates across Flows, Endpoint, and FRITZ!Box from Loki + AI reports."""
    return _fetch_rule_advisor_impl(
        loki_url,
        config_dir,
        analyzer_state_dir,
        raw_settings,
        store,
        hours=hours,
        max_per_type=max_per_type,
        ready_fn=check_loki_ready,
        query_range_fn=_query_loki_range,
    )
