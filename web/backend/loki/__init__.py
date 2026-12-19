"""Loki transport, pagination, enrichment, and domain query modules."""

from __future__ import annotations

from .client import (
    LokiMetricRangeQueryFn,
    LokiPaginatedRecordsQueryFn,
    LokiQueryError,
    LokiRangeQueryFn,
    LokiReadyFn,
    LokiRecordsQueryFn,
    check_loki_ready,
    parse_loki_streams,
    query_loki_metric_range,
    query_loki_range,
    query_loki_range_ns,
    query_loki_records,
    query_loki_records_paginated,
)
from .enrichment import (
    GeoIPBatchFn,
    apply_ptr_to_identities,
    build_dhcp_identities,
    clean_placeholder,
    clear_ptr_cache,
    enrich_ip_identity,
    format_identity_label,
    get_cached_ptr,
    load_leases_by_ip,
    parse_gateway_set,
    resolve_geoip_batch,
    resolve_ptr_batch,
    role_tuple,
)
from .explorer import query_event_explorer
from .inventory import fetch_discovered_devices, fetch_endpoint_agents
from .overview import (
    backfill_reports_from_loki,
    discover_pfsense_syslog,
    fetch_dashboard_overview,
)
from .rule_advisor import fetch_rule_advisor_suggestions

__all__ = [
    "GeoIPBatchFn",
    "LokiMetricRangeQueryFn",
    "LokiPaginatedRecordsQueryFn",
    "LokiQueryError",
    "LokiRangeQueryFn",
    "LokiReadyFn",
    "LokiRecordsQueryFn",
    "apply_ptr_to_identities",
    "backfill_reports_from_loki",
    "build_dhcp_identities",
    "check_loki_ready",
    "clean_placeholder",
    "clear_ptr_cache",
    "discover_pfsense_syslog",
    "enrich_ip_identity",
    "fetch_dashboard_overview",
    "fetch_discovered_devices",
    "fetch_endpoint_agents",
    "fetch_rule_advisor_suggestions",
    "format_identity_label",
    "get_cached_ptr",
    "load_leases_by_ip",
    "parse_gateway_set",
    "parse_loki_streams",
    "query_event_explorer",
    "query_loki_metric_range",
    "query_loki_range",
    "query_loki_range_ns",
    "query_loki_records",
    "query_loki_records_paginated",
    "resolve_geoip_batch",
    "resolve_ptr_batch",
    "role_tuple",
]
