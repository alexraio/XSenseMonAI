"""Deterministic Zero-Token Endpoint Pre-Filter & Cross-Layer Correlation Engine.

Unifies pfSense firewall telemetry (`FilterEvaluationResult`) with endpoint audit
events (`NormalizedEndpointEvent`) fetched from Grafana Loki:
1. Updates `DeviceIdentityStore` with fresh host <-> IP <-> MAC mappings from endpoint agents.
2. Attributes pfSense Tier 1 flows (`OutboundAnomalySummary`) to exact endpoint processes
   (`ProcessAttribution`) using `network_socket` telemetry within a configurable window.
3. Filters endpoint telemetry locally at 0 LLM tokens (dropping heartbeats, persistence
   baseline initialization, routine deduplicated sockets, and `known_endpoint_rules.json` matches).
4. Bundles correlated firewall + endpoint activity per host into `CorrelatedIncidentBundle`
   records before invoking the LLM.
"""

from __future__ import annotations

import ipaddress
import logging
from collections import defaultdict
from datetime import datetime
from typing import Any

from .config import AppConfig
from .device_identity import DeviceIdentityStore, normalize_hostname
from .filter_engine import DeduplicationCache, _append_unique_capped
from .known_endpoint_rules import KnownEndpointRulesStore
from .models import (
    CorrelatedIncidentBundle,
    EndpointAnomalySummary,
    FilterEvaluationResult,
    NormalizedEndpointEvent,
    OutboundAnomalySummary,
    ProcessAttribution,
)

logger = logging.getLogger(__name__)


def _is_loopback_ip(ip_str: str) -> bool:
    """Return True if `ip_str` is a loopback address (`127.0.0.0/8`, `::1`, or `localhost`)."""
    cleaned = (ip_str or "").strip().lower()
    if not cleaned:
        return False
    if cleaned == "localhost":
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return cleaned.startswith("127.") or cleaned == "::1"


def _host_matches_flow(ev: NormalizedEndpointEvent, flow: OutboundAnomalySummary) -> bool:
    """Return True if an endpoint event belongs to the source host of a Tier 1 flow."""
    ev_host = normalize_hostname(ev.host) or ev.host.strip().lower()
    flow_host = normalize_hostname(flow.src_host) or flow.src_host.strip().lower()
    if ev_host and flow_host and ev_host == flow_host:
        return True
    return bool(
        flow.src_ip
        and flow.src_ip != "unknown"
        and (ev.src_ip == flow.src_ip or flow.src_ip in ev.host_ips)
    )


def _socket_score(
    ev: NormalizedEndpointEvent,
    flow: OutboundAnomalySummary,
    max_window_seconds: int,
    flow_ref_ts: datetime,
) -> tuple[int, float] | None:
    """Return a match priority tuple `(priority, delta_seconds)` or `None` if unrelated.

    Lower `priority` is better:
    - `0`: exact `(dst_ip, dst_port, proto)` match
    - `1`: exact `(dst_ip, dst_port)` match
    - `2`: `(dst_ip, src_port)` match
    """
    if ev.category != "network_socket":
        return None
    if not _host_matches_flow(ev, flow):
        return None
    if ev.dst_ip != flow.dst_ip:
        return None

    delta_sec = abs((ev.timestamp - flow_ref_ts).total_seconds())
    # Allow events within the evaluation window or correlation tolerance around window_end
    if max_window_seconds > 0 and delta_sec > max(max_window_seconds, 3600):
        return None

    ev_proto = ev.proto.strip().lower()
    flow_proto = flow.proto.strip().lower()
    if ev.dst_port == flow.dst_port and ev.dst_port not in {"", "0"}:
        if ev_proto and flow_proto and ev_proto == flow_proto:
            return (0, delta_sec)
        return (1, delta_sec)

    if ev.src_port and ev.src_port != "0" and ev.src_port in flow.src_ports:
        return (2, delta_sec)

    return None


class EndpointCorrelationEngine:
    """Correlates pfSense firewall anomalies with cross-platform endpoint telemetry."""

    def __init__(
        self,
        config: AppConfig,
        dedup_cache: DeduplicationCache | None = None,
        known_rules: KnownEndpointRulesStore | None = None,
        identity_store: DeviceIdentityStore | None = None,
        runtime_store: Any | None = None,
    ) -> None:
        self.config = config
        self.runtime_store = runtime_store
        self.dedup = dedup_cache or DeduplicationCache(
            ttl_minutes=config.alert_dedup_ttl_minutes,
            state_path=config.state_file_path,
            runtime_store=runtime_store,
        )
        self.known_rules = known_rules or KnownEndpointRulesStore(
            file_path=config.known_endpoint_rules_path,
            runtime_store=runtime_store,
        )
        self.identity_store = identity_store or DeviceIdentityStore(
            file_path=config.dhcp_leases_path,
            lease_ttl_hours=config.dhcp_lease_ttl_hours,
            enable_ptr_fallback=config.enable_ptr_fallback,
            runtime_store=runtime_store,
        )

    def _attribute_tier1_flows(
        self,
        evaluation: FilterEvaluationResult,
        socket_events: list[NormalizedEndpointEvent],
    ) -> int:
        """Attach `ProcessAttribution` to Tier 1 flows using endpoint socket telemetry."""
        if not evaluation.tier1_anomalies or not socket_events:
            return 0

        attributed_count = 0
        for flow in evaluation.tier1_anomalies:
            best_score: tuple[int, float] | None = None
            best_ev: NormalizedEndpointEvent | None = None

            for ev in socket_events:
                score = _socket_score(
                    ev=ev,
                    flow=flow,
                    max_window_seconds=self.config.endpoint_correlation_window_seconds,
                    flow_ref_ts=evaluation.window_end,
                )
                if score is None:
                    continue
                if best_score is None or score < best_score:
                    best_score = score
                    best_ev = ev

            if best_ev is not None:
                flow.process_attribution = ProcessAttribution(
                    host=normalize_hostname(best_ev.host) or best_ev.host,
                    host_os=best_ev.host_os,
                    process_name=best_ev.process_name,
                    binary_path=best_ev.binary_path,
                    pid=best_ev.pid,
                    user=best_ev.user,
                    cmdline=best_ev.cmdline,
                    privacy_profile=best_ev.privacy_profile,
                    observed_at=best_ev.timestamp.isoformat(),
                )
                attributed_count += 1
        return attributed_count

    def _evaluate_endpoint_anomalies(
        self,
        endpoint_events: list[NormalizedEndpointEvent],
        record_dedup: bool,
    ) -> tuple[list[EndpointAnomalySummary], int, list[str]]:
        """Apply Zero-Token thresholds, known-rule suppression, and TTL dedup to endpoint logs."""
        self.known_rules.reload_if_changed()

        auth_groups: dict[tuple[str, str, str, str], list[NormalizedEndpointEvent]] = defaultdict(list)
        candidates: list[EndpointAnomalySummary] = []

        for ev in endpoint_events:
            host_norm = normalize_hostname(ev.host) or ev.host.strip().lower()
            sev = ev.severity_hint.strip().lower()
            cat = ev.category.strip().lower()
            sub = ev.sub_type.strip().lower()

            if cat == "heartbeat":
                continue

            if cat == "persistence":
                # Initial startup snapshot establishes baseline silently (0 alerts)
                if ev.persistence_change.strip().lower() == "baseline_initialized":
                    continue
                candidates.append(
                    EndpointAnomalySummary(
                        host=host_norm,
                        host_os=ev.host_os,
                        host_ips=list(ev.host_ips),
                        category=cat,
                        sub_type=sub,
                        severity_hint=sev if sev in {"high", "critical"} else "high",
                        action=ev.action or ev.persistence_change or "modified",
                        total_hits=max(1, ev.hit_count),
                        user=ev.user,
                        process_name=ev.process_name,
                        binary_path=ev.binary_path,
                        pid=ev.pid,
                        cmdline=ev.cmdline,
                        persistence_kind=ev.persistence_kind,
                        persistence_path=ev.persistence_path,
                        persistence_change=ev.persistence_change,
                        sample_raw_logs=[ev.raw_log[:220]] if ev.raw_log else [],
                    )
                )
                continue

            if cat == "network_socket":
                # Baseline and loopback-only listeners stay silent at 0 tokens; promote only
                # high/critical sockets or newly exposed non-loopback `listen_new` listeners.
                if sub in {"listen_baseline", "listen_loopback"}:
                    continue
                is_exposed_new_listener = (
                    sub == "listen_new"
                    and not _is_loopback_ip(ev.src_ip)
                    and sev in {"medium", "high", "critical"}
                )
                if sev in {"high", "critical"} or is_exposed_new_listener:
                    candidates.append(
                        EndpointAnomalySummary(
                            host=host_norm,
                            host_os=ev.host_os,
                            host_ips=list(ev.host_ips),
                            category=cat,
                            sub_type=sub,
                            severity_hint=sev if sev in {"medium", "high", "critical"} else "medium",
                            action=ev.action,
                            total_hits=max(1, ev.hit_count),
                            user=ev.user,
                            process_name=ev.process_name,
                            binary_path=ev.binary_path,
                            pid=ev.pid,
                            cmdline=ev.cmdline,
                            src_ip=ev.src_ip,
                            dst_ip=ev.dst_ip,
                            dst_port=ev.dst_port,
                            proto=ev.proto,
                            sample_raw_logs=[ev.raw_log[:220]] if ev.raw_log else [],
                        )
                    )
                continue

            if cat == "auth":
                is_immediate_high = (
                    sev in {"high", "critical"}
                    or "user_add" in sub
                    or "user_mod" in sub
                    or "priv" in sub
                    or "sudo_fail" in sub
                )
                if is_immediate_high:
                    candidates.append(
                        EndpointAnomalySummary(
                            host=host_norm,
                            host_os=ev.host_os,
                            host_ips=list(ev.host_ips),
                            category=cat,
                            sub_type=sub,
                            severity_hint=sev if sev in {"high", "critical"} else "high",
                            action=ev.action,
                            total_hits=max(1, ev.hit_count),
                            user=ev.user,
                            process_name=ev.process_name,
                            binary_path=ev.binary_path,
                            pid=ev.pid,
                            cmdline=ev.cmdline,
                            src_ip=ev.src_ip,
                            sample_raw_logs=[ev.raw_log[:220]] if ev.raw_log else [],
                        )
                    )
                elif "fail" in sub or ev.action in {"failed", "deny", "blocked"}:
                    key = (host_norm, sub, ev.user or "unknown", ev.src_ip or "local")
                    auth_groups[key].append(ev)
                continue

            if cat == "system" and sev in {"high", "critical"}:
                candidates.append(
                    EndpointAnomalySummary(
                        host=host_norm,
                        host_os=ev.host_os,
                        host_ips=list(ev.host_ips),
                        category=cat,
                        sub_type=sub,
                        severity_hint=sev,
                        action=ev.action,
                        total_hits=max(1, ev.hit_count),
                        user=ev.user,
                        process_name=ev.process_name,
                        binary_path=ev.binary_path,
                        pid=ev.pid,
                        cmdline=ev.cmdline,
                        sample_raw_logs=[ev.raw_log[:220]] if ev.raw_log else [],
                    )
                )

        # Promote auth failure groups exceeding threshold
        for (host_norm, sub, user, src_ip), group_events in auth_groups.items():
            total_hits = sum(max(1, e.hit_count) for e in group_events)
            if total_hits < self.config.endpoint_auth_fail_threshold:
                continue
            sample = group_events[0]
            raw_samples: list[str] = []
            for e in group_events:
                if e.raw_log:
                    _append_unique_capped(raw_samples, e.raw_log[:220], cap=3)
            candidates.append(
                EndpointAnomalySummary(
                    host=host_norm,
                    host_os=sample.host_os,
                    host_ips=list(sample.host_ips),
                    category="auth",
                    sub_type=sub,
                    severity_hint="high" if total_hits >= self.config.endpoint_auth_fail_threshold * 2 else "medium",
                    action=sample.action,
                    total_hits=total_hits,
                    user=user if user != "unknown" else "",
                    process_name=sample.process_name,
                    binary_path=sample.binary_path,
                    pid=sample.pid,
                    src_ip=src_ip if src_ip != "local" else "",
                    sample_raw_logs=raw_samples,
                )
            )

        # Apply KnownEndpointRules suppression and TTL deduplication
        filtered: list[EndpointAnomalySummary] = []
        suppressed_by_rules = 0
        dedup_keys: list[str] = []
        cap = self.config.max_prompt_items_per_tier

        for anomaly in sorted(candidates, key=lambda a: a.total_hits, reverse=True):
            if self.known_rules.match(anomaly) is not None:
                suppressed_by_rules += 1
                continue

            dedup_target = (
                anomaly.persistence_path
                or anomaly.binary_path
                or anomaly.process_name
                or anomaly.src_ip
                or anomaly.dst_port
                or "event"
            )
            dedup_key = f"ep:{anomaly.host}:{anomaly.category}:{anomaly.sub_type}:{dedup_target}"
            if self.dedup.is_suppressed(dedup_key):
                continue
            dedup_keys.append(dedup_key)
            filtered.append(anomaly)

        filtered = filtered[:cap]
        if filtered and dedup_keys and record_dedup:
            self.dedup.mark_alerted(dedup_keys)

        return filtered, suppressed_by_rules, dedup_keys

    @staticmethod
    def _build_correlated_incidents(
        evaluation: FilterEvaluationResult,
        endpoint_anomalies: list[EndpointAnomalySummary],
    ) -> list[CorrelatedIncidentBundle]:
        """Group cross-layer findings per host whenever pfSense and endpoint evidence overlap."""
        host_fw_findings: dict[str, list[str]] = defaultdict(list)
        host_ep_findings: dict[str, list[str]] = defaultdict(list)
        host_procs: dict[str, list[ProcessAttribution]] = defaultdict(list)
        host_meta: dict[str, tuple[str, list[str]]] = {}

        def _ensure_host_key(raw_host: str, fallback_ip: str = "") -> str:
            norm = normalize_hostname(raw_host) or raw_host.strip().lower()
            if norm:
                return norm
            return fallback_ip.strip()

        for t1 in evaluation.tier1_anomalies:
            hkey = _ensure_host_key(t1.src_host, t1.src_ip)
            if not hkey:
                continue
            host_fw_findings[hkey].append(
                f"Tier 1 {t1.sub_type}: {t1.src_ip} -> {t1.dst_ip}:{t1.dst_port}/{t1.proto} "
                f"[{t1.action}] ({t1.total_hits} hits)"
            )
            if t1.process_attribution is not None:
                host_procs[hkey].append(t1.process_attribution)
                host_meta[hkey] = (t1.process_attribution.host_os, [t1.src_ip] if t1.src_ip else [])

        for t2 in evaluation.tier2_events:
            hkey = _ensure_host_key(t2.src_host, t2.src_ip)
            if not hkey or hkey not in host_fw_findings and not any(
                a.host == hkey or t2.src_ip in a.host_ips for a in endpoint_anomalies
            ):
                continue
            host_fw_findings[hkey].append(
                f"Tier 2 {t2.sub_type}: {t2.src_ip} -> port {t2.dst_port}/{t2.proto} ({t2.total_hits} hits)"
            )

        if evaluation.router_source == "fritzbox":
            wan_spikes = [
                fb
                for fb in evaluation.fritzbox_anomalies
                if fb.sub_type in {"upload_traffic_spike", "download_traffic_spike"}
            ]
            for fb in evaluation.fritzbox_anomalies:
                target_ip = fb.dst_ip or fb.src_ip
                hkey = _ensure_host_key(fb.src_host, target_ip)
                if not hkey:
                    continue
                port_suffix = f":{fb.port}/{fb.proto}" if fb.port else ""
                host_fw_findings[hkey].append(
                    f"FRITZ!Box {fb.category}/{fb.sub_type}: {target_ip}{port_suffix} ({fb.action}, {fb.total_hits} hits)"
                )
            if wan_spikes and endpoint_anomalies:
                spike_desc = ", ".join(
                    f"{s.sub_type} ({s.upload_mbps or s.download_mbps:.1f} Mbps)"
                    for s in wan_spikes
                )
                for ep in endpoint_anomalies:
                    host_fw_findings[ep.host].append(f"FRITZ!Box WAN: {spike_desc}")

        # Map IPs back to canonical hostnames from endpoint anomalies when pfSense only knew the IP
        ip_to_ep_host: dict[str, str] = {}
        for ep in endpoint_anomalies:
            host_meta.setdefault(ep.host, (ep.host_os, list(ep.host_ips)))
            for ip in ep.host_ips:
                ip_to_ep_host[ip] = ep.host
            detail = ep.persistence_path or ep.binary_path or ep.process_name or ep.src_ip or ep.dst_port
            host_ep_findings[ep.host].append(
                f"Endpoint {ep.category}/{ep.sub_type}: {detail} ({ep.action}, {ep.total_hits} hits)"
            )

        for ip_key, target_host in ip_to_ep_host.items():
            if ip_key in host_fw_findings and target_host != ip_key:
                host_fw_findings[target_host].extend(host_fw_findings.pop(ip_key))
                host_procs[target_host].extend(host_procs.pop(ip_key, []))

        bundles: list[CorrelatedIncidentBundle] = []
        all_hosts = sorted(set(host_fw_findings.keys()) | set(host_ep_findings.keys()))
        for hkey in all_hosts:
            fw = list(host_fw_findings.get(hkey, []))
            ep_list = list(host_ep_findings.get(hkey, []))
            procs = list(host_procs.get(hkey, []))

            has_cross_layer = (bool(fw) and bool(ep_list)) or (bool(fw) and bool(procs))
            if not has_cross_layer:
                continue

            host_os, host_ips = host_meta.get(hkey, ("unknown", []))
            proc_names = ", ".join(
                sorted({p.binary_path or p.process_name for p in procs if (p.binary_path or p.process_name)})
            )
            summary_parts = [f"Cross-layer correlation on host '{hkey}'"]
            if proc_names:
                summary_parts.append(f"process attribution [{proc_names}]")
            if ep_list:
                summary_parts.append(f"{len(ep_list)} endpoint anomaly group(s)")
            if fw:
                layer_label = "FRITZ!Box event group(s)" if evaluation.router_source == "fritzbox" else "pfSense flow group(s)"
                summary_parts.append(f"{len(fw)} {layer_label}")

            bundles.append(
                CorrelatedIncidentBundle(
                    host=hkey,
                    host_os=host_os,
                    host_ips=host_ips,
                    summary=" — ".join(summary_parts),
                    firewall_findings=fw,
                    endpoint_findings=ep_list,
                    process_attributions=procs,
                )
            )
        return bundles

    def correlate(
        self,
        evaluation: FilterEvaluationResult,
        endpoint_events: list[NormalizedEndpointEvent],
        record_dedup: bool = True,
    ) -> FilterEvaluationResult:
        """Enrich `evaluation` with endpoint identity, process attribution, anomalies, and bundles."""
        if not endpoint_events:
            return evaluation

        self.identity_store.ingest_endpoint_identities(endpoint_events, now=evaluation.window_end)

        # Backfill missing src_host/src_mac on already-evaluated Tier 1 & Tier 2 items
        for t1 in evaluation.tier1_anomalies:
            if (not t1.src_host or not t1.src_mac) and t1.src_ip and t1.src_ip != "unknown":
                ident = self.identity_store.get_identity(t1.src_ip, allow_ptr=False)
                if ident is not None:
                    t1.src_host = t1.src_host or ident.hostname
                    t1.src_mac = t1.src_mac or ident.mac

        socket_events = [ev for ev in endpoint_events if ev.category == "network_socket"]
        attributed_count = self._attribute_tier1_flows(evaluation, socket_events)

        endpoint_anomalies, suppressed_rules, _ = self._evaluate_endpoint_anomalies(
            endpoint_events=endpoint_events,
            record_dedup=record_dedup,
        )

        # Re-count suppressed dedup? Track rule suppressions directly
        evaluation.endpoint_anomalies = endpoint_anomalies
        evaluation.suppressed_endpoint_rules_count = suppressed_rules

        bundles = self._build_correlated_incidents(evaluation, endpoint_anomalies)
        evaluation.correlated_incidents = bundles

        if endpoint_anomalies:
            evaluation.trigger_reasons.append(
                f"Detected {len(endpoint_anomalies)} endpoint security anomaly group(s)"
            )
            evaluation.should_invoke_ai = True

        if bundles:
            evaluation.trigger_reasons.append(
                f"Correlated {len(bundles)} cross-layer firewall/endpoint incident(s) (attributed_flows={attributed_count})"
            )
            evaluation.should_invoke_ai = True

        if evaluation.should_invoke_ai:
            involved_hosts: set[str] = {a.host for a in endpoint_anomalies if a.host}
            involved_hosts.update(b.host for b in bundles if b.host)
            involved_hosts.update(
                t1.src_host for t1 in evaluation.tier1_anomalies if t1.src_host
            )
            evaluation.known_endpoint_rules_context = self.known_rules.get_context_for_hosts(
                involved_hosts
            )

        return evaluation
