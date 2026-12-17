"""Zero-Token Pre-Filter Engine and Anti-Spam Deduplication Cache."""

from __future__ import annotations

import ipaddress
import json
import logging
import time
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any

from .config import AppConfig
from .device_identity import DeviceIdentityStore, normalize_hostname, normalize_mac
from .known_flows import KnownFlowsStore
from .models import (
    ActiveMonitoringMode,
    AuthOrAccessSummary,
    FilterEvaluationResult,
    NormalizedLogEvent,
    OutboundAnomalySummary,
    WanOffenderSummary,
)
from .network_context import (
    format_rule_tracker,
    is_gateway_ip,
    is_ip_outside_subnet,
    lookup_mac_vendor,
    parse_interface_context,
)

logger = logging.getLogger(__name__)


def _append_unique_capped(items: list[str], value: str, cap: int = 5) -> None:
    """Append `value` to `items` if non-empty, distinct, and below `cap`."""
    if value and value not in items and len(items) < cap:
        items.append(value)


type _IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


def _parse_ip_entries(entries: set[str]) -> tuple[set[str], tuple[_IPNetwork, ...]]:
    """Split whitelist entries into exact strings and parsed IPv4/IPv6 CIDR networks."""
    exact: set[str] = set()
    networks: list[_IPNetwork] = []
    for raw in entries:
        token = raw.strip()
        if not token:
            continue
        if "/" in token:
            try:
                networks.append(ipaddress.ip_network(token, strict=False))
                continue
            except ValueError:
                pass
        exact.add(token)
    return exact, tuple(networks)


class DeduplicationCache:
    """TTL-based cache to prevent repeated Telegram/AI alerts for the same ongoing offender."""

    def __init__(
        self,
        ttl_minutes: int,
        state_path: Path | None = None,
        runtime_store: Any | None = None,
    ) -> None:
        self.ttl_seconds = max(0, ttl_minutes * 60)
        self.state_path = state_path
        self.runtime_store = runtime_store
        self._store: dict[str, float] = {}
        self._load()

    def _load(self) -> None:
        raw: Any | None = None
        if self.runtime_store is not None:
            try:
                raw = self.runtime_store.get_state_blob("dedup_cache")
            except Exception as exc:  # noqa: BLE001
                logger.warning("Could not load deduplication state from runtime store: %s", exc)
                return
        elif self.state_path and self.state_path.exists():
            try:
                raw = json.loads(self.state_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
                logger.warning("Could not load deduplication state file %s: %s", self.state_path, exc)
                return

        if not isinstance(raw, dict):
            return
        now = time.time()
        self._store = {
            str(k): float(v)
            for k, v in raw.items()
            if isinstance(v, (int, float)) and (now - float(v)) < self.ttl_seconds
        }

    def save(self) -> None:
        if self.runtime_store is not None:
            try:
                self.runtime_store.set_state_blob("dedup_cache", self._store)
            except Exception as exc:  # noqa: BLE001
                logger.warning("Could not persist deduplication state to runtime store: %s", exc)
            return

        if not self.state_path:
            return
        try:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            self.state_path.write_text(json.dumps(self._store, indent=2), encoding="utf-8")
        except (OSError, TypeError, ValueError) as exc:
            logger.warning("Could not persist deduplication state file %s: %s", self.state_path, exc)

    def is_suppressed(self, key: str, now: float | None = None) -> bool:
        """Return True if key was already alerted within the TTL cooldown window."""
        if self.ttl_seconds <= 0:
            return False
        current = now if now is not None else time.time()
        last_seen = self._store.get(key)
        return last_seen is not None and (current - last_seen) < self.ttl_seconds

    def mark_alerted(self, keys: list[str], now: float | None = None) -> None:
        """Record keys as alerted at the current timestamp and prune expired entries."""
        if self.ttl_seconds <= 0:
            return
        current = now if now is not None else time.time()
        # Prune expired
        expired = [k for k, ts in self._store.items() if (current - ts) >= self.ttl_seconds]
        for k in expired:
            del self._store[k]
        for key in keys:
            self._store[key] = current
        self.save()


class ZeroTokenFilterEngine:
    """Evaluates normalized Loki events locally and decides whether Anthropic API is needed."""

    def __init__(
        self,
        config: AppConfig,
        dedup_cache: DeduplicationCache | None = None,
        known_flows: KnownFlowsStore | None = None,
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
        self.known_flows = known_flows or KnownFlowsStore(
            file_path=config.known_flows_path,
            inline_expressions=config.whitelist_flows,
            runtime_store=runtime_store,
        )
        self.identity_store = identity_store or DeviceIdentityStore(
            file_path=config.dhcp_leases_path,
            lease_ttl_hours=config.dhcp_lease_ttl_hours,
            enable_ptr_fallback=config.enable_ptr_fallback,
            runtime_store=runtime_store,
        )
        self.interface_roles = parse_interface_context(config.pfsense_interface_context)
        self._ip_entry_cache: dict[
            frozenset[str], tuple[set[str], tuple[_IPNetwork, ...]]
        ] = {}

    def _get_parsed_ip_entries(
        self, entries: set[str]
    ) -> tuple[set[str], tuple[_IPNetwork, ...]]:
        key = frozenset(entries)
        cached = self._ip_entry_cache.get(key)
        if cached is None:
            cached = _parse_ip_entries(entries)
            self._ip_entry_cache[key] = cached
        return cached

    def _ip_in_entries(self, ip_str: str, entries: set[str]) -> bool:
        if not entries or not ip_str or ip_str == "unknown":
            return False
        exact, networks = self._get_parsed_ip_entries(entries)
        if ip_str in exact:
            return True
        if not networks:
            return False
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        return any(addr in net for net in networks)

    def _is_whitelisted_external_ip(self, ip_str: str) -> bool:
        """Return True if `ip_str` matches `WHITELIST_EXTERNAL_IPS` (exact IP or CIDR)."""
        return self._ip_in_entries(ip_str, self.config.whitelist_external_ips)

    def _is_whitelisted_internal_source(self, ev: NormalizedLogEvent) -> bool:
        """Return True if `ev` matches `WHITELIST_INTERNAL_IPS` by IP, CIDR, Hostname, or MAC."""
        if not self.config.whitelist_internal_ips:
            return False
        if self._ip_in_entries(ev.src_ip, self.config.whitelist_internal_ips):
            return True
        norm_entries = {item.lower() for item in self.config.whitelist_internal_ips}
        if ev.src_host and (
            ev.src_host.lower() in norm_entries
            or normalize_hostname(ev.src_host) in {normalize_hostname(x) for x in norm_entries}
        ):
            return True
        return bool(
            ev.src_mac
            and normalize_mac(ev.src_mac) in {normalize_mac(x) for x in norm_entries if x}
        )

    def evaluate(
        self,
        events: list[NormalizedLogEvent],
        window_start: datetime,
        window_end: datetime,
        active_mode: ActiveMonitoringMode | None = None,
        record_dedup: bool = True,
    ) -> FilterEvaluationResult:
        """Aggregate events into the 3 security tiers and check detection thresholds."""
        effective_mode: ActiveMonitoringMode = (
            active_mode
            if active_mode is not None
            else ("steady" if self.config.monitoring_mode == "steady" else "onboarding")
        )
        self.known_flows.reload_if_changed()
        self.identity_store.enrich_events(events)

        tier1_groups: dict[tuple[str, str, str, str, str, str], int] = defaultdict(int)
        tier1_flags: dict[tuple[str, str, str, str, str, str], str] = {}
        tier1_src_ports: dict[tuple[str, str, str, str, str, str], list[str]] = defaultdict(list)
        tier1_identities: dict[tuple[str, str, str, str, str, str], tuple[str, str, str, str]] = {}
        tier1_interfaces: dict[tuple[str, str, str, str, str, str], list[str]] = defaultdict(list)
        tier1_directions: dict[tuple[str, str, str, str, str, str], list[str]] = defaultdict(list)
        tier1_rule_trackers: dict[tuple[str, str, str, str, str, str], list[str]] = defaultdict(list)
        tier1_outside_subnet: dict[tuple[str, str, str, str, str, str], bool] = {}
        tier1_dst_gateway: dict[tuple[str, str, str, str, str, str], bool] = {}

        tier2_groups: dict[tuple[str, str, str, str, str], int] = defaultdict(int)
        tier2_samples: dict[tuple[str, str, str, str, str], list[str]] = defaultdict(list)
        tier2_identities: dict[tuple[str, str, str, str, str], tuple[str, str]] = {}
        tier2_interfaces: dict[tuple[str, str, str, str, str], list[str]] = defaultdict(list)

        tier3_hits_by_ip: dict[str, int] = defaultdict(int)
        tier3_ports_by_ip: dict[str, set[str]] = defaultdict(set)
        tier3_protos_by_ip: dict[str, set[str]] = defaultdict(set)
        total_raw_wan_blocks = 0
        suppressed_by_known_flows = 0
        observed_internal_ips: set[str] = set()
        observed_internal_hosts: set[str] = set()
        observed_internal_macs: set[str] = set()

        for ev in events:
            if ev.security_tier == "tier_0_dhcp_identity":
                continue

            # Defense-in-depth: ignore out-of-state TCP teardown/keepalive blocks (FA, FPA, A, R without SYN)
            if (
                ev.proto.lower() == "tcp"
                and ev.action.lower() == "block"
                and ev.tcp_flags
                and "S" not in ev.tcp_flags.upper()
            ):
                continue

            # Defense-in-depth: inbound traffic arriving on a configured WAN interface is never
            # internal lateral movement (prevents Double-NAT / DMZ RFC1918 bogon false positives).
            effective_tier = ev.security_tier
            effective_sub_type = ev.sub_type
            if (
                ev.interface
                and ev.interface.strip().lower() in self.config.pfsense_wan_interfaces
                and ev.direction.lower() == "in"
                and effective_tier == "tier_1_outbound_suspicious"
            ):
                if ev.action.lower() == "pass":
                    effective_tier = "tier_2_access_and_auth"
                    effective_sub_type = "wan_inbound_pass"
                elif ev.action.lower() == "block":
                    effective_tier = "tier_3_wan_blocked"
                    effective_sub_type = "wan_inbound_block"

            # ------------------------------------------------------------------
            # Tier 1: Suspicious Outbound / Internal Lateral Blocked
            # ------------------------------------------------------------------
            if effective_tier == "tier_1_outbound_suspicious":
                observed_internal_ips.add(ev.src_ip)
                observed_internal_ips.add(ev.dst_ip)
                if ev.src_host:
                    observed_internal_hosts.add(ev.src_host)
                if ev.dst_host:
                    observed_internal_hosts.add(ev.dst_host)
                if ev.src_mac:
                    observed_internal_macs.add(ev.src_mac)
                if ev.dst_mac:
                    observed_internal_macs.add(ev.dst_mac)

                if self.known_flows.match_event(ev) is not None:
                    suppressed_by_known_flows += 1
                    continue

                if (
                    self._is_whitelisted_internal_source(ev)
                    and effective_sub_type == "outbound_uncommon_port"
                    and ev.action.lower() == "pass"
                ):
                    continue
                if self._is_whitelisted_external_ip(ev.dst_ip):
                    continue
                if (
                    effective_sub_type == "outbound_uncommon_port"
                    and ev.dst_port in self.config.whitelist_outbound_ports
                ):
                    continue

                t1_key = (ev.src_ip, ev.dst_ip, ev.dst_port, ev.proto, ev.action, effective_sub_type)
                tier1_groups[t1_key] += ev.hit_count
                if t1_key not in tier1_identities:
                    tier1_identities[t1_key] = (ev.src_host, ev.src_mac, ev.dst_host, ev.dst_mac)
                if ev.tcp_flags and not tier1_flags.get(t1_key):
                    tier1_flags[t1_key] = ev.tcp_flags
                if ev.src_port and ev.src_port != "0":
                    _append_unique_capped(tier1_src_ports[t1_key], ev.src_port)

                iface_clean = (ev.interface or "").strip().lower()
                if iface_clean and iface_clean != "unknown":
                    _append_unique_capped(tier1_interfaces[t1_key], iface_clean)
                dir_clean = (ev.direction or "").strip().lower()
                if dir_clean and dir_clean != "unknown":
                    _append_unique_capped(tier1_directions[t1_key], dir_clean)
                tracker_label = format_rule_tracker(ev.rule_tracker)
                if tracker_label:
                    _append_unique_capped(tier1_rule_trackers[t1_key], tracker_label)

                if dir_clean == "in" and is_ip_outside_subnet(
                    ev.src_ip, self.interface_roles.get(iface_clean)
                ):
                    tier1_outside_subnet[t1_key] = True
                if is_gateway_ip(
                    ev.dst_ip, self.config.pfsense_gateway_ips, ev.firewall_host
                ):
                    tier1_dst_gateway[t1_key] = True

            # ------------------------------------------------------------------
            # Tier 2: Allowed Inbound WAN & pfSense Authentication Logs
            # ------------------------------------------------------------------
            elif effective_tier == "tier_2_access_and_auth":
                if self._is_whitelisted_external_ip(ev.src_ip):
                    continue
                t2_key = (ev.src_ip, effective_sub_type, ev.action, ev.dst_port, ev.proto)
                tier2_groups[t2_key] += ev.hit_count
                if t2_key not in tier2_identities:
                    tier2_identities[t2_key] = (ev.src_host, ev.src_mac)
                iface_clean = (ev.interface or "").strip().lower()
                if iface_clean and iface_clean != "unknown":
                    _append_unique_capped(tier2_interfaces[t2_key], iface_clean)
                if ev.raw_log and len(tier2_samples[t2_key]) < 3:
                    tier2_samples[t2_key].append(ev.raw_log[:220])

            # ------------------------------------------------------------------
            # Tier 3: Blocked Inbound WAN Traffic (Pre-aggregated by Vector)
            # ------------------------------------------------------------------
            elif effective_tier == "tier_3_wan_blocked":
                if ev.src_ip == "unknown" or self._is_whitelisted_external_ip(ev.src_ip):
                    continue
                total_raw_wan_blocks += ev.hit_count
                tier3_hits_by_ip[ev.src_ip] += ev.hit_count
                if ev.dst_port and ev.dst_port != "0":
                    tier3_ports_by_ip[ev.src_ip].add(ev.dst_port)
                if ev.proto and ev.proto != "unknown":
                    tier3_protos_by_ip[ev.src_ip].add(ev.proto)

        # Build Tier 1 summaries (filtered by deduplication cache)
        suppressed_count = 0
        new_dedup_keys: list[str] = []

        tier1_list: list[OutboundAnomalySummary] = []
        for (src_ip, dst_ip, dst_port, proto, action, sub_type), hits in sorted(
            tier1_groups.items(), key=lambda x: x[1], reverse=True
        ):
            t1_key = (src_ip, dst_ip, dst_port, proto, action, sub_type)
            src_host, src_mac, dst_host, dst_mac = tier1_identities.get(t1_key, ("", "", "", ""))
            src_dedup = src_host or src_mac or src_ip
            dst_dedup = (
                (dst_host or dst_mac or dst_ip)
                if sub_type == "internal_lateral_blocked"
                else dst_ip
            )
            dedup_key = f"tier1:{src_dedup}:{dst_dedup}:{dst_port}:{sub_type}"
            if self.dedup.is_suppressed(dedup_key):
                suppressed_count += 1
                continue
            new_dedup_keys.append(dedup_key)
            ifaces = tier1_interfaces.get(t1_key, [])
            iface_labels = [
                self.interface_roles[i].display_label()
                for i in ifaces
                if i in self.interface_roles
            ]
            tier1_list.append(
                OutboundAnomalySummary(
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    dst_port=dst_port,
                    proto=proto,
                    action=action,
                    sub_type=sub_type,
                    total_hits=hits,
                    src_ports=tier1_src_ports.get(t1_key, []),
                    sample_tcp_flags=tier1_flags.get(t1_key, ""),
                    interfaces=ifaces,
                    interface_labels=iface_labels,
                    directions=tier1_directions.get(t1_key, []),
                    rule_trackers=tier1_rule_trackers.get(t1_key, []),
                    src_host=src_host,
                    src_mac=src_mac,
                    src_mac_vendor=lookup_mac_vendor(src_mac),
                    dst_host=dst_host,
                    dst_mac=dst_mac,
                    dst_mac_vendor=lookup_mac_vendor(dst_mac),
                    source_outside_interface_subnet=tier1_outside_subnet.get(t1_key, False),
                    dst_is_firewall_gateway=tier1_dst_gateway.get(t1_key, False),
                )
            )

        # Build Tier 2 summaries
        tier2_list: list[AuthOrAccessSummary] = []
        for (src_ip, sub_type, action, dst_port, proto), hits in sorted(
            tier2_groups.items(), key=lambda x: x[1], reverse=True
        ):
            t2_key = (src_ip, sub_type, action, dst_port, proto)
            src_host, src_mac = tier2_identities.get(t2_key, ("", ""))
            src_dedup = src_host or src_mac or src_ip
            dedup_key = f"tier2:{src_dedup}:{sub_type}:{dst_port}"
            if self.dedup.is_suppressed(dedup_key):
                suppressed_count += 1
                continue
            new_dedup_keys.append(dedup_key)
            tier2_list.append(
                AuthOrAccessSummary(
                    src_ip=src_ip,
                    sub_type=sub_type,
                    action=action,
                    dst_port=dst_port,
                    proto=proto,
                    total_hits=hits,
                    interfaces=tier2_interfaces.get(t2_key, []),
                    sample_raw_logs=tier2_samples[t2_key],
                    src_host=src_host,
                    src_mac=src_mac,
                    src_mac_vendor=lookup_mac_vendor(src_mac),
                )
            )

        # Cap Tier 1 and Tier 2 items to protect the LLM context window
        cap = self.config.max_prompt_items_per_tier
        tier1_list = tier1_list[:cap]
        tier2_list = tier2_list[:cap]

        correlated_ips = (
            {t1.dst_ip for t1 in tier1_list}
            | {t1.src_ip for t1 in tier1_list}
            | {t2.src_ip for t2 in tier2_list}
        )

        # Build Tier 3 summaries (only offenders exceeding hit threshold or port-scan threshold)
        tier3_list: list[WanOffenderSummary] = []
        uncorrelated_wan_scanners_count = 0
        for src_ip, total_hits in sorted(
            tier3_hits_by_ip.items(), key=lambda x: x[1], reverse=True
        ):
            ports = sorted(tier3_ports_by_ip[src_ip])
            distinct_ports = len(ports)
            is_high_vol = total_hits >= self.config.wan_block_hit_threshold
            is_scanner = distinct_ports >= self.config.wan_port_scan_threshold

            if not (is_high_vol or is_scanner):
                continue

            if effective_mode == "steady" and src_ip not in correlated_ips:
                uncorrelated_wan_scanners_count += 1
                continue

            dedup_key = f"tier3:{src_ip}:{'scan' if is_scanner else 'flood'}"
            if self.dedup.is_suppressed(dedup_key):
                suppressed_count += 1
                continue
            new_dedup_keys.append(dedup_key)

            tier3_list.append(
                WanOffenderSummary(
                    src_ip=src_ip,
                    total_blocked_hits=total_hits,
                    distinct_ports_count=distinct_ports,
                    targeted_ports=ports[:20],
                    protocols=sorted(tier3_protos_by_ip[src_ip]),
                    is_port_scanner=is_scanner,
                    is_high_volume=is_high_vol,
                )
            )

        tier3_list = tier3_list[:cap]

        trigger_reasons: list[str] = []
        if len(tier1_list) >= self.config.outbound_suspicious_threshold:
            trigger_reasons.append(
                f"Detected {len(tier1_list)} suspicious outbound/internal traffic flow(s) (Tier 1)"
            )
        if len(tier2_list) >= self.config.auth_event_threshold:
            trigger_reasons.append(
                f"Detected {len(tier2_list)} authentication or allowed WAN access event group(s) (Tier 2)"
            )
        if effective_mode == "onboarding" and tier3_list:
            trigger_reasons.append(
                f"Detected {len(tier3_list)} aggressive external WAN offender(s) exceeding thresholds (Tier 3)"
            )
        elif effective_mode == "steady" and trigger_reasons and tier3_list:
            trigger_reasons.append(
                f"Correlated {len(tier3_list)} active external WAN scanner IP(s) with Tier 1/2 event(s)"
            )

        should_invoke = len(trigger_reasons) > 0
        if should_invoke and new_dedup_keys and record_dedup:
            self.dedup.mark_alerted(new_dedup_keys)

        known_context = (
            self.known_flows.get_llm_context(
                relevant_ips=observed_internal_ips,
                relevant_hosts=observed_internal_hosts,
                relevant_macs=observed_internal_macs,
            )
            if should_invoke
            else []
        )

        return FilterEvaluationResult(
            window_start=window_start,
            window_end=window_end,
            active_mode=effective_mode,
            should_invoke_ai=should_invoke,
            trigger_reasons=trigger_reasons,
            tier1_anomalies=tier1_list,
            tier2_events=tier2_list,
            tier3_offenders=tier3_list,
            total_raw_wan_blocks=total_raw_wan_blocks,
            uncorrelated_wan_scanners_count=uncorrelated_wan_scanners_count,
            suppressed_by_dedup_count=suppressed_count,
            suppressed_by_known_flows_count=suppressed_by_known_flows,
            known_flows_context=known_context,
        )
