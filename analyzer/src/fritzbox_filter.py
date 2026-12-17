"""Deterministic Zero-Token Pre-Filter Engine for AVM FRITZ!Box TR-064 telemetry."""

from __future__ import annotations

import logging
from collections import defaultdict
from datetime import datetime
from typing import Any

from .config import AppConfig
from .device_identity import DeviceIdentityStore, normalize_hostname, normalize_mac
from .filter_engine import DeduplicationCache, _append_unique_capped
from .known_fritzbox_rules import KnownFritzBoxRulesStore
from .models import (
    ActiveMonitoringMode,
    FilterEvaluationResult,
    FritzBoxAnomalySummary,
    FritzBoxTelemetrySnapshot,
    NormalizedFritzBoxEvent,
)
from .network_context import lookup_mac_vendor

logger = logging.getLogger(__name__)

# Routine / baseline sub-types that update state/Grafana silently at 0 LLM tokens
SILENT_FRITZBOX_SUBTYPES = frozenset(
    {
        "device_baseline",
        "port_mapping_baseline",
        "posture_baseline",
        "wan_baseline",
        "device_inventory",
        "device_ip_changed",
        "wan_telemetry",
        "wan_link_up",
        "dsl_sync_ok",
        "wan_connected",
        "port_mapping_removed",
        "webgui_login_success",
        "vpn_connected",
        "vpn_disconnected",
    }
)

IMMEDIATE_EXPOSURE_SUBTYPES = frozenset(
    {
        "port_mapping_added",
        "port_mapping_changed",
        "upnp_port_opened",
        "dmz_exposed_host_changed",
        "remote_access_changed",
        "dns_config_changed",
        "port_forward_log",
        "remote_access_log",
    }
)

WAN_DISRUPTION_SUBTYPES = frozenset(
    {
        "wan_link_down",
        "wan_disconnected",
        "dsl_sync_lost",
        "pppoe_error",
        "wan_error",
    }
)


class FritzBoxFilterEngine:
    """Evaluates normalized FRITZ!Box Loki events at 0 baseline LLM tokens."""

    def __init__(
        self,
        config: AppConfig,
        dedup_cache: DeduplicationCache | None = None,
        known_rules: KnownFritzBoxRulesStore | None = None,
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
        self.known_rules = known_rules or KnownFritzBoxRulesStore(
            file_path=config.known_fritzbox_rules_path,
            runtime_store=runtime_store,
        )
        self.identity_store = identity_store or DeviceIdentityStore(
            file_path=config.dhcp_leases_path,
            lease_ttl_hours=config.dhcp_lease_ttl_hours,
            enable_ptr_fallback=config.enable_ptr_fallback,
            runtime_store=runtime_store,
        )

    def _ingest_device_identities(self, events: list[NormalizedFritzBoxEvent]) -> None:
        """Update `DeviceIdentityStore` from FRITZ!Box `Hosts:1` events."""
        updated = 0
        for ev in sorted(events, key=lambda e: e.timestamp):
            if ev.category != "device":
                continue
            mac = normalize_mac(ev.src_mac)
            host = normalize_hostname(ev.src_host)
            ip = (ev.src_ip or "").strip()
            if ip and (mac or host):
                self.identity_store.update_lease(
                    ip=ip,
                    mac=mac,
                    hostname=host,
                    action="lease_ack",
                    interface=ev.interface_type or "fritzbox",
                    timestamp=ev.timestamp,
                    source="fritzbox",
                    persist=False,
                )
                updated += 1
        if updated > 0:
            self.identity_store.save()

    def _build_snapshot(
        self, events: list[NormalizedFritzBoxEvent]
    ) -> FritzBoxTelemetrySnapshot:
        router_name = "fritzbox"
        router_model = "AVM FRITZ!Box"
        firmware = ""
        public_ip = ""
        wan_status = ""
        peak_up = 0.0
        peak_down = 0.0
        devices_seen: set[str] = set()
        info_count = 0

        for ev in sorted(events, key=lambda e: e.timestamp):
            if ev.router_name:
                router_name = ev.router_name
            if ev.router_model:
                router_model = ev.router_model
            if ev.firmware_version:
                firmware = ev.firmware_version
            if ev.public_ip:
                public_ip = ev.public_ip
            if ev.wan_status:
                wan_status = ev.wan_status
            if ev.upload_mbps > peak_up:
                peak_up = ev.upload_mbps
            if ev.download_mbps > peak_down:
                peak_down = ev.download_mbps
            if ev.category == "device" and (ev.src_mac or ev.src_ip):
                devices_seen.add(ev.src_mac or ev.src_ip)
            if ev.sub_type in SILENT_FRITZBOX_SUBTYPES or ev.category == "heartbeat":
                info_count += max(1, ev.hit_count)

        return FritzBoxTelemetrySnapshot(
            router_name=router_name,
            router_model=router_model,
            firmware_version=firmware,
            latest_public_ip=public_ip,
            latest_wan_status=wan_status,
            active_devices_observed=len(devices_seen),
            peak_upload_mbps=round(peak_up, 2),
            peak_download_mbps=round(peak_down, 2),
            baseline_or_info_events=info_count,
        )

    def _resolve_identity_fields(
        self, ev: NormalizedFritzBoxEvent
    ) -> tuple[str, str, str]:
        """Return `(src_mac, src_host, mac_vendor)` enriched from `DeviceIdentityStore` and OUI DB."""
        mac = normalize_mac(ev.src_mac)
        host = normalize_hostname(ev.src_host) or ev.src_host.strip()
        lookup_ip = ev.src_ip or ev.dst_ip
        if (not mac or not host) and lookup_ip:
            ident = self.identity_store.get_identity(lookup_ip, allow_ptr=False)
            if ident is not None:
                mac = mac or ident.mac
                host = host or ident.hostname
        vendor = lookup_mac_vendor(mac) if mac else ""
        return mac, host, vendor

    def evaluate(
        self,
        events: list[NormalizedFritzBoxEvent],
        window_start: datetime,
        window_end: datetime,
        active_mode: ActiveMonitoringMode | None = None,
        record_dedup: bool = True,
    ) -> FilterEvaluationResult:
        """Apply Zero-Token thresholds, known-rule suppression, and TTL dedup to FRITZ!Box events."""
        self.known_rules.reload_if_changed()
        resolved_mode: ActiveMonitoringMode = active_mode or (
            "steady" if self.config.monitoring_mode == "steady" else "onboarding"
        )

        self._ingest_device_identities(events)
        snapshot = self._build_snapshot(events)

        auth_groups: dict[tuple[str, str, str], list[NormalizedFritzBoxEvent]] = defaultdict(list)
        wan_disruption_groups: dict[str, list[NormalizedFritzBoxEvent]] = defaultdict(list)
        reboot_events: list[NormalizedFritzBoxEvent] = []
        candidates: list[FritzBoxAnomalySummary] = []

        for ev in sorted(events, key=lambda e: e.timestamp):
            cat = ev.category.strip().lower()
            sub = ev.sub_type.strip().lower()
            sev = ev.severity_hint.strip().lower()

            if cat == "heartbeat" or sub in SILENT_FRITZBOX_SUBTYPES:
                continue

            mac, host, vendor = self._resolve_identity_fields(ev)

            if cat == "auth":
                if sev == "critical" or sub == "security_warning":
                    candidates.append(
                        FritzBoxAnomalySummary(
                            router_name=ev.router_name,
                            router_model=ev.router_model,
                            firmware_version=ev.firmware_version,
                            category=cat,
                            sub_type=sub,
                            severity_hint=sev,
                            action=ev.action,
                            total_hits=max(1, ev.hit_count),
                            src_ip=ev.src_ip,
                            src_mac=mac,
                            src_host=host,
                            src_mac_vendor=vendor,
                            user=ev.user,
                            sample_raw_logs=[ev.raw_log[:220]] if ev.raw_log else [],
                            first_seen=ev.timestamp,
                            last_seen=ev.timestamp,
                        )
                    )
                elif "fail" in sub or ev.action in {"failed", "deny", "blocked"}:
                    key = (sub, ev.src_ip or "local", ev.user or "")
                    auth_groups[key].append(ev)
                elif resolved_mode == "onboarding" and sev in {"low", "medium", "high"}:
                    candidates.append(
                        FritzBoxAnomalySummary(
                            router_name=ev.router_name,
                            router_model=ev.router_model,
                            firmware_version=ev.firmware_version,
                            category=cat,
                            sub_type=sub,
                            severity_hint=sev,
                            action=ev.action,
                            total_hits=max(1, ev.hit_count),
                            src_ip=ev.src_ip,
                            src_mac=mac,
                            src_host=host,
                            src_mac_vendor=vendor,
                            user=ev.user,
                            sample_raw_logs=[ev.raw_log[:220]] if ev.raw_log else [],
                            first_seen=ev.timestamp,
                            last_seen=ev.timestamp,
                        )
                    )
                continue

            if cat == "device":
                if sub in {"device_new", "guest_device_new"} or (
                    sub == "guest_wifi_join" and resolved_mode == "onboarding"
                ):
                    candidates.append(
                        FritzBoxAnomalySummary(
                            router_name=ev.router_name,
                            router_model=ev.router_model,
                            firmware_version=ev.firmware_version,
                            category=cat,
                            sub_type=sub,
                            severity_hint=sev if sev in {"low", "medium", "high", "critical"} else "high",
                            action=ev.action,
                            total_hits=max(1, ev.hit_count),
                            src_ip=ev.src_ip,
                            src_mac=mac,
                            src_host=host,
                            src_mac_vendor=vendor,
                            interface_type=ev.interface_type,
                            is_guest=ev.is_guest or sub in {"guest_device_new", "guest_wifi_join"},
                            sample_raw_logs=[ev.raw_log[:220]] if ev.raw_log else [],
                            first_seen=ev.timestamp,
                            last_seen=ev.timestamp,
                        )
                    )
                continue

            if cat == "exposure":
                if sub in IMMEDIATE_EXPOSURE_SUBTYPES or sub in {
                    "firmware_update_available",
                    "firmware_update_log",
                }:
                    # Remote access disabled is informational (0 tokens)
                    if sub == "remote_access_changed" and ev.action == "disabled":
                        continue
                    candidates.append(
                        FritzBoxAnomalySummary(
                            router_name=ev.router_name,
                            router_model=ev.router_model,
                            firmware_version=ev.firmware_version,
                            category=cat,
                            sub_type=sub,
                            severity_hint=sev if sev in {"medium", "high", "critical"} else "high",
                            action=ev.action,
                            total_hits=max(1, ev.hit_count),
                            src_ip=ev.src_ip,
                            dst_ip=ev.dst_ip,
                            src_mac=mac,
                            src_host=host,
                            src_mac_vendor=vendor,
                            port=ev.port,
                            internal_port=ev.internal_port,
                            proto=ev.proto,
                            mapping_description=ev.mapping_description,
                            public_ip=ev.public_ip,
                            sample_raw_logs=[ev.raw_log[:220]] if ev.raw_log else [],
                            first_seen=ev.timestamp,
                            last_seen=ev.timestamp,
                        )
                    )
                continue

            if cat == "wan":
                if sub in {"upload_traffic_spike", "download_traffic_spike"}:
                    candidates.append(
                        FritzBoxAnomalySummary(
                            router_name=ev.router_name,
                            router_model=ev.router_model,
                            firmware_version=ev.firmware_version,
                            category=cat,
                            sub_type=sub,
                            severity_hint=sev if sev in {"medium", "high", "critical"} else "high",
                            action=ev.action,
                            total_hits=max(1, ev.hit_count),
                            public_ip=ev.public_ip,
                            upload_mbps=ev.upload_mbps,
                            download_mbps=ev.download_mbps,
                            wan_status=ev.wan_status,
                            sample_raw_logs=[ev.raw_log[:220]] if ev.raw_log else [],
                            first_seen=ev.timestamp,
                            last_seen=ev.timestamp,
                        )
                    )
                elif sub in WAN_DISRUPTION_SUBTYPES:
                    wan_disruption_groups[sub].append(ev)
                elif sub == "wan_ip_changed" and resolved_mode == "onboarding":
                    candidates.append(
                        FritzBoxAnomalySummary(
                            router_name=ev.router_name,
                            router_model=ev.router_model,
                            firmware_version=ev.firmware_version,
                            category=cat,
                            sub_type=sub,
                            severity_hint="low",
                            action=ev.action,
                            total_hits=max(1, ev.hit_count),
                            public_ip=ev.public_ip,
                            wan_status=ev.wan_status,
                            sample_raw_logs=[ev.raw_log[:220]] if ev.raw_log else [],
                            first_seen=ev.timestamp,
                            last_seen=ev.timestamp,
                        )
                    )
                continue

            if cat == "system":
                if sub == "router_reboot":
                    reboot_events.append(ev)
                elif sev in {"high", "critical"}:
                    candidates.append(
                        FritzBoxAnomalySummary(
                            router_name=ev.router_name,
                            router_model=ev.router_model,
                            firmware_version=ev.firmware_version,
                            category=cat,
                            sub_type=sub,
                            severity_hint=sev,
                            action=ev.action,
                            total_hits=max(1, ev.hit_count),
                            sample_raw_logs=[ev.raw_log[:220]] if ev.raw_log else [],
                            first_seen=ev.timestamp,
                            last_seen=ev.timestamp,
                        )
                    )

        # Aggregate auth failure groups
        for (sub, src_ip, user), grp in auth_groups.items():
            hits = sum(max(1, e.hit_count) for e in grp)
            if hits < self.config.fritzbox_auth_fail_threshold:
                continue
            sample = grp[-1]
            mac, host, vendor = self._resolve_identity_fields(sample)
            raws: list[str] = []
            for e in grp:
                if e.raw_log:
                    _append_unique_capped(raws, e.raw_log[:220], cap=3)
            candidates.append(
                FritzBoxAnomalySummary(
                    router_name=sample.router_name,
                    router_model=sample.router_model,
                    firmware_version=sample.firmware_version,
                    category="auth",
                    sub_type=sub,
                    severity_hint="critical" if hits >= self.config.fritzbox_auth_fail_threshold * 3 else "high",
                    action=sample.action,
                    total_hits=hits,
                    src_ip="" if src_ip == "local" else src_ip,
                    src_mac=mac,
                    src_host=host,
                    src_mac_vendor=vendor,
                    user=user,
                    sample_raw_logs=raws,
                    first_seen=grp[0].timestamp,
                    last_seen=grp[-1].timestamp,
                )
            )

        # Aggregate WAN disruption groups
        wan_thresh = 1 if resolved_mode == "onboarding" else self.config.fritzbox_wan_reconnect_threshold
        for sub, grp in wan_disruption_groups.items():
            hits = sum(max(1, e.hit_count) for e in grp)
            if hits < wan_thresh:
                continue
            sample = grp[-1]
            raws = []
            for e in grp:
                if e.raw_log:
                    _append_unique_capped(raws, e.raw_log[:220], cap=3)
            candidates.append(
                FritzBoxAnomalySummary(
                    router_name=sample.router_name,
                    router_model=sample.router_model,
                    firmware_version=sample.firmware_version,
                    category="wan",
                    sub_type=sub,
                    severity_hint="high" if hits >= self.config.fritzbox_wan_reconnect_threshold else "medium",
                    action=sample.action,
                    total_hits=hits,
                    public_ip=sample.public_ip,
                    wan_status=sample.wan_status,
                    sample_raw_logs=raws,
                    first_seen=grp[0].timestamp,
                    last_seen=grp[-1].timestamp,
                )
            )

        # Router reboot anomalies (always in onboarding, or repeated reboots in steady)
        if reboot_events and (resolved_mode == "onboarding" or len(reboot_events) >= 2):
            sample = reboot_events[-1]
            raws = []
            for e in reboot_events:
                if e.raw_log:
                    _append_unique_capped(raws, e.raw_log[:220], cap=3)
            candidates.append(
                FritzBoxAnomalySummary(
                    router_name=sample.router_name,
                    router_model=sample.router_model,
                    firmware_version=sample.firmware_version,
                    category="system",
                    sub_type="router_reboot",
                    severity_hint="high" if len(reboot_events) >= 2 else "medium",
                    action="reboot",
                    total_hits=sum(max(1, e.hit_count) for e in reboot_events),
                    sample_raw_logs=raws,
                    first_seen=reboot_events[0].timestamp,
                    last_seen=reboot_events[-1].timestamp,
                )
            )

        # Apply KnownFritzBoxRules suppression & TTL deduplication
        filtered: list[FritzBoxAnomalySummary] = []
        suppressed_by_rules = 0
        suppressed_by_dedup = 0
        dedup_keys: list[str] = []
        cap = self.config.max_prompt_items_per_tier

        sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        sorted_candidates = sorted(
            candidates,
            key=lambda a: (sev_rank.get(a.severity_hint, 1), a.total_hits),
            reverse=True,
        )

        for anomaly in sorted_candidates:
            if self.known_rules.match(anomaly, ref_time=window_end) is not None:
                suppressed_by_rules += 1
                continue

            dedup_target = (
                anomaly.src_mac
                or anomaly.dst_ip
                or anomaly.src_ip
                or (f"{anomaly.proto}:{anomaly.port}" if anomaly.port else "")
                or anomaly.public_ip
                or anomaly.sub_type
            )
            dedup_key = f"fb:{anomaly.router_name}:{anomaly.category}:{anomaly.sub_type}:{dedup_target}"
            if self.dedup.is_suppressed(dedup_key):
                suppressed_by_dedup += 1
                continue
            dedup_keys.append(dedup_key)
            filtered.append(anomaly)

        filtered = filtered[:cap]
        if filtered and dedup_keys and record_dedup:
            self.dedup.mark_alerted(dedup_keys[:cap])

        trigger_reasons: list[str] = []
        if filtered:
            by_cat: dict[str, int] = defaultdict(int)
            for item in filtered:
                by_cat[item.category] += 1
            cat_summary = ", ".join(f"{k}={v}" for k, v in sorted(by_cat.items()))
            trigger_reasons.append(
                f"Detected {len(filtered)} FRITZ!Box security anomaly group(s) ({cat_summary})"
            )

        known_ctx = self.known_rules.get_context() if filtered else []

        return FilterEvaluationResult(
            window_start=window_start,
            window_end=window_end,
            router_source="fritzbox",
            active_mode=resolved_mode,
            should_invoke_ai=bool(filtered),
            trigger_reasons=trigger_reasons,
            suppressed_by_dedup_count=suppressed_by_dedup,
            fritzbox_anomalies=filtered,
            fritzbox_snapshot=snapshot,
            suppressed_fritzbox_rules_count=suppressed_by_rules,
            known_fritzbox_rules_context=known_ctx,
        )
