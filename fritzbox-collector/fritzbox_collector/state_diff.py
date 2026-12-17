"""Deterministic State-Diff & Baseline Engine for AVM FRITZ!Box TR-064 telemetry."""

from __future__ import annotations

import json
import logging
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from .config import CollectorConfig
from .log_parser import parse_device_log

logger = logging.getLogger(__name__)

MAX_SEEN_LOG_HASHES = 2000


def _now_iso(now: datetime | None = None) -> str:
    return (now or datetime.now(tz=UTC)).astimezone(UTC).isoformat()


def _norm_mac(mac: str) -> str:
    return (mac or "").strip().lower()


def _norm_host(host: str) -> str:
    return (host or "").strip()


@dataclass(frozen=True, slots=True)
class HostEntry:
    """Single LAN/Wi-Fi/Guest device discovered via FRITZ!Box `Hosts:1`."""

    mac: str
    ip: str = ""
    hostname: str = ""
    active: bool = False
    interface_type: str = ""
    is_guest: bool = False


@dataclass(frozen=True, slots=True)
class PortMappingEntry:
    """Single port forwarding, UPnP/PCP, or Exposed Host (DMZ) mapping."""

    proto: str
    external_port: int
    internal_client: str
    internal_port: int
    enabled: bool = True
    description: str = ""
    lease_duration: int = 0
    is_upnp: bool = False
    is_dmz: bool = False

    @property
    def mapping_key(self) -> str:
        return f"{self.proto.upper()}:{self.external_port}"

    def to_state_dict(self) -> dict[str, Any]:
        return {
            "proto": self.proto.upper(),
            "external_port": int(self.external_port),
            "internal_client": self.internal_client,
            "internal_port": int(self.internal_port),
            "enabled": bool(self.enabled),
            "description": self.description,
            "lease_duration": int(self.lease_duration),
            "is_upnp": bool(self.is_upnp),
            "is_dmz": bool(self.is_dmz),
        }


@dataclass(frozen=True, slots=True)
class FritzBoxSnapshotInput:
    """Normalized TR-064 poll snapshot passed into `FritzBoxStateDiffEngine`."""

    router_model: str = "AVM FRITZ!Box"
    firmware_version: str = ""
    wan_status: str = "unknown"
    public_ip: str = ""
    public_ipv6: str = ""
    bytes_sent: int | None = None
    bytes_received: int | None = None
    max_upstream_mbps: float = 0.0
    max_downstream_mbps: float = 0.0
    remote_access_enabled: bool | None = None
    firmware_update_available: bool | None = None
    hosts: list[HostEntry] = field(default_factory=list)
    port_mappings: list[PortMappingEntry] = field(default_factory=list)
    raw_device_log: str = ""


class FritzBoxStateDiffEngine:
    """Computes baseline snapshots and delta security events from FRITZ!Box TR-064 polls."""

    def __init__(
        self,
        config: CollectorConfig,
        *,
        runtime_store: Any | None = None,
    ) -> None:
        self.config = config
        self.state_path = config.state_file_path
        self.runtime_store = runtime_store
        self.state: dict[str, Any] = self._load_state()

    def _default_state(self) -> dict[str, Any]:
        return {
            "baseline_initialized": False,
            "hosts": {},
            "port_mappings": {},
            "remote_access_enabled": None,
            "firmware_update_available": None,
            "wan_status": "",
            "public_ip": "",
            "seen_log_hashes": [],
            "last_bytes_sent": None,
            "last_bytes_received": None,
            "last_poll_epoch": None,
            "consecutive_upload_spikes": 0,
            "consecutive_download_spikes": 0,
        }

    def _load_state(self) -> dict[str, Any]:
        loaded: Any | None = None
        if self.runtime_store is not None:
            try:
                loaded = self.runtime_store.get_state_blob("fritzbox_collector_state")
            except Exception as exc:  # noqa: BLE001
                logger.warning("Failed to load FRITZ!Box collector state from runtime store: %s", exc)
                return self._default_state()
        elif self.state_path.exists():
            try:
                raw = self.state_path.read_text(encoding="utf-8").strip()
                if raw:
                    loaded = json.loads(raw)
            except (OSError, json.JSONDecodeError, ValueError) as exc:
                logger.warning("Failed to load FRITZ!Box collector state (%s): %s", self.state_path, exc)
                return self._default_state()

        if not isinstance(loaded, dict):
            return self._default_state()
        merged = self._default_state()
        merged.update(loaded)
        return merged

    def save_state(self) -> None:
        """Persist state atomically to runtime store or via temporary file replacement."""
        if self.runtime_store is not None:
            try:
                self.runtime_store.set_state_blob("fritzbox_collector_state", self.state)
            except Exception as exc:  # noqa: BLE001
                logger.warning("Failed to persist FRITZ!Box collector state to runtime store: %s", exc)
            return

        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.state_path.with_suffix(".tmp")
        tmp_path.write_text(
            json.dumps(self.state, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        tmp_path.replace(self.state_path)

    def reset_state(self) -> None:
        """Clear persisted state in runtime store / on disk and in memory."""
        self.state = self._default_state()
        if self.runtime_store is not None:
            self.save_state()
            return
        if self.state_path.exists():
            self.state_path.unlink(missing_ok=True)

    def _make_event(
        self,
        snapshot: FritzBoxSnapshotInput,
        now_ts: str,
        *,
        category: str,
        sub_type: str,
        severity_hint: str,
        action: str,
        src_ip: str = "",
        dst_ip: str = "",
        src_mac: str = "",
        src_host: str = "",
        interface_type: str = "",
        is_guest: bool = False,
        port: int = 0,
        internal_port: int = 0,
        proto: str = "",
        mapping_description: str = "",
        user: str = "",
        public_ip: str = "",
        upload_mbps: float = 0.0,
        download_mbps: float = 0.0,
        wan_status: str = "",
        raw_log: str = "",
        hit_count: int = 1,
    ) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "event_id": str(uuid.uuid4()),
            "timestamp": now_ts,
            "router_name": self.config.fritzbox_router_name,
            "router_model": snapshot.router_model or "AVM FRITZ!Box",
            "firmware_version": snapshot.firmware_version or "",
            "category": category,
            "sub_type": sub_type,
            "severity_hint": severity_hint,
            "action": action,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_mac": src_mac,
            "src_host": src_host,
            "interface_type": interface_type,
            "is_guest": is_guest,
            "port": int(port),
            "internal_port": int(internal_port),
            "proto": proto.lower() if proto else "",
            "mapping_description": mapping_description,
            "user": user,
            "public_ip": public_ip or snapshot.public_ip,
            "upload_mbps": round(float(upload_mbps), 3),
            "download_mbps": round(float(download_mbps), 3),
            "wan_status": wan_status or snapshot.wan_status,
            "raw_log": raw_log,
            "hit_count": max(1, int(hit_count)),
        }

    def _compute_throughput(
        self,
        snapshot: FritzBoxSnapshotInput,
        now_epoch: float,
    ) -> tuple[float, float]:
        """Compute instantaneous average upload/download Mbps since previous poll safely."""
        prev_epoch = self.state.get("last_poll_epoch")
        prev_sent = self.state.get("last_bytes_sent")
        prev_recv = self.state.get("last_bytes_received")

        up_mbps = 0.0
        down_mbps = 0.0

        if (
            prev_epoch is not None
            and now_epoch > float(prev_epoch)
            and snapshot.bytes_sent is not None
            and prev_sent is not None
            and snapshot.bytes_sent >= int(prev_sent)
        ):
            dt = now_epoch - float(prev_epoch)
            up_mbps = ((snapshot.bytes_sent - int(prev_sent)) * 8.0) / (dt * 1_000_000.0)

        if (
            prev_epoch is not None
            and now_epoch > float(prev_epoch)
            and snapshot.bytes_received is not None
            and prev_recv is not None
            and snapshot.bytes_received >= int(prev_recv)
        ):
            dt = now_epoch - float(prev_epoch)
            down_mbps = ((snapshot.bytes_received - int(prev_recv)) * 8.0) / (dt * 1_000_000.0)

        self.state["last_poll_epoch"] = now_epoch
        if snapshot.bytes_sent is not None:
            self.state["last_bytes_sent"] = int(snapshot.bytes_sent)
        if snapshot.bytes_received is not None:
            self.state["last_bytes_received"] = int(snapshot.bytes_received)

        return up_mbps, down_mbps

    def process(
        self,
        snapshot: FritzBoxSnapshotInput,
        *,
        now: datetime | None = None,
        persist: bool = True,
    ) -> list[dict[str, Any]]:
        """Process a TR-064 snapshot into normalized events and update state."""
        now_dt = (now or datetime.now(tz=UTC)).astimezone(UTC)
        now_ts = _now_iso(now_dt)
        now_epoch = now_dt.timestamp()
        events: list[dict[str, Any]] = []

        up_mbps, down_mbps = self._compute_throughput(snapshot, now_epoch)
        parsed_logs = parse_device_log(snapshot.raw_device_log)

        # Build normalized host & port mapping dicts for state diffing
        current_hosts: dict[str, dict[str, Any]] = {}
        for h in snapshot.hosts:
            mac = _norm_mac(h.mac)
            if not mac:
                continue
            current_hosts[mac] = {
                "mac": mac,
                "ip": (h.ip or "").strip(),
                "hostname": _norm_host(h.hostname),
                "active": bool(h.active),
                "interface_type": (h.interface_type or "").strip(),
                "is_guest": bool(h.is_guest),
            }

        current_mappings: dict[str, dict[str, Any]] = {}
        for pm in snapshot.port_mappings:
            if not pm.enabled:
                # Only track enabled exposure rules unless already baselined as enabled
                continue
            is_dmz = pm.is_dmz or pm.external_port == 0 or any(
                k in pm.description.lower() for k in ("exposed host", "dmz")
            )
            is_upnp = pm.is_upnp or pm.lease_duration > 0 or "upnp" in pm.description.lower()
            normalized_pm = PortMappingEntry(
                proto=pm.proto.upper(),
                external_port=pm.external_port,
                internal_client=pm.internal_client,
                internal_port=pm.internal_port,
                enabled=pm.enabled,
                description=pm.description,
                lease_duration=pm.lease_duration,
                is_upnp=is_upnp,
                is_dmz=is_dmz,
            )
            current_mappings[normalized_pm.mapping_key] = normalized_pm.to_state_dict()

        # ----------------------------------------------------------------------
        # First-Run Automatic Baseline (0 LLM tokens)
        # ----------------------------------------------------------------------
        if not self.state.get("baseline_initialized", False):
            for mac, hdata in current_hosts.items():
                events.append(
                    self._make_event(
                        snapshot,
                        now_ts,
                        category="device",
                        sub_type="device_baseline",
                        severity_hint="info",
                        action="baseline",
                        src_ip=hdata["ip"],
                        src_mac=mac,
                        src_host=hdata["hostname"],
                        interface_type=hdata["interface_type"],
                        is_guest=hdata["is_guest"],
                        raw_log=f"Baseline device {hdata['hostname'] or mac} ({hdata['ip']})",
                    )
                )

            for mkey, mdata in current_mappings.items():
                events.append(
                    self._make_event(
                        snapshot,
                        now_ts,
                        category="exposure",
                        sub_type="port_mapping_baseline",
                        severity_hint="info",
                        action="baseline",
                        dst_ip=mdata["internal_client"],
                        port=mdata["external_port"],
                        internal_port=mdata["internal_port"],
                        proto=mdata["proto"],
                        mapping_description=mdata["description"],
                        raw_log=f"Baseline exposure {mkey} -> {mdata['internal_client']}:{mdata['internal_port']} ({mdata['description']})",
                    )
                )

            events.append(
                self._make_event(
                    snapshot,
                    now_ts,
                    category="exposure",
                    sub_type="posture_baseline",
                    severity_hint="info",
                    action="baseline",
                    raw_log=(
                        f"Baseline posture: remote_access={snapshot.remote_access_enabled}, "
                        f"firmware_update={snapshot.firmware_update_available}"
                    ),
                )
            )
            events.append(
                self._make_event(
                    snapshot,
                    now_ts,
                    category="wan",
                    sub_type="wan_baseline",
                    severity_hint="info",
                    action="baseline",
                    public_ip=snapshot.public_ip,
                    wan_status=snapshot.wan_status,
                    raw_log=f"Baseline WAN: status={snapshot.wan_status}, public_ip={snapshot.public_ip}",
                )
            )

            self.state["baseline_initialized"] = True
            self.state["hosts"] = current_hosts
            self.state["port_mappings"] = current_mappings
            self.state["remote_access_enabled"] = snapshot.remote_access_enabled
            self.state["firmware_update_available"] = snapshot.firmware_update_available
            self.state["wan_status"] = snapshot.wan_status
            self.state["public_ip"] = snapshot.public_ip
            self.state["seen_log_hashes"] = [e.entry_hash for e in parsed_logs][-MAX_SEEN_LOG_HASHES:]
            if persist:
                self.save_state()
            return events

        # ----------------------------------------------------------------------
        # Pillar 1: Event Log Delta (GetDeviceLog)
        # ----------------------------------------------------------------------
        seen_hashes: list[str] = list(self.state.get("seen_log_hashes", []))
        seen_set = set(seen_hashes)
        for entry in parsed_logs:
            if entry.entry_hash in seen_set:
                continue
            seen_set.add(entry.entry_hash)
            seen_hashes.append(entry.entry_hash)
            events.append(
                self._make_event(
                    snapshot,
                    now_ts,
                    category=entry.category,
                    sub_type=entry.sub_type,
                    severity_hint=entry.severity_hint,
                    action=entry.action,
                    src_ip=entry.src_ip,
                    src_mac=entry.src_mac,
                    user=entry.user,
                    is_guest=entry.is_guest,
                    raw_log=f"{entry.log_timestamp} {entry.message}".strip(),
                )
            )
        self.state["seen_log_hashes"] = seen_hashes[-MAX_SEEN_LOG_HASHES:]

        # ----------------------------------------------------------------------
        # Pillar 2: Device State-Diff
        # ----------------------------------------------------------------------
        prev_hosts: dict[str, dict[str, Any]] = dict(self.state.get("hosts", {}))
        for mac, hdata in current_hosts.items():
            prev = prev_hosts.get(mac)
            if prev is None:
                sub_type = "guest_device_new" if hdata["is_guest"] else "device_new"
                sev = "medium" if hdata["is_guest"] else "high"
                events.append(
                    self._make_event(
                        snapshot,
                        now_ts,
                        category="device",
                        sub_type=sub_type,
                        severity_hint=sev,
                        action="discovered",
                        src_ip=hdata["ip"],
                        src_mac=mac,
                        src_host=hdata["hostname"],
                        interface_type=hdata["interface_type"],
                        is_guest=hdata["is_guest"],
                        raw_log=f"New device joined: host={hdata['hostname'] or 'unknown'} mac={mac} ip={hdata['ip']} guest={hdata['is_guest']}",
                    )
                )
            else:
                if hdata["ip"] and hdata["ip"] != prev.get("ip"):
                    events.append(
                        self._make_event(
                            snapshot,
                            now_ts,
                            category="device",
                            sub_type="device_ip_changed",
                            severity_hint="info",
                            action="updated",
                            src_ip=hdata["ip"],
                            src_mac=mac,
                            src_host=hdata["hostname"] or str(prev.get("hostname") or ""),
                            interface_type=hdata["interface_type"],
                            is_guest=hdata["is_guest"],
                            raw_log=f"Device IP updated: {mac} ({prev.get('ip') or 'none'} -> {hdata['ip']})",
                        )
                    )
                elif hdata["active"] and hdata["ip"]:
                    # Periodic inventory refresh for identity store (0 LLM tokens)
                    events.append(
                        self._make_event(
                            snapshot,
                            now_ts,
                            category="device",
                            sub_type="device_inventory",
                            severity_hint="info",
                            action="active",
                            src_ip=hdata["ip"],
                            src_mac=mac,
                            src_host=hdata["hostname"],
                            interface_type=hdata["interface_type"],
                            is_guest=hdata["is_guest"],
                        )
                    )
            prev_hosts[mac] = hdata
        self.state["hosts"] = prev_hosts

        # ----------------------------------------------------------------------
        # Pillar 3: Exposure & Security Posture State-Diff
        # ----------------------------------------------------------------------
        prev_mappings: dict[str, dict[str, Any]] = dict(self.state.get("port_mappings", {}))
        for mkey, mdata in current_mappings.items():
            prev_m = prev_mappings.get(mkey)
            if prev_m is None:
                if mdata["is_dmz"]:
                    sub_type, sev = "dmz_exposed_host_changed", "critical"
                elif mdata["is_upnp"]:
                    sub_type, sev = "upnp_port_opened", "high"
                else:
                    sub_type, sev = "port_mapping_added", "high"
                events.append(
                    self._make_event(
                        snapshot,
                        now_ts,
                        category="exposure",
                        sub_type=sub_type,
                        severity_hint=sev,
                        action="opened",
                        dst_ip=mdata["internal_client"],
                        port=mdata["external_port"],
                        internal_port=mdata["internal_port"],
                        proto=mdata["proto"],
                        mapping_description=mdata["description"],
                        raw_log=f"Exposure added ({sub_type}): {mkey} -> {mdata['internal_client']}:{mdata['internal_port']} ({mdata['description']})",
                    )
                )
            else:
                changed = (
                    mdata["internal_client"] != prev_m.get("internal_client")
                    or mdata["internal_port"] != prev_m.get("internal_port")
                    or mdata["description"] != prev_m.get("description")
                )
                if changed:
                    sub_type = "dmz_exposed_host_changed" if mdata["is_dmz"] else "port_mapping_changed"
                    sev = "critical" if mdata["is_dmz"] else "high"
                    events.append(
                        self._make_event(
                            snapshot,
                            now_ts,
                            category="exposure",
                            sub_type=sub_type,
                            severity_hint=sev,
                            action="modified",
                            dst_ip=mdata["internal_client"],
                            port=mdata["external_port"],
                            internal_port=mdata["internal_port"],
                            proto=mdata["proto"],
                            mapping_description=mdata["description"],
                            raw_log=f"Exposure modified: {mkey} -> {mdata['internal_client']}:{mdata['internal_port']} ({mdata['description']})",
                        )
                    )

        for mkey, prev_m in prev_mappings.items():
            if mkey not in current_mappings:
                events.append(
                    self._make_event(
                        snapshot,
                        now_ts,
                        category="exposure",
                        sub_type="port_mapping_removed",
                        severity_hint="info",
                        action="removed",
                        dst_ip=str(prev_m.get("internal_client") or ""),
                        port=int(prev_m.get("external_port") or 0),
                        internal_port=int(prev_m.get("internal_port") or 0),
                        proto=str(prev_m.get("proto") or ""),
                        mapping_description=str(prev_m.get("description") or ""),
                        raw_log=f"Exposure removed: {mkey} ({prev_m.get('description') or ''})",
                    )
                )
        self.state["port_mappings"] = current_mappings

        prev_remote = self.state.get("remote_access_enabled")
        if (
            snapshot.remote_access_enabled is not None
            and prev_remote is not None
            and snapshot.remote_access_enabled != prev_remote
        ):
            sev = "critical" if snapshot.remote_access_enabled else "info"
            act = "enabled" if snapshot.remote_access_enabled else "disabled"
            events.append(
                self._make_event(
                    snapshot,
                    now_ts,
                    category="exposure",
                    sub_type="remote_access_changed",
                    severity_hint=sev,
                    action=act,
                    raw_log=f"FRITZ!Box remote HTTPS/MyFRITZ! access {act}",
                )
            )
        if snapshot.remote_access_enabled is not None:
            self.state["remote_access_enabled"] = snapshot.remote_access_enabled

        prev_fw_avail = self.state.get("firmware_update_available")
        if (
            snapshot.firmware_update_available is True
            and prev_fw_avail is not True
        ):
            events.append(
                self._make_event(
                    snapshot,
                    now_ts,
                    category="exposure",
                    sub_type="firmware_update_available",
                    severity_hint="medium",
                    action="update_available",
                    raw_log=f"FRITZ!OS firmware update available (current={snapshot.firmware_version})",
                )
            )
        if snapshot.firmware_update_available is not None:
            self.state["firmware_update_available"] = snapshot.firmware_update_available

        # ----------------------------------------------------------------------
        # Pillar 4: WAN Health, Public IP & Sustained Upload Spikes
        # ----------------------------------------------------------------------
        prev_wan = str(self.state.get("wan_status") or "").lower()
        cur_wan = (snapshot.wan_status or "").lower()
        if cur_wan and prev_wan and cur_wan != prev_wan:
            if cur_wan in {"disconnected", "down", "unconfigured"}:
                events.append(
                    self._make_event(
                        snapshot,
                        now_ts,
                        category="wan",
                        sub_type="wan_link_down",
                        severity_hint="high",
                        action="down",
                        wan_status=cur_wan,
                        raw_log=f"WAN link changed state: {prev_wan} -> {cur_wan}",
                    )
                )
            elif cur_wan == "connected":
                events.append(
                    self._make_event(
                        snapshot,
                        now_ts,
                        category="wan",
                        sub_type="wan_link_up",
                        severity_hint="info",
                        action="up",
                        wan_status=cur_wan,
                        raw_log=f"WAN link restored: {prev_wan} -> {cur_wan}",
                    )
                )
        if cur_wan:
            self.state["wan_status"] = cur_wan

        prev_ip = str(self.state.get("public_ip") or "")
        if snapshot.public_ip and prev_ip and snapshot.public_ip != prev_ip:
            events.append(
                self._make_event(
                    snapshot,
                    now_ts,
                    category="wan",
                    sub_type="wan_ip_changed",
                    severity_hint="low",
                    action="ip_changed",
                    public_ip=snapshot.public_ip,
                    raw_log=f"Public WAN IP changed: {prev_ip} -> {snapshot.public_ip}",
                )
            )
        if snapshot.public_ip:
            self.state["public_ip"] = snapshot.public_ip

        # Continuous telemetry point for Grafana throughput panels (0 LLM tokens)
        events.append(
            self._make_event(
                snapshot,
                now_ts,
                category="wan",
                sub_type="wan_telemetry",
                severity_hint="info",
                action="sample",
                public_ip=snapshot.public_ip,
                upload_mbps=up_mbps,
                download_mbps=down_mbps,
                wan_status=snapshot.wan_status,
            )
        )

        # Consecutive-poll upload spike detection (e.g. potential data exfiltration)
        up_thresh = (
            self.config.upload_spike_mbps
            if self.config.upload_spike_mbps > 0.0
            else (
                snapshot.max_upstream_mbps * self.config.upload_spike_min_ratio
                if snapshot.max_upstream_mbps > 0.0
                else 20.0
            )
        )
        if up_mbps >= up_thresh and up_thresh > 0.0:
            up_streak = int(self.state.get("consecutive_upload_spikes", 0)) + 1
            self.state["consecutive_upload_spikes"] = up_streak
            if up_streak >= self.config.spike_consecutive_polls:
                events.append(
                    self._make_event(
                        snapshot,
                        now_ts,
                        category="wan",
                        sub_type="upload_traffic_spike",
                        severity_hint="high",
                        action="spike",
                        upload_mbps=up_mbps,
                        download_mbps=down_mbps,
                        raw_log=(
                            f"Sustained upload traffic spike: {up_mbps:.2f} Mbps "
                            f"(threshold={up_thresh:.2f} Mbps, streak={up_streak} polls)"
                        ),
                    )
                )
        else:
            self.state["consecutive_upload_spikes"] = 0

        # Optional download spike detection (only when explicitly configured > 0)
        if self.config.download_spike_mbps > 0.0 and down_mbps >= self.config.download_spike_mbps:
            down_streak = int(self.state.get("consecutive_download_spikes", 0)) + 1
            self.state["consecutive_download_spikes"] = down_streak
            if down_streak >= self.config.spike_consecutive_polls:
                events.append(
                    self._make_event(
                        snapshot,
                        now_ts,
                        category="wan",
                        sub_type="download_traffic_spike",
                        severity_hint="medium",
                        action="spike",
                        upload_mbps=up_mbps,
                        download_mbps=down_mbps,
                        raw_log=(
                            f"Sustained download traffic spike: {down_mbps:.2f} Mbps "
                            f"(threshold={self.config.download_spike_mbps:.2f} Mbps, streak={down_streak} polls)"
                        ),
                    )
                )
        else:
            self.state["consecutive_download_spikes"] = 0

        if persist:
            self.save_state()
        return events
