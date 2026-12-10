"""Official TR-064 API client for AVM FRITZ!Box routers (`fritzconnection`)."""

from __future__ import annotations

import logging
import xml.etree.ElementTree as ET
from typing import Any

import httpx

from .config import CollectorConfig
from .state_diff import FritzBoxSnapshotInput, HostEntry, PortMappingEntry

try:
    from fritzconnection import FritzConnection
    from fritzconnection.core.exceptions import FritzConnectionException

    HAS_FRITZCONNECTION = True
except ImportError:  # pragma: no cover
    FritzConnection = None  # type: ignore[assignment,misc]
    FritzConnectionException = Exception  # type: ignore[assignment,misc]
    HAS_FRITZCONNECTION = False

logger = logging.getLogger(__name__)


def _to_bool(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    return str(val or "").strip().lower() in {"1", "true", "yes", "on"}


def _to_int(val: Any, default: int = 0) -> int:
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def _parse_host_list_xml(xml_text: str) -> list[HostEntry]:
    """Parse AVM `X_AVM-DE_GetHostListPath` XML payload into `HostEntry` records."""
    hosts: list[HostEntry] = []
    if not xml_text or not xml_text.strip():
        return hosts
    root = ET.fromstring(xml_text)
    for item in root.findall(".//Item"):
        mac = (item.findtext("MACAddress") or "").strip().lower()
        if not mac:
            continue
        ip = (item.findtext("IPAddress") or "").strip()
        hostname = (item.findtext("HostName") or "").strip()
        active = _to_bool(item.findtext("Active"))
        iface_type = (item.findtext("InterfaceType") or "").strip()
        guest_flag = _to_bool(item.findtext("X_AVM-DE_Guest"))
        hosts.append(
            HostEntry(
                mac=mac,
                ip=ip,
                hostname=hostname,
                active=active,
                interface_type=iface_type,
                is_guest=guest_flag,
            )
        )
    return hosts


class FritzBoxTR064Client:
    """Thin wrapper around `fritzconnection.FritzConnection` with graceful per-service fallbacks."""

    def __init__(self, config: CollectorConfig) -> None:
        self.config = config
        self._fc: Any | None = None

    def _connect(self) -> Any:
        if not HAS_FRITZCONNECTION or FritzConnection is None:
            raise RuntimeError(
                "The 'fritzconnection' package is required to query FRITZ!Box TR-064 APIs."
            )
        if self._fc is None:
            self._fc = FritzConnection(
                address=self.config.fritzbox_host,
                port=self.config.fritzbox_port,
                user=self.config.fritzbox_user,
                password=self.config.fritzbox_password,
                use_tls=self.config.fritzbox_use_tls,
                timeout=self.config.http_timeout_seconds,
            )
        return self._fc

    def _call_action(self, service: str, action: str, **kwargs: Any) -> dict[str, Any] | None:
        fc = self._connect()
        if service not in fc.services:
            return None
        try:
            res = fc.call_action(service, action, **kwargs)
            return res if isinstance(res, dict) else {}
        except (FritzConnectionException, KeyError, OSError, ValueError) as exc:
            logger.debug("TR-064 %s.%s failed: %s", service, action, exc)
            return None

    def _fetch_hosts(self) -> list[HostEntry]:
        fc = self._connect()
        path_resp = self._call_action("Hosts:1", "X_AVM-DE_GetHostListPath")
        if path_resp and path_resp.get("NewX_AVM-DE_HostListPath"):
            rel_path = str(path_resp["NewX_AVM-DE_HostListPath"]).strip()
            scheme = "https" if self.config.fritzbox_use_tls else "http"
            url = f"{scheme}://{self.config.fritzbox_host}:{self.config.fritzbox_port}{rel_path}"
            try:
                with httpx.Client(
                    timeout=self.config.http_timeout_seconds,
                    verify=False,  # noqa: S501 - FRITZ!Box local TR-064 uses self-signed cert
                ) as client:
                    resp = client.get(url)
                    resp.raise_for_status()
                return _parse_host_list_xml(resp.text)
            except (httpx.HTTPError, ET.ParseError) as exc:
                logger.debug("Failed to fetch/parse HostListPath XML (%s); falling back.", exc)

        # Fallback: indexed GetGenericHostEntry
        hosts: list[HostEntry] = []
        count_resp = self._call_action("Hosts:1", "GetHostNumberOfEntries")
        total = _to_int((count_resp or {}).get("NewHostNumberOfEntries"), 0)
        if "Hosts:1" not in fc.services:
            return hosts
        for idx in range(total):
            entry = self._call_action("Hosts:1", "GetGenericHostEntry", NewIndex=idx)
            if not entry:
                continue
            mac = str(entry.get("NewMACAddress") or "").strip().lower()
            if not mac:
                continue
            hosts.append(
                HostEntry(
                    mac=mac,
                    ip=str(entry.get("NewIPAddress") or "").strip(),
                    hostname=str(entry.get("NewHostName") or "").strip(),
                    active=_to_bool(entry.get("NewActive")),
                    interface_type=str(entry.get("NewInterfaceType") or "").strip(),
                    is_guest=_to_bool(entry.get("NewX_AVM-DE_Guest")),
                )
            )
        return hosts

    def _pick_wan_services(self) -> list[str]:
        fc = self._connect()
        candidates = ("WANPPPConnection:1", "WANIPConnection:1", "WANIPConnection:2")
        return [svc for svc in candidates if svc in fc.services]

    def _fetch_port_mappings(self, wan_services: list[str]) -> list[PortMappingEntry]:
        mappings: list[PortMappingEntry] = []
        seen_keys: set[str] = set()
        for svc in wan_services:
            count_resp = self._call_action(svc, "GetPortMappingNumberOfEntries")
            total = _to_int((count_resp or {}).get("NewPortMappingNumberOfEntries"), 0)
            for idx in range(total):
                entry = self._call_action(svc, "GetGenericPortMappingEntry", NewPortMappingIndex=idx)
                if not entry:
                    continue
                proto = str(entry.get("NewProtocol") or "TCP").strip().upper()
                ext_port = _to_int(entry.get("NewExternalPort"), 0)
                int_port = _to_int(entry.get("NewInternalPort"), 0)
                int_client = str(entry.get("NewInternalClient") or "").strip()
                enabled = _to_bool(entry.get("NewEnabled"))
                desc = str(entry.get("NewPortMappingDescription") or "").strip()
                lease_dur = _to_int(entry.get("NewLeaseDuration"), 0)
                pm = PortMappingEntry(
                    proto=proto,
                    external_port=ext_port,
                    internal_client=int_client,
                    internal_port=int_port,
                    enabled=enabled,
                    description=desc,
                    lease_duration=lease_dur,
                    is_upnp=lease_dur > 0 or "upnp" in desc.lower(),
                    is_dmz=ext_port == 0 or "exposed" in desc.lower() or "dmz" in desc.lower(),
                )
                if pm.mapping_key not in seen_keys:
                    seen_keys.add(pm.mapping_key)
                    mappings.append(pm)
        return mappings

    def collect_snapshot(self) -> FritzBoxSnapshotInput:
        """Poll official FRITZ!Box TR-064 services and build a `FritzBoxSnapshotInput`."""
        dev_info = self._call_action("DeviceInfo:1", "GetInfo") or {}
        router_model = str(dev_info.get("NewModelName") or "AVM FRITZ!Box").strip()
        firmware_version = str(dev_info.get("NewSoftwareVersion") or "").strip()

        dev_log_resp = self._call_action("DeviceInfo:1", "GetDeviceLog") or {}
        raw_device_log = str(dev_log_resp.get("NewDeviceLog") or "")

        hosts = self._fetch_hosts()
        wan_services = self._pick_wan_services()

        wan_status = "unknown"
        public_ip = ""
        public_ipv6 = ""
        for svc in wan_services:
            status_resp = self._call_action(svc, "GetStatusInfo") or {}
            raw_status = str(status_resp.get("NewConnectionStatus") or "").strip().lower()
            if raw_status:
                wan_status = raw_status
            ext_resp = self._call_action(svc, "GetExternalIPAddress") or {}
            ext_ip = str(ext_resp.get("NewExternalIPAddress") or "").strip()
            if ext_ip and ext_ip != "0.0.0.0":
                public_ip = ext_ip
            ext6_resp = self._call_action(svc, "X_AVM-DE_GetExternalIPv6Address") or {}
            ext_v6 = str(ext6_resp.get("NewExternalIPv6Address") or "").strip()
            if ext_v6 and ext_v6 != "::":
                public_ipv6 = ext_v6
            if public_ip or wan_status == "connected":
                break

        port_mappings = self._fetch_port_mappings(wan_services)

        # WAN Link Speed & Byte Counters
        max_up_mbps = 0.0
        max_down_mbps = 0.0
        link_props = self._call_action("WANCommonInterfaceConfig:1", "GetCommonLinkProperties") or {}
        if link_props:
            max_up_bps = _to_int(link_props.get("NewLayer1UpstreamMaxBitRate"), 0)
            max_down_bps = _to_int(link_props.get("NewLayer1DownstreamMaxBitRate"), 0)
            max_up_mbps = max_up_bps / 1_000_000.0 if max_up_bps > 0 else 0.0
            max_down_mbps = max_down_bps / 1_000_000.0 if max_down_bps > 0 else 0.0

        bytes_sent: int | None = None
        bytes_recv: int | None = None
        addon = self._call_action("WANCommonInterfaceConfig:1", "GetAddonInfos") or {}
        if addon:
            raw_sent = addon.get("NewX_AVM_DE_TotalBytesSent64") or addon.get("NewTotalBytesSent")
            raw_recv = addon.get("NewX_AVM_DE_TotalBytesReceived64") or addon.get(
                "NewTotalBytesReceived"
            )
            if raw_sent is not None:
                bytes_sent = _to_int(raw_sent, 0)
            if raw_recv is not None:
                bytes_recv = _to_int(raw_recv, 0)
        if bytes_sent is None:
            sent_resp = self._call_action("WANCommonInterfaceConfig:1", "GetTotalBytesSent") or {}
            if "NewTotalBytesSent" in sent_resp:
                bytes_sent = _to_int(sent_resp.get("NewTotalBytesSent"), 0)
        if bytes_recv is None:
            recv_resp = self._call_action("WANCommonInterfaceConfig:1", "GetTotalBytesReceived") or {}
            if "NewTotalBytesReceived" in recv_resp:
                bytes_recv = _to_int(recv_resp.get("NewTotalBytesReceived"), 0)

        remote_resp = self._call_action("X_AVM-DE_RemoteAccess:1", "GetInfo")
        remote_access_enabled = (
            _to_bool(remote_resp.get("NewEnabled")) if remote_resp is not None else None
        )

        ui_resp = self._call_action("UserInterface:1", "GetInfo")
        firmware_update_available = (
            _to_bool(ui_resp.get("NewUpgradeAvailable")) if ui_resp is not None else None
        )

        return FritzBoxSnapshotInput(
            router_model=router_model,
            firmware_version=firmware_version,
            wan_status=wan_status,
            public_ip=public_ip,
            public_ipv6=public_ipv6,
            bytes_sent=bytes_sent,
            bytes_received=bytes_recv,
            max_upstream_mbps=round(max_up_mbps, 2),
            max_downstream_mbps=round(max_down_mbps, 2),
            remote_access_enabled=remote_access_enabled,
            firmware_update_available=firmware_update_available,
            hosts=hosts,
            port_mappings=port_mappings,
            raw_device_log=raw_device_log,
        )

    def probe_capabilities(self) -> dict[str, Any]:
        """Run a read-only diagnostic check against the FRITZ!Box without storing state or shipping."""
        fc = self._connect()
        snapshot = self.collect_snapshot()
        return {
            "host": self.config.fritzbox_host,
            "port": self.config.fritzbox_port,
            "use_tls": self.config.fritzbox_use_tls,
            "router_model": snapshot.router_model,
            "firmware_version": snapshot.firmware_version,
            "wan_status": snapshot.wan_status,
            "has_public_ip": bool(snapshot.public_ip),
            "max_upstream_mbps": snapshot.max_upstream_mbps,
            "max_downstream_mbps": snapshot.max_downstream_mbps,
            "hosts_discovered": len(snapshot.hosts),
            "port_mappings_discovered": len(snapshot.port_mappings),
            "remote_access_enabled": snapshot.remote_access_enabled,
            "firmware_update_available": snapshot.firmware_update_available,
            "device_log_lines": len(
                [line for line in snapshot.raw_device_log.splitlines() if line.strip()]
            ),
            "available_tr064_services_count": len(fc.services),
        }
