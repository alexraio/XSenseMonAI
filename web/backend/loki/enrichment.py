"""Shared PTR cache, DHCP identity resolution, GeoIP, and network context enrichment."""

from __future__ import annotations

import concurrent.futures
import socket
import threading
import time
from pathlib import Path
from typing import Any, Protocol

from runtime_store import RuntimeStore
from src.device_identity import (
    DeviceIdentityStore,
    is_private_ip,
    normalize_hostname,
    normalize_mac,
)
from src.geoip import resolve_geoip_batch as _analyzer_resolve_geoip_batch
from src.network_context import InterfaceRole, lookup_mac_vendor


class GeoIPBatchFn(Protocol):
    """Callable contract matching `resolve_geoip_batch`."""

    def __call__(self, ips: list[str], timeout: float = 5.0) -> dict[str, dict[str, str]]: ...


_PTR_EXECUTOR = concurrent.futures.ThreadPoolExecutor(
    max_workers=8, thread_name_prefix="xsm-ptr"
)
_PTR_CACHE: dict[str, tuple[float, str]] = {}
_PTR_CACHE_LOCK = threading.Lock()
_PTR_POSITIVE_TTL_SECONDS = 1800.0
_PTR_NEGATIVE_TTL_SECONDS = 300.0


def clear_ptr_cache() -> None:
    """Clear the in-memory reverse DNS cache (used in tests)."""
    with _PTR_CACHE_LOCK:
        _PTR_CACHE.clear()


def get_cached_ptr(ip: str) -> str:
    """Return a non-expired cached PTR hostname for `ip`, or `""`."""
    now_m = time.monotonic()
    with _PTR_CACHE_LOCK:
        cached = _PTR_CACHE.get(ip)
        if cached is not None and cached[0] > now_m and cached[1]:
            return cached[1]
    return ""


def _lookup_single_ptr(ip: str) -> str:
    """Resolve PTR record for `ip` and store result in TTL cache."""
    now_m = time.monotonic()
    try:
        fqdn, _, _ = socket.gethostbyaddr(ip)
        host = normalize_hostname(fqdn)
    except (OSError, ValueError):
        host = ""

    ttl = _PTR_POSITIVE_TTL_SECONDS if host else _PTR_NEGATIVE_TTL_SECONDS
    with _PTR_CACHE_LOCK:
        _PTR_CACHE[ip] = (now_m + ttl, host)
    return host


def resolve_ptr_batch(ips: list[str], *, wait_timeout: float = 0.5) -> dict[str, str]:
    """Resolve up to 32 private IPs concurrently with strict deadline and TTL caching."""
    results: dict[str, str] = {}
    to_query: list[str] = []
    now_m = time.monotonic()

    with _PTR_CACHE_LOCK:
        for ip in dict.fromkeys(ips):
            if not is_private_ip(ip):
                continue
            cached = _PTR_CACHE.get(ip)
            if cached is not None and cached[0] > now_m:
                if cached[1]:
                    results[ip] = cached[1]
            elif len(to_query) < 32:
                to_query.append(ip)

    if not to_query:
        return results

    futures = {
        _PTR_EXECUTOR.submit(_lookup_single_ptr, ip): ip
        for ip in to_query
    }
    done, _ = concurrent.futures.wait(futures.keys(), timeout=wait_timeout)
    for fut in done:
        ip = futures[fut]
        try:
            host = fut.result()
        except Exception:  # noqa: BLE001
            host = ""
        if host:
            results[ip] = host
    return results


def clean_placeholder(val: str) -> str:
    """Normalize placeholder tokens (`unknown`, `none`, `-`) to `""`."""
    cleaned = val.strip()
    return "" if cleaned.lower() in {"unknown", "none", "-"} else cleaned


def load_leases_by_ip(
    analyzer_state_dir: Path | None,
    store: RuntimeStore | None,
) -> dict[str, Any]:
    """Load persisted DHCP leases keyed by IP from SQLite `RuntimeStore` or JSON fallback."""
    if store is not None and store.get_state_blob("dhcp_leases") is not None:
        id_store = DeviceIdentityStore(runtime_store=store, enable_ptr_fallback=False)
        return {lease.ip: lease for lease in id_store.list_leases()}
    if analyzer_state_dir is not None:
        leases_path = analyzer_state_dir / "dhcp_leases.json"
        if leases_path.is_file():
            id_store = DeviceIdentityStore(file_path=leases_path, enable_ptr_fallback=False)
            return {lease.ip: lease for lease in id_store.list_leases()}
    return {}


def enrich_ip_identity(
    ip_str: str,
    host: str,
    mac: str,
    leases_by_ip: dict[str, Any],
) -> tuple[str, str]:
    """Resolve hostname and MAC for `ip_str` using DHCP leases and cached PTR lookups."""
    clean_ip = clean_placeholder(ip_str)
    resolved_host = clean_placeholder(host)
    resolved_mac = normalize_mac(mac)
    if clean_ip and clean_ip in leases_by_ip:
        lease = leases_by_ip[clean_ip]
        if not resolved_host and lease.hostname:
            resolved_host = lease.hostname
        if not resolved_mac and lease.mac:
            resolved_mac = lease.mac
    if not resolved_host and clean_ip:
        cached_host = get_cached_ptr(clean_ip)
        if cached_host:
            resolved_host = cached_host
    return resolved_host, resolved_mac


def resolve_geoip_batch(ips: list[str], timeout: float = 5.0) -> dict[str, dict[str, str]]:
    """Resolve Country, City, ISP, and ASN dicts for a list of IP strings."""
    info_map = _analyzer_resolve_geoip_batch(ips, timeout=timeout)
    return {
        ip: {
            "country": info.country,
            "country_code": info.country_code,
            "city": info.city,
            "isp": info.isp,
            "asn": info.asn,
        }
        for ip, info in info_map.items()
    }


def parse_gateway_set(raw: str | None) -> set[str]:
    """Parse comma- or semicolon-delimited firewall gateway IP strings."""
    if not raw:
        return set()
    return {item.strip() for item in raw.replace(";", ",").split(",") if item.strip()}


def build_dhcp_identities(records: list[dict[str, Any]]) -> dict[str, tuple[str, str, str]]:
    """Map src_ip -> (hostname, mac, mac_vendor) from `tier_0_dhcp_identity` Loki records."""
    identities: dict[str, tuple[str, str, str]] = {}
    for rec in records:
        ip = str(rec.get("src_ip") or "").strip()
        if not ip or ip == "unknown":
            continue
        hostname = str(rec.get("client_hostname") or "").strip()
        mac = str(rec.get("client_mac") or "").strip().lower()
        vendor = lookup_mac_vendor(mac) if mac else ""
        if hostname or mac:
            identities[ip] = (hostname, mac, vendor)
    return identities


def apply_ptr_to_identities(
    identities: dict[str, tuple[str, str, str]],
    candidate_ips: list[str],
    *,
    resolve_ptr: bool,
) -> None:
    """Populate missing hostnames in `identities` via parallel PTR lookups."""
    if not resolve_ptr:
        return
    missing_ips = [
        ip
        for ip in dict.fromkeys(candidate_ips)
        if ip and ip != "unknown" and not (identities.get(ip) and identities[ip][0])
    ]
    if not missing_ips:
        return
    ptr_map = resolve_ptr_batch(missing_ips[:32], wait_timeout=0.8)
    for ip, hostname in ptr_map.items():
        if not hostname:
            continue
        existing = identities.get(ip)
        if existing:
            identities[ip] = (hostname, existing[1], existing[2])
        else:
            identities[ip] = (hostname, "", "")


def format_identity_label(identity: tuple[str, str, str] | None) -> str:
    """Format `(hostname, mac, vendor)` into a compact readable label."""
    if not identity:
        return ""
    host_v, mac_v, vendor_v = identity
    mac_part = f"{mac_v} · {vendor_v}" if (mac_v and vendor_v) else mac_v
    if host_v and mac_part:
        return f"{host_v} | {mac_part}"
    return host_v or mac_part


def role_tuple(
    roles: dict[str, InterfaceRole], iface: str
) -> tuple[str, InterfaceRole | None]:
    """Return `(display_label, InterfaceRole | None)` for an interface key."""
    role = roles.get(iface)
    if role is None:
        return iface, None
    return role.display_label(), role
