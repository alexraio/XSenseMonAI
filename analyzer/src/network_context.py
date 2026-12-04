"""Network topology context, pfSense rule decoder, and offline MAC OUI vendor lookup.

Provides lightweight, zero-external-dependency enrichment helpers used by the
Zero-Token Filter Engine, AI SOC Analyst, and Telegram Notifier:
1. Interface-to-role/subnet mapping (`PFSENSE_INTERFACE_CONTEXT`).
2. Detection of inbound source IPs arriving outside an interface's expected CIDR
   (e.g. transient VPN client or mobile-to-Wi-Fi handover packets blocked by anti-spoofing).
3. Firewall gateway target attribution (`PFSENSE_GATEWAY_IPS` + syslog sender `host`).
4. Built-in pfSense `rule_tracker` decoding (e.g. `1000000103` -> Default deny IPv4).
5. Offline IEEE OUI vendor lookup & Locally Administered Address (LAA) randomized MAC detection.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from dataclasses import dataclass

logger = logging.getLogger(__name__)

# Well-known built-in pfSense filterlog rule tracker IDs
BUILTIN_PFSENSE_RULE_TRACKERS: dict[str, str] = {
    "11000": "Block bogon networks (WAN)",
    "12000": "Block private networks (WAN)",
    "1000000101": "Built-in IPv4 scrub/invalid block",
    "1000000102": "Built-in IPv4 block rule",
    "1000000103": "Default deny IPv4",
    "1000000104": "Default deny IPv4 (egress)",
    "1000000105": "Default deny IPv6",
    "1000000106": "Default deny IPv6 (egress)",
}

# Compact offline OUI registry covering common homelab, virtualization, networking, and IoT vendors.
# Checked before the generic LAA (Locally Administered Address) fallback so container/hypervisor
# prefixes like Docker (`02:42:*`) or QEMU/KVM (`52:54:00`) receive specific labels.
KNOWN_OUI_VENDORS: dict[str, str] = {
    # Virtualization & Containers
    "02:42": "Docker Container",
    "52:54:00": "QEMU/KVM",
    "bc:24:11": "Proxmox VE",
    "00:50:56": "VMware",
    "00:0c:29": "VMware",
    "00:1c:14": "VMware",
    "08:00:27": "VirtualBox",
    "00:15:5d": "Microsoft Hyper-V",
    # Single-Board Computers & NAS
    "b8:27:eb": "Raspberry Pi",
    "dc:a6:32": "Raspberry Pi",
    "e4:5f:01": "Raspberry Pi",
    "2c:cf:67": "Raspberry Pi",
    "d8:3a:dd": "Raspberry Pi",
    "24:5e:be": "QNAP",
    "00:08:9b": "QNAP",
    "00:11:32": "Synology",
    "90:09:d0": "Synology",
    # Networking & Routers
    "fc:ec:da": "Ubiquiti",
    "78:45:58": "Ubiquiti",
    "f4:e2:c6": "Ubiquiti",
    "b4:fb:e4": "Ubiquiti",
    "74:83:c2": "Ubiquiti",
    "24:5a:4c": "Ubiquiti",
    "80:2a:a8": "Ubiquiti",
    "c8:0e:14": "AVM Fritz!Box",
    "e0:28:6d": "AVM Fritz!Box",
    "3c:a6:2f": "AVM Fritz!Box",
    "9c:c7:a6": "AVM Fritz!Box",
    "00:1b:21": "Intel",
    "a0:36:9f": "Intel",
    # IoT, Smart Home & Media
    "08:91:a3": "Amazon",
    "fc:65:de": "Amazon",
    "44:65:0d": "Amazon",
    "68:54:fd": "Amazon",
    "00:a0:de": "Yamaha",
    "d4:8a:fc": "Espressif (IoT)",
    "e4:65:b8": "Espressif (IoT)",
    "34:cd:b0": "Espressif (IoT)",
    "ac:15:18": "Espressif (IoT)",
    "d8:1f:12": "Tuya / Smart Home",
    "00:17:88": "Philips Hue",
    "ec:b5:fa": "Philips Hue",
    "00:0e:58": "Sonos",
    "b8:e9:37": "Sonos",
    "94:9f:3e": "Sonos",
    "e8:db:84": "Shelly / Espressif",
    "cc:50:e3": "Espressif (IoT)",
}

_MAC_CLEAN_RE = re.compile(r"^[0-9a-f]{12}$")


@dataclass(frozen=True, slots=True)
class InterfaceRole:
    """Human-readable role and optional expected subnet CIDR for a firewall interface."""

    interface: str
    label: str
    cidr: str = ""
    network: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None

    def display_label(self) -> str:
        """Format compact interface label (e.g. `igb1 (LAN · 192.168.1.0/24)`)."""
        if self.cidr:
            return f"{self.interface} ({self.label} · {self.cidr})"
        return f"{self.interface} ({self.label})"


def parse_interface_context(raw: str | None) -> dict[str, InterfaceRole]:
    """Parse `PFSENSE_INTERFACE_CONTEXT` into a mapping of lowercased interface -> `InterfaceRole`.

    Accepted format (comma, semicolon, or newline separated):
        `iface:Label` or `iface:Label:CIDR`
    Example:
        `igb0:WAN:192.168.1.0/24,igb1:LAN:192.168.10.0/24,igb1.30:IoT:172.16.0.0/24`
    """
    if not raw or not raw.strip():
        return {}

    roles: dict[str, InterfaceRole] = {}
    tokens = re.split(r"[,;\n]+", raw)
    for token in tokens:
        entry = token.strip()
        if not entry:
            continue
        parts = entry.split(":", 2)
        if len(parts) < 2:
            logger.warning("Ignoring malformed PFSENSE_INTERFACE_CONTEXT entry: '%s'", entry)
            continue

        iface = parts[0].strip().lower()
        label = parts[1].strip()
        cidr_raw = parts[2].strip() if len(parts) == 3 else ""

        if not iface or not label:
            logger.warning("Ignoring incomplete PFSENSE_INTERFACE_CONTEXT entry: '%s'", entry)
            continue

        network: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None
        normalized_cidr = ""
        if cidr_raw:
            try:
                network = ipaddress.ip_network(cidr_raw, strict=False)
                normalized_cidr = str(network)
            except ValueError:
                logger.warning(
                    "Invalid CIDR '%s' in PFSENSE_INTERFACE_CONTEXT for interface '%s'; keeping label only.",
                    cidr_raw,
                    iface,
                )

        roles[iface] = InterfaceRole(
            interface=iface,
            label=label,
            cidr=normalized_cidr,
            network=network,
        )

    return roles


def describe_rule_tracker(tracker: str | None) -> str:
    """Return a concise description for well-known built-in pfSense rule tracker IDs."""
    if not tracker:
        return ""
    return BUILTIN_PFSENSE_RULE_TRACKERS.get(tracker.strip(), "")


def format_rule_tracker(tracker: str | None) -> str:
    """Format a pfSense `rule_tracker` ID with its built-in description when recognized."""
    cleaned = (tracker or "").strip()
    if not cleaned:
        return ""
    desc = describe_rule_tracker(cleaned)
    return f"{cleaned} ({desc})" if desc else cleaned


def is_ip_outside_subnet(ip_str: str | None, role: InterfaceRole | None) -> bool:
    """Return True if `ip_str` is a valid IP of the same family outside `role.network`."""
    if not ip_str or role is None or role.network is None:
        return False
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    if addr.version != role.network.version:
        return False
    return addr not in role.network


def is_gateway_ip(
    ip_str: str | None,
    configured_gateways: set[str],
    firewall_host: str = "",
) -> bool:
    """Return True if `ip_str` matches a configured gateway IP or the firewall syslog sender IP."""
    cleaned = (ip_str or "").strip()
    if not cleaned or cleaned == "unknown":
        return False
    if cleaned in configured_gateways:
        return True
    return bool(firewall_host and cleaned == firewall_host.strip())


def lookup_mac_vendor(mac: str | None) -> str:
    """Resolve an offline OUI vendor label or flag Locally Administered (randomized) MACs."""
    if not mac:
        return ""
    hex_only = re.sub(r"[:.\-\s]", "", mac.strip().lower())
    if not _MAC_CLEAN_RE.match(hex_only):
        return ""

    octets = [hex_only[i : i + 2] for i in range(0, 12, 2)]
    prefix_3 = ":".join(octets[:3])
    if prefix_3 in KNOWN_OUI_VENDORS:
        return KNOWN_OUI_VENDORS[prefix_3]

    prefix_2 = ":".join(octets[:2])
    if prefix_2 in KNOWN_OUI_VENDORS:
        return KNOWN_OUI_VENDORS[prefix_2]

    first_byte = int(octets[0], 16)
    is_multicast = bool(first_byte & 0x01)
    is_locally_administered = bool(first_byte & 0x02)
    if is_locally_administered and not is_multicast:
        return "Randomized / Private MAC (LAA)"

    return ""
