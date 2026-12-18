"""Bidirectional cloud LLM data anonymization proxy for Analyzer and XSenseBot.

Replaces sensitive local infrastructure identifiers (private IPs, internal CIDRs,
own public WAN IPs, hostnames/local domains, MAC addresses, WWNs, emails, and
non-system local usernames/home paths) with semantic stand-ins (`LAN-IP-1`,
`WAN-IP-1`, `SUBNET-1`, `HOST-1`, `MAC-1`, `WWN-1`, `EMAIL-1`, `USER-1`) before
sending data to remote cloud LLM endpoints, and restores real values locally in
reports, tool arguments, and streaming SSE responses.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

ANONYMIZATION_SYSTEM_PROMPT_NOTE = (
    "Data Privacy Stand-Ins (MANDATORY):\n"
    "- Sensitive local infrastructure identifiers have been replaced with numbered stand-ins: "
    "`LAN-IP-n`, `WAN-IP-n`, `SUBNET-n`, `HOST-n`, `MAC-n`, `WWN-n`, `EMAIL-n`, and `USER-n`.\n"
    "- Preserve these exact stand-in tokens verbatim (identical prefix, hyphen, and number) in your "
    "answers, JSON fields, and tool arguments so XSenseMon can restore the real values locally.\n"
    "- Never invent, alter, truncate, or renumber stand-in tokens."
)

PLACEHOLDER_PREFIXES: tuple[str, ...] = (
    "LAN-IP",
    "WAN-IP",
    "SUBNET",
    "HOST",
    "MAC",
    "WWN",
    "EMAIL",
    "USER",
)

PLACEHOLDER_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(LAN-IP|WAN-IP|SUBNET|HOST|MAC|WWN|EMAIL|USER)-(\d+)(?![A-Za-z0-9_-])",
    re.IGNORECASE,
)

# Explicit private/local IP networks (avoids Python stdlib `is_private` catching RFC 5737 test ranges)
_PRIVATE_V4_NETS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("100.64.0.0/10"),  # RFC 6598 CGNAT / Tailscale
    ipaddress.IPv4Network("169.254.0.0/16"),  # IPv4 link-local
)
_PRIVATE_V6_NETS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("fc00::/7"),  # IPv6 ULA
    ipaddress.IPv6Network("fe80::/10"),  # IPv6 link-local
)

SYSTEM_USERS: frozenset[str] = frozenset(
    {
        "root",
        "admin",
        "administrator",
        "system",
        "nt authority\\system",
        "local service",
        "network service",
        "nobody",
        "www-data",
        "daemon",
        "sshd",
        "syslog",
        "postfix",
        "unbound",
        "kea",
        "dhcpd",
        "postgres",
        "mysql",
        "redis",
        "nginx",
        "apache",
        "docker",
        "xsensemon",
        "pfsensemon",
        "guest",
        "operator",
        "bin",
        "sync",
        "mail",
        "ftp",
        "lp",
        "uucp",
        "proxy",
        "backup",
        "man",
        "games",
        "systemd-network",
        "systemd-resolve",
        "messagebus",
    }
)

GENERIC_HOST_STOPWORDS: frozenset[str] = frozenset(
    {
        "unknown",
        "localhost",
        "pfsense",
        "opnsense",
        "fritzbox",
        "wan",
        "lan",
        "dmz",
        "iot",
        "vpn",
        "dns",
        "ssh",
        "tcp",
        "udp",
        "icmp",
        "http",
        "https",
        "arp",
        "nat",
        "dhcp",
        "ntp",
        "smb",
        "nfs",
        "rdp",
        "ftp",
        "tls",
        "ssl",
        "ipv4",
        "ipv6",
        "pass",
        "block",
        "drop",
        "in",
        "out",
        "all",
        "any",
        "none",
        "null",
        "true",
        "false",
        "info",
        "warning",
        "critical",
        "error",
        "ok",
        "default",
        "host",
        "server",
        "client",
        "router",
        "firewall",
        "gateway",
        "local",
        "system",
        "user",
        "admin",
        "root",
    }
)

PRESERVED_STRUCTURAL_KEYS: frozenset[str] = frozenset(
    {
        "src_mac_vendor",
        "dst_mac_vendor",
        "vendor",
        "mac_vendor",
        "dst_geoip",
        "src_geoip",
        "geoip",
        "interface",
        "interfaces",
        "host_os",
        "os",
        "proto",
        "protocol",
        "action",
        "direction",
        "security_tier",
        "sub_type",
        "category",
        "severity",
        "severity_hint",
        "rule_tracker",
        "rule_trackers",
        "router_source",
        "monitoring_mode",
        "privacy_profile",
        "model_used",
        "llm_provider",
        "window_start_utc",
        "window_end_utc",
        "created_at",
        "timestamp",
        "_timestamp_utc",
        "first_seen",
        "last_seen",
        "observed_at",
        "event_id",
        "call_id",
        "rule_id",
        "schema_version",
    }
)

_STRUCTURED_HOST_KEYS = frozenset(
    {"src_host", "dst_host", "host", "client_hostname", "hostname", "router_name", "host_name"}
)
_STRUCTURED_USER_KEYS = frozenset({"user", "username"})
_STRUCTURED_MAC_KEYS = frozenset({"src_mac", "dst_mac", "mac", "client_mac"})
_STRUCTURED_IP_KEYS = frozenset({"src_ip", "dst_ip", "ip"})
_STRUCTURED_PUBLIC_IP_KEYS = frozenset({"public_ip", "latest_public_ip"})

_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})(?![A-Za-z0-9._%+-])"
)
_WWN_COLON_RE = re.compile(
    r"(?<![0-9a-fA-F:-])(?:[0-9a-fA-F]{2}[:-]){7}[0-9a-fA-F]{2}(?![0-9a-fA-F:-])"
)
_WWN_NAA_RE = re.compile(r"(?<![A-Za-z0-9.])(?:naa|eui)\.[0-9a-fA-F]{16}(?![A-Za-z0-9])", re.I)
_MAC_RE = re.compile(
    r"(?<![0-9a-fA-F:-])(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}(?![0-9a-fA-F:-])"
)
_IPV4_CIDR_RE = re.compile(r"(?<![0-9.])((?:\d{1,3}\.){3}\d{1,3}/\d{1,2})(?![0-9.])")
_IPV6_CIDR_RE = re.compile(
    r"(?<![0-9A-Fa-f:])((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}/\d{1,3})(?![0-9A-Fa-f:])"
)
_IPV4_RE = re.compile(r"(?<![0-9.])((?:\d{1,3}\.){3}\d{1,3})(?![0-9.])")
_IPV6_RE = re.compile(
    r"(?<![0-9A-Fa-f:])((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:%[A-Za-z0-9_.-]+)?)(?![0-9A-Fa-f:])"
)
_HOME_USER_PATH_RE = re.compile(
    r"(/Users/|/home/|[A-Za-z]:[\\/]Users[\\/])([A-Za-z0-9._-]{2,64})(?=$|[\\/\s\"',;:\)\]])"
)
_LOCAL_FQDN_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])"
    r"([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9-]{1,63})*"
    r"\.(?:home\.arpa|localdomain|localnet|internal|local|lan|home|corp|intranet))"
    r"(?![A-Za-z0-9_.-])",
    re.IGNORECASE,
)


def _is_placeholder_token(value: str) -> bool:
    return bool(PLACEHOLDER_RE.fullmatch(value.strip()))


def _is_valid_ip(ip_str: str) -> bool:
    try:
        ipaddress.ip_address(ip_str.split("%", 1)[0])
        return True
    except ValueError:
        return False


def _is_private_infrastructure_ip(ip_str: str) -> bool:
    """Return True if `ip_str` is an RFC1918, CGNAT/Tailscale, ULA, or link-local address."""
    cleaned = (ip_str or "").strip().split("%", 1)[0]
    if not cleaned:
        return False
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return False

    if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
        return False
    if addr.version == 4:
        if str(addr) == "255.255.255.255":
            return False
        return any(addr in net for net in _PRIVATE_V4_NETS)
    return any(addr in net for net in _PRIVATE_V6_NETS)


def _is_private_cidr(cidr_str: str) -> bool:
    cleaned = (cidr_str or "").strip()
    if "/" not in cleaned:
        return False
    try:
        net = ipaddress.ip_network(cleaned, strict=False)
    except ValueError:
        return False
    return _is_private_infrastructure_ip(str(net.network_address))


def _is_system_user(username: str) -> bool:
    low = (username or "").strip().lower()
    if not low or low in {"*", "any", "unknown"}:
        return True
    if low in SYSTEM_USERS:
        return True
    # macOS system daemon accounts conventionally start with underscore
    return low.startswith("_")


def _is_valid_hostname_candidate(value: str, *, allow_short: bool = False) -> bool:
    cleaned = (value or "").strip().strip("\"'()")
    if not cleaned or cleaned in {"*", "any", "unknown"}:
        return False
    if _is_placeholder_token(cleaned) or _is_valid_ip(cleaned):
        return False
    if "/" in cleaned or "\\" in cleaned:
        return False
    low = cleaned.lower()
    if low in GENERIC_HOST_STOPWORDS:
        return False
    return allow_short or len(cleaned) >= 3


def _canonical_key(category: str, value: str) -> str:
    cleaned = value.strip()
    if category == "MAC":
        return cleaned.replace("-", ":").lower()
    if category in {"LAN-IP", "WAN-IP"}:
        try:
            return str(ipaddress.ip_address(cleaned.split("%", 1)[0])).lower()
        except ValueError:
            return cleaned.lower()
    if category == "SUBNET":
        try:
            return str(ipaddress.ip_network(cleaned, strict=False)).lower()
        except ValueError:
            return cleaned.lower()
    if category == "WWN":
        return cleaned.replace("-", ":").lower()
    return cleaned.lower()


def _load_json_safe(path: Path) -> Any:
    try:
        if path.is_file():
            return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError):
        return None
    return None


class AnonymizationSession:
    """Ephemeral bidirectional mapping table for one analysis cycle or chat turn."""

    def __init__(self) -> None:
        self._real_to_token: dict[tuple[str, str], str] = {}
        self._token_to_real: dict[str, str] = {}
        self._counters: dict[str, int] = {}
        # Lazy catalog: canonical_lower -> (category, display_value), tokenized only if seen
        self._known_catalog: dict[str, tuple[str, str]] = {}
        self._own_wan_ips: set[str] = set()

    def seed_entity(self, category: str, value: str) -> None:
        """Lazily register a known local identifier without allocating a placeholder yet."""
        cleaned = (value or "").strip()
        if not cleaned or _is_placeholder_token(cleaned):
            return
        if "*" in cleaned or "?" in cleaned:
            return

        if category == "WAN-IP":
            if _is_valid_ip(cleaned) and not _is_private_infrastructure_ip(cleaned):
                try:
                    addr = ipaddress.ip_address(cleaned.split("%", 1)[0])
                    if not (addr.is_loopback or addr.is_unspecified or addr.is_multicast):
                        canon = _canonical_key("WAN-IP", cleaned)
                        self._own_wan_ips.add(canon)
                        self._known_catalog.setdefault(canon, ("WAN-IP", cleaned))
                except ValueError:
                    pass
            return

        if category == "LAN-IP":
            if _is_private_infrastructure_ip(cleaned):
                canon = _canonical_key("LAN-IP", cleaned)
                self._known_catalog.setdefault(canon, ("LAN-IP", cleaned))
            return

        if category == "HOST":
            if not _is_valid_hostname_candidate(cleaned, allow_short=False):
                return
            canon = _canonical_key("HOST", cleaned)
            self._known_catalog.setdefault(canon, ("HOST", cleaned))
            return

        if category == "USER":
            if _is_system_user(cleaned) or len(cleaned) < 2:
                return
            canon = _canonical_key("USER", cleaned)
            self._known_catalog.setdefault(canon, ("USER", cleaned))
            return

        if category in {"MAC", "EMAIL", "WWN", "SUBNET"}:
            canon = _canonical_key(category, cleaned)
            self._known_catalog.setdefault(canon, (category, cleaned))

    def seed_from_runtime_context(
        self,
        raw_settings: Mapping[str, Any] | None = None,
        *,
        runtime_store: Any | None = None,
        analyzer_state_dir: Path | None = None,
        config_dir: Path | None = None,
        dhcp_leases_path: Path | None = None,
    ) -> None:
        """Pre-seed known devices, rules, gateways, and configured emails from SQLite or local files."""
        settings = raw_settings or {}

        for key in ("pfsense_gateway_ips", "whitelist_internal_ips"):
            raw_csv = str(settings.get(key) or "")
            for token in raw_csv.split(","):
                tok = token.strip()
                if _is_private_infrastructure_ip(tok):
                    self.seed_entity("LAN-IP", tok)

        for key in ("fritzbox_host", "web_public_host"):
            val = str(settings.get(key) or "").strip()
            if val:
                if _is_private_infrastructure_ip(val):
                    self.seed_entity("LAN-IP", val)
                elif _is_valid_ip(val):
                    self.seed_entity("WAN-IP", val)
                elif "." in val or len(val) >= 3:
                    self.seed_entity("HOST", val)

        router_name = str(settings.get("fritzbox_router_name") or "").strip()
        if router_name:
            self.seed_entity("HOST", router_name)

        fb_user = str(settings.get("fritzbox_user") or "").strip()
        if fb_user:
            self.seed_entity("USER", fb_user)

        for email_key in ("email_from", "email_to", "smtp_username"):
            raw_val = str(settings.get(email_key) or "")
            for chunk in raw_val.split(","):
                addr = chunk.strip()
                if "@" in addr:
                    self.seed_entity("EMAIL", addr)

        leases_data: Any = None
        if runtime_store is not None and hasattr(runtime_store, "get_state_blob"):
            try:
                leases_data = runtime_store.get_state_blob("dhcp_leases")
            except Exception:  # noqa: BLE001
                leases_data = None
        if leases_data is None:
            leases_file = dhcp_leases_path or (
                analyzer_state_dir / "dhcp_leases.json" if analyzer_state_dir else None
            )
            if leases_file is not None:
                leases_data = _load_json_safe(leases_file)

        if leases_data is not None:
            items: list[Any] = []
            if isinstance(leases_data, dict):
                if isinstance(leases_data.get("leases"), list):
                    items = leases_data["leases"]
                else:
                    items = list(leases_data.values())
            elif isinstance(leases_data, list):
                items = leases_data
            for item in items:
                if not isinstance(item, dict):
                    continue
                if item.get("ip"):
                    self.seed_entity("LAN-IP", str(item["ip"]))
                if item.get("mac"):
                    self.seed_entity("MAC", str(item["mac"]))
                if item.get("hostname"):
                    self.seed_entity("HOST", str(item["hostname"]))

        rule_sources: list[tuple[str, str]] = [
            ("flow", "known_flows.json"),
            ("endpoint", "known_endpoint_rules.json"),
            ("fritzbox", "known_fritzbox_rules.json"),
        ]
        for rtype, filename in rule_sources:
            rules: list[Any] = []
            if runtime_store is not None and hasattr(runtime_store, "list_suppression_rules"):
                try:
                    rules = runtime_store.list_suppression_rules(rtype)
                except Exception:  # noqa: BLE001
                    rules = []
            if not rules and config_dir is not None:
                rules_data = _load_json_safe(config_dir / filename)
                if isinstance(rules_data, dict) and isinstance(
                    rules_data.get("rules"), list
                ):
                    rules = rules_data["rules"]
                elif isinstance(rules_data, dict) and isinstance(
                    rules_data.get("flows"), list
                ):
                    rules = rules_data["flows"]
                elif isinstance(rules_data, list):
                    rules = rules_data
            for rule in rules:
                if not isinstance(rule, dict):
                    continue
                for hkey in ("src_host", "dst_host", "host", "hostname"):
                    if rule.get(hkey):
                        self.seed_entity("HOST", str(rule[hkey]))
                for mkey in ("src_mac", "dst_mac", "mac"):
                    if rule.get(mkey):
                        self.seed_entity("MAC", str(rule[mkey]))
                if rule.get("user"):
                    self.seed_entity("USER", str(rule["user"]))

    def get_or_create_token(self, category: str, real_value: str) -> str:
        """Return the existing placeholder for `(category, real_value)` or allocate a new one."""
        cleaned = (real_value or "").strip()
        if not cleaned or _is_placeholder_token(cleaned):
            return real_value

        canon = _canonical_key(category, cleaned)
        existing = self._real_to_token.get((category, canon))
        if existing is not None:
            return existing

        next_idx = self._counters.get(category, 0) + 1
        self._counters[category] = next_idx
        token = f"{category}-{next_idx}"
        self._real_to_token[(category, canon)] = token
        self._token_to_real[token] = cleaned
        return token

    def _harvest_structured(self, obj: Any) -> None:
        """Pass 1: discover structured hosts, IPs, MACs, users, and home paths in `obj`."""
        if isinstance(obj, list):
            for item in obj:
                self._harvest_structured(item)
            return
        if not isinstance(obj, dict):
            return

        for key, val in obj.items():
            if key in PRESERVED_STRUCTURAL_KEYS:
                continue
            if isinstance(val, (dict, list)):
                if key == "host_ips" and isinstance(val, list):
                    for ip_item in val:
                        if isinstance(ip_item, str):
                            self.seed_entity("LAN-IP", ip_item)
                elif key == "host_macs" and isinstance(val, list):
                    for mac_item in val:
                        if isinstance(mac_item, str):
                            self.seed_entity("MAC", mac_item)
                else:
                    self._harvest_structured(val)
                continue

            if not isinstance(val, str) or not val.strip():
                continue

            if key in _STRUCTURED_PUBLIC_IP_KEYS:
                self.seed_entity("WAN-IP", val)
            elif key in _STRUCTURED_HOST_KEYS:
                self.seed_entity("HOST", val)
            elif key in _STRUCTURED_USER_KEYS:
                self.seed_entity("USER", val)
            elif key in _STRUCTURED_MAC_KEYS:
                self.seed_entity("MAC", val)
            elif key in _STRUCTURED_IP_KEYS:
                self.seed_entity("LAN-IP", val)
            elif key in {"binary_path", "persistence_path", "cmdline", "raw_log"}:
                for match in _HOME_USER_PATH_RE.finditer(val):
                    self.seed_entity("USER", match.group(2))

    def _transform(self, obj: Any, parent_key: str = "") -> Any:
        """Pass 2: return a deep anonymized copy of `obj`."""
        if parent_key in PRESERVED_STRUCTURAL_KEYS:
            return obj

        if isinstance(obj, list):
            if parent_key == "host_ips":
                return [
                    self._anonymize_ip_value(item) if isinstance(item, str) else self._transform(item)
                    for item in obj
                ]
            if parent_key == "host_macs":
                return [
                    self.get_or_create_token("MAC", item)
                    if isinstance(item, str) and item.strip()
                    else self._transform(item)
                    for item in obj
                ]
            return [self._transform(item) for item in obj]

        if isinstance(obj, dict):
            return {k: self._transform(v, parent_key=k) for k, v in obj.items()}

        if not isinstance(obj, str) or not obj:
            return obj

        if parent_key in _STRUCTURED_HOST_KEYS:
            if _is_valid_hostname_candidate(obj, allow_short=True):
                return self.get_or_create_token("HOST", obj)
            return self.anonymize_text(obj)

        if parent_key in _STRUCTURED_USER_KEYS:
            if not _is_system_user(obj):
                return self.get_or_create_token("USER", obj)
            return obj

        if parent_key in _STRUCTURED_MAC_KEYS:
            if obj.strip() and obj.strip() not in {"*", "unknown"}:
                return self.get_or_create_token("MAC", obj)
            return obj

        if parent_key in _STRUCTURED_PUBLIC_IP_KEYS:
            cleaned = obj.strip()
            if _is_private_infrastructure_ip(cleaned):
                return self.get_or_create_token("LAN-IP", cleaned)
            if _is_valid_ip(cleaned):
                return self.get_or_create_token("WAN-IP", cleaned)
            return self.anonymize_text(obj)

        if parent_key in _STRUCTURED_IP_KEYS:
            return self._anonymize_ip_value(obj)

        return self.anonymize_text(obj)

    def _anonymize_ip_value(self, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            return value
        if _is_valid_ip(cleaned):
            canon = _canonical_key("WAN-IP", cleaned)
            if canon in self._own_wan_ips:
                return self.get_or_create_token("WAN-IP", cleaned)
            if _is_private_infrastructure_ip(cleaned):
                return self.get_or_create_token("LAN-IP", cleaned)
            return value
        return self.anonymize_text(value)

    def anonymize_data(self, obj: Any) -> Any:
        """Anonymize a structured JSON-compatible payload without mutating `obj`."""
        self._harvest_structured(obj)
        return self._transform(obj)

    def anonymize_text(self, text: str) -> str:
        """Anonymize sensitive tokens in free-form text, logs, prompts, or commands."""
        if not text:
            return text

        out = text

        # 1. Emails (before hostnames/usernames)
        out = _EMAIL_RE.sub(lambda m: self.get_or_create_token("EMAIL", m.group(1)), out)

        # 2. 8-byte / NAA / EUI WWNs (MUST run before 6-byte MACs)
        out = _WWN_COLON_RE.sub(lambda m: self.get_or_create_token("WWN", m.group(0)), out)
        out = _WWN_NAA_RE.sub(lambda m: self.get_or_create_token("WWN", m.group(0)), out)

        # 3. 6-byte MAC addresses
        out = _MAC_RE.sub(lambda m: self.get_or_create_token("MAC", m.group(0)), out)

        # 4. Private CIDRs (MUST run before bare IPs)
        out = _IPV4_CIDR_RE.sub(
            lambda m: self.get_or_create_token("SUBNET", m.group(1))
            if _is_private_cidr(m.group(1))
            else m.group(0),
            out,
        )
        out = _IPV6_CIDR_RE.sub(
            lambda m: self.get_or_create_token("SUBNET", m.group(1))
            if _is_private_cidr(m.group(1))
            else m.group(0),
            out,
        )

        # 5. Own public WAN IPs and private IPv4/IPv6 addresses (external public IPs stay clear)
        def _replace_ip(match: re.Match[str]) -> str:
            candidate = match.group(1)
            if not _is_valid_ip(candidate):
                return match.group(0)
            canon = _canonical_key("WAN-IP", candidate)
            if canon in self._own_wan_ips:
                return self.get_or_create_token("WAN-IP", candidate)
            if _is_private_infrastructure_ip(candidate):
                return self.get_or_create_token("LAN-IP", candidate)
            return match.group(0)

        out = _IPV4_RE.sub(_replace_ip, out)
        out = _IPV6_RE.sub(_replace_ip, out)

        # 6. Local home directory usernames (/Users/<name>, /home/<name>, C:\Users\<name>)
        def _replace_home_user(match: re.Match[str]) -> str:
            prefix, user = match.group(1), match.group(2)
            if _is_system_user(user):
                return match.group(0)
            return f"{prefix}{self.get_or_create_token('USER', user)}"

        out = _HOME_USER_PATH_RE.sub(_replace_home_user, out)

        # 7. Private local FQDNs (*.lan, *.local, *.home.arpa, *.internal, ...)
        def _replace_local_fqdn(match: re.Match[str]) -> str:
            fqdn = match.group(1)
            if _is_placeholder_token(fqdn):
                return fqdn
            return self.get_or_create_token("HOST", fqdn)

        out = _LOCAL_FQDN_RE.sub(_replace_local_fqdn, out)

        # 8. Pre-seeded & active HOST/USER names (longest-first, boundary-safe)
        def _is_named_entity(cat: str, value: str) -> bool:
            return (cat == "HOST" and _is_valid_hostname_candidate(value, allow_short=False)) or (
                cat == "USER" and not _is_system_user(value) and len(value) >= 3
            )

        candidates: dict[str, tuple[str, str]] = {}
        for canon, (cat, display) in self._known_catalog.items():
            if _is_named_entity(cat, display):
                candidates[canon] = (cat, display)

        for (cat, canon), token in self._real_to_token.items():
            real_val = self._token_to_real.get(token, "")
            if _is_named_entity(cat, real_val):
                candidates[canon] = (cat, real_val)

        if candidates:
            ordered = sorted(
                candidates.items(),
                key=lambda kv: len(kv[1][1]),
                reverse=True,
            )
            pattern = re.compile(
                r"(?<![A-Za-z0-9_.-])(?:"
                + "|".join(re.escape(disp) for _, (_, disp) in ordered)
                + r")(?![A-Za-z0-9_.-])",
                re.IGNORECASE,
            )

            def _replace_named(match: re.Match[str]) -> str:
                matched_str = match.group(0)
                if _is_placeholder_token(matched_str):
                    return matched_str
                entry = candidates.get(matched_str.lower())
                if entry is None:
                    return matched_str
                cat, display = entry
                return self.get_or_create_token(cat, display)

            out = pattern.sub(_replace_named, out)

        return out

    def deanonymize_text(self, text: str) -> str:
        """Restore real values for any known placeholders in `text` (case-insensitive)."""
        if not text:
            return text

        def _restore(match: re.Match[str]) -> str:
            normalized_token = f"{match.group(1).upper()}-{match.group(2)}"
            return self._token_to_real.get(normalized_token, match.group(0))

        return PLACEHOLDER_RE.sub(_restore, text)

    def deanonymize_data(self, obj: Any) -> Any:
        """Recursively restore placeholders across dicts, lists, and strings."""
        if isinstance(obj, list):
            return [self.deanonymize_data(item) for item in obj]
        if isinstance(obj, dict):
            return {k: self.deanonymize_data(v) for k, v in obj.items()}
        if isinstance(obj, str):
            return self.deanonymize_text(obj)
        return obj

    def stats(self) -> dict[str, int]:
        """Return per-category counts of tokens allocated in this session."""
        return {prefix: self._counters[prefix] for prefix in PLACEHOLDER_PREFIXES if self._counters.get(prefix)}

    def summary_text(self) -> str:
        """Return a secret-free count summary suitable for backend INFO logs."""
        counts = self.stats()
        if not counts:
            return "0 sensitive entities masked"
        return ", ".join(f"{count} {cat}" for cat, count in counts.items())


class StreamingDeanonymizer:
    """Incremental chunk filter that restores stand-in tokens across streaming boundaries."""

    _MAX_TAIL_SCAN = 24
    _BOUNDARY_RE = re.compile(r"^[A-Za-z0-9_-]$")
    _COMPLETE_NUM_TAIL_RE = re.compile(
        r"^(LAN-IP|WAN-IP|SUBNET|HOST|MAC|WWN|EMAIL|USER)-\d+$",
        re.IGNORECASE,
    )

    def __init__(self, session: AnonymizationSession) -> None:
        self._session = session
        self._buffer = ""

    @classmethod
    def _is_potential_placeholder_tail(cls, tail: str) -> bool:
        if not tail:
            return False
        if cls._COMPLETE_NUM_TAIL_RE.match(tail):
            return True
        upper = tail.upper()
        return any(f"{prefix}-".startswith(upper) for prefix in PLACEHOLDER_PREFIXES)

    def feed(self, chunk: str) -> str:
        """Buffer potential split placeholder tails and emit safe restored text."""
        if not chunk:
            return ""
        self._buffer += chunk

        hold_len = 0
        buf_len = len(self._buffer)
        max_check = min(buf_len, self._MAX_TAIL_SCAN)

        for tail_len in range(max_check, 0, -1):
            start_idx = buf_len - tail_len
            if start_idx > 0 and self._BOUNDARY_RE.match(self._buffer[start_idx - 1]):
                continue
            tail = self._buffer[start_idx:]
            if self._is_potential_placeholder_tail(tail):
                hold_len = tail_len
                break

        if hold_len == 0:
            emit = self._session.deanonymize_text(self._buffer)
            self._buffer = ""
            return emit

        safe_end = buf_len - hold_len
        if safe_end <= 0:
            return ""
        emit = self._session.deanonymize_text(self._buffer[:safe_end])
        self._buffer = self._buffer[safe_end:]
        return emit

    def flush(self) -> str:
        """Flush and restore any remaining buffered text at the end of a round."""
        if not self._buffer:
            return ""
        emit = self._session.deanonymize_text(self._buffer)
        self._buffer = ""
        return emit
