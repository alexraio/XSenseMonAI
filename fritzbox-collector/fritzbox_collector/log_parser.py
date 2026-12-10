"""Multi-language (DE / IT / EN) parser for AVM FRITZ!Box `GetDeviceLog` entries."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

_LOG_LINE_RE = re.compile(r"^(?P<ts>\d{2}\.\d{2}\.\d{2}\s+\d{2}:\d{2}:\d{2})\s+(?P<msg>.+)$")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_RE = re.compile(
    r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}\b"
)
_MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")
_USER_RE = re.compile(
    r"(?:\b(?:benutzer|utente|user)\b\s*[:=]\s*|\b(?:per\s+utente|da\s+utente|von\s+benutzer|by\s+user|for\s+user)\s+)['\"]?([a-zA-Z0-9_.\-@]+)['\"]?",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class ParsedDeviceLogEntry:
    """Normalized representation of a single FRITZ!Box system event log line."""

    entry_hash: str
    log_timestamp: str
    message: str
    category: str
    sub_type: str
    severity_hint: str
    action: str
    src_ip: str = ""
    src_mac: str = ""
    user: str = ""
    is_guest: bool = False


def log_entry_hash(ts_raw: str, message: str) -> str:
    """Compute a deterministic 16-char hash for deduplicating `GetDeviceLog` lines across polls."""
    canonical = f"{ts_raw.strip()}|{message.strip()}".encode()
    return hashlib.sha256(canonical).hexdigest()[:16]


def _extract_ip(message: str) -> str:
    m4 = _IPV4_RE.search(message)
    if m4:
        candidate = m4.group(0)
        parts = candidate.split(".")
        if all(0 <= int(p) <= 255 for p in parts):
            return candidate
    m6 = _IPV6_RE.search(message)
    if m6:
        candidate = m6.group(0)
        if not _MAC_RE.fullmatch(candidate):
            return candidate
    return ""


def _extract_mac(message: str) -> str:
    m = _MAC_RE.search(message)
    return m.group(0).lower() if m else ""


def _extract_user(message: str) -> str:
    m = _USER_RE.search(message)
    if not m:
        return ""
    candidate = m.group(1).strip().rstrip(".,;:")
    # Avoid treating generic words as usernames
    if candidate.lower() in {"von", "from", "da", "il", "the", "an", "to", "del", "della", "di", "der", "of"}:
        return ""
    return candidate


def _contains_any(text: str, needles: tuple[str, ...]) -> bool:
    return any(n in text for n in needles)


def parse_device_log_line(raw_line: str) -> ParsedDeviceLogEntry | None:
    """Parse and classify a single line returned by FRITZ!OS `DeviceInfo:1 -> GetDeviceLog`."""
    cleaned = (raw_line or "").strip()
    if not cleaned:
        return None

    m = _LOG_LINE_RE.match(cleaned)
    if m:
        ts_raw = m.group("ts").strip()
        msg = m.group("msg").strip()
    else:
        ts_raw = ""
        msg = cleaned

    low = msg.lower()
    src_ip = _extract_ip(msg)
    src_mac = _extract_mac(msg)
    user = _extract_user(msg)

    fail_markers = (
        "gescheitert",
        "fehlgeschlagen",
        "ungültig",
        "falsches kennwort",
        "non riuscito",
        "non riuscita",
        "fallito",
        "errata",
        "non valida",
        "failed",
        "incorrect password",
        "invalid",
        "denied",
        "fehler",
        "errore",
        "error",
    )

    category = "system"
    sub_type = "system_event"
    severity_hint = "info"
    action = "info"
    is_guest = False

    # 1. Authentication & VPN & Wi-Fi auth
    if _contains_any(low, ("tr-064", "tr064")) and _contains_any(low, fail_markers):
        category, sub_type, severity_hint, action = "auth", "tr064_auth_failed", "high", "failed"
    elif _contains_any(
        low,
        (
            "benutzeroberfläche",
            "interfaccia utente",
            "accesso al fritz!box",
            "user interface",
            "login to the fritz!box",
            "myfritz!",
        ),
    ) and _contains_any(low, ("anmeldung", "accesso", "login", "kennwort", "password")):
        if _contains_any(low, fail_markers):
            category, sub_type, severity_hint, action = (
                "auth",
                "webgui_login_failed",
                "high",
                "failed",
            )
        else:
            category, sub_type, severity_hint, action = (
                "auth",
                "webgui_login_success",
                "info",
                "login",
            )
    elif _contains_any(low, ("vpn", "wireguard", "ipsec")):
        if _contains_any(low, fail_markers):
            category, sub_type, severity_hint, action = "auth", "vpn_auth_failed", "high", "failed"
        elif _contains_any(low, ("getrennt", "interrotta", "disconnected", "beendet", "terminated")):
            category, sub_type, severity_hint, action = (
                "auth",
                "vpn_disconnected",
                "info",
                "disconnected",
            )
        elif _contains_any(low, ("hergestellt", "stabilita", "established", "connected")):
            category, sub_type, severity_hint, action = "auth", "vpn_connected", "info", "connected"
        else:
            category, sub_type, severity_hint, action = "auth", "vpn_event", "low", "info"
    elif _contains_any(low, ("wlan", "wi-fi", "wifi")) and _contains_any(low, fail_markers):
        category, sub_type, severity_hint, action = "auth", "wifi_auth_failed", "medium", "failed"
    elif _contains_any(low, ("gastzugang", "accesso ospite", "guest access", "guest network")) and _contains_any(
        low, ("angemeldet", "registrato", "registered", "connected", "joined")
    ):
        category, sub_type, severity_hint, action = "device", "guest_wifi_join", "low", "join"
        is_guest = True

    # 2. Exposure & configuration changes
    elif _contains_any(
        low,
        (
            "portfreigabe",
            "port forwarding",
            "inoltro porte",
            "abilitazione porte",
            "upnp",
            "exposed host",
        ),
    ):
        category, sub_type, severity_hint, action = (
            "exposure",
            "port_forward_log",
            "high",
            "modified",
        )
    elif _contains_any(low, ("fernzugriff", "accesso remoto", "remote access", "internetzugriff auf die fritz!box")):
        category, sub_type, severity_hint, action = (
            "exposure",
            "remote_access_log",
            "high",
            "modified",
        )
    elif _contains_any(low, ("dns-server", "dns server", "server dns", "dot", "dns over tls")) and _contains_any(
        low, ("geändert", "modificat", "changed", "eingerichtet", "configured")
    ):
        category, sub_type, severity_hint, action = (
            "exposure",
            "dns_config_changed",
            "high",
            "modified",
        )
    elif _contains_any(low, ("fritz!os", "firmware", "update")) and _contains_any(
        low, ("aktualisiert", "aggiornat", "updated", "installiert", "installed", "verfügbar", "disponibile", "available")
    ):
        category, sub_type, severity_hint, action = (
            "exposure",
            "firmware_update_log",
            "medium",
            "update",
        )
    elif _contains_any(low, ("neu gestartet", "riavviato", "reboot", "restarted")):
        category, sub_type, severity_hint, action = "system", "router_reboot", "medium", "reboot"

    # 3. WAN / DSL / PPPoE events
    elif _contains_any(low, ("pppoe", "ppp-aushandlung", "negoziazione ppp", "ppp negotiation")):
        category, sub_type, severity_hint, action = "wan", "pppoe_error", "medium", "error"
    elif _contains_any(low, ("dsl-synchronisierung", "sincronizzazione dsl", "dsl synchronization", "dsl-antwort")):
        if _contains_any(low, ("keine", "nessuna", "no ", "beginnt", "inizia", "starting", "lost", "interrotta", "verloren")):
            category, sub_type, severity_hint, action = "wan", "dsl_sync_lost", "medium", "down"
        else:
            category, sub_type, severity_hint, action = "wan", "dsl_sync_ok", "info", "up"
    elif _contains_any(low, ("internetverbindung", "connessione internet", "internet connection")):
        if _contains_any(low, ("getrennt", "interrotta", "cleared", "disconnected")):
            category, sub_type, severity_hint, action = "wan", "wan_disconnected", "medium", "down"
        elif _contains_any(low, ("hergestellt", "stabilita", "established")):
            category, sub_type, severity_hint, action = "wan", "wan_connected", "info", "up"
        elif _contains_any(low, fail_markers):
            category, sub_type, severity_hint, action = "wan", "wan_error", "medium", "error"
    elif _contains_any(low, ("unberechtigte", "unauthorized", "non autorizzato", "angriff", "attacco", "attack")):
        category, sub_type, severity_hint, action = "auth", "security_warning", "high", "alert"

    return ParsedDeviceLogEntry(
        entry_hash=log_entry_hash(ts_raw, msg),
        log_timestamp=ts_raw,
        message=msg,
        category=category,
        sub_type=sub_type,
        severity_hint=severity_hint,
        action=action,
        src_ip=src_ip,
        src_mac=src_mac,
        user=user,
        is_guest=is_guest,
    )


def parse_device_log(raw_log_blob: str) -> list[ParsedDeviceLogEntry]:
    """Parse a multi-line `GetDeviceLog` response into `ParsedDeviceLogEntry` items (oldest first)."""
    if not raw_log_blob:
        return []
    entries: list[ParsedDeviceLogEntry] = []
    for line in raw_log_blob.splitlines():
        parsed = parse_device_log_line(line)
        if parsed is not None:
            entries.append(parsed)
    return entries
