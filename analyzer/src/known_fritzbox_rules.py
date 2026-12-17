"""Structured Known FRITZ!Box Rules store for Zero-Token anomaly suppression.

Mirrors `known_endpoint_rules.py` with:
1. Hand-editable JSON configuration (`config/known_fritzbox_rules.json`) with mtime hot-reload.
2. Flexible glob/exact matching across `category`, `sub_type`, `mac`, `hostname`, `ip`, `dst_ip`,
   `port`, `proto`, `mapping_description`, `raw_log_pattern`, and UTC `time_window_utc`
   (e.g., `"02:00-04:00"` for ISP Zwangstrennung).
3. Baseline context injection into `AnthropicSOCAnalyst` when anomalies trigger.
4. Copy-pasteable JSON suppression snippets for Telegram alerts.
"""

from __future__ import annotations

import hashlib
import json
import logging
from datetime import UTC, datetime
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

from pydantic import BaseModel, model_validator

from .device_identity import normalize_hostname, normalize_mac
from .models import FritzBoxAnomalySummary

logger = logging.getLogger(__name__)


def _compute_fritzbox_rule_id(
    category: str,
    sub_type: str,
    mac: str,
    hostname: str,
    ip: str,
    dst_ip: str,
    port: str,
    proto: str,
    mapping_description: str,
    raw_log_pattern: str,
    time_window_utc: str,
) -> str:
    """Compute a deterministic 8-hex-char rule ID (`fbrule-<8hex>`)."""
    payload = {
        "category": category.strip().lower() or "*",
        "sub_type": sub_type.strip().lower() or "*",
        "mac": mac.strip().lower() or "*",
        "hostname": hostname.strip().lower() or "*",
        "ip": ip.strip().lower() or "*",
        "dst_ip": dst_ip.strip().lower() or "*",
        "port": port.strip().lower() or "*",
        "proto": proto.strip().lower() or "*",
        "mapping_description": mapping_description.strip().lower() or "*",
        "raw_log_pattern": raw_log_pattern.strip().lower() or "*",
        "time_window_utc": time_window_utc.strip().lower(),
    }
    canonical = json.dumps(payload, sort_keys=True)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:8]
    return f"fbrule-{digest}"


def _glob_matches(candidate: str, pattern: str, *, normalize_host: bool = False) -> bool:
    """Return True if `candidate` matches glob `pattern` (or `*` / empty wildcard)."""
    pat = (pattern or "*").strip().lower()
    if pat in {"*", "any", ""}:
        return True
    cand = (candidate or "").strip().lower()
    if normalize_host:
        pat = normalize_hostname(pat) or pat
        cand = normalize_hostname(cand) or cand
    if not cand:
        return False
    return fnmatchcase(cand, pat)


def _in_utc_time_window(ts: datetime | None, window_spec: str) -> bool:
    """Return True if `ts` (UTC) falls inside `HH:MM-HH:MM` (supports overnight wraparound)."""
    spec = (window_spec or "").strip()
    if not spec:
        return True
    if "-" not in spec:
        return False
    start_str, end_str = spec.split("-", 1)
    try:
        sh, sm = (int(x) for x in start_str.strip().split(":", 1))
        eh, em = (int(x) for x in end_str.strip().split(":", 1))
        if not (0 <= sh <= 23 and 0 <= sm <= 59 and 0 <= eh <= 23 and 0 <= em <= 59):
            return False
    except ValueError:
        return False

    ref = (ts or datetime.now(tz=UTC)).astimezone(UTC)
    cur_min = ref.hour * 60 + ref.minute
    start_min = sh * 60 + sm
    end_min = eh * 60 + em
    if start_min <= end_min:
        return start_min <= cur_min <= end_min
    return cur_min >= start_min or cur_min <= end_min


class KnownFritzBoxRule(BaseModel):
    """Represents a single authorized FRITZ!Box activity/exposure suppression rule."""

    id: str = ""
    category: str = "*"
    sub_type: str = "*"
    mac: str = "*"
    hostname: str = "*"
    ip: str = "*"
    dst_ip: str = "*"
    port: str = "*"
    proto: str = "*"
    mapping_description: str = "*"
    raw_log_pattern: str = "*"
    time_window_utc: str = ""
    description: str = ""
    enabled: bool = True
    created_at: str = ""

    @model_validator(mode="after")
    def _normalize_and_set_id(self) -> KnownFritzBoxRule:
        self.category = (self.category or "*").strip().lower()
        self.sub_type = (self.sub_type or "*").strip().lower()
        raw_mac = (self.mac or "*").strip().lower()
        self.mac = normalize_mac(raw_mac) or raw_mac
        self.hostname = (self.hostname or "*").strip()
        self.ip = (self.ip or "*").strip()
        self.dst_ip = (self.dst_ip or "*").strip()
        self.port = str(self.port if self.port not in {None, ""} else "*").strip()
        self.proto = (self.proto or "*").strip().lower()
        self.mapping_description = (self.mapping_description or "*").strip()
        self.raw_log_pattern = (self.raw_log_pattern or "*").strip()
        self.time_window_utc = (self.time_window_utc or "").strip()
        if not self.id:
            self.id = _compute_fritzbox_rule_id(
                category=self.category,
                sub_type=self.sub_type,
                mac=self.mac,
                hostname=self.hostname,
                ip=self.ip,
                dst_ip=self.dst_ip,
                port=self.port,
                proto=self.proto,
                mapping_description=self.mapping_description,
                raw_log_pattern=self.raw_log_pattern,
                time_window_utc=self.time_window_utc,
            )
        return self

    def matches(self, anomaly: FritzBoxAnomalySummary, ref_time: datetime | None = None) -> bool:
        """Return True if `anomaly` matches all non-wildcard criteria of this enabled rule."""
        if not self.enabled:
            return False
        if not _glob_matches(anomaly.category, self.category):
            return False
        if not _glob_matches(anomaly.sub_type, self.sub_type):
            return False
        if not _glob_matches(anomaly.src_mac, self.mac):
            return False
        if not _glob_matches(anomaly.src_host, self.hostname, normalize_host=True):
            return False
        if self.ip not in {"*", "any", ""}:
            ip_candidates = [c for c in (anomaly.src_ip, anomaly.dst_ip, anomaly.public_ip) if c]
            if not any(_glob_matches(c, self.ip) for c in ip_candidates):
                return False
        if not _glob_matches(anomaly.dst_ip, self.dst_ip):
            return False
        port_str = str(anomaly.port) if anomaly.port else ""
        if not _glob_matches(port_str, self.port):
            return False
        if not _glob_matches(anomaly.proto, self.proto):
            return False
        if not _glob_matches(anomaly.mapping_description, self.mapping_description):
            return False
        if self.raw_log_pattern not in {"*", "any", ""}:
            pat = self.raw_log_pattern.lower()
            matched_log = any(
                (pat in log.lower()) or fnmatchcase(log.lower(), pat)
                for log in anomaly.sample_raw_logs
            )
            if not matched_log:
                return False
        ts_to_check = anomaly.last_seen or anomaly.first_seen or ref_time
        return _in_utc_time_window(ts_to_check, self.time_window_utc)

    def to_file_dict(self) -> dict[str, Any]:
        """Serialize compactly for `known_fritzbox_rules.json`."""
        data: dict[str, Any] = {
            "id": self.id,
            "category": self.category,
            "sub_type": self.sub_type,
        }
        if self.mac != "*":
            data["mac"] = self.mac
        if self.hostname != "*":
            data["hostname"] = self.hostname
        if self.ip != "*":
            data["ip"] = self.ip
        if self.dst_ip != "*":
            data["dst_ip"] = self.dst_ip
        if self.port != "*":
            data["port"] = self.port
        if self.proto != "*":
            data["proto"] = self.proto
        if self.mapping_description != "*":
            data["mapping_description"] = self.mapping_description
        if self.raw_log_pattern != "*":
            data["raw_log_pattern"] = self.raw_log_pattern
        if self.time_window_utc:
            data["time_window_utc"] = self.time_window_utc
        data["description"] = self.description
        data["enabled"] = self.enabled
        if self.created_at:
            data["created_at"] = self.created_at
        return data

    def to_llm_context(self) -> dict[str, Any]:
        """Return compact dictionary describing baseline rule for LLM context."""
        ctx: dict[str, Any] = {
            "category": self.category,
            "sub_type": self.sub_type,
            "description": self.description or "Known authorized FRITZ!Box activity",
        }
        if self.mac != "*":
            ctx["mac"] = self.mac
        if self.hostname != "*":
            ctx["hostname"] = self.hostname
        if self.dst_ip != "*":
            ctx["dst_ip"] = self.dst_ip
        elif self.ip != "*":
            ctx["ip"] = self.ip
        if self.port != "*":
            ctx["port"] = self.port
        return ctx


class KnownFritzBoxRuleSuggestion(BaseModel):
    """Copy-pasteable JSON snippet suggested in Telegram for benign FRITZ!Box alerts."""

    category: str
    sub_type: str
    mac: str = "*"
    hostname: str = "*"
    dst_ip: str = "*"
    ip: str = "*"
    port: str = "*"
    proto: str = "*"
    mapping_description: str = "*"
    description: str = ""

    def to_json_snippet(self) -> str:
        """Render a single-rule JSON block ready to paste into `config/known_fritzbox_rules.json`."""
        payload: dict[str, Any] = {
            "category": self.category,
            "sub_type": self.sub_type,
        }
        if self.mac != "*":
            payload["mac"] = self.mac
        if self.hostname != "*":
            payload["hostname"] = self.hostname
        if self.dst_ip != "*":
            payload["dst_ip"] = self.dst_ip
        elif self.ip != "*":
            payload["ip"] = self.ip
        if self.port != "*":
            payload["port"] = self.port
        if self.proto != "*":
            payload["proto"] = self.proto
        if self.mapping_description != "*":
            payload["mapping_description"] = self.mapping_description
        payload["description"] = self.description or "Authorized FRITZ!Box activity"
        return json.dumps(payload, indent=2, ensure_ascii=False)


def build_fritzbox_rule_suggestions(
    anomalies: list[FritzBoxAnomalySummary],
    max_suggestions: int = 3,
) -> list[KnownFritzBoxRuleSuggestion]:
    """Build up to `max_suggestions` deduplicated JSON snippets for Telegram alerts."""
    suggestions: list[KnownFritzBoxRuleSuggestion] = []
    seen_keys: set[tuple[str, str, str, str, int]] = set()

    for item in sorted(anomalies, key=lambda a: a.total_hits, reverse=True):
        if len(suggestions) >= max_suggestions:
            break
        ident_key = item.src_mac or item.src_host or item.dst_ip or item.src_ip or item.sub_type
        key = (item.category, item.sub_type, ident_key, item.proto, item.port)
        if key in seen_keys:
            continue
        seen_keys.add(key)

        suggestions.append(
            KnownFritzBoxRuleSuggestion(
                category=item.category,
                sub_type=item.sub_type,
                mac=item.src_mac or "*",
                hostname=item.src_host or "*",
                dst_ip=item.dst_ip or "*",
                ip=item.src_ip if (not item.src_mac and not item.dst_ip and item.src_ip) else "*",
                port=str(item.port) if item.port else "*",
                proto=item.proto or "*",
                mapping_description=item.mapping_description or "*",
                description=f"Allow {item.sub_type} ({ident_key})",
            )
        )
    return suggestions


class KnownFritzBoxRulesStore:
    """Hot-reloaded store for known FRITZ!Box rules with runtime-store or JSON CRUD persistence."""

    def __init__(
        self,
        file_path: Path | None = None,
        *,
        runtime_store: Any | None = None,
    ) -> None:
        self.file_path = file_path
        self.runtime_store = runtime_store
        self._file_rules: list[KnownFritzBoxRule] = []
        self._last_mtime_ns: int | None = None
        self._last_rules_version: int | None = None
        self._load_file_rules()

    def _load_file_rules(self) -> None:
        if self.runtime_store is not None:
            try:
                current_ver = int(self.runtime_store.get_rules_version())
                raw_list = self.runtime_store.list_suppression_rules("fritzbox")
                self._file_rules = [
                    KnownFritzBoxRule.model_validate(item)
                    for item in raw_list
                    if isinstance(item, dict)
                ]
                self._last_rules_version = current_ver
            except Exception as exc:  # noqa: BLE001
                logger.warning("Failed to load known FRITZ!Box rules from runtime store: %s", exc)
            return

        if not self.file_path or not self.file_path.exists():
            self._file_rules = []
            self._last_mtime_ns = None
            return
        try:
            stat = self.file_path.stat()
            raw_text = self.file_path.read_text(encoding="utf-8").strip()
            if not raw_text:
                self._file_rules = []
                self._last_mtime_ns = stat.st_mtime_ns
                return
            data = json.loads(raw_text)
            raw_list = data.get("rules", []) if isinstance(data, dict) else data
            if not isinstance(raw_list, list):
                raw_list = []
            parsed: list[KnownFritzBoxRule] = []
            for item in raw_list:
                if isinstance(item, dict):
                    parsed.append(KnownFritzBoxRule.model_validate(item))
            self._file_rules = parsed
            self._last_mtime_ns = stat.st_mtime_ns
        except (OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
            logger.warning("Failed to load known FRITZ!Box rules from %s: %s", self.file_path, exc)

    def reload_if_changed(self) -> None:
        """Reload FRITZ!Box rules automatically if changed in runtime store or on disk."""
        if self.runtime_store is not None:
            try:
                current_ver = int(self.runtime_store.get_rules_version())
                if self._last_rules_version != current_ver:
                    self._load_file_rules()
            except Exception as exc:  # noqa: BLE001
                logger.warning("Failed to check FRITZ!Box rules version: %s", exc)
            return

        if not self.file_path:
            return
        if not self.file_path.exists():
            if self._file_rules:
                self._file_rules = []
                self._last_mtime_ns = None
            return
        try:
            current_mtime = self.file_path.stat().st_mtime_ns
            if self._last_mtime_ns != current_mtime:
                self._load_file_rules()
        except OSError:
            pass

    def _save_file_rules(self) -> None:
        if self.runtime_store is not None:
            rules_payload = [rule.to_file_dict() for rule in self._file_rules]
            self._last_rules_version = int(
                self.runtime_store.replace_suppression_rules("fritzbox", rules_payload)
            )
            return

        if not self.file_path:
            raise ValueError("known_fritzbox_rules_path is not configured.")
        self.file_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "updated_at": datetime.now(tz=UTC).isoformat(),
            "rules": [rule.to_file_dict() for rule in self._file_rules],
        }
        tmp_path = self.file_path.with_suffix(".tmp")
        tmp_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        tmp_path.replace(self.file_path)
        try:
            self._last_mtime_ns = self.file_path.stat().st_mtime_ns
        except OSError:
            self._last_mtime_ns = None

    def list_rules(self) -> list[KnownFritzBoxRule]:
        """Return all persisted known FRITZ!Box rules."""
        self.reload_if_changed()
        return list(self._file_rules)

    def match(
        self, anomaly: FritzBoxAnomalySummary, ref_time: datetime | None = None
    ) -> KnownFritzBoxRule | None:
        """Return the first enabled rule matching `anomaly`, or `None`."""
        for rule in self._file_rules:
            if rule.matches(anomaly, ref_time=ref_time):
                return rule
        return None

    def add_rule(self, rule: KnownFritzBoxRule) -> KnownFritzBoxRule:
        """Persist a new FRITZ!Box rule (replacing any existing rule with identical ID)."""
        self.reload_if_changed()
        if not rule.created_at:
            rule.created_at = datetime.now(tz=UTC).isoformat()
        for idx, existing in enumerate(self._file_rules):
            if existing.id == rule.id:
                self._file_rules[idx] = rule
                self._save_file_rules()
                return rule
        self._file_rules.append(rule)
        self._save_file_rules()
        return rule

    def remove_rule(self, rule_id: str) -> bool:
        """Remove a rule by ID from disk. Returns True if removed."""
        self.reload_if_changed()
        before = len(self._file_rules)
        self._file_rules = [r for r in self._file_rules if r.id != rule_id]
        if len(self._file_rules) == before:
            return False
        self._save_file_rules()
        return True

    def set_rule_enabled(self, rule_id: str, enabled: bool) -> bool:
        """Toggle `enabled` state for a persisted rule."""
        self.reload_if_changed()
        for rule in self._file_rules:
            if rule.id == rule_id:
                rule.enabled = enabled
                self._save_file_rules()
                return True
        return False

    def get_context(self, max_items: int = 12) -> list[dict[str, Any]]:
        """Return compact rule summaries for LLM baseline context."""
        items: list[dict[str, Any]] = []
        for rule in self._file_rules:
            if not rule.enabled:
                continue
            items.append(rule.to_llm_context())
            if len(items) >= max_items:
                break
        return items
