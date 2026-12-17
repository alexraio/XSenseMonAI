"""Structured Known Endpoint Rules store for Zero-Token endpoint anomaly suppression.

Mirrors `known_flows.py` with:
1. Hand-editable JSON configuration (`config/known_endpoint_rules.json`) with mtime hot-reload.
2. Host-agnostic or host-scoped matching (`host`, `category`, `sub_type`, `process_name`,
   `binary_path`, `persistence_path`, `user`) supporting glob wildcards.
3. Baseline context injection into `AnthropicSOCAnalyst` when an involved host triggers
   an unlisted endpoint or network anomaly.
4. Copy-pasteable JSON suppression suggestions for Telegram reports.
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

from .device_identity import normalize_hostname
from .models import EndpointAnomalySummary

logger = logging.getLogger(__name__)


def _compute_endpoint_rule_id(
    host: str,
    category: str,
    sub_type: str,
    process_name: str,
    binary_path: str,
    persistence_path: str,
    user: str,
) -> str:
    """Compute a deterministic 8-hex-char rule ID (`eprule-<8hex>`)."""
    payload = {
        "host": host.strip().lower() or "*",
        "category": category.strip().lower() or "*",
        "sub_type": sub_type.strip().lower() or "*",
        "process_name": process_name.strip().lower() or "*",
        "binary_path": binary_path.strip().lower() or "*",
        "persistence_path": persistence_path.strip().lower() or "*",
        "user": user.strip().lower() or "*",
    }
    canonical = json.dumps(payload, sort_keys=True)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:8]
    return f"eprule-{digest}"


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


class KnownEndpointRule(BaseModel):
    """Represents a single authorized endpoint activity rule."""

    id: str = ""
    host: str = "*"
    category: str = "*"
    sub_type: str = "*"
    process_name: str = "*"
    binary_path: str = "*"
    persistence_path: str = "*"
    user: str = "*"
    description: str = ""
    enabled: bool = True
    created_at: str = ""

    @model_validator(mode="after")
    def _normalize_and_set_id(self) -> KnownEndpointRule:
        self.host = (self.host or "*").strip()
        self.category = (self.category or "*").strip().lower()
        self.sub_type = (self.sub_type or "*").strip().lower()
        self.process_name = (self.process_name or "*").strip()
        self.binary_path = (self.binary_path or "*").strip()
        self.persistence_path = (self.persistence_path or "*").strip()
        self.user = (self.user or "*").strip()
        if not self.id:
            self.id = _compute_endpoint_rule_id(
                host=self.host,
                category=self.category,
                sub_type=self.sub_type,
                process_name=self.process_name,
                binary_path=self.binary_path,
                persistence_path=self.persistence_path,
                user=self.user,
            )
        return self

    def matches(self, anomaly: EndpointAnomalySummary) -> bool:
        """Return True if `anomaly` matches this enabled rule."""
        if not self.enabled:
            return False
        if not _glob_matches(anomaly.host, self.host, normalize_host=True):
            return False
        if not _glob_matches(anomaly.category, self.category):
            return False
        if not _glob_matches(anomaly.sub_type, self.sub_type):
            return False
        if not _glob_matches(anomaly.process_name, self.process_name):
            return False
        if not _glob_matches(anomaly.binary_path, self.binary_path):
            return False
        if not _glob_matches(anomaly.persistence_path, self.persistence_path):
            return False
        return _glob_matches(anomaly.user, self.user)

    def to_file_dict(self) -> dict[str, Any]:
        """Serialize compactly for `known_endpoint_rules.json`."""
        data: dict[str, Any] = {
            "id": self.id,
            "host": self.host,
            "category": self.category,
        }
        if self.sub_type != "*":
            data["sub_type"] = self.sub_type
        if self.process_name != "*":
            data["process_name"] = self.process_name
        if self.binary_path != "*":
            data["binary_path"] = self.binary_path
        if self.persistence_path != "*":
            data["persistence_path"] = self.persistence_path
        if self.user != "*":
            data["user"] = self.user
        data["description"] = self.description
        data["enabled"] = self.enabled
        if self.created_at:
            data["created_at"] = self.created_at
        return data

    def to_llm_context(self) -> dict[str, Any]:
        """Return compact dictionary describing baseline endpoint authorization for LLM context."""
        ctx: dict[str, Any] = {
            "host": self.host,
            "category": self.category,
            "description": self.description or "Known authorized endpoint activity",
        }
        if self.sub_type != "*":
            ctx["sub_type"] = self.sub_type
        if self.binary_path != "*":
            ctx["binary_path"] = self.binary_path
        elif self.process_name != "*":
            ctx["process_name"] = self.process_name
        if self.persistence_path != "*":
            ctx["persistence_path"] = self.persistence_path
        return ctx


class KnownEndpointRuleSuggestion(BaseModel):
    """Copy-pasteable JSON snippet suggested in Telegram for benign endpoint alerts."""

    host: str
    category: str
    sub_type: str = "*"
    process_name: str = "*"
    binary_path: str = "*"
    persistence_path: str = "*"
    user: str = "*"
    total_hits: int = 1
    description: str = ""

    def to_json_snippet(self) -> str:
        """Render a single-rule JSON block ready to paste into `config/known_endpoint_rules.json`."""
        payload: dict[str, Any] = {
            "host": self.host,
            "category": self.category,
        }
        if self.sub_type != "*":
            payload["sub_type"] = self.sub_type
        if self.binary_path != "*":
            payload["binary_path"] = self.binary_path
        elif self.process_name != "*":
            payload["process_name"] = self.process_name
        if self.persistence_path != "*":
            payload["persistence_path"] = self.persistence_path
        if self.user != "*":
            payload["user"] = self.user
        payload["description"] = self.description or "Authorized endpoint activity"
        return json.dumps(payload, indent=2, ensure_ascii=False)


def build_endpoint_rule_suggestions(
    anomalies: list[EndpointAnomalySummary],
    max_suggestions: int = 3,
) -> list[KnownEndpointRuleSuggestion]:
    """Build up to `max_suggestions` deduplicated JSON snippets for Telegram alerts."""
    suggestions: list[KnownEndpointRuleSuggestion] = []
    seen_keys: set[tuple[str, str, str, str, str]] = set()

    sorted_anomalies = sorted(anomalies, key=lambda a: a.total_hits, reverse=True)
    for item in sorted_anomalies:
        if len(suggestions) >= max_suggestions:
            break
        key = (
            item.host,
            item.category,
            item.sub_type,
            item.binary_path or item.process_name,
            item.persistence_path,
        )
        if key in seen_keys:
            continue
        seen_keys.add(key)

        target_label = item.persistence_path or item.binary_path or item.process_name or item.sub_type
        suggestions.append(
            KnownEndpointRuleSuggestion(
                host=item.host,
                category=item.category,
                sub_type=item.sub_type or "*",
                process_name=item.process_name or "*",
                binary_path=item.binary_path or "*",
                persistence_path=item.persistence_path or "*",
                user=item.user or "*",
                total_hits=item.total_hits,
                description=f"Authorized {item.category} ({target_label}) on {item.host}",
            )
        )
    return suggestions


class KnownEndpointRulesStore:
    """Hot-reloaded store for known endpoint rules with runtime-store or JSON CRUD persistence."""

    def __init__(
        self,
        file_path: Path | None = None,
        *,
        runtime_store: Any | None = None,
    ) -> None:
        self.file_path = file_path
        self.runtime_store = runtime_store
        self._file_rules: list[KnownEndpointRule] = []
        self._last_mtime_ns: int | None = None
        self._last_rules_version: int | None = None
        self._load_file_rules()

    def _load_file_rules(self) -> None:
        if self.runtime_store is not None:
            try:
                current_ver = int(self.runtime_store.get_rules_version())
                raw_list = self.runtime_store.list_suppression_rules("endpoint")
                self._file_rules = [
                    KnownEndpointRule.model_validate(item)
                    for item in raw_list
                    if isinstance(item, dict)
                ]
                self._last_rules_version = current_ver
            except Exception as exc:  # noqa: BLE001
                logger.warning("Failed to load known endpoint rules from runtime store: %s", exc)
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
            parsed: list[KnownEndpointRule] = []
            for item in raw_list:
                if isinstance(item, dict):
                    parsed.append(KnownEndpointRule.model_validate(item))
            self._file_rules = parsed
            self._last_mtime_ns = stat.st_mtime_ns
        except (OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
            logger.warning("Failed to load known endpoint rules from %s: %s", self.file_path, exc)

    def reload_if_changed(self) -> None:
        """Reload endpoint rules automatically if changed in runtime store or on disk."""
        if self.runtime_store is not None:
            try:
                current_ver = int(self.runtime_store.get_rules_version())
                if self._last_rules_version != current_ver:
                    self._load_file_rules()
            except Exception as exc:  # noqa: BLE001
                logger.warning("Failed to check endpoint rules version: %s", exc)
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
                self.runtime_store.replace_suppression_rules("endpoint", rules_payload)
            )
            return

        if not self.file_path:
            raise ValueError("known_endpoint_rules_path is not configured.")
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

    def list_rules(self) -> list[KnownEndpointRule]:
        """Return all persisted known endpoint rules."""
        self.reload_if_changed()
        return list(self._file_rules)

    def match(self, anomaly: EndpointAnomalySummary) -> KnownEndpointRule | None:
        """Return the first enabled rule matching `anomaly`, or `None`."""
        for rule in self._file_rules:
            if rule.matches(anomaly):
                return rule
        return None

    def add_rule(self, rule: KnownEndpointRule) -> KnownEndpointRule:
        """Persist a new endpoint rule (replacing any existing rule with identical ID)."""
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

    def get_context_for_hosts(self, hosts: set[str], max_items: int = 12) -> list[dict[str, Any]]:
        """Return compact rule summaries for involved hosts to enrich LLM baseline context."""
        if not hosts:
            return []
        norm_hosts = {normalize_hostname(h) or h.lower() for h in hosts if h}
        items: list[dict[str, Any]] = []
        for rule in self._file_rules:
            if not rule.enabled:
                continue
            if rule.host == "*" or any(
                _glob_matches(h, rule.host, normalize_host=True) for h in norm_hosts
            ):
                items.append(rule.to_llm_context())
                if len(items) >= max_items:
                    break
        return items
