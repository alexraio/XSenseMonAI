"""Consolidated runtime state blobs and suppression rules repository."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from .base import SQLiteStoreBackend, utc_now_iso

VALID_STATE_NAMESPACES = frozenset(
    {
        "dhcp_leases",
        "scheduler_state",
        "dedup_cache",
        "fritzbox_collector_state",
        "watchdog_state",
    }
)
VALID_RULE_TYPES = frozenset({"flow", "endpoint", "fritzbox"})


class StateRulesRepository:
    """Persistence repository for machine runtime state blobs and suppression rules."""

    def __init__(self, db: SQLiteStoreBackend) -> None:
        self._db = db

    # ------------------------------------------------------------------
    # Consolidated Machine Runtime State Blobs
    # ------------------------------------------------------------------
    @staticmethod
    def _validate_state_namespace(namespace: str) -> str:
        clean = str(namespace or "").strip()
        if clean not in VALID_STATE_NAMESPACES:
            raise ValueError(
                f"Invalid state namespace '{namespace}'. Expected one of: {sorted(VALID_STATE_NAMESPACES)}"
            )
        return clean

    def get_state_blob(self, namespace: str) -> dict[str, Any] | None:
        """Fetch a persisted JSON state blob for `namespace`, or `None` if absent."""
        clean_ns = self._validate_state_namespace(namespace)
        with self._db.connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM runtime_state_blobs WHERE namespace = ?",
                (clean_ns,),
            ).fetchone()
        if row is None:
            return None
        try:
            loaded = json.loads(row["payload_json"] or "{}")
            return loaded if isinstance(loaded, dict) else None
        except (json.JSONDecodeError, TypeError):
            return None

    def set_state_blob(self, namespace: str, payload: dict[str, Any]) -> None:
        """Atomically persist a JSON object state blob for `namespace`."""
        clean_ns = self._validate_state_namespace(namespace)
        if not isinstance(payload, dict):
            raise ValueError(f"State blob for '{clean_ns}' must be a JSON object")
        serialized = json.dumps(payload, ensure_ascii=False)
        now = utc_now_iso()
        with self._db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO runtime_state_blobs (namespace, payload_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(namespace) DO UPDATE SET
                    payload_json = excluded.payload_json,
                    updated_at = excluded.updated_at
                """,
                (clean_ns, serialized, now),
            )

    # ------------------------------------------------------------------
    # Consolidated Suppression Rules (`flow`, `endpoint`, `fritzbox`)
    # ------------------------------------------------------------------
    @staticmethod
    def _validate_rule_type(rule_type: str) -> str:
        clean = str(rule_type or "").strip().lower()
        if clean not in VALID_RULE_TYPES:
            raise ValueError(
                f"Invalid rule_type '{rule_type}'. Expected one of: {sorted(VALID_RULE_TYPES)}"
            )
        return clean

    def get_rules_version(self) -> int:
        """Return monotonic suppression rules version counter."""
        with self._db.connect() as conn:
            row = conn.execute("SELECT value FROM meta WHERE key = 'rules_version'").fetchone()
        return int(row["value"]) if row else 1

    def list_suppression_rules(self, rule_type: str) -> list[dict[str, Any]]:
        """Return ordered suppression rule dictionaries for `rule_type`."""
        clean_type = self._validate_rule_type(rule_type)
        with self._db.connect() as conn:
            rows = conn.execute(
                """
                SELECT payload_json FROM suppression_rules
                WHERE rule_type = ?
                ORDER BY rowid ASC
                """,
                (clean_type,),
            ).fetchall()
        rules: list[dict[str, Any]] = []
        for row in rows:
            try:
                parsed = json.loads(row["payload_json"] or "{}")
                if isinstance(parsed, dict):
                    rules.append(parsed)
            except (json.JSONDecodeError, TypeError):
                continue
        return rules

    def replace_suppression_rules(
        self, rule_type: str, rules: list[dict[str, Any]]
    ) -> int:
        """Atomically replace all rules for `rule_type` and increment `rules_version`."""
        clean_type = self._validate_rule_type(rule_type)
        if not isinstance(rules, list):
            raise ValueError("rules must be a list of JSON objects")

        now = utc_now_iso()
        seen_ids: set[str] = set()
        rows_to_insert: list[tuple[str, str, int, str, str]] = []
        for raw_item in rules:
            if not isinstance(raw_item, dict):
                raise ValueError("Each suppression rule must be a JSON object")
            item = dict(raw_item)
            rid = str(item.get("id") or "").strip()
            if not rid:
                canonical = json.dumps(item, sort_keys=True, ensure_ascii=False)
                prefix = {
                    "flow": "flow",
                    "endpoint": "ep",
                    "fritzbox": "fb",
                }[clean_type]
                rid = f"{prefix}-{hashlib.sha256(canonical.encode('utf-8')).hexdigest()[:8]}"
                item["id"] = rid
            if rid in seen_ids:
                continue
            seen_ids.add(rid)
            enabled = 1 if bool(item.get("enabled", True)) else 0
            rows_to_insert.append(
                (
                    clean_type,
                    rid,
                    enabled,
                    json.dumps(item, ensure_ascii=False),
                    now,
                )
            )

        with self._db.transaction() as conn:
            conn.execute(
                "DELETE FROM suppression_rules WHERE rule_type = ?",
                (clean_type,),
            )
            if rows_to_insert:
                conn.executemany(
                    """
                    INSERT INTO suppression_rules (
                        rule_type, rule_id, enabled, payload_json, updated_at
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    rows_to_insert,
                )
            ver_row = conn.execute(
                "SELECT value FROM meta WHERE key = 'rules_version'"
            ).fetchone()
            next_ver = (int(ver_row["value"]) if ver_row else 1) + 1
            conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('rules_version', ?)",
                (str(next_ver),),
            )
            return next_ver
