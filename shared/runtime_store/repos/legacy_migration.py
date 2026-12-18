"""Idempotent one-shot legacy JSON state and suppression rule migration."""

from __future__ import annotations

import hashlib
import json
import logging
import time
from pathlib import Path
from typing import Any

from .base import SQLiteStoreBackend, utc_now_iso

logger = logging.getLogger(__name__)


def _read_json_safe(path: Path) -> Any | None:
    if not path.is_file():
        return None
    try:
        text = path.read_text(encoding="utf-8").strip()
        if not text:
            return None
        return json.loads(text)
    except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
        logger.warning("Failed to parse legacy JSON file %s during migration: %s", path, exc)
        return None


def migrate_legacy_json_state(
    db: SQLiteStoreBackend,
    *,
    config_dir: Path | None = None,
    legacy_analyzer_state_dir: Path | None = None,
    legacy_fritzbox_state_dir: Path | None = None,
    rename_migrated_rules: bool = True,
) -> dict[str, Any]:
    """Import legacy JSON state blobs and suppression rules into SQLite once.

    Legacy state files (`analyzer_state` / `fritzbox_state`) are read strictly read-only.
    Legacy `config/known_*.json` rule files are renamed to `*.json.migrated` only after
    the SQLite transaction commits cleanly (when `rename_migrated_rules=True`).
    """
    summary: dict[str, Any] = {
        "migrated_blobs": [],
        "migrated_rules": {},
        "renamed_files": [],
    }
    now = utc_now_iso()

    blob_candidates: list[tuple[str, Path | None]] = [
        (
            "dhcp_leases",
            legacy_analyzer_state_dir / "dhcp_leases.json"
            if legacy_analyzer_state_dir is not None
            else None,
        ),
        (
            "scheduler_state",
            legacy_analyzer_state_dir / "scheduler_state.json"
            if legacy_analyzer_state_dir is not None
            else None,
        ),
        (
            "dedup_cache",
            legacy_analyzer_state_dir / "dedup_cache.json"
            if legacy_analyzer_state_dir is not None
            else None,
        ),
        (
            "fritzbox_collector_state",
            legacy_fritzbox_state_dir / "fritzbox_collector_state.json"
            if legacy_fritzbox_state_dir is not None
            else None,
        ),
    ]

    rule_candidates: list[tuple[str, Path | None]] = [
        ("flow", config_dir / "known_flows.json" if config_dir is not None else None),
        (
            "endpoint",
            config_dir / "known_endpoint_rules.json" if config_dir is not None else None,
        ),
        (
            "fritzbox",
            config_dir / "known_fritzbox_rules.json" if config_dir is not None else None,
        ),
    ]

    files_to_rename: list[Path] = []
    rules_bumped = False

    with db.transaction() as conn:
        for ns, path in blob_candidates:
            if path is None or not path.is_file():
                continue
            meta_key = f"migrated_blob_{ns}"
            done_row = conn.execute(
                "SELECT value FROM meta WHERE key = ?", (meta_key,)
            ).fetchone()
            existing_row = conn.execute(
                "SELECT 1 FROM runtime_state_blobs WHERE namespace = ?", (ns,)
            ).fetchone()
            if done_row is not None or existing_row is not None:
                continue

            parsed = _read_json_safe(path)
            if parsed is None:
                continue

            if ns == "dhcp_leases":
                leases_list: list[dict[str, Any]] = []
                if isinstance(parsed, dict):
                    if isinstance(parsed.get("leases"), list):
                        leases_list = [
                            item for item in parsed["leases"] if isinstance(item, dict)
                        ]
                    else:
                        leases_list = [
                            item for item in parsed.values() if isinstance(item, dict)
                        ]
                elif isinstance(parsed, list):
                    leases_list = [item for item in parsed if isinstance(item, dict)]
                normalized_blob: dict[str, Any] = {"version": 1, "leases": leases_list}
            elif isinstance(parsed, dict):
                normalized_blob = parsed
            else:
                continue

            conn.execute(
                """
                INSERT OR IGNORE INTO runtime_state_blobs (namespace, payload_json, updated_at)
                VALUES (?, ?, ?)
                """,
                (ns, json.dumps(normalized_blob, ensure_ascii=False), now),
            )
            conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)",
                (meta_key, now),
            )
            summary["migrated_blobs"].append(ns)

        for rtype, path in rule_candidates:
            if path is None or not path.is_file():
                continue
            meta_key = f"migrated_rules_{rtype}"
            done_row = conn.execute(
                "SELECT value FROM meta WHERE key = ?", (meta_key,)
            ).fetchone()
            existing_cnt_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM suppression_rules WHERE rule_type = ?",
                (rtype,),
            ).fetchone()
            existing_cnt = int(existing_cnt_row["cnt"]) if existing_cnt_row else 0
            if done_row is not None or existing_cnt > 0:
                continue

            parsed = _read_json_safe(path)
            if parsed is None:
                continue

            raw_list: list[Any] = []
            if isinstance(parsed, dict):
                if rtype == "flow":
                    raw_list = parsed.get("flows", parsed.get("rules", []))
                else:
                    raw_list = parsed.get("rules", [])
            elif isinstance(parsed, list):
                raw_list = parsed
            if not isinstance(raw_list, list):
                raw_list = []

            inserted = 0
            seen_ids: set[str] = set()
            prefix = {"flow": "flow", "endpoint": "ep", "fritzbox": "fb"}[rtype]
            for item in raw_list:
                if not isinstance(item, dict):
                    continue
                rule_dict = dict(item)
                rid = str(rule_dict.get("id") or "").strip()
                if not rid:
                    canon = json.dumps(rule_dict, sort_keys=True, ensure_ascii=False)
                    rid = f"{prefix}-{hashlib.sha256(canon.encode('utf-8')).hexdigest()[:8]}"
                    rule_dict["id"] = rid
                if rid in seen_ids:
                    continue
                seen_ids.add(rid)
                enabled = 1 if bool(rule_dict.get("enabled", True)) else 0
                conn.execute(
                    """
                    INSERT OR IGNORE INTO suppression_rules (
                        rule_type, rule_id, enabled, payload_json, updated_at
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        rtype,
                        rid,
                        enabled,
                        json.dumps(rule_dict, ensure_ascii=False),
                        now,
                    ),
                )
                inserted += 1

            conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)",
                (meta_key, now),
            )
            summary["migrated_rules"][rtype] = inserted
            if inserted > 0:
                rules_bumped = True
            files_to_rename.append(path)

        if rules_bumped:
            ver_row = conn.execute(
                "SELECT value FROM meta WHERE key = 'rules_version'"
            ).fetchone()
            next_ver = (int(ver_row["value"]) if ver_row else 1) + 1
            conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('rules_version', ?)",
                (str(next_ver),),
            )

    if rename_migrated_rules and files_to_rename:
        for src in files_to_rename:
            dst = src.with_name(f"{src.name}.migrated")
            if dst.exists():
                dst = src.with_name(f"{src.name}.migrated.{int(time.time())}")
            try:
                src.rename(dst)
                summary["renamed_files"].append(str(dst))
            except OSError as exc:
                logger.warning(
                    "Migrated %s to SQLite but could not rename to %s: %s",
                    src,
                    dst,
                    exc,
                )

    return summary
