"""Main entrypoint and periodic scheduler for the PfsenseMon AI Analyzer."""

from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sys
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from enum import Enum
from pathlib import Path
from types import FrameType
from typing import Any

from .ai_analyst import AnthropicSOCAnalyst
from .config import AppConfig
from .correlation_engine import EndpointCorrelationEngine
from .filter_engine import ZeroTokenFilterEngine
from .fritzbox_filter import FritzBoxFilterEngine
from .geoip import enrich_evaluation_with_geoip
from .known_endpoint_rules import KnownEndpointRule, build_endpoint_rule_suggestions
from .known_flows import KnownFlowRule, build_flow_suggestions, parse_compact_flow_rule
from .known_fritzbox_rules import KnownFritzBoxRule, build_fritzbox_rule_suggestions
from .log_redaction import configure_logging
from .loki_client import LokiClient
from .models import (
    ActiveMonitoringMode,
    FilterEvaluationResult,
    NormalizedFritzBoxEvent,
    NormalizedLogEvent,
)
from .notifier import NotificationChannel, NotificationDispatcher, TelegramNotifier
from .scheduler import SchedulerState, plan_analysis_windows

configure_logging()
logger = logging.getLogger("pfsensemon.main")

WINDOW_TIME_FORMAT = "%Y-%m-%d %H:%M:%S"


class CycleOutcome(Enum):
    """Result of analyzing a single time window."""

    COMPLETED = "completed"  # Includes Zero-Token skips and dry-runs
    LOKI_UNAVAILABLE = "loki_unavailable"  # Window was NOT analyzed; must be retried
    AI_FAILED = "ai_failed"  # Window was analyzed; raw fallback alert was attempted


class GracefulKiller:
    """Handles SIGINT/SIGTERM for clean container shutdown."""

    def __init__(self) -> None:
        self.stop_requested = False
        signal.signal(signal.SIGINT, self._handle)
        signal.signal(signal.SIGTERM, self._handle)

    def _handle(self, signum: int, _frame: FrameType | None) -> None:
        logger.info("Received signal %d, initiating graceful shutdown...", signum)
        self.stop_requested = True


def _build_report_suggested_rules(evaluation: FilterEvaluationResult) -> list[dict[str, Any]]:
    """Build deterministic, pre-validated suppression rule suggestions for Web UI 1-click suppress."""
    suggestions: list[dict[str, Any]] = []

    if evaluation.tier1_anomalies:
        for s in build_flow_suggestions(evaluation.tier1_anomalies, max_suggestions=5):
            rule = KnownFlowRule(
                src_ip=s.src_ip,
                src_host=s.src_host,
                src_mac=s.src_mac,
                src_ports=list(s.src_ports),
                dst_ip=s.dst_ip,
                dst_host=s.dst_host,
                dst_mac=s.dst_mac,
                ports=list(s.ports),
                proto=s.proto,
                sub_types=[s.sub_type] if s.sub_type else [],
                description=s.description,
            )
            suggestions.append(
                {
                    "rule_type": "flow",
                    "rule_id": rule.id,
                    "summary": s.to_compact_expr(),
                    "total_hits": s.total_hits,
                    "rule": rule.to_file_dict(),
                }
            )

    if evaluation.endpoint_anomalies:
        for s in build_endpoint_rule_suggestions(evaluation.endpoint_anomalies, max_suggestions=5):
            rule = KnownEndpointRule(
                host=s.host,
                category=s.category,
                sub_type=s.sub_type,
                process_name=s.process_name,
                binary_path=s.binary_path,
                persistence_path=s.persistence_path,
                user=s.user,
                description=s.description,
            )
            target = s.persistence_path or s.binary_path or s.process_name or "*"
            suggestions.append(
                {
                    "rule_type": "endpoint",
                    "rule_id": rule.id,
                    "summary": f"{s.host}: {s.category}/{s.sub_type} ({target})",
                    "total_hits": s.total_hits,
                    "rule": rule.to_file_dict(),
                }
            )

    if evaluation.fritzbox_anomalies:
        for s in build_fritzbox_rule_suggestions(evaluation.fritzbox_anomalies, max_suggestions=5):
            rule = KnownFritzBoxRule(
                category=s.category,
                sub_type=s.sub_type,
                mac=s.mac,
                hostname=s.hostname,
                dst_ip=s.dst_ip,
                ip=s.ip,
                port=s.port,
                proto=s.proto,
                mapping_description=s.mapping_description,
                description=s.description,
            )
            ident = s.hostname if s.hostname != "*" else (s.mac if s.mac != "*" else s.dst_ip)
            suggestions.append(
                {
                    "rule_type": "fritzbox",
                    "rule_id": rule.id,
                    "summary": f"{s.category}/{s.sub_type} ({ident})",
                    "total_hits": getattr(s, "total_hits", 1),
                    "rule": rule.to_file_dict(),
                }
            )

    return suggestions


def run_analysis_cycle(
    config: AppConfig,
    loki: LokiClient,
    filter_engine: ZeroTokenFilterEngine | FritzBoxFilterEngine,
    analyst: AnthropicSOCAnalyst,
    notifier: TelegramNotifier | NotificationDispatcher | NotificationChannel,
    lookback_minutes: int | None = None,
    dry_run: bool = False,
    active_mode: ActiveMonitoringMode | None = None,
    runtime_store: Any | None = None,
) -> bool:
    """Execute one complete log retrieval, Zero-Token filtering, AI analysis, and alerting cycle."""
    window_minutes = lookback_minutes or config.analysis_interval_minutes
    window_end = datetime.now(tz=UTC)
    window_start = window_end - timedelta(minutes=window_minutes)
    if active_mode is None:
        state = SchedulerState(config.scheduler_state_path, runtime_store=runtime_store)
        mode_res = state.resolve_active_mode(
            configured_mode=config.monitoring_mode,
            duration_hours=config.onboarding_duration_hours,
            now=window_end,
            dedup_state_path=config.state_file_path,
            persist=not dry_run,
        )
        if (
            mode_res.should_notify_graduation
            and not dry_run
            and notifier.send_onboarding_graduation_notice(config.onboarding_duration_hours)
        ):
            state.mark_graduation_notified()
        active_mode = mode_res.active_mode
    outcome = run_analysis_window(
        config=config,
        loki=loki,
        filter_engine=filter_engine,
        analyst=analyst,
        notifier=notifier,
        window_start=window_start,
        window_end=window_end,
        dry_run=dry_run,
        active_mode=active_mode,
        runtime_store=runtime_store,
    )
    return outcome is CycleOutcome.COMPLETED


def run_analysis_window(
    config: AppConfig,
    loki: LokiClient,
    filter_engine: ZeroTokenFilterEngine | FritzBoxFilterEngine,
    analyst: AnthropicSOCAnalyst,
    notifier: TelegramNotifier | NotificationDispatcher | NotificationChannel,
    window_start: datetime,
    window_end: datetime,
    dry_run: bool = False,
    active_mode: ActiveMonitoringMode | None = None,
    correlation_engine: EndpointCorrelationEngine | None = None,
    runtime_store: Any | None = None,
) -> CycleOutcome:
    """Analyze an explicit [window_start, window_end] time range."""
    window_minutes = round((window_end - window_start).total_seconds() / 60)

    logger.info(
        "Starting analysis cycle for window %s -> %s UTC (%d min, source=%s, mode=%s)",
        window_start.astimezone(UTC).strftime(WINDOW_TIME_FORMAT),
        window_end.astimezone(UTC).strftime(WINDOW_TIME_FORMAT),
        window_minutes,
        config.router_source,
        active_mode or config.monitoring_mode,
    )

    events: list[NormalizedLogEvent] = []
    fb_events: list[NormalizedFritzBoxEvent] = []
    try:
        if config.router_source == "fritzbox":
            fb_events = loki.fetch_fritzbox_events(start_time=window_start, end_time=window_end)
        else:
            events = loki.fetch_pfsense_events(start_time=window_start, end_time=window_end)
    except Exception as exc:  # noqa: BLE001
        logger.error("Failed to fetch events from Loki (%s): %s", config.loki_url, exc)
        return CycleOutcome.LOKI_UNAVAILABLE

    if config.router_source == "fritzbox":
        fb_engine = (
            filter_engine
            if isinstance(filter_engine, FritzBoxFilterEngine)
            else FritzBoxFilterEngine(
                config=config,
                dedup_cache=filter_engine.dedup,
                identity_store=filter_engine.identity_store,
                runtime_store=runtime_store,
            )
        )
        evaluation = fb_engine.evaluate(
            events=fb_events,
            window_start=window_start,
            window_end=window_end,
            active_mode=active_mode,
            record_dedup=not dry_run,
        )
    else:
        assert isinstance(filter_engine, ZeroTokenFilterEngine)
        evaluation = filter_engine.evaluate(
            events=events,
            window_start=window_start,
            window_end=window_end,
            active_mode=active_mode,
            record_dedup=not dry_run,
        )

    if config.enable_endpoint_audit and hasattr(loki, "fetch_endpoint_events"):
        try:
            endpoint_events = loki.fetch_endpoint_events(
                start_time=window_start,
                end_time=window_end,
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning("Failed to fetch endpoint audit events from Loki: %s", exc)
            endpoint_events = []

        if endpoint_events:
            correlator = correlation_engine or EndpointCorrelationEngine(
                config=config,
                dedup_cache=filter_engine.dedup,
                identity_store=filter_engine.identity_store,
                runtime_store=runtime_store,
            )
            correlator.correlate(
                evaluation=evaluation,
                endpoint_events=endpoint_events,
                record_dedup=not dry_run,
            )

    if not evaluation.should_invoke_ai:
        if evaluation.router_source == "fritzbox":
            logger.info(
                "Zero-Token Filter (source=fritzbox, mode=%s): No anomalies exceeded thresholds "
                "(info_or_baseline=%d, dedup_suppressed=%d, known_fritzbox_rules_suppressed=%d). "
                "Skipping LLM call (provider=%s, 0 tokens spent).",
                evaluation.active_mode,
                evaluation.fritzbox_snapshot.baseline_or_info_events if evaluation.fritzbox_snapshot else 0,
                evaluation.suppressed_by_dedup_count,
                evaluation.suppressed_fritzbox_rules_count,
                config.llm_provider,
            )
        else:
            logger.info(
                "Zero-Token Filter (mode=%s): No anomalies exceeded thresholds (raw_wan_blocks=%d, uncorrelated_wan_scanners=%d, dedup_suppressed=%d, known_flows_suppressed=%d). "
                "Skipping LLM call (provider=%s, 0 tokens spent).",
                evaluation.active_mode,
                evaluation.total_raw_wan_blocks,
                evaluation.uncorrelated_wan_scanners_count,
                evaluation.suppressed_by_dedup_count,
                evaluation.suppressed_by_known_flows_count,
                config.llm_provider,
            )
        return CycleOutcome.COMPLETED

    logger.info(
        "Anomalies detected! Trigger reasons: %s",
        "; ".join(evaluation.trigger_reasons),
    )

    if config.enable_geoip:
        enrich_evaluation_with_geoip(evaluation)

    if dry_run:
        logger.info(
            "[DRY-RUN] Would call LLM (%s/%s, source=%s) with %d Tier-1, %d Tier-2, %d Tier-3, %d FRITZ!Box, %d endpoint anomaly, %d correlated incident item(s).",
            config.llm_provider,
            config.llm_model,
            evaluation.router_source,
            len(evaluation.tier1_anomalies),
            len(evaluation.tier2_events),
            len(evaluation.tier3_offenders),
            len(evaluation.fritzbox_anomalies),
            len(evaluation.endpoint_anomalies),
            len(evaluation.correlated_incidents),
        )
        return CycleOutcome.COMPLETED

    try:
        report = analyst.analyze(evaluation)
        loki.push_ai_report(report, router_source=evaluation.router_source)
        if runtime_store is not None:
            try:
                report_id = uuid.uuid4().hex[:16]
                privacy_audit_id = ""
                audit_meta = getattr(analyst, "last_privacy_audit", None)
                if isinstance(audit_meta, dict) and hasattr(
                    runtime_store, "record_llm_privacy_audit"
                ):
                    privacy_audit_id = runtime_store.record_llm_privacy_audit(
                        source=str(audit_meta.get("source") or "analyzer"),
                        actor=str(audit_meta.get("actor") or "system"),
                        llm_provider=str(audit_meta.get("llm_provider") or config.llm_provider),
                        model_used=str(
                            report.model_used or audit_meta.get("model_used") or config.llm_model
                        ),
                        endpoint_host=str(audit_meta.get("endpoint_host") or ""),
                        is_cloud=bool(audit_meta.get("is_cloud", config.is_cloud_llm)),
                        privacy_status=str(audit_meta.get("privacy_status") or "local"),
                        entity_counts=audit_meta.get("entity_counts") or {},
                        payload_sha256=str(audit_meta.get("payload_sha256") or ""),
                        sanitized_payload=str(audit_meta.get("sanitized_payload") or ""),
                        reference_id=report_id,
                        retention_days=config.privacy_audit_retention_days,
                    )
                runtime_store.insert_ai_report(
                    report_id=report_id,
                    severity=report.severity,
                    title=report.title,
                    executive_summary=report.executive_summary,
                    key_findings=list(report.key_findings),
                    recommended_actions=list(report.recommended_actions),
                    suspicious_ips=list(report.suspicious_ips),
                    trigger_reasons=list(evaluation.trigger_reasons),
                    suggested_rules=_build_report_suggested_rules(evaluation),
                    router_source=evaluation.router_source,
                    llm_provider=config.llm_provider,
                    model_used=report.model_used or config.llm_model,
                    input_tokens=report.input_tokens,
                    output_tokens=report.output_tokens,
                    anonymized=report.anonymized,
                    privacy_audit_id=privacy_audit_id,
                    window_start=window_start.astimezone(UTC).isoformat(),
                    window_end=window_end.astimezone(UTC).isoformat(),
                )
            except Exception as store_exc:  # noqa: BLE001
                logger.warning("Failed to persist AI report to runtime store: %s", store_exc)
        notifier.send_ai_report(report, evaluation)
        return CycleOutcome.COMPLETED
    except Exception as exc:  # noqa: BLE001
        logger.error("AI analysis failed: %s. Attempting raw fallback alert...", exc)
        notifier.send_raw_fallback_alert(evaluation, str(exc))
        return CycleOutcome.AI_FAILED


def run_scheduled_windows(
    config: AppConfig,
    loki: LokiClient,
    filter_engine: ZeroTokenFilterEngine | FritzBoxFilterEngine,
    analyst: AnthropicSOCAnalyst,
    notifier: TelegramNotifier | NotificationDispatcher | NotificationChannel,
    state: SchedulerState,
    should_stop: Callable[[], bool] = lambda: False,
    dry_run: bool = False,
    now: datetime | None = None,
    runtime_store: Any | None = None,
) -> list[CycleOutcome]:
    """Analyze every window since the last persisted cursor, backfilling gaps after suspension.

    The cursor is advanced after each analyzed window (also when the LLM fails, since the raw
    fallback alert already covered it). A Loki outage stops the backfill so that the
    remaining windows are retried on the next cycle. Dry-runs never move the cursor.
    """
    now = now or datetime.now(tz=UTC)
    interval = timedelta(minutes=config.analysis_interval_minutes)
    max_catchup = timedelta(minutes=config.max_catchup_minutes)
    last_window_end = state.load_last_window_end()

    windows = plan_analysis_windows(now, last_window_end, interval, max_catchup)
    if last_window_end is not None and len(windows) > 1:
        logger.warning(
            "Detected analysis gap since %s UTC (host suspended or analyzer offline); "
            "backfilling %d window(s).",
            last_window_end.astimezone(UTC).strftime(WINDOW_TIME_FORMAT),
            len(windows),
        )
    if last_window_end is not None and windows[0][0] > last_window_end:
        logger.warning(
            "Gap exceeds MAX_CATCHUP_MINUTES=%d; events between %s and %s UTC will not be analyzed.",
            config.max_catchup_minutes,
            last_window_end.astimezone(UTC).strftime(WINDOW_TIME_FORMAT),
            windows[0][0].astimezone(UTC).strftime(WINDOW_TIME_FORMAT),
        )

    outcomes: list[CycleOutcome] = []
    for window_start, window_end in windows:
        if should_stop():
            break
        mode_res = state.resolve_active_mode(
            configured_mode=config.monitoring_mode,
            duration_hours=config.onboarding_duration_hours,
            now=window_end,
            dedup_state_path=config.state_file_path,
            persist=not dry_run,
        )
        if (
            mode_res.should_notify_graduation
            and not dry_run
            and notifier.send_onboarding_graduation_notice(config.onboarding_duration_hours)
        ):
            state.mark_graduation_notified()
        outcome = run_analysis_window(
            config=config,
            loki=loki,
            filter_engine=filter_engine,
            analyst=analyst,
            notifier=notifier,
            window_start=window_start,
            window_end=window_end,
            dry_run=dry_run,
            active_mode=mode_res.active_mode,
            runtime_store=runtime_store,
        )
        outcomes.append(outcome)
        if outcome is CycleOutcome.LOKI_UNAVAILABLE:
            logger.warning("Loki unavailable; remaining window(s) will be retried on the next cycle.")
            break
        if not dry_run:
            state.save_last_window_end(window_end)
    return outcomes


def main() -> int:
    parser = argparse.ArgumentParser(description="PfsenseMon AI Security Analyzer")
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run a single analysis cycle and exit immediately.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Query Loki and run the Zero-Token filter without calling the LLM or Telegram.",
    )
    parser.add_argument(
        "--lookback-minutes",
        type=int,
        default=None,
        help="Override the time window (in minutes) to inspect in Loki.",
    )
    parser.add_argument(
        "--reset-dedup",
        action="store_true",
        help="Clear the deduplication cache before running the cycle.",
    )
    parser.add_argument(
        "--list-flows",
        action="store_true",
        help="List all configured Known Flow suppression rules and exit.",
    )
    parser.add_argument(
        "--add-flow",
        type=str,
        default=None,
        metavar="SRC>DST:PORTS[/PROTO]",
        help="Add or merge a Known Flow rule into known_flows.json and exit (e.g. '172.16.0.10>192.168.1.50:443,8080').",
    )
    parser.add_argument(
        "--flow-desc",
        type=str,
        default="",
        help="Human-readable description when using --add-flow.",
    )
    parser.add_argument(
        "--remove-flow",
        type=str,
        default=None,
        metavar="FLOW_ID",
        help="Remove a Known Flow rule by ID from known_flows.json and exit.",
    )
    parser.add_argument(
        "--list-leases",
        action="store_true",
        help="List all active DHCP / Reverse-DNS device identities (IP <-> Hostname <-> MAC) and exit.",
    )
    parser.add_argument(
        "--list-endpoint-rules",
        action="store_true",
        help="List all configured Known Endpoint suppression rules and exit.",
    )
    parser.add_argument(
        "--list-fritzbox-rules",
        action="store_true",
        help="List all configured Known FRITZ!Box suppression rules and exit.",
    )
    parser.add_argument(
        "--router-source",
        choices=["pfsense", "fritzbox"],
        default=None,
        help="Override ROUTER_SOURCE ('pfsense' or 'fritzbox').",
    )
    parser.add_argument(
        "--mode",
        choices=["auto", "onboarding", "steady"],
        default=None,
        help="Override MONITORING_MODE ('auto', 'onboarding', or 'steady').",
    )
    args = parser.parse_args()

    runtime_api_url = os.getenv("RUNTIME_API_URL", "").strip()
    runtime_db_path = os.getenv("RUNTIME_DB_PATH", "").strip()
    runtime_store: Any | None = None
    loaded_version = 0
    is_cli_mode = bool(
        args.once
        or args.list_flows
        or args.list_fritzbox_rules
        or args.list_leases
        or args.list_endpoint_rules
        or args.add_flow
        or args.remove_flow
    )

    if runtime_api_url:
        from runtime_store import DEFAULT_INTERNAL_TOKEN_PATH, RuntimeStoreClient

        token_path = Path(
            os.getenv("INTERNAL_API_TOKEN_PATH", str(DEFAULT_INTERNAL_TOKEN_PATH))
        )
        runtime_store = RuntimeStoreClient(runtime_api_url, token_path=token_path)
    elif runtime_db_path and not is_cli_mode:
        from runtime_store import RuntimeStore

        runtime_store = RuntimeStore(Path(runtime_db_path))

    def _build_runtime_components(
        cfg: AppConfig,
    ) -> tuple[LokiClient, ZeroTokenFilterEngine | FritzBoxFilterEngine, AnthropicSOCAnalyst, NotificationDispatcher]:
        configure_logging(
            secrets=[
                cfg.telegram_bot_token,
                cfg.llm_api_key,
                cfg.anthropic_api_key,
                cfg.smtp_password,
            ]
        )
        lk = LokiClient(base_url=cfg.loki_url)
        fe: ZeroTokenFilterEngine | FritzBoxFilterEngine = (
            FritzBoxFilterEngine(config=cfg, runtime_store=runtime_store)
            if cfg.router_source == "fritzbox"
            else ZeroTokenFilterEngine(config=cfg, runtime_store=runtime_store)
        )
        an = AnthropicSOCAnalyst(config=cfg, runtime_store=runtime_store)
        nt = NotificationDispatcher.from_config(cfg)
        return lk, fe, an, nt

    raw_settings: dict[str, Any] = {}
    if runtime_store is not None:
        raw_settings = runtime_store.get_raw_settings()
        loaded_version = runtime_store.get_config_version()
        if args.once and not bool(raw_settings.get("setup_completed", False)):
            config = AppConfig.from_env()
        else:
            config = AppConfig.from_runtime_settings(raw_settings)
    else:
        config = AppConfig.from_env()
    if args.mode:
        object.__setattr__(config, "monitoring_mode", args.mode)
    if args.router_source:
        object.__setattr__(config, "router_source", args.router_source)
    configure_logging(
        secrets=[
            config.telegram_bot_token,
            config.llm_api_key,
            config.anthropic_api_key,
            config.smtp_password,
            os.getenv("FRITZBOX_PASSWORD", ""),
            os.getenv("FRITZBOX_INGEST_TOKEN", ""),
            os.getenv("ENDPOINT_INGEST_TOKEN", ""),
            os.getenv("INTERNAL_API_TOKEN", ""),
        ]
    )
    if args.reset_dedup:
        if runtime_store is not None:
            runtime_store.set_state_blob("dedup_cache", {})
            logger.info("Cleared deduplication cache in runtime store")
        elif config.state_file_path.exists():
            config.state_file_path.unlink(missing_ok=True)
            logger.info("Cleared deduplication cache at %s", config.state_file_path)
    loki, filter_engine, analyst, notifier = _build_runtime_components(config)

    if args.list_flows:
        rules = (
            [r.to_file_dict() for r in filter_engine.known_flows.list_rules()]
            if isinstance(filter_engine, ZeroTokenFilterEngine)
            else []
        )
        print(json.dumps(rules, indent=2, ensure_ascii=False))
        return 0

    if args.list_fritzbox_rules:
        fb_engine = (
            filter_engine
            if isinstance(filter_engine, FritzBoxFilterEngine)
            else FritzBoxFilterEngine(config=config, runtime_store=runtime_store)
        )
        fb_rules = [r.to_file_dict() for r in fb_engine.known_rules.list_rules()]
        print(json.dumps(fb_rules, indent=2, ensure_ascii=False))
        return 0

    if args.list_leases:
        leases = [lease.model_dump() for lease in filter_engine.identity_store.list_leases()]
        print(json.dumps(leases, indent=2, ensure_ascii=False))
        return 0

    if args.list_endpoint_rules:
        ep_correlator = EndpointCorrelationEngine(
            config=config,
            dedup_cache=filter_engine.dedup,
            identity_store=filter_engine.identity_store,
            runtime_store=runtime_store,
        )
        ep_rules = [r.to_file_dict() for r in ep_correlator.known_rules.list_rules()]
        print(json.dumps(ep_rules, indent=2, ensure_ascii=False))
        return 0

    if args.add_flow:
        if not isinstance(filter_engine, ZeroTokenFilterEngine):
            logger.error("--add-flow is only supported when ROUTER_SOURCE=pfsense")
            return 1
        try:
            rule = parse_compact_flow_rule(args.add_flow, description=args.flow_desc)
            saved = filter_engine.known_flows.add_rule(rule)
            print(json.dumps(saved.to_file_dict(), indent=2, ensure_ascii=False))
            return 0
        except ValueError as exc:
            logger.error("Failed to add flow rule: %s", exc)
            return 1

    if args.remove_flow:
        if not isinstance(filter_engine, ZeroTokenFilterEngine):
            logger.error("--remove-flow is only supported when ROUTER_SOURCE=pfsense")
            return 1
        removed = filter_engine.known_flows.remove_rule(args.remove_flow)
        if removed:
            logger.info("Removed known flow rule '%s'", args.remove_flow)
            return 0
        logger.error("Known flow rule '%s' not found", args.remove_flow)
        return 1

    if args.once:
        success = run_analysis_cycle(
            config=config,
            loki=loki,
            filter_engine=filter_engine,
            analyst=analyst,
            notifier=notifier,
            lookback_minutes=args.lookback_minutes,
            dry_run=args.dry_run,
            runtime_store=runtime_store,
        )
        return 0 if success else 1

    killer = GracefulKiller()
    interval_sec = config.analysis_interval_minutes * 60
    scheduler_state = SchedulerState(config.scheduler_state_path, runtime_store=runtime_store)
    logger.info(
        "PfsenseMon Analyzer daemon started (source=%s, interval=%dm, max_catchup=%dm, mode=%s, onboarding_hours=%dh, provider=%s, model=%s, effort=%s, api_base=%s, geoip=%s, loki=%s)",
        config.router_source,
        config.analysis_interval_minutes,
        config.max_catchup_minutes,
        config.monitoring_mode,
        config.onboarding_duration_hours,
        config.llm_provider,
        config.llm_model,
        config.llm_reasoning_effort or "default",
        config.llm_base_url,
        config.enable_geoip,
        config.loki_url,
    )

    # Wait briefly for Loki readiness on startup
    for _ in range(10):
        if loki.is_ready() or killer.stop_requested:
            break
        logger.info("Waiting for Loki at %s to become ready...", config.loki_url)
        time.sleep(3)

    def _reload_if_needed(force: bool = False) -> bool:
        nonlocal config, loki, filter_engine, analyst, notifier, loaded_version
        if runtime_store is None:
            return False
        try:
            current_ver = runtime_store.get_config_version()
            if not force and current_ver == loaded_version:
                return False
            raw = runtime_store.get_raw_settings()
        except Exception as exc:  # noqa: BLE001
            logger.warning("Runtime store temporarily unavailable during config check: %s", exc)
            return False
        loaded_version = current_ver
        config = AppConfig.from_runtime_settings(raw)
        if args.mode:
            object.__setattr__(config, "monitoring_mode", args.mode)
        if args.router_source:
            object.__setattr__(config, "router_source", args.router_source)
        loki, filter_engine, analyst, notifier = _build_runtime_components(config)
        logger.info(
            "Hot-reloaded analyzer configuration (version=%d, source=%s, provider=%s, model=%s)",
            loaded_version,
            config.router_source,
            config.llm_provider,
            config.llm_model,
        )
        return True

    def _report_heartbeat(status: str, detail: str) -> None:
        if runtime_store is None:
            return
        try:
            runtime_store.upsert_service_status(
                service="analyzer",
                status=status,
                applied_config_version=loaded_version,
                detail=detail,
            )
        except Exception as hb_exc:  # noqa: BLE001
            logger.debug("Heartbeat update skipped: %s", hb_exc)

    while not killer.stop_requested:
        if runtime_store is not None:
            _reload_if_needed()
            try:
                raw_now = runtime_store.get_raw_settings()
            except Exception as exc:  # noqa: BLE001
                logger.warning("Runtime store temporarily unavailable (%s); retrying shortly.", exc)
                for _ in range(3):
                    if killer.stop_requested:
                        break
                    time.sleep(1)
                continue
            if not bool(raw_now.get("setup_completed", False)):
                _report_heartbeat("waiting_setup", "Waiting for initial setup wizard completion")
                for _ in range(3):
                    if killer.stop_requested:
                        break
                    time.sleep(1)
                continue

        interval_sec = config.analysis_interval_minutes * 60
        next_run_at = time.time() + interval_sec
        _report_heartbeat(
            "running",
            f"source={config.router_source}, mode={config.monitoring_mode}, provider={config.llm_provider}/{config.llm_model}",
        )
        if args.lookback_minutes:
            # Explicit look-back override keeps the legacy fixed-window behaviour
            run_analysis_cycle(
                config=config,
                loki=loki,
                filter_engine=filter_engine,
                analyst=analyst,
                notifier=notifier,
                lookback_minutes=args.lookback_minutes,
                dry_run=args.dry_run,
                runtime_store=runtime_store,
            )
        else:
            run_scheduled_windows(
                config=config,
                loki=loki,
                filter_engine=filter_engine,
                analyst=analyst,
                notifier=notifier,
                state=scheduler_state,
                should_stop=lambda: killer.stop_requested,
                dry_run=args.dry_run,
                runtime_store=runtime_store,
            )
        _report_heartbeat(
            "running",
            f"source={config.router_source}, mode={config.monitoring_mode}, provider={config.llm_provider}/{config.llm_model}",
        )

        # Sleep in 1-second increments while watching for hot-reload and manual UI triggers
        last_poll_at = time.time()
        while not killer.stop_requested and time.time() < next_run_at:
            if runtime_store is not None and (time.time() - last_poll_at) >= 2.0:
                last_poll_at = time.time()
                if _reload_if_needed():
                    break
                try:
                    raw_check = runtime_store.get_raw_settings()
                    if not bool(raw_check.get("setup_completed", False)):
                        break
                    trigger = runtime_store.claim_pending_trigger()
                except Exception as poll_exc:  # noqa: BLE001
                    logger.debug("Runtime store poll skipped: %s", poll_exc)
                    time.sleep(1)
                    continue
                if trigger is not None:
                    logger.info("Processing manual Web UI analysis trigger '%s'", trigger["id"])
                    try:
                        ok = run_analysis_cycle(
                            config=config,
                            loki=loki,
                            filter_engine=filter_engine,
                            analyst=analyst,
                            notifier=notifier,
                            lookback_minutes=config.analysis_interval_minutes,
                            dry_run=args.dry_run,
                            runtime_store=runtime_store,
                        )
                        runtime_store.complete_manual_trigger(
                            trigger["id"],
                            status="completed" if ok else "failed",
                            detail=(
                                f"Completed ({config.analysis_interval_minutes}m window)"
                                if ok
                                else "Loki unavailable or AI analysis failed"
                            ),
                        )
                    except Exception as trig_exc:  # noqa: BLE001
                        logger.error("Manual trigger failed: %s", trig_exc)
                        runtime_store.complete_manual_trigger(
                            trigger["id"],
                            status="failed",
                            detail=str(trig_exc)[:240],
                        )
                    _report_heartbeat(
                        "running",
                        f"source={config.router_source}, mode={config.monitoring_mode}, provider={config.llm_provider}/{config.llm_model}",
                    )
                    next_run_at = time.time() + config.analysis_interval_minutes * 60
                else:
                    _report_heartbeat(
                        "running",
                        f"source={config.router_source}, mode={config.monitoring_mode}, provider={config.llm_provider}/{config.llm_model}",
                    )
            time.sleep(1)

    logger.info("PfsenseMon Analyzer stopped cleanly.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
