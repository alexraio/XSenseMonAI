"""Telegram Bot notification client with raw fallback support."""

from __future__ import annotations

import html
import logging
import re
from collections.abc import Sequence
from typing import Protocol

import httpx

from .config import AppConfig
from .email_notifier import EmailNotifier
from .known_endpoint_rules import build_endpoint_rule_suggestions
from .known_flows import build_flow_suggestions
from .known_fritzbox_rules import build_fritzbox_rule_suggestions
from .log_redaction import mask_identifier
from .models import AISecurityReport, FilterEvaluationResult

logger = logging.getLogger(__name__)

SEVERITY_EMOJI = {
    "INFO": "ℹ️",
    "WARNING": "⚠️",
    "CRITICAL": "🚨",
}


def format_duration_compact(seconds: int | None) -> str:
    """Format an integer duration in seconds into a compact human string (e.g. `18m 40s`)."""
    if seconds is None or seconds < 0:
        return "0s"
    total = int(seconds)
    hours, rem = divmod(total, 3600)
    minutes, secs = divmod(rem, 60)
    if hours > 0:
        return f"{hours}h {minutes}m"
    if minutes > 0:
        return f"{minutes}m {secs}s"
    return f"{secs}s"


def _strip_html_tags(text: str) -> str:
    """Remove HTML tags for plain-text fallback delivery."""
    return re.sub(r"<[^>]+>", "", text)


def _split_into_chunks(text: str, max_len: int = 3900) -> list[str]:
    """Split a long message into chunks along paragraph or line breaks without severing tags."""
    if len(text) <= max_len:
        return [text]

    chunks: list[str] = []
    current_lines: list[str] = []
    current_len = 0

    for line in text.splitlines(keepends=True):
        if current_len + len(line) > max_len and current_lines:
            chunks.append("".join(current_lines).strip())
            current_lines = [line]
            current_len = len(line)
        else:
            current_lines.append(line)
            current_len += len(line)

    if current_lines:
        chunks.append("".join(current_lines).strip())

    return [c for c in chunks if c]


class TelegramNotifier:
    """Sends formatted security alerts to a Telegram chat via the Bot HTTP API."""

    def __init__(self, config: AppConfig, timeout_seconds: float = 15.0) -> None:
        self.config = config
        self.timeout = timeout_seconds
        self._resolved_chat_id: str | None = None

    @property
    def is_configured(self) -> bool:
        return (
            self.config.telegram_enabled
            and bool(self.config.telegram_bot_token and self.config.telegram_chat_id)
        )

    def _resolve_chat_id(self, client: httpx.Client) -> str:
        """Return a valid numeric chat_id, auto-discovering via getUpdates if a bot username was provided."""
        if self._resolved_chat_id:
            return self._resolved_chat_id

        configured = self.config.telegram_chat_id.strip()
        # If already a numeric ID (positive user ID or negative group/channel ID), use it directly
        if configured.lstrip("-").isdigit():
            self._resolved_chat_id = configured
            return configured

        logger.info(
            "TELEGRAM_CHAT_ID '%s' is not numeric; querying getUpdates to auto-discover user chat_id...",
            configured,
        )
        updates_url = f"https://api.telegram.org/bot{self.config.telegram_bot_token}/getUpdates"
        try:
            resp = client.get(updates_url)
            resp.raise_for_status()
            data = resp.json()
            for item in reversed(data.get("result", [])):
                msg = item.get("message") or item.get("my_chat_member") or item.get("channel_post") or {}
                chat = msg.get("chat", {})
                chat_id = chat.get("id")
                if chat_id is not None:
                    self._resolved_chat_id = str(chat_id)
                    logger.info(
                        "Auto-discovered numeric Telegram chat_id=%s (please update TELEGRAM_CHAT_ID in .env)",
                        self._resolved_chat_id,
                    )
                    return self._resolved_chat_id
        except httpx.HTTPError as exc:
            logger.warning("Failed to call Telegram getUpdates for chat_id discovery: %s", exc)

        logger.warning(
            "Could not auto-discover numeric chat_id from getUpdates. "
            "Open Telegram, search for @%s, press 'Start' (/start), and run again.",
            configured.lstrip("@"),
        )
        return configured

    @staticmethod
    def _format_identity_parts(host: str, mac: str, vendor: str) -> str:
        """Build a compact `host | mac · vendor` identity label."""
        mac_part = f"{mac} · {vendor}" if (mac and vendor) else mac
        if host and mac_part:
            return f"{host} | {mac_part}"
        return host or mac_part

    @classmethod
    def _lookup_device_identity_label(cls, ip: str, evaluation: FilterEvaluationResult) -> str:
        """Return a compact `hostname | mac · vendor` label for an internal IP if present."""
        for t1 in evaluation.tier1_anomalies:
            if t1.src_ip == ip and (t1.src_host or t1.src_mac):
                return cls._format_identity_parts(t1.src_host, t1.src_mac, t1.src_mac_vendor)
            if t1.dst_ip == ip and (t1.dst_host or t1.dst_mac):
                return cls._format_identity_parts(t1.dst_host, t1.dst_mac, t1.dst_mac_vendor)
        for t2 in evaluation.tier2_events:
            if t2.src_ip == ip and (t2.src_host or t2.src_mac):
                return cls._format_identity_parts(t2.src_host, t2.src_mac, t2.src_mac_vendor)
        for fb in evaluation.fritzbox_anomalies:
            if (fb.src_ip == ip or fb.dst_ip == ip) and (fb.src_host or fb.src_mac):
                return cls._format_identity_parts(fb.src_host, fb.src_mac, fb.src_mac_vendor)
        return ""

    @classmethod
    def _format_ip_html(cls, ip: str, evaluation: FilterEvaluationResult) -> str:
        """Format an IP in HTML <code> tags, appending device identity or GeoIP/ASN label when available."""
        escaped_ip = f"<code>{html.escape(ip)}</code>"
        identity_label = cls._lookup_device_identity_label(ip, evaluation)
        if identity_label:
            return f"{escaped_ip} ({html.escape(identity_label)})"
        geo = evaluation.ip_geoip_map.get(ip)
        if geo is not None:
            label = geo.short_label()
            if label and label != "LAN":
                return f"{escaped_ip} ({html.escape(label)})"
        return escaped_ip

    @classmethod
    def _format_tier1_flow_details_html(cls, evaluation: FilterEvaluationResult) -> list[str]:
        """Render concise technical context (interface, rule tracker, flags, hints) for Tier 1 flows."""
        if not evaluation.tier1_anomalies:
            return []

        lines: list[str] = ["\n<b>📡 Flow Details:</b>"]
        for t1 in evaluation.tier1_anomalies[:5]:
            src_port_suffix = (
                f":{','.join(t1.src_ports[:2])}" if t1.src_ports else ""
            )
            src_id = cls._format_identity_parts(t1.src_host, t1.src_mac, t1.src_mac_vendor)
            src_id_str = f" ({html.escape(src_id)})" if src_id else ""

            dst_geo = t1.dst_geoip or evaluation.ip_geoip_map.get(t1.dst_ip)
            dst_id = cls._format_identity_parts(t1.dst_host, t1.dst_mac, t1.dst_mac_vendor)
            if t1.dst_is_firewall_gateway:
                dst_suffix = " [pfSense Gateway]"
            elif dst_id:
                dst_suffix = f" ({html.escape(dst_id)})"
            elif dst_geo and dst_geo.short_label() not in {"", "LAN"}:
                dst_suffix = f" ({html.escape(dst_geo.short_label())})"
            else:
                dst_suffix = ""

            meta_parts: list[str] = []
            iface_display = (
                t1.interface_labels[0]
                if t1.interface_labels
                else (t1.interfaces[0] if t1.interfaces else "")
            )
            if iface_display:
                meta_parts.append(iface_display)
            if t1.directions:
                meta_parts.append("/".join(t1.directions))
            if t1.sample_tcp_flags:
                meta_parts.append(f"flags={t1.sample_tcp_flags}")
            if t1.rule_trackers:
                meta_parts.append(f"rule={t1.rule_trackers[0]}")
            meta_parts.append(f"{t1.total_hits} hits")

            warnings_parts: list[str] = []
            if t1.source_outside_interface_subnet:
                warnings_parts.append("⚠️ Source IP outside interface subnet")
            warning_str = f" — {' | '.join(warnings_parts)}" if warnings_parts else ""

            lines.append(
                f"• <code>{html.escape(t1.src_ip + src_port_suffix)}</code>{src_id_str} "
                f"→ <code>{html.escape(t1.dst_ip)}:{html.escape(t1.dst_port)}/{html.escape(t1.proto)}</code>{dst_suffix}\n"
                f"  <i>{html.escape(' | '.join(meta_parts))}{html.escape(warning_str)}</i>"
            )
            if t1.process_attribution is not None:
                proc = t1.process_attribution
                proc_label = proc.binary_path or proc.process_name or "unknown"
                proc_meta = f"pid={proc.pid}"
                if proc.user:
                    proc_meta += f", user={proc.user}"
                lines.append(
                    f"  ⚙️ <code>{html.escape(proc_label)}</code> <i>({html.escape(proc_meta)})</i>"
                )
        return lines

    @staticmethod
    def _format_endpoint_anomalies_html(evaluation: FilterEvaluationResult) -> list[str]:
        """Build structured HTML lines for correlated incidents and endpoint anomalies."""
        lines: list[str] = []
        if evaluation.correlated_incidents:
            lines.append("\n<b>🔗 Cross-Layer Correlations (Firewall ↔ Endpoint):</b>")
            for bundle in evaluation.correlated_incidents[:5]:
                lines.append(
                    f"• <b>{html.escape(bundle.host)}</b> ({html.escape(bundle.host_os)}): "
                    f"{html.escape(bundle.summary)}"
                )

        if evaluation.endpoint_anomalies:
            lines.append("\n<b>🖥️ Endpoint Audit Findings:</b>")
            for ep in evaluation.endpoint_anomalies[:8]:
                target = (
                    ep.persistence_path
                    or ep.binary_path
                    or ep.process_name
                    or ep.src_ip
                    or ep.dst_port
                    or ep.sub_type
                )
                meta_parts = [ep.host_os, ep.category, ep.sub_type, f"{ep.total_hits} hits"]
                if ep.user:
                    meta_parts.append(f"user={ep.user}")
                if ep.pid:
                    meta_parts.append(f"pid={ep.pid}")
                lines.append(
                    f"• <b>{html.escape(ep.host)}</b> — <code>{html.escape(target)}</code> [{html.escape(ep.action)}]\n"
                    f"  <i>{html.escape(' | '.join(meta_parts))}</i>"
                )
        return lines

    @staticmethod
    def _format_known_endpoint_rule_suggestions_html(
        evaluation: FilterEvaluationResult,
    ) -> list[str]:
        """Build copy-pasteable `known_endpoint_rules.json` snippets for endpoint anomalies."""
        if not evaluation.endpoint_anomalies:
            return []
        suggestions = build_endpoint_rule_suggestions(
            evaluation.endpoint_anomalies, max_suggestions=3
        )
        if not suggestions:
            return []
        out: list[str] = [
            "\n💡 <b>Known Endpoint Suppression (if benign):</b>",
            "<i>Add to <code>config/known_endpoint_rules.json</code>:</i>",
        ]
        for suggestion in suggestions:
            out.append(f"<code>{html.escape(suggestion.to_json_snippet())}</code>")
        return out

    @staticmethod
    def _format_known_flow_suggestions_html(evaluation: FilterEvaluationResult) -> list[str]:
        """Build copy-pasteable `known_flows.json` snippets for Tier 1 flows."""
        if not evaluation.tier1_anomalies:
            return []
        suggestions = build_flow_suggestions(evaluation.tier1_anomalies, max_suggestions=3)
        if not suggestions:
            return []
        out: list[str] = [
            "\n💡 <b>Known Flow Suppression (if benign):</b>",
            "<i>Add to <code>config/known_flows.json</code>:</i>",
        ]
        for suggestion in suggestions:
            snippet = suggestion.to_json_snippet()
            out.append(f"<code>{html.escape(snippet)}</code>")
        return out

    @classmethod
    def _format_fritzbox_anomalies_html(cls, evaluation: FilterEvaluationResult) -> list[str]:
        """Build structured HTML lines for FRITZ!Box TR-064 anomalies."""
        if not evaluation.fritzbox_anomalies:
            return []

        lines: list[str] = ["\n<b>📡 FRITZ!Box Telemetry Findings:</b>"]
        for fb in evaluation.fritzbox_anomalies[:8]:
            identity = cls._format_identity_parts(fb.src_host, fb.src_mac, fb.src_mac_vendor)
            target_ip = fb.dst_ip or fb.src_ip or fb.public_ip
            ip_str = f"<code>{html.escape(target_ip)}</code>" if target_ip else ""
            id_str = f" ({html.escape(identity)})" if identity else ""

            meta_parts = [fb.category, fb.sub_type, fb.action, f"{fb.total_hits} hits"]
            if fb.port:
                port_part = f"port={fb.port}"
                if fb.proto:
                    port_part += f"/{fb.proto}"
                if fb.internal_port and fb.internal_port != fb.port:
                    port_part += f"->{fb.internal_port}"
                meta_parts.append(port_part)
            if fb.mapping_description:
                meta_parts.append(fb.mapping_description)
            if fb.user:
                meta_parts.append(f"user={fb.user}")
            if fb.upload_mbps > 0:
                meta_parts.append(f"up={fb.upload_mbps:.1f} Mbps")
            if fb.is_guest:
                meta_parts.append("Guest Wi-Fi")
            if fb.src_geoip and fb.src_geoip.short_label() not in {"", "LAN"}:
                meta_parts.append(fb.src_geoip.short_label())

            header = f"• <b>{html.escape(fb.sub_type)}</b>"
            if ip_str:
                header += f" — {ip_str}"
            if id_str:
                header += id_str
            lines.append(f"{header}\n  <i>{html.escape(' | '.join(meta_parts))}</i>")
        return lines

    @staticmethod
    def _format_known_fritzbox_rule_suggestions_html(
        evaluation: FilterEvaluationResult,
    ) -> list[str]:
        """Build copy-pasteable `known_fritzbox_rules.json` snippets for FRITZ!Box alerts."""
        if not evaluation.fritzbox_anomalies:
            return []
        suggestions = build_fritzbox_rule_suggestions(
            evaluation.fritzbox_anomalies, max_suggestions=3
        )
        if not suggestions:
            return []
        out: list[str] = [
            "\n💡 <b>Known FRITZ!Box Suppression (if benign):</b>",
            "<i>Add to <code>config/known_fritzbox_rules.json</code>:</i>",
        ]
        for suggestion in suggestions:
            out.append(f"<code>{html.escape(suggestion.to_json_snippet())}</code>")
        return out

    def send_ai_report(
        self,
        report: AISecurityReport,
        evaluation: FilterEvaluationResult,
    ) -> bool:
        """Format and deliver an AI-generated security report via Telegram."""
        if not self.config.telegram_enabled:
            logger.info("Telegram notifications disabled (Web UI-only mode); report stored in Loki/SQLite.")
            return False
        if not self.is_configured:
            logger.warning("Telegram credentials not configured; skipping notification.")
            return False

        brand = "FritzBoxMon" if evaluation.router_source == "fritzbox" else "PfsenseMon"
        emoji = SEVERITY_EMOJI.get(report.severity, "🛡️")
        lines: list[str] = [
            f"{emoji} <b>[{brand} - {html.escape(report.severity)}] {html.escape(report.title)}</b>",
            f"🕒 <i>{evaluation.window_start.strftime('%H:%M')} - {evaluation.window_end.strftime('%H:%M UTC')}</i>",
            "",
            f"<b>Summary:</b>\n{html.escape(report.executive_summary)}",
        ]

        if report.key_findings:
            lines.append("\n<b>🔍 Key Findings:</b>")
            for item in report.key_findings[:6]:
                clean_item = html.escape(item[:320]) + ("..." if len(item) > 320 else "")
                lines.append(f"• {clean_item}")

        if report.recommended_actions:
            lines.append("\n<b>🛠️ Recommended Actions:</b>")
            for action in report.recommended_actions[:5]:
                clean_action = html.escape(action[:280]) + ("..." if len(action) > 280 else "")
                lines.append(f"• {clean_action}")

        if report.suspicious_ips:
            top_ips = report.suspicious_ips[:10]
            ips_str = ", ".join(self._format_ip_html(ip, evaluation) for ip in top_ips)
            remaining = len(report.suspicious_ips) - len(top_ips)
            if remaining > 0:
                ips_str += f" <i>(+{remaining} more)</i>"
            lines.append(f"\n<b>📌 Involved IPs:</b> {ips_str}")

        lines.extend(self._format_tier1_flow_details_html(evaluation))
        lines.extend(self._format_fritzbox_anomalies_html(evaluation))
        lines.extend(self._format_endpoint_anomalies_html(evaluation))
        lines.extend(self._format_known_flow_suggestions_html(evaluation))
        lines.extend(self._format_known_fritzbox_rule_suggestions_html(evaluation))
        lines.extend(self._format_known_endpoint_rule_suggestions_html(evaluation))

        lines.append(
            f"\n<i>🤖 Model: {html.escape(report.model_used)} "
            f"({report.input_tokens} in / {report.output_tokens} out tokens)</i>"
        )

        return self._send_html_message("\n".join(lines))

    def send_raw_fallback_alert(
        self,
        evaluation: FilterEvaluationResult,
        error_reason: str,
    ) -> bool:
        """Send an emergency raw statistical alert when the AI API is unreachable."""
        if not self.is_configured or not self.config.telegram_enable_raw_fallback:
            return False

        brand = "FritzBoxMon" if evaluation.router_source == "fritzbox" else "PfsenseMon"
        lines: list[str] = [
            f"⚠️ <b>[{brand} - RAW FALLBACK ALERT]</b>",
            "<i>Anthropic/LLM API was unreachable, delivering raw anomaly summary:</i>",
            f"<code>{html.escape(error_reason[:160])}</code>",
            "",
            "<b>Trigger Reasons:</b>",
        ]
        for reason in evaluation.trigger_reasons:
            lines.append(f"• {html.escape(reason)}")

        if evaluation.tier1_anomalies:
            lines.append("\n<b>🔴 Tier 1 (Suspicious Outbound/Internal):</b>")
            for t1 in evaluation.tier1_anomalies[:8]:
                dst_geo = t1.dst_geoip or evaluation.ip_geoip_map.get(t1.dst_ip)
                dst_label = (
                    f" ({html.escape(dst_geo.short_label())})"
                    if (dst_geo and dst_geo.short_label() not in {"", "LAN"})
                    else ""
                )
                src_port_suffix = (
                    f":{html.escape(','.join(t1.src_ports[:3]))}" if t1.src_ports else ""
                )
                src_id = self._format_identity_parts(t1.src_host, t1.src_mac, t1.src_mac_vendor)
                src_id_str = f" ({html.escape(src_id)})" if src_id else ""
                iface_label = (
                    t1.interface_labels[0]
                    if t1.interface_labels
                    else (t1.interfaces[0] if t1.interfaces else "")
                )
                extra_tags: list[str] = []
                if iface_label:
                    extra_tags.append(iface_label)
                if t1.rule_trackers:
                    extra_tags.append(f"rule={t1.rule_trackers[0]}")
                if t1.source_outside_interface_subnet:
                    extra_tags.append("Source IP outside interface subnet")
                if t1.dst_is_firewall_gateway:
                    extra_tags.append("Target=pfSense Gateway")
                extra_suffix = f" | {html.escape(' | '.join(extra_tags))}" if extra_tags else ""
                lines.append(
                    f"• <code>{html.escape(t1.src_ip)}{src_port_suffix}</code>{src_id_str} → <code>{html.escape(t1.dst_ip)}:{html.escape(t1.dst_port)}/{html.escape(t1.proto)}</code>{dst_label} "
                    f"[{html.escape(t1.action)}] ({t1.total_hits} hits){extra_suffix}"
                )

        if evaluation.tier2_events:
            lines.append("\n<b>🟠 Tier 2 (Auth / Allowed WAN):</b>")
            for t2 in evaluation.tier2_events[:5]:
                lines.append(
                    f"• {self._format_ip_html(t2.src_ip, evaluation)} [{html.escape(t2.sub_type)}] ({t2.total_hits} hits)"
                )

        if evaluation.tier3_offenders:
            lines.append("\n<b>🟡 Tier 3 (Top WAN Offenders):</b>")
            for t3 in evaluation.tier3_offenders[:8]:
                lines.append(
                    f"• {self._format_ip_html(t3.src_ip, evaluation)}: {t3.total_blocked_hits} blocked hits across {t3.distinct_ports_count} port(s)"
                )
        elif evaluation.active_mode == "steady" and evaluation.total_raw_wan_blocks > 0:
            lines.append(
                f"\n<i>🛡️ WAN Background: {evaluation.total_raw_wan_blocks} blocked packets "
                f"({evaluation.uncorrelated_wan_scanners_count} uncorrelated scanner IPs suppressed in steady mode)</i>"
            )

        lines.extend(self._format_fritzbox_anomalies_html(evaluation))
        lines.extend(self._format_endpoint_anomalies_html(evaluation))
        lines.extend(self._format_known_flow_suggestions_html(evaluation))
        lines.extend(self._format_known_fritzbox_rule_suggestions_html(evaluation))
        lines.extend(self._format_known_endpoint_rule_suggestions_html(evaluation))

        return self._send_html_message("\n".join(lines))

    def send_onboarding_graduation_notice(self, duration_hours: int) -> bool:
        """Send a one-time Telegram notification when the onboarding window completes."""
        if not self.config.telegram_enabled:
            logger.info("Telegram notifications disabled (Web UI-only mode); skipping graduation notice.")
            return False
        if not self.is_configured:
            logger.warning("Telegram credentials not configured; skipping graduation notice.")
            return False

        if self.config.router_source == "fritzbox":
            lines = [
                "🎓 <b>[FritzBoxMon - Onboarding Completato]</b>",
                f"<i>La fase iniziale di osservazione ({duration_hours}h) è terminata. "
                "Da questo momento FritzBoxMon passa automaticamente in modalità <b>A Regime (Steady-State)</b>:</i>",
                "",
                "• 🔴 <b>Auth/VPN, Nuovi Dispositivi, Esposizione Porte/UPnP e Picchi Upload</b> continueranno a inviare avvisi immediati.",
                "• 🟡 <b>Cambi IP WAN di routine e singoli riallineamenti DSL</b> non genereranno più avvisi autonomi (restando salvati in Loki per Grafana/Hermes).",
                "",
                "<i>💡 Per riattivare in qualsiasi momento i report completi di onboarding, imposta <code>MONITORING_MODE=onboarding</code> in <code>.env</code>.</i>",
            ]
            return self._send_html_message("\n".join(lines))

        lines = [
            "🎓 <b>[PfsenseMon - Onboarding Completato]</b>",
            f"<i>La fase iniziale di osservazione ({duration_hours}h) è terminata. "
            "Da questo momento PfsenseMon passa automaticamente in modalità <b>A Regime (Steady-State)</b>:</i>",
            "",
            "• 🔴 <b>Tier 1 (LAN / Outbound sospetto)</b> e 🟠 <b>Tier 2 (Auth / WAN Pass)</b> continueranno a inviare avvisi immediati.",
            "• 🟡 <b>Tier 3 (Scan WAN bloccati)</b> non genererà più avvisi orari autonomi (restando salvato in Loki per Grafana/Hermes e come contesto di correlazione).",
            "",
            "<i>💡 Per riattivare in qualsiasi momento i report completi sugli scan WAN, imposta <code>MONITORING_MODE=onboarding</code> in <code>.env</code>.</i>",
        ]
        return self._send_html_message("\n".join(lines))

    def send_watchdog_alert(
        self,
        *,
        event_type: str,
        severity: str,
        title: str,
        detail: str,
        target: str,
        downtime_seconds: int | None = None,
    ) -> bool:
        """Send a Zero-Token Watchdog Dead Man's Switch alert or recovery notice."""
        if not self.is_configured:
            return False

        kind = event_type.strip().lower()
        clean_sev = (severity or "WARNING").strip().upper()
        if kind == "recovered":
            header = f"✅ <b>[XSenseMon Watchdog - RECOVERED]</b> {html.escape(title)}"
        elif kind == "reminder":
            icon = SEVERITY_EMOJI.get(clean_sev, "⚠️")
            header = f"{icon} <b>[XSenseMon Watchdog - REMINDER | {html.escape(clean_sev)}]</b> {html.escape(title)}"
        else:
            icon = SEVERITY_EMOJI.get(clean_sev, "🚨")
            header = f"{icon} <b>[XSenseMon Watchdog - {html.escape(clean_sev)}]</b> {html.escape(title)}"

        lines = [header, f"<b>Target:</b> <code>{html.escape(target)}</code>"]
        if detail:
            lines.append(html.escape(detail))
        if kind == "recovered" and downtime_seconds is not None:
            lines.append(
                f"<b>Downtime:</b> <code>{html.escape(format_duration_compact(downtime_seconds))}</code>"
            )
        return self._send_html_message("\n".join(lines))

    def _send_html_message(self, text: str) -> bool:
        url = f"https://api.telegram.org/bot{self.config.telegram_bot_token}/sendMessage"
        chunks = _split_into_chunks(text, max_len=3900)
        all_succeeded = True

        try:
            with httpx.Client(timeout=self.timeout) as client:
                target_chat_id = self._resolve_chat_id(client)
                for chunk in chunks:
                    payload = {
                        "chat_id": target_chat_id,
                        "text": chunk,
                        "parse_mode": "HTML",
                        "disable_web_page_preview": True,
                    }
                    resp = client.post(url, json=payload)
                    if resp.status_code == 400:
                        logger.warning(
                            "Telegram HTML parse rejected (%s: %s); retrying chunk in plain text...",
                            resp.status_code,
                            resp.text,
                        )
                        plain_payload = {
                            "chat_id": target_chat_id,
                            "text": _strip_html_tags(chunk)[:4000],
                            "disable_web_page_preview": True,
                        }
                        retry_resp = client.post(url, json=plain_payload)
                        retry_resp.raise_for_status()
                    else:
                        resp.raise_for_status()

            logger.info(
                "Delivered security alert to Telegram chat %s", mask_identifier(target_chat_id)
            )
            return all_succeeded
        except httpx.HTTPError as exc:
            logger.error("Failed to send Telegram alert: %s", exc)
            return False


class NotificationChannel(Protocol):
    """Protocol implemented by all alert delivery channels."""

    @property
    def is_configured(self) -> bool: ...

    def send_ai_report(
        self,
        report: AISecurityReport,
        evaluation: FilterEvaluationResult,
    ) -> bool: ...

    def send_raw_fallback_alert(
        self,
        evaluation: FilterEvaluationResult,
        error_reason: str,
    ) -> bool: ...

    def send_onboarding_graduation_notice(self, duration_hours: int) -> bool: ...

    def send_watchdog_alert(
        self,
        *,
        event_type: str,
        severity: str,
        title: str,
        detail: str,
        target: str,
        downtime_seconds: int | None = None,
    ) -> bool: ...


class NotificationDispatcher:
    """Multi-channel dispatcher delivering alerts independently across enabled channels."""

    def __init__(self, channels: Sequence[NotificationChannel]) -> None:
        self.channels: list[NotificationChannel] = list(channels)

    @classmethod
    def from_config(cls, config: AppConfig) -> NotificationDispatcher:
        return cls([TelegramNotifier(config), EmailNotifier(config)])

    @property
    def is_configured(self) -> bool:
        return any(ch.is_configured for ch in self.channels)

    def send_ai_report(
        self,
        report: AISecurityReport,
        evaluation: FilterEvaluationResult,
    ) -> bool:
        any_sent = False
        for channel in self.channels:
            try:
                if channel.send_ai_report(report, evaluation):
                    any_sent = True
            except Exception as exc:  # noqa: BLE001
                logger.error(
                    "Unexpected error in notification channel %s: %s",
                    type(channel).__name__,
                    exc,
                )
        return any_sent

    def send_raw_fallback_alert(
        self,
        evaluation: FilterEvaluationResult,
        error_reason: str,
    ) -> bool:
        any_sent = False
        for channel in self.channels:
            try:
                if channel.send_raw_fallback_alert(evaluation, error_reason):
                    any_sent = True
            except Exception as exc:  # noqa: BLE001
                logger.error(
                    "Unexpected error in fallback notification channel %s: %s",
                    type(channel).__name__,
                    exc,
                )
        return any_sent

    def send_onboarding_graduation_notice(self, duration_hours: int) -> bool:
        any_sent = False
        for channel in self.channels:
            try:
                if channel.send_onboarding_graduation_notice(duration_hours):
                    any_sent = True
            except Exception as exc:  # noqa: BLE001
                logger.error(
                    "Unexpected error in graduation notification channel %s: %s",
                    type(channel).__name__,
                    exc,
                )
        return any_sent

    def send_watchdog_alert(
        self,
        *,
        event_type: str,
        severity: str,
        title: str,
        detail: str,
        target: str,
        downtime_seconds: int | None = None,
    ) -> bool:
        any_sent = False
        for channel in self.channels:
            try:
                if channel.send_watchdog_alert(
                    event_type=event_type,
                    severity=severity,
                    title=title,
                    detail=detail,
                    target=target,
                    downtime_seconds=downtime_seconds,
                ):
                    any_sent = True
            except Exception as exc:  # noqa: BLE001
                logger.error(
                    "Unexpected error in watchdog notification channel %s: %s",
                    type(channel).__name__,
                    exc,
                )
        return any_sent


