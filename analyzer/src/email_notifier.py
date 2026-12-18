"""SMTP Email notification client, HTML/plain-text report rendering, and validation helpers."""

from __future__ import annotations

import html
import logging
import re
import smtplib
import ssl
from collections.abc import Mapping
from dataclasses import dataclass
from email.message import EmailMessage
from email.utils import formatdate, make_msgid, parseaddr
from typing import Any

from .config import AppConfig
from .models import AISecurityReport, FilterEvaluationResult

logger = logging.getLogger(__name__)

SEVERITY_RANK: dict[str, int] = {
    "INFO": 10,
    "WARNING": 20,
    "CRITICAL": 30,
}

_EMAIL_ADDRESS_RE = re.compile(r"^[^@\s<>]+@[^@\s<>]+\.[^@\s<>]+$")

_SEVERITY_COLORS: dict[str, tuple[str, str, str]] = {
    "CRITICAL": ("#dc2626", "#fef2f2", "#991b1b"),
    "WARNING": ("#d97706", "#fffbeb", "#92400e"),
    "INFO": ("#2563eb", "#eff6ff", "#1e40af"),
}


def sanitize_header_value(value: str, field_name: str = "header") -> str:
    """Strip whitespace and reject CR/LF characters to prevent SMTP header injection."""
    cleaned = (value or "").strip()
    if "\r" in cleaned or "\n" in cleaned:
        raise ValueError(f"Invalid {field_name}: newline characters are not permitted.")
    return cleaned


def validate_email_address(addr: str) -> str:
    """Validate and normalize a single email address."""
    cleaned = sanitize_header_value(addr, field_name="email address")
    if not cleaned:
        raise ValueError("Email address must not be empty.")
    _, parsed = parseaddr(cleaned)
    candidate = parsed or cleaned
    if any(ch.isspace() for ch in candidate) or not _EMAIL_ADDRESS_RE.match(candidate):
        raise ValueError(f"Invalid email address: '{cleaned}'")
    return candidate


def parse_recipient_list(raw: str) -> list[str]:
    """Parse a comma/semicolon-separated recipient list, validating and deduplicating entries."""
    if "\r" in (raw or "") or "\n" in (raw or ""):
        raise ValueError("Recipient list must not contain newline characters.")
    tokens = [chunk.strip() for chunk in (raw or "").replace(";", ",").split(",") if chunk.strip()]
    seen: set[str] = set()
    recipients: list[str] = []
    for token in tokens:
        valid = validate_email_address(token)
        key = valid.lower()
        if key not in seen:
            seen.add(key)
            recipients.append(valid)
    return recipients


def mask_email_address(addr: str) -> str:
    """Mask an email address for safe logging (e.g., `a***@example.com`)."""
    cleaned = (addr or "").strip()
    if "@" not in cleaned:
        return "***"
    local, domain = cleaned.split("@", 1)
    prefix = local[0] if local else "*"
    return f"{prefix}***@{domain}"


def build_web_report_url(web_public_host: str, https_enabled: bool, report_id: str = "") -> str:
    """Build an optional deep link to the Web UI Reports page when web_public_host is set."""
    host = (web_public_host or "").strip()
    if not host or "\r" in host or "\n" in host:
        return ""
    scheme = "https" if https_enabled else "http"
    base = host if host.startswith(("http://", "https://")) else f"{scheme}://{host}"
    base = base.rstrip("/")
    if report_id:
        return f"{base}/reports?id={report_id}"
    return f"{base}/reports"


@dataclass(frozen=True, slots=True)
class SMTPSettings:
    """Resolved SMTP transport configuration."""

    host: str = ""
    port: int = 587
    security: str = "starttls"
    username: str = ""
    password: str = ""
    verify_tls: bool = True
    from_addr: str = ""
    to_addrs: tuple[str, ...] = ()
    subject_prefix: str = ""
    timeout_seconds: float = 15.0

    @property
    def effective_from(self) -> str:
        return (self.from_addr or self.username).strip()

    @property
    def is_smtp_configured(self) -> bool:
        return bool(
            self.host.strip()
            and 1 <= self.port <= 65535
            and self.effective_from
            and len(self.to_addrs) > 0
        )

    @property
    def is_transport_ready(self) -> bool:
        """True if SMTP server and sender are configured (even without default recipients)."""
        return bool(self.host.strip() and 1 <= self.port <= 65535 and self.effective_from)

    @classmethod
    def from_app_config(cls, config: AppConfig, timeout_seconds: float = 15.0) -> SMTPSettings:
        to_list: tuple[str, ...] = ()
        if config.email_to.strip():
            try:
                to_list = tuple(parse_recipient_list(config.email_to))
            except ValueError:
                to_list = ()
        return cls(
            host=config.smtp_host.strip(),
            port=config.smtp_port,
            security=config.smtp_security,
            username=config.smtp_username.strip(),
            password=config.smtp_password,
            verify_tls=config.smtp_verify_tls,
            from_addr=config.email_from.strip(),
            to_addrs=to_list,
            subject_prefix=config.email_subject_prefix.strip(),
            timeout_seconds=timeout_seconds,
        )

    @classmethod
    def from_runtime_settings(
        cls,
        settings: Mapping[str, Any],
        timeout_seconds: float = 15.0,
    ) -> SMTPSettings:
        raw_to = str(settings.get("email_to") or "").strip()
        to_list: tuple[str, ...] = ()
        if raw_to:
            try:
                to_list = tuple(parse_recipient_list(raw_to))
            except ValueError:
                to_list = ()
        raw_security = str(settings.get("smtp_security") or "starttls").strip().lower() or "starttls"
        if raw_security not in {"starttls", "ssl", "none"}:
            raw_security = "starttls"
        try:
            port = int(settings.get("smtp_port") or 587)
        except (ValueError, TypeError):
            port = 587
        return cls(
            host=str(settings.get("smtp_host") or "").strip(),
            port=port,
            security=raw_security,
            username=str(settings.get("smtp_username") or "").strip(),
            password=str(settings.get("smtp_password") or ""),
            verify_tls=bool(settings.get("smtp_verify_tls", True)),
            from_addr=str(settings.get("email_from") or "").strip(),
            to_addrs=to_list,
            subject_prefix=str(settings.get("email_subject_prefix") or "").strip(),
            timeout_seconds=timeout_seconds,
        )


def _format_subject(raw_subject: str, subject_prefix: str = "") -> str:
    clean_subj = sanitize_header_value(raw_subject, field_name="subject")
    clean_prefix = sanitize_header_value(subject_prefix, field_name="subject_prefix")
    if clean_prefix:
        return f"{clean_prefix} {clean_subj}"
    return clean_subj


def _build_ssl_context(verify_tls: bool) -> ssl.SSLContext:
    if verify_tls:
        return ssl.create_default_context()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def send_smtp_message(
    settings: SMTPSettings,
    *,
    subject: str,
    plain_body: str,
    html_body: str,
    recipients: list[str] | None = None,
) -> list[str]:
    """Send a multipart plain-text + HTML email via stdlib smtplib."""
    clean_host = sanitize_header_value(settings.host, field_name="smtp_host")
    if not clean_host:
        raise ValueError("SMTP host is not configured.")
    if settings.port < 1 or settings.port > 65535:
        raise ValueError("SMTP port must be between 1 and 65535.")

    sender = validate_email_address(settings.effective_from)
    target_recipients = (
        parse_recipient_list(",".join(recipients))
        if recipients is not None
        else list(settings.to_addrs)
    )
    if not target_recipients:
        raise ValueError("At least one valid recipient email address is required.")

    full_subject = _format_subject(subject, settings.subject_prefix)

    msg = EmailMessage()
    msg["Subject"] = full_subject
    msg["From"] = sender
    msg["To"] = ", ".join(target_recipients)
    msg["Date"] = formatdate(localtime=False)
    domain = sender.split("@", 1)[1] if "@" in sender else "xsensemon.local"
    msg["Message-ID"] = make_msgid(domain=domain)
    msg["X-Mailer"] = "XSenseMon"
    msg.set_content(plain_body, subtype="plain", charset="utf-8")
    msg.add_alternative(html_body, subtype="html", charset="utf-8")

    security = (settings.security or "starttls").strip().lower()
    if security not in {"starttls", "ssl", "none"}:
        raise ValueError(f"Unsupported SMTP security mode: '{security}'")

    ssl_context = _build_ssl_context(settings.verify_tls) if security in {"starttls", "ssl"} else None

    if security == "ssl":
        with smtplib.SMTP_SSL(
            clean_host,
            settings.port,
            timeout=settings.timeout_seconds,
            context=ssl_context,
        ) as server:
            server.ehlo()
            if settings.username.strip() and settings.password:
                server.login(settings.username.strip(), settings.password)
            server.send_message(msg, from_addr=sender, to_addrs=target_recipients)
    else:
        with smtplib.SMTP(clean_host, settings.port, timeout=settings.timeout_seconds) as server:
            server.ehlo()
            if security == "starttls":
                server.starttls(context=ssl_context)
                server.ehlo()
            if settings.username.strip() and settings.password:
                server.login(settings.username.strip(), settings.password)
            server.send_message(msg, from_addr=sender, to_addrs=target_recipients)

    return target_recipients


def _wrap_html_document(
    *,
    brand: str,
    severity: str,
    title: str,
    subtitle: str,
    body_html: str,
    footer_html: str,
    web_url: str = "",
) -> str:
    sev_upper = (severity or "INFO").strip().upper()
    accent_color, pill_bg, pill_text = _SEVERITY_COLORS.get(
        sev_upper, ("#2563eb", "#eff6ff", "#1e40af")
    )
    cta_block = ""
    if web_url:
        escaped_url = html.escape(web_url, quote=True)
        cta_block = (
            '<div style="margin-top:20px;">'
            f'<a href="{escaped_url}" style="display:inline-block;padding:9px 16px;'
            "background-color:#2563eb;color:#ffffff;text-decoration:none;border-radius:4px;"
            'font-size:13px;font-weight:600;">Open in XSenseMon Web UI</a>'
            "</div>"
        )

    return (
        "<!DOCTYPE html>"
        '<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1.0">'
        f"<title>{html.escape(title)}</title></head>"
        '<body style="margin:0;padding:24px 12px;background-color:#f3f4f6;'
        "font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;"
        'color:#111827;line-height:1.5;">'
        '<table role="presentation" cellpadding="0" cellspacing="0" width="100%" '
        'style="max-width:680px;margin:0 auto;background-color:#ffffff;border:1px solid #e5e7eb;'
        'border-radius:6px;overflow:hidden;">'
        f'<tr><td style="height:4px;background-color:{accent_color};font-size:0;line-height:0;">&nbsp;</td></tr>'
        '<tr><td style="padding:20px 24px 16px 24px;border-bottom:1px solid #e5e7eb;">'
        '<div style="margin-bottom:8px;">'
        f'<span style="display:inline-block;padding:2px 8px;border-radius:3px;font-size:11px;'
        f"font-weight:700;letter-spacing:0.04em;background-color:{pill_bg};color:{pill_text};"
        f'border:1px solid {accent_color};">{html.escape(sev_upper)}</span>'
        '<span style="display:inline-block;margin-left:8px;font-size:12px;font-weight:600;'
        f'color:#4b5563;">{html.escape(brand)}</span>'
        "</div>"
        f'<h1 style="margin:0;font-size:18px;font-weight:700;color:#111827;">{html.escape(title)}</h1>'
        f'<div style="margin-top:4px;font-size:12px;color:#6b7280;">{html.escape(subtitle)}</div>'
        "</td></tr>"
        f'<tr><td style="padding:20px 24px;">{body_html}{cta_block}</td></tr>'
        '<tr><td style="padding:14px 24px;background-color:#f9fafb;border-top:1px solid #e5e7eb;'
        f'font-size:11.5px;color:#6b7280;">{footer_html}</td></tr>'
        "</table></body></html>"
    )


def _render_list_section_html(heading: str, items: list[str]) -> str:
    if not items:
        return ""
    lis = "".join(
        f'<li style="margin-bottom:5px;color:#1f2937;">{html.escape(item)}</li>'
        for item in items
    )
    return (
        '<div style="margin-top:16px;">'
        '<div style="font-size:11.5px;font-weight:700;text-transform:uppercase;'
        f'letter-spacing:0.05em;color:#4b5563;margin-bottom:6px;">{html.escape(heading)}</div>'
        f'<ul style="margin:0;padding-left:20px;font-size:13.5px;">{lis}</ul>'
        "</div>"
    )


def _render_report_payload_email(
    *,
    brand: str,
    severity: str,
    title: str,
    window_label: str,
    executive_summary: str,
    key_findings: list[str],
    recommended_actions: list[str],
    suspicious_ips: list[str],
    trigger_reasons: list[str],
    model_used: str,
    input_tokens: int,
    output_tokens: int,
    extra_plain_sections: list[str] | None = None,
    extra_html_sections: list[str] | None = None,
    subject_prefix: str = "",
    web_url: str = "",
) -> tuple[str, str, str]:
    sev_upper = (severity or "INFO").strip().upper()
    subject = _format_subject(f"[{brand} - {sev_upper}] {title}", subject_prefix)

    plain_parts = [
        f"[{brand} - {sev_upper}] {title}",
        f"Window: {window_label}",
        "",
        "Executive Summary:",
        executive_summary,
    ]
    if key_findings:
        plain_parts.append("\nKey Findings:")
        plain_parts.extend(f"- {item}" for item in key_findings)
    if recommended_actions:
        plain_parts.append("\nRecommended Actions:")
        plain_parts.extend(f"- {act}" for act in recommended_actions)
    if suspicious_ips:
        plain_parts.append(f"\nInvolved IPs: {', '.join(suspicious_ips)}")
    if trigger_reasons:
        plain_parts.append(f"Trigger Reasons: {' | '.join(trigger_reasons)}")
    if extra_plain_sections:
        plain_parts.extend(extra_plain_sections)
    if web_url:
        plain_parts.append(f"\nWeb UI: {web_url}")
    plain_parts.append(f"\nModel: {model_used} ({input_tokens} in / {output_tokens} out tokens)")

    body_blocks = [
        '<div style="font-size:11.5px;font-weight:700;text-transform:uppercase;'
        'letter-spacing:0.05em;color:#4b5563;margin-bottom:6px;">Executive Summary</div>'
        f'<div style="font-size:14px;color:#111827;white-space:pre-wrap;">{html.escape(executive_summary)}</div>',
        _render_list_section_html("Key Findings", key_findings),
        _render_list_section_html("Recommended Actions", recommended_actions),
    ]
    if suspicious_ips:
        chips = " ".join(
            f'<code style="display:inline-block;margin:2px 4px 2px 0;padding:2px 6px;'
            "background-color:#f3f4f6;border:1px solid #d1d5db;border-radius:3px;"
            f'font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;">{html.escape(ip)}</code>'
            for ip in suspicious_ips[:15]
        )
        body_blocks.append(
            '<div style="margin-top:16px;">'
            '<div style="font-size:11.5px;font-weight:700;text-transform:uppercase;'
            'letter-spacing:0.05em;color:#4b5563;margin-bottom:6px;">Involved IPs</div>'
            f"<div>{chips}</div></div>"
        )
    if trigger_reasons:
        body_blocks.append(
            '<div style="margin-top:16px;padding:10px 12px;background-color:#f9fafb;'
            'border:1px solid #e5e7eb;border-radius:4px;font-size:12px;color:#374151;">'
            f'<strong>Trigger Reasons:</strong> {html.escape(" • ".join(trigger_reasons))}'
            "</div>"
        )
    if extra_html_sections:
        body_blocks.extend(extra_html_sections)

    footer_html = (
        f"Model: <code>{html.escape(model_used or 'unknown')}</code> "
        f"&middot; Tokens: {input_tokens} in / {output_tokens} out"
    )
    html_body = _wrap_html_document(
        brand=brand,
        severity=sev_upper,
        title=title,
        subtitle=window_label,
        body_html="".join(body_blocks),
        footer_html=footer_html,
        web_url=web_url,
    )
    return subject, "\n".join(plain_parts), html_body


def _build_evaluation_detail_sections(
    evaluation: FilterEvaluationResult,
) -> tuple[list[str], list[str]]:
    """Build optional plain-text and HTML telemetry detail blocks for live analyzer alerts."""
    plain_sections: list[str] = []
    html_sections: list[str] = []

    if evaluation.tier1_anomalies:
        plain_lines = ["\nFlow Details (Tier 1):"]
        html_rows: list[str] = []
        for t1 in evaluation.tier1_anomalies[:8]:
            iface = (
                t1.interface_labels[0]
                if t1.interface_labels
                else (t1.interfaces[0] if t1.interfaces else "")
            )
            dst_geo = t1.dst_geoip or evaluation.ip_geoip_map.get(t1.dst_ip)
            geo_label = (
                f" ({dst_geo.short_label()})"
                if dst_geo and dst_geo.short_label() not in {"", "LAN"}
                else ""
            )
            summary = f"{t1.src_ip} -> {t1.dst_ip}:{t1.dst_port}/{t1.proto}{geo_label} [{t1.action}, {t1.total_hits} hits]"
            if iface:
                summary += f" on {iface}"
            plain_lines.append(f"- {summary}")
            html_rows.append(
                f'<li style="margin-bottom:4px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;">'
                f"{html.escape(summary)}</li>"
            )
        plain_sections.extend(plain_lines)
        html_sections.append(
            '<div style="margin-top:16px;">'
            '<div style="font-size:11.5px;font-weight:700;text-transform:uppercase;'
            'letter-spacing:0.05em;color:#4b5563;margin-bottom:6px;">Flow Details (Tier 1)</div>'
            f'<ul style="margin:0;padding-left:18px;">{"".join(html_rows)}</ul></div>'
        )

    if evaluation.fritzbox_anomalies:
        plain_lines = ["\nFRITZ!Box Findings:"]
        html_rows = []
        for fb in evaluation.fritzbox_anomalies[:8]:
            target = fb.dst_ip or fb.src_ip or fb.public_ip or fb.src_host or fb.router_name
            line = f"{fb.category}/{fb.sub_type}: {target} [{fb.action}, {fb.total_hits} hits]"
            plain_lines.append(f"- {line}")
            html_rows.append(
                f'<li style="margin-bottom:4px;font-size:12.5px;">{html.escape(line)}</li>'
            )
        plain_sections.extend(plain_lines)
        html_sections.append(_render_list_section_html("FRITZ!Box Telemetry Findings", [f"{fb.category}/{fb.sub_type} ({fb.total_hits} hits)" for fb in evaluation.fritzbox_anomalies[:8]]))

    if evaluation.endpoint_anomalies:
        ep_items = [
            f"{ep.host} ({ep.host_os}): {ep.persistence_path or ep.binary_path or ep.process_name or ep.sub_type} [{ep.action}, {ep.total_hits} hits]"
            for ep in evaluation.endpoint_anomalies[:8]
        ]
        plain_sections.append("\nEndpoint Audit Findings:")
        plain_sections.extend(f"- {item}" for item in ep_items)
        html_sections.append(_render_list_section_html("Endpoint Audit Findings", ep_items))

    return plain_sections, html_sections


def render_ai_report_email(
    report: AISecurityReport,
    evaluation: FilterEvaluationResult,
    *,
    subject_prefix: str = "",
    web_url: str = "",
) -> tuple[str, str, str]:
    """Render an AI-generated security report into (subject, plain_body, html_body)."""
    brand = "FritzBoxMon" if evaluation.router_source == "fritzbox" else "PfsenseMon"
    window_label = (
        f"{evaluation.window_start.strftime('%Y-%m-%d %H:%M')} - "
        f"{evaluation.window_end.strftime('%H:%M UTC')}"
    )
    extra_plain, extra_html = _build_evaluation_detail_sections(evaluation)
    return _render_report_payload_email(
        brand=brand,
        severity=report.severity,
        title=report.title,
        window_label=window_label,
        executive_summary=report.executive_summary,
        key_findings=list(report.key_findings[:10]),
        recommended_actions=list(report.recommended_actions[:8]),
        suspicious_ips=list(report.suspicious_ips[:15]),
        trigger_reasons=list(evaluation.trigger_reasons),
        model_used=report.model_used,
        input_tokens=report.input_tokens,
        output_tokens=report.output_tokens,
        extra_plain_sections=extra_plain,
        extra_html_sections=extra_html,
        subject_prefix=subject_prefix,
        web_url=web_url,
    )


def render_stored_report_email(
    report: Mapping[str, Any],
    *,
    subject_prefix: str = "",
    web_url: str = "",
) -> tuple[str, str, str]:
    """Render a persisted Web UI report dictionary into (subject, plain_body, html_body)."""
    router_source = str(report.get("router_source") or "pfsense").lower()
    brand = "FritzBoxMon" if router_source == "fritzbox" else "PfsenseMon"
    win_start = str(report.get("window_start") or "")
    win_end = str(report.get("window_end") or "")
    created_at = str(report.get("created_at") or "")
    window_label = f"{win_start} -> {win_end}" if (win_start and win_end) else created_at or "Stored Report"

    return _render_report_payload_email(
        brand=brand,
        severity=str(report.get("severity") or "INFO"),
        title=str(report.get("title") or "Security Report"),
        window_label=window_label,
        executive_summary=str(report.get("executive_summary") or ""),
        key_findings=[str(x) for x in (report.get("key_findings") or [])],
        recommended_actions=[str(x) for x in (report.get("recommended_actions") or [])],
        suspicious_ips=[str(x) for x in (report.get("suspicious_ips") or [])],
        trigger_reasons=[str(x) for x in (report.get("trigger_reasons") or [])],
        model_used=str(report.get("model_used") or report.get("llm_provider") or "unknown"),
        input_tokens=int(report.get("input_tokens") or 0),
        output_tokens=int(report.get("output_tokens") or 0),
        subject_prefix=subject_prefix,
        web_url=web_url,
    )


def render_raw_fallback_email(
    evaluation: FilterEvaluationResult,
    error_reason: str,
    *,
    subject_prefix: str = "",
) -> tuple[str, str, str]:
    """Render an emergency raw statistical alert when the LLM API fails."""
    brand = "FritzBoxMon" if evaluation.router_source == "fritzbox" else "PfsenseMon"
    subject = _format_subject(f"[{brand} - RAW FALLBACK ALERT] Anomaly Summary", subject_prefix)
    window_label = (
        f"{evaluation.window_start.strftime('%Y-%m-%d %H:%M')} - "
        f"{evaluation.window_end.strftime('%H:%M UTC')}"
    )

    plain_lines = [
        f"[{brand} - RAW FALLBACK ALERT]",
        f"Window: {window_label}",
        f"LLM Error: {error_reason[:200]}",
        "",
        "Trigger Reasons:",
        *[f"- {reason}" for reason in evaluation.trigger_reasons],
    ]
    extra_plain, extra_html = _build_evaluation_detail_sections(evaluation)
    plain_lines.extend(extra_plain)

    body_html = (
        '<div style="padding:10px 12px;background-color:#fef2f2;border:1px solid #fecaca;'
        'border-radius:4px;font-size:13px;color:#991b1b;">'
        "<strong>LLM API unavailable:</strong> delivering deterministic statistical alert.<br>"
        f'<code style="font-size:12px;">{html.escape(error_reason[:200])}</code></div>'
        + _render_list_section_html("Trigger Reasons", list(evaluation.trigger_reasons))
        + "".join(extra_html)
    )
    html_body = _wrap_html_document(
        brand=brand,
        severity="WARNING",
        title="Raw Fallback Security Alert",
        subtitle=window_label,
        body_html=body_html,
        footer_html="Generated by XSenseMon Zero-Token fallback pipeline.",
    )
    return subject, "\n".join(plain_lines), html_body


def render_onboarding_graduation_email(
    router_source: str,
    duration_hours: int,
    *,
    subject_prefix: str = "",
) -> tuple[str, str, str]:
    """Render the one-time onboarding-to-steady-state graduation notice."""
    brand = "FritzBoxMon" if router_source == "fritzbox" else "PfsenseMon"
    subject = _format_subject(f"[{brand} - INFO] Onboarding Completed ({duration_hours}h)", subject_prefix)
    summary = (
        f"The initial {duration_hours}-hour onboarding window has completed. "
        f"{brand} has automatically transitioned to Steady-State mode."
    )
    bullets = [
        "High-signal alerts (Tier 1/Tier 2, Auth/VPN, Port Exposure, Endpoint Audit) continue to alert immediately.",
        "Routine background WAN scans / noise remain archived in Loki for Grafana and Hermes without hourly alerts.",
    ]
    plain_body = "\n".join([f"[{brand}] Onboarding Completed", "", summary, "", *[f"- {b}" for b in bullets]])
    body_html = (
        f'<p style="margin:0;font-size:14px;color:#111827;">{html.escape(summary)}</p>'
        + _render_list_section_html("What Changes Now", bullets)
    )
    html_body = _wrap_html_document(
        brand=brand,
        severity="INFO",
        title=f"Onboarding Completed ({duration_hours}h)",
        subtitle="Lifecycle Transition Notice",
        body_html=body_html,
        footer_html="XSenseMon Lifecycle Manager",
    )
    return subject, plain_body, html_body


def render_test_email(*, subject_prefix: str = "") -> tuple[str, str, str]:
    """Render a diagnostic test email for Web UI / Settings verification."""
    subject = _format_subject("[XSenseMon] SMTP Notification Channel Verified", subject_prefix)
    plain_body = (
        "XSenseMon SMTP Email Verification\n\n"
        "Your SMTP configuration is working properly. Security reports and configured alerts "
        "will be delivered to this recipient list."
    )
    html_body = _wrap_html_document(
        brand="XSenseMon",
        severity="INFO",
        title="SMTP Notification Channel Verified",
        subtitle="Configuration Verification Test",
        body_html=(
            '<p style="margin:0;font-size:14px;color:#111827;">'
            "Your SMTP email delivery settings are working properly. Security reports matching your "
            "configured severity threshold (and on-demand reports sent from the Web UI) will be "
            "delivered to this address.</p>"
        ),
        footer_html="Sent by XSenseMon Control Plane",
    )
    return subject, plain_body, html_body


def _format_watchdog_duration(seconds: int | None) -> str:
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


def render_watchdog_email(
    *,
    event_type: str,
    severity: str,
    title: str,
    detail: str,
    target: str,
    downtime_seconds: int | None = None,
    subject_prefix: str = "",
    web_url: str = "",
) -> tuple[str, str, str]:
    """Render a Zero-Token Watchdog Dead Man's Switch alert or recovery email."""
    kind = event_type.strip().lower()
    clean_sev = (severity or "WARNING").strip().upper()
    if kind == "recovered":
        status_label = "RECOVERED"
        badge_sev = "INFO"
        dur = _format_watchdog_duration(downtime_seconds)
        raw_subject = f"[XSenseMon Watchdog] RECOVERED: {title} ({dur})"
    elif kind == "reminder":
        status_label = "REMINDER"
        badge_sev = clean_sev
        raw_subject = f"[XSenseMon Watchdog] REMINDER ({clean_sev}): {title}"
    else:
        status_label = "ALERT"
        badge_sev = clean_sev
        raw_subject = f"[XSenseMon Watchdog] {clean_sev}: {title}"

    subject = _format_subject(raw_subject, subject_prefix)

    plain_lines = [
        f"XSenseMon Telemetry Watchdog — {status_label}",
        f"Target: {target}",
        f"Title: {title}",
    ]
    if detail:
        plain_lines.append(f"Detail: {detail}")
    if kind == "recovered" and downtime_seconds is not None:
        plain_lines.append(f"Downtime: {_format_watchdog_duration(downtime_seconds)}")
    if web_url:
        plain_lines.append(f"Dashboard: {web_url}")
    plain_body = "\n".join(plain_lines)

    body_parts = [
        f'<p style="margin:0 0 10px 0;font-size:14px;color:#111827;">'
        f'<strong>Status:</strong> {html.escape(status_label)}<br>'
        f'<strong>Target:</strong> <code>{html.escape(target)}</code></p>',
    ]
    if detail:
        body_parts.append(
            f'<p style="margin:0 0 10px 0;font-size:13.5px;color:#374151;">{html.escape(detail)}</p>'
        )
    if kind == "recovered" and downtime_seconds is not None:
        body_parts.append(
            f'<p style="margin:0 0 10px 0;font-size:13px;color:#047857;">'
            f'<strong>Total Downtime:</strong> {html.escape(_format_watchdog_duration(downtime_seconds))}</p>'
        )
    if web_url:
        body_parts.append(
            f'<p style="margin:12px 0 0 0;font-size:13px;">'
            f'<a href="{html.escape(web_url, quote=True)}" style="color:#2563eb;">Open XSenseMon Dashboard</a></p>'
        )

    html_body = _wrap_html_document(
        brand="XSenseMon Watchdog",
        severity=badge_sev,
        title=title,
        subtitle=f"Telemetry Silence Watchdog — {status_label}",
        body_html="".join(body_parts),
        footer_html="Zero-Token Dead Man's Switch",
    )
    return subject, plain_body, html_body


class EmailNotifier:
    """Sends formatted security alerts via SMTP with severity filtering and safe logging."""

    def __init__(self, config: AppConfig, timeout_seconds: float = 15.0) -> None:
        self.config = config
        self.timeout = timeout_seconds
        self.smtp_settings = SMTPSettings.from_app_config(config, timeout_seconds=timeout_seconds)

    @property
    def is_configured(self) -> bool:
        return self.config.email_enabled and self.smtp_settings.is_smtp_configured

    def should_send_severity(self, severity: str) -> bool:
        report_rank = SEVERITY_RANK.get((severity or "INFO").strip().upper(), 10)
        threshold_rank = SEVERITY_RANK.get(self.config.email_min_severity, 20)
        return report_rank >= threshold_rank

    def send_ai_report(
        self,
        report: AISecurityReport,
        evaluation: FilterEvaluationResult,
    ) -> bool:
        if not self.config.email_enabled:
            return False
        if not self.smtp_settings.is_smtp_configured:
            logger.warning("Email notifications enabled but SMTP settings are incomplete; skipping.")
            return False
        if not self.should_send_severity(report.severity):
            logger.info(
                "Skipping email delivery for %s report (below EMAIL_MIN_SEVERITY=%s).",
                report.severity,
                self.config.email_min_severity,
            )
            return False

        web_url = build_web_report_url(
            self.config.web_public_host,
            self.config.web_https_enabled,
        )
        subject, plain_body, html_body = render_ai_report_email(
            report,
            evaluation,
            subject_prefix=self.config.email_subject_prefix,
            web_url=web_url,
        )
        return self._deliver(subject=subject, plain_body=plain_body, html_body=html_body)

    def send_raw_fallback_alert(
        self,
        evaluation: FilterEvaluationResult,
        error_reason: str,
    ) -> bool:
        if not self.is_configured or not self.config.email_enable_raw_fallback:
            return False
        subject, plain_body, html_body = render_raw_fallback_email(
            evaluation,
            error_reason,
            subject_prefix=self.config.email_subject_prefix,
        )
        return self._deliver(subject=subject, plain_body=plain_body, html_body=html_body)

    def send_onboarding_graduation_notice(self, duration_hours: int) -> bool:
        if not self.is_configured:
            return False
        subject, plain_body, html_body = render_onboarding_graduation_email(
            self.config.router_source,
            duration_hours,
            subject_prefix=self.config.email_subject_prefix,
        )
        return self._deliver(subject=subject, plain_body=plain_body, html_body=html_body)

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
        if not self.is_configured:
            return False
        kind = event_type.strip().lower()
        if kind != "recovered" and not self.should_send_severity(severity):
            return False
        web_url = build_web_report_url(
            self.config.web_public_host,
            self.config.web_https_enabled,
        )
        subject, plain_body, html_body = render_watchdog_email(
            event_type=kind,
            severity=severity,
            title=title,
            detail=detail,
            target=target,
            downtime_seconds=downtime_seconds,
            subject_prefix=self.config.email_subject_prefix,
            web_url=web_url,
        )
        return self._deliver(subject=subject, plain_body=plain_body, html_body=html_body)

    def _deliver(self, *, subject: str, plain_body: str, html_body: str) -> bool:
        try:
            delivered = send_smtp_message(
                self.smtp_settings,
                subject=subject,
                plain_body=plain_body,
                html_body=html_body,
            )
            masked = ", ".join(mask_email_address(r) for r in delivered)
            logger.info("Delivered security alert via Email to %s", masked)
            return True
        except (smtplib.SMTPException, OSError, ValueError) as exc:
            logger.error("Failed to send Email alert via %s: %s", self.smtp_settings.host, exc)
            return False
