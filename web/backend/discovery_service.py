"""Auto-discovery and live connection testing helpers for the Setup Wizard & Settings."""

from __future__ import annotations

import contextlib
import json
import logging
import os
import smtplib
import socket
import ssl
import time
from pathlib import Path
from typing import Any

import httpx
from fritzconnection import FritzConnection
from runtime_store import (
    SPECS_BY_KEY,
    extract_legacy_env_from_mapping,
    has_meaningful_legacy_env,
    mask_secret,
    parse_legacy_env_file,
)
from src.config import normalize_openai_base_url
from src.email_notifier import (
    SMTPSettings,
    mask_email_address,
    parse_recipient_list,
    render_test_email,
    send_smtp_message,
)

from .loki_reader import _query_loki_range, check_loki_ready

logger = logging.getLogger("xsensemon.discovery")


def detect_legacy_env() -> dict[str, Any]:
    """Detect legacy `.env` variables passed via environment or optional mounted file."""
    legacy_path_str = os.getenv("LEGACY_ENV_PATH", "").strip()
    extracted: dict[str, Any] = {}
    source = "none"

    if legacy_path_str:
        legacy_path = Path(legacy_path_str)
        if legacy_path.is_file():
            extracted = parse_legacy_env_file(legacy_path)
            if has_meaningful_legacy_env(extracted):
                source = "file"

    if source == "none":
        env_extracted = extract_legacy_env_from_mapping(os.environ)
        if has_meaningful_legacy_env(env_extracted):
            extracted = env_extracted
            source = "env"

    if source == "none":
        return {"available": False, "source": "none", "preview": {}, "settings": {}}

    preview: dict[str, Any] = {}
    for key, val in extracted.items():
        spec = SPECS_BY_KEY.get(key)
        if spec and spec.is_secret:
            preview[key] = mask_secret(str(val or ""))
        else:
            preview[key] = val

    return {
        "available": True,
        "source": source,
        "preview": preview,
        "settings": extracted,
    }


def probe_local_llm_endpoints(custom_url: str = "") -> list[dict[str, Any]]:
    """Probe Ollama and LM Studio on host.docker.internal (and optional custom URL)."""
    candidates: list[dict[str, str]] = [
        {"provider": "ollama", "label": "Ollama (Local)", "base_url": "http://host.docker.internal:11434/v1", "tags_url": "http://host.docker.internal:11434/api/tags"},
        {"provider": "openai", "label": "LM Studio (Local)", "base_url": "http://host.docker.internal:1234/v1", "tags_url": "http://host.docker.internal:1234/v1/models"},
    ]
    if custom_url.strip():
        cleaned = custom_url.strip().rstrip("/")
        models_url = cleaned if cleaned.endswith("/models") else f"{cleaned}/models"
        candidates.append(
            {
                "provider": "openai",
                "label": f"Custom Endpoint ({cleaned})",
                "base_url": cleaned,
                "tags_url": models_url,
            }
        )

    discovered: list[dict[str, Any]] = []
    with httpx.Client(timeout=3.0) as client:
        for item in candidates:
            models: list[str] = []
            reachable = False
            error = ""
            try:
                resp = client.get(item["tags_url"])
                if resp.status_code == 200:
                    reachable = True
                    payload = resp.json()
                    if isinstance(payload, dict):
                        if isinstance(payload.get("models"), list):
                            models = [
                                str(m.get("name") or m.get("model") or "")
                                for m in payload["models"]
                                if isinstance(m, dict) and (m.get("name") or m.get("model"))
                            ]
                        elif isinstance(payload.get("data"), list):
                            models = [
                                str(m.get("id") or "")
                                for m in payload["data"]
                                if isinstance(m, dict) and m.get("id")
                            ]
            except (httpx.HTTPError, ValueError) as exc:
                error = str(exc)

            discovered.append(
                {
                    "provider": item["provider"],
                    "label": item["label"],
                    "base_url": item["base_url"],
                    "reachable": reachable,
                    "models": models,
                    "error": error,
                }
            )
    return discovered


def test_llm_connection(
    *,
    provider: str,
    base_url: str,
    api_key: str,
    model: str,
    max_tokens: int = 2500,
) -> dict[str, Any]:
    """Validate LLM provider connectivity and return discovered models or warnings."""
    prov = (provider or "anthropic").strip().lower()
    warning = ""
    lower_model = (model or "").lower()
    if any(tag in lower_model for tag in ("m4", "r1", "thinking", "reason")) and max_tokens < 4096:
        warning = (
            f"Reasoning models like '{model}' consume output tokens on internal thinking. "
            "Consider setting LLM Max Tokens to 8192 or higher."
        )

    if prov == "anthropic":
        if not api_key.strip():
            return {"ok": False, "message": "API key is required for Anthropic / MiniMax.", "models": [], "warning": warning}
        clean_base = (base_url or "https://api.minimax.io/anthropic").strip().rstrip("/")
        if clean_base.endswith("/v1/messages"):
            clean_base = clean_base[: -len("/v1/messages")].rstrip("/")
        elif clean_base.endswith("/v1"):
            clean_base = clean_base[: -len("/v1")].rstrip("/")

        headers = {
            "x-api-key": api_key.strip(),
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        payload = {
            "model": model.strip() or "MiniMax-M2.5",
            "max_tokens": 16,
            "messages": [{"role": "user", "content": "Reply with OK."}],
        }
        try:
            with httpx.Client(timeout=20.0) as client:
                resp = client.post(f"{clean_base}/v1/messages", headers=headers, json=payload)
            if resp.status_code == 200:
                return {
                    "ok": True,
                    "message": f"Connected to {clean_base} ({model}).",
                    "models": [model],
                    "warning": warning,
                }
            return {
                "ok": False,
                "message": f"HTTP {resp.status_code}: {resp.text[:220]}",
                "models": [],
                "warning": warning,
            }
        except httpx.HTTPError as exc:
            return {"ok": False, "message": f"Connection failed: {exc}", "models": [], "warning": warning}

    # OpenAI-compatible: ollama, openai, openrouter
    clean_base = normalize_openai_base_url(base_url, provider=prov)

    if prov in {"openrouter"} and not api_key.strip():
        return {"ok": False, "message": "API key is required for OpenRouter.", "models": [], "warning": warning}

    headers = {"content-type": "application/json"}
    if api_key.strip():
        headers["authorization"] = f"Bearer {api_key.strip()}"
    if prov == "openrouter":
        headers["HTTP-Referer"] = "https://github.com/alexraio/XSenseMonAI"
        headers["X-Title"] = "XSenseMon"

    try:
        with httpx.Client(timeout=15.0) as client:
            resp = client.get(f"{clean_base}/models", headers=headers)
            if resp.status_code == 200:
                data = resp.json()
                if (
                    isinstance(data, dict)
                    and data.get("error")
                    and not isinstance(data.get("data"), list)
                ):
                    return {
                        "ok": False,
                        "message": f"Endpoint returned an error: {data.get('error')}",
                        "models": [],
                        "warning": warning,
                    }
                models = [
                    str(m.get("id"))
                    for m in (data.get("data") or [])
                    if isinstance(m, dict) and m.get("id")
                ]
                if prov == "openrouter" and not api_key.strip():
                    return {"ok": False, "message": "API key is required.", "models": models[:25], "warning": warning}
                return {
                    "ok": True,
                    "message": f"Connected to {clean_base}. Found {len(models)} model(s).",
                    "models": models[:50],
                    "warning": warning,
                }
            # Fallback to minimal chat/completions if /models is disabled
            chat_resp = client.post(
                f"{clean_base}/chat/completions",
                headers=headers,
                json={
                    "model": model.strip() or "local-model",
                    "max_tokens": 8,
                    "messages": [{"role": "user", "content": "OK"}],
                },
            )
            if chat_resp.status_code == 200:
                return {"ok": True, "message": f"Inference verified on {clean_base}.", "models": [model], "warning": warning}
            return {
                "ok": False,
                "message": f"HTTP {chat_resp.status_code}: {chat_resp.text[:220]}",
                "models": [],
                "warning": warning,
            }
    except httpx.HTTPError as exc:
        return {"ok": False, "message": f"Connection failed: {exc}", "models": [], "warning": warning}


def verify_telegram_bot(bot_token: str) -> dict[str, Any]:
    """Validate a Telegram bot token via `/getMe`."""
    token = bot_token.strip()
    if not token:
        return {"ok": False, "message": "Telegram bot token is required."}
    try:
        with httpx.Client(timeout=10.0) as client:
            resp = client.get(f"https://api.telegram.org/bot{token}/getMe")
            data = resp.json()
        if resp.status_code == 200 and data.get("ok"):
            bot = data.get("result", {})
            return {
                "ok": True,
                "bot_username": bot.get("username", ""),
                "bot_name": bot.get("first_name", ""),
                "message": f"Bot @{bot.get('username', 'unknown')} verified.",
            }
        return {"ok": False, "message": data.get("description") or f"HTTP {resp.status_code}"}
    except (httpx.HTTPError, ValueError) as exc:
        return {"ok": False, "message": f"Telegram API error: {exc}"}


def discover_telegram_chat_id(bot_token: str) -> dict[str, Any]:
    """Inspect Telegram `/getUpdates` to capture the user's numeric chat_id."""
    token = bot_token.strip()
    if not token:
        return {"ok": False, "chat_id": "", "message": "Telegram bot token is required."}
    try:
        with httpx.Client(timeout=10.0) as client:
            resp = client.get(f"https://api.telegram.org/bot{token}/getUpdates")
            data = resp.json()
        if resp.status_code != 200 or not data.get("ok"):
            return {"ok": False, "chat_id": "", "message": data.get("description") or "Failed to query updates"}

        for item in reversed(data.get("result", [])):
            msg = item.get("message") or item.get("my_chat_member") or item.get("channel_post") or {}
            chat = msg.get("chat", {})
            chat_id = chat.get("id")
            if chat_id is not None:
                title = chat.get("title") or chat.get("username") or chat.get("first_name") or str(chat_id)
                return {
                    "ok": True,
                    "chat_id": str(chat_id),
                    "chat_label": str(title),
                    "message": f"Discovered chat_id {chat_id} ({title}).",
                }
        return {
            "ok": False,
            "chat_id": "",
            "message": "No messages found yet. Open your bot in Telegram, press Start (/start), and retry.",
        }
    except (httpx.HTTPError, ValueError) as exc:
        return {"ok": False, "chat_id": "", "message": f"Telegram API error: {exc}"}


def send_telegram_test_message(bot_token: str, chat_id: str) -> dict[str, Any]:
    """Send a plain-text verification message to Telegram."""
    token = bot_token.strip()
    cid = chat_id.strip()
    if not token or not cid:
        return {"ok": False, "message": "Both bot token and numeric chat_id are required."}
    try:
        with httpx.Client(timeout=10.0) as client:
            resp = client.post(
                f"https://api.telegram.org/bot{token}/sendMessage",
                json={
                    "chat_id": cid,
                    "text": "XSenseMon: Telegram notification channel verified successfully.",
                },
            )
            data = resp.json()
        if resp.status_code == 200 and data.get("ok"):
            return {"ok": True, "message": "Test notification delivered to Telegram."}
        return {"ok": False, "message": data.get("description") or f"HTTP {resp.status_code}"}
    except (httpx.HTTPError, ValueError) as exc:
        return {"ok": False, "message": f"Telegram API error: {exc}"}


def probe_fritzbox_tr064(
    *,
    host: str,
    port: int,
    use_tls: bool,
    username: str,
    password: str,
) -> dict[str, Any]:
    """Probe an AVM FRITZ!Box TR-064 endpoint (reachability check or full authenticated probe)."""
    clean_host = (host or "192.168.178.1").strip()
    scheme = "https" if use_tls else "http"
    desc_url = f"{scheme}://{clean_host}:{port}/tr64desc.xml"

    # Quick reachability check without credentials
    if not password.strip():
        try:
            with httpx.Client(timeout=4.0, verify=False) as client:  # noqa: S501
                resp = client.get(desc_url)
            if resp.status_code in {200, 401}:
                return {
                    "ok": True,
                    "authenticated": False,
                    "reachable": True,
                    "message": f"FRITZ!Box TR-064 endpoint reachable at {clean_host}:{port}. Enter credentials to verify telemetry.",
                }
            return {
                "ok": False,
                "reachable": False,
                "authenticated": False,
                "message": f"Unexpected HTTP {resp.status_code} from {desc_url}",
            }
        except httpx.HTTPError as exc:
            return {
                "ok": False,
                "reachable": False,
                "authenticated": False,
                "message": f"FRITZ!Box unreachable at {clean_host}:{port}: {exc}",
            }

    try:
        fc = FritzConnection(
            address=clean_host,
            port=port,
            user=username.strip(),
            password=password,
            use_tls=use_tls,
            timeout=8.0,
        )
        info = fc.call_action("DeviceInfo1", "GetInfo")
        model = str(info.get("NewModelName") or "AVM FRITZ!Box")
        firmware = str(info.get("NewSoftwareVersion") or "")
        up_mbps = 0.0
        down_mbps = 0.0
        try:
            link_props = fc.call_action("WANCommonInterfaceConfig1", "GetCommonLinkProperties")
            up_bps = int(link_props.get("NewLayer1UpstreamMaxBitRate") or 0)
            down_bps = int(link_props.get("NewLayer1DownstreamMaxBitRate") or 0)
            up_mbps = round(up_bps / 1_000_000, 2)
            down_mbps = round(down_bps / 1_000_000, 2)
        except Exception:  # noqa: BLE001
            pass

        host_count = 0
        try:
            host_cnt_res = fc.call_action("Hosts1", "GetHostNumberOfEntries")
            host_count = int(host_cnt_res.get("NewHostNumberOfEntries") or 0)
        except Exception:  # noqa: BLE001
            pass

        return {
            "ok": True,
            "reachable": True,
            "authenticated": True,
            "router_model": model,
            "firmware_version": firmware,
            "upstream_mbps": up_mbps,
            "downstream_mbps": down_mbps,
            "host_count": host_count,
            "message": f"Authenticated to {model} ({firmware}) with {host_count} known LAN hosts.",
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "ok": False,
            "reachable": True,
            "authenticated": False,
            "message": f"FRITZ!Box TR-064 authentication/probe failed: {exc}",
        }


def run_pipeline_smoke_test(
    *,
    loki_url: str,
    vector_host: str = "vector",
    vector_syslog_port: int = 5140,
    router_source: str = "pfsense",
) -> dict[str, Any]:
    """Verify end-to-end ingestion into Loki (via benign DHCP syslog for pfSense or Loki readiness)."""
    if not check_loki_ready(loki_url):
        return {
            "ok": False,
            "message": f"Loki at {loki_url} is not ready yet.",
        }

    if router_source == "fritzbox":
        return {
            "ok": True,
            "message": "Loki is healthy and ready to receive FRITZ!Box TR-064 telemetry.",
        }

    marker = f"xsensemon-smoke-{int(time.time())}"
    # Benign tier_0_dhcp_identity syslog line: flows immediately through Vector -> Loki without triggering AI/Telegram alerts
    syslog_msg = (
        f"<134>1 2026-12-15T10:00:00Z smoke-fw dhcpd - - - "
        f"DHCPACK on 192.0.2.254 to 00:00:5e:00:53:ff ({marker}) via smoke0"
    )
    def _send_smoke_udp() -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.sendto(syslog_msg.encode("utf-8"), (vector_host, vector_syslog_port))
        finally:
            sock.close()

    try:
        _send_smoke_udp()
    except OSError as exc:
        return {
            "ok": False,
            "message": f"Failed to send test syslog packet to {vector_host}:{vector_syslog_port}: {exc}",
        }

    from datetime import UTC, datetime, timedelta

    started = time.monotonic()
    deadline = started + 8.0
    resent = False
    while time.monotonic() < deadline:
        # Retry UDP send once after 1.5s in case Vector was mid-SIGHUP reload right after Apply
        if not resent and (time.monotonic() - started) >= 1.5:
            resent = True
            with contextlib.suppress(OSError):
                _send_smoke_udp()
        now = datetime.now(tz=UTC)
        try:
            streams = _query_loki_range(
                loki_url,
                '{app="pfsense", security_tier="tier_0_dhcp_identity"}',
                now - timedelta(minutes=2),
                now + timedelta(minutes=1),
                limit=20,
                timeout=4.0,
            )
            for stream in streams:
                for _, line in stream.get("values", []):
                    if marker in line:
                        return {
                            "ok": True,
                            "message": "Verified UDP 5140 -> Vector VRL -> Loki ingestion pipeline.",
                        }
                    try:
                        parsed = json.loads(line)
                        if parsed.get("client_hostname") == marker:
                            return {
                                "ok": True,
                                "message": "Verified UDP 5140 -> Vector VRL -> Loki ingestion pipeline.",
                            }
                    except json.JSONDecodeError:
                        pass
        except Exception:  # noqa: BLE001
            pass
        time.sleep(0.5)

    return {
        "ok": False,
        "message": "Test packet was sent to Vector, but did not appear in Loki within 8 seconds.",
    }


def send_email_test_message(
    *,
    smtp_host: str,
    smtp_port: int,
    smtp_security: str,
    smtp_username: str,
    smtp_password: str,
    smtp_verify_tls: bool,
    email_from: str,
    email_to: str,
    email_subject_prefix: str = "",
) -> dict[str, Any]:
    """Send a diagnostic SMTP test email and return structured status feedback."""
    clean_host = (smtp_host or "").strip()
    if not clean_host:
        return {"ok": False, "message": "SMTP host is required."}

    security = (smtp_security or "starttls").strip().lower() or "starttls"
    if security not in {"starttls", "ssl", "none"}:
        return {"ok": False, "message": f"Unsupported SMTP security mode '{security}'."}

    try:
        recipients = parse_recipient_list(email_to)
    except ValueError as exc:
        return {"ok": False, "message": str(exc)}
    if not recipients:
        return {"ok": False, "message": "At least one recipient email address is required."}

    effective_from = (email_from or smtp_username).strip()
    if not effective_from:
        return {"ok": False, "message": "Sender address (From) or SMTP username is required."}

    smtp_settings = SMTPSettings(
        host=clean_host,
        port=int(smtp_port or 587),
        security=security,
        username=(smtp_username or "").strip(),
        password=smtp_password or "",
        verify_tls=bool(smtp_verify_tls),
        from_addr=effective_from,
        to_addrs=tuple(recipients),
        subject_prefix=(email_subject_prefix or "").strip(),
        timeout_seconds=15.0,
    )

    try:
        subject, plain_body, html_body = render_test_email(
            subject_prefix=smtp_settings.subject_prefix
        )
        delivered = send_smtp_message(
            smtp_settings,
            subject=subject,
            plain_body=plain_body,
            html_body=html_body,
        )
        masked = ", ".join(mask_email_address(r) for r in delivered)
        return {
            "ok": True,
            "message": f"Test email delivered via {clean_host}:{smtp_settings.port} to {masked}.",
        }
    except smtplib.SMTPAuthenticationError as exc:
        return {
            "ok": False,
            "message": (
                f"SMTP authentication failed ({exc.smtp_code}). "
                "Verify username and password (cloud providers like Gmail, iCloud, and Outlook require an App Password)."
            ),
        }
    except ssl.SSLError as exc:
        return {
            "ok": False,
            "message": f"SMTP TLS/SSL handshake failed: {exc}. Verify port/security mode or disable TLS verification only for self-signed LAN relays.",
        }
    except (smtplib.SMTPException, OSError, ValueError) as exc:
        return {"ok": False, "message": f"SMTP error: {exc}"}

