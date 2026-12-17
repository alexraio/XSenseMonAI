---
type: Component
title: Python AI Analyzer, Multi-Provider LLM & GeoIP Enrichment
description: Containerized Python 3.12 service performing Zero-Token filtering, Post-Filter GeoIP/ASN enrichment, Multi-Provider LLM analysis (Anthropic/MiniMax, Ollama, OpenAI, OpenRouter), Loki report persistence, and Telegram Bot alerting.
resource: analyzer/src/main.py
tags:
  - python
  - minimax
  - anthropic
  - ollama
  - openrouter
  - geoip
  - telegram
  - analyzer
  - anonymization
  - privacy-audit
timestamp: 2026-12-17T14:30:00Z
---

# Python AI Analyzer, Multi-Provider LLM & GeoIP Enrichment

The `pfsensemon-analyzer` container (`analyzer/`) is the brain of **PfsenseMon**. It runs a periodic evaluation loop (default every 15 minutes, configured in live production at 60 minutes) that queries [Grafana Loki](loki-and-grafana.md), filters events through the [Zero-Token Pre-Filter](../concepts/zero-token-filter.md), enriches anomalous public IPs with GeoIP/ASN metadata, calls the configured LLM provider (**MiniMax / Anthropic**, **Local Ollama**, **OpenAI / LM Studio / vLLM**, or **OpenRouter**), writes the resulting report back to Loki (`security_tier="ai_report"`), and sends a formatted HTML alert via Telegram.

---

## 1. Module Architecture (`analyzer/src/`)

- [`config.py`](../../analyzer/src/config.py) (`AppConfig`): Loads `.env` settings, resolves `LLM_PROVIDER` (`anthropic`, `ollama`, `openai`, `openrouter`), normalizes base URLs via `normalize_anthropic_base_url()` and `normalize_openai_base_url()`, detects local endpoints via `is_local_endpoint()` (including RFC 1918, `.home.arpa`, and RFC 6598 Tailscale CGNAT), and exposes `is_cloud_llm` / `should_anonymize_cloud_data`.
- [`anonymizer.py`](../../analyzer/src/anonymizer.py) (`AnonymizationSession`, `StreamingDeanonymizer`): Bidirectional cloud privacy proxy replacing local IPs (`LAN-IP-n`), internal CIDRs (`SUBNET-n`), own public WAN IPs (`WAN-IP-n`), hostnames/local FQDNs (`HOST-n`), MACs (`MAC-n`), WWNs (`WWN-n`), emails (`EMAIL-n`), and non-system local usernames/home paths (`USER-n`) outbound while restoring real values locally.
- [`models.py`](../../analyzer/src/models.py): Pydantic v2 models (`NormalizedLogEvent`, `GeoIPInfo`, `FilterEvaluationResult`, `AISecurityReport`).
- [`loki_client.py`](../../analyzer/src/loki_client.py) (`LokiClient`): Queries Loki (`query_range`) and pushes AI reports back (`push`).
- [`filter_engine.py`](../../analyzer/src/filter_engine.py) (`ZeroTokenFilterEngine`, `DeduplicationCache`): Threshold evaluation and persistent TTL anti-spam cache.
- [`geoip.py`](../../analyzer/src/geoip.py) (`resolve_geoip_batch`, `enrich_evaluation_with_geoip`): Post-filter batch GeoIP/ASN lookup (`country`, `country_code`, `city`, `isp`, `asn`) triggered only when `should_invoke_ai == True` and `ENABLE_GEOIP=true`.
- [`ai_analyst.py`](../../analyzer/src/ai_analyst.py) (`AnthropicSOCAnalyst` / `SOCAnalyst`, `LLMResponseError`): Multi-provider LLM client with exponential backoff, `<think>...</think>` reasoning tag stripping, fail-fast rejection of empty/truncated reasoning responses, and structured JSON extraction.
- [`notifier.py`](../../analyzer/src/notifier.py) (`TelegramNotifier`, `NotificationDispatcher`): Sends HTML-formatted Telegram alerts with automatic numeric `chat_id` discovery via `getUpdates`, inline GeoIP/ASN labels (`DE · Hetzner · AS24940`), and raw fallback alerts if the LLM API is unreachable; fans out alerts independently across enabled notification channels (`TelegramNotifier` + `EmailNotifier`).
- [`email_notifier.py`](../../analyzer/src/email_notifier.py) (`EmailNotifier`, `SMTPSettings`, `send_smtp_message`): Zero-dependency stdlib SMTP notification client supporting `STARTTLS` (`587`), `SSL/TLS` (`465`), and unauthenticated LAN relays (`25`), responsive HTML + plain-text multipart report templates, `EMAIL_MIN_SEVERITY` filtering (`INFO`/`WARNING`/`CRITICAL`), multi-recipient delivery, and strict CR/LF header injection validation.
- [`scheduler.py`](../../analyzer/src/scheduler.py) (`plan_analysis_windows`, `SchedulerState`, `ModeResolution`): Wall-clock window planning with a persisted cursor (`scheduler_state.json`) that backfills windows missed while the Docker host was suspended, plus automatic `onboarding` $\rightarrow$ `steady` lifecycle resolution (`resolve_active_mode`).
- [`log_redaction.py`](../../analyzer/src/log_redaction.py) (`configure_logging`, `SecretRedactingFilter`, `mask_identifier`): Root logging setup that scrubs Telegram bot tokens and configured API keys from every log record and silences `httpx`/`httpcore` request logs.
- [`network_context.py`](../../analyzer/src/network_context.py) (`parse_interface_context`, `format_rule_tracker`, `is_ip_outside_subnet`, `is_gateway_ip`, `lookup_mac_vendor`): Enriches Tier 1/Tier 2 summaries with interface roles/CIDRs (`PFSENSE_INTERFACE_CONTEXT`), built-in pfSense `rule_tracker` decoding (e.g., `1000000103` → *Default deny IPv4*), out-of-subnet source detection (e.g., transient VPN client or mobile handover packets), gateway target attribution (`PFSENSE_GATEWAY_IPS` + syslog sender `host`), and offline IEEE OUI / LAA randomized MAC labeling.
- [`main.py`](../../analyzer/src/main.py): Daemon loop (`run_scheduled_windows`, `run_analysis_window` → `CycleOutcome`) and CLI (`--once`, `--dry-run`, `--lookback-minutes`, `--reset-dedup`, `--mode`).

---

## 2. Multi-Provider & Local LLM Support (`LLM_PROVIDER`)

1. **`anthropic` (Default — MiniMax & Anthropic Cloud)**:
   - Uses `/v1/messages` via the official `anthropic` SDK (with `httpx` fallback).
   - Default `ANTHROPIC_BASE_URL=https://api.minimax.io/anthropic`, `ANTHROPIC_MODEL=MiniMax-M3` (or `MiniMax-M2.5`).
   - Does not pass `temperature` to `Messages.create()` and filters `response.content` blocks by `type == "text"`.
   - When a reasoning model (e.g., `MiniMax-M4`, extended thinking) exhausts `LLM_MAX_TOKENS` (`stop_reason == "max_tokens"` or empty `text` with `thinking` blocks) or produces truncated JSON, `_parse_json_response()` raises a non-retryable `LLMResponseError` so [`main.py`](../../analyzer/src/main.py) skips pushing a blank report to Loki and immediately dispatches `send_raw_fallback_alert()` on Telegram. Raise `LLM_MAX_TOKENS=8192`–`16384` for cloud reasoning models.
   - Optional `LLM_REASONING_EFFORT` (or `LLM_EFFORT`, values `low`, `medium`, `high`, `xhigh`, `max`) maps to `output_config={"effort": ...}` on Anthropic/MiniMax endpoints (`MiniMax-M3.1`, `MiniMax-M4`, Claude) and `reasoning_effort` on OpenAI/OpenRouter endpoints. When unset (default), the parameter is omitted for full compatibility with `MiniMax-M3` and non-reasoning models; if an endpoint rejects it with HTTP 400, the analyzer logs a warning and retries once without it.
   - `SYSTEM_PROMPT_TEMPLATE` explicitly documents that pfSense `direction="in"` indicates packet ingress on the listed interface, keeping `sub_type` (`outbound_blocked`, `internal_lateral_blocked`, `wan_inbound_block`) as the primary flow-direction signal.
2. **`ollama` (Local Ollama Runtime)**:
   - Uses `/v1/chat/completions` (`LLM_BASE_URL=http://host.docker.internal:11434/v1`, automatically appending `/v1` if omitted).
   - **No API key required**; [`docker-compose.yml`](../../docker-compose.yml) configures `extra_hosts: ["host.docker.internal:host-gateway"]` so the container can reach Ollama on the host.
3. **`openai` (OpenAI Cloud, LM Studio, vLLM, llama.cpp)**:
   - Uses `/v1/chat/completions`. When pointing to a local endpoint (`localhost`, `host.docker.internal`, or RFC1918 IP), no API key is required.
4. **`openrouter` (OpenRouter Multi-Model Gateway)**:
   - Uses `https://openrouter.ai/api/v1/chat/completions` with `HTTP-Referer` and `X-Title: PfsenseMon` headers.
5. **Reasoning `<think>` Block Stripping**:
   - `_parse_json_response()` strips `<think>...</think>` blocks emitted by local or OpenRouter reasoning models (`deepseek-r1`, `qwen3`, etc.) before parsing the JSON report.
6. **OpenAI Strict Structured Output (`json_schema`)**:
   - When using `openai` (or local runtimes like LM Studio / vLLM), requests include `response_format: {"type": "json_schema", "json_schema": {"name": "pfsense_security_report", "strict": true, "schema": ...}}` enforced by `LLM_STRUCTURED_OUTPUT=true`.
   - Includes automatic graceful fallback: if an endpoint rejects `json_schema` with HTTP 400, the request is immediately retried without `response_format`.

---

## 3. Post-Filter GeoIP & ASN Enrichment (`analyzer/src/geoip.py`)

- Executed **only after** `ZeroTokenFilterEngine.evaluate()` sets `should_invoke_ai = True` (preserving 0 external HTTP calls during normal quiet windows).
- Classifies private RFC1918 addresses locally via `ipaddress` without sending them externally.
- Enriches both the JSON payload sent to the LLM (`dst_geoip` / `src_geoip`) and the Telegram alert (`📌 Involved IPs` and Raw Fallback items). Can be disabled via `ENABLE_GEOIP=false`.

---

## 3b. Bidirectional Cloud LLM Data Anonymization (`analyzer/src/anonymizer.py`)

- Enabled by default (`LLM_ANONYMIZE_CLOUD_DATA=true`, controlled via the Web UI **Anonymize Data (Cloud Models)** switch) and **automatically bypassed** when targeting a local LLM endpoint (`ollama`, `localhost`, `host.docker.internal`, RFC 1918, `.local`/`.lan`/`.home.arpa`, or RFC 6598 Tailscale CGNAT).
- **Outbound Masking**: Creates an ephemeral `AnonymizationSession` per cycle pre-seeded from `dhcp_leases.json`, suppression rules, gateways, and configured emails, masking private/LAN IPs (`LAN-IP-1`), internal CIDRs (`SUBNET-1`), own public WAN IP (`WAN-IP-1`), hostnames/local domains (`HOST-1`), MACs (`MAC-1`), WWNs (`WWN-1`), emails (`EMAIL-1`), and non-system usernames/home paths (`USER-1`), while preserving external attacker/destination public IPs, GeoIP/ASN metadata, MAC OUI vendors, interface role labels, and OS system accounts (`root`, `admin`, `SYSTEM`).
- **Local Restoration**: `AnthropicSOCAnalyst.analyze()` restores all placeholders across `title`, `executive_summary`, `key_findings`, `recommended_actions`, and `suspicious_ips` before persisting to Loki/SQLite (with `anonymized=True` and a cross-linked `privacy_audit_id`) or delivering via Telegram/Email.
- **Privacy Audit Trail**: Records each Analyzer cycle in `llm_privacy_audit` (`anonymized`, `unmasked`, or `local`) with SHA-256 hash, category counts, and sanitized payload snapshot (stored exclusively when `privacy_status == "anonymized"`, capped at 32 KB and pruned after `PRIVACY_AUDIT_RETENTION_DAYS`, default `90`).

---

## 4. Telegram `chat_id` Auto-Discovery

If `TELEGRAM_CHAT_ID` is initially set to a non-numeric string (such as the bot's username `demo_pfsense_bot`), `TelegramNotifier._resolve_chat_id()` calls `https://api.telegram.org/bot<TOKEN>/getUpdates` to automatically resolve the user's numeric `chat_id` (e.g., `123456789`).

---

## 5. Sleep-Resilient Scheduling & Gap Backfilling

When the stack runs on Docker Desktop (macOS laptop/desktop), host sleep suspends the Docker VM. Monotonic timers (`time.sleep`) stop advancing during suspension, so the legacy loop (3600 × `sleep(1)`) delayed cycles by the full sleep duration, and because each cycle only inspected the last `ANALYSIS_INTERVAL_MINUTES`, the time in between was **never analyzed** (live incident: ~7 h unanalyzed overnight, including a Tier 1 event).

The daemon now:

1. Schedules cycles against a **wall-clock deadline** (`time.time()`), so a cycle starts immediately after the host wakes up.
2. Persists the end of the last analyzed window in SQLite `runtime_state_blobs` (`scheduler_state`) via the internal Single-Writer `RuntimeStoreClient` (`RUNTIME_API_URL=http://web:8081`), falling back to `scheduler_state.json` in standalone CLI or isolated FRITZ!Box mode.
3. Plans contiguous `interval`-sized windows from the cursor to *now* (`plan_analysis_windows`), bounded by `MAX_CATCHUP_MINUTES` (default `1440`). Small scheduling jitter (< 10% of the interval) is merged into a single window; every window is at least one interval long so per-interval thresholds keep their meaning.
4. Advances the cursor after every analyzed window (including `AI_FAILED`, since the raw fallback alert covered it). A `LOKI_UNAVAILABLE` outcome stops the backfill so the remaining windows are retried on the next cycle. `--dry-run` never moves the cursor; `--lookback-minutes` keeps the legacy fixed-window behaviour.

> Note: backfilling cannot recover syslog packets that never reached Vector while the host was asleep (UDP syslog is not buffered by pfSense). Run the stack on an always-on host to avoid ingestion gaps.

---

## 6. Log Hygiene & Secret Redaction

- `httpx`/`httpcore` loggers are set to `WARNING`: their INFO request lines embedded the full Telegram Bot API URL (`/bot<TOKEN>/sendMessage`).
- A handler-level `SecretRedactingFilter` replaces any Telegram-token-shaped string and the configured `TELEGRAM_BOT_TOKEN`, `SMTP_PASSWORD`, and LLM API keys (≥ 12 chars) with `<REDACTED>` in messages **and** tracebacks.
- Delivery confirmations mask the Telegram chat ID (`******789`) and recipient email addresses (`a***@example.com`).
- The Zero-Token skip message reports the configured provider (`Skipping LLM call (provider=openai, 0 tokens spent)`) instead of always mentioning Anthropic.

---

## 7. Unified Endpoint Correlation & `known_endpoint_rules.json`

When `ENABLE_ENDPOINT_AUDIT=true`, `run_analysis_window()` fetches `{app="endpoint_audit"}` events from Loki and passes them through [`EndpointCorrelationEngine`](../../analyzer/src/correlation_engine.py):
- Updates `DeviceIdentityStore` with endpoint `(host, host_ips, host_macs)` bindings.
- Attaches `ProcessAttribution` (`binary_path`, `pid`, `user`, redacted `cmdline`) to matching pfSense Tier 1 flows.
- Evaluates standalone endpoint anomalies (`auth` brute-force >= `ENDPOINT_AUTH_FAIL_THRESHOLD`, `persistence` baseline deltas, `listen_new` sockets) while suppressing matches in [`KnownEndpointRulesStore`](../../analyzer/src/known_endpoint_rules.py) (`config/known_endpoint_rules.json`) at 0 tokens.
- Bundles overlapping host findings into `CorrelatedIncidentBundle` entries for the LLM and Telegram alerts (with copy-pasteable `Known Endpoint Suppression` snippets).

---

## Related Pages

- [Zero-Token Pre-Filter & Deduplication](../concepts/zero-token-filter.md)
- [Cross-Platform Endpoint Auditing & Cross-Layer Correlation](../concepts/endpoint-audit-and-correlation.md)
- [Cross-Platform Go Endpoint Agent (`pfsensemon-agent`)](endpoint-agent.md)
- [2026-10-23 End-to-End Live Verification](../raw/2026-10-23-e2e-verification-minimax.md)
- [2026-10-24 Local LLM Benchmark & Comparison (LM Studio)](../raw/2026-10-24-local-llm-benchmark.md)
