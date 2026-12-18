---
type: Component
title: XSenseMon Web UI & Zero-Docker-Socket Hot-Reload Control Plane
description: Dedicated FastAPI + React/TypeScript Web UI providing first-run Admin bootstrap, guided auto-discovery wizard (including pfSense + upstream FRITZ!Box Double-NAT DMZ), encrypted SQLite runtime configuration, and automatic hot-reload across Vector, Analyzer, and FRITZ!Box Collector.
resource: web/backend/app.py
tags:
  - web-ui
  - fastapi
  - react
  - hot-reload
  - sqlite
  - autodiscovery
  - anonymization
  - privacy-audit
timestamp: 2026-12-18T14:00:00Z
---

# XSenseMon Web UI & Zero-Docker-Socket Hot-Reload Control Plane

The **XSenseMon** Web UI (`web/`) provides a clean, utilitarian control plane inspired by Xormon and TrueNAS so non-expert users can deploy, bootstrap, configure, and monitor the stack from a browser with zero manual `.env` editing or container restarts.

## Architecture & Hot-Reload Flow

1. **Single-Writer Encrypted SQLite Runtime Store ([`db.py`](../../shared/runtime_store/db.py), [`repos/`](../../shared/runtime_store/repos/__init__.py), [`internal_app.py`](../../web/backend/internal_app.py), [`client.py`](../../shared/runtime_store/client.py))**:
   - `web` is the sole owner of `/app/data/xsensemon.db` (SQLite WAL) and `/app/data/.secret.key`, exposing an internal-only FastAPI app on Docker-internal port `8081` (never published to the host) authenticated fail-closed via an auto-generated Bearer token on the `internal_auth` volume (RW on `web`, RO only on `analyzer` and `fritzbox-collector`, optional `INTERNAL_API_TOKEN` env override).
   - `RuntimeStore` (`shared/runtime_store/db.py`) manages SQLite/WAL connections, `RLock` transactions, schema/migrations, settings CRUD, and public backup snapshot/restore helpers (`exclusive_lock`, `snapshot_to_file`, `restore_from_file`), while acting as a backwards-compatible `WorkerRuntimeStoreProtocol` facade delegating domain persistence to cohesive repositories under `shared/runtime_store/repos/` ([`auth_repo.py`](../../shared/runtime_store/repos/auth_repo.py), [`reports_repo.py`](../../shared/runtime_store/repos/reports_repo.py), [`chat_privacy_repo.py`](../../shared/runtime_store/repos/chat_privacy_repo.py), [`state_rules_repo.py`](../../shared/runtime_store/repos/state_rules_repo.py), [`watchdog_repo.py`](../../shared/runtime_store/repos/watchdog_repo.py), and [`legacy_migration.py`](../../shared/runtime_store/repos/legacy_migration.py)).
   - `xsensemon.db` consolidates settings, users/sessions, reports, chat history, privacy audits, machine runtime state blobs (`runtime_state_blobs`: `dhcp_leases`, `scheduler_state`, `dedup_cache`, `fritzbox_collector_state`), and suppression rules (`suppression_rules` + monotonic `rules_version`).
   - On startup, `RuntimeStore.migrate_legacy_json_state()` performs an idempotent one-shot import from legacy `analyzer_state` / `fritzbox_state` volumes and renames migrated `config/known_*.json` files to `*.json.migrated`.
   - Secrets (`ANTHROPIC_API_KEY`, `LLM_API_KEY`, `TELEGRAM_BOT_TOKEN`, `SMTP_PASSWORD`, `FRITZBOX_PASSWORD`, `ENDPOINT_INGEST_TOKEN`, `FRITZBOX_INGEST_TOKEN`) are encrypted at rest using Fernet (`SecretBox` with `0600` `/app/data/.secret.key`) and masked in all API responses.
   - Every configuration change atomically increments `config_version` and records an audit entry; `analyzer` and `fritzbox-collector` consume updates seamlessly via `RuntimeStoreClient` (with local SQLite/JSON fallback for standalone CLI and `docker-compose.fritzbox.yml`).

2. **Vector Live Pipeline Reload ([`vector_renderer.py`](../../shared/runtime_store/vector_renderer.py))**:
   - `config/vector/vector.yaml` remains untouched as the canonical template.
   - Whenever Vector-facing settings change (`PFSENSE_WAN_INTERFACES`, `WHITELIST_OUTBOUND_PORTS`, or ingest tokens), `web` atomically renders `/app/runtime/vector.yaml` via `.vector.yaml.tmp` + `fsync` + `os.replace`.
   - `vector` runs with `--watch-config --config-dir /etc/vector/runtime`, picking up changes via `SIGHUP` in under 1 second without Docker socket access.

3. **Service Hot-Reload & Standby States**:
   - [`analyzer/src/main.py`](../../analyzer/src/main.py) and [`fritzbox-collector/fritzbox_collector/main.py`](../../fritzbox-collector/fritzbox_collector/main.py) poll `config_version` every 2–3 seconds, hot-reload `AppConfig` / `CollectorConfig`, report live heartbeats + `applied_config_version`, and enter `waiting_setup` or `standby` cleanly when idle.
   - `analyzer` also polls `manual_triggers` so administrators can run an immediate analysis cycle from the Dashboard.

4. **Web Server & Dual HTTP/HTTPS Listeners ([`web/backend/server.py`](../../web/backend/server.py))**:
   - Serves FastAPI REST APIs and the compiled Vite + React + TypeScript + Tailwind SPA (`web/frontend/dist/`) on **HTTP `8080`** and optional **HTTPS `8443`** using a persisted self-signed X.509 certificate ([`tls.py`](../../web/backend/tls.py)).
   - Authentication uses `scrypt` password hashes, `HttpOnly` `SameSite=Lax` session cookies (with dynamic `Secure` flag on HTTPS), `admin`/`readonly` RBAC, personal Bearer API keys (`xsm_...`), Origin/Referer CSRF protection, and per-IP login rate limiting.
   - [`SettingsPage.tsx`](../../web/frontend/src/pages/SettingsPage.tsx) acts as a slim facade (navigation tabs/sidebar, config version status bar, settings save/reset, and shared secret-update modal) delegating each domain tab to dedicated components under `web/frontend/src/components/settings/` ([`types.ts`](../../web/frontend/src/components/settings/types.ts), [`RouterSettingsSection.tsx`](../../web/frontend/src/components/settings/RouterSettingsSection.tsx), [`AiSettingsSection.tsx`](../../web/frontend/src/components/settings/AiSettingsSection.tsx), [`PrivacyAuditSection.tsx`](../../web/frontend/src/components/settings/PrivacyAuditSection.tsx), [`NotificationsSettingsSection.tsx`](../../web/frontend/src/components/settings/NotificationsSettingsSection.tsx), [`DetectionSettingsSection.tsx`](../../web/frontend/src/components/settings/DetectionSettingsSection.tsx), and [`SystemSettingsSection.tsx`](../../web/frontend/src/components/settings/SystemSettingsSection.tsx)).

5. **Portable Encrypted Backup & Restore ([`backup.py`](../../shared/runtime_store/backup.py), [`routers/backup.py`](../../web/backend/routers/backup.py), `EncryptedBackupModals.tsx`)**:
   - **Settings → System** (admin-only) and **BootstrapPage** (disaster recovery when `has_any_user() == False`, locked with `409 Conflict` once bootstrapped and rate-limited) support `.xsb` archives encrypted with `scrypt` (`N=32768`) + `AES-256-GCM` (authenticated header AAD, passphrase `12..256` chars).
   - Supports **Full Backup** (default) and **Config-only** (excluding AI reports, chat sessions/messages, audit logs, and triggers). Never exports `.secret.key` or active `sessions`; re-encrypts secrets with the destination host's local `.secret.key` upon restore.
   - Pre-restore `inspect` validates archive integrity (`db_sha256`, `PRAGMA integrity_check`, >= 1 active admin user) without modifying the live DB; `restore` saves a local `pre_restore_backup.db` safety snapshot, applies an atomic SQLite online `backup()`, bumps `config_version`/`rules_version`, reloads Vector, refreshes local TLS certs, and clears active sessions.

6. **Telemetry Silence Watchdog ("Dead Man's Switch") ([`watchdog.py`](../../web/backend/watchdog.py), [`routers/watchdog.py`](../../web/backend/routers/watchdog.py))**:
   - Runs every 60s inside `web` at 0 LLM tokens, monitoring Loki `/ready`, Vector internal `/health` (`VECTOR_INTERNAL_URL=http://vector:8686`), `analyzer`/`fritzbox-collector` heartbeats (with `watchdog_pipeline_grace_minutes` grace), router telemetry silence (cold-start safe and cascade-suppressed when Loki is down), and **opt-in per-host Endpoint Agents** toggled in `Network → Endpoint Agents`.
   - Persists incidents in SQLite `watchdog_incidents` (200-row cap) and dispatches state-based `firing`, `reminder`, and `recovered` (with downtime duration) alerts across Telegram and Email SMTP. Exposed via Dashboard banner + `Check Now` / `Acknowledge` and **Settings → System** configuration & incident history table.

## Guided Setup Wizard & Double-NAT DMZ Handling

- **1-Click `.env` Migration**: Detects existing `.env` variables passed via Compose (`required: false`) and offers 1-click import without exposing plaintext secrets.
- **Dashboard Telemetry Volume ([`loki_reader.py`](../../web/backend/loki_reader.py), [`loki/`](../../web/backend/loki/__init__.py), `DashboardPage.tsx`)**:
  - `fetch_dashboard_overview()` (implemented in [`loki/overview.py`](../../web/backend/loki/overview.py) behind the `loki_reader.py` facade) keys hourly buckets by full UTC ISO hour timestamp (`timestamp`) rather than `HH:00` strings so 24h and 72h ranges remain strictly chronological without wrap-around collisions, while the React Recharts `AreaChart` formats ticks and tooltip ranges in the browser's local timezone.
- **Router & Double-NAT DMZ Discovery ([`discovery_service.py`](../../web/backend/discovery_service.py), [`loki_reader.py`](../../web/backend/loki_reader.py))**:
  - Passive Loki `{app="pfsense"}` inspection (`discover_pfsense_syslog()` in [`loki/overview.py`](../../web/backend/loki/overview.py)) discovers gateway IPs, interfaces, and RFC1918 WAN traffic patterns, while probing an optional upstream FRITZ!Box (`192.168.178.1`).
  - Shared Loki HTTP transport, stream flattening, and backward pagination live in [`loki/client.py`](../../web/backend/loki/client.py), while PTR caching, DHCP identity lookup, GeoIP, and MAC OUI/interface enrichment live in [`loki/enrichment.py`](../../web/backend/loki/enrichment.py); domain queries are separated into [`loki/overview.py`](../../web/backend/loki/overview.py), [`loki/inventory.py`](../../web/backend/loki/inventory.py), [`loki/explorer.py`](../../web/backend/loki/explorer.py), and [`loki/rule_advisor.py`](../../web/backend/loki/rule_advisor.py).
  - When pfSense sits behind an upstream FRITZ!Box in DMZ (`pfsense_double_nat_dmz=true`), `router_source` stays `pfsense`, `<wan_iface>:WAN:<dmz_subnet>` context is preserved, and `fritzbox-collector` remains in **Standby**.
- **LLM, Telegram & Email (SMTP) Auto-Discovery**: Probes local Ollama (`11434`) and LM Studio (`1234`), validates cloud/local LLM connections, verifies Telegram bots + `/getUpdates` `chat_id`, and configures optional SMTP email alerts (`STARTTLS`/`SSL`/LAN relay, provider presets, `POST /api/discovery/email/test`, and severity threshold filtering) while still supporting **Web UI-only** operation when notifications are disabled.

## Milestone 2 Operations (Rules, Reports Suppress, Network & Event Explorer)

- **Suppression Rules CRUD, Export/Import & Rule Advisor ([`rules.py`](../../web/backend/routers/rules.py), `RulesPage.tsx`, `RuleEditorModal.tsx`)**:
  - `web/Dockerfile` copies `analyzer/src/` so `KnownFlowsStore`, `KnownEndpointRulesStore`, and `KnownFritzBoxRulesStore` remain single-source-of-truth across API and analyzer, backed by SQLite `suppression_rules` (`rules_version` hot-reload) while retaining JSON file fallback for standalone CLI.
  - Supports toggling enabled state, creating/editing (`PUT /api/rules/{kind}/{rule_id}` replacing stale selector-hashed IDs atomically)/deleting rules with catch-all wildcard rejection (`HTTP 400`), **Export JSON** (`GET /api/rules/export`), and **Import JSON** (`POST /api/rules/import` merge/replace). Inline `WHITELIST_FLOWS` entries present in SQLite or imported `.env` files are migrated one-shot into editable `Known Flows` rules (`migrate_inline_whitelist_flows_to_store`), while `PUT /api/rules/whitelists` remains available as a backward-compatible API alias.
  - Global outbound port (`Whitelisted Outbound Ports`) and external IP/CIDR (`Trusted External IPs / CIDRs`) exclusions are unified under **Settings → Detection & Lifecycle** (removing the duplicate **Rules → Global Whitelists** tab, with strict `1–65535` port / `ipaddress` CIDR validation, Vector VRL whitespace stripping, real CIDR filtering in `ZeroTokenFilterEngine`, and a conditional clear control if legacy `whitelist_internal_ips` is populated).
  - **Rule Advisor (`GET /api/rules/suggestions?hours=24|168`)**: Aggregates unsuppressed candidates across Known Flows, Endpoint Rules, and FRITZ!Box Rules from recent Loki telemetry + AI reports, surfacing broad-wildcard warnings and opening the **Review & Edit** modal (`RuleEditorModal`) so no rule is saved blindly.
- **Review, Suppress & On-Demand Email from Reports ([`reports.py`](../../web/backend/routers/reports.py), `ReportsPage.tsx`)**:
  - `ai_reports.suggested_rules_json` (migrated idempotently in `RuntimeStore._init_schema()`) stores deterministic suggestions built by [`analyzer/src/main.py`](../../analyzer/src/main.py). Admins review and adjust fields in `RuleEditorModal` (including draft/disabled mode) before persisting via `POST /api/reports/{id}/suppress`.
  - Admins can also forward any stored report on demand via `POST /api/reports/{id}/email` (`Send via Email` modal) to default or custom comma-separated recipients with full audit logging (`report.send_email`).
- **Network Inventory, Endpoint Enrollment & Event Explorer ([`network.py`](../../web/backend/routers/network.py), `NetworkPage.tsx`)**:
  - Merges SQLite-persisted DHCP leases (`runtime_state_blobs['dhcp_leases']`) with bounded Loki queries, fast parallel TTL-cached Reverse DNS (`PTR`) fallback (`0.5s` deadline), MAC OUI vendor enrichment, and `pfsense_interface_context` subnet mapping for LAN device discovery.
  - Exposes connected `pfsensemon-agent` health (`online`/`stale`/`offline`), admin-only token reveal/rotation + per-OS installer snippets, and allowlisted LogQL Event Explorer search (with clean DHCP/auth formatting and Review & Suppress rule creation).


## XSenseBot AI Assistant & Native Read-Only SOC Tool Layer

- **Floating Xbot-Style Widget ([`ChatWidget.tsx`](../../web/frontend/src/components/chat/ChatWidget.tsx), [`ChatMarkdown.tsx`](../../web/frontend/src/components/chat/ChatMarkdown.tsx))**:
  - Mounted persistently in [`App.tsx`](../../web/frontend/src/App.tsx) (bottom-right floating launcher expanding to compact `420px` or `740px` panel) using Dark/Light CSS tokens and XSS-safe pure-React Markdown rendering.
  - Provides live SSE streaming with collapsible tool-call indicators, Stop abort control, dynamic suggested prompts, `?` capabilities overview, SQLite-backed `History` / `New chat`, and `+ Add object` context chips (Network Devices, Endpoint Agents, AI Reports).
- **Native Read-Only Tool Layer ([`chat_tools.py`](../../web/backend/chat_tools.py), [`chat_tool_handlers/`](../../web/backend/chat_tool_handlers/__init__.py))**:
  - Replaces the retired external Hermes CLI by providing 12 strictly read-only tools dynamically filtered by `router_source`: pfSense ([`chat_tool_handlers/pfsense.py`](../../web/backend/chat_tool_handlers/pfsense.py): `get_pfsense_summary` with backward Tier 3 pagination + GeoIP/ASN, `inspect_ip`, `get_outbound_anomalies`), FRITZ!Box ([`chat_tool_handlers/fritzbox.py`](../../web/backend/chat_tool_handlers/fritzbox.py): `get_fritzbox_summary`, `get_fritzbox_devices`, `get_fritzbox_exposure`), and cross-cutting platform tools ([`chat_tool_handlers/platform.py`](../../web/backend/chat_tool_handlers/platform.py): `get_endpoint_agents`, `get_endpoint_audit_summary`, `list_network_devices`, `list_active_suppression_rules`, `get_ai_reports`, and secret-free `get_system_status`), with schemas and `12,000`-character payload truncation in [`chat_tool_handlers/types.py`](../../web/backend/chat_tool_handlers/types.py) exposed via the [`chat_tools.py`](../../web/backend/chat_tools.py) facade.
- **Multi-Provider Streaming Engine & Settings ([`chat_engine.py`](../../web/backend/chat_engine.py), [`chat.py`](../../web/backend/routers/chat.py))**:
  - Supports Anthropic/MiniMax `/v1/messages` (`tool_use`, omitting `temperature` for MiniMax and dropping `thinking` blocks) and OpenAI-compatible `/chat/completions` (`tool_calls` with stateful `<think>` stripping and HTTP 400 unsupported-tool detection).
  - Inherits Analyzer LLM settings by default or uses an independent Fernet-encrypted Assistant LLM configuration (`chat_use_custom_llm`, tested via `POST /api/discovery/chat-llm/test`), gated by `chat_enabled`, `chat_allow_readonly` RBAC, per-user rate limiting (`20` req / `5` min), and 30-session auto-pruning in `chat_sessions` / `chat_messages`.
- **Bidirectional Cloud Privacy Proxy & UI Controls ([`anonymizer.py`](../../analyzer/src/anonymizer.py), `SettingsPage.tsx`, `WizardPage.tsx`, `ChatWidget.tsx`, `ReportsPage.tsx`)**:
  - Controlled globally by `llm_anonymize_cloud_data` (default `true`, exposed in **Settings → AI Engine**, **Setup Wizard Step 3**, and `GET /api/chat/config` with live `Active (Cloud)` / `Bypassed (Local LLM)` status badges, even in hybrid Analyzer-cloud + Assistant-local setups).
  - For cloud XSenseBot sessions, user prompts, history, attached objects, and tool outputs are anonymized outbound (`LAN-IP-n`, `WAN-IP-n`, `SUBNET-n`, `HOST-n`, `MAC-n`, `WWN-n`, `EMAIL-n`, `USER-n`), tool arguments are restored locally before `execute_tool()`, and `StreamingDeanonymizer` restores split placeholders in real time across SSE deltas so UI traces, saved SQLite messages, and `ai_reports` (tagged with an `Anonymized` badge) always display real values.
  - **Per-Message Status & Security Auditing Privacy Log ([`privacy_audit.py`](../../web/backend/routers/privacy_audit.py), `PrivacyAuditPayloadModal.tsx`)**:
    - Persists `privacy_status` (`anonymized` | `unmasked` | `local`), `anonymization_summary`, and `privacy_audit_id` on every `chat_messages` assistant row, showing live/historical per-message pills and an admin-only `Inspect payload` modal in both XSenseBot and AI Reports.
    - Stores all LLM calls in SQLite `llm_privacy_audit` (retaining the 32 KB sanitized payload snapshot exclusively for `anonymized` cloud calls and never storing real mapping tables or unmasked payloads), exposed in **Settings → Privacy Audit** with compliance KPIs, configurable `privacy_audit_retention_days` (`1–3650`, default `90`), manual prune, and admin-only JSON/CSV auditor exports.
- **Dual-Listener Server & Watchdog Incident Integrity ([`server.py`](../../web/backend/server.py), [`app.py`](../../web/backend/app.py), [`watchdog.py`](../../web/backend/watchdog.py))**:
  - `server.py` sets `lifespan="off"` on the secondary HTTPS `:8443` Uvicorn config and `create_app()` enforces an `asyncio.Lock` ref-counted lifespan guard so background startup tasks (including `TelemetryWatchdog`) run once per process.
  - `RuntimeStore.open_watchdog_incident()` deduplicates active `'firing'` rows per `check_key`, while `resolve_watchdog_incidents_by_check_key()` heals any pre-existing duplicates atomically on recovery.
- **Contextual Web UI Documentation ([`helpContent.ts`](../../web/frontend/src/lib/helpContent.ts), [`HelpTooltip.tsx`](../../web/frontend/src/components/ui/HelpTooltip.tsx), [`webPlatformPolyfills.ts`](../../web/frontend/src/lib/webPlatformPolyfills.ts))**:
  - Centralizes plain-English `NAV_TOOLTIPS` (hover/focus micro-hints on topbar and sidebar navigation via `popover="hint"` + `interestfor`) and `HELP_TOPICS` (click-only `?` `HelpPopover` cards with `Caution` warnings and `Example` snippets via `popover="auto"` + `commandfor` + CSS Anchor Positioning) across Dashboard, Network, Reports, Rules, Settings, and Setup Wizard, with feature-detected dynamic polyfills.
