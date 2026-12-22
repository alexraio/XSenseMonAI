# PfsenseMon — Chronological Project & Knowledge Log

This file is the rolling chronological log (`log.md`) defined by the [LLM Wiki Pattern](SCHEMA.md) and the [Open Knowledge Format (OKF)](https://github.com/GoogleCloudPlatform/knowledge-catalog/blob/main/okf/SPEC.md). To keep session context lightweight, retain only the recent ~15 entries (~25 KB) here and rotate older entries to `wiki/archive/`.

## Archived History

- **[2026-10-23 → 2026-12-15 Log Archive](archive/log-2026-10-to-2026-12-15.md)**:
  - **2026-10 Foundation**: 3-Tier pfSense + Vector + Loki + Python AI Analyzer stack, live `MiniMax-M3` + Telegram E2E verification, GitHub Actions CI, multi-provider/local LLM Structured Output & Apple Silicon benchmarks, `setup.sh` onboarding wizard, RFC 5737 anonymization policy, and `KnownFlowsStore` (`src_ports` + YAGNI SOAR pivot).
  - **2026-11 Lifecycle & Identity**: Identity-aware `Hostname -> MAC -> IP` dynamic DHCP lease tracking (`dhcpd`/`kea`/`dnsmasq`), Onboarding vs. Steady-State (`MONITORING_MODE`) lifecycle, and Double-NAT `PFSENSE_WAN_INTERFACES` classification.
  - **2026-12-03 → 2026-12-15 Expansion**: Rich interface/rule/OUI context, cross-platform Go Endpoint Auditing Agent (Milestone 1 & Windows Milestone 2 + Grafana dashboard), standalone AVM FRITZ!Box TR-064 monitoring, and XSenseMon Web UI (Milestones 1 & 2, zero-Docker-socket hot-reload, Rule Advisor, PTR/OUI enrichment).

---

## [2026-12-16] fix | Web UI Button/Input Width Consistency & Theme-Aligned Select Dropdowns (`feature/web-ui`)

- Resolved two visual polish and browser UI integration issues across the Web UI:
  1. **Button Wrapping, `Input` Width Override & `Generate Key` Consistency ([`Primitives.tsx`](../web/frontend/src/components/ui/Primitives.tsx), [`ProfilePage.tsx`](../web/frontend/src/pages/ProfilePage.tsx))**: Added `shrink-0 whitespace-nowrap [&>svg]:shrink-0` to `Button` so labels/icons never wrap inside fixed-height frames, updated `Input` to omit `w-full` when an explicit Tailwind `w-*` class is supplied (preventing Tailwind v4 `.w-full` cascade overrides on `w-52`, `w-32`, `w-28` fields), and updated the `Personal API Keys` form so `Generate Key` renders at full primary contrast with inline validation/toast feedback.
  2. **Theme-Aligned `<Select>` Dropdowns ([`theme.css`](../web/frontend/src/styles/theme.css), [`Primitives.tsx`](../web/frontend/src/components/ui/Primitives.tsx))**: Replaced unstyled native OS gray `<select>` popups with theme-aware dropdowns supporting both Dark and Light themes (`--bg-surface`, `--bg-surface-hover`, `--accent-soft`, `--border-strong`, `--shadow-popover`), using native CSS customizable select (`appearance: base-select`, `::picker(select)`, `::picker-icon`, `::checkmark`) when supported and an automatic `@radix-ui/react-select` fallback (with empty-value sentinel mapping) elsewhere.
- Verified with `npm run typecheck && npm run build` (`tsc --noEmit` + Vite production bundle, CSS tokens intact) and `uv run pytest -q` (`108 passed`).

---

## [2026-12-16] feat | Added Multi-Channel SMTP Email Notifications & On-Demand Report Forwarding (`feature/email-notifications`)

- Added full **Email (SMTP)** notification support alongside Telegram using Python's standard library (`smtplib`, `ssl`, `email.message.EmailMessage`, zero new runtime dependencies):
  1. **Settings Schema & Config ([`shared/runtime_store/settings_schema.py`](../shared/runtime_store/settings_schema.py), [`analyzer/src/config.py`](../analyzer/src/config.py), [`.env.example`](../.env.example))**: Added 12 validated runtime/env settings (`email_enabled`, `smtp_host`, `smtp_port`, `smtp_security` `starttls|ssl|none`, `smtp_username`, Fernet-encrypted `smtp_password`, `smtp_verify_tls`, `email_from`, `email_to`, `email_subject_prefix`, `email_min_severity` `INFO|WARNING|CRITICAL`, `email_enable_raw_fallback`) with CR/LF header injection checks and `log_redaction.py` secret masking.
  2. **SMTP Notifier & Multi-Channel Dispatcher ([`analyzer/src/email_notifier.py`](../analyzer/src/email_notifier.py), [`analyzer/src/notifier.py`](../analyzer/src/notifier.py), [`analyzer/src/main.py`](../analyzer/src/main.py))**: Built `SMTPSettings`, `send_smtp_message()`, HTML-escaped responsive multipart email templates (AI report, raw fallback, onboarding graduation, SMTP test), `EmailNotifier`, and `NotificationDispatcher` (isolating channel failures so an unreachable SMTP server never blocks Telegram).
  3. **Web Backend & Frontend ([`web/backend/discovery_service.py`](../web/backend/discovery_service.py), [`discovery.py`](../web/backend/routers/discovery.py), [`reports.py`](../web/backend/routers/reports.py), [`dashboard.py`](../web/backend/routers/dashboard.py), [`SettingsPage.tsx`](../web/frontend/src/pages/SettingsPage.tsx), [`WizardPage.tsx`](../web/frontend/src/pages/WizardPage.tsx), [`ReportsPage.tsx`](../web/frontend/src/pages/ReportsPage.tsx))**: Added `POST /api/discovery/email/test`, `POST /api/reports/{id}/email` (admin-only with audit logging and custom recipient overrides), SMTP provider quick presets in Settings, Step 4 Wizard email configuration, and the `Send via Email` modal in the Reports viewer.
  4. **Verification**: Added [`tests/test_email_notifications.py`](../tests/test_email_notifications.py) covering SMTP STARTTLS/SSL/LAN relay modes, HTML escaping, header injection rejection, severity filtering, dispatcher isolation, log secret redaction, and Web API RBAC/audit flows. Updated [`wiki/components/ai-analyzer-minimax.md`](components/ai-analyzer-minimax.md), [`wiki/components/web-ui-and-hot-reload.md`](components/web-ui-and-hot-reload.md), and [`README.md`](../README.md).

---

## [2026-12-16] feat | Implemented XSenseBot Web UI AI Assistant & Retired Hermes Skill (`feature/web-ui-chatbot`)

- Completed `/grill-me` design lock and centralized interactive SOC Q&A inside the XSenseMon Web UI while retiring the external `hermes_skill/` CLI and `wiki/components/hermes-agent-skill.md`:
  1. **Settings Schema & SQLite Chat Persistence ([`shared/runtime_store/settings_schema.py`](../shared/runtime_store/settings_schema.py), [`shared/runtime_store/db.py`](../shared/runtime_store/db.py))**: Added 7 `chat_*` settings (`chat_enabled`, `chat_allow_readonly`, `chat_use_custom_llm`, `chat_llm_provider`, `chat_llm_base_url`, Fernet-encrypted `chat_llm_api_key`, `chat_llm_model`) plus user-scoped `chat_sessions` and `chat_messages` tables with automatic 30-session pruning per user.
  2. **Native Read-Only SOC Tool Layer ([`web/backend/chat_tools.py`](../web/backend/chat_tools.py))**: Ported per-tier summaries, backward Tier 3 pagination, `inspect_ip`, grouped Tier 1 outbound flows, FRITZ!Box summary/devices/exposure, and GeoIP/ASN + OUI/topology attribution alongside native Endpoint Agents, Network Devices, Active Suppression Rules, SQLite AI Reports, and secret-free `get_system_status` (dynamically scoped by `router_source` and capped at `12,000` chars).
  3. **Multi-Provider SSE Streaming Engine & API ([`web/backend/chat_engine.py`](../web/backend/chat_engine.py), [`web/backend/routers/chat.py`](../web/backend/routers/chat.py), [`web/backend/routers/discovery.py`](../web/backend/routers/discovery.py))**: Built Anthropic/MiniMax (`tool_use`, omitting `temperature` for MiniMax, dropping `thinking` blocks) and OpenAI-compatible (`tool_calls` + stateful `<think>` stripper + HTTP 400 unsupported-tools guidance) streaming loops with prompt-injection guards, RBAC (`admin` + optional `readonly`), per-user `ChatRateLimiter` (`20` req / `5` min), and `POST /api/discovery/chat-llm/test`.
  4. **Xbot-Style Frontend Widget & Settings ([`ChatWidget.tsx`](../web/frontend/src/components/chat/ChatWidget.tsx), [`ChatMarkdown.tsx`](../web/frontend/src/components/chat/ChatMarkdown.tsx), [`App.tsx`](../web/frontend/src/App.tsx), [`SettingsPage.tsx`](../web/frontend/src/pages/SettingsPage.tsx))**: Built persistent bottom-right floating widget (compact/expanded views, `?` capabilities overview, `History`, `New chat`, live tool-call pills, XSS-safe Markdown tables, Stop abort, and `+ Add object` Device/Endpoint/Report picker) plus Settings controls for enabling/RBAC and hybrid separate LLM configuration.
  5. **Live Testing Hardening**: Fixed bare OpenAI/LM Studio `/v1` URL normalization ([`analyzer/src/config.py`](../analyzer/src/config.py), [`web/backend/discovery_service.py`](../web/backend/discovery_service.py)) and HTTP 200 error-body detection, added a true final synthesis pass + `\n\n` round separation + tool-efficiency guidance on `MAX_TOOL_ROUNDS` in `chat_engine.py`, and aligned Endpoint Rule Advisor (`_suggest_endpoint_from_loki` in [`web/backend/loki_reader.py`](../web/backend/loki_reader.py)) to filter out non-alertable routine sockets while displaying real target process/binary names instead of `(*)`.
  6. **Verification**: Migrated CLI analytics tests to `backend.chat_tools`, added [`tests/test_web_ui_chatbot.py`](../tests/test_web_ui_chatbot.py) and Endpoint Rule Advisor tests in [`tests/test_web_ui_m2.py`](../tests/test_web_ui_m2.py), updated [`.github/workflows/ci.yml`](../.github/workflows/ci.yml), [`DESIGN.md`](../DESIGN.md), [`README.md`](../README.md), and `wiki/`, and verified `ruff`, `pytest` (`124 passed`), `tsc && vite build`, and `docker compose build web`.

---

## [2026-12-16] feat | Implemented Bidirectional Cloud LLM Data Anonymization Proxy (`feature/cloud-data-anonymization`)

- Completed `/grill-me` design lock and implemented transparent bidirectional **Cloud LLM Data Anonymization** across both the Python AI Analyzer and XSenseBot Web UI Assistant:
  1. **Shared Privacy Proxy (`analyzer/src/anonymizer.py`, `analyzer/src/config.py`)**: Built `AnonymizationSession` and `StreamingDeanonymizer` plus `is_cloud_llm_endpoint()` (extending `is_local_endpoint()` with `.home.arpa` and RFC 6598 Tailscale CGNAT). Masks private/LAN IPs (`LAN-IP-n`), internal CIDRs (`SUBNET-n`), own public WAN IP (`WAN-IP-n`), hostnames/local domains (`HOST-n`), MACs (`MAC-n`), WWNs (`WWN-n`), emails (`EMAIL-n`), and non-system local usernames/home paths (`USER-n`), while preserving external attacker/destination public IPs, GeoIP/ASN metadata, MAC OUI vendors, interface role labels, and OS system accounts.
  2. **Settings Schema, SQLite Migration & Analyzer Integration (`shared/runtime_store/`, `analyzer/src/`)**: Added `llm_anonymize_cloud_data` (`LLM_ANONYMIZE_CLOUD_DATA`, default `true`), idempotent `ai_reports.anonymized` SQLite column migration, and automatic outbound masking + inbound JSON report restoration in [`analyzer/src/ai_analyst.py`](../analyzer/src/ai_analyst.py) and [`analyzer/src/main.py`](../analyzer/src/main.py).
  3. **XSenseBot Bidirectional Proxy (`web/backend/chat_engine.py`, `web/backend/routers/chat.py`)**: Anonymizes prompts, history, attached objects, and tool outputs outbound; restores tool arguments locally before `execute_tool()`; and incrementally restores split placeholders across Anthropic and OpenAI SSE streams via `StreamingDeanonymizer` so UI traces and SQLite history always retain real values. Automatically bypassed for local LLM endpoints (including hybrid cloud/local setups).
  4. **Web UI Controls & Transparency (`SettingsPage.tsx`, `WizardPage.tsx`, `ChatWidget.tsx`, `ReportsPage.tsx`)**: Added global `Anonymize Data (Cloud Models)` switch with live `Active (Cloud)` / `Bypassed (Local LLM)` badges in Settings and Setup Wizard, `Anonymized` shield indicator in XSenseBot header/help, and `Anonymized` badge on cloud-anonymized AI reports.
  5. **Verification**: Added [`tests/test_cloud_anonymization.py`](../tests/test_cloud_anonymization.py), updated [`README.md`](../README.md), [`wiki/components/ai-analyzer-minimax.md`](components/ai-analyzer-minimax.md), and [`wiki/components/web-ui-and-hot-reload.md`](components/web-ui-and-hot-reload.md), and verified `ruff`, full `pytest` suite, and `tsc && vite build`.

---

## [2026-12-16] feat | Added Per-Message Chat Privacy Indicators & LLM Privacy Audit Log (`feature/cloud-data-anonymization`)

- Extended the Cloud LLM Data Anonymization feature with end-to-end compliance auditing and per-message chat transparency:
  1. **SQLite Privacy Audit & Retention ([`shared/runtime_store/db.py`](../shared/runtime_store/db.py), [`settings_schema.py`](../shared/runtime_store/settings_schema.py), [`analyzer/src/config.py`](../analyzer/src/config.py))**: Added `llm_privacy_audit` table, `privacy_audit_retention_days` (`PRIVACY_AUDIT_RETENTION_DAYS`, default `90`, range `1–3650`), idempotent `ai_reports.privacy_audit_id` and `chat_messages` (`privacy_status`, `anonymization_summary`, `privacy_audit_id`) migrations, and a hard privacy invariant ensuring only sanitized `anonymized` cloud payloads (capped at 32 KB) are ever stored on disk.
  2. **Analyzer & XSenseBot Audit Capture ([`analyzer/src/ai_analyst.py`](../analyzer/src/ai_analyst.py), [`analyzer/src/main.py`](../analyzer/src/main.py), [`web/backend/chat_engine.py`](../web/backend/chat_engine.py), [`web/backend/routers/chat.py`](../web/backend/routers/chat.py))**: Recorded every `analyzer` and `xsensebot` LLM call (`anonymized` | `unmasked` | `local`) with SHA-256 payload digest, entity counts, and cross-linked `privacy_audit_id` on reports and chat messages.
  3. **Admin Audit API & Web UI ([`web/backend/routers/privacy_audit.py`](../web/backend/routers/privacy_audit.py), [`PrivacyAuditPayloadModal.tsx`](../web/frontend/src/components/privacy/PrivacyAuditPayloadModal.tsx), `SettingsPage.tsx`, `ChatWidget.tsx`, `ReportsPage.tsx`)**: Added admin-only `GET /api/privacy-audit`, `GET /api/privacy-audit/{id}`, `GET /api/privacy-audit/export?format=json|csv` (with CSV formula-injection neutralization), and `POST /api/privacy-audit/prune`; added **Settings → Privacy Audit** with compliance KPIs, configurable retention days, filters, and exports; and added persistent per-message privacy pills + admin `Inspect payload` modals in XSenseBot and AI Reports.
  4. **Verification**: Extended [`tests/test_cloud_anonymization.py`](../tests/test_cloud_anonymization.py) and verified `ruff`, full `pytest` suite (including wiki anonymization regression), and `tsc && vite build`.

---

## [2026-12-16] roadmap | Future Discussion Backlog: Agents, Web UI UX, Self-Reinforcement, Watchdog, Backup & SQLite Architecture

- Captured seven product and architecture evolution ideas (user + engineering proposals) for future structured brainstorming (`/grill-me`), to be tackled one by one:
  1. **Self-Configuring Endpoint Agents (Server-Assisted Enrollment & Config Pull)**: Enable `pfsensemon-agent` to request installation/enrollment and declarative configuration from the XSenseMon server (replacing manual per-host YAML/token setup while preserving strict security boundaries such as short-lived enrollment tokens, per-agent credentials, TLS fingerprint verification, and allowlisted non-executable config schemas).
  2. **Contextual Web UI Documentation via Tooltips (Xormon-Style)**: Add concise, accessible inline tooltips/popovers (`?` triggers supporting hover, click, and keyboard focus) across Web UI menu entries, operational concepts (e.g., Onboarding vs. Steady-State, Tier 1/2/3, Rule Advisor, Cloud Anonymization, Privacy Audit), and critical settings to reduce cognitive load for non-SOC users.
  3. **Log-Driven Self-Reinforcement & Improvement Proposals**: Introduce a bounded, Human-in-the-Loop self-audit loop that analyzes aggregated operational logs, unparsed syslog patterns, recurring false positives, suppression trends, and LLM performance metrics to surface concrete tuning and project improvement proposals (never auto-mutating security rules or code without explicit administrator approval).
  4. **1-Click AI Report Feedback (`True Positive` / `False Positive` / `Noisy`)**: Persist lightweight human feedback labels on stored AI reports in SQLite to measure local vs. cloud LLM precision over time, improve Rule Advisor calibration, and provide grounded ground-truth signals for log-driven self-reinforcement.
  5. **Telemetry Silence Watchdog ("Dead Man's Switch")**: Add deterministic Zero-Token health alerting when router syslog ingestion goes silent beyond a configured threshold, Vector encounters sustained pipeline/buffer errors, or an enrolled `pfsensemon-agent` unexpectedly stops reporting heartbeats.
  6. **1-Click Encrypted Backup & Restore (Web UI)**: Provide atomic, passphrase-protected export/import archives covering `xsensemon.db`, `config/known_*.json`, and critical runtime state (never exporting `.secret.key` in plaintext) to simplify disaster recovery and host migration on Raspberry Pi / NAS setups.
  7. **SQLite Single-Writer Pattern & JSON State Consolidation**: Evaluate consolidating fragmented runtime JSON state (e.g., `dhcp_leases.json`) into `xsensemon.db` and routing SQLite writes through a single owner service (`web` internal API) to eliminate cross-container WAL locking contention and safely support NFS/SMB mounts or multi-host topologies without introducing PostgreSQL.

---

## [2026-12-17] refactor | Implemented SQLite Single-Writer Pattern & Full JSON State Consolidation (`refactor/sqlite-single-writer`)

- Completed `/grill-me` design alignment and refactored runtime persistence so `web` is the exclusive SQLite owner (`app_data` and `.secret.key` live solely inside `xsensemon-web`):
  1. **Internal Single-Writer API & Fail-Closed Auth ([`shared/runtime_store/internal_auth.py`](../shared/runtime_store/internal_auth.py), [`shared/runtime_store/client.py`](../shared/runtime_store/client.py), [`web/backend/internal_app.py`](../web/backend/internal_app.py), [`web/backend/server.py`](../web/backend/server.py))**:
     - Added Docker-internal FastAPI app on port `8081` (unpublished on host) sharing one `RuntimeStore` instance and `RLock` with public HTTP (`8080`) / HTTPS (`8443`).
     - Added auto-generated Bearer token on dedicated `internal_auth` volume (RW on `web`, RO on `analyzer` and `fritzbox-collector`; optional `INTERNAL_API_TOKEN` override) and `RuntimeStoreClient` drop-in with transient `502`/`503`/`504` retries.
  2. **Consolidated SQLite Schema & One-Shot Migration ([`shared/runtime_store/db.py`](../shared/runtime_store/db.py), [`web/backend/app.py`](../web/backend/app.py))**:
     - Added `runtime_state_blobs` (`dhcp_leases`, `scheduler_state`, `dedup_cache`, `fritzbox_collector_state`) and `suppression_rules` (`flow`, `endpoint`, `fritzbox`) + monotonic `rules_version`.
     - Added idempotent one-shot `migrate_legacy_json_state()` importing legacy state read-only and renaming migrated `config/known_*.json` to `*.json.migrated` post-commit.
  3. **Dual-Backend Service Adapters & Stateless Worker Containers ([`analyzer/src/`](../analyzer/src/main.py), [`fritzbox-collector/`](../fritzbox-collector/fritzbox_collector/main.py), [`docker-compose.yml`](../docker-compose.yml))**:
     - Updated `DeviceIdentityStore`, `SchedulerState`, `DeduplicationCache`, `KnownFlowsStore`, `KnownEndpointRulesStore`, `KnownFritzBoxRulesStore`, `FritzBoxStateDiffEngine`, and `AnonymizationSession` to use `runtime_store` when configured while preserving standalone file fallback for CLI and `docker-compose.fritzbox.yml`.
  4. **Rules Export/Import JSON & Tests ([`web/backend/routers/rules.py`](../web/backend/routers/rules.py), [`RulesPage.tsx`](../web/frontend/src/pages/RulesPage.tsx), [`tests/test_single_writer_and_state.py`](../tests/test_single_writer_and_state.py))**:
     - Added `GET /api/rules/export` and `POST /api/rules/import` (merge/replace with Pydantic + catch-all validation, RBAC, audit logging) plus UI modal controls.
     - Verified `ruff`, full `pytest` suite (`142 passed`, including wiki anonymization regression), `tsc --noEmit && vite build`, and `docker compose config -q`.

---

## [2026-12-17] feat | Implemented 1-Click Encrypted Backup & Restore (`feature/encrypted-backup-restore`)

- Completed `/grill-me` design lock and implemented portable AEAD-encrypted backup & disaster-recovery restore across `shared/runtime_store/` and `web/`:
  1. **Encrypted Archive Engine ([`shared/runtime_store/backup.py`](../shared/runtime_store/backup.py))**:
     - Built `.xsb` (`XSB1`) format using `hashlib.scrypt` (`N=32768`) + `AES-256-GCM` with authenticated header AAD, safe tar extraction guards, `db_sha256` & `PRAGMA integrity_check`, and >= 1 active admin enforcement.
     - Supports **Full** (default) and **Config-only** backups; never exports `.secret.key` or active `sessions`, and re-encrypts credentials using the destination host's local `SecretBox` on restore.
     - Atomic online `sqlite3.backup()` restore creates a local `pre_restore_backup.db` safety snapshot, bumps `config_version`/`rules_version`, and resets all tables cleanly.
  2. **Web API & UI ([`web/backend/routers/backup.py`](../web/backend/routers/backup.py), [`EncryptedBackupModals.tsx`](../web/frontend/src/components/backup/EncryptedBackupModals.tsx), [`SettingsPage.tsx`](../web/frontend/src/pages/SettingsPage.tsx), [`BootstrapPage.tsx`](../web/frontend/src/pages/BootstrapPage.tsx))**:
     - Added admin-only `POST /api/system/backup/encrypted/{export|inspect|restore}` plus rate-limited disaster-recovery `POST /api/bootstrap/backup/{inspect|restore}` (locked with `HTTP 409` once any user exists).
     - Added 2-step Inspect → Confirm Restore workflow and post-restore Vector reload, local TLS cert check, and session invalidation.
  3. **Verification ([`tests/test_encrypted_backup.py`](../tests/test_encrypted_backup.py))**:
     - Verified cross-host portability, wrong-passphrase/tamper rejection, `config_only` clean reset, admin RBAC, bootstrap DR locking, `ruff`, full `pytest` suite, and `tsc --noEmit && vite build`.

---

## [2026-12-17] feat | Implemented Telemetry Silence Watchdog — "Dead Man's Switch" (`feature/telemetry-watchdog`)

- Completed `/grill-me` design lock and implemented Zero-Token pipeline & telemetry health monitoring inside `web`:
  1. **Settings, Storage & Vector Health ([`settings_schema.py`](../shared/runtime_store/settings_schema.py), [`db.py`](../shared/runtime_store/db.py), [`vector.yaml`](../config/vector/vector.yaml), [`docker-compose.yml`](../docker-compose.yml))**:
     - Added 7 `watchdog_*` runtime settings, `watchdog_state` state blob namespace, `watchdog_incidents` SQLite table (200-row cap, cleared in `config_only` backups), and Docker-internal Vector API (`0.0.0.0:8686`, `VECTOR_INTERNAL_URL=http://web` -> `http://vector:8686`, unpublished on host).
  2. **Watchdog Engine & Multi-Channel Alerts ([`web/backend/watchdog.py`](../web/backend/watchdog.py), [`web/backend/routers/watchdog.py`](../web/backend/routers/watchdog.py), [`notifier.py`](../analyzer/src/notifier.py), [`email_notifier.py`](../analyzer/src/email_notifier.py))**:
     - Monitors Loki `/ready`, Vector `/health`, `analyzer`/`fritzbox-collector` heartbeats (with configurable grace), router telemetry silence (cold-start safe and cascade-suppressed when Loki is down), and opt-in per-host Endpoint Agents (`PUT /api/watchdog/agents/{host}`).
     - State-based notifications (`firing`, cooldown-gated `reminder`, `recovered` with downtime duration) across Telegram and Email SMTP, plus admin `Check Now` and `Acknowledge`.
  3. **Web UI & Verification ([`DashboardPage.tsx`](../web/frontend/src/pages/DashboardPage.tsx), [`SettingsPage.tsx`](../web/frontend/src/pages/SettingsPage.tsx), [`NetworkPage.tsx`](../web/frontend/src/pages/NetworkPage.tsx), [`tests/test_watchdog.py`](../tests/test_watchdog.py))**:
     - Added Dashboard Watchdog alert banner / active status strip, Settings configuration & incident history table, and per-host Endpoint Agent Watchdog toggle.
     - Verified `ruff`, full `pytest` suite, `tsc --noEmit && vite build`, `docker compose config -q`, and `timberio/vector:0.39.0-alpine validate`.

---

## [2026-12-17] fix | Eliminated Dual Uvicorn Watchdog Execution, Added Incident Dedup, and Pinned Vector API Bind (`fix/watchdog-dedup-and-vector-api`)

- Fixed two production issues uncovered during live browser UI testing on `http://localhost:8080`:
  1. **Dual Uvicorn Lifespan & Incident Deduplication ([`web/backend/server.py`](../web/backend/server.py), [`web/backend/app.py`](../web/backend/app.py), [`shared/runtime_store/db.py`](../shared/runtime_store/db.py), [`web/backend/watchdog.py`](../web/backend/watchdog.py))**:
     - Added `lifespan="off"` on the secondary HTTPS Uvicorn listener and an `asyncio.Lock` ref-counted lifespan guard in `create_app()` so `TelemetryWatchdog` starts strictly once.
     - Added atomic per-`check_key` active incident deduplication in `open_watchdog_incident()` plus `resolve_watchdog_incidents_by_check_key()` self-healing on recovery/cleanup.
  2. **Vector 0.39.0 API Bind Address ([`docker-compose.yml`](../docker-compose.yml))**:
     - Added `VECTOR_API_ENABLED=true` and `VECTOR_API_ADDRESS=0.0.0.0:8686` to `services.vector.environment` so container startup binds `0.0.0.0:8686` reliably without SIGHUP reload bind drift.
  3. **Verification ([`tests/test_watchdog.py`](../tests/test_watchdog.py))**:
     - Added unit/regression tests for incident deduplication & multi-row recovery self-healing, nested lifespan singleton guard, `lifespan="off"` HTTPS config, and Compose env assertions.

---

## [2026-12-17] design | Archived Backlog Item 4 (1-Click AI Report Feedback) as YAGNI & High Self-Blinding Risk

- Evaluated **Backlog Item 4 (`True Positive` / `False Positive` / `Noisy` 1-click report feedback)** during a `/grill-me` review and intentionally declined to implement it:
  - Allowing non-SOC users to click ambiguous SIEM verdicts (`Noisy`/`False Positive`) to steer Rule Advisor or future self-reinforcement introduces click-fatigue and self-blinding risks, while steady-state homelab report counts are too small for statistically meaningful per-model precision comparisons.
  - Existing `Review & Suppress` (with explicit pattern inspection and broad-wildcard warnings) plus read-only **XSenseBot** investigation provide a safer workflow. Documented in Section 18.1 of [`DESIGN.md`](../DESIGN.md).

---

## [2026-12-17] feat | Implemented Contextual Web UI Documentation via Tooltips (`feature/contextual-tooltips`)

- Completed `/grill-me` design lock for **Backlog Item 2 (Contextual Web UI Documentation via Tooltips)** and implemented surgical, accessible in-app documentation across all primary Web UI views:
  1. **Centralized Help Registry & Conditional Polyfills ([`helpContent.ts`](../web/frontend/src/lib/helpContent.ts), [`webPlatformPolyfills.ts`](../web/frontend/src/lib/webPlatformPolyfills.ts), [`main.tsx`](../web/frontend/src/main.tsx))**:
     - Authored typed `NAV_TOOLTIPS` (19 single-line navigation hints) and `HELP_TOPICS` (32 operational concepts and critical settings in plain English with optional `Caution` callouts and RFC 1918/5737 `Example` snippets).
     - Installed `@oddbird/popover-polyfill`, `invokers-polyfill`, `interestfor`, and `@oddbird/css-anchor-positioning` loaded strictly via feature-detected dynamic `import()` plus a Safari `beforetoggle` `hint -> auto` guard.
  2. **Native Popover + Anchor Positioning Components ([`HelpTooltip.tsx`](../web/frontend/src/components/ui/HelpTooltip.tsx), [`theme.css`](../web/frontend/src/styles/theme.css), [`Primitives.tsx`](../web/frontend/src/components/ui/Primitives.tsx), [`AppShell.tsx`](../web/frontend/src/components/layout/AppShell.tsx))**:
     - Implemented `NavTooltip` (`popover="hint"` + `interestfor`, 300ms hover/focus delay, 0ms across adjacent `.xsm-nav-group` items) on topbar and sidebar navigation, and click-only `HelpPopover` (`?` trigger with `popover="auto"` + `commandfor="toggle-popover"`, focus-return close button, Dark/Light theme tokens, and CSS `position-area` / `anchor()` positioning).
     - Added optional `helpTopic` prop on `KeyValueRow` and wired tooltips across `DashboardPage.tsx`, `NetworkPage.tsx`, `ReportsPage.tsx`, `RulesPage.tsx`, `SettingsPage.tsx`, and `WizardPage.tsx`.
  3. **Verification ([`tests/test_contextual_tooltips.py`](../tests/test_contextual_tooltips.py))**:
     - Added automated tests verifying zero dangling/orphan `HELP_TOPICS` and `NAV_TOOLTIPS` keys, RFC 1918/5737 IP/secret safety, feature-detected polyfill imports, and CSS/component contracts.
     - Verified `npm run typecheck && npm run build`, `ruff check .`, full `pytest -q` suite (157 passed, including wiki anonymization & lint), and `docker compose config -q`.

---

## [2026-12-17] fix | Unified Global Whitelists into Detection Settings & Fixed CIDR / Port Whitespace Bugs (`fix/unify-whitelists-and-validation`)

- Completed `/grill-me` design lock to eliminate duplicate UI configuration and silent filter bugs across Vector, Analyzer, and Web UI:
  1. **Vector VRL & Settings Validation ([`config/vector/vector.yaml`](../config/vector/vector.yaml), [`shared/runtime_store/settings_schema.py`](../shared/runtime_store/settings_schema.py))**:
     - Fixed `WHITELIST_OUTBOUND_PORTS` VRL parsing in `parse_pfsense` to strip whitespace before splitting on `,`, preventing spaced port lists (e.g., `"53, 80, 443"`) from bypassing Vector early-drop rules.
     - Added canonical validation and normalization in `validate_settings_updates()` for `whitelist_outbound_ports` (`1–65535`, deduplicated, no spaces), `whitelist_external_ips` (`ipaddress.ip_network` validation for IPs and CIDRs), and `whitelist_internal_ips` (whitespace/duplicate cleanup preserving hostnames/MACs).
  2. **Real CIDR Matching in Analyzer ([`analyzer/src/filter_engine.py`](../analyzer/src/filter_engine.py))**:
     - Updated `ZeroTokenFilterEngine` to parse and match IPv4/IPv6 CIDR networks (alongside exact IPs, hostnames, and MACs) for both `whitelist_external_ips` (Tier 1/2/3) and `whitelist_internal_ips` (strictly limited to allowed `outbound_uncommon_port` `pass` flows).
  3. **Inline `whitelist_flows` Migration & Unified UI ([`rules.py`](../web/backend/routers/rules.py), [`app.py`](../web/backend/app.py), [`discovery.py`](../web/backend/routers/discovery.py), [`RulesPage.tsx`](../web/frontend/src/pages/RulesPage.tsx), [`SettingsPage.tsx`](../web/frontend/src/pages/SettingsPage.tsx), [`helpContent.ts`](../web/frontend/src/lib/helpContent.ts))**:
     - Implemented idempotent one-shot migration (`migrate_inline_whitelist_flows_to_store`) on Web startup and `.env` import, converting valid `whitelist_flows` entries into editable `Known Flows` rules in SQLite while keeping `PUT /api/rules/whitelists` intact for API compatibility.
     - Removed the duplicate **Rules → Global Whitelists** tab/sidebar entry and centralized **Whitelisted Outbound Ports** + **Trusted External IPs / CIDRs** (plus a conditional clear banner when legacy `whitelist_internal_ips` is set) under **Settings → Detection & Lifecycle** with dedicated `HelpPopover` topics.
  4. **Verification ([`tests/test_whitelists_unification.py`](../tests/test_whitelists_unification.py), [`tests/test_contextual_tooltips.py`](../tests/test_contextual_tooltips.py))**:
     - Verified `npm run typecheck && npm run build`, `ruff check .`, `pytest -q` (161 passed, including wiki lint & anonymization), `docker compose config -q`, and `timberio/vector:0.39.0-alpine validate`.

---

## [2026-12-17] lint | Rotated Project Log to `wiki/archive/` for Context Efficiency

- Rotated 36 chronological entries (`2026-10-23` through `2026-12-15`) into [`wiki/archive/log-2026-10-to-2026-12-15.md`](archive/log-2026-10-to-2026-12-15.md), removing the duplicate `2026-12-04` Endpoint Agent Milestone 1 block and preserving all `2026-12-16`–`2026-12-17` entries verbatim.
- Reduced active [`wiki/log.md`](log.md) size from ~100.8 KB (660 lines) to ~24 KB while updating [`wiki/index.md`](index.md) and [`wiki/SCHEMA.md`](SCHEMA.md) with the log-rotation convention.

---

## [2026-12-18] chore | Added Refactoring Safety Nets: Pyright, WorkerRuntimeStoreProtocol, and Frontend Vitest (`chore/refactor-safety-nets`)

- Completed Mode A read-only architecture & churn survey and executed Branch 1 (`chore/refactor-safety-nets`) in Mode B ahead of modularizing monolithic backend/frontend hotspots:
  1. **Python Static Typechecking ([`pyproject.toml`](../pyproject.toml), [`.github/workflows/ci.yml`](../.github/workflows/ci.yml))**:
     - Configured `pyright` (`typeCheckingMode = "standard"`, Python `3.12`) across `shared`, `web/backend`, `analyzer/src`, and `fritzbox-collector` in both `dev` extras and CI, and added `uv.lock` to [`.gitignore`](../.gitignore).
     - Resolved 9 baseline type issues with zero `# type: ignore` suppressions, including a latent `AttributeError` in [`analyzer/src/email_notifier.py`](../analyzer/src/email_notifier.py) (`FritzBoxAnomalySummary` target fallback from nonexistent `.hostname` to `.src_host or .router_name`), typed private IPv4/IPv6 network constants in [`analyzer/src/anonymizer.py`](../analyzer/src/anonymizer.py), pre-initialized event lists in [`analyzer/src/main.py`](../analyzer/src/main.py), and explicit `os.getenv` narrowing in [`web/backend/app.py`](../web/backend/app.py).
  2. **Single-Writer Parity Contract ([`shared/runtime_store/protocol.py`](../shared/runtime_store/protocol.py), [`tests/test_single_writer_and_state.py`](../tests/test_single_writer_and_state.py))**:
     - Added `@runtime_checkable` `WorkerRuntimeStoreProtocol` covering all 12 worker-facing methods shared by `RuntimeStore` and `RuntimeStoreClient`, enforced statically by `pyright` and verified at runtime by `inspect.signature` parity tests.
  3. **Frontend Vitest & Characterization Tests ([`vitest.config.ts`](../web/frontend/vitest.config.ts), [`src/test/setup.ts`](../web/frontend/src/test/setup.ts), [`src/__tests__/`](../web/frontend/src/__tests__/api.test.ts))**:
     - Added Vitest + `jsdom` + `@testing-library/react` + `@testing-library/jest-dom` + `@testing-library/user-event` and wired `npm run test` into CI.
     - Added characterization tests for [`lib/api`](../web/frontend/src/lib/api/index.ts) (then `api.ts`), [`SettingsPage.tsx`](../web/frontend/src/pages/SettingsPage.tsx), and [`WizardPage.tsx`](../web/frontend/src/pages/WizardPage.tsx).

---

## [2026-12-18] refactor | Split RuntimeStore Monolith into Domain Repositories (`refactor/runtime-store-repositories`)

- Executed Branch 2 of the stabilization roadmap in `codebase-stabilize-and-refactor` Mode B with zero feature, schema, internal API, or `.xsb` backup format changes:
  1. **Public Lock & Backup Helpers ([`shared/runtime_store/db.py`](../shared/runtime_store/db.py), [`shared/runtime_store/backup.py`](../shared/runtime_store/backup.py))**: Added `connect()`, `exclusive_lock()`, `transaction()`, `snapshot_to_file()`, and `restore_from_file()` on `RuntimeStore`, eliminating all 5 `# noqa: SLF001` private-attribute accesses from `backup.py`.
  2. **Cohesive Domain Repositories ([`shared/runtime_store/repos/`](../shared/runtime_store/repos/__init__.py))**: Reduced `db.py` from 2,207 LOC to 946 LOC by extracting [`base.py`](../shared/runtime_store/repos/base.py) (`SQLiteStoreBackend` + `utc_now_iso`), [`auth_repo.py`](../shared/runtime_store/repos/auth_repo.py), [`reports_repo.py`](../shared/runtime_store/repos/reports_repo.py), [`chat_privacy_repo.py`](../shared/runtime_store/repos/chat_privacy_repo.py), [`state_rules_repo.py`](../shared/runtime_store/repos/state_rules_repo.py), [`watchdog_repo.py`](../shared/runtime_store/repos/watchdog_repo.py), and [`legacy_migration.py`](../shared/runtime_store/repos/legacy_migration.py).
  3. **Facade Compatibility & Verification**: Preserved `RuntimeStore` as a 100% backwards-compatible facade (including `WorkerRuntimeStoreProtocol` signature parity). Updated [`wiki/components/web-ui-and-hot-reload.md`](components/web-ui-and-hot-reload.md) and verified `uv run ruff check .`, `uv run pyright`, and `uv run pytest -q` (`163 passed`).

---

## [2026-12-18] refactor | Split SettingsPage Monolith into Domain Section Components (`refactor/settings-page-sections`)

- Executed Branch 3 of the stabilization roadmap in `codebase-stabilize-and-refactor` Mode B with zero feature, UI, CSS, tooltip, or API contract changes:
  1. **Characterization Safety Net ([`SettingsPage.test.tsx`](../web/frontend/src/__tests__/SettingsPage.test.tsx))**: Expanded Vitest coverage from 3 to 10 tests across all six settings sections (Router pfSense discovery & FRITZ!Box view, AI Engine LLM/Assistant tests & reset, Privacy Audit retention/prune, Notifications SMTP presets/test & Telegram auto-detect, Detection legacy internal IP clear, and System Watchdog/TLS actions) using RFC 1918 / RFC 5737 fixtures.
  2. **Cohesive Domain Sections ([`web/frontend/src/components/settings/`](../web/frontend/src/components/settings/types.ts), [`SettingsPage.tsx`](../web/frontend/src/pages/SettingsPage.tsx))**: Reduced `SettingsPage.tsx` from 2,134 LOC to 333 LOC in 6 always-green micro-commits by extracting [`types.ts`](../web/frontend/src/components/settings/types.ts) (16 LOC), [`RouterSettingsSection.tsx`](../web/frontend/src/components/settings/RouterSettingsSection.tsx) (361 LOC), [`AiSettingsSection.tsx`](../web/frontend/src/components/settings/AiSettingsSection.tsx) (384 LOC), [`PrivacyAuditSection.tsx`](../web/frontend/src/components/settings/PrivacyAuditSection.tsx) (351 LOC), [`NotificationsSettingsSection.tsx`](../web/frontend/src/components/settings/NotificationsSettingsSection.tsx) (338 LOC), [`DetectionSettingsSection.tsx`](../web/frontend/src/components/settings/DetectionSettingsSection.tsx) (137 LOC), and [`SystemSettingsSection.tsx`](../web/frontend/src/components/settings/SystemSettingsSection.tsx) (437 LOC).
  3. **Review & Verification**: Passed fresh-context `git diff main...HEAD` review (all `helpTopic`, `HelpPopover`, `tooltipTopic`, `aria-label`, and `placeholder` bindings preserved 1:1 with zero out-of-scope edits), updated [`wiki/components/web-ui-and-hot-reload.md`](components/web-ui-and-hot-reload.md), and verified `npm run typecheck`, `npm run test` (`15 passed`), `npm run build`, `uv run ruff check .`, `uv run pyright`, and `uv run pytest -q` (`163 passed`).

---

## [2026-12-18] refactor | Split Loki Reader & Chat Tools into Transport and Domain Layers (`refactor/loki-and-chat-tools-layer`)

- Executed Branch 4 of the stabilization roadmap in `codebase-stabilize-and-refactor` Mode B (Pattern 3: Transport vs. Domain Enrichment) with zero feature, response schema, LogQL, or API contract changes:
  1. **Characterization Safety Net ([`tests/test_loki_and_chat_tools_refactor.py`](../tests/test_loki_and_chat_tools_refactor.py))**: Added 6 tests (274 LOC) locking `check_loki_ready`, `_query_loki_range`, `backfill_reports_from_loki` idempotency, `chat_tools.query_loki`, `chat_tools.query_loki_paginated` backward pagination, and `chat_tools.execute_tool` error paths using RFC 1918 / RFC 5737 fixtures.
  2. **Consolidated Loki Transport & Domain Modules ([`web/backend/loki/`](../web/backend/loki/__init__.py), [`loki_reader.py`](../web/backend/loki_reader.py))**: Reduced `loki_reader.py` from 1,900 LOC to a 178 LOC backwards-compatible facade (preserving all monkeypatch seams including `socket`) by extracting [`client.py`](../web/backend/loki/client.py) (240 LOC, shared HTTP `/ready` & `/query_range`, stream flattening, pagination, `Protocol` contracts), [`enrichment.py`](../web/backend/loki/enrichment.py) (232 LOC, PTR cache, `load_leases_by_ip`, GeoIP, DHCP/interface helpers), [`overview.py`](../web/backend/loki/overview.py) (572 LOC), [`inventory.py`](../web/backend/loki/inventory.py) (390 LOC), [`explorer.py`](../web/backend/loki/explorer.py) (355 LOC), and [`rule_advisor.py`](../web/backend/loki/rule_advisor.py) (567 LOC).
  3. **Modular Chat Tool Handlers ([`web/backend/chat_tool_handlers/`](../web/backend/chat_tool_handlers/__init__.py), [`chat_tools.py`](../web/backend/chat_tools.py))**: Reduced `chat_tools.py` from 1,508 LOC to a 359 LOC facade + `execute_tool` dispatcher by extracting [`types.py`](../web/backend/chat_tool_handlers/types.py) (366 LOC), [`pfsense.py`](../web/backend/chat_tool_handlers/pfsense.py) (441 LOC), [`fritzbox.py`](../web/backend/chat_tool_handlers/fritzbox.py) (209 LOC), and [`platform.py`](../web/backend/chat_tool_handlers/platform.py) (272 LOC).
  4. **Review & Verification**: Passed fresh-context `git diff main...HEAD` review (zero `# type: ignore`, zero out-of-scope edits), FastAPI `create_app` smoke check (`14` routes, `12` tools), wiki sync ([`web-ui-and-hot-reload.md`](components/web-ui-and-hot-reload.md), [`fritzbox-monitoring.md`](components/fritzbox-monitoring.md)), and `uv run ruff check .`, `uv run pyright` (0 errors, 0 warnings), and `uv run pytest -q` (`169 passed`).

---

## [2026-12-18] refactor | Split Frontend API Client and WizardPage into Domain Modules (`refactor/frontend-api-and-wizard`)

- Executed Branch 5 of the stabilization roadmap in `codebase-stabilize-and-refactor` Mode B with zero feature, UI, CSS, tooltip, or API contract changes:
  1. **Characterization Safety Nets ([`api.test.ts`](../web/frontend/src/__tests__/api.test.ts), [`WizardPage.test.tsx`](../web/frontend/src/__tests__/WizardPage.test.tsx))**: Expanded Vitest coverage from 15 to 25 tests (`api.test.ts`: 4 -> 8 tests covering chunked SSE `streamChatMessage`, `downloadEncryptedBackup`, and query/FormData URL builders; `WizardPage.test.tsx`: 1 -> 7 tests covering legacy `.env` import, pfSense syslog auto-discovery + Docker NAT proxy notice, FRITZ!Box standalone TLS probe, local LLM scan + Cloud Anonymization badge, Telegram + SMTP notifications, and Step 5 smoke test + service sync polling).
  2. **Modular Frontend API Barrel ([`web/frontend/src/lib/api/`](../web/frontend/src/lib/api/index.ts))**: Replaced the 1,083 LOC `lib/api.ts` monolith with [`client.ts`](../web/frontend/src/lib/api/client.ts) (33 LOC), [`system.ts`](../web/frontend/src/lib/api/system.ts) (260 LOC), [`discovery.ts`](../web/frontend/src/lib/api/discovery.ts) (147 LOC), [`security.ts`](../web/frontend/src/lib/api/security.ts) (408 LOC), and [`chatAndPrivacy.ts`](../web/frontend/src/lib/api/chatAndPrivacy.ts) (245 LOC) re-exported through [`index.ts`](../web/frontend/src/lib/api/index.ts) (65 LOC) with zero edits to all 19 `@/lib/api` callers.
  3. **Wizard State & Step Components ([`WizardPage.tsx`](../web/frontend/src/pages/WizardPage.tsx), [`web/frontend/src/components/wizard/`](../web/frontend/src/components/wizard/wizardState.ts))**: Reduced `WizardPage.tsx` from 1,399 LOC to 305 LOC (keeping Step 1 inline per Ousterhout's deletion test) by extracting [`wizardState.ts`](../web/frontend/src/components/wizard/wizardState.ts) (238 LOC), [`RouterNetworkStep.tsx`](../web/frontend/src/components/wizard/RouterNetworkStep.tsx) (372 LOC), [`AiEngineStep.tsx`](../web/frontend/src/components/wizard/AiEngineStep.tsx) (310 LOC), [`NotificationsStep.tsx`](../web/frontend/src/components/wizard/NotificationsStep.tsx) (327 LOC), and [`ReviewApplyStep.tsx`](../web/frontend/src/components/wizard/ReviewApplyStep.tsx) (156 LOC).
  4. **Verification**: Verified `npm run typecheck`, `npm run test` (`25 passed`), `npm run build`, `uv run ruff check .`, `uv run pyright`, and `uv run pytest -q` (including `tests/test_contextual_tooltips.py` and wiki lint/anonymization checks).

---

## [2026-12-19] fix | Dashboard Telemetry Volume 24h/72h Loki Metric Queries

- Fixed right-edge truncation in the Dashboard `Telemetry Volume` chart and under-reported KPI totals on high-volume 24h/72h windows:
  1. **Root Cause**: `fetch_dashboard_overview()` previously ran backward raw log queries with hard caps (`limit=3000` for Tier 3, `2000` for Tier 1+2, `1500` for FRITZ!Box, `1500` for Endpoint). At ~800–1,200 Tier 3 log entries/hour, `limit=3000` only returned the most recent ~3 hours, leaving earlier hours at `0`.
  2. **Loki Metric Range Helper ([`client.py`](../web/backend/loki/client.py), [`__init__.py`](../web/backend/loki/__init__.py), [`loki_reader.py`](../web/backend/loki_reader.py))**: Added `LokiMetricRangeQueryFn`, `query_loki_metric_range()`, and the `_query_loki_metric_range` facade wrapper for `/loki/api/v1/query_range` matrix queries.
  3. **Full-Window Hourly Aggregation ([`overview.py`](../web/backend/loki/overview.py))**: Replaced raw log scans in `fetch_dashboard_overview()` with three `sum_over_time(... | json hit_count="hit_count" | unwrap hit_count | __error__="" [1h])` metric range queries (`step=3600`, shifting step timestamps back 1h to match Loki's `(T - 1h, T]` window) plus a single `limit=1` backward log query for `last_event_at`.
  4. **Verification**: Updated [`tests/test_web_ui_m2.py`](../tests/test_web_ui_m2.py) to verify high-volume 24h/72h bucket totals, `(T - 1h, T]` step alignment, FRITZ!Box/Endpoint series, and `last_event_at`, and smoke-tested live against local Loki 3.0.0.

---

## [2026-12-19] fix | Removed `nohup` Dependency and Added Startup Liveness Check in QNAP Native Installer

- Fixed silent startup failure of [`agent/install/qnap/install-native.sh`](../agent/install/qnap/install-native.sh) on QNAP QTS environments where `nohup` is absent from BusyBox:
  1. **Root Cause**: `install-native.sh` launched `pfsensemon-agent` via `nohup ... > agent.log 2>&1 &` and printed success immediately without checking process liveness, masking `nohup: command not found` inside `agent.log`.
  2. **Installer Hardening ([`agent/install/qnap/install-native.sh`](../agent/install/qnap/install-native.sh))**: Replaced `nohup` with POSIX/bash SIGHUP-ignored background execution (`( trap '' HUP; exec ... </dev/null >> "$LOG_PATH" 2>&1 ) &` + `disown`), added a 1-second `kill -0` startup liveness check printing the last 20 log lines on early exit, switched binary installation to atomic `cp` + `chmod` + `mv -f` (avoiding `ETXTBSY` during upgrades), and separated missing-file vs. directory error diagnostics for `--binary`. Updated the printed `autorun.sh` snippet accordingly.
  3. **Verification ([`tests/test_endpoint_correlation.py`](../tests/test_endpoint_correlation.py))**: Added regression assertions ensuring `install-native.sh` does not reference `nohup`, uses `trap '' HUP` and `kill -0`, and distinguishes directory vs. missing-file `--binary` errors. Verified with `bash -n`, `uv run pytest tests/test_endpoint_correlation.py -q`, and `uv run ruff check tests/test_endpoint_correlation.py`.

---

## [2026-12-19] feat | Automatic Entware Service Management & Uninstall in QNAP Native Installer

- Extended [`agent/install/qnap/install-native.sh`](../agent/install/qnap/install-native.sh) to integrate natively with Entware (`/opt/etc/init.d/rc.unslung`) instead of requiring `autorun.sh` flash partition edits:
  1. **Automatic Entware Init Script (`S99pfsensemon-agent`)**: Detects Entware (`${ENTWARE_INIT_DIR}/rc.unslung`, overridable via `PFSENSEMON_ENTWARE_INIT_DIR` for tests) and installs a POSIX `/bin/sh` service script supporting `start`, `stop`, `restart`, and `status` with PID-file tracking, `/proc/<pid>/cmdline` validation, `trap '' HUP` backgrounding, 1-second startup liveness verification, and graceful `SIGTERM` shutdown with `kill -9` fallback.
  2. **Upgrade & `--uninstall` Safety**: Added `stop_unmanaged_instance()` to stop previously running processes (with or without PID files via `/proc`) prior to atomic binary replacement, plus `--uninstall` to stop the service and remove the binary and Entware init script while preserving `agent.yaml` and `state/`. Retains the non-Entware detached fallback with `autorun.sh` instructions when `rc.unslung` is absent.
  3. **Docs & Verification**: Updated [`agent/README.md`](../agent/README.md) and [`wiki/components/endpoint-agent.md`](components/endpoint-agent.md), added end-to-end Entware lifecycle and non-Entware fallback tests in [`tests/test_endpoint_correlation.py`](../tests/test_endpoint_correlation.py), and verified with `bash -n`, `sh -n`, `pytest`, and `ruff`.

---

## [2026-12-21] design | Locked Standalone Docker Compose Distribution via `/grill-me` (`feature/standalone-compose-distribution`)

- Completed structured `/grill-me` architectural alignment to package XSenseMon as a standalone single-file `docker-compose.yml` deployment (recorded in Section 19 of [`DESIGN.md`](../DESIGN.md)):
  - **Registry, Targets & Loki Packaging (D1, D2, D12)**: Public GHCR (`ghcr.io/alexraio/xsensemon-{web,analyzer,fritzbox-collector,loki}`), multi-arch `linux/amd64` + `linux/arm64` builds for Linux/Raspberry Pi/Portainer/Apple Silicon testing, tiny `xsensemon-loki` wrapper image baking `config/loki/loki-config.yaml` (avoiding Compose `configs: content:` compatibility issues on Portainer), initial version `v0.1.0`.
  - **Compose Split, Env & Naming (D3, D4, D10, D11)**: `docker-compose.yml` becomes standalone (`name: xsensemon`, `image:` only, zero `env_file:` and zero host bind-mounts, 5 managed volumes `xsensemon_*`, Loki bound to `${LOKI_BIND:-127.0.0.1}:${LOKI_HTTP_PORT:-3100}:3100` by default due to `auth_enabled: false`); new `docker-compose.dev.yml` override holds `build:`, `env_file`, and dev bind-mounts. Existing `pfsensemon_*` hosts migrate via `.xsb` Export → Restore (Loki history/Vector state not preserved).
  - **Versioning, Supply Chain & Assets (D5, D8, D9)**: Semver git tags `vX.Y.Z` publish lockstep `X.Y.Z`, `X.Y`, and `latest` tags (omitting `{{major}}`), with SBOM + provenance attestations and blocking Trivy `CRITICAL` (`ignore-unfixed: true`) scan; GitHub Release attaches version-pinned `docker-compose.yml`, 5 static `pfsensemon-agent` binaries, `SHA256SUMS`, and `dashboard-pfsense.json` (`cosign` deferred).
  - **Deprecation & Thin Onboarding (D6, D7)**: Deprecate and remove broken legacy `docker-compose.fritzbox.yml` / `.env.fritzbox.example` / `--isolated` flow (Wizard supports `router_source=fritzbox`); shrink `setup.sh` to a ~100-line thin launcher with `--dev` support.
- Next step: user review and approval of the phased implementation plan (Slices S1–S5) before modifying Compose, CI, scripts, or docs.
- Detailed implementation plan (Slices S1–S5) committed at `docs/plans/standalone-compose-distribution.md` (removed post-release).

---

## [2026-12-22] feat | Implemented Standalone Docker Compose Distribution & Multi-Arch GHCR Release Pipeline (`feature/standalone-compose-distribution`)

- Completed Slices S1–S5 (standalone Compose distribution plan) implementing locked decisions D1–D12:
  1. **S1 — Compose Split & Baked Loki Image (`d73a689`)**: Added [`config/loki/Dockerfile`](../config/loki/Dockerfile) wrapping `grafana/loki:3.0.0`, added `FROM --platform=$BUILDPLATFORM` to [`web/Dockerfile`](../web/Dockerfile), converted [`docker-compose.yml`](../docker-compose.yml) to standalone (`name: xsensemon`, 4 GHCR `image:` references with `${XSENSEMON_VERSION:-latest}`, Loki bound to `${LOKI_BIND:-127.0.0.1}:${LOKI_HTTP_PORT:-3100}:3100`, 5 managed volumes, zero `build:`/`env_file:`/host bind-mounts), extracted [`docker-compose.dev.yml`](../docker-compose.dev.yml), updated CI, and added standalone/dev invariant tests.
  2. **S2 — Local Cold-Start Verification**: Verified all 4 locally built images cold-started from an isolated temp directory containing only `docker-compose.yml` (`loki`/`web` healthy, `/api/health` + `/api/bootstrap/status` OK, `/etc/vector/runtime/vector.yaml` generated, Loki bound strictly to `127.0.0.1:3100`, zero worker `401`/connection errors, 5 `xsensemon_*` volumes created, all 7 legacy `pfsensemon_*` volumes preserved intact). Restored local `pfsensemon` dev stack afterwards.
  3. **S3 — Thin `setup.sh` & Legacy Isolated Stack Removal (`5c78b77`)**: Deleted `docker-compose.fritzbox.yml` and `.env.fritzbox.example`, shrunk [`setup.sh`](../setup.sh) to a 137-line Bash 3.2+ / `shellcheck`-clean thin launcher (`--dev`, `--no-pull`, `--version`, `-h`/`--help`), updated tests and legacy references across docs/wiki.
  4. **S4 — Release Workflow (`9e350cd`)**: Added `workflow_call:` to [`.github/workflows/ci.yml`](../.github/workflows/ci.yml), created [`.github/workflows/release.yml`](../.github/workflows/release.yml) triggered on `v*.*.*` tags (CI reuse, QEMU/Buildx multi-arch `linux/amd64,linux/arm64` matrix for 4 services, blocking Trivy `CRITICAL` scan, SBOM + provenance, `X.Y.Z`/`X.Y`/`latest` tags omitting `{{major}}`, 5 static `pfsensemon-agent` binaries + `SHA256SUMS` + version-pinned `docker-compose.yml` + `dashboard-pfsense.json`), and added `test_release_workflow_invariants()`.
  5. **S5 — Documentation, Wiki & Pre-Push Audit**: Added OKF runbook [`wiki/runbooks/standalone-deployment.md`](runbooks/standalone-deployment.md), updated [`wiki/components/loki-and-grafana.md`](components/loki-and-grafana.md), [`wiki/index.md`](index.md), and [`README.md`](../README.md) (standalone-first Quick-Start and `LOKI_BIND` security notice), audited `git diff main...HEAD` for secrets/public IPs, and ran full Python + frontend verification.
- Pending explicit user confirmation: `git push` to `origin` and initial release tag `v0.1.0` (plus manual GHCR package visibility switch from Private to Public after first publish).

---

## [2026-12-22] refactor | Rename Endpoint Agent to `xsensemon-agent` (`refactor/rename-endpoint-agent-xsensemon`)

- Renamed the cross-platform Go endpoint agent end-to-end from `pfsensemon-agent` to `xsensemon-agent` for naming consistency with the **XSenseMon** standalone distribution (zero breaking changes to Vector/Loki wire schema or Grafana dashboard UID):
  - **Go Module & Entrypoint**: Renamed `agent/cmd/pfsensemon-agent/` → [`agent/cmd/xsensemon-agent/`](../agent/cmd/xsensemon-agent/main.go), updated [`agent/go.mod`](../agent/go.mod) (`github.com/alexraio/xsensemon/agent`) and all 24 Go files' imports, updated `DefaultStateDir` paths (`xsensemon-agent` / `XSenseMonAgent`), and added `XSENSEMON_*` env var lookups with backward-compatible `PFSENSEMON_*` fallbacks in [`agent/internal/config/config.go`](../agent/internal/config/config.go) and [`agent/internal/discovery/discover.go`](../agent/internal/discovery/discover.go).
  - **Build, Container & OS Installers**: Updated [`agent/build.sh`](../agent/build.sh), [`agent/Dockerfile.qnap`](../agent/Dockerfile.qnap), [`agent/agent.example.yaml`](../agent/agent.example.yaml), [`agent/README.md`](../agent/README.md), and all 4 OS installers (`com.xsensemon.agent.plist`, `xsensemon-agent.service`, `S99xsensemon-agent` with `XSENSEMON_ENTWARE_INIT_DIR` fallback, `docker-compose.qnap.yml`, and Windows `XSenseMonAgent` Scheduled Task).
  - **CI/Release, App, Tests & Wiki**: Updated [`.github/workflows/ci.yml`](../.github/workflows/ci.yml), [`.github/workflows/release.yml`](../.github/workflows/release.yml), analyzer/backend/frontend copy & snippets, tests, [`README.md`](../README.md), and OKF wiki pages.
- Note for existing `v0.1.0` endpoint hosts: uninstall the old `pfsensemon-agent` service and reinstall `xsensemon-agent` (`v0.1.1+`); historical Loki logs remain untouched.

---

## [2026-12-22] fix | Distroless Loki Static Healthcheck Binary (`fix/loki-distroless-healthcheck`)

- Fixed `xsensemon-loki` staying permanently `unhealthy` after upgrading to the distroless `grafana/loki:3.6.24` image (which has no `/bin/sh` or `wget`), blocking `web`, `vector`, `analyzer`, and `fritzbox-collector` startup:
  - **Static Go Healthcheck ([`config/loki/healthcheck.go`](../config/loki/healthcheck.go), [`config/loki/Dockerfile`](../config/loki/Dockerfile))**: Added a two-stage build using `golang:1.26-alpine` (`CGO_ENABLED=0`, cross-compiled with `TARGETOS`/`TARGETARCH`, `-trimpath -ldflags="-s -w"`) producing `/usr/local/bin/healthcheck` inside the distroless `grafana/loki:3.6.24` image to probe `http://127.0.0.1:3100/ready` (3s timeout, HTTP 200 required).
  - **Compose & Tests ([`docker-compose.yml`](../docker-compose.yml), [`tests/test_single_writer_and_state.py`](../tests/test_single_writer_and_state.py))**: Switched `services.loki.healthcheck` from `CMD-SHELL` + `wget` to `["CMD", "/usr/local/bin/healthcheck"]` with `start_period: 20s`, and added invariant assertions preventing `wget` regression.
  - **Wiki ([`wiki/components/loki-and-grafana.md`](components/loki-and-grafana.md))**: Documented the baked static healthcheck binary.

---

## [2026-12-22] docs | Streamline agent README around GitHub Release binaries

- Rewrote [`agent/README.md`](../agent/README.md) as a concise operator guide prioritizing prebuilt binaries and `SHA256SUMS` from GitHub Releases over local compilation (`./agent/build.sh` kept as optional source build) and token management via Web UI `/network`.
- Documented per-tag installer downloads including required sibling unit/plist files for Linux (`xsensemon-agent.service`) and macOS (`com.xsensemon.agent.plist`), upgrade/token-rotation steps, and trimmed outdated `.env`/`docker compose up --build` setup instructions.
- Updated [`wiki/components/endpoint-agent.md`](components/endpoint-agent.md) with a Distribution section and refreshed [`wiki/index.md`](index.md) to include Windows and GitHub Releases distribution.
