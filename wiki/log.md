# PfsenseMon — Chronological Project & Knowledge Log

This file is the append-only chronological log (`log.md`) defined by the [LLM Wiki Pattern](SCHEMA.md) and the [Open Knowledge Format (OKF)](https://github.com/GoogleCloudPlatform/knowledge-catalog/blob/main/okf/SPEC.md).

---

## [2026-10-23]brainstorm | Validated 3-Tier Hybrid Architecture & Tool Selection

- Conducted structured brainstorming session to define the pfSense AI security monitoring workflow.
- Selected the [3-Tier Hybrid Monitoring Strategy](concepts/three-tier-hybrid-strategy.md) to solve the "Internet background radiation" problem on the WAN interface while capturing high-value outbound (`LAN -> WAN`) and authentication anomalies.
- Decided to reuse the user's **existing Grafana server** (deploying only Vector + Loki + Python Analyzer in Docker) and integrate with the user's **Hermes Agent** (running on an Ubuntu VM in an isolated VLAN) via a scoped `TCP 3100` firewall rule and a custom Hermes Agent Interactive SOC Skill *(later retired in favor of the built-in Web UI XSenseBot)*.
- Established the mandatory language policy in [`AGENTS.md`](../AGENTS.md): user conversation in Italian, all code and documentation in English.

---

## [2026-10-23] build | Implemented 4-Phase Docker, Vector, Loki, Python & Hermes Stack

- Created [`docker-compose.yml`](../docker-compose.yml), [`.env.example`](../.env.example), [`config/loki/loki-config.yaml`](../config/loki/loki-config.yaml) (30-day retention), and [`config/vector/vector.yaml`](../config/vector/vector.yaml) ([Vector Syslog & VRL Pipeline](components/vector-pipeline.md)).
- Implemented the [Python AI Analyzer](components/ai-analyzer-minimax.md) (`analyzer/src/`) featuring the [Zero-Token Pre-Filter & Deduplication](concepts/zero-token-filter.md) engine, Loki LogQL client, AI SOC analyst, and Telegram Bot notifier with raw statistical fallback.
- Created the zero-dependency Hermes Agent Interactive SOC Skill (`hermes_skill/query_pfsense_loki.py` and `hermes_skill/SKILL.md`, *retired on 2026-12-16*), the Grafana dashboard JSON (`config/grafana/dashboard-pfsense.json`), and the synthetic syslog generator (`scripts/simulate_pfsense_logs.py`).

---

## [2026-10-23] ingest | Added MiniMax Anthropic-Compatible API Support

- Configured [`analyzer/src/config.py`](../analyzer/src/config.py) and [`analyzer/src/ai_analyst.py`](../analyzer/src/ai_analyst.py) to support `ANTHROPIC_BASE_URL` (defaulting to `https://api.minimax.io/anthropic`) and model `MiniMax-M3` / `MiniMax-M2.5`.
- Implemented `normalize_anthropic_base_url()` to strip accidental `/v1` or `/v1/messages` suffixes so both the official `anthropic` Python SDK and the `httpx` fallback work seamlessly.
- Filtered response content blocks by `type == "text"` to ignore `thinking` blocks returned by reasoning models.

---

## [2026-10-23] verify | Live End-to-End Verification (Vector -> Loki -> MiniMax-M3 -> Telegram)

- Launched the Docker stack on macOS Docker Desktop and diagnosed/fixed two live issues:
  1. **Vector VRL Type Safety**: Refined infallible `to_string()` and `is_ipv4()` assignments in [`config/vector/vector.yaml`](../config/vector/vector.yaml) so `vector:0.39.0-alpine` passes healthchecks cleanly.
  2. **MiniMax Parameter & Telegram Auto-Discovery**: Removed the unsupported `temperature` parameter for `MiniMax-M3` in [`analyzer/src/ai_analyst.py`](../analyzer/src/ai_analyst.py) and added automatic numeric `chat_id` discovery via Telegram `getUpdates` in [`analyzer/src/notifier.py`](../analyzer/src/notifier.py).
- Sent synthetic pfSense traffic (5 background noise packets, 65 WAN port-scan packets across 12 ports from `198.51.100.42`, 6 suspicious outbound C2 packets from `192.168.1.145 -> 198.51.100.77:4444`, and 6 SSH/WebGUI auth failures from `203.0.113.99`).
- Verified that Vector compressed the 65 WAN scan packets into 12 aggregated records in Loki, `MiniMax-M3` produced a `CRITICAL` security assessment in Italian (`1055` input tokens / `728` output tokens), stored the report in Loki, and delivered the alert to Telegram (`chat_id=123456789`). See [Raw Verification Snapshot](raw/2026-10-23-e2e-verification-minimax.md).

---

## [2026-10-23] setup | Initialized Git Repository, `uv` Virtual Environment & OKF Wiki

- Initialized Git repository on `main` (`37e33aa`) with `.env` and `.venv/` excluded via [`.gitignore`](../.gitignore).
- Created local Python 3.13 virtual environment (`.venv`) with `uv` and verified all 5 unit tests pass via `.venv/bin/pytest -v`.
- Initialized the `wiki/` knowledge base following Andrej Karpathy's LLM Wiki pattern and Google Cloud's Open Knowledge Format (`okf/SPEC.md`).

---

## [2026-10-23] test-and-ci | Added Pytest Regression Suite, Automated Wiki Linter & GitHub Actions CI

- Created [`tests/test_regressions.py`](../tests/test_regressions.py) covering MiniMax-M3 `temperature`/`thinking` block handling, Telegram `getUpdates` auto-discovery & HTML escaping, Zero-Token strict 0-call guarantee, raw fallback alerting, Loki stream parsing, Vector VRL static checks, and automated OKF Wiki health linting (`lint`).
- Created [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) to run `ruff`, `pytest` (Python 3.12 & 3.13 via `uv`), official Vector VRL config validation (`timberio/vector:0.39.0-alpine validate`), and `docker compose build` on every push and pull request.
- Updated [pfSense Configuration & End-to-End Testing Runbook](runbooks/pfsense-and-e2e-testing.md) and aligned [`README.md`](../README.md) with MiniMax configuration, Telegram `chat_id` auto-discovery, `uv` environment setup, regression tests, GitHub Actions CI, and the OKF `wiki/` structure.

---

## [2026-10-23] tune | Live pfSense Syslog Ingestion & Out-of-State TCP Filter

- Verified live pfSense syslog reception from interfaces `igc0` (WAN) and `igc1` (`192.168.50.0/24` VLAN).
- Identified false-positive Tier 1 alerts caused by out-of-state TCP teardown/keepalive packets (`FPA`, `FA`, `A` without `SYN`) when client sessions expire in pfSense's state table.
- Added VRL filter (`if proto == "tcp" && action == "block" && !contains(tcp_flags, "S") { abort }`) in [`config/vector/vector.yaml`](../config/vector/vector.yaml) and defense-in-depth filtering in [`analyzer/src/filter_engine.py`](../analyzer/src/filter_engine.py), plus regression test coverage in [`tests/test_regressions.py`](../tests/test_regressions.py).

---

## [2026-10-23] ci-fix | Synced Private GitHub Repository & Fixed GitHub Actions CI Workflow

- Created private GitHub repository `alexraio/XSenseMonAI` via GitHub MCP (`create_repository`) and pushed `main`.
- Investigated GitHub Actions Run #1 failure:
  1. Replaced `uv pip install --system -r analyzer/requirements.txt pytest ruff` (which failed on Ubuntu runners when mixing `-r` with positional packages under PEP 668 externally-managed Python) with `actions/setup-python@v5` + `python -m pip install` in [`.github/workflows/ci.yml`](../.github/workflows/ci.yml).
  2. Resolved all 25 Ruff lint findings across `analyzer/`, `hermes_skill/`, `scripts/`, and `tests/` (`UP017` `datetime.UTC`, `I001` import sorting, `SIM103`, `BLE001` specific exception types, and `EXE001` executable script permissions) and configured `[tool.ruff.lint]` in [`pyproject.toml`](../pyproject.toml).
- Verified GitHub Actions Run #2 (`b5ddca1`) passed all 3 jobs (`Python 3.12`, `Python 3.13`, and `Validate Vector VRL & Docker Compose Build`).
- Verified live production cycle (`20:33 -> 21:33 UTC`): 707 events fetched from Loki, 0 false-positive Tier 1 alerts after non-SYN TCP filtering, 7 Tier 3 WAN offenders analyzed by `MiniMax-M3` (`WARNING`) and delivered to Loki and Telegram.
- Logged upcoming roadmap item in [Python AI Analyzer & MiniMax Integration](components/ai-analyzer-minimax.md): **Local LLM provider support** (Ollama / LM Studio / vLLM / OpenAI-compatible local endpoints).

---

## [2026-10-24] enhance | Added Automatic GeoIP & ASN Enrichment to Hermes SOC Skill

- Enhanced `hermes_skill/query_pfsense_loki.py` (`resolve_geoip_batch`) to automatically enrich `summary` (Tier 3 top WAN offenders) and `inspect-ip` with **country, country_code, city, ISP, and ASN** metadata using Python's standard library (`urllib.request` batch POST + `ipaddress` local RFC1918 detection).
- Added `--no-geoip` flag for offline/air-gapped execution and graceful fail-open handling on network timeouts.
- Updated `hermes_skill/SKILL.md`, the Hermes Agent Interactive SOC Skill doc, and regression tests in [`tests/test_regressions.py`](../tests/test_regressions.py).

---

## [2026-10-24] governance | Added Apache License 2.0 (`LICENSE`)

- Added [`LICENSE`](../LICENSE) (Apache License, Version 2.0) in preparation for future open-source release.
- Declared `license = { file = "LICENSE" }` in [`pyproject.toml`](../pyproject.toml) and added a License section to [`README.md`](../README.md).

---

## [2026-10-24] sanitize | Sanitized PII & Hardened Gitignore for Public Readiness

- Replaced personal Telegram chat ID and bot username across [`README.md`](../README.md), [`tests/test_regressions.py`](../tests/test_regressions.py), and `wiki/` ([`components/ai-analyzer-minimax.md`](components/ai-analyzer-minimax.md), [`raw/2026-10-23-e2e-verification-minimax.md`](raw/2026-10-23-e2e-verification-minimax.md), [`log.md`](log.md)) with generic placeholders (`123456789`, `demo_pfsense_bot`).
- Hardened [`.gitignore`](../.gitignore) to defensively ignore deduplication cache states (`*dedup_cache*.json`, `state.json`), TLS/SSH key material (`*.pem`, `*.key`), packet captures (`*.pcap*`), scratch files (`scratch/`, `*.tmp`), local databases (`*.sqlite*`), and editor/OS artifacts.

---

## [2026-10-24] ops | Configured Docker Container Log Rotation (`json-file`)

- Added `logging` rotation policy (`driver: "json-file"`, `max-size: "10m"`, `max-file: "3"`) to `loki`, `vector`, and `analyzer` services in [`docker-compose.yml`](../docker-compose.yml) to cap host container logs at 30 MB per service alongside Loki's 30-day (`720h`) TSDB compactor retention and Vector's 256 MB disk buffer cap.
- Updated [Grafana Loki & Dashboard Integration](components/loki-and-grafana.md) and [`tests/test_regressions.py`](../tests/test_regressions.py).

---

## [2026-10-24] feat | Added Multi-Provider / Local LLM Support & Analyzer GeoIP Enrichment (`feat/local-llm-provider`)

- Completed structured `brainstorming` workflow and implemented multi-provider LLM support in [`analyzer/src/config.py`](../analyzer/src/config.py) and [`analyzer/src/ai_analyst.py`](../analyzer/src/ai_analyst.py):
  - Added `LLM_PROVIDER` (`anthropic`, `ollama`, `openai`, `openrouter`) with 100% backward compatibility for existing `ANTHROPIC_*` `.env` files.
  - Added `/v1/chat/completions` client via `httpx` supporting local **Ollama** (`http://host.docker.internal:11434/v1` without API key), **LM Studio / vLLM / OpenAI**, and **OpenRouter** (`https://openrouter.ai/api/v1` with `HTTP-Referer` and `X-Title` headers).
  - Added `<think>...</think>` block stripping in `_parse_json_response()` for reasoning models (`deepseek-r1`, `qwen3`, etc.) and `extra_hosts: ["host.docker.internal:host-gateway"]` in [`docker-compose.yml`](../docker-compose.yml).
- Implemented post-filter GeoIP & ASN enrichment in [`analyzer/src/geoip.py`](../analyzer/src/geoip.py) (`enrich_evaluation_with_geoip`), [`analyzer/src/models.py`](../analyzer/src/models.py) (`GeoIPInfo`), [`analyzer/src/main.py`](../analyzer/src/main.py), and [`analyzer/src/notifier.py`](../analyzer/src/notifier.py):
  - Triggers only when `should_invoke_ai == True` and `ENABLE_GEOIP=true`, enriching both the LLM prompt payload and Telegram alerts (`send_ai_report` + `send_raw_fallback_alert`).
- Added 4 regression tests in [`tests/test_regressions.py`](../tests/test_regressions.py) and updated [Python AI Analyzer, Multi-Provider LLM & GeoIP Enrichment](components/ai-analyzer-minimax.md), [`DESIGN.md`](../DESIGN.md), and [`README.md`](../README.md).

---

## [2026-10-24] feat | Implemented OpenAI Strict Structured Output (`json_schema`) & LM Studio 16k Context Verification

- Implemented OpenAI-compatible `response_format` with `type: "json_schema"`, `strict: True`, and `SECURITY_REPORT_JSON_SCHEMA` in [`analyzer/src/ai_analyst.py`](../analyzer/src/ai_analyst.py):
  - Guarantees 100% compliant JSON responses matching `AISecurityReport` fields without conversational prelude or unclosed JSON blocks.
  - Added automatic graceful fallback: if an endpoint returns HTTP 400 rejecting `json_schema`, the request is automatically retried without `response_format`.
  - Added `llm_structured_output: bool = True` in [`analyzer/src/config.py`](../analyzer/src/config.py) and `LLM_STRUCTURED_OUTPUT=true` in [`.env.example`](../.env.example).
- Increased `MAX_PROMPT_ITEMS_PER_TIER=15` in [`.env`](../.env) to leverage larger context windows (16384 tokens) in LM Studio.
- Completed live end-to-end verification with `qwen/qwen3.5-9b` (LM Studio on macOS host):
  - Processed 3831 real pfSense firewall events from Loki.
  - Enriched 15 aggressive WAN offenders (Tier 3) + 2 outbound flows (Tier 1) with GeoIP and ASN.
  - Ingested 5508 input tokens into LM Studio, generated 916 output tokens of high-quality Italian security analysis via Structured Output, successfully pushed to Loki (`204 No Content`), and delivered to Telegram (`200 OK`).
- Added 2 regression tests (`test_regression_openai_structured_output_json_schema`, `test_regression_openai_structured_output_fallback_on_rejection`) in [`tests/test_regressions.py`](../tests/test_regressions.py). All 19 tests pass cleanly.

---

## [2026-10-24] benchmark | Evaluated Local LLMs on Apple Silicon (Gemma 4B/12B, Qwen 9B) & Ingested Benchmark Page

- Conducted exhaustive live comparative benchmark of local LLMs hosted in LM Studio (Apple Silicon Mac) processing real pfSense firewall telemetry against cloud reference `MiniMax-M3`.
- Tested models:
  1. `google/gemma-4-e4b` (4B): Fast lightweight option (~39s, 300 output tokens), correctly identified critical anomalies.
  2. `qwen/qwen3.5-9b` (9B): Outstanding detail (~1m 19s for 15 offenders, 916 output tokens), granular per-port and GeoIP breakdown.
  3. `google/gemma-4-12b` (12B with Thinking): High execution time spent on internal thought tokens, choking output budget (112 tokens, empty findings).
  4. `google/gemma-4-12b` (12B without Thinking): Benchmark winner for incident response (~1m 13s, 498 output tokens), producing actionable remediation (host isolation of `172.16.30.16`, target mapping `192.168.50.117`, VLAN ACL reinforcement).
- Key Architectural Insight: Disabling internal reasoning/thinking when using strict OpenAI Structured Output (`json_schema`) increases usable payload tokens by +345% and eliminates JSON schema truncation.
- Ingested immutable benchmark record in [`wiki/raw/2026-10-24-local-llm-benchmark.md`](raw/2026-10-24-local-llm-benchmark.md) and linked it in [`wiki/index.md`](index.md) and [`wiki/components/ai-analyzer-minimax.md`](components/ai-analyzer-minimax.md).

---

## [2026-10-24] roadmap | Next Milestone: Interactive Onboarding & Installation Wizard (`setup.sh`)

- Formulated upcoming roadmap goal to streamline deployment for end users:
  - Evaluate the creation of an interactive `setup.sh` (or CLI wizard) to automate prerequisite validation (Docker, Docker Compose, port availability on `5140` and `3100`).
  - Interactive `.env` creation (guiding user through cloud vs. local LLM options, Telegram token configuration, and auto-discovery testing).
  - One-click launch and automated synthetic log injection to verify end-to-end functionality in under 2 minutes.
  - Review feasibility, ergonomics, and maintenance trade-offs during the next session.

---

## [2026-10-24] governance | Mandatory Pre-Push Sensitive Data Anonymization Policy Codified & Verified

- Codified a mandatory security and privacy policy governing all commits and pushes destined for GitHub:
  - Added Section 3 (`Pre-Push Security & Sensitive Data Anonymization Policy`) to [`AGENTS.md`](../AGENTS.md).
  - Added Section 4 (`Sensitive Data Anonymization & Privacy Standard`) to [`wiki/SCHEMA.md`](SCHEMA.md).
- Enforced strict pre-push requirements:
  - Zero tolerance for live API keys, tokens, webhook secrets, Telegram bot tokens, or numeric chat IDs.
  - Strict anonymization of public WAN IPs, ISP gateways, and external threat/scanner IPs using RFC 5737 documentation subnets (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and RFC 3849 for IPv6.
  - Special protection for `wiki/`: all historical traces, raw evidence (`wiki/raw/`), benchmark logs, and runbooks must undergo thorough sanitization before push.
- Sanitized historical raw logs in [`wiki/raw/2026-10-24-local-llm-benchmark.md`](raw/2026-10-24-local-llm-benchmark.md) and [`wiki/raw/2026-10-23-e2e-verification-minimax.md`](raw/2026-10-23-e2e-verification-minimax.md).
- Implemented automated regression testing (`test_regression_wiki_sensitive_data_anonymization`) in [`tests/test_regressions.py`](../tests/test_regressions.py) ensuring CI blocks any non-RFC5737/non-RFC1918 IPs or credential leaks in `wiki/`.

---

## [2026-10-25] fix | Docker Log Audit: Sleep-Resilient Scheduler, Secret Redaction & Provider-Aware Logging

- Audited live `pfsensemon-loki`, `pfsensemon-vector` and `pfsensemon-analyzer` container logs and correlated them with macOS `pmset` sleep/wake history:
  - Loki `context canceled` / `empty ring` errors occur only at container shutdown/startup (benign).
  - Recurring Loki ring errors (`too many unhealthy instances in the ring`, `auto-forgetting instance`) coincide exactly with host DarkWake/Wake events: heartbeats go stale while Docker Desktop is suspended (benign, self-healing; transient Grafana 500s possible right after wake).
  - Root cause of real issues: host sleep. UDP syslog received during sleep is lost (host-level, not addressed in code), and the analyzer skipped windows.
- Fixed analyzer window skipping after host suspension (new [`analyzer/src/scheduler.py`](../analyzer/src/scheduler.py)): wall-clock deadline scheduling, persisted cursor (`scheduler_state.json`), contiguous interval-sized backfill bounded by new `MAX_CATCHUP_MINUTES` (default `1440`). `docker-compose.yml` now sets `STATE_FILE_PATH=/app/state/dedup_cache.json` so the dedup cache and cursor persist on the `analyzer_state` volume (previously defaulted to `/tmp` inside the container).
- Fixed Telegram bot token leakage in `docker logs` (new [`analyzer/src/log_redaction.py`](../analyzer/src/log_redaction.py)): `httpx`/`httpcore` set to `WARNING`, handler-level secret redaction (messages and tracebacks), masked chat IDs. Strengthened `test_regression_wiki_sensitive_data_anonymization` with the real Telegram token shape.
- Fixed Zero-Token skip log line to report the configured provider instead of always "Anthropic".
- Added 18 tests in [`tests/test_scheduler_and_redaction.py`](../tests/test_scheduler_and_redaction.py); full suite: 37 passed, `ruff` clean. Updated [AI Analyzer component page](components/ai-analyzer-minimax.md) (sections 5–6).

---

## [2026-10-25] governance | Mandatory Git Branching Strategy for Substantial Changes Codified

- Codified a mandatory project rule governing Git workflows:
  - Added Section 4 (`Git Branching Strategy for Substantial Changes`) to [`AGENTS.md`](../AGENTS.md).
- Enforced requirements:
  - For substantial, architectural, multi-file, or breaking changes, the agent MUST create and switch to a dedicated branch prior to editing code or documentation.
  - Standardized semantic branch naming prefixes: `feature/*`, `refactor/*`, `fix/*`, and `chore/*` / `test/*`.
  - Main branch (`main`) remains deployable and changes are merged only after test verification and user confirmation.

---

## [2026-10-25] feat | Implemented Interactive Quick-Start & Onboarding Wizard (`setup.sh` on `feature/setup-wizard`)

- Completed structured `brainstorming` workflow (Understanding Lock, NFRs, 3 architectural options, incremental design validation, and Decision Log) documented in [`DESIGN.md`](../DESIGN.md) (Section 7).
- Implemented self-contained defensive Bash Quick-Start wizard [`setup.sh`](../setup.sh) (compatible with macOS Bash 3.2+ and Linux Bash 4+/5+, requiring zero host Python packages):
  - **Pre-Flight Checks (`--check`)**: Validates `curl`, `docker`, `docker compose` v2, daemon readiness, UDP `5140` / TCP `3100` port availability, and auto-detects the host LAN IP.
  - **Idempotent `.env` Wizard**: Detects existing `.env` files (offering to keep, reconfigure with `0600` `.env.bak` backup, or jump to E2E smoke testing) and writes `.env` atomically with `chmod 600`.
  - **Live Auto-Discovery**: Probes `/v1/models` on local (`LM Studio`, `Ollama` via `localhost` while persisting `host.docker.internal` for the container) and cloud endpoints using a multi-fallback JSON helper (`python3` -> `jq` -> POSIX `grep`/`sed`); verifies Telegram bot tokens via `/getMe` and resolves numeric `TELEGRAM_CHAT_ID` interactively via `/getUpdates`.
  - **Two-Speed E2E Smoke Test (`--test-only`)**: Supports both a Fast Smoke Test (~10s, Tier 1 & Tier 2 forwarded 1:1) and a Full 3-Tier Smoke Test (~65s, including Vector's 60s `reduce` flush) in Live AI or Dry-Run mode.
- Added 5 automated tests in [`tests/test_setup_wizard.py`](../tests/test_setup_wizard.py) covering Bash 3.2 syntax compatibility, `--help`/`--version`, `--non-interactive` `0600` `.env` & `.env.bak` generation, `--check` validation, and mocked HTTP `/v1/models` auto-discovery.
- Updated [`README.md`](../README.md), [`wiki/runbooks/pfsense-and-e2e-testing.md`](runbooks/pfsense-and-e2e-testing.md), and [`wiki/index.md`](index.md).

---

## [2026-10-25] fix | Resolved LLM Variable Precedence Conflict & Wizard Cleanup (`feature/setup-wizard`)

- Diagnosed live `Connection error.` during Anthropic / MiniMax execution on Raspberry Pi caused by lingering local LLM environment variables (`LLM_BASE_URL=http://host.docker.internal:1234/v1` and `LLM_API_KEY=not-needed`) taking priority over `ANTHROPIC_BASE_URL` and `ANTHROPIC_API_KEY`.
- Updated [`analyzer/src/config.py`](../analyzer/src/config.py) (`AppConfig.__post_init__`):
  - When `LLM_PROVIDER == "anthropic"`, `ANTHROPIC_*` settings (`anthropic_api_key`, `anthropic_base_url`, `anthropic_model`) now strictly take precedence over generic `LLM_*` variables.
- Updated [`setup.sh`](../setup.sh):
  - In `run_env_wizard`, selecting cloud providers (MiniMax, Anthropic, OpenRouter) now automatically clears conflicting local LLM variables (`CFG_LLM_BASE_URL=""`, `CFG_LLM_API_KEY=""`, `CFG_LLM_MODEL=""`), and selecting local providers clears cloud keys.
  - Reset default initial values in `load_cfg_defaults` for `CFG_LLM_BASE_URL` and `CFG_LLM_API_KEY` to prevent cross-profile leakage.
- Added 2 regression tests:
  - `test_regression_anthropic_precedence_over_lingering_local_llm_vars` in [`tests/test_regressions.py`](../tests/test_regressions.py).
  - `test_setup_sh_interactive_minimax_clears_conflicting_llm_vars` in [`tests/test_setup_wizard.py`](../tests/test_setup_wizard.py).
- Verified full test suite passes (44 tests in `2.24s`, `ruff` clean).

---

## [2026-10-25] roadmap | Future Strategic Directions: SOAR Active Defense, Multi-Source Telemetry & Host Profiling

- Conducted comprehensive architecture review and brainstorming session to define future evolution milestones for PfsenseMon:
  1. **Direction A (SOAR Active Defense & Interactive Telegram Bot)**:
     - Two-way interactive Telegram bot with inline action buttons (`[🔴 Block IP]`, `[⚪ Whitelist]`, `[🔍 Deep Investigate]`).
     - pfSense enforcement mechanism: dynamic URL Table Alias served via a lightweight HTTP endpoint or direct pfSense management (e.g. pfSense alias / `pfctl` table).
     - Conversational SOC commands (`/status`, `/investigate <ip>`, `/blocked`, `/whitelist`).
  2. **Direction B (Multi-Source Telemetry: DNS & L7 IDS/IPS)**:
     - Ingestion of pfSense Unbound DNS logs to correlate Tier 1 outbound connection alerts with resolved domain names (FQDNs / DGA / C2 domains).
     - Ingestion of Suricata / Snort EVE JSON logs for application-layer signature and CVE exploit correlation.
  3. **Direction C (Asset Inventory & Behavioral Baseline Profiling)**:
     - Internal LAN host inventory and profiling (IoT, servers, workstations).
     - Behavioral anomaly detection (flagging deviations from normal communication baselines even without firewall rule violations).
- Selected **Direction A (SOAR Active Defense & Interactive Telegram Bot)** as the primary focus for structured architectural brainstorming.

---

## [2026-10-25] brainstorm | Architectural Review, YAGNI Pivot & Unbound DNS Roadmap Checkpoint

- **Brainstorming Session Review**:
  - Initially explored **Direction A (SOAR Active Defense / Telegram Blocklist)**: analyzed native pfSense *URL Table (IPs)* alias, Telegram Long Polling, Human-in-the-Loop button interactions, and configurable `AUTO_BLOCK_CRITICAL` hybrid mode.
  - **Critical YAGNI Realization**: User correctly highlighted that pfSense already enforces *Default Deny* on the WAN interface, automatically dropping all unsolicited inbound traffic. Without extensive exposed WAN services or port forwarding, dynamic inbound blocklists introduce unnecessary complexity for minimal real-world defensive gain.
  - **Strategic Pivot to Direction B (Network Observability & Unbound DNS)**: Realigned the project vision around its true core mission: **deep internal and external network observability** ("understanding what is genuinely happening across the LAN and WAN in plain human language").
  - Identified **pfSense Unbound DNS Resolver** query logging as the missing link to bridge anonymous L3/L4 IP connections with real domain names (FQDNs, CDNs, tracking/telemetry endpoints, and C2/DGA anomalies).
- **Exact Resume Checkpoint for Next Session**:
  - Resume structured brainstorming on **Direction B: Unbound DNS Integration**:
    - **Step 2 Alignment Question Pending**: Select between:
      1. *(Recommended) Full Approach*: Both connection flow enrichment (mapping IP packets to resolved domain names) AND dedicated DNS anomaly detection (high-entropy/DGA domains, excessive NXDOMAIN bursts, anomalous query rates from IoT).
      2. *Flow Enrichment Only*: Pure reverse mapping from IP flows to domain names.
      3. *Top Talkers & Dashboard Focus*: Grafana-centric aggregation of top querying hosts, domains, and external DNS servers.

---

## [2026-10-25] doc | Updated README.md with Core Homelabber Mission, Plain-Language Intervention & Multi-Brand Roadmap

- Updated [`README.md`](../README.md) to formalize the foundational project goal and vision:
  - **Empowering Homelabbers & Everyday Users**: Addressing "firewall blindness" where non-enterprise users are overwhelmed by cryptic syslog lines and false alarms from internet noise.
  - **Plain-Language Intelligence & Actionable Intervention**: Turning raw firewall logs into human-understandable findings with prioritized, concrete steps on how to intervene (e.g. isolating IoT devices, adjusting firewall rules, or inspecting local anomalies).
  - **Universal Multi-Brand Router Roadmap**: Established the explicit strategic roadmap to expand beyond pfSense and OPNsense to **Ubiquiti UniFi OS**, **MikroTik RouterOS**, and **OpenWrt**.
  - Added dedicated `🎯 Project Mission & Goals` section, updated the Mermaid architecture diagram, and introduced the `🗺️ Strategic Roadmap & Multi-Vendor Ecosystem` milestone matrix.

---

## [2026-10-27] feat | Implemented Granular Known Flows Store, Blind-Spot Fix & LLM Topology Context (`feature/known-flows-suppression`)

- Audited `WHITELIST_INTERNAL_IPS` in [`analyzer/src/filter_engine.py`](../analyzer/src/filter_engine.py) and closed a security blind spot:
  - Previously, adding an internal IP to `WHITELIST_INTERNAL_IPS` suppressed **all** Tier 1 events for that host, including `internal_lateral_blocked` and `outbound_blocked` firewall drops.
  - Restricted `WHITELIST_INTERNAL_IPS` strictly to allowed `outbound_uncommon_port` flows (`action == "pass"`), ensuring blocked lateral movement or blocked outbound connections are never blindly hidden.
- Implemented router-agnostic, frontend-ready [`analyzer/src/known_flows.py`](../analyzer/src/known_flows.py) (`KnownFlowRule`, `KnownFlowsStore`, `KnownFlowSuggestion`):
  - Supports hot-reloaded JSON persistence (`config/known_flows.json`, template in [`config/known_flows.example.json`](../config/known_flows.example.json)), compact `.env` rules (`WHITELIST_FLOWS=172.16.0.10>192.168.1.50:443,8080`), CIDR subnets, port ranges, deterministic rule IDs (`flow-<8hex>`), `enabled` toggles, and atomic CRUD methods (`list_rules`, `add_rule` with automatic port merging, `remove_rule`, `set_rule_enabled`) ready for a future Web UI / REST API.
  - Added CLI management flags (`--list-flows`, `--add-flow`, `--flow-desc`, `--remove-flow`) in [`analyzer/src/main.py`](../analyzer/src/main.py).
  - Dual Zero-Token + LLM Context role: matching Tier 1 events are suppressed deterministically at 0 token cost; when an involved host triggers an alert on an unlisted port, `known_authorized_flows` is injected into the LLM payload ([`analyzer/src/ai_analyst.py`](../analyzer/src/ai_analyst.py)) so the model knows the device's legitimate baseline role.
  - Enhanced [`analyzer/src/notifier.py`](../analyzer/src/notifier.py) to append consolidated, one-tap copyable `known_flows.json` snippets (`Known Flow Suppression`) to Telegram alerts whenever Tier 1 flows are reported.
- Added `config/known_flows.json` to [`.gitignore`](../.gitignore) to prevent user-specific LAN topologies from being committed, and mounted `./config:/app/config` in [`docker-compose.yml`](../docker-compose.yml).
- Added 5 unit and integration tests in [`tests/test_known_flows.py`](../tests/test_known_flows.py) and updated [Zero-Token Pre-Filter & Deduplication](concepts/zero-token-filter.md) and [`README.md`](../README.md).

---

## [2026-10-27] enhance | Added Tier 1 Source-Port (`src_ports`) Attribution & P2P/DHT Disambiguation (`feature/tier1-src-port-enrichment`)

- Investigated false-positive "C2 callback" alerts on internal hosts using `hermes_skill/query_pfsense_loki.py`:
  - Forensic root cause: BitTorrent Mainline DHT peer discovery originating from fixed `src_port="6881"` (`UDP`) towards random ephemeral peer ports on residential ISPs blocked by `pfBlockerNG` was reported to the LLM without `src_port` metadata, making random destination ports resemble C2 callbacks.
- Enhanced [`analyzer/src/models.py`](../analyzer/src/models.py) (`OutboundAnomalySummary`) and [`analyzer/src/filter_engine.py`](../analyzer/src/filter_engine.py) to capture up to 5 distinct `src_ports` per Tier 1 flow group.
- Updated `SYSTEM_PROMPT_TEMPLATE` in [`analyzer/src/ai_analyst.py`](../analyzer/src/ai_analyst.py) so the LLM inspects `src_ports` alongside `dst_port` and accurately distinguishes fixed daemon/P2P source ports (`6881/UDP` BitTorrent DHT, `51820/UDP` WireGuard, `123/UDP` NTP) from malware C2 callbacks.
- Extended [`analyzer/src/known_flows.py`](../analyzer/src/known_flows.py) (`KnownFlowRule`, `KnownFlowSuggestion`, `build_flow_suggestions`) to support optional `src_ports` matching and automatically suggest a single `src_ports`-scoped rule when an internal host contacts 2+ distinct external IPs from the same fixed non-ephemeral source port.
- Enhanced `hermes_skill/query_pfsense_loki.py` (`cmd_inspect_ip`) to output `src_port` in `recent_timeline` and `distinct_src_ports_involved`.
- Added unit test `test_tier1_src_ports_enrichment_and_p2p_dht_flow_suggestion` in [`tests/test_known_flows.py`](../tests/test_known_flows.py) (50 total tests passing).

---

## [2026-10-27] brainstorm | Multi-Source DNS Resolver Telemetry, FQDN Flow Correlation & Anomaly Detection Design

- Completed structured `brainstorming` workflow revisiting checkpoint `[2026-10-25] brainstorm | Architectural Review, YAGNI Pivot & Unbound DNS Roadmap Checkpoint`.
- Reached validated Understanding Lock, confirmed Non-Functional Requirements (NFRs), evaluated 3 architectural options, and finalized incremental design across 4 sections:
  1. **Strict Passive Role (YAGNI)**: Confirmed PfsenseMon operates strictly as an observer and threat intelligence pipeline, with no active DNS blocking, proxying, or sinkhole mutation (avoiding competition with Pi-hole or `pfBlockerNG`).
  2. **Multi-Router / Decoupled Schema**: Vector acts as the universal normalizer listening on dedicated `UDP 5141`, converting Unbound/dnsmasq syslog lines into a standardized JSON schema (`event_type: "dns_query"`).
  3. **Storage & Performance Optimization**: Selective and aggregated ingestion in Vector (full fidelity for `NXDOMAIN`, `SERVFAIL`, and new IP mappings, 60s reduce window for routine queries) with 7-day retention in Loki (vs 30 days for firewall logs).
  4. **Hybrid Correlation & Zero-Token Anomaly Engine**: Python Analyzer builds in-memory `(client_ip, resolved_ip) -> query_domain` lookup to enrich Tier 1 and Tier 3 flows with FQDNs, and evaluates mathematical metrics (Shannon entropy for DGA, $\ge 15$ `NXDOMAIN` storms, tunneling heuristics) at 0 LLM token cost when normal.
  5. **Hermes & Reporting Integration**: Extends `AISecurityReport` with `dns_findings`, Telegram alerts with `🌐 DNS Intel`, and Hermes Agent skill with `inspect-dns <ip|domain>`.
- Documented full design specification in Section 8 of [`DESIGN.md`](../DESIGN.md) and created OKF concept page [`wiki/concepts/dns-telemetry-correlation.md`](concepts/dns-telemetry-correlation.md).

---

## [2026-11-05] feat | Implemented Identity-Aware Known Flows & Dynamic DHCP Lease Resolution (`feature/identity-aware-known-flows`)

- Completed structured `brainstorming` workflow (Understanding Lock, NFRs, 3 architectural options, incremental design validation, and Decision Log) documented in Section 9 of [`DESIGN.md`](../DESIGN.md) to solve ephemeral DHCP IP rotation in `KnownFlowsStore`:
  1. **Multi-Daemon Passive DHCP Ingestion (`config/vector/vector.yaml`)**:
     - Added VRL parsing for ISC `dhcpd` (`DHCPACK` / `DHCPRELEASE`), Kea DHCP (`DHCP4_LEASE_ALLOC` / `DHCP4_LEASE_RELEASE`), and `dnsmasq-dhcp` over the existing `UDP 5140` syslog stream (`security_tier = "tier_0_dhcp_identity"`, `sub_type = "dhcp_lease"`).
  2. **Persistent `DeviceIdentityStore` & Reverse DNS Fallback (`analyzer/src/device_identity.py`)**:
     - Persists active `IP <-> (Hostname, MAC)` bindings in `/app/state/dhcp_leases.json` (`DHCP_LEASE_TTL_HOURS=168`) and enforces anti-stale ownership (evicting old IPs when a device migrates and immediately overwriting reassigned IPs so new hosts never inherit previous whitelists).
     - Performs fast Reverse DNS (`PTR`) lookups (`ENABLE_PTR_FALLBACK=true`) with per-cycle negative caching for internal RFC1918 IPs during Cold Start.
     - Normalizes hostnames (lowercase, stripping `.lan`, `.home.arpa`, `.localdomain`, `.local`, `.internal`, `.home`) and MAC addresses (`aa:bb:cc:dd:ee:ff`).
  3. **`Hostname -> MAC -> IP` Hierarchy in `KnownFlowsStore` & Telegram Suggestions (`analyzer/src/known_flows.py`)**:
     - Extended `KnownFlowRule` and `parse_compact_flow_rule` to match `src_host`/`dst_host` (including glob patterns like `iphone-*`), `src_mac`/`dst_mac`, and `src_ip`/`dst_ip`.
     - Updated `build_flow_suggestions` so copy-pasteable Telegram `Known Flow Suppression` snippets prioritize `"src_host"` first (surviving Wi-Fi MAC Randomization), fall back to `"src_mac"` for unnamed IoT devices, and use `"src_ip"` only when neither is available.
     - Added `--list-leases` CLI flag in [`analyzer/src/main.py`](../analyzer/src/main.py) and enriched [`analyzer/src/notifier.py`](../analyzer/src/notifier.py), [`analyzer/src/ai_analyst.py`](../analyzer/src/ai_analyst.py), and `hermes_skill/query_pfsense_loki.py` with resolved device identities.
  4. **Verification**: Added 3 comprehensive unit and integration tests in [`tests/test_known_flows.py`](../tests/test_known_flows.py) covering DHCP IP rotation persistence, anti-inheritance on IP reuse, `Hostname -> MAC -> IP` Telegram suggestion hierarchy, and Cold Start `PTR` resolution.

---

## [2026-11-13] feat | Implemented Two-Phase Monitoring Lifecycle: Onboarding vs. Steady-State Mode (`feature/onboarding-steady-mode`)

- Completed structured `brainstorming` workflow (Understanding Lock, NFRs, 3 architectural options, incremental design validation, and Decision Log) documented in Section 10 of [`DESIGN.md`](../DESIGN.md) to eliminate post-onboarding hourly WAN-scan alert fatigue while preserving full Tier 1/2 vigilance and Grafana/Hermes telemetry:
  1. **Lifecycle Configuration & `SchedulerState` Persistence (`analyzer/src/config.py`, `analyzer/src/scheduler.py`)**:
     - Added `MONITORING_MODE` (`auto` | `onboarding` | `steady`, default `auto`), `ONBOARDING_DURATION_HOURS` (default `48` hours), and `--mode` CLI override in [`analyzer/src/main.py`](../analyzer/src/main.py).
     - Extended `SchedulerState` (`scheduler_state.json`) with `onboarding_started_at` and `graduation_notified`.
     - Implemented **Zero-Wait Migration**: when upgrading an existing active deployment where `last_window_end` or `dedup_cache.json` already exists on disk, `resolve_active_mode()` immediately migrates to `steady` mode without waiting an additional 48 hours.
     - For new installations in `auto` mode, completing the 48-hour onboarding window triggers a one-time Telegram graduation notice (`TelegramNotifier.send_onboarding_graduation_notice`) and transitions to `steady` mode.
  2. **Deterministic Tier 3 Suppression & Cross-Tier Correlation (`analyzer/src/filter_engine.py`, `analyzer/src/ai_analyst.py`)**:
     - In `steady` mode, blocked inbound WAN scans (`tier_3_wan_blocked`) never trigger AI analysis or Telegram alerts on their own (`0` LLM tokens, `0` GeoIP lookups, and `0` Telegram messages when `Tier 1 = 0` and `Tier 2 = 0`).
     - When a Tier 1 or Tier 2 anomaly triggers in `steady` mode, `ZeroTokenFilterEngine` deterministically filters `tier3_offenders` to retain **only external IPs that correlate with Tier 1 (`dst_ip`) or Tier 2 (`src_ip`)**, while reporting uncorrelated WAN scanner counts as compact background metadata (`uncorrelated_wan_scanners_count`).
  3. **Verification**: Added 5 unit and integration tests in [`tests/test_scheduler_and_redaction.py`](../tests/test_scheduler_and_redaction.py) (58 total tests passing, `ruff` clean).

---

## [2026-11-26] fix | Wired `PFSENSE_WAN_INTERFACES` into Vector VRL & Analyzer for Double-NAT / DMZ Classification (`fix/wan-double-nat-classification`)

- Diagnosed live production false-positive Tier 1 (`internal_lateral_blocked`) alerts on a pfSense deployment running behind an upstream router in DMZ/Exposed Host mode (where the pfSense WAN interface `igc0` holds an RFC1918 IP such as `192.168.1.2`):
  - Inbound TCP `SYN` bogon/spoofed packets with RFC1918 source addresses (e.g., `10.0.0.9 -> 192.168.1.2:389` on `igc0`) were blocked by pfSense (`rule 1000000103`), but Vector VRL previously relied solely on `src_is_private && dst_is_private` without checking `PFSENSE_WAN_INTERFACES`.
- Updated [`config/vector/vector.yaml`](../config/vector/vector.yaml):
  - Wired `get_env_var("PFSENSE_WAN_INTERFACES")` (defaulting to `wan,igb0,em0,vtnet0,pppoe0,ix0,re0,igc0`) and prioritized `is_wan_iface && direction == "in"` before RFC1918 lateral checks so inbound WAN traffic is classified as `tier_3_wan_blocked` (`block`) or `tier_2_access_and_auth` (`pass`).
- Added defense-in-depth in [`analyzer/src/config.py`](../analyzer/src/config.py) (`pfsense_wan_interfaces`) and [`analyzer/src/filter_engine.py`](../analyzer/src/filter_engine.py) so legacy/buffered Tier 1 events arriving `in` on a configured WAN interface are safely reclassified to Tier 3 / Tier 2.
- Added `igc0` to default `PFSENSE_WAN_INTERFACES` in [`.env.example`](../.env.example) and [`docker-compose.yml`](../docker-compose.yml) (aligning with [`setup.sh`](../setup.sh)), updated [`README.md`](../README.md), [`wiki/components/vector-pipeline.md`](components/vector-pipeline.md), and [`wiki/concepts/three-tier-hybrid-strategy.md`](concepts/three-tier-hybrid-strategy.md), and added regression test coverage in [`tests/test_regressions.py`](../tests/test_regressions.py).

---

## [2026-12-03] feat | Added Interface/Subnet Context, Rule Tracker Decoding, Offline OUI Lookup & Multi-Day Hermes Audits (`feature/rich-flow-context-and-audit`)

- Investigated an isolated Tier 1 lateral-block alert (`10.0.0.99 -> 192.168.10.1:65000`) and identified missing telemetry propagation in the Analyzer, Telegram Notifier, and Hermes CLI (`interface`, `direction`, `rule_tracker`, `host`, offline OUI vendor, and Tier 3 limit truncation in multi-day `summary` queries).
- Added [`analyzer/src/network_context.py`](../analyzer/src/network_context.py):
  - Implemented `PFSENSE_INTERFACE_CONTEXT` (`iface:Label[:CIDR]`) parsing, `PFSENSE_GATEWAY_IPS` + syslog sender `host` gateway detection (`is_gateway_ip`), out-of-subnet inbound source detection (`is_ip_outside_subnet`), built-in pfSense `rule_tracker` decoding (`1000000103` → `Default deny IPv4`, etc.), and offline IEEE OUI / LAA randomized MAC labeling (`lookup_mac_vendor`).
- Propagated rich context through [`analyzer/src/models.py`](../analyzer/src/models.py), [`analyzer/src/config.py`](../analyzer/src/config.py), [`analyzer/src/loki_client.py`](../analyzer/src/loki_client.py), [`analyzer/src/filter_engine.py`](../analyzer/src/filter_engine.py), [`analyzer/src/ai_analyst.py`](../analyzer/src/ai_analyst.py), and [`analyzer/src/notifier.py`](../analyzer/src/notifier.py) (adding a `📡 Flow Details` section to Telegram reports and guiding the LLM to distinguish transient client VPN / mobile handover out-of-subnet packets from genuine lateral malware).
- Upgraded `hermes_skill/query_pfsense_loki.py` (zero-dependency stdlib):
  - Switched `cmd_summary` to 5 separate per-tier LogQL queries so multi-day audits (`--hours 120` / `168`) never truncate Tier 1, Tier 2, or AI reports behind Tier 3 WAN block volume.
  - Added interface/rule/vendor/out-of-subnet/gateway enrichment to `summary`, `inspect-ip`, and `outbound` (`grouped_flows`).
- Added unit and integration tests in [`tests/test_network_context_and_audit.py`](../tests/test_network_context_and_audit.py) and updated [`.env.example`](../.env.example), [`README.md`](../README.md), `hermes_skill/SKILL.md`, and [`wiki/components/ai-analyzer-minimax.md`](components/ai-analyzer-minimax.md).







---

## [2026-12-04] feat | Implemented Cross-Platform Go Endpoint Auditing Agent & pfSense Cross-Layer Correlation (Milestone 1) (`feature/endpoint-audit-agent`)

- Defined the unified Network + Endpoint architecture in [`DESIGN.md`](../DESIGN.md) (Section 11, Decisions `D22`–`D29`) and documented OKF pages [`wiki/concepts/endpoint-audit-and-correlation.md`](concepts/endpoint-audit-and-correlation.md) and [`wiki/components/endpoint-agent.md`](components/endpoint-agent.md).
- Extended [`config/vector/vector.yaml`](../config/vector/vector.yaml), [`docker-compose.yml`](../docker-compose.yml), and [`.env.example`](../.env.example):
  - Added `endpoint_http` (`0.0.0.0:5142/TCP`, `POST /v1/events`, gzip JSON) with fail-closed Bearer token validation (`ENDPOINT_INGEST_TOKEN`, `ENDPOINT_ALLOW_UNAUTHENTICATED=false`), immediate `del(.authorization)`, and Loki stream `{app="endpoint_audit"}`.
- Extended the unified Python AI Analyzer (`analyzer/src/`):
  - Added `NormalizedEndpointEvent`, `ProcessAttribution`, `EndpointAnomalySummary`, and `CorrelatedIncidentBundle` in [`analyzer/src/models.py`](../analyzer/src/models.py) and `fetch_endpoint_events()` in [`analyzer/src/loki_client.py`](../analyzer/src/loki_client.py).
  - Added multi-NIC endpoint identity ingestion to [`analyzer/src/device_identity.py`](../analyzer/src/device_identity.py).
  - Implemented [`analyzer/src/known_endpoint_rules.py`](../analyzer/src/known_endpoint_rules.py) (`config/known_endpoint_rules.example.json`) and [`analyzer/src/correlation_engine.py`](../analyzer/src/correlation_engine.py) for deterministic Zero-Token Flow↔Process attribution, persistence baseline delta evaluation, and cross-layer incident bundling.
  - Updated [`analyzer/src/ai_analyst.py`](../analyzer/src/ai_analyst.py), [`analyzer/src/notifier.py`](../analyzer/src/notifier.py) (process attribution + Telegram `Known Endpoint Suppression` snippets), and [`analyzer/src/main.py`](../analyzer/src/main.py) (`--list-endpoint-rules`).
- Built pure-Go (`CGO_ENABLED=0`), zero-dependency endpoint auditing agent under [`agent/`](../agent/README.md):
  - Implemented `discover`, `run`, and `version` subcommands, ordered OS/QNAP autodiscovery, `privacy_profile: balanced | minimal` with edge secret redaction, bounded circular disk queue (`DiskQueue`), gzip Bearer HTTP shipper, persistence SHA-256 baseline diffing, and collectors for **macOS**, **Linux**, and **QNAP NAS** (native + `agent/Dockerfile.qnap`), plus compiling Windows stubs for Milestone 2.
- Added synthetic cross-layer simulator [`scripts/simulate_cross_layer_incident.py`](../scripts/simulate_cross_layer_incident.py) and regression/unit tests in [`tests/test_endpoint_correlation.py`](../tests/test_endpoint_correlation.py) plus Go test suites across all `agent/internal/` packages.


---

## [2026-12-04] feat | Implemented Cross-Platform Go Endpoint Auditing Agent & pfSense Cross-Layer Correlation (Milestone 1) (`feature/endpoint-audit-agent`)

- Completed structured `/grill-me` design interview and codified Milestone 1/2 architecture in Section 11 of [`DESIGN.md`](../DESIGN.md) (`D22`–`D29`).
- **Vector Authenticated Endpoint Ingestion ([`config/vector/vector.yaml`](../config/vector/vector.yaml), [`docker-compose.yml`](../docker-compose.yml), [`.env.example`](../.env.example))**:
  - Added `endpoint_http` (`http_server` on `TCP 5142`, `/v1/events`, gzip JSON) with fail-closed Bearer Token validation (`ENDPOINT_INGEST_TOKEN` / `ENDPOINT_ALLOW_UNAUTHENTICATED=false`), immediate `del(.authorization)` stripping, and `loki_endpoint_sink` (`{app="endpoint_audit"}`).
- **Unified Python AI Analyzer & Cross-Layer Correlation (`analyzer/src/`)**:
  - Extended [`loki_client.py`](../analyzer/src/loki_client.py) (`fetch_endpoint_events`), [`models.py`](../analyzer/src/models.py) (`NormalizedEndpointEvent`, `ProcessAttribution`, `EndpointAnomalySummary`, `CorrelatedIncidentBundle`), and [`device_identity.py`](../analyzer/src/device_identity.py) (`ingest_endpoint_identities` with multi-IP host safety).
  - Implemented [`known_endpoint_rules.py`](../analyzer/src/known_endpoint_rules.py) (`KnownEndpointRulesStore`, template [`config/known_endpoint_rules.example.json`](../config/known_endpoint_rules.example.json), Telegram suppression snippets) and [`correlation_engine.py`](../analyzer/src/correlation_engine.py) (`EndpointCorrelationEngine` for Zero-Token Flow↔Process attribution, endpoint threshold filtering, and host-level incident bundling).
  - Updated [`ai_analyst.py`](../analyzer/src/ai_analyst.py), [`notifier.py`](../analyzer/src/notifier.py), and [`main.py`](../analyzer/src/main.py) (`--list-endpoint-rules`) while preserving 0 extra prompt tokens for pfSense-only deployments.
- **Pure-Go (`CGO_ENABLED=0`) Endpoint Agent (`agent/`)**:
  - Implemented zero-dependency Go agent with `discover`, `run`, `version`, ordered OS/QNAP auto-discovery ([`discover.go`](../agent/internal/discovery/discover.go)), `privacy_profile: balanced | minimal` + edge secret redaction ([`redact.go`](../agent/internal/privacy/redact.go)), bounded circular `DiskQueue`, gzip Bearer shipper, SHA-256 persistence baseline diffing, macOS Unified Log + `lsof` collectors, Linux/QNAP log tailing + `/proc/net` socket attribution, QNAP [`Dockerfile.qnap`](../agent/Dockerfile.qnap), and compiling Windows stubs (Milestone 2).
- **Verification**:
  - Added cross-layer simulator [`scripts/simulate_cross_layer_incident.py`](../scripts/simulate_cross_layer_incident.py) and Python tests [`tests/test_endpoint_correlation.py`](../tests/test_endpoint_correlation.py).
  - Verified Go unit tests, static cross-compilation (`darwin/arm64`, `linux/amd64`, `linux/arm64`, `windows/amd64`), live macOS `discover` / `--dry-run` smoke checks, Vector VRL validation (`timberio/vector:0.39.0-alpine`), `ruff`, and full `pytest` suite.


---

## [2026-12-04] tune | Baselined Startup & Loopback `LISTEN` Sockets for Zero-Token Endpoint Silence (`feature/endpoint-audit-agent`)

- Identified during live macOS E2E testing that pre-existing startup `LISTEN` sockets (e.g., Docker, IDE, `ControlCenter`) emitted `listen_new` events that triggered LLM alerts on a healthy workstation.
- Updated [`SocketDeduplicator`](../agent/internal/collectors/sockets_common.go) (`agent/internal/collectors/sockets_common.go`) to baseline initial listeners as `listen_baseline` (`info`), classify subsequent loopback-only listeners (`127.0.0.1`, `::1`) as `listen_loopback` (`info`), and promote only newly exposed non-loopback listeners as `listen_new` (`high`).
- Updated [`EndpointCorrelationEngine`](../analyzer/src/correlation_engine.py) (`analyzer/src/correlation_engine.py`) to ignore `listen_baseline`, `listen_loopback`, and loopback `listen_new` events at 0 LLM tokens.
- Added regression coverage in [`agent/internal/collectors/sockets_common_test.go`](../agent/internal/collectors/sockets_common_test.go) and [`tests/test_endpoint_correlation.py`](../tests/test_endpoint_correlation.py), and verified live Zero-Token silence against the local Docker stack.


---

## [2026-12-04] feat | Completed Milestone 2: Native Windows Collectors, OS Service Installers & Multi-OS CI (`feature/endpoint-audit-agent`)

- Replaced Windows compiling stubs with zero-dependency (`CGO_ENABLED=0`) native Windows collectors (`agentVersion = 0.2.0`):
  - **Discovery & State Dir ([`config.go`](../agent/internal/config/config.go), [`discover.go`](../agent/internal/discovery/discover.go), [`priv_windows.go`](../agent/internal/discovery/priv_windows.go))**: Added Windows privilege probing, `ProgramData`/`LOCALAPPDATA` state directories, Startup/Registry/Task targets, and degraded channel handling (`Security` channel skipped without Administrator/SYSTEM).
  - **Windows Event Log Collector ([`auth_windows_common.go`](../agent/internal/collectors/auth_windows_common.go), [`auth_windows.go`](../agent/internal/collectors/auth_windows.go))**: Implemented `wevtutil` + `EventRecordID` startup-cursor polling and XML parser covering `4625` (failed logon), `4720`/`4722`/`4732` (account/group changes), `4698` (task creation), `7045` (new service), and edge-filtered suspicious `4104` PowerShell script blocks.
  - **Windows Persistence & Sockets ([`persistence_windows_common.go`](../agent/internal/collectors/persistence_windows_common.go), [`persistence_extra_windows.go`](../agent/internal/collectors/persistence_extra_windows.go), [`sockets_windows_common.go`](../agent/internal/collectors/sockets_windows_common.go), [`sockets_windows.go`](../agent/internal/collectors/sockets_windows.go))**: Integrated `HKLM`/`HKCU` `Run`/`RunOnce` and non-Microsoft `schtasks` diffing into `PersistenceMonitor`, and `netstat -ano` + `Win32_Process` (`tasklist` fallback) into `SocketDeduplicator`.
- **OS Service Installers (`agent/install/`)**: Added macOS `LaunchDaemon` (`install.sh` + plist), Linux hardened `systemd` unit (`install.sh`), QNAP Container Station Compose + native static installer (`install-native.sh`), and Windows `install.ps1` (`NT AUTHORITY\SYSTEM` Scheduled Task).
- **CI Matrix & Verification ([`.github/workflows/ci.yml`](../.github/workflows/ci.yml))**: Added `go-agent-test-and-build` job (`go vet`, `go test`, 5-target static cross-compilation, shell syntax validation, and `Dockerfile.qnap` build check). Verified locally across Ruff, Pytest (including Windows correlation & installer tests), Vector VRL validation, Go unit tests, and all 5 static cross-compile targets.


---

## [2026-12-04] feat | Added Dedicated Grafana Endpoint Auditing Dashboard (`config/grafana/dashboard-endpoints.json`) (`feature/endpoint-audit-agent`)

- Created [`config/grafana/dashboard-endpoints.json`](../config/grafana/dashboard-endpoints.json) (`uid: pfsensemon-endpoint-audit`) featuring dynamic `$host_os` and `$host` Loki template variables, KPI stat cards, category volume timeline, top 10 outbound processes (`action="connect"`), Auth/PrivEsc/PowerShell logs, persistence deltas, socket attribution stream, and unified AI reports.
- Verified all 10 LogQL panel queries live against Loki (`HTTP 200`, `status=success`), added JSON/structure regression test in [`tests/test_endpoint_correlation.py`](../tests/test_endpoint_correlation.py), and updated [`wiki/components/loki-and-grafana.md`](components/loki-and-grafana.md) and [`agent/README.md`](../agent/README.md).

---

## [2026-12-09] fix | Hermes Diagnostic Audit Validation & Pipeline Hardening (`fix/hermes-audit-improvements`)

- Audited an 8-point live diagnostic report generated by Hermes Agent against production Loki telemetry and the codebase, separating confirmed defects from misdiagnosed behaviors:
  - **Analyzer Fail-Fast for Reasoning Models ([`analyzer/src/ai_analyst.py`](../analyzer/src/ai_analyst.py), [`analyzer/src/config.py`](../analyzer/src/config.py), [`.env.example`](../.env.example))**: Verified that `MiniMax-M4` exhausted `LLM_MAX_TOKENS=2500` inside `thinking` blocks (producing 12 silent empty reports and 2 truncated-JSON fallback strings). Added non-retryable `LLMResponseError` for empty/truncated JSON responses (`stop_reason == "max_tokens"` / `"length"`, blank `executive_summary`, or truncated `{...}`), aligned `AppConfig.llm_max_tokens` default to `2500` (with `8192`–`16384` guidance for reasoning models), added `stop_reason`/thinking-block diagnostics, and clarified pfSense `direction="in"` semantics in `SYSTEM_PROMPT_TEMPLATE`.
  - **Hermes CLI Fixes & Tier 3 Pagination (`hermes_skill/query_pfsense_loki.py`, `hermes_skill/SKILL.md`)**: Integrated `~/.hermes/.env` fallback (`_load_hermes_env_defaults`), fixed `argparse` `--no-geoip` position-order bug via `default=argparse.SUPPRESS`, added backward Tier 3 pagination (`query_loki_paginated`, `--tier3-max-pages`, `hours_actually_covered`, `records_fetched`) to overcome Loki's 5,000-entry single-query cap without truncating 24h summaries, and added opt-in bounded-timeout Reverse DNS (`--resolve-ptr` / `PFSENSE_ENABLE_PTR`) for `kea-dhcp4` environments.
  - **Vector VRL Refinements ([`config/vector/vector.yaml`](../config/vector/vector.yaml))**: Retained `raw_log` for high-signal Tier 1 and Tier 2 `filterlog` events (keeping Tier 3 lean) and filtered noisy UDP discovery/NetBIOS broadcast chatter (`137, 138, 1900, 5353` on `.255` or private-to-private, including upstream Double-NAT router broadcasts on WAN).
  - **Documentation & Regression Tests**: Clarified Kea DHCP hostname behavior (`DHCP4_LEASE_ALLOC` + PTR fallback) and realistic Tier 3 `reduce` compression ratios (floods vs. 1-packet distributed scans) across [`README.md`](../README.md) and `wiki/components/`, and added regression coverage in [`tests/test_regressions.py`](../tests/test_regressions.py).
- **Configurable Reasoning Effort (`LLM_REASONING_EFFORT`)**: Added optional `LLM_REASONING_EFFORT` (`LLM_EFFORT` alias; `low`, `medium`, `high`, `xhigh`, `max`) in [`analyzer/src/config.py`](../analyzer/src/config.py), [`analyzer/src/ai_analyst.py`](../analyzer/src/ai_analyst.py), [`.env.example`](../.env.example), and [`analyzer/src/main.py`](../analyzer/src/main.py), mapping to `output_config.effort` for Anthropic/MiniMax (`MiniMax-M3.1`, `MiniMax-M4`) and `reasoning_effort` for OpenAI/OpenRouter with HTTP 400 fallback and omitted by default for `MiniMax-M3` compatibility.

---

## [2026-12-10] feat | Added AVM FRITZ!Box Standalone Monitoring via TR-064 (`feature/fritzbox-monitoring`)

- Completed `/grill-me` design lock and implemented standalone AVM FRITZ!Box monitoring (`ROUTER_SOURCE=fritzbox`) decoupled from pfSense while remaining optionally compatible with `{app="endpoint_audit"}`:
  - **Collector Service ([`fritzbox-collector/`](../fritzbox-collector/fritzbox_collector/main.py))**: Built Python 3.12 TR-064 polling service (`fritzconnection`) with `--probe`, `--once`, `--dry-run`, secret-redacted logging, multi-language (`DE`/`IT`/`EN`) `GetDeviceLog` parser ([`log_parser.py`](../fritzbox-collector/fritzbox_collector/log_parser.py)), deterministic baseline & delta engine ([`state_diff.py`](../fritzbox-collector/fritzbox_collector/state_diff.py)), and gzipped Bearer HTTP shipper (`shipper.py`).
  - **Vector & Isolated Compose ([`config/vector/vector.yaml`](../config/vector/vector.yaml), [`docker-compose.fritzbox.yml`](../docker-compose.fritzbox.yml))**: Added fail-closed `fritzbox_http` (`TCP 5143`, `/v1/fritzbox`) -> `parse_fritzbox_events` -> `loki_fritzbox_sink` (`{app="fritzbox"}`), optional `fritzbox` Compose profile in [`docker-compose.yml`](../docker-compose.yml), and isolated standalone stack [`docker-compose.fritzbox.yml`](../docker-compose.fritzbox.yml) + [`.env.fritzbox.example`](../.env.fritzbox.example) on alternate ports (`3101`, `5143`, `5144`).
  - **Analyzer & Suppression ([`analyzer/src/fritzbox_filter.py`](../analyzer/src/fritzbox_filter.py), [`analyzer/src/known_fritzbox_rules.py`](../analyzer/src/known_fritzbox_rules.py))**: Added `ROUTER_SOURCE=fritzbox`, `FritzBoxFilterEngine`, `KnownFritzBoxRulesStore` (with UTC `time_window_utc` support + Telegram snippets), `LokiClient.fetch_fritzbox_events`, `FRITZBOX_SYSTEM_PROMPT_TEMPLATE`, `[FritzBoxMon]` Telegram rendering, and cross-layer `EndpointCorrelationEngine` support.
  - **Ecosystem & Verification**: Created [`config/grafana/dashboard-fritzbox.json`](../config/grafana/dashboard-fritzbox.json), [`scripts/simulate_fritzbox_events.py`](../scripts/simulate_fritzbox_events.py), `fritzbox-summary`/`fritzbox-devices`/`fritzbox-exposure` commands in `hermes_skill/query_pfsense_loki.py`, `--router <pfsense|fritzbox>` and `--isolated` support in [`setup.sh`](../setup.sh), comprehensive tests in [`tests/test_fritzbox_monitoring.py`](../tests/test_fritzbox_monitoring.py), OKF component page [`wiki/components/fritzbox-monitoring.md`](components/fritzbox-monitoring.md), and operational runbook [`wiki/runbooks/fritzbox-setup-and-testing.md`](runbooks/fritzbox-setup-and-testing.md).

---

## [2026-12-15] feat | Implemented XSenseMon Web UI (Milestone 1) & Zero-Docker-Socket Hot-Reload (`feature/web-ui`)

- Completed `/grill-me` design lock and implemented Milestone 1 of the **XSenseMon** Web UI control plane without requiring Docker socket privileges:
  - **Encrypted Shared Runtime Store (`shared/runtime_store/`)**: Built SQLite WAL store (`db.py`) with Fernet-encrypted secrets (`crypto.py`, `0600` `.secret.key`), `settings_schema.py` (with 1-click legacy `.env` import), `scrypt` local user auth (`admin`/`readonly`), HttpOnly sessions, personal API keys (`xsm_...`), service heartbeats, AI report persistence, and manual trigger queue, plus atomic `vector_renderer.py` for Vector `--watch-config`.
  - **Hot-Reload & Standby Integration (`analyzer/`, `fritzbox-collector/`)**: Added `AppConfig.from_runtime_settings`, `CollectorConfig.from_runtime_settings`, Web-UI-only mode (`telegram_enabled=false`), live `config_version` hot-reload, `waiting_setup`/`standby` states (keeping `fritzbox-collector` in standby when pfSense sits behind an upstream FRITZ!Box DMZ), and deterministic UID/GID `10001:10001` across containers.
  - **Web Backend & Dual HTTP/HTTPS Server (`web/backend/`)**: Built FastAPI API + static SPA server with dual HTTP (`8080`) / self-signed HTTPS (`8443`) Uvicorn launcher (`server.py`, `tls.py`), Origin/Referer CSRF protection, per-IP login rate limiting, and live auto-discovery (`discovery_service.py`, `loki_reader.py`) for Ollama/LM Studio, Telegram `/getUpdates`, pfSense passive syslog + Double-NAT DMZ detection, FRITZ!Box TR-064 probing, and UDP `5140 -> Vector -> Loki` smoke testing.
  - **Frontend (`web/frontend/`)**: Built React 19 + TypeScript + Vite + Tailwind CSS v4 + Radix UI + Recharts SPA inspired by Xormon/TrueNAS (zero emojis, Dark default + Light/System theme switcher, Bootstrap, Login, 5-step Guided Setup Wizard, Dashboard with manual trigger & pipeline sync status, Reports viewer, Settings, and User Profile/API Keys/Users management).
  - **Verification**: Updated `docker-compose.yml` (`.env` optional) and `.github/workflows/ci.yml`, added `tests/test_web_ui_m1.py` (96/96 `pytest` passing, `ruff` clean, `tsc && vite build` clean), and verified live on macOS Docker Desktop across all 5 containers (`loki`, `web`, `vector` `SIGHUP` `--watch-config` reload, `analyzer`, `fritzbox-collector` standby) and browser E2E walkthrough in Dark and Light themes. Documented in Section 13 of [`DESIGN.md`](../DESIGN.md), [`wiki/components/web-ui-and-hot-reload.md`](components/web-ui-and-hot-reload.md), and [`README.md`](../README.md).

---

## [2026-12-15] governance | Added Critical Engineering Partnership & Constructive Pushback Policy to AGENTS.md

- Added Section 5 (`Critical Engineering Partnership & Constructive Pushback`) to [`AGENTS.md`](../AGENTS.md) establishing that the agent must actively challenge assumptions, evaluate security/false-positive/UX trade-offs, and reach shared architectural agreement with the user rather than passively complying.

---

## [2026-12-15] feat | Implemented XSenseMon Web UI Milestone 2 (Rules CRUD, 1-Click Report Suppress, Network & Event Explorer) (`feature/web-ui`)

- Completed Milestone 2 of the **XSenseMon** Web UI with shared zero-drift backend reuse of `analyzer/src/known_*.py` and `device_identity.py`:
  - **Packaging & SQLite Migration ([`web/Dockerfile`](../web/Dockerfile), [`docker-compose.yml`](../docker-compose.yml), [`shared/runtime_store/db.py`](../shared/runtime_store/db.py))**: Copied `analyzer/src/` into the `web` image, mounted `analyzer_state:/app/analyzer_state:ro` while keeping `xsensemon-*` container names and `xsensemon_net`, and added idempotent `suggested_rules_json` migration + `record_audit_event()` to `RuntimeStore`.
  - **Analyzer Suggestions & Report Suppression ([`analyzer/src/main.py`](../analyzer/src/main.py), [`web/backend/routers/reports.py`](../web/backend/routers/reports.py))**: Populated deterministic flow/endpoint/FRITZ!Box `suggested_rules` on stored AI reports, annotated live `already_suppressed` flags, and implemented `POST /api/reports/{id}/suppress`.
  - **Rules CRUD & Network APIs ([`rules.py`](../web/backend/routers/rules.py), [`network.py`](../web/backend/routers/network.py), [`loki_reader.py`](../web/backend/loki_reader.py))**: Implemented full CRUD + catch-all wildcard validation for Known Flows, Endpoint Rules, FRITZ!Box Rules, Global Whitelists (`PUT /api/rules/whitelists` with Vector reload), LAN device inventory (`dhcp_leases.json` + Loki), Endpoint Agent status + token reveal/rotation + per-OS install snippets, and allowlisted LogQL Event Explorer.
  - **React UI (`RulesPage.tsx`, `NetworkPage.tsx`, `ReportsPage.tsx`, `Primitives.tsx`, `AppShell.tsx`)**: Built Xormon/TrueNAS-aligned Dark/Light tabs, tables, Add/Delete/Rotate modals, accessible `CopyButton` with clipboard fallback, expandable JSON payload disclosures, and inline event suppression.
  - **Verification**: Added [`tests/test_web_ui_m2.py`](../tests/test_web_ui_m2.py) (`102 passed` across `pytest`, `ruff` clean, `tsc && vite build` clean) and verified live against an isolated 5-container Docker Desktop test stack (`xsensemon-m2-test`) + Chromium browser E2E walkthrough with 0 console/network errors. Updated [`DESIGN.md`](../DESIGN.md), [`README.md`](../README.md), and [`wiki/components/web-ui-and-hot-reload.md`](components/web-ui-and-hot-reload.md).

---

## [2026-12-15] enhance | Added Fast PTR/OUI Device Enrichment, Clean Event Summaries & Rule Advisor + Review/Edit (`feature/web-ui`)

- Addressed three live operational findings observed on real pfSense (`kea-dhcp4`) + Double-NAT telemetry:
  1. **Parallel Cached PTR, MAC OUI Vendor & Interface Context (`web/backend/loki_reader.py`, `web/backend/routers/network.py`, `NetworkPage.tsx`)**: Added non-blocking parallel Reverse DNS (`PTR`) lookups with TTL cache (30m positive / 5m negative, 0.5s deadline) when `enable_ptr_fallback=true`, offline `lookup_mac_vendor()` enrichment under MAC addresses, and automatic `pfsense_interface_context` subnet mapping replacing redundant `dhcp` interface strings.
  2. **Clean DHCP & Auth Event Explorer Summaries (`web/backend/loki_reader.py`)**: Stripped `"unknown"` destination/protocol placeholders and syslog RFC3164/5424 headers so `dhcp_lease` and `pfsense_auth_daemon` entries render informative summaries instead of `-> unknown (unknown)`.
  3. **Rule Advisor, Atomic Rule Editing & Review-First Workflow (`web/backend/routers/rules.py`, `RuleEditorModal.tsx`, `RulesPage.tsx`, `ReportsPage.tsx`, `NetworkPage.tsx`)**: Implemented `PUT /api/rules/{flows|endpoint|fritzbox}/{rule_id}` atomic editing, `GET /api/rules/suggestions` (`24h`/`7d`, up to 10 candidates per rule type with broad-wildcard caution badges), and a unified `RuleEditorModal` enforcing **Review & Edit** (including disabled draft saves) everywhere rules are created or adjusted.
- Added automated test coverage in [`tests/test_web_ui_m2.py`](../tests/test_web_ui_m2.py) and updated [`DESIGN.md`](../DESIGN.md) and [`wiki/components/web-ui-and-hot-reload.md`](components/web-ui-and-hot-reload.md).

---

## [2026-12-15] fix | Telemetry Volume Chronological Bucketing, PTR->DHCP Source Upgrade & Report Language Dropdown (`feature/web-ui`)

- Resolved three Web UI operational and UX issues discovered during live testing:
  1. **Telemetry Volume Chart Wrap-Around & Local Timezone (`web/backend/loki_reader.py`, `web/frontend/src/pages/DashboardPage.tsx`)**: Fixed `fetch_dashboard_overview()` hourly bucket key collisions (`HH:00` causing the current hour to overwrite index `0` in 24h/72h views) by keying buckets on full UTC ISO hour timestamps (`timestamp`), and updated Recharts `XAxis`/`Tooltip` formatters to render in the browser's local timezone with color-coded legend indicators.
  2. **Network Inventory Source Upgrade & Clarity (`web/backend/loki_reader.py`, `web/frontend/src/pages/NetworkPage.tsx`)**: Updated `fetch_discovered_devices()` to promote `source: "ptr"` entries to `dhcp`, `endpoint_agent`, or `fritzbox` once authoritative DHCP lease, Endpoint Agent, or TR-064 records arrive, and replaced raw `ptr` badges with `DNS (PTR)` + explanatory tooltips explaining why Layer-2 MAC addresses populate upon DHCP renewal or agent enrollment.
  3. **Report Language Dropdown & Settings Cleanup (`web/frontend/src/lib/constants.ts`, `SettingsPage.tsx`, `WizardPage.tsx`)**: Replaced the free-text `Report Language` input in Settings with a shared `<Select>` dropdown offering major European languages (English, Italian, French, German, Spanish, Portuguese, Dutch, Polish) while preserving any legacy custom value, and removed a duplicated `Discovered Interfaces` block from the Settings AI Engine section.
- Added unit tests in [`tests/test_web_ui_m2.py`](../tests/test_web_ui_m2.py) (`108 passed` in `pytest`, `tsc --noEmit && vite build` clean, and `xsensemon-web` rebuilt healthy). Updated [`wiki/components/web-ui-and-hot-reload.md`](components/web-ui-and-hot-reload.md).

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
