# PfsenseMon — AI-Powered pfSense Security Monitoring System

## 1. Understanding Summary

- **What is being built**: A containerized security monitoring and AI anomaly detection pipeline (**PfsenseMon**) for **pfSense** firewall logs, integrating **Vector** (Syslog ingestion, VRL parsing, and 60-second aggregation), **Grafana Loki** (log storage integrated with an existing **Grafana** server), a **Python AI Analyzer** container powered by the **Anthropic API (Claude)** and **Telegram Bot** notifications, plus an interactive investigation skill for **Hermes Agent**.
- **Why it exists**: Raw WAN firewall logs are dominated by Internet background radiation (automated bots and port scanners). Sending raw logs directly to an LLM wastes tokens and obscures high-value security signals. By filtering and pre-aggregating logs at the ingestion edge with Vector and applying a "Zero-Token" pre-check in Python, the system detects real threats (compromised internal devices, targeted scans, unauthorized access) at minimal cost.
- **Target Audience**: Network and firewall administrator seeking clear visibility via Grafana dashboards, proactive anomaly alerts on Telegram, and on-demand conversational threat hunting via Hermes Agent.
- **Monitoring Perimeter (3-Tier Hybrid Strategy)**:
  - **Tier 1 (`tier_1_outbound_suspicious`)**: Outbound traffic (`LAN/VLAN -> WAN`) blocked by the firewall or targeting non-standard ports (excluding standard web/DNS/NTP traffic on ports `80, 443, 53, 123`), aimed at spotting compromised internal hosts, C2 callbacks, or data exfiltration. Stored 1:1 without loss.
  - **Tier 2 (`tier_2_access_and_auth`)**: Inbound WAN traffic explicitly allowed (`action=pass`, e.g., exposed NAT services or VPNs) and pfSense authentication/system events (`sshd`, WebGUI logins, OpenVPN/WireGuard). Stored 1:1 without loss.
  - **Tier 3 (`tier_3_wan_blocked`)**: Inbound WAN traffic blocked by the firewall (`action=block`). Aggregated by Vector in 60-second windows by `(src_ip, dst_port, proto)` with a `hit_count` counter, reducing log volume by ~90% while preserving full statistical visibility.
- **Key Constraints**:
  - Docker Compose deployment for Vector, Loki, and the Python Analyzer.
  - Integration with an **already existing Grafana server** in the infrastructure.
  - Integration with an **already existing Hermes Agent** running on an Ubuntu VM inside an isolated VLAN (requiring only a single read-only firewall rule to Loki on `TCP 3100`).
  - Language policy: All user interactions in chat take place in Italian; all code, comments, configurations, and documentation are written in English.
- **Explicit Non-Goals (v1)**:
  - No automated firewall rule mutation (auto-ban) on pfSense to avoid accidental lockouts caused by false positives.
  - No Deep Packet Inspection (payload inspection); analysis operates on Syslog metadata (`filterlog` and system daemons).

---

## 2. Assumptions & Non-Functional Requirements

- **Scale & Traffic Volume**: Home Lab / SMB environment (1 pfSense appliance generating hundreds to a few thousand firewall events per minute).
- **Performance & API Cost Control**:
  - Batch evaluation runs every **15 minutes** (configurable via environment variables).
  - **Zero-Token Pre-Filter**: The Python service evaluates event counts and thresholds locally against Loki before calling the Anthropic API. If no Tier 1/2 anomalies occur and Tier 3 WAN blocks remain below threshold, **0 Anthropic API tokens** are consumed.
  - Prompt payload is capped (top 25 aggregated offenders/events per window) to guarantee predictable token usage and low latency.
- **Security & Privacy**:
  - Secrets (`ANTHROPIC_API_KEY`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`) are injected exclusively via an unversioned `.env` file.
  - Syslog (`UDP 5140`) and Loki (`TCP 3100`) are bound to the internal management network only.
  - Hermes Agent remains isolated in its dedicated VLAN, granted strictly scoped access (`Hermes_IP -> Loki_IP:3100/TCP`).
- **Reliability & Storage Retention**:
  - Loki retention is configured to **30 days** by default with automatic compaction.
  - Vector uses disk-backed buffering so temporary Loki restarts do not drop incoming pfSense Syslog packets.

---

## 3. Decision Log

| Decision | Alternatives Considered | Rationale |
| :--- | :--- | :--- |
| **Vector + Loki in Docker linked to existing Grafana** | Deploying a duplicate Grafana container; using plain flat-file Syslog | Reuses the existing Grafana instance as a visualization frontend while Loki provides fast label-based indexing (`security_tier`, `interface`, `action`, `direction`). |
| **3-Tier classification with 60s WAN block aggregation in Vector** | Storing 100% raw blocked WAN packets; monitoring only outbound traffic | Compresses repetitive WAN scanner noise by ~90% (`hit_count`) while keeping 100% granularity for high-priority outbound anomalies (Tier 1) and auth/allowed access (Tier 2). |
| **Hybrid Architecture: Deterministic Python Container + Hermes Skill** | Running a 15-minute native LLM cron inside Hermes; completely isolating Hermes | Native Hermes cron jobs invoke an LLM session on every tick (96x/day) even when idle. A lightweight Python container performs a free local check ("Zero-Token Filter") and calls Anthropic only on anomalies, while Hermes acts as an interactive on-demand SOC analyst. |
| **Multi-Provider & Local LLM Engine (`LLM_PROVIDER`)** | Hardcoding Anthropic SDK only; adding heavy `litellm`/`openai` dependencies | Supports `anthropic` (MiniMax/Claude via `/v1/messages`), `ollama` (local models without API key), `openai` (LM Studio/vLLM/OpenAI via `/v1/chat/completions`), and `openrouter` using native `httpx` while keeping 100% `.env` backward compatibility. |
| **Post-Filter GeoIP & ASN Enrichment (`analyzer/src/geoip.py`)** | Enriching every raw packet in Vector VRL; shipping heavy `.mmdb` databases | Runs batch GeoIP/ASN resolution only when `should_invoke_ai == True` (preserving 0 external calls during quiet windows) and enriches both the LLM prompt payload and Telegram alerts (`ENABLE_GEOIP=true/false`). |
| **Self-Contained Defensive Bash Quick-Start Wizard (`setup.sh`)** | Thin Bash wrapper + Python wizard inside Docker container; multi-file Bash library (`scripts/lib/*.sh`); requiring Python 3.12+ / `uv` on the host | Zero host Python dependencies required (runs on macOS Bash 3.2+ and Linux Bash 4+ with just `bash`, `curl`, and `docker compose`), avoids container UID/GID `.env` permission pitfalls, detects the host's physical LAN IP directly, uses a multi-fallback JSON helper (`python3`/`jq`/POSIX `grep`+`sed`) for live `/v1/models` and Telegram `/getUpdates` auto-discovery, and delegates E2E smoke testing to the running `analyzer` container. |
| **Dual Output: Telegram Alert + `[AI_REPORT]` ingestion back into Loki** | Telegram only; Email only | Telegram provides instant mobile alerting, while pushing the AI analysis back into Loki allows viewing historical Claude reports inside a dedicated Grafana panel. |
| **English for all code and documentation** | Italian or mixed language in codebase | Follows standard software engineering best practices and explicit project rule (`AGENTS.md`). |

---

## 4. System Architecture & Data Flow

```mermaid
flowchart LR
    PFS["pfSense Firewall<br/>(Syslog UDP 5140)"] -->|Raw CSV filterlog + Auth| VEC["Vector<br/>(Docker Container)"]
    VEC -->|Tier 1 & 2: Raw JSON<br/>Tier 3: 60s Aggregated JSON| LOKI["Grafana Loki<br/>(Docker - TCP 3100)"]
    LOKI <-->|Data Source Query| GRAF["Existing Grafana Server<br/>(Dashboards)"]
    LOKI <-->|LogQL Poll every 15m| PY["PfsenseMon Analyzer<br/>(Python Docker Container)"]
    PY -->|Only if thresholds exceeded| CLAUDE["Anthropic API<br/>(Claude)"]
    PY -->|Formatted Alert| TG["Telegram Bot"]
    PY -->|Store AI Summary| LOKI
    HERMES["Hermes Agent<br/>(Ubuntu VM - Isolated VLAN)"] -.->|FW Rule: TCP 3100 Only<br/>Interactive Queries| LOKI
```

### 4.1 Component Breakdown

1. **`vector` (`timberio/vector`)**:
   - **Input**: Listens on `0.0.0.0:5140/UDP` for pfSense syslog messages.
   - **Processing (VRL)**:
     - Parses standard pfSense `filterlog` CSV payloads (IPv4 and IPv6) and authentication daemons (`sshd`, `openvpn`, `wireguard`, `php-fpm` WebGUI).
     - Drops irrelevant local chatter (link-local IPv6 `fe80::`/`ff02::`, IGMP, mDNS, local broadcast).
     - Assigns `security_tier` (`tier_1_outbound_suspicious`, `tier_2_access_and_auth`, `tier_3_wan_blocked`).
     - Routes `tier_3_wan_blocked` through a `reduce` transform (60s window grouped by `src_ip`, `dst_port`, `proto`, `interface`) accumulating `hit_count`.
   - **Output**: Ships structured JSON logs to `http://loki:3100/loki/api/v1/push` with low-cardinality labels (`app="pfsense"`, `security_tier`, `action`, `direction`).

2. **`loki` (`grafana/loki`)**:
   - **Storage**: TSDB single-store configuration on local Docker volume with 30-day retention Policy enabled via Compactor.
   - **API**: Exposes port `3100/TCP` for Grafana Data Source integration, the Python Analyzer, and the Hermes Agent skill.

3. **`analyzer` (Custom Python Container)**:
   - **Scheduler**: Runs a deterministic check every `ANALYSIS_INTERVAL_MINUTES` (default: `15`).
   - **Zero-Token Filter**: Queries Loki across the 3 tiers. Triggers Anthropic API analysis only if:
     - Any `tier_1_outbound_suspicious` event is present (excluding whitelisted internal IPs/ports), OR
     - Any anomalous `tier_2_access_and_auth` event is present (e.g., failed logins or unexpected WAN `pass` traffic), OR
     - Any `tier_3_wan_blocked` source IP exceeds `WAN_BLOCK_THRESHOLD` hits (e.g., 50 hits) or scans more than `WAN_PORT_SCAN_THRESHOLD` distinct ports (e.g., 10 ports) within the window.
   - **Deduplication Cache**: Tracks recently alerted `(src_ip, tier, reason)` tuples with a configurable cooldown TTL (default: `120` minutes) to prevent alert fatigue during sustained scans.
   - **AI Evaluation**: Calls Anthropic (`claude-sonnet-4-5` or configurable model) with a structured system prompt returning severity (`INFO`, `WARNING`, `CRITICAL`), executive summary, technical breakdown, and recommended remediation.
   - **Notification & Persistence**: Sends a Markdown-formatted message to Telegram and pushes the report back to Loki with label `security_tier="ai_report"`.

4. **`hermes_skill` (Standalone CLI & Skill for Hermes Agent on Ubuntu)**:
   - A zero-dependency (or minimal `requests`/`urllib`) Python CLI tool and `SKILL.md` descriptor to install on the Hermes Ubuntu VM.
   - Supports commands such as:
     - `summary --hours 24`: Aggregated overview of Tier 1, 2, and 3 events.
     - `inspect-ip <IP> --days 7`: Full timeline of activity for a specific IP in Loki.
     - `outbound-anomalies --hours 24`: Detailed list of internal devices triggering Tier 1 rules.

---

## 5. Error Handling, Edge Cases & Testing Strategy

### 5.1 Error Handling
- **Loki Downtime**: Vector buffers incoming UDP syslog events on disk (`buffer.type = "disk"`) and retries automatically when Loki recovers.
- **Anthropic API Failures**: The Python Analyzer implements exponential backoff (3 retries on HTTP 429/5xx). If Anthropic remains unreachable during a high-priority event, the Analyzer sends a **fallback raw statistical alert** directly to Telegram so critical security events are never silently dropped.
- **Telegram Delivery Failures**: Logged locally and pushed to Loki (`security_tier="system_error"`) with retry logic.

### 5.2 Edge Cases
- **High-Volume Legitimate Outbound Traffic**: Configurable `WHITELIST_INTERNAL_IPS` and `WHITELIST_OUTBOUND_PORTS` in `.env` prevent noisy false positives from known P2P, gaming, or backup applications.
- **DDoS / Massive Distributed Scans**: The Python aggregator summarizes total volume and truncates the offender table sent to Claude to the **Top 25 sources**, preventing token overflow.

### 5.3 Testing Strategy
- **Synthetic Log Generator (`scripts/simulate_pfsense_logs.py`)**: Sends realistic pfSense `filterlog` and `sshd` UDP syslog packets to Vector (`localhost:5140`), simulating:
  1. Normal background WAN noise (below threshold),
  2. Aggressive multi-port WAN scan from a single external IP (Tier 3 threshold breach),
  3. Suspicious outbound connection from a LAN IP to port `4444/TCP` (Tier 1 alert),
  4. Failed SSH / WebGUI login attempts (Tier 2 alert).
- **Unit Tests (`tests/`)**: Pytest suite testing VRL parsing logic, Python Zero-Token threshold evaluation, deduplication cache, and Anthropic/Telegram payload formatting.

---

## 6. Planned Repository Structure

```text
PfsenseMon/
├── AGENTS.md                        # Project rules (Italian chat / English code & docs)
├── DESIGN.md                        # Validated architecture and design specification
├── README.md                        # Step-by-step setup guide (pfSense, Docker, Grafana, Hermes)
├── setup.sh                         # Self-contained interactive Quick-Start & onboarding wizard
├── docker-compose.yml               # Vector + Loki + Python AI Analyzer stack
├── .env.example                     # Template for API keys, thresholds, and whitelists
├── config/
│   ├── vector/
│   │   └── vector.yaml              # Syslog ingestion, VRL parsing, 3-tier classification & 60s reduce
│   ├── loki/
│   │   └── loki-config.yaml         # Loki single-binary configuration with 30-day retention
│   └── grafana/
│       └── dashboard-pfsense.json   # Ready-to-import Grafana dashboard for the 3 tiers + AI reports
├── analyzer/
│   ├── Dockerfile                   # Lightweight Python 3.12 container image
│   ├── requirements.txt             # Dependencies (anthropic, httpx, pydantic, etc.)
│   └── src/
│       ├── __init__.py
│       ├── config.py                # Environment configuration & thresholds
│       ├── loki_client.py           # LogQL querying, aggregation & pushing AI reports back to Loki
│       ├── filter_engine.py         # Zero-Token threshold evaluator & anti-spam deduplication cache
│       ├── ai_analyst.py            # Anthropic Claude API client & SOC prompt engineering
│       ├── notifier.py              # Telegram Bot notifier with raw fallback support
│       └── main.py                  # Scheduler loop & CLI entrypoint
├── hermes_skill/
│   ├── SKILL.md                     # Hermes Agent skill definition and usage instructions
│   └── query_pfsense_loki.py        # Self-contained CLI script for Hermes to query Loki
├── scripts/
│   └── simulate_pfsense_logs.py     # Traffic simulator to test the pipeline before touching pfSense
└── tests/
    ├── test_filter_engine.py        # Unit tests for Zero-Token filter and deduplication logic
    ├── test_regressions.py          # Regression suite (Local LLMs, Structured Output, GeoIP, VRL & Wiki lint)
    ├── test_scheduler_and_redaction.py # Scheduler catch-up and secret redaction tests
    └── test_setup_wizard.py         # Automated tests for setup.sh (--help, --check, .env generation & permissions)
```

---

## 7. Interactive Quick-Start & Onboarding Wizard (`setup.sh`)

### 7.1 Understanding Summary
- **What is being built**: An interactive, self-contained Quick-Start and onboarding script (`setup.sh`) in the project root that takes a freshly cloned repository through prerequisite checks, guided `.env` generation with live auto-discovery, Docker Compose deployment, and optional end-to-end synthetic verification.
- **Why it exists**: Manual `.env` configuration is error-prone (host vs. container URLs for local LLMs, model identifier typos, numeric Telegram `chat_id` lookup, timeout tuning for local models). `setup.sh` reduces onboarding to under 2 minutes while providing immediate E2E confidence.
- **Target Audience**: Network administrators, homelab/SOHO operators, and developers deploying `PfsenseMon` on macOS (Apple Silicon) or Linux hosts.
- **Key Constraints**:
  - Zero host Python package dependencies required: runs anywhere with standard `bash` (compatible with macOS Bash 3.2+ and Linux Bash 4+/5+), `curl`, and `docker compose`.
  - Express + Advanced flow: prompts only for essential settings (LLM provider/model, report language, Telegram credentials) with provider-aware smart defaults, offering an optional `[y/N]` toggle for advanced ports, thresholds, and whitelists.
- **Explicit Non-Goals**:
  - Does not auto-install Docker Engine or OS packages via `apt`/`brew`.
  - Does not mutate remote pfSense/OPNsense appliances or SSH into the Hermes VM automatically (prints ready-to-copy snippets populated with the detected Docker host LAN IP instead).

### 7.2 Assumptions & Non-Functional Requirements
- **Credential Security**: `.env` and any `.env.bak` backups are written atomically with `chmod 600` (`umask 077`). Secret inputs (`ANTHROPIC_API_KEY`, `OPENROUTER_API_KEY`, `LLM_API_KEY`, `TELEGRAM_BOT_TOKEN`) use silent terminal reads (`read -r -s`) and are never echoed to stdout logs.
- **Cross-Platform Compatibility**: Avoids Bash 4+-only associative arrays (`declare -A`) and GNU-specific `sed -i` flags so the script runs identically on macOS (`bash 3.2`) and Linux.
- **Dual Host/Container URL Mapping**: When probing local LLM servers (`LM Studio` on port `1234` or `Ollama` on port `11434`) during the wizard, `setup.sh` queries `http://localhost:<port>/v1/models` from the host, while persisting `http://host.docker.internal:<port>/v1` into `.env` for the `analyzer` container.
- **Network Timeouts**: All live discovery HTTP calls (`curl`) enforce `--max-time 5` with graceful manual fallback if an endpoint is offline.

### 7.3 Wizard Decision Log

| Decision | Alternatives Considered | Rationale |
| :--- | :--- | :--- |
| **Full Guided Onboarding Scope** | Config-only generator; full OS package installer | Covers pre-flight checks, `.env` wizard, `docker compose up -d --build`, optional E2E smoke test, and final copy-paste integration summary without risky OS-level package mutations. |
| **Zero Host Python Dependencies (Bash 3.2+ + `curl` + multi-fallback JSON helper)** | Requiring Python 3.12 + `uv` + `rich` on host; running wizard inside a temporary Docker container | Allows immediate execution on bare Linux servers and macOS without pre-building containers or hitting container UID/GID permission issues when writing `.env`. |
| **Idempotent Existing `.env` Handling with `.env.bak` (`0600`)** | Always overwriting; aborting if `.env` exists | Lets users safely re-run `./setup.sh` to either keep their current `.env`, reconfigure with an automatic backup, or jump straight to E2E diagnostics. |
| **Assisted Auto-Discovery (`/v1/models` + Telegram `/getUpdates`)** | Blind text input only | Eliminates model name typos on LM Studio/Ollama/OpenRouter and resolves numeric `TELEGRAM_CHAT_ID` interactively when the user sends `/start` to their bot. |
| **Two-Speed Smoke Test (Fast ~10s vs. Full ~65s)** | Forcing a mandatory 65s wait every time | Fast mode injects Tier 1 (`outbound`) and Tier 2 (`auth`) scenarios (forwarded 1:1 by Vector without the 60s Tier 3 `reduce` window), while Full mode tests all 3 tiers including the 60s aggregation flush. |

### 7.4 Architecture & CLI Modes (`setup.sh`)
1. **CLI Flags**:
   - `./setup.sh` (default): Interactive onboarding workflow.
   - `./setup.sh --check`: Non-interactive pre-flight and `.env` validation (exit code `0` if valid, non-zero otherwise).
   - `./setup.sh --test-only`: Runs the interactive E2E smoke test against the running stack.
   - `./setup.sh --non-interactive`: Generates `.env` from environment variables/defaults for automated testing.
   - `./setup.sh --help`: Displays usage documentation.
2. **Internal Modules**:
   - `ui_helpers`: ANSI styling (respecting `NO_COLOR`), `prompt_choice`, `prompt_input`, `prompt_secret`, `json_extract` (`python3` -> `jq` -> POSIX `grep`/`sed`).
   - `preflight_checks`: Verifies `docker`, `docker compose`, `curl`, Docker daemon readiness, port availability (`UDP 5140`, `TCP 3100`), and detects host LAN IP (`detect_host_ip`).
   - `env_wizard`: Handles existing `.env` menu, provider selection (`LM Studio`, `Ollama`, `MiniMax`, `Anthropic`, `OpenRouter`, `OpenAI-compatible`), live `/v1/models` discovery, Telegram `/getMe` + `/getUpdates` `chat_id` discovery, optional advanced settings, and `0600` file generation.
   - `stack_deploy`: Executes `docker compose up -d --build` and polls `http://localhost:${LOKI_HTTP_PORT}/ready` until healthy.
   - `smoke_test`: Executes `simulate_pfsense_logs.py` and `python -m src.main --once --reset-dedup` inside `pfsensemon-analyzer` (Fast ~10s or Full ~65s; Dry-Run or Live AI + Telegram).
   - `print_next_steps`: Outputs pre-filled configuration snippets for pfSense Remote Syslog, Grafana Loki Data Source, and the Hermes Agent skill using the detected `<HOST_IP>`.

---

## 8. Multi-Source DNS Resolver Telemetry & FQDN Flow Correlation

### 8.1 Understanding Summary
- **What is being designed**: A decoupled, router-agnostic DNS ingestion, normalisation, and correlation layer in PfsenseMon that attributes Layer 3/4 firewall flows to resolved Domain Names (FQDNs) and deterministically detects native DNS threats (DGA malware, `NXDOMAIN` storms, tunneling, and IoT anomaly beacons).
- **Why it exists**: Packet filtering logs alone produce "firewall blindness" against modern Anycast CDN IPs (Cloudflare, AWS, Akamai) where thousands of legitimate and malicious services share identical IP addresses. Correlating DNS queries captures the intent *before* packet establishment, while spotting threats that never produce successful L3/L4 TCP/UDP connections (`NXDOMAIN` failures).
- **Target Audience**: Homelab operators, prosumers, and small business network administrators seeking actionable, human-readable security intelligence without enterprise SIEM complexity.
- **Key Constraints**:
  - **Decoupled & Agnostic Schema**: Vector acts as the universal normalizer. Initial reference implementation targets pfSense/OPNsense native **Unbound**, but outputs a unified JSON schema compatible with `dnsmasq` (OpenWrt, UniFi), Pi-hole (`FTL`), and AdGuard Home.
  - **Storage & Scale Management**: Ingestion in Vector is selective and aggregated. Error responses (`NXDOMAIN`, `SERVFAIL`) and unique IP-domain mappings are retained with high fidelity; routine repetitive queries are aggregated over 60s windows with a 7-day retention in Loki (vs 30 days for firewall logs).
  - **Strict Zero-Token & Privacy Preservation**: Routine web browsing queries are NEVER submitted to the LLM. Only resolved domains directly linked to alerted Tier 1/3 firewall events or mathematically validated DNS anomalies enter the AI analyst prompt payload.
  - **Graceful Fail-Open Degradation**: Soft dependency on DNS telemetry. If DNS logging is disabled or absent on the router, PfsenseMon logs an `INFO` note and continues monitoring firewall telemetry with zero interruptions or crashes.
- **Explicit Non-Goals**:
  - No active DNS proxying, forwarding, or recursive server implementation (PfsenseMon is strictly an observer).
  - No active sinkholing or domain blocking mutation (does not replace Pi-hole or `pfBlockerNG`).
  - No indefinite storage of raw user web browsing histories.

### 8.2 Assumptions & Non-Functional Requirements
- **Correlation Window**: Temporal correlation occurs across an in-memory sliding window matching the analysis interval (`ANALYSIS_INTERVAL_MINUTES=60`).
- **Internal Domain Exclusions**: Local suffixes (`.lan`, `.local`, `.home.arpa`, `in-addr.arpa`) are excluded from DGA/anomaly algorithms to prevent false positives from mDNS or local service discovery.
- **Dedicated Syslog Ingestion Port**: Vector listens on a distinct port (e.g. `UDP 5141`) to completely decouple DNS syslog ingestion from `UDP 5140` firewall packet parsing.

### 8.3 DNS Decision Log

| # | Decision | Alternatives Considered | Rationale |
| :--- | :--- | :--- | :--- |
| **D1** | **Strict Passive Observability & Threat Intelligence Role** | Active DNS blocking via API or generating sinkhole blocklists | Upholds YAGNI; avoids race conditions, false-positive disruptions, and feature overlap with native pfSense tools (`pfBlockerNG`) or Pi-hole. |
| **D2** | **Decoupled & Agnostic Universal Schema (Vector Normalizer)** | Tightly coupled pfSense Unbound-only ingestion | Enables immediate implementation for pfSense/OPNsense while remaining 100% prepared for the multi-brand roadmap (`dnsmasq`, UniFi, OpenWrt, Pi-hole). |
| **D3** | **Selective Ingestion & Aggregation with 7-Day Loki Retention** | Storing 100% of raw queries for 30 days; volatile in-memory-only cache | Protects host SSD I/O and Loki query performance while preserving full forensics for all failures (`NXDOMAIN`, `SERVFAIL`) and distinct IP mappings. |
| **D4** | **Decoupled Vector Pipeline + Hybrid Correlation in Python Analyzer** | Real-time stream-join inside Vector VRL; separate SQLite database container | Simplest, stateless, robust architecture with zero new container services, 100% testable via unit tests and synthetic logs. |

### 8.4 Architecture, Components & Data Flow

```mermaid
flowchart LR
    A["pfSense / OPNsense<br/>(Unbound Syslog UDP 5141)"] --> VEC["Vector Ingestion & Normalizer<br/>(config/vector/vector.yaml)"]
    B["Multi-Brand / Pi-hole / dnsmasq<br/>(Syslog UDP 5141)"] -.-> VEC
    VEC -->|Stream: service='dns'<br/>7-Day Retention| LOKI["Grafana Loki<br/>(TCP 3100)"]
    LOKI -->|LogQL Query Window| PY["Python Analyzer<br/>(analyzer/src/dns_engine.py)"]
    PY -->|Map client_ip + resolved_ip -> domain| FILT["Filter Engine<br/>(Flow-to-Domain Enrichment)"]
    PY -->|NXDOMAIN Storms & Shannon Entropy| ANOM["DNS Threat Detector<br/>(DGA & Tunneling)"]
    FILT & ANOM -->|Zero-Token Check| AI["AI Analyst (LLM)<br/>(Structured Output)"]
    AI --> TG["Telegram Alerts & Loki Ingestion"]
    HERMES["Hermes Agent Skill<br/>(inspect-dns)"] -.->|TCP 3100| LOKI
```

1. **Vector Pipeline (`config/vector/vector.yaml`)**:
   - Listens on `0.0.0.0:5141/UDP` for DNS syslog events.
   - VRL Remap parses Unbound/dnsmasq syslog records into a unified JSON format:
     `{ "event_type": "dns_query", "client_ip": "...", "query_domain": "...", "qtype": "A", "rcode": "NOERROR", "resolved_ips": [...] }`.
   - Filters and aggregates repetitive `NOERROR` queries over a 60-second reduce window, tagging Loki stream `{service="dns", rcode="..."}` with a 7-day retention policy.
2. **DNS Correlation Engine (`analyzer/src/dns_engine.py`)**:
   - Fetches `{service="dns"}` records for the analysis window.
   - Builds an in-memory lookup table: `(client_ip, resolved_ip) -> query_domain`.
   - Enriches Tier 1 outbound flows (`OutboundAnomalySummary`) and Tier 3 WAN offenders with `resolved_domain`.
   - Evaluates mathematical anomalies:
     - **`NXDOMAIN` Storm**: Threshold of $\ge 15$ unique unresolved queries per host.
     - **DGA Entropy**: Shannon entropy calculation flagging high-randomness domains without vowels.
     - **Tunneling**: Domains with length $> 50$ characters or abnormal `TXT` record query bursts.
3. **Structured Output & Reporting**:
   - Extends `AISecurityReport` schema in `analyzer/src/models.py` with `dns_findings: list[DNSFinding]`.
   - Injects domain names into Telegram alerts (`analyzer/src/notifier.py`) with a dedicated `🌐 DNS Intel` section.
4. **Hermes Agent SOC Skill (`hermes_skill/query_pfsense_loki.py`)**:
   - Extends `inspect-ip` to list recently resolved domains and adds command `inspect-dns <ip|domain>` for on-demand conversational threat hunting.

### 8.5 Resilience, Edge Cases & Verification Strategy
- **Fail-Open Resilience**: If DNS telemetry is missing or disabled, the analyzer logs an `INFO` notice and proceeds seamlessly with firewall-only analysis.
- **Corrupted Lines**: Vector drops invalid syslog lines using VRL `abort` without interrupting log processing.
- **DoH / DoT Detection**: The analyzer flags outbound firewall traffic to known public DoH/DoT endpoints as potential policy bypasses.
- **Automated Verification**:
  - Synthetic DNS query generator in `scripts/simulate_pfsense_logs.py`.
  - Comprehensive unit and regression test suite covering VRL syntax validation, in-memory IP-to-domain mapping, Zero-Token enforcement, and fail-open resilience.

---

## 9. Identity-Aware Known Flows & Dynamic DHCP Lease Resolution (`feature/identity-aware-known-flows`)

### 9.1 Understanding Summary (Validated)
- **What is being built**: An identity-aware Known Flows and dynamic DHCP lease resolution engine (`DeviceIdentityStore` in `analyzer/src/device_identity.py` + `KnownFlowsStore` in `analyzer/src/known_flows.py`) that binds suppression rules to logical device identities (**Hostname** `src_host`/`dst_host` or **MAC Address** `src_mac`/`dst_mac`, alongside `src_ip`/`dst_ip`) so rules remain persistent when pfSense reassigns dynamic DHCP IPs.
- **Why it exists**: In networks where clients obtain dynamic DHCP addresses across VLANs without manual Static DHCP Mappings on pfSense, IP-only whitelist rules break whenever a lease expires or rotates.
- **Hostname → MAC → IP Priority Hierarchy**:
  1. **`Hostname` (`src_host` / `dst_host`, Priority #1)**: Human-readable, resilient to Wi-Fi MAC Randomization (iOS/Android/macOS) and Wi-Fi ↔ Ethernet interface switching.
  2. **`MAC Address` (`src_mac` / `dst_mac`, Priority #2)**: Automatic fallback for headless/IoT devices that omit DHCP Option 12 hostnames.
  3. **`IP / CIDR` (`src_ip` / `dst_ip`, Priority #3)**: Full backward compatibility with static IP and subnet rules.
- **Zero-Credentials Multi-VLAN Acquisition**:
  - Passive ingestion of pfSense DHCP syslog events (ISC `dhcpd`, `kea-dhcp4`, and `dnsmasq-dhcp`) over the existing `UDP 5140` Vector listener (`security_tier = "tier_0_dhcp_identity"`), supplemented by a fast Reverse DNS (`PTR`) fallback with negative caching for Cold Start resolution.
- **Explicit Non-Goals (YAGNI)**: No SSH/API credentials to pfSense, no Layer-2 ARP scanning (ineffective across routed VLANs), and no active DHCP lease mutation.

### 9.2 Non-Functional Requirements (NFRs) & Assumptions
1. **Performance**: $O(1)$ in-memory identity lookup during `ZeroTokenFilterEngine.evaluate()`. Reverse DNS (`PTR`) fallback is bounded by a `1.0s` timeout and a per-cycle negative cache.
2. **Persistence & Scale**: Active leases are persisted atomically to `/app/state/dhcp_leases.json` with a configurable expiration (`DHCP_LEASE_TTL_HOURS=168`, 7 days).
3. **Anti-Stale Lease / Reassignment Safety**:
   - When a known device (`mac` or `hostname`) obtains a new IP via `DHCPACK`, its previous IP binding is automatically evicted.
   - When a different device obtains a previously leased IP, the IP record is immediately overwritten so the new host never inherits the previous device's Known Flows.
4. **Canonical Normalization**: Hostnames are lowercased and stripped of local domain suffixes (`.lan`, `.home.arpa`, `.localdomain`, `.local`, `.internal`, `.home`) so DHCP hostnames and Unbound DNS `PTR` records match identically. MAC addresses are normalized to `aa:bb:cc:dd:ee:ff`.

### 9.3 Architectural Decision Log (Phase 9)

| # | Decision | Alternatives Considered | Why Chosen |
|---|---|---|---|
| **D14** | **Passive DHCP Syslog (`UDP 5140`) + Reverse DNS (`PTR`) Fallback** | Active SSH/API polling on pfSense; L2 ARP scanning; Reverse DNS only. | Preserves Zero-Credentials security, works across all routed VLANs (where ARP fails), and solves Cold Start via `PTR`. |
| **D15** | **`Hostname → MAC → IP` Hierarchy in Rules & Telegram Suggestions** | MAC-only matching; MAC prioritized over Hostname. | Hostnames are readable and survive mobile Wi-Fi MAC Randomization; MAC addresses provide a reliable fallback for unnamed IoT devices. |
| **D16** | **Unified `Vector -> Loki (tier_0_dhcp_identity) -> DeviceIdentityStore` Pipeline** | Stateless Analyzer querying 7 days of Loki on every cycle; direct Vector-to-Analyzer shared file bypassing Loki. | Persists long-lived leases locally (`/app/state/dhcp_leases.json`) while giving Grafana and the isolated **Hermes Agent** (`TCP 3100`) full visibility into historical DHCP lease timelines. |
| **D17** | **Multi-Daemon VRL Parsing (`dhcpd`, `kea-dhcp4`, `dnsmasq-dhcp`)** | ISC `dhcpd` only. | pfSense 2.7.2+ and pfSense Plus default to Kea DHCP (`kea-dhcp4`), while OpenWrt/UniFi routers use `dnsmasq`. |

---

## 10. Two-Phase Monitoring Lifecycle: Onboarding vs. Steady-State Mode (`feature/onboarding-steady-mode`)

### 10.1 Understanding Summary (Validated)
- **What is being built**: A two-phase operational lifecycle for the AI Analyzer (`onboarding` vs. `steady` mode), governed by `MONITORING_MODE=auto|onboarding|steady` and `ONBOARDING_DURATION_HOURS=48` (plus CLI override `--mode`).
- **Why it exists**: During the first 48 hours of deployment (`onboarding`), receiving hourly reports that include blocked inbound WAN scans (Tier 3) reassures the user that the pipeline is active and provides visibility into external background radiation. Once the network baseline is established (`steady` mode), triggering AI calls and Telegram notifications every hour solely because of blocked WAN port scans causes alert fatigue and unnecessary LLM token consumption.
- **Steady-State (`steady`) Behavior**:
  - **Tier 3 Standalone Suppression**: Blocked inbound WAN scans (`tier_3_wan_blocked`) never trigger AI analysis or Telegram notifications on their own. When `Tier 1 = 0` and `Tier 2 = 0`, the cycle completes at **0 LLM tokens, 0 GeoIP queries, and 0 Telegram messages**.
  - **Tier 1/2 Focus & Deterministic Cross-Tier Correlation**: When a Tier 1 (suspicious outbound/lateral) or Tier 2 (auth/allowed WAN) anomaly occurs in `steady` mode, `ZeroTokenFilterEngine` deterministically filters `tier3_offenders` to retain **only external IPs that also appear in Tier 1 (`dst_ip`) or Tier 2 (`src_ip`)**, while passing the aggregate WAN block counts (`total_raw_wan_blocks` and `uncorrelated_wan_scanners_count`) as compact background statistics.
- **Automatic Graduation & Zero-Wait Migration**:
  - In `MONITORING_MODE=auto`, new installations start in `onboarding` mode (`onboarding_started_at` persisted in `/app/state/scheduler_state.json`) and automatically transition to `steady` mode after `ONBOARDING_DURATION_HOURS` (48h), delivering a one-time Telegram graduation notice (`graduation_notified = true`).
  - Existing active deployments (where `last_window_end` in `scheduler_state.json` or a populated `dedup_cache.json` already exists on disk prior to upgrading) automatically migrate to `steady` mode without waiting an extra 48 hours.
- **Explicit Non-Goals (YAGNI)**:
  - No dropping or truncation of Tier 3 telemetry in Vector or Grafana Loki (100% of historical WAN scan data remains queryable in Grafana dashboards and via the Hermes Agent skill).
  - No forced daily digest or heartbeat messages when Tier 1 and Tier 2 are quiet.
  - No changes to `ALERT_DEDUP_TTL_MINUTES` (remains `120` minutes by default) or Tier 1/2 detection thresholds.

### 10.2 Non-Functional Requirements (NFRs) & Assumptions
1. **Token & GeoIP Efficiency**: In `steady` mode, non-correlated WAN scanner IPs are stripped prior to `enrich_evaluation_with_geoip()` and LLM prompt serialization, saving ~500–800 input tokens and external GeoIP batch queries per Tier 1/2 alert while preventing LLM attention dilution.
2. **State Persistence**: Onboarding lifecycle metadata (`onboarding_started_at` and `graduation_notified`) is stored atomically inside the existing `/app/state/scheduler_state.json` alongside `last_window_end` (preserving backward compatibility and surviving container or host restarts).
3. **Dry-Run Isolation**: Running with `--dry-run` never mutates `onboarding_started_at` or `graduation_notified` on disk.

### 10.3 Architectural Decision Log (Phase 10)

| # | Decision | Alternatives Considered | Why Chosen |
|---|---|---|---|
| **D18** | **Tier 3 Role in `steady` Mode**: Never triggers alerts alone; attached only as correlated context when Tier 1 or Tier 2 triggers | Drop Tier 3 in Vector; send a 24h Daily Digest for Tier 3 | Eliminates hourly WAN-noise alert fatigue and token waste while keeping Grafana/Hermes telemetry intact and preserving cross-tier attack correlation. |
| **D19** | **Time-Based `auto` Graduation (48h) + Telegram Notice + `.env`/CLI Override** | Manual `.env` toggle only; message-count graduation | Gives new users a 48h guided discovery period followed by hands-off noise reduction, while supporting explicit manual control (`MONITORING_MODE=steady\|onboarding`). |
| **D20** | **Deterministic Python Correlation Filter in `ZeroTokenFilterEngine` (Option 1)** | Prompt-only instruction while still passing all 25 Tier 3 offenders (Option 2) | Guarantees 100% deterministically that local/cloud LLMs cannot pollute `suspicious_ips` or `key_findings` with uncorrelated WAN scanners, and avoids wasted GeoIP/token overhead. |
| **D21** | **Unified `SchedulerState` Persistence + Zero-Wait Migration for Existing Installs** | Separate state file; resetting the 48h clock on existing deployments | Prevents state file sprawl in `/app/state/` and immediately transitions already-onboarded deployments into `steady` mode. |





---

## 11. Multi-Platform Endpoint Auditing Agent & Cross-Layer Correlation (`feature/endpoint-audit-agent`)

### 11.1 Understanding Summary (Validated)
- **What is being built**: A cross-platform, lightweight **Endpoint Auditing Agent** (`agent/`, pure Go with `CGO_ENABLED=0`) inside the PfsenseMon monorepo, coupled with a Vector HTTP/gzip ingest pipeline (`TCP 5142`) and a unified **Cross-Layer Correlation Engine** inside the Python AI Analyzer (`analyzer/`).
- **Target Platforms & Delivery Milestones**:
  - **Milestone 1**: Core agent architecture (`discover`, `run`, `version`), disk-backed circular offline queue, gzip/Bearer HTTP shipper, `privacy_profile` (`balanced` | `minimal`), full collectors for **macOS**, **Linux** (`systemd`/`journald`/`auth.log`/`secure`), and **QNAP NAS** (QTS/QuTS hero native static binary + Container Station), compiling stubs for Windows, Vector HTTP ingestion, unified AI Analyzer correlation, `known_endpoint_rules.json`, synthetic simulator, and tests.
  - **Milestone 2**: Native **Windows** collectors (Windows Event Log `Security`/`System`/`TaskScheduler`/`PowerShell`, Scheduled Tasks & Registry Run persistence, Windows socket-to-process attribution), OS service installers (`launchd` / `systemd` / Windows Service / QNAP autorun), and CI multi-OS release builds.
- **Core Telemetry Scope (Security + Process-to-Network Attribution)**:
  1. **Authentication & Privilege Escalation (`auth`)**: Failed/successful SSH & remote logins, `sudo` escalations/failures, user/group creation or modification (`useradd`, `dscl`, QNAP access events).
  2. **Persistence Baseline Diffing (`persistence`)**: Initial SHA-256 baseline snapshot on startup (`baseline_initialized`, zero alert spam), followed by delta-only notifications (`added`, `modified`, `removed`) across `LaunchDaemons`/`LaunchAgents` (macOS), `systemd`/cron (Linux), QNAP crontab/`autorun.sh`, and SSH `authorized_keys`.
  3. **Process-to-Socket Attribution (`network_socket`)**: Periodic mapping of outbound connections and new `LISTEN` sockets to `(process_name, binary_path, pid, user, cmdline)`, deduplicated locally (60s TTL) so pfSense firewall anomalies can be attributed deterministically to the exact executable on the host.
- **Ordered Auto-Discovery & Read-Only Privilege Model**:
  - Runs as a strictly passive, read-only system service (`root` / admin) for full visibility, and degrades gracefully in unprivileged user-space (skipping restricted log files/directories with clear diagnostics via `pfsensemon-agent discover`).
  - Automatically detects OS/distro and QNAP QTS/QuTS hero (`/etc/config/uLinux.conf`), probing log sources in priority order while supporting manual overrides in `agent.yaml`.

### 11.2 Canonical Endpoint Event Schema (`schema_version: "1.0"`)
Every endpoint event shipped to Vector `POST /v1/events` (gzipped JSON array or single JSON object) conforms to:
- **Envelope & Host Identity**: `schema_version` (`"1.0"`), `event_id`, `timestamp` (RFC3339 UTC), `host` (normalized short hostname), `host_os` (`darwin` | `linux` | `qnap` | `windows`), `host_ips` (`list[str]`), `host_macs` (`list[str]`), `privacy_profile` (`balanced` | `minimal`).
- **Classification**: `category` (`auth` | `persistence` | `network_socket` | `heartbeat` | `system`), `sub_type` (e.g., `ssh_failed`, `sudo_failed`, `launchagent_change`, `outbound_socket`, `listen_new`, `agent_heartbeat`), `severity_hint` (`info` | `low` | `medium` | `high` | `critical`), `action`, `hit_count`.
- **Process & Auth Context**: `user`, `process_name`, `binary_path`, `pid`, `ppid`, `cmdline` (empty when `privacy_profile=minimal`), `raw_log`.
- **Network Context**: `src_ip`, `src_port`, `dst_ip`, `dst_port`, `proto`.
- **Persistence Context**: `persistence_kind`, `persistence_path`, `persistence_change` (`baseline_initialized` | `added` | `modified` | `removed`).
- **Low-Cardinality Loki Labels**: `app="endpoint_audit"`, `host`, `host_os`, `category`, `severity_hint` (never put `pid`, `cmdline`, or `dst_ip` in Loki stream labels).

### 11.3 Non-Functional Requirements & Security Model
1. **Fail-Closed Edge Ingestion**: Vector validates `Authorization: Bearer <ENDPOINT_INGEST_TOKEN>` on `TCP 5142` (`ENDPOINT_ALLOW_UNAUTHENTICATED=false` by default) and immediately strips `.authorization` (`del(.authorization)`) before forwarding to Loki.
2. **Edge Secret Redaction**: Before queuing or shipping, the agent redacts CLI flags/tokens (`--password`, `password=`, `Authorization: Bearer ...`, `api_key=`, `sk-...`, `ghp_...`, Telegram bot token shapes) from `cmdline` and `raw_log`.
3. **Resilient Offline Buffering**: A bounded circular disk queue (`buffer_max_mb`, default 50 MB) preserves events across laptop sleep, WAN/LAN drops, or Vector restarts, dropping oldest records only when the cap is reached.
4. **Zero-Token Silence & Backward Compatibility**: Healthy endpoints emitting only `heartbeat`, `baseline_initialized`, routine deduplicated `network_socket` records, or rules suppressed by `config/known_endpoint_rules.json` cost **0 LLM tokens**. PfSense-only deployments incur zero prompt overhead because endpoint fields are serialized only when populated.

### 11.4 Architectural Decision Log (Phase 11)

| # | Decision | Alternatives Considered | Why Chosen |
|---|---|---|---|
| **D22** | **Monorepo (`agent/`) sharing Vector, Loki, and AI Analyzer** | Separate repo/stack | Single `docker-compose.yml`, unified event contract, shared CI validation, native cross-layer correlation. |
| **D23** | **Pure-Go (`CGO_ENABLED=0`) stdlib-only agent** | Python agent; Rust agent; osquery + Vector on every host | Zero runtime dependencies on macOS/Windows/Linux/QNAP ARM64/x86_64, ~15–25 MB RAM, trivial cross-compilation without external supply-chain friction. |
| **D24** | **Ordered Auto-Discovery + QNAP Profile + `discover` CLI** | Hardcoded OS templates only | Adapts seamlessly across macOS Unified Log, `journald`, Debian/RHEL/Alpine paths, and QNAP QTS/Container Station while staying transparent and overridable. |
| **D25** | **Vector `http_server` (`TCP 5142`) + Gzip JSON + Bearer Token + Disk Queue** | Raw UDP syslog; mTLS-only in v1 | Handles structured multi-field JSON safely, survives host sleep/reboots via disk queue, and enforces fail-closed authentication with optional TLS/reverse-proxy upgrade. |
| **D26** | **Unified Python AI Analyzer (`EndpointCorrelationEngine`)** | Two separate AI Analyzers | Enables deterministic Zero-Token Flow↔Process attribution and host-level incident bundling before spending a single LLM token. |
| **D27** | **Selectable `privacy_profile: balanced | minimal` (default `balanced`)** | Always-full cmdline; always-stripped cmdline | Preserves full forensic attribution (including port 80/443 blocks + redacted cmdline) on servers/NAS while offering strict `minimal` privacy on personal laptops. |
| **D28** | **Zero-Token `known_endpoint_rules.json` + Telegram Snippets** | Hardcoded analyzer ignores only | Mirrors `known_flows.json` hot-reload UX so users can silence benign cron jobs or backup tools in one copy-paste. |
| **D29** | **2-Milestone Delivery (M1: Core + macOS/Linux/QNAP + Analyzer; M2: Windows)** | All platforms in one pass; docs-only first | Delivers an end-to-end verifiable cross-layer pipeline immediately while keeping Windows native Event Log/WMI work clean and well-tested in Milestone 2. |
| **D30** | **Zero-Dependency Windows Telemetry (`wevtutil` + `EventRecordID`, `reg`/`schtasks`, `netstat -ano` + CIM) & `NT AUTHORITY\SYSTEM` Scheduled Task Installer** | `golang.org/x/sys/windows/svc` + external EVTX/WMI libs | Preserves `CGO_ENABLED=0` stdlib-only offline builds across all 5 OS/arch targets while capturing `4625`/`4720`/`4698`/`7045`/suspicious `4104` events, Registry Run + non-Microsoft Scheduled Tasks, and process-to-socket attribution cleanly. |

### 11.5 Milestone 2 Status (Implemented)
- **Windows Native Collectors (`agent/internal/collectors/*_windows*.go`)**: Replaced Milestone 1 stubs with full Event Log polling (`wevtutil qe` with startup `EventRecordID` cursor and edge PowerShell `4104` filtering), Registry Run (`HKLM`/`HKCU`) + non-Microsoft Scheduled Task persistence diffing, and `netstat -ano` + `Win32_Process` (`tasklist` fallback) socket attribution.
- **OS Service Installers (`agent/install/`)**: Added production installers and templates for macOS (`LaunchDaemon`), Linux (`systemd` read-only hardened unit), QNAP NAS (Container Station Compose + native static installer), and Windows (`install.ps1` `NT AUTHORITY\SYSTEM` task).
- **CI Matrix (`.github/workflows/ci.yml`)**: Added `go-agent-test-and-build` job running `go vet`, `go test`, 5-target static cross-compilation, installer shell syntax checks, and `agent/Dockerfile.qnap` build verification.

---

## 12. AVM FRITZ!Box Standalone Monitoring Architecture (`feature/fritzbox-monitoring`)

### 12.1 Understanding Lock & Design Decisions
- **Standalone Mode (`ROUTER_SOURCE=fritzbox`)**: Designed as an alternative router backend for home networks using an AVM FRITZ!Box without pfSense. Completely decoupled from `ROUTER_SOURCE=pfsense` while remaining natively compatible (opt-in at zero overhead) with the Go Endpoint Auditing Agent (`{app="endpoint_audit"}`).
- **Official TR-064 API Acquisition (`fritzconnection`)**: Because stock FRITZ!OS does not support remote syslog forwarding or packet-level `filterlog` exports, telemetry is polled periodically (30–60s) over official TR-064 HTTPS (`49443`) / HTTP (`49000`) using a dedicated read-only FRITZ!Box user. Avoids fragile unofficial WebGUI scraping (`data.lua`) and heavy remote packet captures (`capture.lua`).
- **4 Security Pillars + State-Diff Engine (`fritzbox-collector/`)**:
  1. **System Event Log (`DeviceInfo:1 -> GetDeviceLog`)**: Cross-poll watermark hashing + multi-language (`DE` / `IT` / `EN`) parser covering WebGUI/TR-064 login failures, WireGuard/IPSec VPN events, Wi-Fi auth failures, Guest Wi-Fi joins, configuration changes, firmware updates, and DSL/PPPoE/WAN disruptions.
  2. **Device Inventory State-Diff (`Hosts:1`)**: Silent first-run baseline (`device_baseline`, 0 LLM tokens), followed by delta alerts on unseen LAN/Wi-Fi (`device_new`) and Guest Wi-Fi (`guest_device_new`) MAC addresses, plus automatic `DeviceIdentityStore` updates and IEEE OUI vendor tagging.
  3. **Exposure & Security Posture State-Diff (`WANPPPConnection`/`WANIPConnection`, `X_AVM-DE_RemoteAccess`, `UserInterface`)**: Silent first-run baseline (`port_mapping_baseline`, `posture_baseline`), followed by immediate delta alerts on new/modified Port Forwarding (`port_mapping_added`/`changed`), dynamic UPnP/PCP openings (`upnp_port_opened`), DMZ/Exposed Host changes (`dmz_exposed_host_changed`), remote HTTPS/MyFRITZ! activation (`remote_access_changed`), and pending firmware updates (`firmware_update_available`).
  4. **WAN Health, Public IP & Sustained Upload Spikes (`WANCommonInterfaceConfig:1`)**: Emits `wan_telemetry` samples for Grafana throughput panels (0 LLM tokens), detects WAN link drops/public IP transitions, and flags sustained upload bandwidth spikes (`upload_traffic_spike`) only after `FRITZBOX_SPIKE_CONSECUTIVE_POLLS` consecutive polls above threshold (with wraparound/reboot counter reset protection).
- **Zero-Token Filtering, Known Rules & Isolated Homelab Testing**:
  - `FritzBoxFilterEngine` + `KnownFritzBoxRulesStore` (`config/known_fritzbox_rules.json` with glob, MAC/IP/port, UPnP description, and overnight UTC `time_window_utc` matching + copy-pasteable Telegram suppression snippets).
  - `docker-compose.fritzbox.yml` + `.env.fritzbox.example` allow running an isolated `fritzboxmon` stack on alternate ports (`3101`, `5143`, `5144`) alongside an active `pfSenseMon` deployment.

| Decision | Choice | Alternative Rejected | Rationale |
|---|---|---|---|
| **D31** | **Standalone `ROUTER_SOURCE=fritzbox` mode** | Hybrid FRITZ!Box+pfSense correlation only | Serves home users with only a FRITZ!Box while allowing safe isolated homelab testing against a DMZ FRITZ!Box without touching production pfSenseMon. |
| **D32** | **Official TR-064 polling (`fritzconnection`)** | Remote `capture.lua` or `data.lua` scraping | 100% compatible with stock FRITZ!OS across DSL/Cable/Fiber models, low CPU impact on devices like 7530, resilient to firmware updates. |
| **D33** | **Dedicated `fritzbox-collector` container -> Vector `TCP 5143` (`/v1/fritzbox`) -> Loki `{app="fritzbox"}`** | Embedding polling inside `analyzer/` | Decouples 60s continuous telemetry collection (for Grafana/Hermes) from periodic AI analysis windows and keeps Vector as the single fail-closed Bearer ingestion gateway. |
| **D34** | **Automatic First-Run Baseline + `known_fritzbox_rules.json`** | Full initial AI posture audit or env-only exclusions | Prevents alert storms on existing LAN devices, DMZ rules, and ISP Zwangstrennung while giving one-tap Telegram suppression UX. |

---

## 13. XSenseMon Web UI & Zero-Docker-Socket Hot-Reload Control Plane (`feature/web-ui`)

### 13.1 Understanding Lock & Design Decisions (Milestone 1)
- **User-First Zero-Config Boot**: `docker-compose.yml` marks `.env` as optional (`required: false`) so new users start the full stack with a single `docker compose up -d` and complete onboarding through `http://<host>:8080` (or `https://<host>:8443` with auto-generated self-signed TLS). Existing `.env` files are detected automatically and offered as a 1-click import inside the Setup Wizard.
- **Dedicated `web` Container (FastAPI + Static React SPA)**: Multi-stage Docker build (`node:22-alpine` -> `python:3.12-slim` at deterministic UID/GID `10001:10001` shared with `analyzer` and `fritzbox-collector`). Zero Node.js runtime in production; zero CORS surface.
- **Frontend Stack & Visual Language**: React 19 + TypeScript + Vite + Tailwind CSS v4 + Radix UI + Lucide SVG icons + Recharts. Clean utilitarian layout inspired by **Xormon** and **TrueNAS** (zero emojis, tabular numerals, key-value settings tables, Dark theme default with instant Light / Dark / System switcher).
- **Zero-Docker-Socket Hot-Reload**:
  - **Shared SQLite WAL Store (`shared/runtime_store/db.py`)**: Persists runtime settings (`config_version`), Fernet-encrypted secrets (`0600` `.secret.key`), `scrypt` local users (`admin`/`readonly`), HttpOnly sessions, personal API keys (`xsm_...`), service heartbeats, structured AI reports, and manual analysis triggers.
  - **Vector Live Reload (`--watch-config --config-dir /etc/vector/runtime`)**: `web` atomically renders `/app/runtime/vector.yaml` from the immutable `config/vector/vector.yaml` template whenever `PFSENSE_WAN_INTERFACES`, `WHITELIST_OUTBOUND_PORTS`, or ingest tokens change, triggering an instant `SIGHUP` pipeline reload without restarting containers or mounting `/var/run/docker.sock`.
  - **Idle-Aware Python Services**: Both `analyzer` and `fritzbox-collector` watch `config_version` in SQLite every 2–3 seconds, hot-reloading their configuration and entering `waiting_setup` or `standby` cleanly when idle.
- **pfSense Primary + Upstream FRITZ!Box DMZ (Double-NAT)**:
  - The Setup Wizard and Settings include an explicit **"Behind Upstream Router / FRITZ!Box DMZ (Double-NAT)"** toggle plus passive Loki syslog auto-discovery and upstream FRITZ!Box reachability probing. This preserves `router_source="pfsense"`, maps `<wan_iface>:WAN:<dmz_subnet>`, and keeps `fritzbox-collector` in `standby` rather than switching to standalone FRITZ!Box mode.
- **Web UI-Only Alerting**: Telegram is optional during onboarding (`telegram_enabled=false` by default). AI security reports are always saved to Loki and SQLite for inspection in the Web UI.

| Decision | Choice | Alternative Rejected | Rationale |
|---|---|---|---|
| **D35** | **Native Hot-Reload (SQLite WAL + Vector `--watch-config`)** | Mounting `/var/run/docker.sock` or `docker-socket-proxy` | Zero host root privilege escalation, instant sub-second/2s propagation, works identically on macOS Docker Desktop, Linux, NAS, and Portainer. |
| **D36** | **Dedicated `web` container serving FastAPI + compiled React SPA** | Nginx + separate API container; embedding inside `analyzer` | Single port/origin (`8080`/`8443`), clean separation from analysis loops, minimal image footprint. |
| **D37** | **Immutable `config/vector/vector.yaml` template -> atomic runtime render** | Editing `config/vector/vector.yaml` in place | Preserves standalone CLI/`.env` compatibility and all existing Vector VRL CI validation checks. |
| **D38** | **Dual HTTP `:8080` + auto-generated self-signed HTTPS `:8443`** | HTTP-only | Works out of the box behind reverse proxies while offering immediate encrypted LAN access with dynamic cookie `Secure` flag handling. |

### 13.2 Milestone 2 Capabilities (Implemented)
- **Suppression Rules CRUD & Rule Advisor (`/rules`, `web/backend/routers/rules.py`)**: Visual management of `config/known_flows.json`, `config/known_endpoint_rules.json`, `config/known_fritzbox_rules.json`, and Global Whitelists (`WHITELIST_INTERNAL_IPS`, `WHITELIST_EXTERNAL_IPS`, `WHITELIST_OUTBOUND_PORTS`, `WHITELIST_FLOWS`). Supports atomic rule editing (`PUT /api/rules/{flows|endpoint|fritzbox}/{rule_id}` preserving `created_at` while replacing stale selector-hashed IDs) and a collapsible **Rule Advisor** (`GET /api/rules/suggestions?hours=24|168`) for all 3 rule types combining Zero-Token Loki candidates and recent AI report suggestions with broad-wildcard warnings. The `web` image reuses `analyzer/src/known_*.py` directly to prevent schema/hashing drift, enforces a **Review & Edit before save** workflow (including draft/disabled saves and catch-all rejection `HTTP 400`), enforces `admin` RBAC + audit logging, and triggers Vector hot-reload on port whitelist updates.
- **Review & Suppress from AI Security Reports (`POST /api/reports/{id}/suppress`)**: `analyzer/src/main.py` persists deterministic `suggested_rules` (`suggested_rules_json` in `ai_reports` via idempotent SQLite `ALTER TABLE` migration), allowing admins to review/adjust suggested rules in `RuleEditorModal` before suppressing with live `already_suppressed` state tracking.
- **Network & Endpoints (`/network`, `web/backend/routers/network.py`)**:
  - **Devices**: Read-only mount of `analyzer_state:/app/analyzer_state:ro` (`dhcp_leases.json`) merged with Loki DHCP (`tier_0_dhcp_identity`), `{app="fritzbox"}`, `{app="endpoint_audit"}`, parallel TTL-cached PTR fallback resolution (`0.5s` deadline), offline MAC OUI vendor lookup, and `pfsense_interface_context` subnet mapping.
  - **Endpoint Agents & Enrollment**: Live agent status aggregation (`online`/`stale`/`offline`) plus platform-tailored copy-paste install commands (macOS, Linux, Windows, QNAP NAS) with admin-gated Bearer token reveal and rotation (auto-reloading Vector).
  - **Event Explorer**: Bounded, allowlisted LogQL queries (`source`, `tier`, `minutes`, substring search) excluding `ai_report` streams, with tailored summaries for DHCP leases and pfSense auth daemons, expandable JSON/raw details, and Review & Suppress modals.

---

## 14. XSenseBot Integrated Web UI AI Assistant & Native SOC Tool Layer (`feature/web-ui-chatbot`)

### 14.1 Understanding Lock & Strategic Decisions
- **Centralized Web UI Assistant (No MCP Server yet — YAGNI)**: Instead of maintaining an external standalone CLI (`hermes_skill/`) or exposing unauthenticated Loki `TCP 3100` to an external VM, interactive SOC Q&A is centralized directly inside the XSenseMon Web UI via **XSenseBot** (an expandable bottom-right floating widget inspired by Xormon's Xbot). `hermes_skill/` is retired cleanly, and its analytics (per-tier summaries, Tier 3 backward pagination, `inspect_ip`, grouped Tier 1 outbound flows, FRITZ!Box exposure/devices, GeoIP/ASN, OUI vendor, and topology flags) are ported natively into `web/backend/chat_tools.py`.
- **Strictly Read-Only Tool Layer (`web/backend/chat_tools.py`)**: All 12 tools are strictly read-only (*"I read your logs, rules, and reports, and I change nothing"*), dynamically scoped by `router_source` (`pfsense` vs `fritzbox` + cross-cutting Endpoint Agents, Network Inventory, Active Suppression Rules, SQLite AI Reports, and sanitized non-secret System Status), and capped at `12,000` serialized characters to protect local 8k–16k LLM contexts.
- **Multi-Provider Streaming Agent Engine (`web/backend/chat_engine.py`)**:
  - Supports both Anthropic Messages API (`tool_use`/`tool_result`, stripping `thinking` blocks and omitting `temperature` for MiniMax) and OpenAI Chat Completions API (`tool_calls`/`role: "tool"` for Ollama, LM Studio, vLLM, OpenAI, and OpenRouter, with stateful `<think>...</think>` stripping and clear HTTP 400 unsupported-tool guidance).
  - Defaults to inheriting the Analyzer LLM provider/model (`chat_use_custom_llm=false`), with an optional toggle in Settings (`chat_use_custom_llm=true`) + Fernet-encrypted `chat_llm_api_key` and `POST /api/discovery/chat-llm/test` to support hybrid setups (e.g., local Analyzer + cloud Assistant or vice versa).
  - Enforces prompt-injection defenses (marking telemetry as untrusted data), `MAX_TOOL_ROUNDS = 5`, `MAX_HISTORY_MESSAGES = 12`, and per-user rate limiting (`20` requests / `5` min).
- **Persistence, RBAC & Xbot UX (`shared/runtime_store/db.py`, `web/backend/routers/chat.py`, `ChatWidget.tsx`)**:
  - `chat_sessions` and `chat_messages` SQLite WAL tables isolate history per `user_id` and automatically prune beyond `30` sessions per user.
  - Enabled by default when configured (`chat_enabled=true`), restricted to `admin` by default (`chat_allow_readonly=false`) to prevent unexpected cloud token costs from `readonly` accounts.
  - React floating widget (`ChatWidget.tsx` + XSS-safe `ChatMarkdown.tsx`) persists across route transitions, streams SSE events (`tool_start`, `tool_done`, `delta`, `done`), supports Stop abort, `History`, `New chat`, `?` capabilities drawer, and `+ Add object` chips (Devices, Endpoint Agents, AI Reports).

---

## 15. SQLite Single-Writer Pattern & Full JSON State Consolidation (`refactor/sqlite-single-writer`)

### 15.1 Problem Statement & Design Decisions
- **Eliminating Cross-Container SQLite WAL Contention**: Previously, `web`, `analyzer`, and `fritzbox-collector` all mounted `app_data:/app/data` and opened `xsensemon.db` and `.secret.key` directly, while fragmented JSON state files (`dhcp_leases.json`, `scheduler_state.json`, `dedup_cache.json`, `fritzbox_collector_state.json`) and suppression rules (`config/known_*.json`) lived across separate Docker volumes and bind mounts. That prevented safe NFS/SMB mounts or multi-host topologies and widened `.secret.key` exposure.
- **Single-Writer Ownership (`web` Internal API on `:8081`)**:
  - `web` is the sole owner of `app_data:/app/data` (`xsensemon.db` + `.secret.key`).
  - `web/backend/server.py` runs an isolated internal FastAPI app (`web/backend/internal_app.py`) on Docker-internal port `8081` (never published to the host) alongside the public HTTP (`8080`) / HTTPS (`8443`) server, sharing one `RuntimeStore` instance and `RLock`.
  - Fail-closed Bearer authentication via `ensure_internal_api_token()` / `load_internal_api_token()` (`shared/runtime_store/internal_auth.py`), auto-generating a `>=32`-char secret on a dedicated `internal_auth` volume (RW on `web`, RO only on `analyzer` and `fritzbox-collector`; never mounted on `loki` or `vector`), with optional `INTERNAL_API_TOKEN` env override for multi-host deployments.
  - `RuntimeStoreClient` (`shared/runtime_store/client.py`) provides a drop-in HTTP replacement for `RuntimeStore` with bounded transient retries (`502`/`503`/`504` + `TransportError`) while preserving local SQLite/JSON fallback for standalone CLI, `docker-compose.fritzbox.yml`, and unit tests.
- **Full JSON State & Rule Consolidation**:
  - Added `runtime_state_blobs` (`dhcp_leases`, `scheduler_state`, `dedup_cache`, `fritzbox_collector_state`), `suppression_rules` (`flow`, `endpoint`, `fritzbox`), and monotonic `meta['rules_version']` to `xsensemon.db`.
  - Idempotent one-shot `migrate_legacy_json_state()` imports legacy state blobs read-only and renames migrated `config/known_*.json` to `*.json.migrated` after transaction commit.
  - Added `GET /api/rules/export` and `POST /api/rules/import` (merge/replace with Pydantic + catch-all validation) plus `Export JSON` / `Import JSON` UI controls in `RulesPage.tsx`.

---

## 16. 1-Click Encrypted Backup & Restore (`feature/encrypted-backup-restore`)

### 16.1 Architecture & Security Guarantees
- **Portable AEAD Archive Format (`.xsb`, `shared/runtime_store/backup.py`)**:
  - Binary envelope: `XSB1` magic + 4-byte big-endian header length + compact JSON header (authenticated as AES-GCM AAD) + `AES-256-GCM` ciphertext over a compressed `tar.gz` containing `manifest.json`, `xsensemon.db`, and `secrets.json`.
  - Key derivation via `hashlib.scrypt` (`N=32768, r=8, p=1`, passphrase length `12..256`).
  - **Cross-Host Secret Portability**: Never exports `.secret.key` or active `sessions`. Secrets are decrypted inside the AEAD envelope on export (`settings.value` blanked in the staged DB) and re-encrypted with the destination host's local `SecretBox` (`.secret.key`) during restore.
- **Full vs. Config-Only Modes & Clean Reset Restore**:
  - **Full** (default): backs up the complete `xsensemon.db` snapshot (`sqlite3.Connection.backup()`).
  - **Config-only**: excludes `ai_reports`, `chat_sessions`, `chat_messages`, `audit_log`, `llm_privacy_audit`, and `manual_triggers`.
  - Both modes execute a clean full reset via `sqlite3.Connection.backup()` after saving a local `pre_restore_backup.db` safety snapshot, verifying `PRAGMA integrity_check == 'ok'`, enforcing at least 1 active admin account, bumping `config_version`/`rules_version`, reloading Vector (`--watch-config`), regenerating self-signed TLS certs if enabled, and clearing active sessions.
- **Dual Entry Points (`web/backend/routers/backup.py`, `EncryptedBackupModals.tsx`)**:
  - **Settings → System** (`admin` only): Export (Full / Config-only) and 2-step Inspect → Confirm Restore.
  - **Bootstrap Disaster Recovery** (`BootstrapPage.tsx`, `/api/bootstrap/backup/inspect` & `/restore`): enabled strictly when `has_any_user() == False` (`409 Conflict` once bootstrapped) and protected by IP rate limiting.

---

## 17. Telemetry Silence Watchdog — "Dead Man's Switch" (`feature/telemetry-watchdog`)

### 17.1 Architecture & Anti-False-Positive Rules
- **Web-Hosted Zero-Token Monitor (`web/backend/watchdog.py`)**: Runs every 60 seconds inside `web` (never inside `analyzer`, so `analyzer` hangs/crashes are detected) using `0` LLM tokens.
- **Monitored Targets**:
  1. `loki_health` (`GET /ready`) and `vector_health` (`GET http://vector:8686/health`, Docker-internal `api.enabled: true` in `config/vector/vector.yaml`, never published on host) with `watchdog_pipeline_grace_minutes` (`5` min default).
  2. `service_analyzer` and `service_fritzbox_collector` (only when `router_source == "fritzbox"`) heartbeats in `service_status`.
  3. `router_telemetry` (`{app="pfsense"}` or `{app="fritzbox"}`): cold-start safe (unarmed until first observed event), cascade-suppressed when Loki is unreachable, threshold `watchdog_router_silence_minutes` (`30` min default).
  4. **Opt-In Endpoint Agents (`agent:<host>`)**: Explicit per-host toggle (`Network → Endpoint Agents` → `PUT /api/watchdog/agents/{host}`), ensuring always-on servers/NAS alert after `watchdog_agent_silence_minutes` (`30` min) while laptops that sleep never generate noise.
- **State-Based Lifecycle & Incident Store**:
  - Transitions: `ok -> grace -> firing -> reminder -> resolved`, persisted in `runtime_state_blobs['watchdog_state']` and `watchdog_incidents` (capped at `200` resolved rows).
  - Delivers Zero-Token Telegram & Email alerts (`send_watchdog_alert`) on `firing`, optional `reminder` (`watchdog_reminder_cooldown_minutes=360`, muted by admin `Acknowledge`), and `recovered` with total downtime (`watchdog_send_recovery=true`).

---

## 18. Contextual Web UI Documentation via Tooltips (`feature/contextual-tooltips`) & Backlog Decisions

### 18.1 Decision on 1-Click AI Report Feedback (Backlog Item 4 — Declined)
- During `/grill-me` architectural review, **Item 4 (1-Click AI Report Feedback: `True Positive` / `False Positive` / `Noisy`)** was deliberately **declined and archived (YAGNI)**:
  - **Self-blinding & click-fatigue risk**: Non-SOC users encountering unfamiliar technical alerts could click `Noisy` or `False Positive` to dismiss items, biasing future Rule Advisor prioritization or self-reinforcement loops toward hiding genuine threats.
  - **Taxonomy ambiguity & low statistical sample size**: Steady-State homelab deployments produce too few alerts per week for statistically meaningful per-model precision comparisons, while ambiguous SIEM labels confuse operators.
  - **Safer existing alternatives**: Operators already have `Review & Suppress` (with explicit pattern inspection and broad-wildcard guards) and **XSenseBot** (`Ask XSenseBot` read-only Q&A) to understand an alert before suppressing anything.

### 18.2 Contextual Web UI Tooltips Architecture (Backlog Item 2)
- **Centralized Typed Registry (`web/frontend/src/lib/helpContent.ts`)**: Single source of truth defining `NAV_TOOLTIPS` (19 single-line navigation hints) and `HELP_TOPICS` (32 surgical concepts and non-obvious settings with plain-English `title`, `summary`, optional `caution`, and optional `example` using only RFC 1918 / RFC 5737 documentation addresses).
- **Dual Interaction Model (`web/frontend/src/components/ui/HelpTooltip.tsx`)**:
  - **`NavTooltip`**: Attached directly to topbar `NavLink`s and sidebar buttons using native `popover="hint"` + `interestfor` + CSS Anchor Positioning (`position-area` / `anchor()`), opening on hover/focus with a `300ms` start delay (`0ms` across adjacent `.xsm-nav-group` items).
  - **`HelpPopover`**: Discrete `?` (`HelpCircle`) trigger rendered beside key concepts and settings (including `KeyValueRow helpTopic=...`), opening **strictly on click / Enter / Space** (never on hover) via native `popover="auto"` + `commandfor="toggle-popover"`, staying open until dismissed (`Escape`, outside click, or close button returning focus to trigger).
- **Conditional Polyfills (`web/frontend/src/lib/webPlatformPolyfills.ts`)**: Feature-detects `HTMLElement.prototype.popover`, `HTMLButtonElement.prototype.commandForElement`, `HTMLButtonElement.prototype.interestForElement`, and `CSS.supports('anchor-name: --a')` at startup, dynamically importing `@oddbird/popover-polyfill`, `invokers-polyfill`, `interestfor`, and `@oddbird/css-anchor-positioning` only when native browser support is missing (plus a `beforetoggle` `hint -> auto` guard for Safari).
- **Coverage**: Wired across `AppShell.tsx`, `DashboardPage.tsx`, `NetworkPage.tsx`, `ReportsPage.tsx`, `RulesPage.tsx`, `SettingsPage.tsx`, and `WizardPage.tsx` without adding a global hide-tooltips toggle (YAGNI).

---

## 19. Standalone Docker Compose Distribution (`feature/standalone-compose-distribution`)

### 19.1 Context & Problem
Following the Web UI + Setup Wizard, SQLite Single-Writer architecture, and Vector `--watch-config` hot-reload milestones, the runtime stack no longer requires `.env` or `setup.sh` to bootstrap. However, `docker-compose.yml` still depends on the full cloned repository because:
- `web`, `analyzer`, and `fritzbox-collector` use local `build:` blocks instead of prebuilt container images.
- `loki` bind-mounts `./config/loki/loki-config.yaml`.
- Development bind-mounts (`./config`, `./analyzer/src`, `./shared/runtime_store`, `./scripts`), legacy migration volumes (`analyzer_state`, `fritzbox_state`), and `env_file` entries remain in the primary Compose file.
- `docker-compose.fritzbox.yml` has a broken `build.context` (`./analyzer` while Dockerfiles copy `shared/` from the repo root) and reflects the pre-Single-Writer file-based architecture.

The goal is a truly standalone, single-file `docker-compose.yml` deployment (download one file or paste into Portainer, run `docker compose up -d`, complete the Web UI Setup Wizard).

### 19.2 Locked Decisions (`/grill-me`, D1–D12)

| ID | Area | Decision |
| :--- | :--- | :--- |
| **D1** | Container Registry | Public **GHCR** (`ghcr.io/alexraio/xsensemon-{web,analyzer,fritzbox-collector,loki}`) for repository `github.com/alexraio/XSenseMonAI`. Published via GitHub Actions using `GITHUB_TOKEN`. |
| **D2** | Supported Targets & Loki Config | Multi-arch builds (`linux/amd64`, `linux/arm64`) for Linux x86_64, Raspberry Pi / ARM64 Linux, Portainer, and Apple Silicon Mac (testing). Avoid Compose `configs: content:` and `env_file: path/required` syntax in standalone for Portainer compatibility; wrap Loki in a tiny `xsensemon-loki` image embedding `config/loki/loki-config.yaml`. |
| **D3** | Compose File Layout | `docker-compose.yml` becomes the standalone file (only `image:`, zero local bind-mounts). Add `docker-compose.dev.yml` override with `build:`, code bind-mounts, and `env_file`. Dev command: `docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build` (or `COMPOSE_FILE=docker-compose.yml:docker-compose.dev.yml` in local `.env`). |
| **D4** | Environment Variables | Remove `env_file:` from standalone `docker-compose.yml`. Keep only `${VAR:-default}` interpolation for host ports, `XSENSEMON_VERSION`, and optional overrides. Authoritative runtime configuration lives in SQLite via Setup Wizard / `.xsb` backup (verified: `analyzer/src/main.py` loads `AppConfig.from_runtime_settings` whenever `RUNTIME_API_URL` is set). |
| **D5** | Versioning & Release Trigger | Git semver tags `vX.Y.Z` trigger publication of all 4 custom images in lockstep with tags `X.Y.Z`, `X.Y`, and `latest` (explicitly NOT `{{major}}`, which would emit `0` for `0.x` releases). No image publication on pushes to `main`. Repo `docker-compose.yml` defaults to `${XSENSEMON_VERSION:-latest}`; each GitHub Release attaches a version-pinned `docker-compose.yml` (`${XSENSEMON_VERSION:-X.Y.Z}`). |
| **D6** | Isolated FRITZ!Box Stack | Deprecate and remove `docker-compose.fritzbox.yml`, `.env.fritzbox.example`, the `--isolated` path in `setup.sh`, and its CI validation step. The main stack already supports `router_source=fritzbox` via the Web UI Setup Wizard. Standalone file-fallback Python code used by CLIs stays untouched (out of scope). |
| **D7** | `setup.sh` Lifecycle | Shrink `setup.sh` to a thin ~100-line helper: verify Docker/Compose v2, run `pull` + `up -d`, wait for `/api/health`, print the Wizard URL; support `--dev` (adds `docker-compose.dev.yml` and `--build`). Remove interactive `.env` generation, `--router`, `--isolated`, `--probe`, and `/app/scripts` smoke test orchestration (Wizard Step 5 owns the built-in smoke test; simulation scripts remain available via `./scripts` mount in dev override). |
| **D8** | Non-Container Release Assets | Same release workflow attaches 5 static `pfsensemon-agent` binaries from `agent/build.sh` (`darwin/arm64`, `darwin/amd64`, `linux/amd64`, `linux/arm64`, `windows/amd64`), `SHA256SUMS`, `config/grafana/dashboard-pfsense.json`, and the version-pinned `docker-compose.yml`. |
| **D9** | Supply-Chain Security | Enable `sbom: true` and `provenance: mode=max` in `docker/build-push-action`. Run **Trivy** (`severity: CRITICAL`, `ignore-unfixed: true`, `exit-code: 1`) as a release gate on built images. Defer keyless `cosign` signing. |
| **D10** | Compose Project Name & Volume Migration | Pin `name: xsensemon` at top level of `docker-compose.yml` so managed volumes are consistently `xsensemon_*` regardless of folder or Portainer stack name. Existing `pfsensemon_*` installations migrate strictly via `.xsb` Export → Restore (accepted trade-off: Loki history and Vector state are not migrated). |
| **D11** | Loki Port Exposure | Bind Loki to loopback by default: `"${LOKI_BIND:-127.0.0.1}:${LOKI_HTTP_PORT:-3100}:3100"`. Document that Loki runs with `auth_enabled: false` and setting `LOKI_BIND=0.0.0.0` (for external Grafana) exposes unauthenticated firewall/endpoint logs on the LAN. |
| **D12** | Initial Release Version | First public release tag will be `v0.1.0` (SemVer `0.x`, acknowledging ongoing schema/API evolution). |

### 19.3 Target Standalone Topology
- **Custom GHCR Images (lockstep version)**:
  - `ghcr.io/alexraio/xsensemon-loki:${XSENSEMON_VERSION:-latest}` (wraps `grafana/loki:3.0.0` + baked `loki-config.yaml`).
  - `ghcr.io/alexraio/xsensemon-web:${XSENSEMON_VERSION:-latest}` (frontend builder uses `FROM --platform=$BUILDPLATFORM node:22-alpine` to avoid QEMU overhead).
  - `ghcr.io/alexraio/xsensemon-analyzer:${XSENSEMON_VERSION:-latest}`.
  - `ghcr.io/alexraio/xsensemon-fritzbox-collector:${XSENSEMON_VERSION:-latest}`.
- **Upstream Image**:
  - `timberio/vector:0.39.0-alpine` (reads generated `/etc/vector/runtime/vector.yaml` via `--watch-config` from `runtime_config` volume).
- **Managed Docker Volumes (5 total, prefixed `xsensemon_`)**:
  - `loki_data`, `vector_data`, `app_data`, `runtime_config`, `internal_auth`.
  - Legacy `analyzer_state` and `fritzbox_state` volumes and `LEGACY_*_STATE_DIR` env vars are removed from standalone.
- **No Host Bind-Mounts & No `env_file:`**: All configuration occurs via the Web UI Setup Wizard or `.xsb` encrypted restore.

### 19.4 Out of Scope / Deferred
- Keyless `cosign` image signing and client-side signature verification docs.
- Offline air-gapped `.tar.gz` (`docker save`) image bundle assets.
- Removal of file-based CLI fallback paths inside `analyzer/` and `fritzbox-collector/`.
- Server-assisted endpoint agent enrollment (backlog item 1).
- Pre-release `edge` image tags on `main` pushes.

### 19.5 Migration Notes & Manual Post-Release Steps
- **Migrating an existing `pfsensemon_*` deployment**: Export an encrypted `.xsb` backup from the Web UI before switching; deploy standalone `name: xsensemon`; restore via the bootstrap DR flow. Historical Loki logs and Vector checkpoints are not transferred; keep the old `pfsensemon_*` volumes for several days before deleting them.
- **First-time GHCR visibility**: GHCR defaults newly pushed packages to **Private**. After the first `v0.1.0` tag push, the repository owner must manually switch visibility to **Public** and link all 4 packages (`xsensemon-web`, `xsensemon-analyzer`, `xsensemon-fritzbox-collector`, `xsensemon-loki`) to `alexraio/XSenseMonAI` in GitHub Package settings.
- **Explicit confirmation gates**: Creating/pushing `v0.1.0`, any `git push`, and stopping the currently running local `pfsensemon` stack during verification require explicit user confirmation.
- **Implementation plan**: Detailed phased plan (Slices S1–S5) tracked in [`docs/plans/standalone-compose-distribution.md`](docs/plans/standalone-compose-distribution.md).



