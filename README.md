# XSenseMonAI — AI-Powered Network Security & Observability for Homelabs & Home Users

> **Empowering homelabbers, enthusiasts, and everyday users to truly understand what is happening inside their network—turning cryptic firewall logs into plain-language, actionable intelligence.**  
> *Featuring deep native support for **pfSense** and **OPNsense**, with an active architectural vision to expand across **Ubiquiti UniFi**, **MikroTik RouterOS**, **OpenWrt**, and other leading home & lab routers.*

**XSenseMonAI** (formerly *PfsenseMon*) is a containerized, lightweight security telemetry pipeline and AI anomaly detection system. It bridges the gap between enterprise-grade network monitoring and everyday home/lab network owners. Combining **Vector** (high-speed Syslog parsing and 60-second edge aggregation), **Grafana Loki** (lightweight log storage connected to your existing **Grafana** server), a **Python AI Analyzer** supporting both cloud APIs (**MiniMax**, **Anthropic Claude**, **OpenRouter**) and 100% private, air-gapped **Local LLM runtimes** (**LM Studio**, **Ollama**, **vLLM**, **llama.cpp**), **Telegram Bot** mobile alerting, and an interactive CLI skill for **Hermes Agent**.

---

## 🎯 Project Mission & Goals

### 1. The Problem: "Firewall Blindness" in Home & Lab Networks
Many homelabbers, smart home enthusiasts, and tech-savvy users invest in advanced open-source firewalls like **pfSense** or **OPNsense** to protect their homes, IoT ecosystems, and self-hosted services. However, running a capable firewall immediately introduces a classic dilemma: **information overload**.
- Millions of cryptic Syslog lines flood the console every day (`filterlog`, rule IDs, TCP flags, hex codes).
- Constant automated Internet background scans generate thousands of dropped WAN packets, causing false alarms and alert fatigue.
- In the middle of all this noise, **real threats slip by unnoticed**: a compromised IoT smart camera executing outbound C2 callbacks, suspicious inter-VLAN lateral movement from an untrusted guest device, or repeated brute-force attempts on administrative interfaces.
- Users are left asking: *"Is my network actually safe?"*, *"What does this log line mean?"*, and *"What concrete action should I take right now to fix it?"*

### 2. The Solution: Plain-Language Intelligence & Actionable Intervention
XSenseMonAI is built from the ground up to answer those exact questions:
- **Demystify Network Telemetry**: Instead of presenting raw packet dumps, the AI SOC Analyst translates complex network events into clear, plain language (configurable in English, Italian, or other preferred languages).
- **Zero-Token Pre-Filtering**: Evaluates traffic patterns locally first. Harmless Internet noise is summarized without spending a single AI token; only genuine anomalies trigger LLM reasoning.
- **Actionable Remediation ("Know How to Intervene")**: When an alert fires, XSenseMonAI doesn't just describe the issue—it provides concrete, prioritized instructions on how to intervene (e.g., *"Isolate host `192.168.1.50` on your IoT VLAN"*, *"Verify outgoing port 4444 on your media server"*, *"Review pfSense rule #1000000102"*).
- **Privacy & Sovereignty First**: Supports 100% on-premises local LLMs (via LM Studio, Ollama, vLLM) so that network metadata and internal topologies never need to leave your LAN.

### 3. The Future: A Universal, Multi-Brand Router Ecosystem
While XSenseMonAI was born with deep, native integration for **pfSense** and **OPNsense** (leveraging FreeBSD's CSV `filterlog`), the overarching goal is to become the **universal open-source AI network monitor for all home and lab routers**:
- 🌐 **Ubiquiti UniFi**: Syslog & UniFi OS firewall/traffic flow log integration (UDM Pro/SE, Express, Gateway).
- 📶 **MikroTik RouterOS**: Firewall rule logging and connection tracking syslog parsers.
- 🐧 **OpenWrt**: `iptables`/`nftables` log parsing for modular open-source home routers.
- 🛡️ **VyOS & Linux Firewalls**: Native support for enterprise-grade software routers and custom Linux gateways.
- 🔍 **DNS-Level Observability**: Correlating L3/L4 firewall drops and flows with **Unbound DNS** queries to expose the exact human-readable domain names (FQDNs) behind outbound connections.

---

## Key Features

- **Built for Homelabbers & Everyday Users**: Delivers clear, human-readable explanations instead of raw hex or packet jargon, empowering users to understand *why* an event matters and giving concrete instructions on *how to intervene* (e.g. quarantine an IoT device, refine a firewall rule, or investigate a local workstation).
- **Multi-Brand Extensibility**: Built on a modular Vector + Loki foundation designed to expand from pfSense and OPNsense to UniFi, MikroTik, OpenWrt, and Linux firewalls.

- **3-Tier Hybrid Security Monitoring**:
  - 🔴 **Tier 1 (`tier_1_outbound_suspicious`)**: Captures 100% of blocked outbound (`LAN/VLAN -> WAN`) connections, outbound traffic to non-standard ports, and blocked inter-VLAN lateral movement to detect compromised internal hosts, malware C2 callbacks, or data exfiltration.
  - 🟠 **Tier 2 (`tier_2_access_and_auth`)**: Captures 100% of pfSense authentication events (`sshd`, WebGUI `webConfigurator`, OpenVPN, WireGuard, IPsec) and inbound WAN `pass` connections.
  - 🟡 **Tier 3 (`tier_3_wan_blocked`)**: Pre-aggregates repetitive inbound WAN `block` events in 60-second windows by `(src_ip, dst_port, proto)` using Vector's `reduce` transform—cutting storage and token noise by ~90% on repetitive single-port floods while preserving full statistical visibility (`hit_count`). *(Note: distributed 1-packet-per-IP internet background scans across thousands of unique source IPs remain near 1:1 until aggregated per IP inside the Python Analyzer.)*
- **Zero-Token Pre-Filter Engine**: The Python Analyzer queries Loki periodically (e.g. every 15 or 60 minutes) and evaluates thresholds locally. If only harmless Internet background noise is present, **0 LLM API tokens are spent**.
- **Multi-Provider & Local LLM Support**:
  - **Cloud APIs**: Official **Anthropic** (`claude-3-5-sonnet`), **MiniMax** (`MiniMax-M3`, `MiniMax-M2.5`), and **OpenRouter** (`LLM_PROVIDER=openrouter`).
  - **Local & Private Models**: **LM Studio**, **Ollama**, **vLLM**, and **llama.cpp** (`LLM_PROVIDER=ollama` or `LLM_PROVIDER=openai`). Local endpoints require **zero API keys** and run 100% on-premises.
  - **OpenAI Strict Structured Output (`json_schema`)**: Enforces 100% schema compliance for local engines (LM Studio v0.3+, vLLM, OpenAI), eliminating formatting hallucinations, with automatic graceful fallback.
  - **Reasoning Tag Stripping**: Automatically purges `<think>...</think>` blocks emitted by reasoning models (DeepSeek-R1, Qwen 3.5, etc.) before parsing.
- **Post-Filter GeoIP & ASN Enrichment**: Automatically enriches anomalous external IPs with **Country, City, ISP, and ASN** metadata only when an alert triggers (`ENABLE_GEOIP=true`), injecting rich geographical context into the LLM prompt and Telegram alerts.
- **Bidirectional Cloud LLM Data Anonymization**: Enabled by default (`LLM_ANONYMIZE_CLOUD_DATA=true` / **Settings → AI Engine → Anonymize Data (Cloud Models)**), automatically masking private IPs (`LAN-IP-n`), internal CIDRs (`SUBNET-n`), own WAN IP (`WAN-IP-n`), hostnames (`HOST-n`), MACs (`MAC-n`), WWNs (`WWN-n`), emails (`EMAIL-n`), and local usernames (`USER-n`) before sending data to cloud LLMs, and transparently restoring real values locally in AI reports and XSenseBot responses (automatically bypassed on local LLMs).
- **Anti-Spam Deduplication, Telegram Auto-Discovery & Raw Fallback**: Suppresses repeated alerts for the same ongoing scanner (configurable TTL cooldown), automatically discovers your numeric Telegram `chat_id` via `getUpdates` when you press `/start` on your bot, and sends a raw statistical Telegram alert if the AI engine is temporarily unreachable.
- **Hermes Agent SOC Integration**: Includes a zero-dependency Python CLI tool and `SKILL.md` for your isolated Ubuntu **Hermes Agent**, enabling on-demand conversational threat hunting over Loki (`TCP 3100`).
- **Cross-Platform Endpoint Auditing Agent (`agent/`) & Cross-Layer Correlation**: Pure-Go (`CGO_ENABLED=0`) static agent for **macOS**, **Linux**, **QNAP NAS**, and **Windows** (with OS service installers under `agent/install/` and multi-OS CI builds) shipping gzipped JSON batches over `TCP 5142` with Bearer auth, `balanced`/`minimal` privacy profiles, circular disk buffering, and deterministic Zero-Token firewall↔process attribution inside the unified Python AI Analyzer. See [`agent/README.md`](agent/README.md).
- **Self-Maintaining LLM Wiki (Karpathy Pattern + Google OKF)**: Includes a structured knowledge base under [`wiki/`](wiki/index.md) following Andrej Karpathy's *LLM Wiki* pattern and Google Cloud's *Open Knowledge Format (`okf/SPEC.md`)*, audited automatically by `pytest`.

---

## Tech Stack

- **Web Control Plane (`web/`)**: **FastAPI** + **React 19 / TypeScript / Vite / Tailwind CSS** (`http://<host>:8080` & optional self-signed HTTPS `:8443`), encrypted SQLite WAL runtime store (`shared/runtime_store/`), and zero-Docker-socket hot-reload (`Vector --watch-config` + live Python service reload)
- **Log Ingestion & Edge Aggregation**: [Vector](https://vector.dev/) (`timberio/vector:0.39.0-alpine`) using VRL (Vector Remap Language)
- **Log Storage**: [Grafana Loki](https://grafana.com/oss/loki/) (`grafana/loki:3.0.0`) with 30-day automatic TSDB retention
- **Visualization**: Integrates as a Data Source into your **existing Grafana server** (pre-built dashboard included)
- **AI Analyzer Service**: Python 3.12+, `anthropic` SDK (`>=2.2.0`), `httpx`, `pydantic` v2
- **Supported LLM Runtimes**: LM Studio, Ollama, vLLM, OpenAI, MiniMax, Anthropic, OpenRouter
- **Package & Environment Management**: [`uv`](https://docs.astral.sh/uv/), `pytest`, `ruff`
- **CI/CD**: GitHub Actions (`.github/workflows/ci.yml`) validating Python 3.12/3.13, Vector VRL syntax, OKF Wiki integrity, and Docker builds
- **Alerting**: Telegram Bot HTTP API + optional SMTP Email (`STARTTLS`/`SSL`/LAN relay) + `[AI_REPORT]` stream ingestion back into Loki
- **Interactive AI SOC Assistant (`XSenseBot`)**: Built-in floating read-only Web UI chatbot (`web/backend/chat_tools.py`, `web/backend/chat_engine.py`, `ChatWidget.tsx`) with SSE streaming, SQLite history, object attachments, and optional separate LLM provider configuration

---

## Architecture

```mermaid
flowchart LR
    PFS["pfSense / OPNsense Firewall<br/><i>(+ UniFi, MikroTik, OpenWrt)</i><br/>(Syslog UDP 5140)"] -->|Raw CSV filterlog + Auth| VEC["Vector<br/>(Docker Container)"]
    VEC -->|Tier 1 & 2: 1:1 JSON<br/>Tier 3: 60s Reduced JSON| LOKI["Grafana Loki<br/>(Docker - TCP 3100)"]
    LOKI <-->|Data Source| GRAF["Existing Grafana Server"]
    LOKI <-->|LogQL Poll every 15m| PY["XSenseMonAI Analyzer<br/>(Python Docker Container)"]
    PY -->|Only on Threshold Breach| LLM["AI SOC Analyst<br/>(Local LM Studio / Ollama / Cloud MiniMax / Claude)"]
    PY -->|Plain-Language Alert & Action Steps| TG["Telegram Bot"]
    PY -->|Store AI Report| LOKI
    WEB["XSenseMon Web UI + XSenseBot<br/>(FastAPI + React · Port 8080/8443)"] <-->|Internal Read-Only SOC Tools| LOKI
```

---

## Directory Structure

```text
PfsenseMon/
├── .github/
│   └── workflows/
│       └── ci.yml                   # GitHub Actions CI (Ruff, Pytest, Vector VRL validate, Docker build)
├── AGENTS.md                        # Project rules (Italian chat / English code & docs + OKF Wiki policy)
├── DESIGN.md                        # Architecture specification & decision log
├── LICENSE                          # Apache License 2.0
├── README.md                        # Complete setup & operations guide
├── setup.sh                         # Interactive Quick-Start & onboarding wizard (Bash 3.2+ / zero host deps)
├── pyproject.toml                   # Python project metadata & pytest/ruff config
├── docker-compose.yml               # Vector + Loki + Python Analyzer stack
├── .env.example                     # Environment variables template
├── config/
│   ├── vector/
│   │   └── vector.yaml              # Syslog UDP 5140 source, VRL parser, 3-Tier router & 60s reduce
│   ├── loki/
│   │   └── loki-config.yaml         # Loki TSDB configuration with 30-day retention
│   └── grafana/
│       └── dashboard-pfsense.json   # Ready-to-import Grafana dashboard JSON
├── analyzer/
│   ├── Dockerfile                   # Non-root Python 3.12 container image
│   ├── requirements.txt             # Python dependencies
│   └── src/
│       ├── __init__.py
│       ├── config.py                # Multi-provider configuration & URL normalization
│       ├── models.py                # Pydantic v2 data models & GeoIP metadata
│       ├── geoip.py                 # Post-filter batch GeoIP & ASN resolver
│       ├── loki_client.py           # LogQL query_range & report push client
│       ├── filter_engine.py         # Zero-Token threshold evaluator & TTL deduplication cache
│       ├── ai_analyst.py            # Multi-provider LLM client with JSON schema & thinking filter
│       ├── notifier.py              # Multi-channel dispatcher + Telegram Bot HTML notifier
│       ├── email_notifier.py        # Stdlib SMTP Email notifier (STARTTLS/SSL/LAN relay & HTML reports)
│       └── main.py                  # Periodic scheduler & CLI entrypoint
├── web/
│   ├── backend/                     # FastAPI Control Plane, Discovery, & XSenseBot SSE Engine/Tools
│   └── frontend/                    # React 19 + TypeScript + Vite + Tailwind SPA + XSenseBot Widget
├── scripts/
│   └── simulate_pfsense_logs.py     # Synthetic pfSense UDP syslog generator for testing
├── tests/
│   ├── test_filter_engine.py        # Core unit tests (Zero-Token filter, dedup, URL normalization)
│   ├── test_regressions.py          # Regression suite (Local LLMs, Structured Output, GeoIP, VRL & Wiki lint)
│   ├── test_scheduler_and_redaction.py # Sleep-resilient scheduler & secret log redaction tests
│   └── test_setup_wizard.py         # Automated tests for setup.sh (--check, .env 0600, model auto-discovery)
└── wiki/                            # Karpathy LLM Wiki + Google Cloud OKF Knowledge Base
    ├── index.md                     # Root OKF catalog (okf_version: "1.0") for progressive disclosure
    ├── log.md                       # Chronological project & operational log
    ├── SCHEMA.md                    # Wiki governance & OKF YAML frontmatter specification
    ├── concepts/                    # Architectural & security concepts
    ├── components/                  # Detailed component documentation
    ├── runbooks/                    # Operational & testing procedures
    └── raw/                         # Immutable verification traces & benchmark reports
```

---

## Prerequisites

- **Docker** and **Docker Compose v2** installed on the host running `PfsenseMon`.
- Network reachability from your **pfSense/OPNsense firewall** to the Docker host on **UDP port `5140`**.
- An AI Backend of your choice:
  - **Local Model**: [LM Studio](https://lmstudio.ai/) (v0.3+ recommended) or [Ollama](https://ollama.ai/) running on your host machine or LAN.
  - **Cloud API**: A **MiniMax API Key** ([platform.minimax.io](https://platform.minimax.io/)), **Anthropic API Key** ([console.anthropic.com](https://console.anthropic.com/)), or **OpenRouter API Key** ([openrouter.ai](https://openrouter.ai/)).
- A **Telegram Bot Token** (created via `@BotFather`) and a Telegram account to receive alerts.

---

## Zero-Config Web UI Quick-Start (`XSenseMon`)

No `.env` file is required to get started. Launch the full stack with one command:

```bash
docker compose up -d
```

Then open **`http://<docker-host-ip>:8080`** (or **`https://<docker-host-ip>:8443`** with the auto-generated self-signed TLS certificate) in your browser:

1. **Admin Bootstrap**: Create your local administrator account on first launch (Dark theme default, switchable anytime between Dark, Light, and System).
2. **1-Click `.env` Import (Optional)**: If an existing `.env` file is present, the wizard offers one-click migration into the encrypted runtime store.
3. **Router & Topology Auto-Discovery**:
   - **pfSense / OPNsense**: Displays `<host>:5140 (UDP)` setup instructions, passively inspects live syslog in Loki to auto-discover gateway IPs/interfaces/subnets, and provides a dedicated **Behind Upstream Router / FRITZ!Box DMZ (Double-NAT)** mode (keeping `fritzbox-collector` safely in Standby).
   - **AVM FRITZ!Box Standalone (TR-064)**: Probes `192.168.178.1:49443` and validates credentials, model, firmware, and WAN speeds.
4. **AI Engine Auto-Discovery**: Scans local **Ollama** (`11434`) and **LM Studio** (`1234`) endpoints or validates **MiniMax / Anthropic / OpenRouter / OpenAI** credentials.
5. **Web UI-Only or Telegram Alerts**: Telegram notifications are optional—security reports are always available in the Web UI and Loki.
6. **Suppression Rules & 1-Click Report Suppress (`/rules`, `/reports`)**: Visually add, toggle, edit, export/import JSON, and delete Known Flows, Endpoint Rules, FRITZ!Box Rules, and Global Whitelists (persisted in SQLite with automatic one-shot migration from legacy `config/known_*.json`)—or apply suggested suppression rules in one click directly inside AI Security Reports.
7. **Network Devices, Endpoint Agents & Event Explorer (`/network`)**: Inspect discovered LAN hosts (`DHCP` + `Endpoint Agent` + `FRITZ!Box`), monitor connected Go endpoint agents (`online`/`stale`/`offline`), generate/rotate tokens and copy per-OS install commands (macOS, Linux, Windows, QNAP), and search recent Loki events with inline rule suppression.
8. **Single-Writer SQLite & Automatic Hot-Reload**: `web` owns `xsensemon.db` exclusively and exposes an authenticated Docker-internal Single-Writer API (`:8081`, never published on the host) to `analyzer` and `fritzbox-collector`, propagating configuration, state, and suppression rule updates automatically without container restarts or mounting `/var/run/docker.sock`.
9. **1-Click Encrypted Backup & Restore (`/settings`, `/bootstrap`)**: Export portable `AES-256-GCM` `.xsb` archives (Full or Config-only, re-encrypting secrets cleanly for cross-host Raspberry Pi / NAS migrations without ever exporting `.secret.key`), and inspect/restore either from **Settings → System** or directly on the first-run **Bootstrap** screen.
10. **Telemetry Silence Watchdog ("Dead Man's Switch") (`/`, `/settings`, `/network`)**: Zero-Token background health monitor inside `web` watching Loki, Vector (`/health`), Analyzer/Collector heartbeats, router telemetry silence, and opt-in always-on Endpoint Agents, with state-based Telegram/Email alerts, recovery downtime notices, and SQLite incident history.

---

## Interactive CLI Quick-Start Wizard (`./setup.sh`)

The fastest way to configure, deploy, and verify `PfsenseMon` on **macOS** or **Linux** (requiring zero Python packages on the host—just `bash`, `curl`, and `docker compose`) is the interactive Quick-Start wizard:

```bash
./setup.sh
```

What `./setup.sh` does automatically:
1. **Host Pre-Flight Checks**: Verifies `docker`, `docker compose` (v2), `curl`, port availability (`UDP 5140`, `TCP 3100`), and detects your Docker host's LAN IP.
2. **Idempotent `.env` Wizard (`chmod 600`)**:
   - Prompts you to choose the router telemetry backend (**pfSense / OPNsense** or **AVM FRITZ!Box Standalone TR-064**), or select it directly with `--router fritzbox`.
   - If `.env` already exists, offers to keep it, reconfigure it (creating a `0600` `.env.bak` backup), or jump straight to E2E diagnostics.
   - Guides you through choosing your AI backend (**LM Studio**, **Ollama**, **MiniMax**, **Anthropic Claude**, **OpenRouter**, or custom **OpenAI-compatible**), automatically mapping `localhost` (for host discovery) to `host.docker.internal` (for container runtime).
   - **Live `/v1/models` Auto-Discovery**: Queries your local or cloud endpoint and lets you select the loaded model from a numbered menu.
   - **Live Telegram Verification & `chat_id` Auto-Discovery**: Verifies your bot token via `/getMe` and optionally resolves your numeric `TELEGRAM_CHAT_ID` via `/getUpdates` when you send `/start` to your bot.
3. **One-Command Docker Deployment**: Runs `docker compose up -d --build` and polls `http://localhost:3100/ready` until Grafana Loki, Vector, and the Analyzer are healthy.
4. **Two-Speed End-to-End Smoke Test**: Lets you run either a **Fast Smoke Test (~10s, Tier 1 & Tier 2)** or a **Full 3-Tier Smoke Test (~65s, including Vector's 60s Tier 3 aggregation flush)** in either **Live AI + Telegram** or **Dry-Run** mode.
5. **Contextualized Integration Summary**: Prints copy-paste configuration snippets pre-filled with your detected Docker host LAN IP for **pfSense**, **Grafana**, and **Hermes Agent**.

Additional CLI modes:
```bash
./setup.sh --router fritzbox            # Configure AVM FRITZ!Box Standalone mode (.env + --profile fritzbox)
./setup.sh --router fritzbox --isolated # Safe isolated FRITZ!Box stack (.env.fritzbox, ports 3101/5143/5144)
./setup.sh --check                      # Validate pre-flight requirements and existing .env
./setup.sh --test-only                  # Run the interactive E2E smoke test on the running stack
./setup.sh --non-interactive            # Generate .env from environment variables/defaults
./setup.sh --help                       # Show all options
```

---

## Manual Step-by-Step Setup Guide

### Step 1: Configure Environment Variables

Copy `.env.example` to `.env`:

```bash
cp .env.example .env
```

Edit `.env` according to your preferred AI backend and network settings:

#### Option A: Local LM Studio (Recommended for macOS Apple Silicon & Privacy)

```dotenv
LLM_PROVIDER=openai
LLM_API_KEY=not-needed
LLM_BASE_URL=http://host.docker.internal:1234/v1
LLM_MODEL=google/gemma-4-12b
LLM_TIMEOUT_SECONDS=240
LLM_MAX_TOKENS=2500
LLM_STRUCTURED_OUTPUT=true
MAX_PROMPT_ITEMS_PER_TIER=15
```

> **LM Studio Best Practices**:
> 1. **Disable "Thinking" / Internal Reasoning**: When using Structured Output schemas, disabling the thinking feature in LM Studio allocates 100% of the token budget to actionable security findings, improving content density by **+345%**.
> 2. **Context Length**: Set Context Length in LM Studio to **16,384** tokens so the analyzer can inspect up to 15 top offenders simultaneously without hitting context limits.

#### Option B: Local Ollama

```dotenv
LLM_PROVIDER=ollama
LLM_BASE_URL=http://host.docker.internal:11434/v1
LLM_MODEL=qwen2.5:14b
LLM_TIMEOUT_SECONDS=180
LLM_MAX_TOKENS=2000
```

#### Option C: Cloud MiniMax / Anthropic Claude

```dotenv
LLM_PROVIDER=anthropic
ANTHROPIC_API_KEY=sk-cp-your-minimax-or-claude-key
ANTHROPIC_BASE_URL=https://api.minimax.io/anthropic
ANTHROPIC_MODEL=MiniMax-M3
LLM_MAX_TOKENS=2500
```

> **Note for Reasoning Models (`MiniMax-M3.1`, `MiniMax-M4`, Extended Thinking, DeepSeek-R1)**: Reasoning models spend part of `LLM_MAX_TOKENS` on internal thinking blocks before emitting the final JSON report. For cloud reasoning models, increase `LLM_MAX_TOKENS=8192` (or `16384`) and optionally set `LLM_REASONING_EFFORT=low|medium|high|xhigh|max` (leave unset for `MiniMax-M3` and non-reasoning models). If a response is empty or truncated at `max_tokens`, the analyzer fails fast and delivers the readable Telegram raw fallback alert instead of pushing an empty report.

#### Option D: OpenRouter (Multi-Model Cloud Gateway)

```dotenv
LLM_PROVIDER=openrouter
OPENROUTER_API_KEY=sk-or-v1-your-key
LLM_MODEL=google/gemini-2.5-flash
```

---

### Step 2: Environment Variables Reference

| Variable | Description | Default / Example |
| :--- | :--- | :--- |
| `LLM_PROVIDER` | AI backend engine (`anthropic`, `ollama`, `openai`, `openrouter`) | `anthropic` |
| `LLM_API_KEY` | API key (required for cloud; leave blank/any text for local LM Studio & Ollama) | `sk-...` |
| `LLM_BASE_URL` | Base URL for the LLM endpoint | `http://host.docker.internal:1234/v1` |
| `LLM_MODEL` | Model identifier loaded in your provider | `google/gemma-4-12b` or `MiniMax-M3` |
| `LLM_STRUCTURED_OUTPUT` | Enforce OpenAI strict JSON schema (`json_schema`) | `true` |
| `LLM_TIMEOUT_SECONDS` | HTTP inference timeout in seconds (increase for local models) | `90` (cloud) / `240` (local) |
| `LLM_MAX_TOKENS` | Maximum completion tokens allocated to the AI report (raise to `8192`–`16384` for reasoning models) | `2500` |
| `LLM_REASONING_EFFORT` | Optional reasoning depth (`low`, `medium`, `high`, `xhigh`, `max`) for `MiniMax-M3.1`/`M4`, Claude, OpenAI/OpenRouter; leave unset for `MiniMax-M3` | *(unset)* |
| `AI_REPORT_LANGUAGE` | Language used by the AI exclusively for report fields | `Italian` |
| `ENABLE_GEOIP` | Automatically enrich anomalous external IPs with Country, ISP, and ASN | `true` |
| `LLM_ANONYMIZE_CLOUD_DATA` | Anonymize local IPs, CIDRs, own WAN IP, hostnames, MACs, WWNs, emails, and local users when calling cloud LLMs (auto-bypassed for local models) | `true` |
| `PRIVACY_AUDIT_RETENTION_DAYS` | Retention period in days (`1–3650`) for SQLite LLM Privacy Audit logs (visible & exportable in **Settings → Privacy Audit**) | `90` |
| `MAX_PROMPT_ITEMS_PER_TIER` | Max number of top offenders included per security tier | `15` (or `5` for small models) |
| `TELEGRAM_BOT_TOKEN` | Telegram Bot token from `@BotFather` | `123456:AAF...` |
| `TELEGRAM_CHAT_ID` | Numeric Telegram chat ID (or bot username for auto-discovery) | `123456789` |
| `EMAIL_ENABLED` | Enable automatic SMTP email alerts (`true`/`false`) | `false` |
| `SMTP_HOST` | SMTP relay hostname or IP | `smtp.example.com` |
| `SMTP_PORT` / `SMTP_SECURITY` | SMTP port (`587`/`465`/`25`) and mode (`starttls`/`ssl`/`none`) | `587` / `starttls` |
| `EMAIL_FROM` / `EMAIL_TO` | Sender address and comma-separated recipient list | `alerts@example.com` / `admin@example.com` |
| `EMAIL_MIN_SEVERITY` | Minimum severity for automatic email alerts (`INFO`/`WARNING`/`CRITICAL`) | `WARNING` |
| `VECTOR_SYSLOG_PORT` | UDP port exposed for pfSense syslog | `5140` |
| `LOKI_HTTP_PORT` | TCP port exposed for Grafana & Hermes | `3100` |
| `PFSENSE_WAN_INTERFACES` | Comma-separated WAN interface names (`direction="in"` traffic is classified as WAN Tier 2/3 even in Double-NAT/DMZ setups) | `wan,igb0,em0,vtnet0,pppoe0,ix0,re0,igc0` |
| `PFSENSE_INTERFACE_CONTEXT` | Optional `iface:Label[:CIDR]` mapping to label interfaces and detect out-of-subnet packets (e.g. VPN client transitions) | `igb1:LAN:192.168.1.0/24` |
| `PFSENSE_GATEWAY_IPS` | Optional comma-separated pfSense gateway IPs across LAN/VLANs (`[pfSense Gateway]` labeling) | `192.168.1.1,172.16.0.1` |
| `ANALYSIS_INTERVAL_MINUTES` | Frequency of automated AI checks | `15` |
| `MAX_CATCHUP_MINUTES` | Max look-back to backfill windows missed during host sleep/downtime | `1440` |
| `MONITORING_MODE` | Operational lifecycle (`auto`, `onboarding`, or `steady`) | `auto` |
| `ONBOARDING_DURATION_HOURS` | Duration of initial onboarding phase (Tier 1+2+3 alerts) before auto-graduating to `steady` (Tier 1+2 alerts, Tier 3 correlated only) | `48` |
| `WAN_BLOCK_HIT_THRESHOLD` | Blocked packets from 1 IP to trigger Tier 3 | `50` |
| `WAN_PORT_SCAN_THRESHOLD` | Distinct ports from 1 IP to flag a Port Scan | `8` |
| `ALERT_DEDUP_TTL_MINUTES` | Cooldown before re-alerting on the same offender | `120` |
| `WHITELIST_INTERNAL_IPS` | Comma-separated LAN IPs, Hostnames, or MACs excluded only from Tier 1 allowed uncommon-port checks | `192.168.1.50` |
| `WHITELIST_OUTBOUND_PORTS` | Standard outbound ports excluded from Tier 1 pass | `53,80,123,443,465,587,853,993,51820,1194` |
| `WHITELIST_FLOWS` | Semicolon-separated granular flow rules (`src>dst:ports[/proto]` by Hostname, MAC, or IP/CIDR) | `apple-tv-salotto>192.168.1.50:8008,8009` |
| `KNOWN_FLOWS_PATH` | Path to hot-reloaded JSON file of authorized flows & device descriptions | `config/known_flows.json` |
| `DHCP_LEASE_TTL_HOURS` | Retention TTL (in hours) for learned DHCP leases in `/app/state/dhcp_leases.json` | `168` |
| `ENABLE_PTR_FALLBACK` | Enable Reverse DNS (`PTR`) hostname resolution for internal IPs during Cold Start | `true` |

> **Automatic Telegram `chat_id` Discovery**: If you don't know your numeric Telegram `chat_id`, put your bot's username in `TELEGRAM_CHAT_ID`, open Telegram, search for your bot, and press **Start (`/start`)**. On the next analysis cycle, `TelegramNotifier` automatically resolves your numeric ID via `/getUpdates`.

---

### Step 3: Start the Docker Compose Stack

Build and launch **Loki**, **Vector**, and the **Python AI Analyzer**:

```bash
docker compose up -d --build
```

Verify that all three containers are running and healthy:

```bash
docker compose ps
docker compose logs -f vector analyzer
```

---

### Step 4: Test the Pipeline End-to-End

Run the synthetic log generator inside the `analyzer` container to send realistic pfSense syslog packets (background noise, a 65-packet 12-port WAN scan, suspicious LAN outbound C2, and failed SSH/WebGUI logins) to Vector on `UDP 5140`:

```bash
docker compose exec analyzer python /app/scripts/simulate_pfsense_logs.py --host vector --port 5140 --scenario all
```

Wait ~60 seconds for Vector's `reduce` window to flush aggregated events to Loki, then trigger an analysis cycle:

```bash
# Dry-run check (verifies Loki query & Zero-Token filter without invoking the LLM):
docker compose exec analyzer python -m src.main --once --dry-run --reset-dedup

# Full live run (calls configured LLM, delivers Telegram alert, and archives report in Loki):
docker compose exec analyzer python -m src.main --once --reset-dedup
```

---

### Step 5: Configure pfSense Remote Syslog Forwarding

1. Log in to your **pfSense WebGUI**.
2. Navigate to **Status** → **System Logs** → **Settings**.
3. Scroll down to the **Remote Logging Options** section:
   - Check **Enable Remote Logging** (`Send log messages to remote syslog server`).
   - **Source Address**: Select your **LAN** interface (or the interface that can reach your Docker host).
   - **IP Protocol**: `IPv4`.
   - **Remote log servers**: Enter `<DOCKER_HOST_IP>:5140` (e.g., `192.168.1.20:5140`).
   - **Remote Syslog Contents**: Check:
     - ✅ **Firewall Events**
     - ✅ **DHCP service events** *(recommended: enables dynamic `Hostname ↔ MAC ↔ IP` tracking for Known Flows across DHCP renewals; with `kea-dhcp4`, `DHCP4_LEASE_ALLOC` logs provide `MAC ↔ IP` and hostnames are resolved via `ENABLE_PTR_FALLBACK=true`)*
     - ✅ **System Events** / **General**
     - ✅ **SSH Daemon** / **Authentication**
     - ✅ **VPN Events** (OpenVPN / WireGuard / IPsec, if used)
4. Click **Save** at the bottom of the page.

> **Tip**: Under **Status → System Logs → Settings**, ensure **Log packets matched from the default block rules in the ruleset** is checked (enabled by default in pfSense).

---

### Step 6: Connect Your Existing Grafana Server

1. Open your existing **Grafana** web interface.
2. Go to **Connections** → **Data sources** → **Add new data source** → Select **Loki**.
3. Set the **HTTP URL** to:
   ```text
   http://<DOCKER_HOST_IP>:3100
   ```
4. Click **Save & test** (Grafana will confirm *"Data source successfully connected"*).
5. To import the ready-made dashboard:
   - Go to **Dashboards** → **New** → **Import**.
   - Upload [`config/grafana/dashboard-pfsense.json`](config/grafana/dashboard-pfsense.json).
   - Select your **Loki** data source and click **Import**.

---

### Step 7: Use the Built-In XSenseBot AI Assistant (Web UI)

XSenseMon includes **XSenseBot**, an integrated read-only SOC chatbot accessible from the floating icon in the bottom-right corner of the Web UI (`http://<DOCKER_HOST_IP>:8080` or `https://<DOCKER_HOST_IP>:8443`):

- **Zero External Port Exposure**: Queries Loki, Endpoint Agents, Network Inventory, Suppression Rules, and SQLite AI Reports strictly over the internal Docker network—no need to expose Loki `TCP 3100` to external agent VMs.
- **Read-Only by Design**: *XSenseBot reads your logs, rules, and reports, and changes nothing.*
- **Interactive Features**: Real-time SSE streaming with collapsible tool-call indicators, Markdown tables, `+ Add object` context picker (Devices, Endpoint Agents, AI Reports), per-user SQLite chat history, and optional separate LLM provider/model configuration in **Settings → AI Engine → AI Assistant (XSenseBot)** (including `Allow Read-Only Users` RBAC).

Try asking XSenseBot:
- *"Summarize pfSense security activity over the last 24 hours"*
- *"Investigate IP 198.51.100.42 over the last 7 days"*
- *"Are there any internal devices making suspicious outbound connections today?"*

---

## Local LLM Benchmark & Comparative Performance

We conducted extensive live evaluations using real pfSense production traffic (3,800+ events) running across local models in **LM Studio** (Apple Silicon) and cloud backends:

| Model | Host / Runtime | Context Size | Inference Time | Tokens In / Out | SOC Quality & Remediation |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`google/gemma-4-12b`** *(Thinking Off)* | LM Studio (Local) | 16,384 | **~1m 13s** | 5,800 / **498** | **Best for Incident Response**: Isolated internal compromised host (`172.16.30.16`), mapped lateral target, issued concrete mitigation steps. |
| **`qwen/qwen3.5-9b`** *(Thinking Off)* | LM Studio (Local) | 16,384 | **~1m 19s** | 5,508 / **916** | **Best for Forensic Depth**: Granular breakdown of all 15 WAN offenders, targeted ports, hit counts, and ASN details. |
| **`google/gemma-4-e4b`** (4B) | LM Studio (Local) | 8,192 | **~39s** | 2,500 / ~300 | **Fast Lightweight**: Low resource usage; good detection but more generic recommendations. |
| **`MiniMax-M3`** | Cloud (Anthropic API) | 128,000 | **~6s** | 1,670 / 1,261 | **High Speed Cloud**: Extremely fast response with detailed explanations. |

> Detailed empirical notes, exact JSON payloads, and parameter comparisons are available in the [Local LLM Benchmark Report](wiki/raw/2026-10-24-local-llm-benchmark.md).

---

## Local Development, Testing & CI (`uv` + `pytest` + GitHub Actions)

### 1. Set Up the Local Virtual Environment with `uv`

```bash
uv venv
uv pip install -r analyzer/requirements.txt pytest ruff
source .venv/bin/activate
```

### 2. Run Linter and Unit/Regression Tests

```bash
ruff check analyzer fritzbox-collector shared web/backend scripts tests
pytest -v
```

The test suite (**19 unit & regression tests** across [`tests/test_filter_engine.py`](tests/test_filter_engine.py) and [`tests/test_regressions.py`](tests/test_regressions.py)) validates:
- **Zero-Token Pre-Filter & Whitelists**: Guarantees `0` API calls when traffic is within normal bounds.
- **Port-Scan Detection & TTL Deduplication Cache**: Ensures multi-port scanners trigger once and respect cooldown windows.
- **Multi-Provider & Local LLM Support**: Tests Ollama without API keys, OpenRouter headers, LM Studio OpenAI endpoint routing, and `<think>` block stripping.
- **Strict Structured Output (`json_schema`)**: Verifies schema payload generation and graceful fallback retry if an endpoint rejects `response_format`.
- **Batch GeoIP & ASN Resolution**: Validates RFC1918 local filtering and batch attribution parsing.
- **Telegram Auto-Discovery & HTML Paragraph Chunking**: Tests automatic numeric `chat_id` resolution, entity escaping, and chunking of long messages.
- **Vector VRL Static Guard & OKF Wiki Integrity Linter**: Verifies `config/vector/vector.yaml` contains no fallible VRL anti-patterns and audits all files in [`wiki/`](wiki/index.md) for valid OKF YAML frontmatter and unbroken Markdown links.

### 3. Continuous Integration (`.github/workflows/ci.yml`)

Every `push` and `pull_request` to `main` triggers two automated GitHub Actions jobs:
1. **`lint-and-test`**: Runs `ruff check` and `pytest -v` across Python `3.12` and `3.13` using `astral-sh/setup-uv@v5`.
2. **`validate-vector-and-docker`**: Validates `config/vector/vector.yaml` using the official `timberio/vector:0.39.0-alpine` container (`validate --no-environment`) and builds the `analyzer` Docker image.

---

## Cross-Platform Endpoint Auditing Agent (`agent/` — Milestone 1 & 2)

PfsenseMon also includes a pure-Go (`CGO_ENABLED=0`), zero-dependency endpoint auditing agent under [`agent/`](agent/README.md) supporting **macOS**, **Linux**, **Windows**, and **QNAP NAS**:
- **Ordered Auto-Discovery (`pfsensemon-agent discover`)**: Automatically probes native auth logs (`journalctl`, `/var/log/auth.log`, `/var/log/secure`, macOS Unified Log, Windows Event Log, QNAP `/etc/logs/event.log`), persistence targets (`LaunchDaemons`/`LaunchAgents`, `systemd`, `cron`, Windows Registry/Tasks, QNAP `autorun.sh`), and socket attribution (`lsof` / `/proc/net/*` / `netstat`).
- **Privacy Profiles (`balanced` | `minimal`)**: `balanced` retains persistence deltas, 60s deduplicated sockets (including `80`/`443`), and secret-redacted `cmdline`; `minimal` strips `cmdline` and tracks only uncommon outbound ports + `LISTEN` sockets.
- **Cross-Layer Correlation**: Ships gzipped JSON batches with Bearer authentication to Vector (`TCP 5142` -> Loki `{app="endpoint_audit"}`), enabling the unified AI Analyzer to attribute pfSense Tier 1 flows (or FRITZ!Box WAN spikes) to exact endpoint processes (`binary_path`, `pid`, `user`) and suppress benign host rules via `config/known_endpoint_rules.json`.

---

## AVM FRITZ!Box Standalone Mode (`ROUTER_SOURCE=fritzbox`)

PfsenseMon also supports **standalone monitoring of AVM FRITZ!Box routers** using the official **TR-064 API** (`fritzconnection`) — ideal for home networks without pfSense or for isolated testing alongside an existing pfSenseMon instance.

### Key Capabilities
- **Zero-Touch FRITZ!OS Compatibility**: Polls official TR-064 HTTPS (`49443`) / HTTP (`49000`) APIs (`fritzbox-collector/`) without modifying FRITZ!OS or relying on unsupported remote syslog.
- **4 Security Pillars**:
  1. **Multi-Language Event Log (`DE`/`IT`/`EN`)**: Failed WebGUI/TR-064 logins, WireGuard/IPSec VPN failures, Wi-Fi auth errors, Guest Wi-Fi joins, DNS/configuration changes, and WAN/DSL/PPPoE drops.
  2. **Device State-Diff (`Hosts:1`)**: Silent first-run baseline (`0` LLM tokens), alerting only on new unknown LAN/Wi-Fi or Guest devices with IEEE OUI vendor resolution.
  3. **Exposure & Posture State-Diff**: Immediate alerts on new/modified Port Forwarding rules, dynamic **UPnP/PCP** port openings, **DMZ / Exposed Host** changes, remote HTTPS/MyFRITZ! activation, and pending FRITZ!OS updates.
  4. **WAN Health & Sustained Upload Spikes**: Continuous Grafana throughput telemetry (`wan_telemetry`) plus consecutive-poll upstream spike detection (`upload_traffic_spike`).
- **Zero-Token Suppression**: Hot-reloaded `config/known_fritzbox_rules.json` (with MAC, hostname, UPnP description, and overnight UTC `time_window_utc` rules) + copy-pasteable Telegram snippets.
- **Dedicated Grafana Dashboard & XSenseBot Tools**: Import [`config/grafana/dashboard-fritzbox.json`](config/grafana/dashboard-fritzbox.json) and query FRITZ!Box summaries, devices, or exposure changes directly via **XSenseBot** in the Web UI.

### FRITZ!OS WebGUI Prerequisites (Required)
1. **Enable TR-064 Application Access**: *Home Network → Network → Network Settings* (IT: *Rete locale → Rete → Impostazioni di rete*, DE: *Heimnetz → Netzwerk → Netzwerkeinstellungen*) → check **Allow access for applications** and **Allow status information over UPnP**.
2. **Create a Dedicated Monitoring User**: *System → FRITZ!Box Users* → add a local user (e.g. `fritzboxmon`) with **FRITZ!Box Settings** permission only (keep remote Internet access disabled).

### Quick-Start or Isolated Homelab Testing (Alongside Existing pfSenseMon)
Run the interactive wizard in isolated mode (writes `.env.fritzbox` and uses alternate ports `Loki 3101`, `Vector FRITZ!Box 5143`, `Endpoint 5144` without touching running `pfsensemon-*` containers):
```bash
./setup.sh --router fritzbox --isolated
```
Or configure manually and probe the router read-only before launching:
```bash
cp .env.fritzbox.example .env.fritzbox
# Edit .env.fritzbox with FRITZBOX_HOST, FRITZBOX_USER, FRITZBOX_PASSWORD, tokens, LLM, and Telegram settings
docker compose -p fritzboxmon -f docker-compose.fritzbox.yml --env-file .env.fritzbox run --rm fritzbox-collector --probe
docker compose -p fritzboxmon -f docker-compose.fritzbox.yml --env-file .env.fritzbox up -d --build
```
See [`wiki/runbooks/fritzbox-setup-and-testing.md`](wiki/runbooks/fritzbox-setup-and-testing.md) for the complete FRITZ!OS configuration, E2E smoke testing, and TR-064 troubleshooting guide.

---

## Project Knowledge Base (`wiki/`)

This repository maintains a self-compounding **LLM Wiki** under [`wiki/`](wiki/index.md) combining:
- **[Andrej Karpathy's LLM Wiki Pattern](https://gist.github.com/karpathy/442a6bf555914893e9891c11519de94f)** (`ingest`, `query`, `lint` workflows + immutable `raw/` evidence)
- **[Google Cloud Open Knowledge Format (OKF)](https://github.com/GoogleCloudPlatform/knowledge-catalog/blob/main/okf/SPEC.md)** (`okf_version: "1.0"`, YAML frontmatter, progressive disclosure via [`wiki/index.md`](wiki/index.md), and chronological tracking via [`wiki/log.md`](wiki/log.md)).

---

## 🗺️ Strategic Roadmap & Multi-Vendor Ecosystem

XSenseMonAI is continuously evolving from its pfSense/OPNsense roots toward a universal, plug-and-play AI security and observability companion for home and lab networks:

| Phase | Milestone | Description | Status |
| :--- | :--- | :--- | :--- |
| **Phase 1** | **pfSense & OPNsense Core** | 3-Tier hybrid telemetry, Vector 60s aggregation, Zero-Token pre-filter, multi-provider LLM (Cloud & Local), Telegram alerts with GeoIP, and Hermes Agent SOC skill. | ✅ **Production Ready** |
| **Phase 2** | **Cross-Platform Endpoint Agent & AVM FRITZ!Box Standalone** | Pure-Go endpoint auditing agent (`macOS`/`Linux`/`Windows`/`QNAP`) + standalone AVM FRITZ!Box TR-064 security/WAN monitoring (`ROUTER_SOURCE=fritzbox`). | ✅ **Implemented** |
| **Phase 3** | **DNS-Layer Observability & Additional Routers** | Unbound/dnsmasq FQDN flow correlation plus custom ingestion pipelines for **Ubiquiti UniFi OS**, **MikroTik RouterOS**, and **OpenWrt**. | 📋 **Planned** |
| **Phase 4** | **Interactive Remediation & SOAR Assistant** | Two-way Telegram bot commands (`/status`, `/investigate <ip>`, `/isolate <host>`) and dynamic firewall alias synchronization for one-tap containment. | 📋 **Planned** |

---

## Troubleshooting

### 1. No Logs Appearing in Loki from pfSense
- Verify UDP packets are reaching the Docker host on port `5140`:
  ```bash
  sudo tcpdump -ni any udp port 5140
  ```
- Check Vector logs for parsing status:
  ```bash
  docker compose logs -f vector
  ```

### 2. Analyzer Reports "Skipping AI API Call (0 Tokens Spent)"
- This is normal when the **Zero-Token Filter** detects no anomalies exceeding thresholds or when the same offender is within the `ALERT_DEDUP_TTL_MINUTES` cooldown window.
- To force a fresh test alert ignoring the deduplication cooldown, run:
  ```bash
  docker compose exec analyzer python -m src.main --once --reset-dedup
  ```

### 3. LM Studio / Local LLM Returning HTTP 400 (Context Length Exceeded)
- If LM Studio returns `The number of tokens to keep from the initial prompt is greater than the context length`, increase the model's **Context Length** in LM Studio (under the Model Settings tab) to **16,384** or lower `MAX_PROMPT_ITEMS_PER_TIER=5` in `.env`.

### 4. LM Studio / Local LLM Timeout
- If large local models take longer than 90 seconds to complete inference, increase `LLM_TIMEOUT_SECONDS=240` in `.env` and restart the analyzer container (`docker compose up -d analyzer`).

---

## License

This project is licensed under the **Apache License 2.0** — see the [`LICENSE`](LICENSE) file for details.
