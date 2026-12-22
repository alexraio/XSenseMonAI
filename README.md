# XSenseMon — AI-Powered Network Security & Observability for Homelabs & Home Users

> **Turn cryptic firewall logs into plain-language, actionable intelligence—with zero-config Web UI management, local-first AI privacy, and zero-token noise filtering.**  
> *Formerly **PfsenseMon**. Native support for **pfSense**, **OPNsense**, and **AVM FRITZ!Box** (TR-064), designed to expand across **Ubiquiti UniFi**, **MikroTik RouterOS**, and **OpenWrt**.*

Home and lab firewalls generate thousands of `filterlog` lines and automated Internet scan drops every day—hiding real threats like compromised IoT callbacks or lateral movement inside endless noise. **XSenseMon** pairs **Vector**, **Grafana Loki**, a **Zero-Token pre-filter**, a **Python AI Analyzer**, and a full **Web Control Plane** (`XSenseMon` + **XSenseBot**) so you know whether your network is safe, what an anomaly means, and exactly how to act—whether running 100% air-gapped on local LLMs (**LM Studio**, **Ollama**, **vLLM**) or on cloud models (**Anthropic**, **MiniMax**, **OpenRouter**, **OpenAI**) with automatic outbound data anonymization.

![XSenseMon Web UI Dashboard](docs/images/dashboard-overview.jpg)
*XSenseMon Web UI Dashboard — Security Overview, Dead Man's Switch status, 24h 3-Tier Telemetry Volume, Pipeline Hot-Reload Sync, and Recent AI Security Reports.*

---

## Table of Contents

- [Key Capabilities](#key-capabilities)
- [Architecture](#architecture)
- [Quick-Start (Web UI)](#quick-start-web-ui)
  - [Prerequisites](#prerequisites)
  - [1. Download and Start the Stack](#1-download-and-start-the-stack)
  - [2. Complete the Guided Setup Wizard](#2-complete-the-guided-setup-wizard)
  - [3. Forward pfSense or OPNsense Syslog](#3-forward-pfsense-or-opnsense-syslog)
- [Optional Modules and Integrations](#optional-modules-and-integrations)
- [LLM Recommendations](#llm-recommendations)
- [Roadmap](#roadmap)
- [Troubleshooting](#troubleshooting)
- [Development, Testing, and Knowledge Base](#development-testing-and-knowledge-base)
- [License](#license)

---

## Key Capabilities

- **Web Control Plane & XSenseBot (`web/`)**: FastAPI + React 19 / TypeScript UI (`:8080` HTTP / `:8443` self-signed HTTPS) featuring **Dashboard**, **Network Inventory**, **Reports**, **Rules** (**Rule Advisor** with JSON rules export/import), and **Settings**, plus a guided setup wizard, contextual inline tooltips, live config hot-reload (no `/var/run/docker.sock` mount), Single-Writer SQLite store, and **XSenseBot**—a floating, read-only AI SOC assistant with SSE streaming and object context attachments.
- **3-Tier Hybrid Monitoring & Zero-Token Pre-Filter**:
  - 🔴 **Tier 1 (`tier_1_outbound_suspicious`)**: Captures 100% of blocked outbound (`LAN/VLAN -> WAN`) connections, non-standard outbound ports, and blocked inter-VLAN lateral movement.
  - 🟠 **Tier 2 (`tier_2_access_and_auth`)**: Captures 100% of firewall authentication events (`sshd`, WebGUI, OpenVPN, WireGuard, IPsec) and inbound WAN `pass` flows.
  - 🟡 **Tier 3 (`tier_3_wan_blocked`)**: Pre-aggregates repetitive inbound WAN drops in 60s Vector windows; routine Internet background noise spends **0 LLM tokens** locally, with automatic Onboarding → Steady-State lifecycle and identity-aware suppression rules (`Hostname ↔ MAC ↔ IP`).
- **Multi-Provider & Local LLMs**: Supports **LM Studio**, **Ollama**, **vLLM**, **llama.cpp**, **Anthropic**, **MiniMax**, **OpenRouter**, and **OpenAI** with strict `json_schema` structured output and automatic `<think>...</think>` stripping.
- **Bidirectional Cloud Data Anonymization & Privacy Audit**: Enabled by default for cloud models (auto-bypassed for local LLMs). Outbound payloads mask private IPs (`LAN-IP-n`), CIDRs (`SUBNET-n`), own WAN IP (`WAN-IP-n`), hostnames (`HOST-n`), MACs (`MAC-n`), and local usernames (`USER-n`), restoring real values locally in reports and XSenseBot replies—backed by an admin-only SQLite Privacy Audit log with JSON/CSV export.
- **Post-Filter GeoIP & ASN Enrichment**: Enriches anomalous external IPs with Country, City, ISP, and ASN metadata only when an alert triggers.
- **Multi-Channel Alerting & Telemetry Silence Watchdog**: Optional **Telegram Bot** (with `/start` `chat_id` auto-discovery) and **SMTP Email** (`STARTTLS`/`SSL`/LAN relay) with raw fallback, plus a Zero-Token **"Dead Man's Switch"** watching Loki, Vector, Analyzer/Collector heartbeats, router silence, and opt-in Endpoint Agents.
- **1-Click Encrypted Backup & Restore**: Export and restore portable `AES-256-GCM` `.xsb` archives (Full or Config-only) directly from **Settings → System** or the first-run **Bootstrap** screen.
- **Cross-Platform Endpoint Agent & FRITZ!Box Standalone**: Optional Go agent (`macOS`, `Linux`, `Windows`, `QNAP`) for firewall↔process attribution and standalone AVM FRITZ!Box TR-064 security/WAN monitoring.

---

## Architecture

```mermaid
flowchart LR
    FW["pfSense / OPNsense<br/>(Syslog UDP 5140)"] --> VEC["Vector<br/>(Parse & 60s Reduce)"]
    FB["AVM FRITZ!Box<br/>(TR-064 Collector)"] --> VEC
    EP["Endpoint Agents<br/>(Go · TCP 5142)"] --> VEC
    VEC --> LOKI["Grafana Loki<br/>(TSDB · TCP 3100)"]
    LOKI <--> WEB["XSenseMon Web UI + XSenseBot<br/>(FastAPI + React · :8080 / :8443)<br/>Single-Writer SQLite + Watchdog"]
    LOKI <--> PY["XSenseMon Analyzer<br/>(Zero-Token Filter + GeoIP)"]
    WEB <-->|Internal API :8081| PY
    PY -->|Cloud Anonymizer / Local| LLM["AI SOC Analyst<br/>(LM Studio / Ollama / Cloud)"]
    PY --> ALERT["Telegram / Email SMTP<br/>(Optional)"]
    PY -->|Store AI Report| LOKI
    LOKI -.->|Optional Data Source| GRAF["Existing Grafana Server"]
```

---

## Quick-Start (Web UI)

### Prerequisites

- **Docker** and **Docker Compose v2** on the host.
- Network reachability from your **pfSense/OPNsense** firewall on **UDP port `5140`** (or HTTPS `49443` / HTTP `49000` to your **AVM FRITZ!Box**).
- An AI backend: local (**LM Studio** v0.3+ or **Ollama**) or cloud (**MiniMax**, **Anthropic**, **OpenRouter**, or **OpenAI**).
- *(Optional)* A **Telegram Bot Token** (`@BotFather`) or **SMTP server** for external notifications—all reports are always accessible in the Web UI.

### 1. Download and Start the Stack

No repository clone, `.env` file, or host bind-mount is required. Download the standalone [`docker-compose.yml`](docker-compose.yml) (multi-arch `linux/amd64` + `linux/arm64` GHCR images) and start all services:

```bash
curl -fsSLO https://raw.githubusercontent.com/alexraio/XSenseMonAI/main/docker-compose.yml
docker compose up -d
```

For **version-pinned GitHub Releases**, **Portainer** stacks, **upgrade/rollback** commands (`XSENSEMON_VERSION`), and **`.xsb` migration from legacy `pfsensemon_*` volumes**, see the [Standalone Deployment Runbook](wiki/runbooks/standalone-deployment.md).

### 2. Complete the Guided Setup Wizard

Open **`http://<DOCKER_HOST_IP>:8080`** (or **`https://<DOCKER_HOST_IP>:8443`** with the auto-generated self-signed TLS certificate) in your browser:

1. **Admin Bootstrap & Welcome**: Create your local administrator account (or restore an existing `.xsb` encrypted backup), then optionally import a legacy `.env` file in one click.
2. **Router & Network Auto-Discovery**: Configure pfSense/OPNsense syslog (including passive topology discovery and **Behind Upstream Router / Double-NAT** mode) or probe an AVM FRITZ!Box over TR-064.
3. **AI Engine Auto-Discovery**: Auto-detect local **Ollama** (`11434`) / **LM Studio** (`1234`) models or validate cloud credentials (with **Cloud Data Anonymization** enabled by default).
4. **Notifications**: Optionally configure Telegram (with `/start` `chat_id` auto-discovery) and/or SMTP Email alerts.
5. **Review, Apply & Smoke Test**: Apply settings with zero-restart hot-reload and run the built-in pipeline verification.

### 3. Forward pfSense or OPNsense Syslog

1. In the firewall WebGUI, go to **Status → System Logs → Settings → Remote Logging Options**.
2. Enable **Remote Logging**, set **Source Address** to `LAN` (or an interface reaching the Docker host), **IP Protocol** to `IPv4`, and **Remote log servers** to `<DOCKER_HOST_IP>:5140` (e.g., `192.168.1.20:5140`).
3. Check **Firewall Events**, **DHCP service events** *(recommended for dynamic `Hostname ↔ MAC ↔ IP` tracking)*, **System Events / General**, **SSH Daemon / Authentication**, and **VPN Events**, then click **Save**.

<details>
<summary>Alternative: Thin Launcher (<code>./setup.sh</code>) &amp; Local Development Override</summary>

For a quick helper that verifies Docker Compose v2, starts the stack, waits for `/api/health`, and prints the Setup Wizard URL:

```bash
./setup.sh                         # Pull published GHCR images and start standalone stack
./setup.sh --no-pull               # Start standalone stack without pulling images
./setup.sh --dev                   # Build and run locally with docker-compose.dev.yml override
```

You can also run the dev override directly:

```bash
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d --build
```

All router (`pfSense` / `OPNsense` / `FRITZ!Box`), AI engine, and notification settings are configured through the Web UI Setup Wizard. For manual port/version overrides, see [`.env.example`](.env.example).

</details>

---

## Optional Modules and Integrations

- **AVM FRITZ!Box Standalone (`ROUTER_SOURCE=fritzbox`)**: Polls official FRITZ!OS TR-064 APIs (`49443`/`49000`) for multi-language event logs (`DE`/`IT`/`EN`), unknown device joins, port-forwarding/UPnP/DMZ exposure diffs, and sustained upload spikes—without modifying FRITZ!OS. See [`wiki/runbooks/fritzbox-setup-and-testing.md`](wiki/runbooks/fritzbox-setup-and-testing.md) and [`wiki/components/fritzbox-monitoring.md`](wiki/components/fritzbox-monitoring.md).
- **Cross-Platform Endpoint Auditing Agent (`agent/`)**: Pure-Go (`CGO_ENABLED=0`) static binary for **macOS**, **Linux**, **Windows**, and **QNAP NAS** with `balanced`/`minimal` privacy profiles and circular disk buffering. Generate tokens and copy per-OS install commands directly from Web UI **`/network`** to unlock Zero-Token firewall↔process attribution. See [`agent/README.md`](agent/README.md).
- **Existing Grafana Server (Optional)**: By default, Loki binds to host loopback only (`127.0.0.1:3100`). For a same-host Grafana server, add `http://127.0.0.1:3100` as a Data Source; for a remote Grafana server, set `LOKI_BIND=0.0.0.0` (*warning: Loki runs with `auth_enabled: false` — restrict port `3100` via firewall/VLAN or an authenticated reverse proxy*; see [`wiki/runbooks/standalone-deployment.md`](wiki/runbooks/standalone-deployment.md#6-external-grafana-access-loki_bind)). Import [`config/grafana/dashboard-pfsense.json`](config/grafana/dashboard-pfsense.json), [`config/grafana/dashboard-fritzbox.json`](config/grafana/dashboard-fritzbox.json), or [`config/grafana/dashboard-endpoints.json`](config/grafana/dashboard-endpoints.json). See [`wiki/components/loki-and-grafana.md`](wiki/components/loki-and-grafana.md).

---

## LLM Recommendations

- **Local (Privacy-First)**: In **LM Studio**, **`google/gemma-4-12b`** and **`qwen/qwen3.5-9b`** deliver strong incident response and forensic detail. Disable **Thinking / Internal Reasoning** and set **Context Length** to **`16,384`** so the analyzer can evaluate up to 15 offenders per tier cleanly.
- **Cloud & Reasoning Models**: **`MiniMax-M3`**, **Anthropic Claude**, and **OpenRouter** work out of the box with **Anonymize Data (Cloud Models)** enabled. For reasoning models (`MiniMax-M3.1`/`M4`, DeepSeek-R1, Extended Thinking), raise **Max Tokens** to `8192`–`16384` under **Settings → AI Engine**.
- Full empirical payload comparisons are documented in the [Local LLM Benchmark Report](wiki/raw/2026-10-24-local-llm-benchmark.md).

---

## Roadmap

| Phase | Milestone | Scope | Status |
| :--- | :--- | :--- | :--- |
| **Phase 1** | **pfSense & OPNsense Core** | 3-Tier telemetry, Vector 60s aggregation, Zero-Token pre-filter, multi-provider/local LLMs, GeoIP, and Telegram/SMTP alerts. | ✅ **Completed** |
| **Phase 2** | **Web Control Plane & Ecosystem** | FastAPI + React Web UI, **XSenseBot**, Cloud Anonymization & Privacy Audit, Telemetry Watchdog, Encrypted `.xsb` Backup, Go Endpoint Agent, and AVM FRITZ!Box Standalone. | ✅ **Completed** |
| **Phase 3** | **DNS Correlation & Multi-Router** | Unbound/dnsmasq FQDN flow correlation plus native pipelines for **Ubiquiti UniFi**, **MikroTik RouterOS**, and **OpenWrt**. | 📋 **Planned** |
| **Phase 4** | **Self-Configuring Agents & Guided Remediation** | Server-assisted agent enrollment and Human-in-the-Loop containment workflows. | 📋 **Planned** |

---

## Troubleshooting

- **No logs appearing from pfSense**: Verify UDP traffic reaches the host (`sudo tcpdump -ni any udp port 5140`) and inspect Vector ingestion (`docker compose logs -f vector`).
- **Analyzer logs `"Skipping AI API Call (0 Tokens Spent)"`**: Normal Zero-Token behavior when traffic is below thresholds or inside the deduplication cooldown. Trigger an immediate un-cached test via the Web UI or `docker compose exec analyzer python -m src.main --once --reset-dedup`.
- **Local LLM returns HTTP 400 (Context Length Exceeded)**: Raise the model's **Context Length** in LM Studio to **`16,384`** or lower **Max Prompt Items per Tier** (e.g., to `5`) in **Settings → AI Engine**.
- **Local LLM Timeout**: Increase **LLM Timeout (seconds)** (e.g., to `240`) in **Settings → AI Engine**—changes hot-reload to the analyzer automatically without restarting containers.

---

## Development, Testing, and Knowledge Base

```bash
# Python environment, linter, typechecker, and backend/wiki test suite
uv sync --extra dev
uv run ruff check .
uv run pyright
uv run pytest -q

# Frontend typecheck, Vitest suite, and production build
cd web/frontend && npm run typecheck && npm run test && npm run build

# Go Endpoint Agent vet and unit tests
cd agent && CGO_ENABLED=0 go vet ./... && CGO_ENABLED=0 go test ./...
```

GitHub Actions ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs `ruff`, `pyright`, `pytest`, frontend `typecheck`/`test`/`build`, Vector VRL validation (`timberio/vector:0.39.0-alpine`), standalone/dev Compose validation, Docker image builds (including the QNAP endpoint agent container), and Go Endpoint Agent `vet`/`test`/5-target static cross-compilation on every push and pull request. Tag pushes (`v*.*.*`) trigger [`.github/workflows/release.yml`](.github/workflows/release.yml) to reuse CI checks, scan with Trivy (`CRITICAL` gate), publish multi-arch GHCR images with SBOM/provenance, and attach version-pinned `docker-compose.yml`, `dashboard-pfsense.json`, 5 `pfsensemon-agent` binaries, and `SHA256SUMS` to the GitHub Release. Architectural history, component specs, and operational runbooks are maintained in the repository's Karpathy/OKF Knowledge Base under [`wiki/index.md`](wiki/index.md).

## License

Licensed under the **Apache License 2.0** — see [`LICENSE`](LICENSE).
