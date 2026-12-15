---
okf_version: "1.0"
---

# PfsenseMon Knowledge Base Index

Welcome to the **PfsenseMon** LLM Wiki & Open Knowledge Format (OKF) catalog. Agents and developers should read this file first for **progressive disclosure** before navigating to specific concept, component, or runbook pages.

## Governance & Logs

- [Wiki Schema & OKF Specification](SCHEMA.md) — Rules for maintaining this wiki (`ingest`, `query`, `lint`) and OKF YAML frontmatter standards.
- [Chronological Project Log](log.md) — Append-only timeline of architectural decisions, implementation phases, bug fixes, and live verification milestones.
- [Project Design Specification](../DESIGN.md) — Original brainstorming understanding lock, assumptions, and architectural decision log.

## Architectural & Security Concepts (`concepts/`)

- [3-Tier Hybrid Monitoring Strategy](concepts/three-tier-hybrid-strategy.md) — Classification of pfSense traffic into Tier 1 (Suspicious Outbound/Lateral), Tier 2 (Auth & Allowed WAN), and Tier 3 (60s Aggregated WAN Blocks).
- [Zero-Token Pre-Filter & Deduplication](concepts/zero-token-filter.md) — Local Python threshold evaluation, Onboarding vs. Steady-State (`MONITORING_MODE`) lifecycle with Tier 3 correlation, Identity-Aware Known Flows (`Hostname -> MAC -> IP` dynamic DHCP lease tracking), and TTL anti-spam cache.
- [Cross-Platform Endpoint Auditing & pfSense Cross-Layer Correlation](concepts/endpoint-audit-and-correlation.md) — Unified endpoint telemetry (`auth`, `persistence` baseline diffs, `network_socket` attribution), `balanced`/`minimal` privacy profiles, and Zero-Token firewall↔process correlation.
- [Multi-Source DNS Resolver Telemetry & FQDN Flow Correlation](concepts/dns-telemetry-correlation.md) — Ingestion of Unbound/dnsmasq syslog over `UDP 5141`, Flow-to-Domain attribution, and Zero-Token DNS anomaly detection.
- [Cross-Platform Endpoint Auditing & Cross-Layer Correlation](concepts/endpoint-audit-and-correlation.md) — Host telemetry (auth, persistence baseline diffs, process-to-socket attribution) correlated deterministically with pfSense flows at zero baseline token cost.

## System Components (`components/`)

- [Vector Syslog & VRL Pipeline](components/vector-pipeline.md) — Ingestion on `UDP 5140` (pfSense syslog) and `TCP 5142` (authenticated gzipped JSON endpoint batches), CSV `filterlog` parsing, and 60-second `reduce` aggregation (`config/vector/vector.yaml`).
- [Cross-Platform Go Endpoint Auditing Agent (`pfsensemon-agent`)](components/endpoint-agent.md) — Pure-Go static endpoint collector for macOS, Linux, and QNAP NAS with ordered auto-discovery, privacy profiles, and circular disk buffering (`agent/`).
- [Grafana Loki & Dashboard Integration](components/loki-and-grafana.md) — Single-binary TSDB storage with 30-day retention (`config/loki/loki-config.yaml`) and ready-to-import dashboard for the existing Grafana server (`config/grafana/dashboard-pfsense.json`).
- [Python AI Analyzer, Multi-Provider LLM & GeoIP Enrichment](components/ai-analyzer-minimax.md) — Custom Python 3.12 service supporting `anthropic` (MiniMax/Claude), `ollama` (local), `openai` (LM Studio/vLLM/OpenAI), and `openrouter`, plus post-filter GeoIP/ASN enrichment and Telegram Bot alerting (`analyzer/`).
- [Hermes Agent Interactive SOC Skill](components/hermes-agent-skill.md) — Zero-dependency CLI tool (`hermes_skill/query_pfsense_loki.py`) allowing the isolated Ubuntu Hermes Agent to query Loki over `TCP 3100`.
- [Cross-Platform Go Endpoint Agent (pfsensemon-agent)](components/endpoint-agent.md) — Pure-Go static auditing agent (`agent/`) for macOS, Linux, and QNAP NAS with ordered autodiscovery, `balanced`/`minimal` privacy profiles, and gzip Bearer delivery to Vector `TCP 5142`.
- [AVM FRITZ!Box Standalone Monitoring (TR-064)](components/fritzbox-monitoring.md) — Standalone FRITZ!Box TR-064 collector (`fritzbox-collector/`), multi-language log parser, state-diff engine, Vector HTTP `TCP 5143` pipeline, Zero-Token suppression (`known_fritzbox_rules.json`), and isolated Compose stack.
- [XSenseMon Web UI & Zero-Docker-Socket Hot-Reload Control Plane](components/web-ui-and-hot-reload.md) — Dedicated FastAPI + React/TypeScript Web UI (`web/`), encrypted SQLite WAL runtime store (`shared/runtime_store/`), Vector `--watch-config` live reloads, guided auto-discovery wizard (including pfSense + FRITZ!Box Double-NAT DMZ), and Dark/Light Xormon-inspired interface.

## Operational Runbooks (`runbooks/`)

- [Quick-Start Wizard, pfSense Configuration & E2E Testing Runbook](runbooks/pfsense-and-e2e-testing.md) — Interactive `./setup.sh` onboarding wizard, pfSense Syslog forwarding, VLAN firewall rules, synthetic traffic generation (`scripts/simulate_pfsense_logs.py`), and `uv` test execution.
- [AVM FRITZ!Box Configuration, Isolated Setup & E2E Testing Runbook](runbooks/fritzbox-setup-and-testing.md) — FRITZ!OS WebGUI TR-064 prerequisites (EN/IT/DE), `./setup.sh --router fritzbox --isolated` onboarding, `--probe` diagnostics, synthetic E2E testing, and TR-064 troubleshooting.

## Raw Evidence & Verification Snapshots (`raw/`)

- [2026-10-23 End-to-End Live Verification (MiniMax-M3 + Telegram)](raw/2026-10-23-e2e-verification-minimax.md) — Immutable log trace and JSON output from the first live end-to-end test across Vector, Loki, `MiniMax-M3`, and Telegram.
- [2026-10-24 Local LLM Benchmark & Comparison (LM Studio)](raw/2026-10-24-local-llm-benchmark.md) — Empirical benchmark and comparative analysis of local LLMs (Gemma 4B, Qwen 9B, Gemma 12B) and cloud MiniMax-M3 running live pfSense security telemetry with Structured Output.
