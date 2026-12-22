---
type: Component
title: AVM FRITZ!Box Standalone Monitoring (TR-064)
description: Standalone FRITZ!Box security and WAN telemetry pipeline via official TR-064 polling, Vector fail-closed HTTP ingestion, Zero-Token state-diff filtering, and Grafana/Hermes integration.
resource: fritzbox-collector/fritzbox_collector/main.py
tags:
  - fritzbox
  - tr064
  - state-diff
  - vector
  - zero-token
  - loki
timestamp: 2026-12-18T14:00:00Z
---

# AVM FRITZ!Box Standalone Monitoring (`ROUTER_SOURCE=fritzbox`)

The FRITZ!Box Standalone mode extends PfsenseMon to home networks using an **AVM FRITZ!Box** router without pfSense, relying solely on the official **TR-064** SOAP API (`49443/TCP` TLS or `49000/TCP`).

## Architecture & Data Flow

1. **TR-064 Collector (`fritzbox-collector/`)**:
   - Polls `DeviceInfo:1` (`GetInfo`, `GetDeviceLog`), `Hosts:1`, `WANPPPConnection:1`/`WANIPConnection:1..2`, `WANCommonInterfaceConfig:1`, `X_AVM-DE_RemoteAccess:1`, and `UserInterface:1` via `fritzconnection`.
   - [`log_parser.py`](../../fritzbox-collector/fritzbox_collector/log_parser.py) classifies `GetDeviceLog` lines across **DE / IT / EN** locales and deduplicates across polls using deterministic SHA-256 entry hashes.
   - [`state_diff.py`](../../fritzbox-collector/fritzbox_collector/state_diff.py) establishes a silent first-run baseline (`device_baseline`, `port_mapping_baseline`, `posture_baseline`, `wan_baseline`) and emits delta events on subsequent polls, including multi-poll sustained `upload_traffic_spike` detection with counter-reset protection.
   - [`shipper.py`](../../fritzbox-collector/fritzbox_collector/shipper.py) ships gzipped JSON event batches with `Authorization: Bearer <FRITZBOX_INGEST_TOKEN>` to Vector.
2. **Vector HTTP Pipeline ([`config/vector/vector.yaml`](../../config/vector/vector.yaml))**:
   - `fritzbox_http` listens on `0.0.0.0:5143` (`/v1/fritzbox`), enforces fail-closed Bearer validation (`FRITZBOX_ALLOW_UNAUTHENTICATED=false`), strips `.authorization`, normalizes types, and writes to Loki under `{app="fritzbox", router_name, category, sub_type, severity_hint}`.
3. **Analyzer, Suppression & Cross-Layer Correlation (`analyzer/src/`)**:
   - [`fritzbox_filter.py`](../../analyzer/src/fritzbox_filter.py) (`FritzBoxFilterEngine`) updates `DeviceIdentityStore`, keeps routine telemetry/baselines at `0` LLM tokens, enforces `onboarding` vs. `steady` thresholds, and integrates with [`known_fritzbox_rules.py`](../../analyzer/src/known_fritzbox_rules.py) (`config/known_fritzbox_rules.json` + UTC `time_window_utc` rules + Telegram JSON snippets).
   - [`ai_analyst.py`](../../analyzer/src/ai_analyst.py) and [`notifier.py`](../../analyzer/src/notifier.py) render FRITZ!OS-specific remediation and `[FritzBoxMon]` Telegram alerts, with optional zero-overhead `EndpointCorrelationEngine` compatibility (`{app="endpoint_audit"}`).
4. **Grafana, XSenseBot & Unified Standalone Stack**:
   - [`config/grafana/dashboard-fritzbox.json`](../../config/grafana/dashboard-fritzbox.json) visualizes alerts, category volume, and WAN throughput.
   - [`web/backend/chat_tools.py`](../../web/backend/chat_tools.py) (delegating to [`web/backend/chat_tool_handlers/fritzbox.py`](../../web/backend/chat_tool_handlers/fritzbox.py)) exposes `get_fritzbox_summary`, `get_fritzbox_devices`, and `get_fritzbox_exposure` to the XSenseBot Web UI assistant.
   - FRITZ!Box mode runs on the unified standalone stack (`docker-compose.yml`, selecting `router_source=fritzbox` in the Web UI Setup Wizard); [`scripts/simulate_fritzbox_events.py`](../../scripts/simulate_fritzbox_events.py) is mounted inside `analyzer` when using `docker-compose.dev.yml`.
