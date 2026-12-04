---
type: Architecture Concept
title: Cross-Platform Endpoint Auditing & Cross-Layer Correlation
description: Architecture for combining endpoint auditing telemetry (auth, persistence baselines, process-to-socket attribution) with pfSense firewall monitoring at zero baseline token cost.
resource: analyzer/src/correlation_engine.py
tags:
  - endpoint-audit
  - correlation
  - zero-token
  - process-attribution
  - pfsense
timestamp: 2026-12-04T12:45:00Z
---

# Cross-Platform Endpoint Auditing & Cross-Layer Correlation

PfsenseMon extends perimeter firewall monitoring ([3-Tier Hybrid Monitoring Strategy](three-tier-hybrid-strategy.md)) with host-level auditing across **macOS**, **Linux**, **QNAP NAS**, and **Windows**.

## Core Correlation Capabilities

1. **Identity Enrichment (`DeviceIdentityStore`)**:
   - Endpoint `heartbeat` events report `(host, host_os, host_ips, host_macs)` into [`analyzer/src/device_identity.py`](../../analyzer/src/device_identity.py) alongside pfSense DHCP leases (`tier_0_dhcp_identity`), preserving multi-NIC host bindings without self-eviction.
2. **Deterministic Flow-to-Process Attribution**:
   - Before invoking any LLM, [`EndpointCorrelationEngine`](../../analyzer/src/correlation_engine.py) matches each pfSense Tier 1 anomaly (`src_ip -> dst_ip:dst_port/proto`) against endpoint `network_socket` telemetry within `±ENDPOINT_CORRELATION_WINDOW_SECONDS` (default `90s`).
   - Attaches `ProcessAttribution` (`binary_path`, `process_name`, `pid`, `user`, and redacted `cmdline` in `balanced` mode) directly to `OutboundAnomalySummary`.
3. **Zero-Token Endpoint Pre-Filter & Persistence Baseline Diffing**:
   - Healthy endpoint telemetry (`heartbeat`, initial `persistence` `baseline_initialized` snapshots, initial `listen_baseline` / loopback `listen_loopback` sockets, and routine deduplicated `network_socket` connections) costs **0 LLM tokens**.
   - Only genuine anomalies—persistence file deltas (`added`, `modified`, `removed`), failed auth bursts exceeding `ENDPOINT_AUTH_FAIL_THRESHOLD` (default `3`), high/critical `sudo`/user modifications, or newly exposed non-loopback `listen_new` sockets—are promoted.
4. **Known Endpoint Rules (`known_endpoint_rules.json`)**:
   - Managed by [`KnownEndpointRulesStore`](../../analyzer/src/known_endpoint_rules.py) with hot-reload and Telegram copy-pasteable suppression snippets, matching the UX of [Zero-Token Pre-Filter & Deduplication](zero-token-filter.md).
5. **Cross-Layer Incident Bundling (`CorrelatedIncidentBundle`)**:
   - When the same internal host exhibits both pfSense Tier 1/2 firewall activity and endpoint process attribution or host anomalies, the engine emits a unified `CorrelatedIncidentBundle` into the AI prompt and Telegram alert.

## Related Pages

- [Cross-Platform Go Endpoint Agent (`pfsensemon-agent`)](../components/endpoint-agent.md)
- [Vector Syslog & VRL Pipeline](../components/vector-pipeline.md)
- [Python AI Analyzer, Multi-Provider LLM & GeoIP Enrichment](../components/ai-analyzer-minimax.md)
