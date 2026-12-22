---
type: Component
title: Grafana Loki & Dashboard Integration
description: TSDB single-binary log storage with 30-day retention and pre-built Grafana dashboard JSON.
resource: config/loki/loki-config.yaml
tags:
  - loki
  - grafana
  - storage
  - dashboard
timestamp: 2026-12-22T09:45:00Z
---

# Grafana Loki & Dashboard Integration

**XSenseMon** runs `ghcr.io/alexraio/xsensemon-loki` (`xsensemon-loki`), a thin wrapper around the distroless `grafana/loki:3.6.24` image ([`config/loki/Dockerfile`](../../config/loki/Dockerfile)) with `config/loki/loki-config.yaml` and a minimal static Go healthcheck binary (`/usr/local/bin/healthcheck`, built from [`config/loki/healthcheck.go`](../../config/loki/healthcheck.go)) baked in so Docker healthchecks probe `http://127.0.0.1:3100/ready` without adding a shell or `wget`. It connects as a Data Source to the user's **existing Grafana server**, avoiding duplicate Grafana deployments.

By default, port `TCP 3100` binds to loopback only (`"${LOKI_BIND:-127.0.0.1}:${LOKI_HTTP_PORT:-3100}:3100"`). Because Loki runs with `auth_enabled: false`, setting `LOKI_BIND=0.0.0.0` for an external Grafana server exposes **unauthenticated** logs and should be restricted via firewall rules, VLAN isolation, or an authenticated reverse proxy. See the [Standalone Deployment Runbook](../runbooks/standalone-deployment.md#6-external-grafana-access-loki_bind) for details.

---

## 1. Loki Configuration & Storage Bounds (`config/loki/loki-config.yaml`)

- **Schema**: `v13` TSDB single-store on local Docker volume `loki_data:/loki`.
- **Automatic Retention**: `retention_enabled: true` in the Compactor (`compaction_interval: 10m`) with `retention_period: 720h` (**30 days**).
- **Memory & Disk Bounds**:
  - Loki embedded query results cache capped at `max_size_mb: 100`.
  - Vector disk buffer (`vector_data`) capped at `256 MB` (`max_size: 268435488`, `when_full: drop_newest`).
  - Docker container stdout/stderr logs (`json-file` driver in [`docker-compose.yml`](../../docker-compose.yml)) rotated at `max-size: "10m"` and `max-file: "3"` (`30 MB` max per container).
- **Indexed Stream Labels**:
  - `app="pfsense"`
  - `security_tier` (`tier_1_outbound_suspicious`, `tier_2_access_and_auth`, `tier_3_wan_blocked`, `ai_report`)
  - `sub_type` (`outbound_blocked`, `outbound_uncommon_port`, `internal_lateral_blocked`, `pfsense_auth_daemon`, `wan_inbound_pass`, `wan_inbound_block`)
  - `action` (`block`, `pass`, `auth`)
  - `direction` (`in`, `out`)

---

## 2. Grafana Dashboards

1. **Firewall Dashboard ([`config/grafana/dashboard-pfsense.json`](../../config/grafana/dashboard-pfsense.json))**:
   Importable directly into the existing Grafana server (`Dashboards -> New -> Import`):
   - **Stat Panels**:
     - *Tier 1: Suspicious Outbound Events*
     - *Tier 2: Auth & Allowed WAN Events*
     - *Tier 3: Total Blocked WAN Packets (Aggregated)* — uses `sum(sum_over_time({app="pfsense", security_tier="tier_3_wan_blocked"} | json | unwrap hit_count [$__range]))` to reconstruct exact packet counts from Vector's 60-second summaries.
   - **Log Panels**:
     - *🧠 Claude / MiniMax AI Security Reports* (`{app="pfsense", security_tier="ai_report"}`)
     - *🔴 Tier 1 Stream*, *🟠 Tier 2 Stream*, and *🟡 Tier 3 Pre-Aggregated Stream*.
2. **Endpoint Auditing Dashboard ([`config/grafana/dashboard-endpoints.json`](../../config/grafana/dashboard-endpoints.json))**:
   Dedicated importable dashboard (`uid: pfsensemon-endpoint-audit`) with dynamic `$host_os` and `$host` Loki template variables:
   - **KPI & Graphs**: Active Endpoint Hosts, Auth & PrivEsc Events, Persistence Changes, High/Critical Alerts, Telemetry Volume by Category, and Top 10 Active Processes (`action="connect"`).
   - **Log Streams**: Auth/PrivEsc/PowerShell, Persistence Deltas & Exposed Listeners, Process-to-Socket Attribution (`{app="endpoint_audit", category="network_socket"}`), and Unified AI Security Reports.

---

## Related Pages

- [Vector Syslog & VRL Pipeline](vector-pipeline.md)
- [Cross-Platform Go Endpoint Agent](endpoint-agent.md)
- [Python AI Analyzer & MiniMax Integration](ai-analyzer-minimax.md)
- [XSenseMon Web UI & XSenseBot Assistant](web-ui-and-hot-reload.md)
- [Standalone Docker Compose & Portainer Deployment Runbook](../runbooks/standalone-deployment.md)
