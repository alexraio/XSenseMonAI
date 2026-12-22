---
type: Component
title: Cross-Platform Go Endpoint Agent (xsensemon-agent)
description: Pure-Go static endpoint auditing agent with ordered OS/QNAP autodiscovery, balanced/minimal privacy profiles, disk-backed offline buffering, and gzip Bearer transport to Vector.
resource: agent/cmd/xsensemon-agent/main.go
tags:
  - go
  - endpoint-agent
  - macos
  - linux
  - qnap
  - privacy
timestamp: 2026-12-22T12:40:00Z
---

# Cross-Platform Go Endpoint Agent (`xsensemon-agent`)

Located under [`agent/`](../../agent/README.md), `xsensemon-agent` is a pure-Go (`CGO_ENABLED=0`), zero-dependency static binary that collects host security telemetry and ships gzipped JSON batches to Vector on `TCP 5142` (`POST /v1/events`).

## Key Subsystems

1. **Ordered Auto-Discovery & Native Collectors (`agent/internal/discovery/discover.go`, `agent/internal/collectors/`)**:
   - Detects `darwin`, `linux`, `qnap` (via `/etc/config/uLinux.conf`, `/sbin/getcfg`, or `/share/CACHEDEV1_DATA`), and `windows`.
   - Probes native log and persistence sources in priority order (`journald` -> `/var/log/auth.log` -> `/var/log/secure` -> `/var/log/messages` on Linux; Unified Log `/usr/bin/log` + `LaunchDaemons`/`LaunchAgents` on macOS; `/etc/logs/event.log` + `/etc/config/crontab` + `/tmp/config/autorun.sh` on QNAP; Windows `wevtutil` + `EventRecordID` cursor on `Security`/`System`/`PowerShell/Operational`, Startup folders + Registry `Run`/`RunOnce` + non-Microsoft `schtasks`, and `netstat -ano` + `Win32_Process` on Windows).
   - Supports `xsensemon-agent discover` diagnostics, `agent.yaml` manual overrides (`extra_auth_logs`, `extra_persistence_paths`, `disable_collectors`), and production OS service installers under `agent/install/` (including automatic Entware `/opt/etc/init.d/S99xsensemon-agent` auto-start/shutdown and `--uninstall` in the QNAP native installer when `rc.unslung` is detected).
   - Operates strictly read-only on the host and degrades gracefully when executed without root/admin privileges.
2. **Privacy Profiles & Secret Redaction (`agent/internal/privacy/redact.go`)**:
   - `privacy_profile: balanced` (default): tracks persistence deltas, 60-second deduplicated outbound sockets (including ports `80`/`443` for `pfBlockerNG` correlation), baselined startup `LISTEN` sockets (`listen_baseline`/`listen_loopback` vs new network-exposed `listen_new`), and `cmdline` with automatic regex redaction of passwords, Bearer headers, and API keys.
   - `privacy_profile: minimal`: strips `cmdline` completely (`""`) and drops routine outbound sockets on standard ports (`53,80,123,443,465,587,853,993,1194,51820`) while keeping uncommon outbound ports and `LISTEN` sockets.
3. **Offline Resilience (`agent/internal/buffer/disk_queue.go`, `agent/internal/shipper/vector_http.go`)**:
   - Bounded circular NDJSON queue (`buffer_max_mb: 50` default) retains events across sleep, network outages, or Vector restarts, draining queued batches first upon reconnection using `Authorization: Bearer <token>` and `Content-Encoding: gzip`.
4. **Distribution (`.github/workflows/release.yml`, `agent/build.sh`)**:
   - Prebuilt static binaries for all 5 targets plus `SHA256SUMS` are published on GitHub Releases for every `v*.*.*` tag (preferred install path); `./agent/build.sh` remains available as an optional local source build. Installer scripts are fetched from the matching tag (Linux and macOS require their sibling `.service`/`.plist` file). QNAP Container Station still builds locally via `agent/Dockerfile.qnap`.

## Related Pages

- [Cross-Platform Endpoint Auditing & Cross-Layer Correlation](../concepts/endpoint-audit-and-correlation.md)
- [Vector Syslog & VRL Pipeline](vector-pipeline.md)
