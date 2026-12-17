---
type: Component
title: Vector Syslog & VRL Pipeline
description: High-performance UDP 5140 Syslog receiver, pfSense filterlog CSV parser, 3-Tier router, and 60-second reduce aggregator.
resource: config/vector/vector.yaml
tags:
  - vector
  - vrl
  - syslog
  - pfsense
  - aggregation
timestamp: 2026-12-17T16:15:00Z
---

# Vector Syslog & VRL Pipeline

The `pfsensemon-vector` container (`timberio/vector:0.39.0-alpine`) is the ingestion and edge-aggregation engine of **PfsenseMon**, configured via [`config/vector/vector.yaml`](../../config/vector/vector.yaml).

---

## Pipeline Stages

1. **`pfsense_syslog` (Source)**:
   - Listens on `0.0.0.0:5140/UDP` (`type: socket`). Using a raw UDP socket with VRL regex extraction avoids strict RFC 5424 header rejections when pfSense is configured in default BSD (RFC 3164) syslog mode.
2. **`parse_and_classify` (VRL Remap Transform)**:
   - **Branch A (`filterlog`)**: Extracts the comma-separated payload after `filterlog[pid]:`, parses IPv4 (`ip_ver == "4"`) and IPv6 (`ip_ver == "6"`) fields (`interface`, `action`, `direction`, `proto`, `src_ip`, `dst_ip`, `src_port`, `dst_port`, `tcp_flags`), drops multicast/broadcast/IGMP chatter plus noisy UDP discovery/NetBIOS broadcast traffic (`137, 138, 1900, 5353` targeting `.255` or private-to-private, including upstream Double-NAT router broadcasts on WAN), drops out-of-state TCP teardown packets (`proto == "tcp" && action == "block" && !contains(tcp_flags, "S")`, such as `FA`, `FPA`, `A`, `R` from expired stateful sessions), checks `PFSENSE_WAN_INTERFACES` (`is_wan_iface && direction == "in"`) first so Double-NAT/DMZ WAN interfaces classify inbound spoofed RFC1918 bogons as `tier_3_wan_blocked` / `tier_2_access_and_auth`, detects private RFC1918 vs public IPs using `is_ipv4()` and `ip_cidr_contains()`, and retains `raw_log = raw` for high-signal Tier 1 and Tier 2 events (omitting `raw_log` on Tier 3 to save storage).
   - **Branch B (DHCP Lease Events)**: Parses ISC `dhcpd` (`DHCPACK` / `DHCPRELEASE`), Kea DHCP (`DHCP4_LEASE_ALLOC` / `DHCP4_LEASE_RELEASE`), and `dnsmasq-dhcp` messages into `security_tier = "tier_0_dhcp_identity"` (`sub_type = "dhcp_lease"`), extracting `src_ip`, `client_mac`, `client_hostname` (populated for `dhcpd`/`dnsmasq`; `kea-dhcp4` `INFO` lease logs provide `MAC ↔ IP` while hostnames are resolved via Analyzer/Skill PTR fallback), and `action` (`lease_ack` or `lease_release`).
   - **Branch C (Auth Daemons)**: Matches control-plane logs (`sshd`, `openvpn`, `wireguard`, `charon`, `webConfigurator`, authentication errors) and extracts referenced IPv4 addresses.
   - Assigns `.security_tier` according to the [3-Tier Hybrid Monitoring Strategy](../concepts/three-tier-hybrid-strategy.md).
3. **`route_by_tier` (Route Transform)**:
   - Splits `high_priority` (`Tier 0 DHCP Identity` + `Tier 1` + `Tier 2`, forwarded 1:1) from `wan_blocked` (`Tier 3`).
4. **`aggregate_wan_blocks` (Reduce Transform)**:
   - Groups `Tier 3` events over `expire_after_ms: 60000` (60 seconds) by `(src_ip, dst_port, proto, interface, security_tier, sub_type, action, direction)` and sums `hit_count`. Compression reaches ~90% on repetitive single-port floods, while distributed 1-packet-per-IP background scans remain near 1:1 in Vector and are aggregated per `src_ip` downstream in the Analyzer and Hermes CLI.
5. **`normalize_for_loki` & `loki_sink`**:
   - Ships structured JSON events to [Grafana Loki](loki-and-grafana.md) (`http://loki:3100`) with a 256 MB disk buffer (`buffer.type: disk`) so no logs are lost if Loki restarts.
6. **`endpoint_http`, `parse_endpoint_events` & `loki_endpoint_sink`**:
   - Listens on `0.0.0.0:5142/TCP` (`POST /v1/events`, supporting gzipped JSON arrays from [`pfsensemon-agent`](endpoint-agent.md)).
   - Enforces fail-closed `Authorization: Bearer` validation against `ENDPOINT_INGEST_TOKEN` (unless `ENDPOINT_ALLOW_UNAUTHENTICATED=true`) and immediately strips `.authorization` via `del(.authorization)` before forwarding to Loki under `{app="endpoint_audit"}` with a 256 MB disk buffer.
6. **Endpoint Audit HTTP Ingest (`endpoint_http` -> `parse_endpoint_events` -> `loki_endpoint_sink`)**:
   - Listens on `0.0.0.0:5142/TCP` (`POST /v1/events`, automatic gzip decompression) for batches from [Cross-Platform Go Endpoint Agent (`pfsensemon-agent`)](endpoint-agent.md).
   - Enforces fail-closed `Authorization: Bearer <ENDPOINT_INGEST_TOKEN>` validation (`ENDPOINT_ALLOW_UNAUTHENTICATED=false` by default) and immediately strips `.authorization` (`del(.authorization)`) before shipping to Loki (`{app="endpoint_audit"}`, 128 MB disk buffer).
7. **Docker-Internal Vector API (`api.enabled: true` on `0.0.0.0:8686`)**:
   - Exposes `GET /health` exclusively on the internal `xsensemon_net` Docker network (never published on the host) so the Web UI Telemetry Watchdog can verify Vector pipeline liveness deterministically.
   - `docker-compose.yml` also passes `VECTOR_API_ENABLED=true` and `VECTOR_API_ADDRESS=0.0.0.0:8686` so clean container starts bind `0.0.0.0:8686` rather than inheriting a SIGHUP `--watch-config` `127.0.0.1:8686` bind quirk seen in Vector 0.39.0 when enabling `api:` dynamically.

---

## VRL Type-Safety Notes (Learned in Production)

In Vector 0.39 VRL:
- `to_string(.message) ?? ""` requires `??` because `.message` has type `any`.
- Once regex capture groups or `split()` results are bound (`matched.csv`, `parts[i]`), their type is `string | null`, for which `to_string(...)` is **infallible** (do not append `?? ""`, or VRL raises `error[E651]: unnecessary error coalescing operation`).
- Similarly, `is_ipv4(src_ip)` on a `string` variable is **infallible** (use `if is_ipv4(src_ip)` directly rather than `val, _ = is_ipv4(src_ip)`, avoiding `error[E104]`).

---

## Related Pages

- [3-Tier Hybrid Monitoring Strategy](../concepts/three-tier-hybrid-strategy.md)
- [Cross-Platform Go Endpoint Auditing Agent](endpoint-agent.md)
- [Grafana Loki & Dashboard Integration](loki-and-grafana.md)
- [Cross-Platform Go Endpoint Agent (`pfsensemon-agent`)](endpoint-agent.md)
