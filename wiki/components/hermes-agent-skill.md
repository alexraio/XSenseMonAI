---
type: Component
title: Hermes Agent Interactive SOC Skill
description: Standalone zero-dependency Python CLI and SKILL.md enabling the isolated Ubuntu Hermes Agent to query Loki on demand.
resource: hermes_skill/query_pfsense_loki.py
tags:
  - hermes-agent
  - ubuntu
  - vlan
  - threat-hunting
  - loki
timestamp: 2026-10-24T13:55:00Z
---

# Hermes Agent Interactive SOC Skill

While the [Python AI Analyzer](ai-analyzer-minimax.md) handles 24/7 automated monitoring with the [Zero-Token Pre-Filter](../concepts/zero-token-filter.md), the user's **Hermes Agent** (running on an Ubuntu VM inside an isolated VLAN) acts as an **on-demand interactive SOC analyst**.

---

## 1. Network Isolation & Firewall Rule

To preserve the security isolation of the Hermes VLAN while granting read-only access to security telemetry:
- Only **one** firewall rule is added on pfSense (on the Hermes VLAN interface):
  - `Pass TCP` from `<HERMES_UBUNTU_VM_IP>` to `<DOCKER_HOST_IP>` on destination port **`3100`** ([Grafana Loki](loki-and-grafana.md)).

---

## 2. Zero-Dependency CLI (`hermes_skill/query_pfsense_loki.py`)

Written exclusively with Python 3's standard library (`urllib.request`, `ipaddress`, `json`, `argparse`) so it runs on the Ubuntu VM without requiring `pip` packages:

- **`summary --hours 24`**: Executes separate per-tier LogQL queries (`tier_0_dhcp_identity`, `tier_1_outbound_suspicious`, `tier_2_access_and_auth`, `ai_report`, `tier_3_wan_blocked`) so multi-day audits (`--hours 120` / `168`) are never truncated by Tier 3 WAN block volume. Returns grouped Tier 1 flows with interface labels, rule trackers, MAC vendors, and topology flags, plus Tier 3 GeoIP/ASN enrichment and `tier_3_window_covered_utc`.
- **`inspect-ip <IP> --hours 168`**: Retrieves the 7-day activity timeline (including `interface`, `direction`, `rule_tracker`, `tcp_flags`), hit counts, targeted ports, `mac_vendor`, `interfaces_involved`, `rule_trackers_involved`, `source_outside_interface_subnet_hits`, `dst_is_firewall_gateway_hits`, and `geoip` attribution (RFC1918 addresses are classified locally without external calls).
- **`outbound --hours 24`**: Lists raw events alongside `grouped_flows` aggregated by source, destination, port, interface, and rule tracker with DHCP/OUI identity and out-of-subnet / gateway hints.
- **`ai-reports --hours 72`**: Retrieves the latest structured security assessments stored in Loki.
- **`--interface-context` / `--gateway-ips` / `--no-geoip`**: Optional flags (defaulting to `$PFSENSE_INTERFACE_CONTEXT` and `$PFSENSE_GATEWAY_IPS`) for topology attribution and offline air-gapped execution.

---

## Related Pages

- [Grafana Loki & Dashboard Integration](loki-and-grafana.md)
- [pfSense Configuration & End-to-End Testing Runbook](../runbooks/pfsense-and-e2e-testing.md)
