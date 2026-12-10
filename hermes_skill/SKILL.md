---
name: pfsense-security-monitor
description: "Query and investigate pfSense firewall logs, suspicious outbound LAN traffic, WAN port scans, and AI security reports stored in Grafana Loki."
---

# pfSense Security Monitor Skill (PfsenseMon)

Use this skill whenever the user asks to:
- Check the security status of the pfSense firewall or WAN interface
- Investigate a specific IP address (`src_ip` or `dst_ip`) reported in a Telegram security alert
- Check whether any internal LAN/VLAN device made suspicious outbound connections (`Tier 1`)
- Inspect authentication logs (`sshd`, WebGUI, VPN) or allowed WAN connections (`Tier 2`)
- Review top blocked WAN scanners/attackers (`Tier 3`) or recent Claude AI Security Reports

## Prerequisites on the Hermes Ubuntu VM

1. Copy `query_pfsense_loki.py` to `/usr/local/bin/query_pfsense_loki.py` (or `~/.hermes/skills/pfsense-security-monitor/query_pfsense_loki.py`) and make it executable (`chmod +x`).
2. Set `LOKI_URL` (and optionally `PFSENSE_INTERFACE_CONTEXT` / `PFSENSE_GATEWAY_IPS`) in `~/.hermes/.env`:
   ```bash
   LOKI_URL=http://<DOCKER_HOST_IP>:3100
   # Optional topology context for human-readable interface labels and out-of-subnet detection:
   # PFSENSE_INTERFACE_CONTEXT=igb0:WAN:192.168.1.0/24,igb1:LAN:192.168.10.0/24,igb1.30:IoT:172.16.0.0/24
   # PFSENSE_GATEWAY_IPS=192.168.10.1,172.16.0.1
   # Optional: set true on Kea DHCP networks to resolve internal hostnames via bounded PTR lookups:
   # PFSENSE_ENABLE_PTR=true
   ```
   *(The script automatically loads `~/.hermes/.env` as a fallback when variables are not already exported in the terminal environment; OS environment variables and CLI flags still take precedence.)*
3. Ensure pfSense has a firewall rule on the Hermes VLAN interface allowing **TCP port 3100** from the Hermes Ubuntu VM IP to `<DOCKER_HOST_IP>`.

## Available Commands

Run the script via terminal tool and parse its JSON output. Both `summary` and `inspect-ip` automatically enrich public IPs with **GeoIP country, city, ISP, and ASN** metadata via batch lookup (`--no-geoip` works either before or after the subcommand), and enrich internal IPs with **interface labels, pfSense rule trackers, offline MAC OUI vendor tags, and out-of-subnet / gateway flags** (configurable via `$PFSENSE_INTERFACE_CONTEXT` / `--interface-context` and `$PFSENSE_GATEWAY_IPS` / `--gateway-ips`). Pass `--resolve-ptr` (or set `PFSENSE_ENABLE_PTR=true`) for bounded-timeout Reverse DNS hostname lookups when pfSense uses `kea-dhcp4` (which logs MAC+IP without hostnames in `DHCP4_LEASE_ALLOC`).

### 1. Overall Security Summary (Per-Tier Multi-Day Safe + Tier 3 Pagination + GeoIP/ASN)
Uses separate per-tier LogQL queries and backward pagination on Tier 3 (up to `--tier3-max-pages`, default `10` × 4,000 records) so multi-day lookups cover the requested window without hitting Loki's 5,000-entry single-query limit. Inspect `tier_3_window_covered_utc.hours_actually_covered` and `truncated_at_limit` to verify coverage:
```bash
python3 ~/.hermes/skills/pfsense-security-monitor/query_pfsense_loki.py summary --hours 24
```

### 2. Deep-Dive Investigation on a Specific IP Address (with GeoIP/ASN & Interface/Rule Timeline)
When the user asks *"What did IP 185.220.101.42 do?"* or *"Check internal host 192.168.1.50"*:
```bash
python3 ~/.hermes/skills/pfsense-security-monitor/query_pfsense_loki.py inspect-ip 185.220.101.42 --hours 168
```
*(Note: The output JSON includes `mac_vendor`, `interfaces_involved`, `interface_labels_involved`, `rule_trackers_involved`, `source_outside_interface_subnet_hits`, `dst_is_firewall_gateway_hits`, per-event `interface`/`direction`/`rule_tracker`/`tcp_flags` in `recent_timeline`, and a `geoip` object with `country`, `country_code`, `city`, `isp`, and `asn`.)*

### 3. Inspect Suspicious Outbound / Internal Lateral Traffic (Tier 1 Grouped + Raw)
Returns `grouped_flows` (aggregated by source, destination, port, interface, rule tracker, and sub-type with identity/vendor/topology flags) alongside recent raw events:
```bash
python3 ~/.hermes/skills/pfsense-security-monitor/query_pfsense_loki.py outbound --hours 24
```

### 4. View Recent AI Security Assessments
```bash
python3 ~/.hermes/skills/pfsense-security-monitor/query_pfsense_loki.py ai-reports --hours 72
# For AVM FRITZ!Box Standalone deployments (or all sources):
python3 ~/.hermes/skills/pfsense-security-monitor/query_pfsense_loki.py ai-reports --source fritzbox --hours 72
```

### 5. AVM FRITZ!Box Standalone Queries (`ROUTER_SOURCE=fritzbox`)
When monitoring an AVM FRITZ!Box router via TR-064 (`{app="fritzbox"}`):
```bash
# Overall FRITZ!Box security & WAN throughput summary
python3 ~/.hermes/skills/pfsense-security-monitor/query_pfsense_loki.py fritzbox-summary --hours 24

# Observed LAN, Wi-Fi, and Guest devices with MAC OUI vendor tags
python3 ~/.hermes/skills/pfsense-security-monitor/query_pfsense_loki.py fritzbox-devices --hours 168

# Port forwarding, UPnP openings, DMZ/Exposed Host, remote access, and firmware changes
python3 ~/.hermes/skills/pfsense-security-monitor/query_pfsense_loki.py fritzbox-exposure --hours 168
```
