---
type: Runbook
title: AVM FRITZ!Box Configuration, Isolated Setup & E2E Testing Runbook
description: Step-by-step operational guide for enabling TR-064 on FRITZ!OS, running setup.sh --router fritzbox (--isolated), probing live routers, synthetic E2E testing, and troubleshooting.
resource: setup.sh
tags:
  - runbook
  - fritzbox
  - tr064
  - setup-wizard
  - testing
  - docker
timestamp: 2026-12-10T20:50:00Z
---

# AVM FRITZ!Box Configuration, Isolated Setup & E2E Testing Runbook

This runbook covers the complete setup of **AVM FRITZ!Box Standalone Mode** (`ROUTER_SOURCE=fritzbox`), both for fresh home deployments and for **isolated homelab testing** alongside a running `PfsenseMon` instance.

---

## 1. FRITZ!OS WebGUI Preparation (Required)

Unlike pfSense, stock FRITZ!OS does not export remote syslog. Instead, `fritzbox-collector` polls the official **TR-064** SOAP API over TLS (`TCP 49443`). Configure the following in your FRITZ!Box WebGUI (`http://192.168.178.1`):

1. **Enable TR-064 Application Access**:
   - **English**: *Home Network → Network → Network Settings* → check **Allow access for applications** (and **Allow status information over UPnP**).
   - **Italian**: *Rete locale → Rete → Impostazioni di rete* → spunta **Consenti l'accesso alle applicazioni** (e **Trasmetti informazioni sullo stato tramite UPnP**).
   - **German**: *Heimnetz → Netzwerk → Netzwerkeinstellungen* → aktiviere **Zugriff für Anwendungen zulassen** (und **Statusinformationen über UPnP übertragen**).

2. **Create a Dedicated Read-Only Monitoring User**:
   - **English**: *System → FRITZ!Box Users → Add User*
   - **Italian**: *Sistema → Utenti FRITZ!Box → Aggiungi utente*
   - **German**: *System → FRITZ!Box-Benutzer → Benutzer hinzufügen*
   - Set a username (e.g., `fritzboxmon`) and a strong password.
   - Under permissions, enable **FRITZ!Box Settings** (required by FRITZ!OS to read `DeviceInfo`, `Hosts:1`, `WAN*Connection`, and `GetDeviceLog` over TR-064).
   - Keep **Access from the Internet** disabled so the user is strictly reachable from your local network.

3. **Note for DMZ / Upstream FRITZ!Box Behind pfSense**:
   - If your FRITZ!Box sits upstream of a pfSense firewall (e.g., FRITZ!Box LAN `192.168.178.1` with pfSense WAN in DMZ/Exposed Host mode), ensure your Docker host can reach `192.168.178.1:49443/TCP`.
   - On pfSense, confirm that **Block private networks** is not dropping outbound connections from your Docker host LAN to the upstream `192.168.178.0/24` subnet (outbound NAT from LAN to WAN already handles this by default).
   - If an Exposed Host (DMZ) rule already exists on the FRITZ!Box, `fritzbox-collector` snapshots it silently during its first-run baseline at `0` LLM tokens.

---

## 2. Guided Setup with `./setup.sh`

### Option A — Fresh Standalone FRITZ!Box Deployment (No pfSense)
```bash
./setup.sh --router fritzbox
```
The wizard guides you through:
- FRITZ!Box IP (`192.168.178.1`), TR-064 TLS port (`49443`), username, password, and router label.
- Automatic `FRITZBOX_INGEST_TOKEN` generation (`0600` `.env`).
- LLM backend selection + live `/v1/models` discovery and Telegram `chat_id` auto-discovery.
- Deployment via `docker compose --profile fritzbox up -d --build` and synthetic smoke testing.

### Option B — Isolated Homelab Testing (Alongside Existing `PfsenseMon`)
Use `--isolated` so the wizard writes `.env.fritzbox`, defaults ports to **Loki `3101`**, **Vector FRITZ!Box `5143`**, and **Endpoint `5144`**, and deploys [`docker-compose.fritzbox.yml`](../../docker-compose.fritzbox.yml) under Compose project `fritzboxmon` without touching any `pfsensemon-*` container:
```bash
./setup.sh --router fritzbox --isolated
```
If you want to generate `.env.fritzbox` first and inspect it before starting containers:
```bash
PFSENSEMON_ENV_ONLY=1 ./setup.sh --router fritzbox --isolated
```

---

## 3. Read-Only Live TR-064 Probe (`--probe`)

Before starting the polling daemon, verify TR-064 connectivity and inspect discovered capabilities safely (no state is written and no password is printed):

```bash
# Isolated stack:
docker compose -p fritzboxmon -f docker-compose.fritzbox.yml --env-file .env.fritzbox \
  run --rm fritzbox-collector --probe

# Standard profile stack:
docker compose --profile fritzbox run --rm fritzbox-collector --probe
```

Expected JSON summary fields: `router_model`, `firmware_version`, `wan_status`, `has_public_ip`, `max_upstream_mbps`, `hosts_discovered`, `port_mappings_discovered`, `remote_access_enabled`, and `device_log_lines`.

Then start the isolated stack:
```bash
docker compose -p fritzboxmon -f docker-compose.fritzbox.yml --env-file .env.fritzbox up -d --build
```

---

## 4. Synthetic E2E Verification (Offline Smoke Test)

Use [`scripts/simulate_fritzbox_events.py`](../../scripts/simulate_fritzbox_events.py) to inject baseline + attack scenarios (failed WebGUI login from `203.0.113.77`, new unknown ESP device on `192.168.178.144`, UPnP port `4444/tcp`, and sustained upload spike) into Vector `/v1/fritzbox`:

```bash
# Isolated stack smoke test:
./setup.sh --test-only --isolated

# Or manually inside the isolated stack:
FRITZ_TOKEN="$(grep '^FRITZBOX_INGEST_TOKEN=' .env.fritzbox | cut -d= -f2-)"
docker compose -p fritzboxmon -f docker-compose.fritzbox.yml exec -T analyzer \
  python /app/scripts/simulate_fritzbox_events.py --url http://vector:5143/v1/fritzbox --token "$FRITZ_TOKEN" --scenario all

sleep 4

docker compose -p fritzboxmon -f docker-compose.fritzbox.yml exec -T analyzer \
  python -m src.main --router-source fritzbox --once --reset-dedup
```

---

## 5. Grafana, Hermes CLI & Known Suppression Rules

1. **Grafana**: Add a Loki data source pointing to `http://<DOCKER_HOST_IP>:3101` (isolated) or `:3100` (standard) and import [`config/grafana/dashboard-fritzbox.json`](../../config/grafana/dashboard-fritzbox.json).
2. **Hermes Agent CLI** ([`hermes_skill/query_pfsense_loki.py`](../../hermes_skill/query_pfsense_loki.py)):
   ```bash
   python3 query_pfsense_loki.py --loki-url http://<DOCKER_HOST_IP>:3101 fritzbox-summary --hours 24
   python3 query_pfsense_loki.py --loki-url http://<DOCKER_HOST_IP>:3101 fritzbox-devices --hours 168
   python3 query_pfsense_loki.py --loki-url http://<DOCKER_HOST_IP>:3101 fritzbox-exposure --hours 168
   ```
3. **Zero-Token Suppression (`config/known_fritzbox_rules.json`)**:
   - Copy snippets suggested at the bottom of Telegram `[FritzBoxMon]` alerts into `config/known_fritzbox_rules.json` (see [`config/known_fritzbox_rules.example.json`](../../config/known_fritzbox_rules.example.json)).
   - Supports `mac`, `hostname`, `dst_ip`, `port`, `proto`, `mapping_description`, `raw_log_pattern`, and UTC `time_window_utc` (e.g., `"02:00-04:00"` for nightly ISP *Zwangstrennung*).

---

## 6. Troubleshooting TR-064

| Symptom | Likely Cause | Fix |
| :--- | :--- | :--- |
| `401 Unauthorized` on `--probe` | User lacks *FRITZ!Box Settings* permission or TR-064 is disabled | Enable *Allow access for applications* and grant *FRITZ!Box Settings* to the monitoring user. |
| TLS handshake / connection refused on `49443` | Old firmware or custom HTTPS port | Try `FRITZBOX_USE_TLS=false` and `FRITZBOX_PORT=49000` on trusted LAN, or check firewall routing to `192.168.178.1`. |
| `hosts_discovered: 0` | `X_AVM-DE_GetHostListPath` blocked or slow | Collector automatically falls back to `GetGenericHostEntry`; verify `FRITZBOX_HTTP_TIMEOUT_SECONDS=15` (or higher on busy routers). |
| Frequent `wan_link_down` alerts at night | Scheduled ISP PPPoE reconnect (*Zwangstrennung*) | Keep `MONITORING_MODE=auto` (migrates to `steady` after 48h) or add a `time_window_utc` rule in `config/known_fritzbox_rules.json`. |

---

## Related Pages

- [AVM FRITZ!Box Standalone Monitoring (TR-064)](../components/fritzbox-monitoring.md)
- [Quick-Start Wizard, pfSense Configuration & E2E Testing Runbook](pfsense-and-e2e-testing.md)
- [Vector Syslog & VRL Pipeline](../components/vector-pipeline.md)
