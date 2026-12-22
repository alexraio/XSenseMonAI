---
type: Runbook
title: AVM FRITZ!Box Configuration & E2E Testing Runbook
description: Step-by-step operational guide for enabling TR-064 on FRITZ!OS, configuring router_source=fritzbox via the Web UI Setup Wizard, probing live routers, synthetic E2E testing, and troubleshooting.
resource: setup.sh
tags:
  - runbook
  - fritzbox
  - tr064
  - setup-wizard
  - testing
  - docker
timestamp: 2026-12-22T09:30:00Z
---

# AVM FRITZ!Box Configuration & E2E Testing Runbook

This runbook covers the setup of **AVM FRITZ!Box Standalone Mode** (`router_source=fritzbox`) on the unified XSenseMon stack (`docker-compose.yml`). The legacy isolated Compose stack (`docker-compose.fritzbox.yml` / `.env.fritzbox.example` / `--isolated`) has been retired.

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

## 2. Guided Setup via the Web UI Setup Wizard

Start the unified stack with the thin launcher (or `docker compose up -d` directly):

```bash
# Standalone (prebuilt GHCR images):
./setup.sh

# Local development override (builds locally and mounts ./scripts):
./setup.sh --dev
```

Then open **`http://<DOCKER_HOST_IP>:8080`** (or **`https://<DOCKER_HOST_IP>:8443`**) and complete the Setup Wizard:
- **Step 2 (Router & Network)**: Select **FRITZ!Box (TR-064)**, enter the FRITZ!Box IP (`192.168.178.1`), TR-064 TLS port (`49443`), username, password, and router label, and click **Test / Probe**.
- **Steps 3–4 (AI Engine & Notifications)**: Auto-detect local or cloud LLM models and optionally configure Telegram / SMTP Email.
- **Step 5 (Review, Apply & Smoke Test)**: Apply settings with zero-restart hot-reload (generates `FRITZBOX_INGEST_TOKEN`, updates Vector via `--watch-config`, and wakes `fritzbox-collector`).

---

## 3. Read-Only Live TR-064 Probe (`--probe`)

To verify TR-064 connectivity from the CLI without modifying state or printing credentials (using the dev override or running stack):

```bash
docker compose -f docker-compose.yml -f docker-compose.dev.yml \
  run --rm fritzbox-collector --probe
```

Expected JSON summary fields: `router_model`, `firmware_version`, `wan_status`, `has_public_ip`, `max_upstream_mbps`, `hosts_discovered`, `port_mappings_discovered`, `remote_access_enabled`, and `device_log_lines`.

---

## 4. Synthetic E2E Verification (Offline Smoke Test)

In development mode (`docker-compose.dev.yml` mounts `./scripts:/app/scripts:ro` into `analyzer`), use [`scripts/simulate_fritzbox_events.py`](../../scripts/simulate_fritzbox_events.py) to inject baseline + attack scenarios (failed WebGUI login from `203.0.113.77`, new unknown ESP device on `192.168.178.144`, UPnP port `4444/tcp`, and sustained upload spike) into Vector `/v1/fritzbox`:

```bash
docker compose -f docker-compose.yml -f docker-compose.dev.yml exec -T analyzer \
  python /app/scripts/simulate_fritzbox_events.py --url http://vector:5143/v1/fritzbox --token "$FRITZ_TOKEN" --scenario all

sleep 4

docker compose -f docker-compose.yml -f docker-compose.dev.yml exec -T analyzer \
  python -m src.main --router-source fritzbox --once --reset-dedup
```

---

## 5. Grafana, XSenseBot & Known Suppression Rules

1. **Grafana**: Add a Loki data source pointing to `http://127.0.0.1:3100` (or enable `LOKI_BIND=0.0.0.0` only on a trusted LAN) and import [`config/grafana/dashboard-fritzbox.json`](../../config/grafana/dashboard-fritzbox.json).
2. **XSenseBot Web UI Assistant**: Open the floating XSenseBot widget in the Web UI (with `router_source=fritzbox`) to query FRITZ!Box summaries, devices, and exposure events interactively.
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
