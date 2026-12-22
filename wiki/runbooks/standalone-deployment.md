---
type: Runbook
title: Standalone Docker Compose & Portainer Deployment Runbook
description: Self-contained single-file deployment via public GHCR multi-arch images, Portainer stacks, upgrades/rollbacks, .xsb migration from legacy pfsensemon_* volumes, and opt-in external Loki access.
resource: docker-compose.yml
tags:
  - deployment
  - docker-compose
  - portainer
  - ghcr
  - migration
  - backup
timestamp: 2026-12-22T09:45:00Z
---

# Standalone Docker Compose & Portainer Deployment Runbook

This runbook covers deploying, upgrading, rolling back, and migrating **XSenseMon** using the self-contained [`docker-compose.yml`](../../docker-compose.yml) published to GitHub Releases and the repository root.

---

## 1. Overview & Image Distribution

The standalone stack requires **zero `.env` file** and **zero host bind-mounts**. All persistent state and runtime configuration live in five Docker-managed volumes prefixed with the top-level Compose project name (`name: xsensemon`):

- `xsensemon_loki_data` — Loki TSDB logs and index (30-day retention).
- `xsensemon_vector_data` — Vector disk buffer and checkpoint state.
- `xsensemon_app_data` — Encrypted SQLite database (`xsensemon.db`) and `.secret.key` (mounted exclusively by `web`).
- `xsensemon_runtime_config` — Generated `vector.yaml` watched live by Vector (`--watch-config`).
- `xsensemon_internal_auth` — Auto-generated Bearer token authenticating `analyzer` and `fritzbox-collector` against `http://web:8081` (RW on `web`, RO on workers).

Multi-arch images (`linux/amd64` + `linux/arm64`) are published to **GitHub Container Registry (GHCR)** on every `vX.Y.Z` tag release (with SBOM, provenance attestations, and a blocking Trivy `CRITICAL` scan):

| Service | Image |
| :--- | :--- |
| `web` | `ghcr.io/alexraio/xsensemon-web:${XSENSEMON_VERSION:-latest}` |
| `analyzer` | `ghcr.io/alexraio/xsensemon-analyzer:${XSENSEMON_VERSION:-latest}` |
| `fritzbox-collector` | `ghcr.io/alexraio/xsensemon-fritzbox-collector:${XSENSEMON_VERSION:-latest}` |
| `loki` | `ghcr.io/alexraio/xsensemon-loki:${XSENSEMON_VERSION:-latest}` *(wraps `grafana/loki:3.6.24` with baked `loki-config.yaml`)* |
| `vector` | `timberio/vector:0.39.0-alpine` *(Docker Hub)* |

> **Tag Policy**: Release `vX.Y.Z` publishes `X.Y.Z`, `X.Y`, and `latest` (no bare major tag `0`). The repository `docker-compose.yml` defaults to `${XSENSEMON_VERSION:-latest}`; each GitHub Release attaches a version-pinned `docker-compose.yml` defaulting to `${XSENSEMON_VERSION:-X.Y.Z}`.

---

## 2. Quick Install (`curl` + `docker compose up -d`)

### Prerequisites

- **Docker** and **Docker Compose v2** on Linux (`amd64` or `arm64`), Raspberry Pi OS 64-bit, NAS, or macOS (testing).
- Firewall/router reachability on **UDP `5140`** (pfSense/OPNsense syslog) or HTTPS `49443` / HTTP `49000` to an AVM FRITZ!Box.

### Download and Start

For the latest release from `main`:

```bash
mkdir -p xsensemon && cd xsensemon
curl -fsSLO https://raw.githubusercontent.com/alexraio/XSenseMonAI/main/docker-compose.yml
docker compose up -d
```

For a **version-pinned** installation, download `docker-compose.yml` and `SHA256SUMS` from the corresponding GitHub Release (`https://github.com/alexraio/XSenseMonAI/releases/tag/vX.Y.Z`), verify the checksum, and start the stack:

```bash
sha256sum --ignore-missing -c SHA256SUMS
docker compose up -d
```

Wait until the Web UI health endpoint responds:

```bash
curl -fsS http://localhost:8080/api/health
```

Open **`http://<DOCKER_HOST_IP>:8080`** (e.g., `http://192.168.1.20:8080`) or **`https://<DOCKER_HOST_IP>:8443`** to complete the **Bootstrap & Guided Setup Wizard**.

> **Local Development**: To build from source with live bind-mounts and `.env`, use the dev override from a cloned repository:
> `docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d --build` (or `./setup.sh --dev`).

---

## 3. Portainer Deployment

The standalone `docker-compose.yml` avoids `configs: content:` and `env_file: path/required` syntax for broad **Portainer** compatibility:

1. In Portainer, open **Stacks → Add stack**.
2. Name the stack (e.g., `xsensemon`) — top-level `name: xsensemon` keeps volume names consistent across installs.
3. Choose **Web editor** and paste the full contents of `docker-compose.yml` (either the version-pinned GitHub Release asset or `main`).
4. *(Optional)* Add environment variables under **Environment variables** using the table below.
5. Click **Deploy the stack**.

### Optional Environment Variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `XSENSEMON_VERSION` | `latest` *(or `X.Y.Z` in release asset)* | Pin all 4 custom GHCR images to a specific tag (`0.1.0`, `0.1`, `latest`). |
| `WEB_HTTP_PORT` | `8080` | Host port mapped to Web UI HTTP (`8080`). |
| `WEB_HTTPS_PORT` | `8443` | Host port mapped to Web UI HTTPS (`8443`). |
| `VECTOR_SYSLOG_PORT` | `5140` | Host UDP port mapped to Vector syslog ingest (`5140/udp`). |
| `VECTOR_ENDPOINT_PORT` | `5142` | Host TCP port mapped to Endpoint Agent ingest (`5142/tcp`). |
| `VECTOR_FRITZBOX_PORT` | `5143` | Host TCP port mapped to FRITZ!Box ingest (`5143/tcp`). |
| `LOKI_BIND` | `127.0.0.1` | Host interface binding for Loki port `3100` (see Section 6). |
| `LOKI_HTTP_PORT` | `3100` | Host port mapped to Loki HTTP API (`3100`). |

---

## 4. Upgrade & Rollback

### Upgrade to Latest (or New Pinned Version)

1. *(Recommended)* Export an encrypted `.xsb` backup from **Settings → System** before upgrading.
2. Pull updated images and recreate changed containers:

   ```bash
   docker compose pull && docker compose up -d
   ```

   If using a pinned version, update `XSENSEMON_VERSION` (in your shell/env or `.env`) or replace `docker-compose.yml` with the newer release asset before running the command above.

### Rollback

Pin `XSENSEMON_VERSION` to the previous known-good tag and recreate:

```bash
XSENSEMON_VERSION=0.1.0 docker compose pull
XSENSEMON_VERSION=0.1.0 docker compose up -d
```

---

## 5. Migrating from Legacy `pfsensemon_*` Volumes (`.xsb` Export → Restore)

Earlier repository-based deployments used the default project name `pfsensemon` (`pfsensemon_*` volumes). The standalone stack sets `name: xsensemon` (`xsensemon_*` volumes) and migrates strictly via encrypted **`.xsb`** backup:

1. **Export backup on the legacy stack**: Open **Settings → System** in the running legacy Web UI and download a **Full** encrypted `.xsb` backup archive. Store the passphrase safely.
2. **Stop the legacy stack (keep volumes!)**:

   ```bash
   docker compose -p pfsensemon down
   ```

   > **CRITICAL**: Never pass `-v` to `docker compose down` and never delete `pfsensemon_*` volumes until the new stack is verified in production.

3. **Start the new standalone stack**:

   ```bash
   docker compose up -d
   ```

4. **Restore `.xsb` on first boot**: Open **`http://<DOCKER_HOST_IP>:8080`**, choose **Restore from Encrypted Backup (`.xsb`)** on the **Bootstrap** screen, upload your archive, enter the passphrase, and confirm.
5. **Verify operation**: Confirm the Dashboard loads, all 5 containers are healthy, Vector reloads its runtime configuration, and `analyzer` / `fritzbox-collector` heartbeats turn green.

> **What is NOT migrated**: `.xsb` covers the SQLite database (settings, credentials re-encrypted with the new `.secret.key`, users, suppression rules, AI reports, devices, privacy audit log, watchdog history). Historical Loki logs (`pfsensemon_loki_data`) and Vector buffer/state (`pfsensemon_vector_data`) are **not** migrated.
>
> **Retention recommendation**: Keep the legacy `pfsensemon_*` volumes untouched for several days after cutover so you can inspect historical logs or roll back if needed. Remove them explicitly only once steady-state operation is confirmed.

---

## 6. External Grafana Access (`LOKI_BIND`)

By default, Loki binds strictly to the host loopback interface:

```yaml
ports:
  - "${LOKI_BIND:-127.0.0.1}:${LOKI_HTTP_PORT:-3100}:3100"
```

This keeps Loki accessible to host-local health checks (`curl http://127.0.0.1:3100/ready`) and same-host Grafana instances without exposing it to the LAN.

> **WARNING — Unauthenticated Logs**: Loki runs with `auth_enabled: false`. Setting `LOKI_BIND=0.0.0.0` exposes **unauthenticated** firewall, endpoint, and FRITZ!Box logs to every device able to reach TCP port `3100`.
>
> Only set `LOKI_BIND=0.0.0.0` if an external Grafana server requires direct LAN access, and restrict TCP `3100` to the Grafana host IP using host firewall rules (`ufw`/`nftables`), a dedicated management VLAN, or an authenticated TLS reverse proxy.

---

## 7. Maintainer Note: First-Time GHCR Visibility (`v0.1.0`)

On the first release tag push (`v0.1.0`), GitHub creates the four container packages under GHCR as **Private** by default:

- `ghcr.io/alexraio/xsensemon-web`
- `ghcr.io/alexraio/xsensemon-analyzer`
- `ghcr.io/alexraio/xsensemon-fritzbox-collector`
- `ghcr.io/alexraio/xsensemon-loki`

After the initial release workflow completes, open **GitHub → Packages → Package settings** for each package, switch visibility to **Public**, and link each package to the `alexraio/XSenseMonAI` repository so unauthenticated `docker compose pull` works for end users.

---

## Related Pages

- [Knowledge Base Index](../index.md)
- [Grafana Loki & Dashboard Integration](../components/loki-and-grafana.md)
- [XSenseMon Web UI & XSenseBot Assistant](../components/web-ui-and-hot-reload.md)
- [Quick-Start Wizard, pfSense Configuration & E2E Testing Runbook](pfsense-and-e2e-testing.md)
- [AVM FRITZ!Box Configuration & E2E Testing Runbook](fritzbox-setup-and-testing.md)
