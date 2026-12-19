# PfsenseMon Endpoint Auditing Agent (`pfsensemon-agent`) — Complete Operator Guide

`pfsensemon-agent` is a **single static binary** (pure Go, zero runtime dependencies) that runs silently as a read-only background service on your computers, servers, and QNAP NAS. It collects security telemetry (**authentication/privilege events**, **persistence changes**, and **process-to-socket attribution**) and ships compressed JSON batches to the central **PfsenseMon** server (`Vector` → `Loki` → `Unified AI Analyzer` → `Telegram`).

---

## How Everything Fits Together (Big Picture)

Think of the system in **two halves**:

1. **Central PfsenseMon Server** (1 host running Docker: `loki`, `vector`, `analyzer`):
   - Already receives pfSense firewall syslogs on **UDP `5140`**.
   - Now also listens on **TCP `5142`** (`POST /v1/events`) for authenticated, gzipped JSON batches from endpoint agents.
   - Correlates firewall traffic with the exact executable/PID/user on each host before calling the LLM.
2. **Endpoint Hosts** (your Mac, Linux server/VM, QNAP NAS, Windows PC):
   - You **do not** install Docker or Go on every computer.
   - You **compile the binaries once** on your main machine using [`./build.sh`](build.sh) (which uses local `go` or Docker automatically), copy the right binary + installer to each endpoint, and register it as a system service.
   - *(Exception: on **QNAP with Container Station**, you don't even need `./build.sh` — Docker builds and runs the agent directly via [`install/qnap/docker-compose.qnap.yml`](install/qnap/docker-compose.qnap.yml).)*

---

## Step 0 — Prepare the Central PfsenseMon Server (Do This First)

Before installing any endpoint agent, make sure the central PfsenseMon stack has endpoint ingestion enabled:

1. **Generate and configure `ENDPOINT_INGEST_TOKEN`** in the root `.env` file on your PfsenseMon Docker host:

   ```bash
   # Generate a strong random 32-byte token
   openssl rand -hex 32
   ```

   Add/verify these lines in `.env` (see [`.env.example`](../.env.example)):

   ```env
   VECTOR_ENDPOINT_PORT=5142
   ENDPOINT_INGEST_TOKEN=replace-with-your-generated-hex-token
   ENDPOINT_ALLOW_UNAUTHENTICATED=false
   ENABLE_ENDPOINT_AUDIT=true
   ENDPOINT_AUTH_FAIL_THRESHOLD=3
   ENDPOINT_CORRELATION_WINDOW_SECONDS=90
   ```

   > **Important:** Every endpoint agent's `bearer_token` MUST match `ENDPOINT_INGEST_TOKEN`. Vector fails closed: requests without a valid `Bearer` token are silently dropped before reaching Loki.

2. **Start / rebuild the central stack**:

   ```bash
   docker compose up -d --build
   ```

3. **Firewall / VLAN Rule (if endpoints are on different VLANs)**:
   - Allow **TCP `5142`** from your endpoint VLANs (LAN / Workstations / Servers / NAS) to the **PfsenseMon Docker host IP** (e.g. `192.168.1.10`).
   - Endpoints **never** need access to Loki (`TCP 3100`) or the AI Analyzer.

---

## Step 1 — Compile the Agent Binaries (One Command)

Run [`build.sh`](build.sh) from your workstation. It **does not require Go to be installed locally** — if `go` is missing, it automatically runs `golang:1.22-alpine` inside Docker:

```bash
# Build binaries for ALL 5 platforms into agent/dist/
./agent/build.sh

# Or build only a single platform (e.g. Apple Silicon Mac or Windows)
./agent/build.sh --target darwin/arm64
./agent/build.sh --target windows/amd64
```

Output in `agent/dist/`:

| Binary | Target Host |
|---|---|
| `pfsensemon-agent-darwin-arm64` | Apple Silicon Mac (M1/M2/M3/M4) |
| `pfsensemon-agent-darwin-amd64` | Intel Mac |
| `pfsensemon-agent-linux-amd64` | Linux x86_64 (Ubuntu, Debian, Proxmox, RHEL) & x86_64 QNAP |
| `pfsensemon-agent-linux-arm64` | Linux ARM64 (Raspberry Pi 4/5, ARM servers) & ARM64 QNAP |
| `pfsensemon-agent-windows-amd64.exe` | Windows 10 / 11 / Server (64-bit) |

> **What do the installers do?**
> The installer scripts under `agent/install/` **do not compile** the Go code — they take the already-compiled binary (`--binary ...`), copy it into the OS system directory, create a permission-hardened `agent.yaml` with your Vector URL and token, and register/start the OS background service.

---

## Step 2 — Install & Run on Each Platform

Choose the section matching your target machine. Replace `192.168.1.10` with your PfsenseMon Docker host IP and `<YOUR_TOKEN>` with `ENDPOINT_INGEST_TOKEN`.

### A. macOS (`LaunchDaemon`)

1. **Test discovery first (optional, no root needed)**:
   ```bash
   ./agent/dist/pfsensemon-agent-darwin-arm64 discover
   ```
2. **Install and start as a system LaunchDaemon** (runs as `root` in strictly read-only mode so it can stream Unified Logs for `sshd`/`sudo`/`authd` and inspect all sockets):
   ```bash
   sudo ./agent/install/macos/install.sh \
     --binary ./agent/dist/pfsensemon-agent-darwin-arm64 \
     --vector-url http://192.168.1.10:5142/v1/events \
     --token "<YOUR_TOKEN>" \
     --profile balanced
   ```
3. **Check status & logs**:
   ```bash
   sudo launchctl print system/com.pfsensemon.agent | head -n 25
   tail -f /var/log/pfsensemon-agent.err.log
   ```
4. **Uninstall**:
   ```bash
   sudo ./agent/install/macos/install.sh --uninstall
   ```

---

### B. Linux (Ubuntu / Debian / RHEL / Raspberry Pi — `systemd`)

1. **Copy** `pfsensemon-agent-linux-amd64` (or `arm64`) and the `agent/install/linux/` folder to the target Linux machine (e.g. via `scp`).
2. **Test discovery (optional)**:
   ```bash
   chmod +x pfsensemon-agent-linux-amd64
   ./pfsensemon-agent-linux-amd64 discover
   ```
3. **Install and start the hardened `systemd` unit** (`ProtectSystem=strict`, `NoNewPrivileges=true`):
   ```bash
   sudo ./install.sh \
     --binary ./pfsensemon-agent-linux-amd64 \
     --vector-url http://192.168.1.10:5142/v1/events \
     --token "<YOUR_TOKEN>" \
     --profile balanced
   ```
4. **Check status & logs**:
   ```bash
   sudo systemctl status pfsensemon-agent
   sudo journalctl -u pfsensemon-agent -f
   ```
5. **Uninstall**:
   ```bash
   sudo ./install.sh --uninstall
   ```

---

### C. QNAP NAS (QTS / QuTS hero)

You have **two installation options** on QNAP:

#### Option 1 (Recommended): Container Station (`docker-compose.qnap.yml`)
No Go compilation needed on your workstation — QNAP builds and runs the container directly:

1. Copy the `agent/` directory onto your QNAP (e.g. `/share/Container/pfsensemon-agent/`).
2. Create `agent/install/qnap/agent.yaml` from [`agent.example.yaml`](agent.example.yaml) (`chmod 600`), setting `vector_url`, `bearer_token`, and `state_dir: "/var/lib/pfsensemon-agent"`.
3. In **Container Station → Applications → Create** (or via SSH `docker compose`):
   ```bash
   cd /share/Container/pfsensemon-agent/install/qnap
   docker compose -f docker-compose.qnap.yml up -d --build
   ```
   It mounts `/etc/logs` and `/etc/config` **read-only** and uses `network_mode: host` + `pid: host` so `/proc` socket-to-process attribution sees native QTS services.

#### Option 2: Native Static Binary (Zero Docker overhead on QNAP)
1. Copy `pfsensemon-agent-linux-amd64` (or `arm64` for ARM QNAP models) and `agent/install/qnap/install-native.sh` to the QNAP via SSH/SCP.
2. Run:
   ```bash
   chmod +x install-native.sh pfsensemon-agent-linux-amd64
   ./install-native.sh \
     --binary ./pfsensemon-agent-linux-amd64 \
     --vector-url http://192.168.1.10:5142/v1/events \
     --token "<YOUR_TOKEN>"
   ```
3. The script persists binary + `agent.yaml` + state under `/share/CACHEDEV1_DATA/.pfsensemon-agent` (survives QTS firmware updates) and performs an atomic binary replacement when upgrading an existing install.
4. **Automatic Entware Boot Integration**: If Entware (`/opt/etc/init.d/rc.unslung`) is installed, the installer automatically creates `/opt/etc/init.d/S99pfsensemon-agent` for boot auto-start and clean `SIGTERM` shutdown (no `autorun.sh` flash mount or QTS Security Center warning required):
   ```bash
   /opt/etc/init.d/S99pfsensemon-agent status
   /opt/etc/init.d/S99pfsensemon-agent restart
   /opt/etc/init.d/S99pfsensemon-agent stop
   ```
   If Entware is not installed, it starts the agent detached without relying on `nohup`, verifies startup liveness, and prints the fallback `autorun.sh` line.
5. **Uninstall** (stops the agent and removes the binary and Entware init script while preserving `agent.yaml` and `state/`):
   ```bash
   ./install-native.sh --uninstall
   ```

---

### D. Windows (Windows 10 / 11 / Server)

1. **Copy** `pfsensemon-agent-windows-amd64.exe` and `agent\install\windows\install.ps1` to the Windows PC.
2. **Test discovery first (optional)**:
   ```powershell
   .\pfsensemon-agent-windows-amd64.exe discover
   ```
3. **Install and start as a persistent `NT AUTHORITY\SYSTEM` Scheduled Task** (open **PowerShell as Administrator**):
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\install.ps1 `
     -BinaryPath .\pfsensemon-agent-windows-amd64.exe `
     -VectorUrl "http://192.168.1.10:5142/v1/events" `
     -Token "<YOUR_TOKEN>" `
     -PrivacyProfile balanced
   ```
   > **Why a `SYSTEM` Scheduled Task?** Keeping `pfsensemon-agent` 100% pure-Go stdlib (`CGO_ENABLED=0`) avoids external Windows SCM libraries while still running silently at boot (`AtStartup`), with unlimited runtime, automatic restart on failure, full access to the `Security` Event Log, and a locked ACL (`SYSTEM` + `Administrators` only) on `C:\ProgramData\PfsenseMonAgent\agent.yaml`.
4. **Check status & verify**:
   ```powershell
   Get-ScheduledTask -TaskName PfsenseMonAgent | Get-ScheduledTaskInfo
   ```
5. **Uninstall** (as Administrator):
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall
   ```

---

## Step 3 — Verify Everything End-to-End

1. **Verify one-shot dry run on the endpoint** (collects locally without sending):
   ```bash
   pfsensemon-agent run --config /etc/pfsensemon-agent/agent.yaml --once --dry-run
   ```
2. **Verify events are arriving in Loki** (run on your PfsenseMon Docker host):
   ```bash
   curl -s "http://127.0.0.1:3100/loki/api/v1/label/host/values"
   ```
   You should see every installed hostname (`macbook-dev`, `qnap-nas`, `win-workstation`, etc.) in the JSON response.
3. **Import the dedicated Grafana Endpoint Dashboard** (optional):
   - In Grafana, open **Dashboards → New → Import** and upload [`config/grafana/dashboard-endpoints.json`](../config/grafana/dashboard-endpoints.json), selecting your Loki Data Source (`$DS_LOKI`). It provides live `$host_os` and `$host` filters, top outbound processes, auth/persistence streams, and unified AI reports.
4. **Verify AI Analyzer correlation & Zero-Token silence**:
   ```bash
   docker exec pfsensemon-analyzer python -m src.main --once --dry-run --lookback-minutes 15
   ```
   - Healthy endpoints log `Fetched N normalized endpoint audit events from Loki` followed by `Zero-Token Filter ... Skipping LLM call ... 0 tokens spent`.
   - To test an actual correlated attack scenario safely with RFC 5737 synthetic data, run:
     ```bash
     python3 scripts/simulate_cross_layer_incident.py --token "<YOUR_TOKEN>"
     ```

---

## Step 4 — Daily Operations, Privacy Profiles & Silencing Noise

### Privacy Profiles (`balanced` vs `minimal`)
Set `privacy_profile` in `agent.yaml` (then restart the service):

| Setting | `balanced` (Default — servers, NAS, main workstations) | `minimal` (Maximum privacy — personal laptops) |
|---|---|---|
| Auth & PrivEsc (`ssh`, `sudo`, Win `4625`/`4104`) | Collected (secrets redacted) | Collected (secrets & `cmdline` stripped) |
| Persistence delta baseline | Collected (`added`/`modified`/`removed`) | Collected (`added`/`modified`/`removed`) |
| Process `cmdline` | Included with automatic secret redaction | **Completely stripped (`""`)** |
| Outbound sockets | All connections (incl. `80`/`443` for `pfBlockerNG` correlation), deduplicated 60s | Only non-standard outbound ports + `LISTEN` |

### Silencing Recurring Benign Alerts (`config/known_endpoint_rules.json`)
When an endpoint alert is legitimate (for example, a nightly backup cron or authorized admin tool), Telegram messages include a ready-to-paste `💡 Known Endpoint Suppression` JSON block. Copy it into `config/known_endpoint_rules.json` (see [`config/known_endpoint_rules.example.json`](../config/known_endpoint_rules.example.json)) on your PfsenseMon server — it hot-reloads automatically at 0 LLM tokens.

### Custom Log / Persistence Overrides (`agent.yaml`)
```yaml
overrides:
  extra_auth_logs:
    - /var/log/my-custom-service.log
  extra_persistence_paths:
    - /etc/custom-scripts
  disable_collectors: []   # optional: heartbeat, persistence, sockets, auth
```

---

## Troubleshooting

- **`pfsensemon-agent` says `Flushed N event(s) cleanly` but host doesn't appear in Loki**:
  - Check that `bearer_token` in `agent.yaml` matches `ENDPOINT_INGEST_TOKEN` in `.env` on the PfsenseMon server (remember Vector returns HTTP 200 on the socket and drops unauthorized payloads silently inside VRL).
  - Wait 2–5 seconds for Vector's Loki sink batch flush.
- **`Vector flush deferred (queued=...)`**:
  - The endpoint cannot reach `<vector_ip>:5142` (check pfSense inter-VLAN firewall rules or whether `pfsensemon-vector` is running). Events remain safely buffered on disk (`buffer_max_mb: 50`) and drain automatically once connectivity returns.
- **`Discovery warning: Running without root/admin privileges`**:
  - You ran `discover` or `run` as a normal user instead of installing the system service (`sudo` / `SYSTEM`). System auth logs and root-owned sockets are skipped in degraded mode; install via `agent/install/` for full visibility.
