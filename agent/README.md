# XSenseMon Endpoint Agent (`xsensemon-agent`)

`xsensemon-agent` is a static, pure-Go (`CGO_ENABLED=0`) read-only background service for macOS, Linux, Windows, and QNAP NAS. It collects authentication/privilege events, persistence changes, and process-to-socket attribution, shipping gzipped JSON batches to XSenseMon Vector (`POST /v1/events`, TCP `5142`). For architecture and cross-layer correlation details, see [`wiki/components/endpoint-agent.md`](../wiki/components/endpoint-agent.md).

## Prerequisites (Server Side)

- Central XSenseMon stack is running and reachable on TCP `5142` (`VECTOR_ENDPOINT_PORT`). Endpoints never need access to Loki (`3100`) or the AI Analyzer.
- Open the XSenseMon Web UI at **`/network`**, click **Reveal Token** (or **Rotate Token** if unconfigured), and copy the generated install command for your target OS.
- If endpoints sit on other VLANs, allow TCP `5142` from those VLANs to the XSenseMon server IP (e.g. `192.168.1.10`).
- Fallback (headless setups): the token is stored as `ENDPOINT_INGEST_TOKEN` in `.env` (see [`.env.example`](../.env.example)), with `ENDPOINT_ALLOW_UNAUTHENTICATED=false`.

## Download the Binary

Prebuilt static binaries and `SHA256SUMS` are published on [GitHub Releases](https://github.com/alexraio/XSenseMonAI/releases/latest) for every `vX.Y.Z` tag:

| Asset | Target Host |
|---|---|
| `xsensemon-agent-darwin-arm64` | Apple Silicon Mac (M1–M4) |
| `xsensemon-agent-darwin-amd64` | Intel Mac |
| `xsensemon-agent-linux-amd64` | Linux x86_64 & x86_64 QNAP NAS |
| `xsensemon-agent-linux-arm64` | Linux ARM64 (Raspberry Pi, ARM servers) & ARM64 QNAP NAS |
| `xsensemon-agent-windows-amd64.exe` | Windows 10 / 11 / Server (64-bit) |

Installer scripts are not bundled as release assets; download them from the same tag so binary and installer match:

```bash
VERSION=v0.1.2
BASE="https://github.com/alexraio/XSenseMonAI/releases/download/${VERSION}"
BASE_RAW="https://raw.githubusercontent.com/alexraio/XSenseMonAI/${VERSION}/agent/install"

# Download binary and verify checksum (use releases/latest/download/... to track latest)
curl -fLO "${BASE}/xsensemon-agent-linux-amd64" -fLO "${BASE}/SHA256SUMS"
sha256sum --ignore-missing -c SHA256SUMS   # macOS: shasum -a 256 --ignore-missing -c SHA256SUMS
chmod +x xsensemon-agent-linux-amd64

# Download installer files for your OS into the same directory:
# Linux (install.sh requires xsensemon-agent.service next to it)
curl -fLO "${BASE_RAW}/linux/install.sh" -fLO "${BASE_RAW}/linux/xsensemon-agent.service"
chmod +x install.sh

# macOS (install.sh requires com.xsensemon.agent.plist next to it)
# curl -fLO "${BASE_RAW}/macos/install.sh" -fLO "${BASE_RAW}/macos/com.xsensemon.agent.plist"
# chmod +x install.sh

# QNAP native (self-contained single script)
# curl -fLO "${BASE_RAW}/qnap/install-native.sh" && chmod +x install-native.sh
```

> On **macOS**, binaries are unsigned; if downloaded via a browser, clear quarantine first: `xattr -d com.apple.quarantine ./xsensemon-agent-darwin-arm64`.
> You can also clone the repo or download the source tarball (`https://github.com/alexraio/XSenseMonAI/archive/refs/tags/${VERSION}.tar.gz`). You need the full `agent/` tree for QNAP Container Station or building from source.

**Windows (PowerShell):**

```powershell
$v = "v0.1.2"
Invoke-WebRequest "https://github.com/alexraio/XSenseMonAI/releases/download/$v/xsensemon-agent-windows-amd64.exe" -OutFile xsensemon-agent-windows-amd64.exe
Invoke-WebRequest "https://github.com/alexraio/XSenseMonAI/releases/download/$v/SHA256SUMS" -OutFile SHA256SUMS
Get-FileHash .\xsensemon-agent-windows-amd64.exe -Algorithm SHA256   # compare with SHA256SUMS
Invoke-WebRequest "https://raw.githubusercontent.com/alexraio/XSenseMonAI/$v/agent/install/windows/install.ps1" -OutFile install.ps1
Unblock-File .\xsensemon-agent-windows-amd64.exe, .\install.ps1
```

Optional preview before installing (no root needed, runs in degraded mode):

```bash
./xsensemon-agent-linux-amd64 discover
```

## Install as a Service

Run the commands below from the directory containing the downloaded binary and installer files. Replace `192.168.1.10` with your XSenseMon host IP and `<YOUR_TOKEN>` with the token from **`/network`**. The Web UI **`/network`** page generates these same commands using repo-relative paths (`./agent/install/...`) — adjust the paths if you downloaded the files standalone.

### macOS (`LaunchDaemon`)

```bash
sudo ./install.sh \
  --binary ./xsensemon-agent-darwin-arm64 \
  --vector-url http://192.168.1.10:5142/v1/events \
  --token "<YOUR_TOKEN>" \
  --profile balanced
```

- Status / logs: `sudo launchctl print system/com.xsensemon.agent | head -n 25` and `tail -f /var/log/xsensemon-agent.err.log`
- Uninstall: `sudo ./install.sh --uninstall`

### Linux (`systemd`)

```bash
sudo ./install.sh \
  --binary ./xsensemon-agent-linux-amd64 \
  --vector-url http://192.168.1.10:5142/v1/events \
  --token "<YOUR_TOKEN>" \
  --profile balanced
```

- Status / logs: `sudo systemctl status xsensemon-agent` and `sudo journalctl -u xsensemon-agent -f`
- Uninstall: `sudo ./install.sh --uninstall`

### QNAP NAS (QTS / QuTS hero)

**Native binary (recommended — zero Docker overhead):**

```bash
./install-native.sh \
  --binary ./xsensemon-agent-linux-amd64 \
  --vector-url http://192.168.1.10:5142/v1/events \
  --token "<YOUR_TOKEN>" \
  --profile balanced
```

Files persist under `/share/CACHEDEV1_DATA/.xsensemon-agent` across QTS firmware updates. If Entware (`/opt/etc/init.d/rc.unslung`) is installed, the script registers `/opt/etc/init.d/S99xsensemon-agent` (`status`, `restart`, `stop`); otherwise it starts detached and prints a fallback `autorun.sh` line. Uninstall with `./install-native.sh --uninstall` (preserves `agent.yaml` and `state/`).

**Alternative: Container Station ([`install/qnap/docker-compose.qnap.yml`](install/qnap/docker-compose.qnap.yml))**

No prebuilt GHCR image exists for the agent; copy the full `agent/` directory to the QNAP, create `agent/install/qnap/agent.yaml` from [`agent.example.yaml`](agent.example.yaml) (`chmod 600`), and run:

```bash
cd /share/Container/xsensemon-agent/install/qnap
docker compose -f docker-compose.qnap.yml up -d --build
```

Mounts `/etc/logs` and `/etc/config` read-only with `network_mode: host` and `pid: host`.

### Windows (10 / 11 / Server)

Open PowerShell as Administrator:

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1 `
  -BinaryPath .\xsensemon-agent-windows-amd64.exe `
  -VectorUrl "http://192.168.1.10:5142/v1/events" `
  -Token "<YOUR_TOKEN>" `
  -PrivacyProfile balanced
```

Registers a persistent `NT AUTHORITY\SYSTEM` Scheduled Task (`XSenseMonAgent`) at startup so the binary stays 100% pure-Go stdlib without external Windows SCM dependencies. Config lives at `C:\ProgramData\XSenseMonAgent\agent.yaml` (ACL locked to `SYSTEM` and `Administrators`).

- Status: `Get-ScheduledTask -TaskName XSenseMonAgent | Get-ScheduledTaskInfo`
- Uninstall: `powershell -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall`

## Verify

- **Endpoint dry run** (no network send): `xsensemon-agent run --config /etc/xsensemon-agent/agent.yaml --once --dry-run` (Windows: `C:\ProgramData\XSenseMonAgent\agent.yaml`)
- **Hosts in Loki** (run on XSenseMon server): `curl -s "http://127.0.0.1:3100/loki/api/v1/label/host/values"`
- **Grafana dashboard (optional)**: import [`config/grafana/dashboard-endpoints.json`](../config/grafana/dashboard-endpoints.json) selecting your Loki Data Source (`$DS_LOKI`).
- **Analyzer correlation (optional)**: `docker exec xsensemon-analyzer python -m src.main --once --dry-run --lookback-minutes 15` (healthy hosts hit the Zero-Token filter with `0 tokens spent`).
- **Synthetic incident test (optional)**: `python3 scripts/simulate_cross_layer_incident.py --token "<YOUR_TOKEN>"`.

## Configuration

### Privacy Profiles (`privacy_profile` in `agent.yaml`)

| Setting | `balanced` (default) | `minimal` |
|---|---|---|
| Auth & privilege events | Collected (secrets redacted) | Collected (secrets & `cmdline` stripped) |
| Persistence delta baseline | Added / modified / removed | Added / modified / removed |
| Process `cmdline` | Included, secrets redacted | Stripped (`""`) |
| Outbound sockets | All (incl. `80`/`443`), 60s dedup | Non-standard ports + `LISTEN` only |

### Overrides & Alert Silencing

```yaml
overrides:
  extra_auth_logs:
    - /var/log/my-custom-service.log
  extra_persistence_paths:
    - /etc/custom-scripts
  disable_collectors: []   # heartbeat, persistence, sockets, auth
```

To silence recurring benign alerts, paste the `Known Endpoint Suppression` JSON block from a Telegram alert into `config/known_endpoint_rules.json` (template: [`config/known_endpoint_rules.example.json`](../config/known_endpoint_rules.example.json)) on the server; it hot-reloads at zero LLM tokens.

**Token rotation:** clicking **Rotate Token** in **`/network`** hot-reloads `xsensemon-vector` immediately. Update `bearer_token` in each endpoint's `agent.yaml` and restart the service so agents keep authenticating.

## Upgrade

Download the new release binary (and matching installer files if changed), verify `SHA256SUMS`, and re-run the same installer command. Existing `agent.yaml` and state files are preserved (QNAP native performs an atomic binary replacement).

## Build from Source (Optional)

[`build.sh`](build.sh) compiles static binaries into `agent/dist/` using local Go 1.22, or falls back to Docker (`golang:1.22-alpine`) automatically. CI uses the same script.

```bash
./agent/build.sh                        # all 5 targets
./agent/build.sh --target darwin/arm64  # single target
```

Pass `--binary ./agent/dist/<binary>` to the installer as above.

## Troubleshooting

- **`Flushed N event(s) cleanly`, but host missing in Loki**: `bearer_token` in `agent.yaml` does not match `ENDPOINT_INGEST_TOKEN` (Vector returns HTTP `200` and silently drops unauthorized payloads). Wait 2–5 seconds after fixing for batch flush.
- **No data after token rotation**: update `bearer_token` in each endpoint's `agent.yaml` to the new value from **`/network`** and restart the agent service.
- **`Vector flush deferred (queued=...)`**: endpoint cannot reach `<server>:5142` (check VLAN firewall rules or `xsensemon-vector` status). Events buffer on disk (`buffer_max_mb: 50`) and drain automatically on reconnect.
- **`Discovery warning: Running without root/admin privileges`**: running `discover`/`run` as an unprivileged user skips system auth logs and root-owned sockets. Install via the service installer for full visibility.
