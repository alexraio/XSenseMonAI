# Implementation Plan — Standalone Docker Compose Distribution (`v0.1.0`)

**Status**: Approved design ([`DESIGN.md`](../../DESIGN.md) §19), implementation pending — start with Slice S1.
**Branch**: `feature/standalone-compose-distribution`
**Design lock**: Section 19 of [`DESIGN.md`](../../DESIGN.md) and entry `[2026-12-21]` in [`wiki/log.md`](../../wiki/log.md).

> [!IMPORTANT]
> No changes to code, Compose files, scripts, or CI have been made yet. This plan is ready for execution starting with Slice **S1**.

---

## 1. Summary of Locked Decisions (D1–D12)

| ID | Area | Decision |
| :--- | :--- | :--- |
| **D1** | Registry | **Public GHCR**: `ghcr.io/alexraio/xsensemon-{web,analyzer,fritzbox-collector,loki}` (from `github.com/alexraio/XSenseMonAI`), published via `GITHUB_TOKEN`. |
| **D2** | Targets & Loki config | Multi-arch **`linux/amd64` + `linux/arm64`** (Linux x86_64, Raspberry Pi/ARM64, Portainer, Apple Silicon Mac for testing). No `configs: content:` or `env_file: path/required` syntax in standalone (Portainer compatibility): Loki uses a tiny `xsensemon-loki` wrapper image with `loki-config.yaml` baked in. |
| **D3** | Compose Layout | `docker-compose.yml` = self-contained standalone (`image:` only). New `docker-compose.dev.yml` override with `build:`, source bind-mounts, and `env_file`. Dev: `docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build` (or `COMPOSE_FILE=docker-compose.yml:docker-compose.dev.yml` in local `.env`). |
| **D4** | Environment Variables | No `env_file:` in standalone; only `${VAR:-default}` interpolation for host ports, `XSENSEMON_VERSION`, and optional overrides. Authoritative configuration lives in SQLite via Setup Wizard / `.xsb` backup (verified: `analyzer/src/main.py` uses `AppConfig.from_runtime_settings` whenever `RUNTIME_API_URL` is set). |
| **D5** | Versioning & Trigger | Semver git tags `vX.Y.Z` → publish all 4 custom images in lockstep with tags `X.Y.Z`, `X.Y`, `latest` (excluding `{{major}}`, which would emit `0` for `0.x`). No publication on pushes to `main`. Repo `docker-compose.yml` uses `${XSENSEMON_VERSION:-latest}`; each GitHub Release attaches a version-pinned compose (`${XSENSEMON_VERSION:-X.Y.Z}`). |
| **D6** | Isolated FRITZ!Box Stack | Deprecated and removed (`docker-compose.fritzbox.yml`, `.env.fritzbox.example`, `--isolated` path in `setup.sh`, CI step). Its build is already broken (`context: ./analyzer` while Dockerfiles copy `shared/` from the root). File-based fallback code in `analyzer/` and `fritzbox-collector/` (CLI use) stays unchanged. |
| **D7** | `setup.sh` | Shrunk to a thin helper (~100 lines): verify Docker/Compose v2, `pull` + `up -d`, wait for `/api/health`, print Wizard URL; `--dev` flag (override + `--build`). Remove interactive `.env` generation, `--router`, `--isolated`, `--probe`, and `/app/scripts` smoke test orchestration (already covered by Wizard Step 5; scripts remain available in dev via `./scripts` mount). |
| **D8** | Non-Container Assets | Same release workflow: 5 static `pfsensemon-agent` binaries from `agent/build.sh` (`darwin/arm64`, `darwin/amd64`, `linux/amd64`, `linux/arm64`, `windows/amd64`) + `SHA256SUMS` + `config/grafana/dashboard-pfsense.json` + version-pinned `docker-compose.yml`. |
| **D9** | Supply Chain | `docker/build-push-action` with `sbom: true`, `provenance: mode=max`; blocking **Trivy** gate (`severity: CRITICAL`, `ignore-unfixed: true`, `exit-code: 1`) on release. `cosign` deferred. |
| **D10** | Project Name & Migration | `name: xsensemon` at top level of `docker-compose.yml` (stable `xsensemon_*` volumes, independent of folder or Portainer stack name). Existing `pfsensemon_*` deployments migrate **strictly** via `.xsb` Export → Restore (accepted loss of Loki history and Vector state). |
| **D11** | Loki Port `3100` | Closed to the LAN by default: `"${LOKI_BIND:-127.0.0.1}:${LOKI_HTTP_PORT:-3100}:3100"`. Documentation warns that Loki runs with `auth_enabled: false` and setting `LOKI_BIND=0.0.0.0` (for external Grafana) exposes unauthenticated logs. |
| **D12** | Initial Release | Initial tag **`v0.1.0`** (SemVer `0.x`). |

---

## 2. Target Architecture

```mermaid
flowchart LR
    subgraph GHCR["GHCR (public, amd64 + arm64)"]
        IW["xsensemon-web:v0.1.0"]
        IA["xsensemon-analyzer:v0.1.0"]
        IF["xsensemon-fritzbox-collector:v0.1.0"]
        IL["xsensemon-loki:v0.1.0"]
    end
    subgraph DH["Docker Hub"]
        IV["timberio/vector:0.39.0-alpine"]
    end
    subgraph Stack["docker-compose.yml (name: xsensemon)"]
        W["web (:8080, :8443)"]
        A["analyzer"]
        F["fritzbox-collector"]
        L["loki (127.0.0.1:3100)"]
        V["vector (:5140/udp, :5142, :5143)"]
        VOL[("5 Docker volumes\nloki_data · vector_data\napp_data · runtime_config\ninternal_auth")]
    end
    IW --> W
    IA --> A
    IF --> F
    IL --> L
    IV --> V
    W --- VOL
    A --- VOL
    F --- VOL
    L --- VOL
    V --- VOL
```

---

## 3. Implementation Slices

### S1 — Compose Split, Loki Image & Invariant Tests
- **New `config/loki/Dockerfile`**:
  - `FROM grafana/loki:3.0.0`
  - `COPY loki-config.yaml /etc/loki/local-config.yaml`
  - `CMD ["-config.file=/etc/loki/local-config.yaml"]`
- **Modify `docker-compose.yml` (standalone)**:
  - Add `name: xsensemon` at top level.
  - Replace `build:` on the 4 custom services with `image: ghcr.io/alexraio/xsensemon-<svc>:${XSENSEMON_VERSION:-latest}` (`web`, `analyzer`, `fritzbox-collector`, `loki`).
  - Remove all local bind-mounts (`./config/loki/loki-config.yaml`, `./config:/app/config`, `./analyzer/src`, `./shared/runtime_store`, `./scripts`), all `env_file:` blocks, legacy `analyzer_state` and `fritzbox_state` volumes, and `LEGACY_ANALYZER_STATE_DIR` / `LEGACY_FRITZBOX_STATE_DIR` env vars (first verify that `web/backend/app.py` ~lines 80–90 tolerates their absence).
  - Preserve the 5 Docker-managed volumes (`loki_data`, `vector_data`, `app_data`, `runtime_config`, `internal_auth`), `container_name`, healthchecks, logging (`max-size: "10m"`, `max-file: "3"` on all 5 services), `VECTOR_API_*`, and `igc0`.
  - Update Loki port mapping to `"${LOKI_BIND:-127.0.0.1}:${LOKI_HTTP_PORT:-3100}:3100"`.
  - Keep `vector` on `timberio/vector:0.39.0-alpine` (`--watch-config` on `runtime_config`).
- **New `docker-compose.dev.yml` (development override)**:
  - Restore `build:` for `web`, `analyzer`, `fritzbox-collector` (`context: .` + existing `Dockerfile`s) and `loki` (`context: config/loki`).
  - Restore `env_file: [{ path: .env, required: false }]` on application services.
  - Restore dev bind-mounts: `./analyzer/src`, `./shared/runtime_store`, `./scripts` on `analyzer`; `./shared/runtime_store` on `fritzbox-collector`; `./config:/app/config` on `web`.
- **Modify `web/Dockerfile`**:
  - Change `FROM node:22-alpine AS frontend-builder` to `FROM --platform=$BUILDPLATFORM node:22-alpine AS frontend-builder` (fast static build during `arm64` cross-compilation, avoiding `npm ci` under QEMU).
- **Tests** (`tests/test_watchdog.py`, `tests/test_single_writer_and_state.py`, `tests/test_regressions.py`):
  - Update existing assertions where needed (e.g., dev bind-mount checks move to `docker-compose.dev.yml`; single-writer and security invariants stay on the base file).
  - Add dedicated standalone assertions: no `build:`, no `env_file:`, no `./` bind-mounts, `name: xsensemon` present, loopback default binding on Loki, `XSENSEMON_VERSION:-latest` tag default.
- **CI (`.github/workflows/ci.yml`)**:
  - Validate both `docker compose config -q` (standalone zero-config) and `docker compose -f docker-compose.yml -f docker-compose.dev.yml config -q` (with `.env.example` copied to `.env`).
  - Build via `docker compose -f docker-compose.yml -f docker-compose.dev.yml build`.
  - Remove `docker-compose.fritzbox.yml` validation.

### S2 — Real Local Cold-Start Verification
> [!WARNING]
> Before executing S2, obtain explicit user confirmation to stop the currently running `pfsensemon` stack. Recommend exporting an encrypted `.xsb` backup from the Web UI first. **Never** run `docker compose down -v` on project `pfsensemon` and **never** delete `pfsensemon_*` volumes.

- Build the 4 images locally via the dev override (tagged `ghcr.io/alexraio/xsensemon-*:latest`).
- Stop the current stack (`docker compose down`, **without** `-v`).
- From a temporary directory containing **only** `docker-compose.yml`:
  - `docker compose up -d --pull never`.
- Expected checks:
  - 5 containers `up`/`healthy`.
  - `curl -fsS http://localhost:8080/api/health` succeeds and the Setup Wizard is reachable.
  - `/etc/vector/runtime/vector.yaml` is generated inside `runtime_config`.
  - Loki `/ready` responds on `127.0.0.1:3100` and is **not** bound to `0.0.0.0`.
  - `analyzer` and `fritzbox-collector` authenticate to `http://web:8081` with zero 401 or connection errors in logs.
  - `docker volume ls` lists the 5 new `xsensemon_*` volumes.
- Restore the local dev stack afterwards (or proceed with the user's `.xsb` migration if preferred).

### S3 — Thin `setup.sh` & Remove Isolated FRITZ!Box Stack
- Delete `docker-compose.fritzbox.yml` and `.env.fritzbox.example`.
- Rewrite `setup.sh` (~100 lines):
  - Check prerequisites (`docker`, `docker compose` v2).
  - Support `--dev` (adds `-f docker-compose.dev.yml` and `--build`).
  - Run `pull` (non-dev only) + `up -d` + wait for `/api/health` + print Setup Wizard URL.
  - Remove interactive `.env` generation, `--router`, `--isolated`, `--probe`, and `/app/scripts` smoke test flows.
- Update the 15 remaining references to `isolated` / `docker-compose.fritzbox.yml` in:
  - `README.md`
  - `wiki/runbooks/pfsense-and-e2e-testing.md`
  - `wiki/runbooks/fritzbox-setup-and-testing.md`
  - `wiki/components/fritzbox-monitoring.md`
- Verify: `bash -n setup.sh` and `shellcheck setup.sh` (if installed).

### S4 — Release Workflow (`.github/workflows/release.yml`)
- In `.github/workflows/ci.yml`: add `workflow_call` trigger so releases reuse the exact same CI checks.
- New `.github/workflows/release.yml`:
  - Trigger: `push: tags: ['v*.*.*']`.
  - Permissions: `contents: write`, `packages: write`.
  - Job `ci`: `uses: ./.github/workflows/ci.yml`.
  - Job `images` (matrix across 4 services: `web`, `analyzer`, `fritzbox-collector`, `loki`):
    - Setup QEMU + Docker Buildx + GHCR login (`GITHUB_TOKEN`).
    - `docker/metadata-action` with `type=semver,pattern={{version}}`, `type=semver,pattern={{major}}.{{minor}}`, `type=raw,value=latest` (excluding `{{major}}`).
    - First build `linux/amd64` with `load: true` → **Trivy** scan (`severity: CRITICAL`, `ignore-unfixed: true`, `exit-code: 1`).
    - Then multi-arch build & push (`linux/amd64,linux/arm64`) with `sbom: true`, `provenance: mode=max`, cache `type=gha,scope=<svc>`.
  - Job `agent`: `setup-go` 1.22, run `agent/build.sh` (5 static targets), generate `SHA256SUMS`.
  - Job `release`: `softprops/action-gh-release@v2` uploading:
    - Version-pinned `docker-compose.yml` (`sed` replacing `${XSENSEMON_VERSION:-latest}` → `${XSENSEMON_VERSION:-X.Y.Z}`).
    - `config/grafana/dashboard-pfsense.json`.
    - 5 `pfsensemon-agent` binaries + `SHA256SUMS`.
- Verify: `actionlint` (if available) + YAML review.

### S5 — Documentation, Wiki & Pre-Push Audit
- New OKF runbook: `wiki/runbooks/standalone-deployment.md` covering:
  - Quick install (`curl` + `docker compose up -d`).
  - Portainer deployment (paste stack + optional env vars).
  - Upgrade (`docker compose pull && docker compose up -d`) and rollback via `XSENSEMON_VERSION`.
  - `.xsb` migration from `pfsensemon_*` to `xsensemon_*` (explicit notice about Loki history and Vector state loss + advice to keep old volumes for several days before deleting).
  - Opt-in `LOKI_BIND=0.0.0.0` for external Grafana with security warning (`auth_enabled: false`).
- Update `wiki/index.md`, affected component pages, `README.md` (standalone-first Quick-Start), and `wiki/log.md`.
- Security/anonymization audit (`AGENTS.md` §3): grep for secrets and non-RFC 5737 public IPs across the full diff and `wiki/`.
- Final verification suite:
  - `uv run ruff check .`
  - `uv run pyright`
  - `uv run pytest -q`
  - `cd web/frontend && npm run typecheck && npm run test && npm run build`

---

## 4. Risks, Attention Points & Stop Conditions

1. **Removing `./config:/app/config` and `LEGACY_*_STATE_DIR`**: verify in S1 that `web/backend/app.py` and routers do not assume pre-existing JSON files on disk when the bind-mount is absent. Stop and re-plan if a hidden dependency surfaces.
2. **Single-writer test invariants**: verify in S1 that moving dev checks to `docker-compose.dev.yml` does not weaken `app_data` / `internal_auth` isolation guarantees in standalone.
3. **Initial GHCR visibility (manual post-release step)**: on the first tag push, GitHub creates the 4 packages as **Private** by default. Open *Package settings* on GitHub, switch visibility to **Public** for all 4 (`xsensemon-web`, `xsensemon-analyzer`, `xsensemon-fritzbox-collector`, `xsensemon-loki`), and link them to `alexraio/XSenseMonAI`.
4. **Explicit confirmation gates before acting**:
   - Stopping the local `pfsensemon` stack in **S2**.
   - Any `git push` to `origin`.
   - Creating and pushing tag **`v0.1.0`**.
5. **`.dockerignore` compatibility**: verify `config/loki/loki-config.yaml` is not excluded when Buildx uses `context: config/loki` (currently not excluded).

---

## 5. How to Resume

1. Check out branch `feature/standalone-compose-distribution` (if not already active).
2. Read [`DESIGN.md`](../../DESIGN.md) §19 and this plan (`docs/plans/standalone-compose-distribution.md`).
3. Start with **Slice S1** and proceed slice by slice (S1 → S5).
4. Respect all explicit confirmation gates: stopping the local `pfsensemon` stack in S2, any `git push`, and creating/pushing tag `v0.1.0`. Never run `docker compose down -v` and never delete `pfsensemon_*` volumes.
