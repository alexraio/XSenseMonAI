#!/usr/bin/env bash
# ==============================================================================
# XSenseMonAI / PfsenseMon — Thin Docker Compose Launcher
# ==============================================================================
# Compatible with macOS (Bash 3.2+) and Linux (Bash 4+/5+).
# All router, AI, and notification settings are configured via the Web UI
# Setup Wizard after startup.
#
# Usage:
#   ./setup.sh              Pull images and start standalone stack
#   ./setup.sh --dev        Start using docker-compose.dev.yml with --build
#   ./setup.sh --no-pull    Start standalone stack without pulling images
#   ./setup.sh --version    Print launcher version and exit
#   ./setup.sh --help       Show usage instructions
# ==============================================================================

set -Eeuo pipefail

readonly SCRIPT_VERSION="2.0.0"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
readonly SCRIPT_DIR

DEV_MODE="0"
PULL_IMAGES="1"
DRY_RUN="${XSENSEMON_DRY_RUN:-0}"
HEALTH_TIMEOUT="${XSENSEMON_HEALTH_TIMEOUT:-60}"
WEB_HTTP_PORT="${WEB_HTTP_PORT:-8080}"
WEB_HTTPS_PORT="${WEB_HTTPS_PORT:-8443}"

usage() {
  cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Thin Docker Compose launcher for XSenseMonAI / PfsenseMon.
All router, AI engine, and notification settings are configured in the
Web UI Setup Wizard once the containers are healthy.

Options:
  --dev        Use docker-compose.dev.yml override and rebuild local images
  --no-pull    Skip 'docker compose pull' in standalone mode
  --version    Print script version and exit
  -h, --help   Show this help message and exit
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dev)
      DEV_MODE="1"
      PULL_IMAGES="0"
      shift
      ;;
    --no-pull)
      PULL_IMAGES="0"
      shift
      ;;
    --version)
      printf "setup.sh version %s\n" "${SCRIPT_VERSION}"
      exit 0
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf "Error: unknown option '%s'.\n" "$1" >&2
      printf "Note: configuration is managed in the Web UI Setup Wizard; run '%s --help' for valid options.\n" "$(basename "$0")" >&2
      exit 1
      ;;
  esac
done

run_cmd() {
  if [[ "${DRY_RUN}" == "1" ]]; then
    printf "[dry-run] %s\n" "$*"
    return 0
  fi
  "$@"
}

if [[ "${DRY_RUN}" != "1" ]]; then
  if ! command -v docker >/dev/null 2>&1; then
    printf "Error: 'docker' is not installed or not in PATH.\n" >&2
    exit 1
  fi
  if ! docker compose version >/dev/null 2>&1; then
    printf "Error: Docker Compose v2 plugin ('docker compose') is required.\n" >&2
    exit 1
  fi
fi

cd "${SCRIPT_DIR}"

if [[ ! -f "docker-compose.yml" ]]; then
  printf "Error: docker-compose.yml not found in %s.\n" "${SCRIPT_DIR}" >&2
  exit 1
fi

if [[ "${DEV_MODE}" == "1" ]]; then
  if [[ ! -f "docker-compose.dev.yml" ]]; then
    printf "Error: docker-compose.dev.yml not found in %s.\n" "${SCRIPT_DIR}" >&2
    exit 1
  fi
  run_cmd docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d --build
else
  if [[ "${PULL_IMAGES}" == "1" ]]; then
    run_cmd docker compose pull
  fi
  run_cmd docker compose up -d
fi

if [[ "${DRY_RUN}" == "1" ]]; then
  exit 0
fi

if command -v curl >/dev/null 2>&1; then
  printf "Waiting for Web UI health endpoint (http://127.0.0.1:%s/api/health)..." "${WEB_HTTP_PORT}"
  elapsed=0
  healthy="0"
  while [[ "${elapsed}" -lt "${HEALTH_TIMEOUT}" ]]; do
    if curl -fsS "http://127.0.0.1:${WEB_HTTP_PORT}/api/health" >/dev/null 2>&1; then
      healthy="1"
      break
    fi
    sleep 2
    elapsed=$((elapsed + 2))
    printf "."
  done
  printf "\n"
  if [[ "${healthy}" != "1" ]]; then
    printf "Warning: Web UI did not report healthy within %ss. Check 'docker compose logs web'.\n" "${HEALTH_TIMEOUT}" >&2
  fi
fi

printf "\nXSenseMon is running. Open the Web UI Setup Wizard to complete configuration:\n"
printf "  HTTP : http://localhost:%s\n" "${WEB_HTTP_PORT}"
printf "  HTTPS: https://localhost:%s (self-signed certificate)\n" "${WEB_HTTPS_PORT}"
