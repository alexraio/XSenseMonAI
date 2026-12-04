#!/usr/bin/env bash
# PfsenseMon Endpoint Agent — macOS LaunchDaemon Installer (Bash 3.2+ compatible)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BINARY_SRC=""
VECTOR_URL="http://192.168.1.10:5142/v1/events"
BEARER_TOKEN=""
PRIVACY_PROFILE="balanced"
UNINSTALL=false

BIN_DST="/usr/local/bin/pfsensemon-agent"
CFG_DIR="/etc/pfsensemon-agent"
CFG_PATH="${CFG_DIR}/agent.yaml"
STATE_DIR="/var/lib/pfsensemon-agent"
PLIST_DST="/Library/LaunchDaemons/com.pfsensemon.agent.plist"

usage() {
  cat <<EOF
Usage: sudo $0 [options]

Options:
  --binary PATH        Path to compiled pfsensemon-agent macOS binary
  --vector-url URL     Vector HTTP ingest URL (default: ${VECTOR_URL})
  --token TOKEN        Bearer token matching ENDPOINT_INGEST_TOKEN
  --profile PROFILE    balanced (default) or minimal
  --uninstall          Stop and remove LaunchDaemon and binary
  -h, --help           Show this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --binary) BINARY_SRC="${2:-}"; shift 2 ;;
    --vector-url) VECTOR_URL="${2:-}"; shift 2 ;;
    --token) BEARER_TOKEN="${2:-}"; shift 2 ;;
    --profile) PRIVACY_PROFILE="${2:-}"; shift 2 ;;
    --uninstall) UNINSTALL=true; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

if [ "$(id -u)" -ne 0 ]; then
  echo "Error: please run as root (sudo $0 ...)" >&2
  exit 1
fi

if [ "$UNINSTALL" = true ]; then
  launchctl bootout system/com.pfsensemon.agent 2>/dev/null || launchctl unload "$PLIST_DST" 2>/dev/null || true
  rm -f "$PLIST_DST" "$BIN_DST"
  echo "Uninstalled com.pfsensemon.agent (config preserved in ${CFG_DIR})."
  exit 0
fi

if [ -z "$BINARY_SRC" ]; then
  echo "Error: --binary PATH is required for installation." >&2
  exit 1
fi
if [ ! -f "$BINARY_SRC" ]; then
  echo "Error: binary not found at ${BINARY_SRC}" >&2
  exit 1
fi
if [ "$PRIVACY_PROFILE" != "balanced" ] && [ "$PRIVACY_PROFILE" != "minimal" ]; then
  echo "Error: --profile must be 'balanced' or 'minimal'" >&2
  exit 1
fi

mkdir -p /usr/local/bin "$CFG_DIR" "$STATE_DIR"
chmod 750 "$CFG_DIR" "$STATE_DIR"

install -m 755 "$BINARY_SRC" "$BIN_DST"

if [ ! -f "$CFG_PATH" ]; then
  if [ -z "$BEARER_TOKEN" ]; then
    BEARER_TOKEN="replace-with-random-bearer-token"
  fi
  cat > "$CFG_PATH" <<EOF
vector_url: "${VECTOR_URL}"
bearer_token: "${BEARER_TOKEN}"
privacy_profile: "${PRIVACY_PROFILE}"
state_dir: "${STATE_DIR}"
buffer_max_mb: 50
flush_interval_seconds: 10
heartbeat_interval_seconds: 300
socket_poll_interval_seconds: 15
socket_dedup_window_seconds: 60
persistence_poll_interval_seconds: 60
EOF
  chmod 600 "$CFG_PATH"
  echo "Created ${CFG_PATH} (chmod 600)."
else
  echo "Existing ${CFG_PATH} preserved."
fi

install -m 644 "${SCRIPT_DIR}/com.pfsensemon.agent.plist" "$PLIST_DST"
chown root:wheel "$PLIST_DST"

launchctl bootout system/com.pfsensemon.agent 2>/dev/null || true
launchctl bootstrap system "$PLIST_DST"
echo "Installed and started com.pfsensemon.agent."
