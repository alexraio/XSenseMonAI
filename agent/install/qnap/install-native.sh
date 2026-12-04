#!/usr/bin/env bash
# PfsenseMon Endpoint Agent — QNAP NAS Native Static Binary Installer
set -euo pipefail

BINARY_SRC=""
VECTOR_URL="http://192.168.1.10:5142/v1/events"
BEARER_TOKEN=""
PRIVACY_PROFILE="balanced"
BASE_DIR="/share/CACHEDEV1_DATA/.pfsensemon-agent"

usage() {
  cat <<EOF
Usage: $0 --binary /path/to/pfsensemon-agent-linux-amd64 [options]

Options:
  --binary PATH        Path to static Linux binary (amd64 or arm64)
  --vector-url URL     Vector HTTP ingest URL (default: ${VECTOR_URL})
  --token TOKEN        Bearer token matching ENDPOINT_INGEST_TOKEN
  --profile PROFILE    balanced (default) or minimal
  --dir PATH           Persistent install directory (default: ${BASE_DIR})
  -h, --help           Show this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --binary) BINARY_SRC="${2:-}"; shift 2 ;;
    --vector-url) VECTOR_URL="${2:-}"; shift 2 ;;
    --token) BEARER_TOKEN="${2:-}"; shift 2 ;;
    --profile) PRIVACY_PROFILE="${2:-}"; shift 2 ;;
    --dir) BASE_DIR="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

if [ -z "$BINARY_SRC" ] || [ ! -f "$BINARY_SRC" ]; then
  echo "Error: valid --binary PATH is required." >&2
  exit 1
fi
if [ "$PRIVACY_PROFILE" != "balanced" ] && [ "$PRIVACY_PROFILE" != "minimal" ]; then
  echo "Error: --profile must be 'balanced' or 'minimal'" >&2
  exit 1
fi

mkdir -p "$BASE_DIR" "${BASE_DIR}/state"
chmod 750 "$BASE_DIR" "${BASE_DIR}/state"

BIN_DST="${BASE_DIR}/pfsensemon-agent"
CFG_PATH="${BASE_DIR}/agent.yaml"
LOG_PATH="${BASE_DIR}/agent.log"

cp "$BINARY_SRC" "$BIN_DST"
chmod 755 "$BIN_DST"

if [ ! -f "$CFG_PATH" ]; then
  if [ -z "$BEARER_TOKEN" ]; then
    BEARER_TOKEN="replace-with-random-bearer-token"
  fi
  cat > "$CFG_PATH" <<EOF
vector_url: "${VECTOR_URL}"
bearer_token: "${BEARER_TOKEN}"
privacy_profile: "${PRIVACY_PROFILE}"
state_dir: "${BASE_DIR}/state"
buffer_max_mb: 50
flush_interval_seconds: 10
heartbeat_interval_seconds: 300
socket_poll_interval_seconds: 15
socket_dedup_window_seconds: 60
persistence_poll_interval_seconds: 60
EOF
  chmod 600 "$CFG_PATH"
fi

nohup "$BIN_DST" run --config "$CFG_PATH" > "$LOG_PATH" 2>&1 &
echo "Started pfsensemon-agent in background (PID $!)."
echo ""
echo "To auto-start on QNAP reboot, add this line to autorun.sh:"
echo "  nohup ${BIN_DST} run --config ${CFG_PATH} > ${LOG_PATH} 2>&1 &"
