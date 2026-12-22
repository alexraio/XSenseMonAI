#!/usr/bin/env bash
# XSenseMon Endpoint Agent — QNAP NAS Native Static Binary Installer
set -euo pipefail

BINARY_SRC=""
VECTOR_URL="http://192.168.1.10:5142/v1/events"
BEARER_TOKEN=""
PRIVACY_PROFILE="balanced"
BASE_DIR="/share/CACHEDEV1_DATA/.xsensemon-agent"
ENTWARE_INIT_DIR="${XSENSEMON_ENTWARE_INIT_DIR:-${PFSENSEMON_ENTWARE_INIT_DIR:-/opt/etc/init.d}}"
UNINSTALL=0

usage() {
  cat <<EOF
Usage: $0 --binary /path/to/xsensemon-agent-linux-amd64 [options]
       $0 --uninstall [--dir PATH]

Automatically installs /opt/etc/init.d/S99xsensemon-agent when Entware
(rc.unslung) is detected, providing reboot auto-start and clean shutdown.

Options:
  --binary PATH        Path to static Linux binary (amd64 or arm64)
  --vector-url URL     Vector HTTP ingest URL (default: ${VECTOR_URL})
  --token TOKEN        Bearer token matching ENDPOINT_INGEST_TOKEN
  --profile PROFILE    balanced (default) or minimal
  --dir PATH           Persistent install directory (default: ${BASE_DIR})
  --uninstall          Stop agent, remove binary & Entware init script (keeps config/state)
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
    --uninstall) UNINSTALL=1; shift 1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

BIN_DST="${BASE_DIR}/xsensemon-agent"
CFG_PATH="${BASE_DIR}/agent.yaml"
LOG_PATH="${BASE_DIR}/agent.log"
PID_FILE="${BASE_DIR}/xsensemon-agent.pid"
ENTWARE_SVC="${ENTWARE_INIT_DIR}/S99xsensemon-agent"

stop_unmanaged_instance() {
  if [ -f "$PID_FILE" ]; then
    old_pid="$(tr -d '[:space:]' < "$PID_FILE" 2>/dev/null || true)"
    case "$old_pid" in
      ''|*[!0-9]*) ;;
      *)
        if [ "$old_pid" != "$$" ] && kill -0 "$old_pid" 2>/dev/null; then
          kill "$old_pid" 2>/dev/null || true
          i=0
          while [ "$i" -lt 8 ] && kill -0 "$old_pid" 2>/dev/null; do
            sleep 1
            i=$((i + 1))
          done
          if kill -0 "$old_pid" 2>/dev/null; then
            kill -9 "$old_pid" 2>/dev/null || true
          fi
        fi
        ;;
    esac
    rm -f "$PID_FILE"
  fi

  # Also stop any running binary launched manually without a PID file (Linux /proc).
  if [ -d /proc ]; then
    for proc_dir in /proc/[0-9]*; do
      [ -r "${proc_dir}/cmdline" ] || continue
      pid="${proc_dir##*/}"
      [ "$pid" = "$$" ] && continue
      cmdline="$(tr '\0' ' ' < "${proc_dir}/cmdline" 2>/dev/null || true)"
      case "$cmdline" in
        *"${BIN_DST} run"*)
          kill "$pid" 2>/dev/null || true
          i=0
          while [ "$i" -lt 8 ] && kill -0 "$pid" 2>/dev/null; do
            sleep 1
            i=$((i + 1))
          done
          if kill -0 "$pid" 2>/dev/null; then
            kill -9 "$pid" 2>/dev/null || true
          fi
          ;;
      esac
    done
  fi
}

if [ "$UNINSTALL" -eq 1 ]; then
  if [ -x "$ENTWARE_SVC" ]; then
    "$ENTWARE_SVC" stop || true
    rm -f "$ENTWARE_SVC"
  elif [ -f "$ENTWARE_SVC" ]; then
    rm -f "$ENTWARE_SVC"
  fi
  stop_unmanaged_instance
  rm -f "$BIN_DST" "$PID_FILE"
  echo "Uninstalled xsensemon-agent binary and Entware init script (if present)."
  echo "Preserved config and state under: ${BASE_DIR}"
  echo "To delete all data and config: rm -rf \"${BASE_DIR}\""
  exit 0
fi

if [ -z "$BINARY_SRC" ]; then
  echo "Error: --binary PATH is required." >&2
  exit 1
fi
if [ -d "$BINARY_SRC" ]; then
  echo "Error: --binary PATH '${BINARY_SRC}' is a directory, not a compiled binary file." >&2
  exit 1
fi
if [ ! -f "$BINARY_SRC" ]; then
  echo "Error: --binary file not found: '${BINARY_SRC}'." >&2
  exit 1
fi
if [ "$PRIVACY_PROFILE" != "balanced" ] && [ "$PRIVACY_PROFILE" != "minimal" ]; then
  echo "Error: --profile must be 'balanced' or 'minimal'" >&2
  exit 1
fi

if [ -x "$ENTWARE_SVC" ]; then
  "$ENTWARE_SVC" stop || true
fi
stop_unmanaged_instance

mkdir -p "$BASE_DIR" "${BASE_DIR}/state"
chmod 750 "$BASE_DIR" "${BASE_DIR}/state"

cp "$BINARY_SRC" "${BIN_DST}.tmp"
chmod 755 "${BIN_DST}.tmp"
mv -f "${BIN_DST}.tmp" "$BIN_DST"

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

if [ -d "$ENTWARE_INIT_DIR" ] && [ -x "${ENTWARE_INIT_DIR}/rc.unslung" ]; then
  cat > "$ENTWARE_SVC" <<EOF
#!/bin/sh
# XSenseMon Endpoint Agent — Entware init script (managed by install-native.sh)
BIN="${BIN_DST}"
CFG="${CFG_PATH}"
LOG="${LOG_PATH}"
PID_FILE="${PID_FILE}"
EOF
  cat >> "$ENTWARE_SVC" <<'EOF'

is_running() {
  [ -f "$PID_FILE" ] || return 1
  PID="$(tr -d '[:space:]' < "$PID_FILE" 2>/dev/null)"
  case "$PID" in
    ''|*[!0-9]*) return 1 ;;
  esac
  kill -0 "$PID" 2>/dev/null || return 1
  if [ -r "/proc/${PID}/cmdline" ]; then
    CMDLINE="$(tr '\0' ' ' < "/proc/${PID}/cmdline" 2>/dev/null)"
    echo "$CMDLINE" | grep -q "xsensemon-agent" || return 1
  fi
  return 0
}

start() {
  if is_running; then
    echo "xsensemon-agent is already running (PID ${PID})."
    return 0
  fi
  rm -f "$PID_FILE"
  if [ ! -x "$BIN" ]; then
    echo "Error: executable not found: ${BIN}" >&2
    return 1
  fi
  if [ ! -f "$CFG" ]; then
    echo "Error: config file not found: ${CFG}" >&2
    return 1
  fi
  ( trap '' HUP; exec "$BIN" run --config "$CFG" </dev/null >> "$LOG" 2>&1 ) &
  NEW_PID=$!
  echo "$NEW_PID" > "$PID_FILE"
  sleep 1
  if ! kill -0 "$NEW_PID" 2>/dev/null; then
    rm -f "$PID_FILE"
    echo "Error: xsensemon-agent (PID ${NEW_PID}) exited immediately. Recent log (${LOG}):" >&2
    tail -n 20 "$LOG" >&2 || true
    return 1
  fi
  echo "Started xsensemon-agent (PID ${NEW_PID})."
  return 0
}

stop() {
  if ! is_running; then
    rm -f "$PID_FILE"
    echo "xsensemon-agent is not running."
    return 0
  fi
  echo "Stopping xsensemon-agent (PID ${PID})..."
  kill "$PID" 2>/dev/null || true
  i=0
  while [ "$i" -lt 8 ] && kill -0 "$PID" 2>/dev/null; do
    sleep 1
    i=$((i + 1))
  done
  if kill -0 "$PID" 2>/dev/null; then
    echo "Force-killing xsensemon-agent (PID ${PID})..."
    kill -9 "$PID" 2>/dev/null || true
  fi
  rm -f "$PID_FILE"
  echo "Stopped xsensemon-agent."
  return 0
}

status() {
  if is_running; then
    echo "xsensemon-agent is running (PID ${PID})."
    return 0
  fi
  echo "xsensemon-agent is not running."
  return 3
}

case "${1:-}" in
  start) start ;;
  stop) stop ;;
  restart) stop; start ;;
  status|check) status ;;
  *) echo "Usage: $0 {start|stop|restart|status}" >&2; exit 1 ;;
esac
EOF
  chmod 755 "$ENTWARE_SVC"
  "$ENTWARE_SVC" start
  echo ""
  echo "Entware auto-start enabled: ${ENTWARE_SVC}"
  echo "Log file: ${LOG_PATH}"
  echo ""
  echo "Service management:"
  echo "  ${ENTWARE_SVC} status"
  echo "  ${ENTWARE_SVC} restart"
  echo "  ${ENTWARE_SVC} stop"
  echo "  $0 --uninstall"
else
  ( trap '' HUP; exec "$BIN_DST" run --config "$CFG_PATH" </dev/null >> "$LOG_PATH" 2>&1 ) &
  AGENT_PID=$!
  echo "$AGENT_PID" > "$PID_FILE"
  disown "$AGENT_PID" 2>/dev/null || true

  sleep 1
  if ! kill -0 "$AGENT_PID" 2>/dev/null; then
    rm -f "$PID_FILE"
    echo "Error: xsensemon-agent (PID ${AGENT_PID}) exited immediately. Recent log (${LOG_PATH}):" >&2
    tail -n 20 "$LOG_PATH" >&2 || true
    exit 1
  fi

  echo "Started xsensemon-agent in background (PID ${AGENT_PID})."
  echo "Log file: ${LOG_PATH}"
  echo ""
  echo "Entware (${ENTWARE_INIT_DIR}/rc.unslung) was not detected."
  echo "To auto-start on QNAP reboot, install Entware and re-run this installer, or add this line to autorun.sh:"
  echo "  ( trap '' HUP; exec ${BIN_DST} run --config ${CFG_PATH} </dev/null >> ${LOG_PATH} 2>&1 ) &"
fi
