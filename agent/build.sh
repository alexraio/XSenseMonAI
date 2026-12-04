#!/usr/bin/env bash
# PfsenseMon Endpoint Agent — Multi-OS Static Binary Builder (Bash 3.2+ compatible)
# Uses local Go if installed, or automatically falls back to Docker (`golang:1.22-alpine`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DIST_DIR="${SCRIPT_DIR}/dist"
TARGET_FILTER=""

usage() {
  cat <<EOF
Usage: $0 [--target <os/arch>]

Builds static (CGO_ENABLED=0) pfsensemon-agent binaries into agent/dist/.
Automatically uses local 'go' if available, or Docker ('golang:1.22-alpine') otherwise.

Options:
  --target OS/ARCH   Build a single target:
                       darwin/arm64   (Apple Silicon Mac)
                       darwin/amd64   (Intel Mac)
                       linux/amd64    (x86_64 Linux & x86_64 QNAP NAS)
                       linux/arm64    (ARM64 Linux / Raspberry Pi / ARM64 QNAP)
                       windows/amd64  (Windows 10/11/Server 64-bit)
  -h, --help         Show this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --target) TARGET_FILTER="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

TARGETS="darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 windows/amd64"
if [ -n "$TARGET_FILTER" ]; then
  case "$TARGET_FILTER" in
    darwin/arm64|darwin/amd64|linux/amd64|linux/arm64|windows/amd64)
      TARGETS="$TARGET_FILTER"
      ;;
    *)
      echo "Unsupported target: $TARGET_FILTER" >&2
      usage
      exit 1
      ;;
  esac
fi

mkdir -p "$DIST_DIR"

build_commands=""
for t in $TARGETS; do
  goos="${t%/*}"
  goarch="${t#*/}"
  ext=""
  if [ "$goos" = "windows" ]; then
    ext=".exe"
  fi
  out_name="pfsensemon-agent-${goos}-${goarch}${ext}"
  build_commands="${build_commands}CGO_ENABLED=0 GOOS=${goos} GOARCH=${goarch} go build -ldflags='-s -w' -o '/out/${out_name}' ./cmd/pfsensemon-agent && "
done
build_commands="${build_commands}ls -lh /out"

if command -v go >/dev/null 2>&1; then
  echo "Building with local Go ($(go version))..."
  (
    cd "$SCRIPT_DIR"
    for t in $TARGETS; do
      goos="${t%/*}"
      goarch="${t#*/}"
      ext=""
      if [ "$goos" = "windows" ]; then
        ext=".exe"
      fi
      out_path="${DIST_DIR}/pfsensemon-agent-${goos}-${goarch}${ext}"
      echo " -> ${out_path}"
      CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" go build -ldflags="-s -w" -o "$out_path" ./cmd/pfsensemon-agent
    done
    ls -lh "$DIST_DIR"
  )
elif command -v docker >/dev/null 2>&1; then
  echo "Local 'go' not found; building inside Docker (golang:1.22-alpine)..."
  docker run --rm \
    -v "${SCRIPT_DIR}:/src" \
    -v "${DIST_DIR}:/out" \
    -w /src \
    golang:1.22-alpine \
    sh -c "$build_commands"
else
  echo "Error: neither 'go' nor 'docker' was found. Install Go 1.22+ or start Docker." >&2
  exit 1
fi

echo ""
echo "Build complete. Binaries are in: ${DIST_DIR}"
