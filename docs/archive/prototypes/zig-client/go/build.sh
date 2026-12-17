#!/usr/bin/env sh
# Drop-in replacement for clients/basic/build.sh.
#
# Accepts the same environment contract:
#   BASE_URL, TOKEN   – baked into the binary at compile time (via -ldflags -X)
#   OUTFILE           – where to put the resulting binary
#   BUILD_TARGET      – bun-style target name (bun-linux-x64, …) or GOOS/GOARCH
#   GO_BIN            – go executable (defaults to `go` from PATH)
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
CALLER_DIR="$(pwd)"

if [ "${OUTFILE:-}" ]; then
  case "${OUTFILE}" in
    /*) : ;;
    *) OUTFILE="${CALLER_DIR}/${OUTFILE}" ;;
  esac
else
  OUTFILE="${CALLER_DIR}/dist/muzzle-client-go"
fi

GO_BIN="${GO_BIN:-$(command -v go 2>/dev/null || echo "${HOME}/.local/go/bin/go")}"

# Map the bun target names used by the server to GOOS/GOARCH.
case "${BUILD_TARGET:-}" in
  "") GOOS_TARGET="" ; GOARCH_TARGET="" ;;
  bun-linux-x64) GOOS_TARGET="linux" ; GOARCH_TARGET="amd64" ;;
  bun-linux-arm64) GOOS_TARGET="linux" ; GOARCH_TARGET="arm64" ;;
  bun-darwin-x64) GOOS_TARGET="darwin" ; GOARCH_TARGET="amd64" ;;
  bun-darwin-arm64) GOOS_TARGET="darwin" ; GOARCH_TARGET="arm64" ;;
  bun-windows-x64) GOOS_TARGET="windows" ; GOARCH_TARGET="amd64" ;;
  */*) GOOS_TARGET="${BUILD_TARGET%%/*}" ; GOARCH_TARGET="${BUILD_TARGET##*/}" ;;
  *) echo "unsupported BUILD_TARGET: ${BUILD_TARGET} (use bun-* or GOOS/GOARCH)" >&2 ; exit 2 ;;
esac

LDFLAGS="-s -w"
if [ -n "${BASE_URL:-}" ]; then
  LDFLAGS="${LDFLAGS} -X main.embeddedBaseURL=${BASE_URL}"
fi
if [ -n "${TOKEN:-}" ]; then
  LDFLAGS="${LDFLAGS} -X main.embeddedToken=${TOKEN}"
fi

mkdir -p "$(dirname -- "${OUTFILE}")"

cd "${SCRIPT_DIR}"

if [ -n "${GOOS_TARGET}" ]; then
  CGO_ENABLED=0 GOOS="${GOOS_TARGET}" GOARCH="${GOARCH_TARGET}" \
    "${GO_BIN}" build -trimpath -buildvcs=false -ldflags "${LDFLAGS}" -o "${OUTFILE}" .
else
  CGO_ENABLED=0 "${GO_BIN}" build -trimpath -buildvcs=false -ldflags "${LDFLAGS}" -o "${OUTFILE}" .
fi
