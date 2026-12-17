#!/usr/bin/env sh
# Drop-in replacement for clients/basic/build.sh.
#
# Accepts the same environment contract:
#   BASE_URL, TOKEN   – baked into the binary at compile time
#   OUTFILE           – where to put the resulting binary
#   BUILD_TARGET      – bun-style target name (bun-linux-x64, …) or a zig triple
#   ZIG_BIN           – zig executable (defaults to `zig` from PATH)
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
CALLER_DIR="$(pwd)"

if [ "${OUTFILE:-}" ]; then
  case "${OUTFILE}" in
    /*) : ;;
    *) OUTFILE="${CALLER_DIR}/${OUTFILE}" ;;
  esac
else
  OUTFILE="${CALLER_DIR}/dist/muzzle-client-zig"
fi

ZIG_BIN="${ZIG_BIN:-$(command -v zig 2>/dev/null || echo "${HOME}/.local/bin/zig")}"
PREFIX="${SCRIPT_DIR}/.zig-out"

cd "${SCRIPT_DIR}"

# Map the bun target names used by the server to zig triples. Anything else is
# treated as a zig triple and passed through unchanged.
case "${BUILD_TARGET:-}" in
  "") ZIG_TARGET="" ;;
  bun-linux-x64) ZIG_TARGET="x86_64-linux-musl" ;;
  bun-linux-arm64) ZIG_TARGET="aarch64-linux-musl" ;;
  bun-darwin-x64) ZIG_TARGET="x86_64-macos" ;;
  bun-darwin-arm64) ZIG_TARGET="aarch64-macos" ;;
  bun-windows-x64) ZIG_TARGET="x86_64-windows" ;;
  *) ZIG_TARGET="${BUILD_TARGET}" ;;
esac

set -- "${ZIG_BIN}" build --prefix "${PREFIX}" -Doptimize=small -Dstrip=true

if [ -n "${BASE_URL:-}" ]; then
  set -- "$@" -Dbase-url="${BASE_URL}"
fi

if [ -n "${TOKEN:-}" ]; then
  set -- "$@" -Dtoken="${TOKEN}"
fi

if [ -n "${ZIG_TARGET}" ]; then
  set -- "$@" -Dtarget="${ZIG_TARGET}"
fi

"$@"

mkdir -p "$(dirname -- "${OUTFILE}")"
cp "${PREFIX}/bin/muzzle-client-zig" "${OUTFILE}"

if [ "$(uname -s)" = "Darwin" ] && command -v codesign >/dev/null 2>&1; then
  codesign --force --sign - "${OUTFILE}" >/dev/null 2>&1 || true
fi
