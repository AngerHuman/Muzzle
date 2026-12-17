#!/usr/bin/env sh
# Drop-in replacement for clients/basic/build.sh.
#
# Accepts the same environment contract:
#   BASE_URL, TOKEN   – baked into the binary at compile time (via build.rs)
#   OUTFILE           – where to put the resulting binary
#   BUILD_TARGET      – bun-style target name (bun-linux-x64, …) or a rust triple
#   CARGO_BIN         – cargo executable (defaults to `cargo` from PATH)
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
CALLER_DIR="$(pwd)"

if [ "${OUTFILE:-}" ]; then
  case "${OUTFILE}" in
    /*) : ;;
    *) OUTFILE="${CALLER_DIR}/${OUTFILE}" ;;
  esac
else
  OUTFILE="${CALLER_DIR}/dist/muzzle-client-rust"
fi

CARGO_BIN="${CARGO_BIN:-$(command -v cargo 2>/dev/null || echo "${HOME}/.cargo/bin/cargo")}"

# Map the bun target names used by the server to rust triples. Anything else is
# treated as a rust triple and passed through unchanged.
case "${BUILD_TARGET:-}" in
  "") RUST_TARGET="" ;;
  bun-linux-x64) RUST_TARGET="x86_64-unknown-linux-musl" ;;
  bun-linux-arm64) RUST_TARGET="aarch64-unknown-linux-musl" ;;
  bun-darwin-x64) RUST_TARGET="x86_64-apple-darwin" ;;
  bun-darwin-arm64) RUST_TARGET="aarch64-apple-darwin" ;;
  bun-windows-x64) RUST_TARGET="x86_64-pc-windows-gnu" ;;
  *) RUST_TARGET="${BUILD_TARGET}" ;;
esac

set -- "${CARGO_BIN}" build --release --manifest-path "${SCRIPT_DIR}/Cargo.toml"

if [ -n "${RUST_TARGET}" ]; then
  set -- "$@" --target "${RUST_TARGET}"
fi

"$@"

if [ -n "${RUST_TARGET}" ]; then
  BUILT="${SCRIPT_DIR}/target/${RUST_TARGET}/release/muzzle-client-rust"
else
  BUILT="${SCRIPT_DIR}/target/release/muzzle-client-rust"
fi

mkdir -p "$(dirname -- "${OUTFILE}")"
cp "${BUILT}" "${OUTFILE}"
