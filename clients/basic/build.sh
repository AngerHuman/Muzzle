#!/usr/bin/env sh
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ENTRYPOINT="${SCRIPT_DIR}/src/index.ts"
OUTFILE="${OUTFILE:-dist/muzzle-exclave}"
BUN_BIN="${BUN_BIN:-$(command -v bun 2>/dev/null || echo "${HOME}/.bun/bin/bun")}"

if [ -n "${BASE_URL:-}" ] && [ -z "${MUZZLE_EMBED_BASE_URL:-}" ]; then
  export MUZZLE_EMBED_BASE_URL="${BASE_URL}"
fi

if [ -n "${TOKEN:-}" ] && [ -z "${MUZZLE_EMBED_TOKEN:-}" ]; then
  export MUZZLE_EMBED_TOKEN="${TOKEN}"
fi

set -- "${BUN_BIN}" build --compile \
  --no-compile-autoload-dotenv \
  --no-compile-autoload-bunfig \
  --env="MUZZLE_EMBED_*" \
  "${ENTRYPOINT}"

if [ -n "${BUILD_TARGET:-}" ]; then
  set -- "$@" --target="${BUILD_TARGET}"
fi

set -- "$@" --outfile "${OUTFILE}"

"$@"

if [ "$(uname -s)" = "Darwin" ] && command -v codesign >/dev/null 2>&1; then
  codesign --force --sign - "${OUTFILE}" >/dev/null 2>&1 || true
fi
