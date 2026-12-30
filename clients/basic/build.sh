#!/usr/bin/env sh
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ENTRYPOINT="${SCRIPT_DIR}/src/index.ts"
OUTFILE="${OUTFILE:-dist/muzzle-exclave}"
BUN_BIN="${BUN_BIN:-$(command -v bun 2>/dev/null || echo "${HOME}/.bun/bin/bun")}"

if [ -n "${BASE_URL:-}" ] && [ -z "${MUZZLE_EMBED_BASE_URL:-}" ]; then
  export MUZZLE_EMBED_BASE_URL="${BASE_URL}"
fi

# 0.10.10: the Hub embeds MUZZLE_EMBED_ENROLL_TOKEN instead of a client private
# key by default (the binary enrolls its own keypair at first run); the legacy
# MUZZLE_EMBED_CLIENT_CERT/KEY embed stays behind the server's
# MUZZLE_EXCLAVE_LEGACY_EMBED. No change needed below: the --env="MUZZLE_EMBED_*"
# wildcard already inlines the new variable.

set -- "${BUN_BIN}" build --compile \
  --no-compile-autoload-dotenv \
  --no-compile-autoload-bunfig \
  --env="MUZZLE_EMBED_EXCLAVE_ID" \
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
