#!/usr/bin/env sh
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ENTRYPOINT="${SCRIPT_DIR}/src/index.ts"
OUTFILE="${OUTFILE:-dist/muzzle-client}"
BUN_BIN="${BUN_BIN:-$(command -v bun 2>/dev/null || echo "${HOME}/.bun/bin/bun")}"

set -- "${BUN_BIN}" build --compile "${ENTRYPOINT}"

if [ -n "${BUILD_TARGET:-}" ]; then
  set -- "$@" --target="${BUILD_TARGET}"
fi

if [ -n "${BASE_URL:-}" ]; then
  set -- "$@" --define "process.env.BASE_URL=\"${BASE_URL}\""
fi

if [ -n "${TOKEN:-}" ]; then
  set -- "$@" --define "process.env.TOKEN=\"${TOKEN}\""
fi

set -- "$@" --outfile "${OUTFILE}"

"$@"

if [ "$(uname -s)" = "Darwin" ] && command -v codesign >/dev/null 2>&1; then
  codesign --force --sign - "${OUTFILE}" >/dev/null 2>&1 || true
fi
