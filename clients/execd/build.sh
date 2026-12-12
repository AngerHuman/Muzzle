#!/usr/bin/env sh
set -eu

# Host-level root executor. Unlike clients/basic this binary embeds no
# configuration and no secrets: every path is a root-owned file under
# /etc/muzzle, passed on the command line by the systemd unit.
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ENTRYPOINT="${SCRIPT_DIR}/src/index.ts"
OUTFILE="${OUTFILE:-dist/muzzle-execd}"
BUN_BIN="${BUN_BIN:-$(command -v bun 2>/dev/null || echo "${HOME}/.bun/bin/bun")}"

set -- "${BUN_BIN}" build --compile \
  --no-compile-autoload-dotenv \
  --no-compile-autoload-bunfig \
  "${ENTRYPOINT}"

if [ -n "${BUILD_TARGET:-}" ]; then
  set -- "$@" --target="${BUILD_TARGET}"
fi

set -- "$@" --outfile "${OUTFILE}"

"$@"
