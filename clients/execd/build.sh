#!/usr/bin/env sh
set -eu

# Host-level root executor. Unlike clients/basic this binary embeds no
# configuration and no secrets: every path is a root-owned file under
# /etc/muzzle, passed on the command line by the systemd unit.
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ENTRYPOINT="${SCRIPT_DIR}/src/index.ts"
OUTFILE="${OUTFILE:-dist/muzzle-execd}"
BUN_BIN="${BUN_BIN:-$(command -v bun 2>/dev/null || echo "${HOME}/.bun/bin/bun")}"

# The execd's own SemVer (version.txt next to this script) is embedded into the
# binary: `src/version.ts` reads the literal `process.env.MUZZLE_EXECD_VERSION`,
# which `--env=` inlines at compile time, so `muzzle-execd --version` prints it
# with no repository next to the artifact.
EXECD_VERSION="$(tr -d '[:space:]' < "${SCRIPT_DIR}/version.txt")"
if [ -z "${EXECD_VERSION}" ]; then
  echo "clients/execd/version.txt is empty" >&2
  exit 1
fi
export MUZZLE_EXECD_VERSION="${EXECD_VERSION}"

set -- "${BUN_BIN}" build --compile \
  --no-compile-autoload-dotenv \
  --no-compile-autoload-bunfig \
  --env="MUZZLE_EXECD_*" \
  "${ENTRYPOINT}"

if [ -n "${BUILD_TARGET:-}" ]; then
  set -- "$@" --target="${BUILD_TARGET}"
fi

set -- "$@" --outfile "${OUTFILE}"

"$@"
