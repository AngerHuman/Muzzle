#!/usr/bin/env sh
set -eu

# Host-level root executor. Unlike clients/basic this binary embeds no
# configuration and no secrets: every path is a root-owned file under
# /etc/muzzle, passed on the command line by the systemd unit.
#
# Two artifacts are produced (the daemon fails closed at exec time without
# the shim, so a release must publish both):
#   dist/muzzle-execd        the compiled Bun daemon   (BUILD_DAEMON=0 skips)
#   dist/muzzle-execd-shim   the static fd-exec shim    (BUILD_SHIM=0 skips)
# Both paths are overridable (OUTFILE / SHIM_OUTFILE) so a release workflow can
# build per-target assets side by side without one build overwriting another.
# Both artifacts are built to temporary names and moved into place only when
# BOTH succeeded, so a failed build never leaves a mismatched pair (a new
# daemon without its shim, or vice versa) sitting in the output directory.
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ENTRYPOINT="${SCRIPT_DIR}/src/index.ts"
OUTFILE="${OUTFILE:-dist/muzzle-execd}"
BUN_BIN="${BUN_BIN:-$(command -v bun 2>/dev/null || echo "${HOME}/.bun/bin/bun")}"

# The execd's own SemVer (version.txt next to this script) is embedded into the
# binary: `src/version.ts` reads the literal `process.env.MUZZLE_EXECD_VERSION`,
# which `--env=` inlines at compile time, so `muzzle-execd --version` prints it
# with no repository next to the artifact. The value MUST keep the `*` prefix
# form: bun's `--env` accepts only `inline`, `disable` or a prefix ending in
# `*`, so an exact-key `--env="MUZZLE_EXECD_VERSION"` fails the build (verified
# on Bun 1.4.5). Only MUZZLE_EXECD_VERSION is read in the tree today, so the
# prefix inlines exactly that one key. The shim is stamped with the SAME
# version — the installer refuses a pair whose versions differ.
EXECD_VERSION="$(tr -d '[:space:]' < "${SCRIPT_DIR}/version.txt")"
if [ -z "${EXECD_VERSION}" ]; then
  echo "clients/execd/version.txt is empty" >&2
  exit 1
fi
export MUZZLE_EXECD_VERSION="${EXECD_VERSION}"

DAEMON_TMP=""
SHIM_TMP=""
cleanup() {
  # On any failure the staged temporaries are removed; after a successful
  # move they no longer exist, so this is a no-op on the success path.
  [ -z "${DAEMON_TMP}" ] || rm -f "${DAEMON_TMP}"
  [ -z "${SHIM_TMP}" ] || rm -f "${SHIM_TMP}"
}
trap cleanup EXIT

if [ "${BUILD_DAEMON:-1}" = "1" ]; then
  mkdir -p "$(dirname "${OUTFILE}")"
  DAEMON_TMP="${OUTFILE}.tmp-$$"
  set -- "${BUN_BIN}" build --compile \
    --no-compile-autoload-dotenv \
    --no-compile-autoload-bunfig \
    --env="MUZZLE_EXECD_*" \
    "${ENTRYPOINT}"

  if [ -n "${BUILD_TARGET:-}" ]; then
    set -- "$@" --target="${BUILD_TARGET}"
  fi

  set -- "$@" --outfile "${DAEMON_TMP}"

  "$@"
fi

# --- the fd-exec shim (second installed artifact) --------------------------------
#
# muzzle-execd now execs every payload through the shim: the verified binary's
# O_PATH descriptor rides to the child as fd 3 and the shim execs that
# descriptor, never a path (docs/design/spike-fexecve-result.md).
#
# The shim is a tiny static C binary: musl-gcc preferred (no runtime deps),
# any cc with working -static accepted. ARCH RULES (a wrong-arch shim would
# fail at exec time on the target host, so the build refuses to produce one):
#   - the expected arch comes from SHIM_ARCH, else BUILD_TARGET
#     (bun-linux-x64 -> x86_64, bun-linux-arm64 -> aarch64), else the host;
#     aliases are normalized (amd64/x64 -> x86_64, arm64 -> aarch64) and any
#     unrecognized architecture fails the build BEFORE compiling — the ELF
#     e_machine check below then always runs (no silent skip);
#   - a target arch different from the host REQUIRES SHIM_CC to name a cross
#     compiler (e.g. SHIM_CC="aarch64-linux-gnu-gcc -static") — otherwise the
#     build fails loudly instead of silently producing a host-arch shim;
#   - after compiling, the ELF e_machine of the output is checked against the
#     expected arch and a mismatch deletes the artifact and fails the build.
SHIM_SRC="${SCRIPT_DIR}/shim/execveat-shim.c"
SHIM_OUTFILE="${SHIM_OUTFILE:-$(dirname "${OUTFILE}")/muzzle-execd-shim}"

if [ "${BUILD_SHIM:-1}" = "1" ]; then
  mkdir -p "$(dirname "${SHIM_OUTFILE}")"
  SHIM_TMP="${SHIM_OUTFILE}.tmp-$$"
  host_arch() {
    case "$(uname -m)" in
      x86_64 | amd64) echo x86_64 ;;
      aarch64 | arm64) echo aarch64 ;;
      *) uname -m ;;
    esac
  }

  if [ -n "${SHIM_ARCH:-}" ]; then
    want_arch="${SHIM_ARCH}"
  else
    case "${BUILD_TARGET:-}" in
      *linux*x64*) want_arch=x86_64 ;;
      *linux*arm64*) want_arch=aarch64 ;;
      "") want_arch="$(host_arch)" ;;
      *)
        echo "cannot map BUILD_TARGET=${BUILD_TARGET} to a shim arch;" >&2
        echo "set SHIM_ARCH=x86_64 or SHIM_ARCH=aarch64 explicitly" >&2
        exit 1
        ;;
    esac
  fi

  # Normalize aliases and pin the expected ELF machine in ONE place: an
  # unrecognized architecture fails loudly HERE, before compiling, instead of
  # silently skipping the e_machine verification below (fail-closed — a
  # wrong-arch or unverifiable shim must never reach the output directory).
  case "${want_arch}" in
    x86_64 | amd64 | x64)
      want_arch=x86_64
      want_machine=62
      ;;
    aarch64 | arm64)
      want_arch=aarch64
      want_machine=183
      ;;
    *)
      echo "unknown shim architecture '${want_arch}' (from SHIM_ARCH/BUILD_TARGET);" >&2
      echo "expected x86_64 (aliases: amd64, x64) or aarch64 (alias: arm64)" >&2
      exit 1
      ;;
  esac
  host="$(host_arch)"

  SHIM_CC="${SHIM_CC:-}"
  if [ -z "${SHIM_CC}" ]; then
    if [ "${want_arch}" != "${host}" ]; then
      echo "BUILD_TARGET=${BUILD_TARGET:-<host>} needs a shim for ${want_arch} but this host is ${host}." >&2
      echo "set SHIM_CC to a cross compiler, e.g. SHIM_CC=\"aarch64-linux-gnu-gcc -static\"" >&2
      exit 1
    fi
    if command -v musl-gcc >/dev/null 2>&1; then
      SHIM_CC="musl-gcc -static"
    elif command -v cc >/dev/null 2>&1 && echo 'int main(void){return 0;}' | cc -static -x c - -o /dev/null 2>/dev/null; then
      SHIM_CC="cc -static"
    else
      echo "no static C compiler found for the fd-exec shim (set SHIM_CC=...)" >&2
      exit 1
    fi
  fi

  # shellcheck disable=SC2086
  ${SHIM_CC} -O2 -Wall -Wextra \
    -DMUZZLE_SHIM_VERSION="\"${EXECD_VERSION}\"" \
    -o "${SHIM_TMP}" "${SHIM_SRC}"
  ${SHIM_STRIP:-strip} "${SHIM_TMP}" 2>/dev/null || true
  chmod 0755 "${SHIM_TMP}"

  # ELF e_machine (offset 18, uint16 LE): 62 = x86-64, 183 = AArch64. Always
  # verified — want_machine is pinned by the arch case above, or the build
  # already failed there.
  machine="$(od -An -tu2 -j18 -N2 "${SHIM_TMP}" | tr -d '[:space:]')"
  if [ "${machine}" != "${want_machine}" ]; then
    echo "refusing to publish ${SHIM_OUTFILE}: ELF machine ${machine:-unknown}, expected ${want_machine} (${want_arch})" >&2
    exit 1
  fi
fi

# Both artifacts built and verified: move them into place as a pair. A failure
# above exits before this point and the trap removes the temporaries, so the
# output directory never holds half of a new pair.
if [ -n "${SHIM_TMP}" ]; then
  mv "${SHIM_TMP}" "${SHIM_OUTFILE}"
  SHIM_TMP=""
  echo "built ${SHIM_OUTFILE} (shim ${EXECD_VERSION}, ${want_arch})" >&2
fi
if [ -n "${DAEMON_TMP}" ]; then
  mv "${DAEMON_TMP}" "${OUTFILE}"
  DAEMON_TMP=""
fi
