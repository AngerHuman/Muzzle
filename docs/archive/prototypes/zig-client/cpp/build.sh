#!/usr/bin/env sh
# Drop-in replacement for clients/basic/build.sh.
#
# Accepts the same environment contract:
#   BASE_URL, TOKEN   – baked into the binary at compile time
#   OUTFILE           – where to put the resulting binary
#   BUILD_TARGET      – unsupported: C++ needs a cross toolchain/sysroot
#   CXX               – compiler (defaults to c++)
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
CALLER_DIR="$(pwd)"

if [ "${OUTFILE:-}" ]; then
  case "${OUTFILE}" in
    /*) : ;;
    *) OUTFILE="${CALLER_DIR}/${OUTFILE}" ;;
  esac
else
  OUTFILE="${CALLER_DIR}/dist/muzzle-client-cpp"
fi

if [ -n "${BUILD_TARGET:-}" ]; then
  echo "clients/cpp: cross-compilation is not supported (BUILD_TARGET=${BUILD_TARGET})" >&2
  exit 2
fi

CXX="${CXX:-c++}"
BUILD_DIR="${SCRIPT_DIR}/.build"

if ! command -v pkg-config >/dev/null 2>&1 || ! pkg-config --exists libcurl; then
  echo "clients/cpp: libcurl development package is required (libcurl4-openssl-dev)" >&2
  exit 2
fi

# nlohmann/json is header-only; the package ships only headers.
if [ ! -f /usr/include/nlohmann/json.hpp ] && [ ! -f /usr/local/include/nlohmann/json.hpp ]; then
  echo "clients/cpp: nlohmann-json headers are required (nlohmann-json3-dev)" >&2
  exit 2
fi

mkdir -p "${BUILD_DIR}"
printf '#pragma once\n#define MUZZLE_EMBEDDED_BASE_URL "%s"\n#define MUZZLE_EMBEDDED_TOKEN "%s"\n' \
  "${BASE_URL:-}" "${TOKEN:-}" > "${BUILD_DIR}/config_build.h"

mkdir -p "$(dirname -- "${OUTFILE}")"

# shellcheck disable=SC2086
"${CXX}" -std=c++20 -O2 -Wall -Wextra \
  -I"${BUILD_DIR}" -I"${SCRIPT_DIR}" \
  $(pkg-config --cflags libcurl) \
  "${SCRIPT_DIR}/main.cpp" \
  "${SCRIPT_DIR}/api.cpp" \
  "${SCRIPT_DIR}/tools.cpp" \
  "${SCRIPT_DIR}/framing.cpp" \
  "${SCRIPT_DIR}/util.cpp" \
  "${SCRIPT_DIR}/config.cpp" \
  -o "${OUTFILE}" \
  $(pkg-config --libs libcurl)
