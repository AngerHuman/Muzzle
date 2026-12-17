#!/usr/bin/env sh
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
BUILD_DIR="${SCRIPT_DIR}/.build"
CXX="${CXX:-c++}"

mkdir -p "${BUILD_DIR}"

"${CXX}" -std=c++20 -O2 -Wall -Wextra \
  -I"${SCRIPT_DIR}" \
  "${SCRIPT_DIR}/tests.cpp" \
  "${SCRIPT_DIR}/framing.cpp" \
  "${SCRIPT_DIR}/util.cpp" \
  -o "${BUILD_DIR}/tests"

"${BUILD_DIR}/tests"
