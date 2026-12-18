#!/usr/bin/env bash
# Root smoke test for muzzle-execd (Phase 2 step 2.6). Must run as root:
#
#   sudo ./scripts/smoke-execd-root.sh     # or: bun run smoke:execd-root
#
# SMOKE_USER defaults to SUDO_USER (the invoking login); set it explicitly
# to drive the client from a different uid.
# It creates throwaway root-owned config under a temp dir, starts the real
# binary, then runs the client as SMOKE_USER so SO_PEERCRED has to distinguish
# two uids for real. Nothing outside the temp dir is modified.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "run as root (sudo)" >&2
  exit 1
fi

SMOKE_USER="${SMOKE_USER:-${SUDO_USER:-}}"
if [ -z "${SMOKE_USER}" ] || [ "${SMOKE_USER}" = "root" ]; then
  echo "set SMOKE_USER to a non-root login (defaults to SUDO_USER)" >&2
  exit 1
fi

REPO="$(cd "$(dirname "$0")/.." && pwd)"
SMOKE_HOME="$(getent passwd "${SMOKE_USER}" | cut -d: -f6)"
BUN="${BUN:-$(command -v bun 2>/dev/null || true)}"
[ -n "${BUN}" ] || BUN="${SMOKE_HOME}/.bun/bin/bun"
[ -x "${BUN}" ] || { echo "bun not found (set BUN=...)" >&2; exit 1; }
BIN="${EXECD_BIN:-${REPO}/dist/muzzle-execd}"
SHIM_SRC="${EXECD_SHIM:-${REPO}/dist/muzzle-execd-shim}"
[ -x "${BIN}" ] && [ -x "${SHIM_SRC}" ] || "${REPO}/clients/execd/build.sh"

SMOKE_UID="$(id -u "${SMOKE_USER}")"
SMOKE_GID="$(id -g "${SMOKE_USER}")"
SMOKE_GROUP="$(id -gn "${SMOKE_USER}")"

WORK="$(mktemp -d /tmp/muzzle-execd-smoke.XXXXXX)"
CONF="${WORK}/etc"
STATE="${WORK}/state"
mkdir -p "${CONF}" "${STATE}"
chmod 0755 "${WORK}" "${CONF}"
chmod 0700 "${STATE}"

cleanup() {
  if [ -n "${SERVER_PID:-}" ] && kill -0 "${SERVER_PID}" 2>/dev/null; then
    kill -TERM "${SERVER_PID}" 2>/dev/null || true
    wait "${SERVER_PID}" 2>/dev/null || true
  fi
  if [ "${SMOKE_KEEP:-0}" = "1" ]; then echo "kept ${WORK}" >&2; else rm -rf "${WORK}"; fi
  if [ -n "${SHIM_DIR:-}" ] && [ "${SMOKE_KEEP:-0}" != "1" ]; then rm -rf "${SHIM_DIR}"; fi
}
trap cleanup EXIT

# --- throwaway Ed25519 grant key (pretend Hub) --------------------------------
openssl genpkey -algorithm ed25519 -out "${CONF}/grant-key.pem" 2>/dev/null
openssl pkey -in "${CONF}/grant-key.pem" -pubout -out "${CONF}/grant-pub.pem" 2>/dev/null
KID="$(openssl pkey -pubin -in "${CONF}/grant-pub.pem" -outform DER | sha256sum | cut -c1-16)"
cat >"${STATE}/host.json" <<JSON
{
  "v": 1,
  "hostId": "host_smoke_0001",
  "allowedUids": [${SMOKE_UID}],
  "allowedExclaves": ["ex_smoke"]
}
JSON

# Write grant-keys.json through bun so the PEM's newlines are JSON-escaped
# correctly (no jq dependency, no hand-rolled quoting).
"${BUN}" -e "
const fs = require('node:fs');
const path = '${CONF}/grant-keys.json';
const pem = fs.readFileSync('${CONF}/grant-pub.pem', 'utf8');
fs.writeFileSync(path, JSON.stringify({ v: 1, keys: [{ kid: '${KID}', alg: 'ed25519', pubPem: pem }] }, null, 2) + '\n');
"

chmod 0644 "${CONF}"/*.json "${CONF}"/*.pem
chown root:root "${CONF}"/*.json "${CONF}"/*.pem "${STATE}/host.json"
chmod 0644 "${STATE}/host.json"

# The daemon fails closed without a trustworthy fd-exec shim: root-owned,
# non-writable, and on a root-owned non-writable path chain (fdexec.ts
# assertShimUsable refuses /tmp). Stage it in a root-owned directory under a
# safe parent — only the root daemon ever reads it, so the smoke user never
# needs to traverse it.
SHIM_DIR=""
for parent in /var/lib /opt /usr/local/lib /root; do
  if [ -d "${parent}" ] && [ "$(stat -c %u "${parent}")" = "0" ] \
     && [ -z "$(find "${parent}" -maxdepth 0 -perm /022 -print -quit 2>/dev/null)" ]; then
    SHIM_DIR="$(mktemp -d "${parent}/muzzle-execd-smoke-shim.XXXXXX")"
    break
  fi
done
[ -n "${SHIM_DIR}" ] || { echo "no root-owned non-writable parent directory for the shim" >&2; exit 1; }
# 0755, not mktemp's 0700: the daemon setuids to the payload uid BEFORE
# exec'ing the shim, so every run-as uid must be able to traverse the dir
# (root-owned and non-writable still satisfies the chain rule — the same
# shape as /usr/local/sbin in production).
chmod 0755 "${SHIM_DIR}"
SHIM="${SHIM_DIR}/muzzle-execd-shim"
cp "${SHIM_SRC}" "${SHIM}"
chown root:root "${SHIM}"
chmod 0755 "${SHIM}"

"${BIN}" \
  --host "${STATE}/host.json" \
  --keys "${CONF}/grant-keys.json" \
  --socket "${WORK}/exec.sock" \
  --socket-group "${SMOKE_GROUP}" \
  --jti "${STATE}/jti.db" \
  --shim "${SHIM}" \
  >"${WORK}/execd.log" 2>&1 &
SERVER_PID=$!

for _ in $(seq 1 50); do
  [ -S "${WORK}/exec.sock" ] && break
  sleep 0.1
done
if [ ! -S "${WORK}/exec.sock" ]; then
  echo "execd did not open its socket" >&2
  cat "${WORK}/execd.log" >&2
  exit 1
fi

echo "execd running as root; client as ${SMOKE_USER} (uid ${SMOKE_UID})"

sudo -u "${SMOKE_USER}" env \
  "${BUN}" "${REPO}/scripts/smoke-execd-client.ts" \
  --socket "${WORK}/exec.sock" \
  --key "${CONF}/grant-key.pem" \
  --kid "${KID}" \
  --uid "${SMOKE_UID}" \
  --gid "${SMOKE_GID}" \
  --host-id "host_smoke_0001" \
  --exclave-id "ex_smoke" \
  --run-as-uid "${SMOKE_UID}" \
  --run-as-gid "${SMOKE_GID}"

kill -TERM "${SERVER_PID}"
wait "${SERVER_PID}" || true
SERVER_PID=""

echo "SMOKE ROOT PASS"
