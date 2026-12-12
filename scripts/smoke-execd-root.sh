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
[ -x "${BIN}" ] || "${REPO}/clients/execd/build.sh"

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
}
trap cleanup EXIT

# --- throwaway Ed25519 grant key (pretend Hub) --------------------------------
openssl genpkey -algorithm ed25519 -out "${CONF}/grant-key.pem" 2>/dev/null
openssl pkey -in "${CONF}/grant-key.pem" -pubout -out "${CONF}/grant-pub.pem" 2>/dev/null
KID="$(openssl pkey -pubin -in "${CONF}/grant-pub.pem" -outform DER | sha256sum | cut -c1-16)"
UNAME="$(realpath "$(command -v uname)")"
SLEEP="$(realpath "$(command -v sleep)")"

cat >"${CONF}/executor.json" <<JSON
{
  "v": 1,
  "hostId": "host_smoke_0001",
  "socketPath": "${WORK}/exec.sock",
  "socketGroup": "${SMOKE_GROUP}",
  "jtiDbPath": "${STATE}/jti.db",
  "allowedUids": [${SMOKE_UID}],
  "maxGrantTtlSec": 60,
  "clockSkewSec": 5,
  "maxConcurrentExecs": 2,
  "maxConcurrentPerUid": 1,
  "defaultTimeoutMs": 10000,
  "maxTimeoutMs": 60000,
  "maxOutputBytes": 65536,
  "useSystemdScope": ${SMOKE_SCOPE:-false}
}
JSON

cat >"${CONF}/sudo-policy.json" <<JSON
{
  "v": 1,
  "allowedExclaves": ["ex_smoke"],
  "profiles": [
    {
      "name": "uname",
      "execPath": "${UNAME}",
      "argv": [ { "literal": "-a" } ],
      "allowedCwd": ["/"],
      "runAsUid": ${SMOKE_UID},
      "runAsGid": ${SMOKE_GID},
      "env": {},
      "maxTimeoutMs": 30000,
      "maxOutputBytes": 65536
    },
    {
      "name": "sleep",
      "execPath": "${SLEEP}",
      "argv": [],
      "rest": { "regex": "^[0-9]+$", "maxItems": 1 },
      "allowedCwd": ["/"],
      "runAsUid": ${SMOKE_UID},
      "runAsGid": ${SMOKE_GID},
      "env": {},
      "maxTimeoutMs": 30000,
      "maxOutputBytes": 4096
    }
  ]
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
chown root:root "${CONF}"/*.json "${CONF}"/*.pem

"${BIN}" --check-config \
  --config "${CONF}/executor.json" \
  --keys "${CONF}/grant-keys.json" \
  --policy "${CONF}/sudo-policy.json"

"${BIN}" \
  --config "${CONF}/executor.json" \
  --keys "${CONF}/grant-keys.json" \
  --policy "${CONF}/sudo-policy.json" \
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
  --profile "uname" \
  --run-as-uid "${SMOKE_UID}" \
  --run-as-gid "${SMOKE_GID}"

kill -TERM "${SERVER_PID}"
wait "${SERVER_PID}" || true
SERVER_PID=""

echo "SMOKE ROOT PASS (scope=${SMOKE_SCOPE:-false})"
