#!/usr/bin/env bash
# Test-only cert generation for the browser e2e suite egress path.
#
# Running the script directly generates the shared PKI into the target dir
# ($1, default ./e2e/.browser-state/certs), idempotently (existing files are kept):
#   ca.key / ca.crt                   POC root CA
#   gateway.key / gateway.crt         CN=gateway, SAN DNS:localhost,IP:127.0.0.1
#                                     (signed by the CA; the connector dials with
#                                     servername "localhost", TLSv1.3+)
#   target.key / target.crt           CN=login.poc.test, SAN DNS:login.poc.test
#                                     (signed by the CA)
#   navigator.key / navigator.crt     CN=navigator, SAN DNS:navigator,IP:127.0.0.1
#                                     (signed by the CA; P1-20 HTTPS control channel)
#
# Connector identities are NOT generated here: the e2e suite calls
#   gen_connector_cert <certs-dir> <exclaveId>
# per run (e.g. by sourcing this script), which creates
# connector-<exclaveId>.key / connector-<exclaveId>.crt with CN=<exclaveId>
# signed by the CA — the gateway checks peer cert CN === hello.exclaveId.
#
# Not for production.
set -euo pipefail

# Generate (or keep) the mTLS client identity for one exclave.
# Requires ca.crt/ca.key to already exist in the certs dir.
gen_connector_cert() {
  local dir="$1"
  local exclave_id="$2"
  local key="$dir/connector-$exclave_id.key"
  local crt="$dir/connector-$exclave_id.crt"
  local csr="$dir/connector-$exclave_id.csr"
  if [[ -f "$key" && -f "$crt" ]]; then
    echo "connector cert for $exclave_id already exists in $dir — skipping"
    return 0
  fi
  mkdir -p "$dir"
  openssl req -newkey rsa:2048 -keyout "$key" -out "$csr" -nodes \
    -subj "/CN=$exclave_id" 2>/dev/null
  openssl x509 -req -in "$csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" -CAcreateserial \
    -out "$crt" -days 30 2>/dev/null
  rm -f "$csr"
  echo "connector cert for $exclave_id written to $dir"
}

main() {
  local dir="${1:-./e2e/.browser-state/certs}"
  mkdir -p "$dir"

  if [[ ! -f "$dir/ca.crt" ]]; then
    openssl req -x509 -newkey rsa:2048 -keyout "$dir/ca.key" -out "$dir/ca.crt" -days 30 -nodes \
      -subj "/CN=poc-egress-ca" 2>/dev/null
  fi

  if [[ ! -f "$dir/gateway.crt" ]]; then
    openssl req -newkey rsa:2048 -keyout "$dir/gateway.key" -out "$dir/gateway.csr" -nodes \
      -subj "/CN=gateway" 2>/dev/null
    openssl x509 -req -in "$dir/gateway.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" \
      -CAcreateserial -out "$dir/gateway.crt" -days 30 \
      -extfile <(printf "subjectAltName=DNS:localhost,IP:127.0.0.1") 2>/dev/null
    rm -f "$dir/gateway.csr"
  fi

  if [[ ! -f "$dir/target.crt" ]]; then
    openssl req -newkey rsa:2048 -keyout "$dir/target.key" -out "$dir/target.csr" -nodes \
      -subj "/CN=login.poc.test" 2>/dev/null
    openssl x509 -req -in "$dir/target.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" \
      -CAcreateserial -out "$dir/target.crt" -days 30 \
      -extfile <(printf "subjectAltName=DNS:login.poc.test") 2>/dev/null
    rm -f "$dir/target.csr"
  fi

  # P1-20: navigator control channel TLS cert (HTTPS between Hub and navigator).
  if [[ ! -f "$dir/navigator.crt" ]]; then
    openssl req -newkey rsa:2048 -keyout "$dir/navigator.key" -out "$dir/navigator.csr" -nodes \
      -subj "/CN=navigator" 2>/dev/null
    openssl x509 -req -in "$dir/navigator.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" \
      -CAcreateserial -out "$dir/navigator.crt" -days 30 \
      -extfile <(printf "subjectAltName=DNS:navigator,DNS:localhost,IP:127.0.0.1") 2>/dev/null
    rm -f "$dir/navigator.csr"
  fi

  echo "certs written to $dir"
}

# When sourced, only define gen_connector_cert; when executed, run main.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
