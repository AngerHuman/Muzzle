#!/usr/bin/env bash
# Test-only cert generation for the browser e2e suite egress path.
#
# Running the script generates the shared PKI into the target dir
# ($1, default ./e2e/.browser-state/certs), idempotently (existing files are
# kept):
#   ca.key / ca.crt                   POC root CA
#   navigator.key / navigator.crt     CN=navigator, SAN DNS:navigator,
#                                     DNS:localhost, IP:127.0.0.1 (signed by
#                                     the CA). Serves BOTH the HTTPS control
#                                     channel (:9300) and the egress ingress
#                                     (:9444) — the ingress falls back to the
#                                     control identity when no separate
#                                     NAVIGATOR_EGRESS_TLS_KEY/CERT is set.
#   ingress.spki.pin                  "sha256/<base64>" SPKI pin of
#                                     navigator.crt — the value the e2e
#                                     harness passes to the Hub as
#                                     MUZZLE_BROWSER_EGRESS_INGRESS_SPKI_PINS
#                                     (a one-element list; the exclave agent
#                                     accepts the presented cert when its pin
#                                     is in the grant's ingressSpkiPins list).
#   target.key / target.crt           CN=login.poc.test, SAN DNS:login.poc.test
#                                     (signed by the CA)
#
# Not for production.
set -euo pipefail

main() {
  local dir="${1:-./e2e/.browser-state/certs}"
  mkdir -p "$dir"

  if [[ ! -f "$dir/ca.crt" ]]; then
    openssl req -x509 -newkey rsa:2048 -keyout "$dir/ca.key" -out "$dir/ca.crt" -days 30 -nodes \
      -subj "/CN=poc-egress-ca" 2>/dev/null
  fi

  # Navigator identity: control channel + egress ingress (shared cert; the
  # SPKI pin below is what the exclave pins on the ingress).
  if [[ ! -f "$dir/navigator.crt" ]]; then
    openssl req -newkey rsa:2048 -keyout "$dir/navigator.key" -out "$dir/navigator.csr" -nodes \
      -subj "/CN=navigator" 2>/dev/null
    openssl x509 -req -in "$dir/navigator.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" \
      -CAcreateserial -out "$dir/navigator.crt" -days 30 \
      -extfile <(printf "subjectAltName=DNS:navigator,DNS:localhost,IP:127.0.0.1") 2>/dev/null
    rm -f "$dir/navigator.csr"
  fi

  # RFC 7469 SPKI pin of the navigator certificate (survives cert reissue
  # with the same key). The e2e stack passes it to the Hub as a one-element
  # ingressSpkiPins list; rotation adds the next cert's pin to the list
  # before the cert swap (see docs/design/navigator.md).
  if [[ ! -f "$dir/ingress.spki.pin" ]]; then
    local pin
    pin="$(openssl x509 -in "$dir/navigator.crt" -pubkey -noout \
      | openssl pkey -pubin -outform DER 2>/dev/null \
      | openssl dgst -sha256 -binary | openssl base64)"
    printf 'sha256/%s' "$pin" > "$dir/ingress.spki.pin"
  fi

  if [[ ! -f "$dir/target.crt" ]]; then
    openssl req -newkey rsa:2048 -keyout "$dir/target.key" -out "$dir/target.csr" -nodes \
      -subj "/CN=login.poc.test" 2>/dev/null
    openssl x509 -req -in "$dir/target.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" \
      -CAcreateserial -out "$dir/target.crt" -days 30 \
      -extfile <(printf "subjectAltName=DNS:login.poc.test") 2>/dev/null
    rm -f "$dir/target.csr"
  fi

  # Private keys stay owner-only: the navigator entrypoint fails closed when
  # a TLS key source is readable by the browser uid (1001) — the secure copy
  # would not isolate a world-readable original.
  for key in ca.key navigator.key target.key; do
    [ -f "$dir/$key" ] && chmod 0600 "$dir/$key"
  done

  echo "certs written to $dir"
}

main "$@"
