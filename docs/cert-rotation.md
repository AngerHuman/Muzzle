# Server certificate rotation runbook

The exclave TCP+TLS channel (v2 wire — `docs/design/muzzle-tunnel.md`) pins the
**server certificate** inside every built binary. Rotating that certificate
without coordination turns into a fleet-wide `4402` (untrusted server). This
runbook rotates it safely using multi-pin (`MUZZLE_EMBED_SERVER_CERTS`) and the
rotation gate (`GET /api/exclaves/rotation-status`).

Server identity is matched by certificate fingerprint **or** SPKI pin
(RFC 7469), so a certificate reissued with the **same key** needs no client
redeploy at all — prefer reissuing with the same key when the algorithm is
unchanged.

**Same-key reissue is only possible with externally supplied certificates.**
The built-in generator (`server-cert.pem`/`server-key.pem` next to the DB,
or `createSelfSignedCert` without `keyPem`) always generates a **new** key,
so the SPKI pin changes and every pinned binary would need a rebuild. To
reissue with the same key, produce the certificate outside the built-in
generator and serve it via `MUZZLE_TLS_CERT_PATH`/`MUZZLE_TLS_KEY_PATH` —
e.g. `openssl req -x509 -new -key server-key.pem …`, or in-process with
`createSelfSignedCert({ …, keyPem })` from `@muzzle/protocol/x509`. This is
the **only** rotation path that requires no rebuild of the exclave binaries.

## Gate

`GET /api/exclaves/rotation-status` (admin auth) reports every non-revoked
exclave with `lastSeenAt` (stamped on each successful mTLS handshake),
`lastPinsHash` (the server-pin set the connected binary attested in
`ATTEST.pins`, hashed by `pinsHashOfFingerprints(attest.pins)`), `stale = now -
lastSeenAt > MUZZLE_ROTATION_WINDOW_MS` (default 24 h) and, when the query
carries `?pinsHash=<sha256 hex>`, `upgraded = lastPinsHash === pinsHash`.

There is no separate `pins` frame: the attestation rides in `ATTEST`
(`packages/wire/src/messages/handshake.ts:167-168`), and the Hub hashes it in
`onAttest` (`server/src/features/hub/ports-v2.ts:338`, calling
`pinsHashOfFingerprints` at `:344`). An empty pin set,
or a set that is not entirely sha256 hex, is dropped — `lastPinsHash` then
stays `null` and the gate stays red.

Two modes:

- **No `pinsHash`** — liveness only: `safeToRotate` is true when no exclave is
  stale. This cannot prove the fleet was upgraded; use it only to find dead
  exclaves.
- **With `pinsHash`** — the real rotation gate: `safeToRotate` is true only
  when every exclave is fresh **and** its last attestation carries exactly the
  expected pin set. An exclave that is online but still runs an old binary
  reports a different (or null) `lastPinsHash` and keeps the gate red —
  liveness alone would have waved it through.

The expected hash for the new binaries is order-independent and computable
offline from the PEMs:

```sh
bun -e 'import { pinsHashOfCerts } from "@muzzle/protocol/x509";
  const pems = ["old.pem", "new.pem"].map((f) => Bun.file(f).textSync());
  console.log(pinsHashOfCerts(pems));'
```

## Procedure

1. Generate the new server certificate (or point `MUZZLE_TLS_CERT_PATH` /
   `MUZZLE_TLS_KEY_PATH` at it), but **do not switch yet**.
2. Set `MUZZLE_EMBED_SERVER_CERTS=["<old PEM>", "<new PEM>"]` (JSON array) and
   rebuild **all** exclave binaries. Each binary now trusts both certificates.
   Compute `PINS_HASH = pinsHashOfCerts([old, new])` from those two PEMs.
3. Deploy the new binaries. Poll
   `GET /api/exclaves/rotation-status?pinsHash=$PINS_HASH` until
   `safeToRotate: true` — every exclave has connected within the window
   **with a binary carrying both pins**.
4. Switch the server to the new certificate and restart it.
5. After another full window, drop the old certificate from
   `MUZZLE_EMBED_SERVER_CERTS` and rebuild once more (optional cleanup).

## Failure modes

- A malformed `MUZZLE_EMBED_SERVER_CERTS` is reported at build time and at
  startup; the binary falls back to the single pin and warns — a lost rotation
  pin surfaces later as `4402`, so treat the warning as an error.
- If step 3 never reaches green, look at the per-exclave entries: `stale=true`
  means the exclave never connected within the window; `stale=false` but
  `upgraded=false` means it is online on an **old binary** — redeploy it
  before switching the server. (A `null` `lastPinsHash` means the last
  attestation carried no usable pin set: empty or malformed `ATTEST.pins`.)
- **Binaries predating the current wire cannot satisfy this gate at all — they
  never connect.** The previous transport was removed, so an old binary fails
  the frame handshake against a current server and never gets to `ATTEST`;
  such an exclave stays `stale=true` indefinitely. There is no intermediate
  build that bridges this: the cutover was hard, and the multi-pin runbook
  above only works within the current wire. The gate endpoint and
  `pinsHashOfCerts` are unaffected by that cutover — they compare pin sets of
  current binaries.
