# Secretless client — working prototype

This is an executable illustration for [`docs/secretless-binary.md`](../../secretless-binary.md):
the client binary **contains no long-lived secrets**, and the
upstream credential remains on the broker at all times.

```text
build:      [ broker URL, broker public key, agent_id ]  ->  binary
first run:  binary -> admin: single-use pairing code (outside the binary)
pair:       client <-> broker: ECDH P-256 + HKDF -> session key (in RAM)
request:    client -> broker: HMAC(session, nonce|ts|body)
broker:     verifies MAC, TTL, replay, scope, budget -> Vault/KMS -> upstream
response:   result; the upstream credential is never returned
```

## Running

```bash
cd experiments/secretless
./test.sh
```

`test.sh` builds `dist/secretless-client` the same way as the production
Bun client (`bun build --compile`) and runs e2e checks.

## What is tested

| Check        | What it proves                                                                    |
| ------------ | --------------------------------------------------------------------------------- |
| Binary scan  | The client contains no upstream secret, admin secret, or broker private key       |
| Happy path   | The broker uses the secret server-side and never returns it to the client         |
| Replay       | Repeating the exact same request is rejected (`409`)                              |
| Tamper       | A tampered MAC is rejected (`401`)                                                |
| Expiry       | A request after the TTL is rejected (`401`)                                       |
| Revocation   | A live session is killed via the admin kill-switch (`403`)                        |
| Budget       | After exhausting the request limit, the session receives `429`                    |
| Scope        | An action outside the allowlist receives `403`                                    |
| Pairing code | The code is single-use: a second exchange with the same code receives `401`       |
| Pinning      | A client with the wrong broker public key refuses to operate                      |

Actual output on this machine:

```text
PASS  compiled client contains no upstream/admin secret and no server private key
PASS  happy path: broker uses the upstream credential server-side and never returns it
PASS  replay: the exact same request is rejected the second time
PASS  tamper: a modified request MAC is rejected
PASS  expiry: a request after the session TTL is rejected
PASS  revocation: the kill-switch rejects a live session
PASS  budget: a session is exhausted after its per-session request budget
PASS  scope: an action outside the allowlist is rejected
PASS  pairing code is single-use
PASS  pinning: a client with the wrong server public key refuses to continue

10/10 checks passed
```

## Files

- `server.ts` — broker: pairing, ECDH/HKDF, MAC verification, TTL, replay,
  budget, action allowlist, revoke, upstream secret only in server memory.
- `client.ts` — client: ephemeral ECDH key pair per process, broker signature
  pinning, per-request HMAC, key zeroization after use, no secrets in the
  artifact.
- `test.ts` — e2e scenarios and binary scan.
- `test.sh` — build + tests.

## Honest limitations of the prototype

This is an architectural model, not a production product:

1. **HTTP, not HTTPS.** In the demo, traffic goes over loopback. In production — TLS 1.3,
   pinning, mTLS/SPIFFE, and preferably channel binding (TLS exporter / DPoP).
2. **The pairing code is passed via env.** In the demo, this is convenient for testing. In
   production, the code is shown via WebUI/QR and entered by an admin, not baked into the build.
3. **The session key lives in RAM.** Root on the client machine can dump the
   process memory and steal the key for the duration of the TTL. This is a residual risk; it is reduced by
   TTL, revoke, budget, scope, auditing, and — radically — TPM/Secure Enclave, where
   the key is never exported at all (though an oracle remains: asking the chip to sign).
4. **The broker key is ephemeral in the demo.** In production, it is a persistent key in
   HSM/KMS, and its public half is embedded in the client (this is not a secret).
5. **The upstream secret lives in broker memory.** If the broker itself or
   root on it is compromised, the attacker gets the secret. Therefore, the broker is a
   trust boundary and must be hardened: KMS/HSM/Vault Transit, least
   privilege, auditing.
6. **No persistent identity.** In the demo, a key is created on each run, so
   pairing is needed every time. In production, the key is created once in TPM/
   Secure Enclave/OS keyring, and pairing happens once during installation.
7. **The tests are behavioral, not a formal proof.** They show that the
   claimed protocol properties hold on this code; they do not prove the
   absence of all conceivable attacks.

## Why this is better than an embedded `TOKEN`

The current `clients/basic` embeds the token via `--define process.env.TOKEN=...`.
Bun puts not only the value into the binary, but also the source text; check on the
built client:

```text
$ strings -a /tmp/opencode/muzzle-legacy-client | grep LEGACY_CANARY
  token = "LEGACY_CANARY_TOKEN_7f3a9c"
```

That is, no "reverse engineering" is needed — `strings` is enough. In the prototype,
there is no secret in the binary at all, and all that can be stolen at runtime is a
session key with a TTL, budget, scope, and instant revocation.
