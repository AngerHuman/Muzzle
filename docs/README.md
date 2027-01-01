# Muzzle documentation index

Start here to find the live protocol contract, design records, operational
runbooks, and workspace guides for Muzzle.

## Current (live) docs

| Doc                                                                            | What it is                                                                                                                                                                      |
| ------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`../README.md`](../README.md)                                                 | Project overview: quick start, repository map, commands, terminology                                                                                                            |
| [`design/muzzle-tunnel.md`](design/muzzle-tunnel.md)                           | **The** wire protocol contract: v2 exclave ↔ Hub tunnel (codec in `packages/wire`, kernel in `packages/tunnel`)                                                                 |
| [`design/sudo-gate.md`](design/sudo-gate.md)                                   | Sudo Gate v2 design: host root executor, signed one-shot grants, gate states, key rotation                                                                                      |
| [`design/operations.md`](design/operations.md)                                 | The unified operations plane (0.10.0): state machine, idempotency, two-phase claim, wire ops, limits, schema v2                                                                 |
| [`design/capability.md`](design/capability.md)                                 | The capability policy evaluator (0.10.0): allow/deny/require_approval, the static rules, the approval flows, CSRF/CSWSH                                                         |
| [`design/self-update.md`](design/self-update.md)                               | Self-update: per-exclave artifacts, dual fingerprint, staged activation under the same pid, rollback                                                                            |
| [`design/navigator.md`](design/navigator.md)                                   | Browser runtime: Camoucat navigator container behind a loopback CONNECT proxy, per-stream TLS egress (READY pool), `browser.*` ops (ticket `bafyrei…`)                          |
| [`design/hitp-browser-takeover.md`](design/hitp-browser-takeover.md)           | HITP Phase 1: operator live view + exclusive human takeover (web console `/browser`), auth/tickets, zero-leak threat model, recording suppression, limits                       |
| [`design/navigator-egress-transport.md`](design/navigator-egress-transport.md) | ADR: navigator egress transport selection — per-stream TLS + READY pool chosen over gateway/mux variants                                                                        |
| [`design/secret-encryption-at-rest.md`](design/secret-encryption-at-rest.md)   | 0.10.9 T23: envelope encryption of `secret_values.data` / `secret_sources.config_json`, KEK bootstrap, fail-closed behavior, migration, rotation, backup guidance               |
| [`ops/sudo-execd.md`](ops/sudo-execd.md)                                       | `muzzle-execd` operator runbook: install, `/etc/muzzle` config, signing-key backup, diagnostics                                                                                 |
| [`ops/docker-deployment.md`](ops/docker-deployment.md)                         | Hub container hardening (0.10.9 T25): non-root runtime, root-owned `./data` migration, compose knobs, write paths, startup gates, KEK interplay, smoke test                     |
| [`ops/upgrade-0.10.9.md`](ops/upgrade-0.10.9.md)                               | 0.10.9 upgrade note: KEK setup/rotation, downgrade warning, non-root Docker migration, navigator quotas/per-session uid opt-in, T29 threat model                                |
| [`ops/upgrade-0.10.10.md`](ops/upgrade-0.10.10.md)                             | 0.10.10 upgrade note: CSR enrollment replaces embedded exclave keys (T24b), legacy migration path, mechanical invariant gates + coverage ratchet (T9b), browser-e2e CI decision |
| [`versioning.md`](versioning.md)                                               | The one product SemVer: `version.txt` SSOT, release-please flow, what is _not_ a version                                                                                        |
| [`cert-rotation.md`](cert-rotation.md)                                         | Server certificate rotation runbook (multi-pin, rotation gate)                                                                                                                  |
| [`../server/README.md`](../server/README.md)                                   | Server internals: architecture, config, auth, REST API, WS, SQLite, build                                                                                                       |
| [`../web/README.md`](../web/README.md)                                         | Web console: pages, API, auth, dev/build                                                                                                                                        |

Design docs live in `docs/design/` next to `muzzle-tunnel.md`. Operational
runbooks live in `docs/ops/`, while [`cert-rotation.md`](cert-rotation.md) sits
at the top level (`docs/cert-rotation.md`), not inside `docs/ops/`.

## Historical / archive

[`archive/`](archive/) holds superseded plans and historical documents — read them
for history only, never as current behavior.

## Rules

- New design docs go to `docs/design/`; operational runbooks go to
  `docs/ops/`; reference material goes to `docs/reference/` (create it if
  needed).
- Do **not** create `plan-*` files in the `docs/` root anymore — plans are
  historical and belong in `docs/archive/`.
- For protocol facts cite `docs/design/muzzle-tunnel.md` + `packages/wire/src` +
  server code — never anything under `docs/archive/`.
