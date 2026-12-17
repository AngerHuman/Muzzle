# Muzzle documentation index

Start here to find the live protocol contract, design records, operational
runbooks, and workspace guides for Muzzle.

## Current (live) docs

| Doc                                                  | What it is                                                                                                      |
| ---------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| [`../README.md`](../README.md)                       | Project overview: quick start, repository map, commands, terminology                                            |
| [`design/muzzle-tunnel.md`](design/muzzle-tunnel.md) | **The** wire protocol contract: v2 exclave ↔ Hub tunnel (codec in `packages/wire`, kernel in `packages/tunnel`) |
| [`design/sudo-gate.md`](design/sudo-gate.md)         | Sudo Gate v2 design: host root executor, signed one-shot grants, gate states, key rotation                      |
| [`design/self-update.md`](design/self-update.md)     | Self-update: per-exclave artifacts, dual fingerprint, staged activation under the same pid, rollback            |
| [`ops/sudo-execd.md`](ops/sudo-execd.md)             | `muzzle-execd` operator runbook: install, `/etc/muzzle` config, signing-key backup, diagnostics                 |
| [`versioning.md`](versioning.md)                     | The one product SemVer: `version.txt` SSOT, release-please flow, what is _not_ a version                        |
| [`cert-rotation.md`](cert-rotation.md)               | Server certificate rotation runbook (multi-pin, rotation gate)                                                  |
| [`../server/README.md`](../server/README.md)         | Server internals: architecture, config, auth, REST API, WS, SQLite, build                                       |
| [`../web/README.md`](../web/README.md)               | Web console: pages, API, auth, dev/build                                                                        |

Design docs live in `docs/design/` next to `muzzle-tunnel.md`. Operational
runbooks live in `docs/ops/`, while [`cert-rotation.md`](cert-rotation.md) sits
at the top level (`docs/cert-rotation.md`), not inside `docs/ops/`. The
`sudo-phase-*.md` plans and
[`design/spike-fexecve-result.md`](design/spike-fexecve-result.md) in
`docs/design/` are the historical implementation record of the sudo feature and
the `fexecve`/`systemd-run` spike — read them for history; the live behavior is
in [`design/sudo-gate.md`](design/sudo-gate.md) and the code.

## Historical / archive

[`archive/`](archive/) holds superseded plans and historical documents — read them
for history only, never as current behavior. This includes
[`archive/protocol-v1.md`](archive/protocol-v1.md) (the removed v1 wire — the live
contract is [`design/muzzle-tunnel.md`](design/muzzle-tunnel.md)).

`docs/audit/` contained the one-off audit reports (2026-12) that motivated the
docs cleanup; they were removed after the cleanup landed — the history lives in
git.

## Rules

- New design docs go to `docs/design/`; operational runbooks go to
  `docs/ops/`; reference material goes to `docs/reference/` (create it if
  needed).
- Do **not** create `plan-*` files in the `docs/` root anymore — plans are
  historical and belong in `docs/archive/`.
- For protocol facts cite `docs/design/muzzle-tunnel.md` + `packages/wire/src` +
  server code — never anything under `docs/archive/`.
