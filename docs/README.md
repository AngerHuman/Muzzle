# Muzzle documentation index

## Current (live) docs

| Doc                                                  | What it is                                                                                                      |
| ---------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| [`../README.md`](../README.md)                       | Project overview: quick start, repository map, commands, terminology                                            |
| [`design/muzzle-tunnel.md`](design/muzzle-tunnel.md) | **The** wire protocol contract: v2 exclave ↔ hub tunnel (codec in `packages/wire`, kernel in `packages/tunnel`) |
| [`cert-rotation.md`](cert-rotation.md)               | Server certificate rotation runbook (multi-pin, rotation gate)                                                  |
| [`../server/README.md`](../server/README.md)         | Server internals: architecture, config, auth, REST API, WS, SQLite, build                                       |
| [`../web/README.md`](../web/README.md)               | Web console: pages, API, auth, dev/build                                                                        |

Upcoming `sudo-*` design docs go to `docs/design/`, next to `muzzle-tunnel.md`.

## Historical / archive

[`archive/`](archive/) holds superseded plans and historical documents — read them
for history only, never as current behavior. This includes
[`archive/protocol-v1.md`](archive/protocol-v1.md) (the removed v1 wire — the live
contract is [`design/muzzle-tunnel.md`](design/muzzle-tunnel.md)).

`docs/audit/` contained the one-off audit reports (2026-12) that motivated the
docs cleanup; they were removed after the cleanup landed — the history lives in
git.

## Rules

- New design docs go to `docs/design/`; reference material goes to `docs/reference/`
  (create it if needed).
- Do **not** create `plan-*` files in the `docs/` root anymore — plans are historical
  and belong in `docs/archive/`.
- For protocol facts cite `docs/design/muzzle-tunnel.md` + `packages/wire/src` +
  server code — never anything under `docs/archive/`.
