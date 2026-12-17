# Secrets at rest — archived implementation note

**Source:** unmerged branch `feat/channel-v2`, commit `29f1b92`
("feat(security): encrypt secret values at rest").
**Patch:** [`patches/at-rest-secrets.patch`](patches/at-rest-secrets.patch).

This note records the design and the files carried by the patch so the change
can be ported onto current `main` without archaeology.

## Scheme

- **AES-256-GCM envelope** for every `secret_values` row:
  - A random 32-byte **KEK** lives in a 0600 file next to the database, or at
    `MUZZLE_AT_REST_KEY_PATH`.
  - Every secret gets a fresh random 32-byte **DEK**. The plaintext JSON is
    encrypted under the DEK (AES-256-GCM); the DEK is wrapped by the KEK with a
    second AES-256-GCM operation.
  - AAD binds the envelope to `(secret id, key, version)`, so a ciphertext
    copied onto another secret/key/version cannot be decrypted.
- **Config:** `MUZZLE_AT_REST` (default **on**; unknown values also stay on so a
  typo never silently downgrades the DB to plaintext) and
  `MUZZLE_AT_REST_KEY_PATH` (default `muzzle-kek` next to `MUZZLE_DB_PATH`).
  An in-memory DB (`:memory:`) uses an ephemeral per-process KEK.
- **Storage:** `secret_values` gains `meta_json` (value-free listing metadata)
  and `enc_version`; `data` holds the envelope JSON when encryption is on, or
  legacy plaintext JSON when explicitly disabled.
- **Migration:** pre-encryption rows and legacy columns are migrated at startup
  through the same writer; unreadable data fails closed (`AtRestError`, no
  plaintext/key material in error messages).
- **Listing:** `list` reads `meta_json` instead of decrypting every payload;
  URI queries/fragments/userinfo are stripped from agent-facing listings by
  `stripUriForAgents` in `core/text.ts`.

## Files in the patch

New: `server/src/core/at-rest.ts` (crypto/envelope codec),
`server/src/core/secret-store.ts` (SQLite integration, metadata, migration),
`server/test/at-rest.test.ts` (crypto, migration, list/read tests).

Modified: `server/src/app.ts`, `server/src/core/config.ts`,
`server/src/core/db.ts`, `server/src/core/text.ts`,
`server/src/features/secrets/{index,repository,service,types}.ts`,
`server/src/seed.ts`, and the related server tests (`service.test.ts`,
`stats/service.test.ts`, `adapters-v4`, `config`, `secrets-list-cap`, `ws`).

## Porting notes

The patch is 18 files, +1392/−142. It applies cleanly to current `main` for
13 files. Five files have conflicts because `main` reworked the secrets feature
after the branch point:

1. `server/src/core/config.ts` — add `atRest` / `atRestKeyPath` to the current
   config shape.
2. `server/src/core/db.ts` — integrate startup migration with the current
   schema migration chain.
3. `server/src/features/secrets/repository.ts` — route value reads/writes
   through `secret-store` and the metadata columns.
4. `server/src/features/secrets/service.test.ts` — update expectations for the
   current secrets service test setup.
5. `server/src/features/secrets/service.ts` — adapt the current reveal/validation
   flow.

Tests travel with the patch; `server/test/at-rest.test.ts` depends only on
`bun:test`, `node:crypto`, `bun:sqlite`, and the ported modules, and uses an
ephemeral key for the in-memory DB.
