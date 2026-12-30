# Secret encryption at rest (0.10.9 T23)

Design record for the envelope encryption of Muzzle's stored secrets. The
format itself is defined in exactly one place — `server/src/core/secret-crypto.ts`;
the startup migration lives in `server/src/core/db.ts` (`openDatabase`); the
key bootstrap lives in `server/src/core/config.ts`.

## What is encrypted

| Column                       | Contents                                                                          |
| ---------------------------- | --------------------------------------------------------------------------------- |
| `secret_values.data`         | Every locally stored secret payload (text/login/card/note/custom).                |
| `secret_sources.config_json` | Provider credentials — the Vaultwarden `masterPassword`/`clientSecret` live here. |

Everything else in the database was already non-secret (policy rows, presence
maps, audit logs) and stays plaintext.

## How it works (envelope encryption)

- Every value gets a **random per-row 32-byte DEK**. The plaintext is
  encrypted with **AES-256-GCM** under the DEK (random 96-bit nonce).
- The DEK is **wrapped** with AES-256-GCM under a wrapping key derived from
  the KEK via **HKDF-SHA256** (domain-separated salt/info), so the KEK itself
  never touches a row directly.
- The stored text is self-describing:

  ```
  muzenc:v1:<wrapNonce>:<wrappedDek>:<dataNonce>:<ciphertext+tag>
  ```

  All segments are base64url. The magic/version prefix makes plaintext and
  ciphertext rows distinguishable, which is what makes the migration
  idempotent and lets a future `v2` format coexist. Two encryptions of the
  same plaintext never produce the same ciphertext.

- **`secret_values.presence_json` / `secret_values.uris_json`** are the
  NON-SECRET summary of each payload (field presence markers `1`/`0` and the
  `uris` array), projected at write time. `secrets.list` and the count
  endpoints answer from these columns **without decrypting anything** — they
  work even while the payload itself is ciphertext.

The implementation uses `node:crypto` (built into Bun) rather than
`crypto.subtle` because the whole data layer (bun:sqlite, repositories,
services) is synchronous and WebCrypto is async-only.

## Key bootstrap (the KEK never lives in the database)

Configure exactly ONE source for the current key:

- `MUZZLE_MASTER_KEY` — the raw key as **64 hex characters**, or
  **base64/base64url of exactly 32 bytes**.
- `MUZZLE_MASTER_KEY_FILE` — path to a keyfile holding the same text formats
  (surrounding whitespace is trimmed). The file **must be mode 0600**; a
  group/world-readable keyfile refuses startup.

Generate a key with e.g. `openssl rand -hex 32` (hex form) or
`bun -e 'console.log(Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url"))'`.

Misconfiguration **fails startup fast** (never warn-and-fallback, never echo
the key material into logs): an invalid key, a missing/unreadable keyfile, a
keyfile with loose permissions, both variants set at once, or a previous key
without a current key all refuse to start.

## Fail-closed behavior

- **Encrypted rows + no KEK configured** → the Hub **refuses to open the
  database** with a clear error naming the remediation. It never serves
  ciphertext as plaintext and never silently skips rows.
- **Encrypted rows + wrong KEK** → the open is refused (every row is verified
  at startup; the migration is a single transaction, so a failed open leaves
  the file untouched). Reads fail closed the same way.
- **No KEK + only plaintext rows** (pre-0.10.9 installs) → backward
  compatibility: the Hub keeps working and prints a **loud startup warning**
  that secrets are stored unencrypted. Configuring a key and restarting
  re-encrypts every existing row automatically (see below).

## Migration (plaintext → encrypted)

Automatic, at every `openDatabase`, when a KEK is configured:

1. The non-secret summary columns are added/backfilled if missing.
2. In **one transaction**: every plaintext `secret_values.data` /
   `secret_sources.config_json` is projected (summary columns) and
   re-encrypted under the current KEK; every encrypted row is decrypted to
   verify the key.
3. Rows already under the current KEK are left **byte-identical** — a re-run
   is idempotent. A crash mid-migration rolls back cleanly.

No operator action is needed beyond setting the key and restarting.

## Key rotation

1. Set the **new** key in `MUZZLE_MASTER_KEY` / `MUZZLE_MASTER_KEY_FILE`.
2. Set the **old** key in `MUZZLE_MASTER_KEY_PREVIOUS` /
   `MUZZLE_MASTER_KEY_PREVIOUS_FILE` (same formats, same 0600 rule).
3. Start the Hub once. At open, rows that only the previous key opens are
   decrypted and **re-encrypted under the new key** (logged:
   `encrypted N secret row(s) at rest`).
4. Verify the secrets still read correctly, then **remove** the
   `MUZZLE_MASTER_KEY_PREVIOUS*` variables and restart. From then on the old
   key no longer opens the database.

## Backups and export — read this before relying on a backup

- **Database backups now contain ciphertext.** A leaked `muzzle.db` (or WAL
  sidecar) is useless without the KEK — but only if the KEK is stored
  separately.
- **Back up the KEK separately from the database.** Losing the key means
  losing every secret permanently (there is no recovery — that is the point
  of encryption). Store the env value in your secret manager, or back up the
  0600 keyfile alongside — but never inside — the database backup.
- **Old backups are plaintext.** Any database backup taken before 0.10.9 (or
  before you configured a key) contains every secret in cleartext. Treat
  those files as sensitive as the secrets themselves: restrict access,
  rotate any credentials that may have leaked through them, and delete them
  securely once you have verified the encrypted database.
- Restoring an old plaintext backup into a key-configured Hub is safe: the
  startup migration re-encrypts the rows on first open.
