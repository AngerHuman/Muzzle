# Upgrading to 0.10.9

0.10.9 is a security batch. Four changes affect operators at upgrade time:
secrets are now encrypted at rest (T23), the Hub container runs non-root
with a hardened compose posture (T25), the navigator gains profile quotas
and optional per-session browser uids (T31), and the in-page assertion ops
run against a captured native-intrinsics vault (T29). This note is the
short upgrade path; the detailed references are linked per section.

## 1. Secrets encryption at rest (T23) — action required

Full reference: [`../design/secret-encryption-at-rest.md`](../design/secret-encryption-at-rest.md).

- **Set a KEK before or at upgrade.** `MUZZLE_MASTER_KEY` (32 bytes as 64
  hex chars, base64 or base64url — e.g. `openssl rand -hex 32`) or
  `MUZZLE_MASTER_KEY_FILE` (path to a 0600 keyfile holding the same text
  formats). Generate it once and store it somewhere that is **not** the
  database volume.
- **First start with a KEK migrates existing data**: every plaintext
  `secret_values.data` / `secret_sources.config_json` row is re-encrypted
  in one transaction, and non-secret summary columns are backfilled so
  list/count keep working without decrypting. The migration is idempotent.
- **No KEK set**: an existing (plaintext) database keeps working with a
  loud startup warning; new writes stay plaintext until a key is
  configured. Once **any** row is encrypted, starting without the correct
  KEK **refuses to start** (fail-closed) — a wrong key is
  indistinguishable from a corrupt row and is treated the same way.
- **Downgrade warning**: once a database contains encrypted rows,
  downgrading below 0.10.9 is **unsupported** — older binaries cannot
  decrypt the rows (and the schema-version guard refuses newer-stamped
  databases). Back up the database **and** the KEK separately before
  upgrading; pre-0.10.9 backups are plaintext and must be handled as
  secret material.
- **Rotation**: set the new key in `MUZZLE_MASTER_KEY`/`_FILE` and the old
  key in `MUZZLE_MASTER_KEY_PREVIOUS`/`_PREVIOUS_FILE`; the next start
  re-encrypts every row under the current key. Remove the `_PREVIOUS` slot
  afterwards. `_PREVIOUS` without a current key refuses startup.

## 2. Hub container runs non-root (T25) — action required for Docker

Full reference: [`docker-deployment.md`](docker-deployment.md).

- The image entrypoint starts as root **only** to `chown` `/app/data` to
  the `bun` user (uid 1000) when something is not already bun-owned, then
  drops privileges with `setpriv` (no-new-privs, cleared groups). Existing
  root-owned `./data` bind mounts are migrated automatically on first
  start; later starts are a no-op. No manual volume migration is needed.
- The compose `muzzle` service now runs with a read-only rootfs,
  `cap_drop: ALL` (plus `CHOWN`/`SETUID`/`SETGID` for the entrypoint phase
  only), `no-new-privileges:true`, memory/pids limits
  (`MUZZLE_HUB_MEM_LIMIT` default 2g, `MUZZLE_HUB_PIDS_LIMIT` default 256)
  and tmpfs mounts for `/tmp` and `/home/bun`. The `./data` bind mount
  stays writable.
- **`MUZZLE_MASTER_KEY_FILE` must be mounted outside `/app/data`** (e.g. a
  separate read-only mount at `/run/muzzle-keys/master.key:ro`), so the
  KEK is not part of the database volume or its backups. The file must be
  mode 0600 and readable by uid 1000 (owner uid 1000, or gid 1000 with a
  group-read bit) — a root-owned 0600 keyfile fails startup now that the
  server runs as uid 1000. The same uid-1000 readability applies to every
  other file the Hub reads (`MUZZLE_TLS_CERT_PATH`/`_KEY_PATH`,
  `MUZZLE_SUDO_SIGNING_KEY_PATH`, `VAULT_SEED_FILE_PATH`, the navigator CA
  cert).
- Running the container as root now **refuses to start** under
  `NODE_ENV=production` unless `MUZZLE_ALLOW_ROOT=1` is set (dev/test modes
  warn instead). The artifact directory gets the same fail-closed
  permission check as the database directory.

## 3. Navigator quotas and browser isolation (T31) — browser profile only

Full reference: [`../design/navigator.md`](../design/navigator.md).

- **Profile quotas** (env on the navigator service; absent/blank/junk
  reads as the default, an explicit `0` disables):

  | Env                                     | Default | Meaning                        |
  | --------------------------------------- | ------- | ------------------------------ |
  | `NAVIGATOR_PROFILE_QUOTA_BYTES`         | 512 MiB | per-profile byte cap           |
  | `NAVIGATOR_PROFILE_QUOTA_INODES`        | 65536   | per-profile inode cap          |
  | `NAVIGATOR_PROFILES_QUOTA_BYTES`        | 8 GiB   | store-wide byte cap            |
  | `NAVIGATOR_PROFILES_QUOTA_INODES`       | 1048576 | store-wide inode cap           |
  | `NAVIGATOR_PROFILE_STAGING_TTL_SECONDS` | 3600    | orphan staging/commit-temp TTL |

  A session whose commit would exceed a quota fails closed with
  `profile_storage_quota_exceeded` — the previous committed profile is
  left intact, nothing is truncated. Disk exhaustion (ENOSPC/EDQUOT)
  rolls back cleanly the same way.
- **Per-session browser uid (opt-in)**: `NAVIGATOR_BROWSER_PER_SESSION_UID=1`
  derives a unique uid+gid per session, giving real sibling isolation
  (session A cannot read/list/write session B's profile directory). It is
  **off by default**: the mechanism is proven by a root-gated functional
  test but has not been validated end-to-end against the pinned
  camoucat/Firefox build — enable it only after a browser e2e run in your
  environment. In the default mode the launcher no longer grants world
  bits (`chmod -R o+rwX` is gone, replaced by a group-scoped grant), but
  sibling sessions still share uid 1001 and are **not** isolated from each
  other — do not describe them as isolated.
- **Known follow-up**: the navigator emits `profile_storage_quota_exceeded`;
  the Hub currently flattens unknown navigator error codes to a generic
  `navigator_error`. Mapping it to the actionable quota text is a
  follow-up server change.

## 4. In-page assertion hardening (T29) — no action, read the threat model

Full reference: [`../design/navigator.md`](../design/navigator.md).

Firefox/Camoufox is driven over Playwright's Juggler protocol, which
exposes **no isolated world** — full out-of-realm evaluation is not
achievable and is not claimed. The 0.10.9 mitigation captures native
intrinsics at document-start (before any page script) into a frozen,
null-prototype vault that the reveal-scan / editable-content /
fill-target / DOM-extraction ops read through, so page JS tampering
**after** load (prototype getters, `JSON.stringify`, `Object.keys`,
`Array.prototype` methods, `getComputedStyle`, …) can no longer blind or
spoof the assertions. Residual risk, accepted and documented: page JS
still shares the realm, can deny service (every such failure fails
closed), owns its own DOM, and a frame that committed before the init
scripts were installed has no vault until the next navigation. The hard
pre-fill boundary (`allowed_domains`, live-host check, fill-target gate)
is unaffected.
