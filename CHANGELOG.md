# CHANGELOG

## Unreleased — `inject_secret` can inject several fields of one typed secret (`feat/inject-multi-field`)

`secrets.inject` (MCP `inject_secret`) gains an additive, mutually exclusive
`env: Record<envVar, field>` map next to the legacy `envVar` + optional `field`,
so an agent can hand one child process several fields of ONE typed secret
(`login`, `card`, multi-field `custom`) in a single atomic op — without any value
entering model context.

- **Forms:** legacy `envVar` (+ `field`) keeps working verbatim and still answers
  `{value}`; the new `env` form answers
  `{values: Record<field, string>, type, sensitiveFields}`. Mixing `env` with
  `envVar`/`field`, an empty `env`, or neither answers `bad_request`.
- **Atomicity:** one key per call; the Hub reads the row once, checks
  mode/`allowed_bins` once and authorizes every field from the same snapshot (one
  `provider.reveal` call for an external source). One missing/denied/empty field
  fails the whole op with zero values — the child is never spawned.
- **Sensitivity is the Hub's call:** `sensitiveFields` comes from
  `SENSITIVE_FIELD_NAMES_BY_TYPE[type]`; foreign (`custom`/provider-declared)
  fields fail closed as sensitive. The exclave redacts only those values from
  child output (deduplicated, longest-first, before the 1 MiB truncation;
  `username`, `expMonth`, `expYear`, `brand`, `cardholderName` stay readable).
  A Hub that omits the metadata fails closed on the client (all redacted).
- **Limits:** at most `MAX_INJECT_ENV_FIELDS = 16` entries, every env name
  passing the shared `isAllowedInjectEnvMapKey` policy (Ticket A's denylist plus
  prototype-member names), every field matching `FIELD_RE`, and the answer
  must fit the 128 KiB ops frame budget (`bad_request {reason:"too_large"}`
  otherwise). `args` stay shell-free.
- **Audit:** one `secrets.inject` ops-log record carries the `{envVar -> field}`
  mapping as sent — metadata only, never values.

## Unreleased — `inject_secret` refuses reserved environment names (`feat/inject-env-denylist`)

A well-formed env name is not always a safe one: `LD_PRELOAD`, `NODE_OPTIONS`,
`PATH` or `SSL_CERT_FILE` change how the child runs instead of handing it a
value, so a secret written into one of them becomes loaded code or a hijacked
lookup rather than an injected credential.

- **New:** `inject_secret` (and `secrets.inject`) now applies a shared denylist
  on top of the existing `^[A-Za-z_][A-Za-z0-9_]{0,255}$` syntax rule. Denied:
  the `LD_`/`DYLD_` prefixes and the exact names `NODE_OPTIONS`, `NODE_PATH`,
  `PYTHONPATH`, `PYTHONSTARTUP`, `PERL5OPT`, `PERL5LIB`, `RUBYOPT`, `RUBYLIB`,
  `BASH_ENV`, `ENV`, `IFS`, `PATH`, `HOME`, `SHELL`, `PWD`, `OLDPWD`,
  `SSL_CERT_FILE`, `SSL_CERT_DIR`, `CURL_CA_BUNDLE`, `HTTPS_PROXY`,
  `HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY`. Ordinary names stay legal, including
  `TOKEN`, `LI_PASS`, `API_KEY`, `MY_LD_VAR`, `MY_PATH` and `NODE_ENV`.
- **Where:** the Hub answers `bad_request` before `revealFromVault`, and the
  exclave rejects locally before sending an op or spawning, both from the one
  policy in `@muzzle/protocol/vocabulary` (`isDeniedInjectEnvVar`,
  `isAllowedInjectEnvVar`).

## Unreleased — Sudo Gate v2: allow-all mediated root channel (`feat/sudo-gate-allow-all`)

The Sudo Gate is now **allow-all**. The Hub is the single switch and source of
truth; there is no local command policy on the host. An exclave requests a
signed one-shot grant from the Hub for a prepared command spec, and
`muzzle-execd` verifies the signature and compiled-in invariants before running
the command as root. The gate ensures all root execution goes through a single
signed, audited, and revocable channel rather than restricting commands locally.

**Breaking:** `EXECD_PROTOCOL_VERSION` is `2.0.0` with no backward
compatibility — older `muzzle-mcp` binaries receive `protocol_mismatch`. Roll
out the Hub first, then upgrade each host with the new `--sudo-gate` command.

- **Removed:** `/etc/muzzle/sudo-policy.json`, `executor.json`, profiles,
  argv matchers, `allowedBins`, `policyHash`, `--print-unit`, `--check-config`,
  and `policy add`. `clients/execd/src/policy.ts` is gone; the interpreter
  denylist moved to `invariants.ts` and is explicitly documented as a sanity
  guard, not a security boundary.
- **`host.json`:** the sole local authorization state (`{v, hostId,
  allowedUids, allowedExclaves}`), typed and validated in
  `@muzzle/protocol/host-state`. `hostId` is immutable (`SIGHUP` refuses a
  change); writes are locked and additive on re-run.
- **`--sudo-gate`:** one-command host activation. Validates source/target
  paths, self-installs to `/opt/muzzle/agents/<exclave>/muzzle-mcp`
  (`0755 root:root`), downloads `muzzle-execd` using a Console token
  (`POST /api/execd/download-token`, `GET /api/execd/download?token=...`,
  `x-execd-sha256` required), writes `grant-keys.json` only when absent,
  creates the `muzzle-sudo` group and systemd unit, and reloads or restarts
  the service. Never creates the agent user; `--allow-uid`/`--agent-user`
  requires an existing non-root, non-sudo account.
- **Upgrade & v1 cleanup (`7be3b86`):** `--sudo-gate` now restarts
  `muzzle-execd.service` when the systemd unit file changes (such as migrating
  a v1 `--config`/`--policy` unit to the v2 `--host`/`--keys` unit), not only
  when the binary version changes. On upgraded hosts it archives legacy
  `/etc/muzzle/executor.json` and `/etc/muzzle/sudo-policy.json` to
  `*.migrated`.
- **Re-run without a token, probe as the agent uid:** `--sudo-gate` with neither
  `--token` nor `--execd-file` now reuses an installed `muzzle-execd` that
  already reports `2.0.0`
  (`muzzle-execd /usr/local/sbin/muzzle-execd — unchanged 2.0.0 (installed; no
  token needed)`), so updating `host.json`/the unit no longer needs a fresh
  single-use Console token. An older, pre-2.0 or missing binary is still
  refused, naming the installed version and pointing at
  `--token`/`--execd-file`; an explicit source still installs those bytes (with
  the downgrade guard). The posture summary no longer probes as root: it runs
  `sudo -n -u #<uid> -- /usr/local/sbin/muzzle-execd --probe --socket …` (or
  `runuser` where sudo is absent), so the check carries an admitted uid and no
  `{"event":"refused","callerUid":0}` audit line lands in journald on every
  install. A probe that cannot answer is informational, and a host with neither
  sudo nor runuser prints `probe skipped (no sudo/runuser)` instead of falling
  back to root.
- **`sudo_exec` network fix:** the generated `muzzle-execd.service` no longer
  sets `RestrictAddressFamilies=AF_UNIX AF_NETLINK` — nor the likewise
  payload-inherited `ProtectHome=read-only` and `UMask=0027`. A
  `systemd-run --scope` child is forked inside the execd unit, so the unit's
  seccomp filter (and mount namespace / umask) is inherited by the payload:
  root commands got `EAFNOSUPPORT` for `AF_INET`/`AF_INET6` and `apt-get update`
  failed with a misleading "Temporary failure resolving". `sudo_exec` commands
  can use the network again (and write `$HOME` / get normal file modes); the
  daemon itself still opens no network listener, and command policy stays
  Hub-only.
- **`execd` CLI:** `status` (read-only, no Hub session), `keys set <path>`
  (atomic rotation + `SIGHUP`), `uninstall [--purge] [--force]`, and
  `--version`/`-v`; global flags `--host`, `--keys`, `--socket`,
  `--socket-group`, `--jti`; `SIGHUP` reloads `host.json` and keys.
- **Hub:** `evaluateSudoGate` checks posture, Linux, and `sudo_enabled`, then
  signs the prepared spec as-is (`runAsUid`/`runAsGid` `0`, TTL ≤ 60 s, `jti`).
  Added `POST /api/execd/download-token` (admin) and `GET /api/execd/download`
  (token-only, single-use, 10 min); `muzzle-execd` is built via `BuildQueue`
  and cached by target + sha256. `allowedBins` was removed from the API and
  validation; the legacy `sudo_allowed_bins` SQLite column remains in the
  schema as `TEXT NOT NULL DEFAULT '[]'` for compatibility and is never written.
- **Hub posture identity check (`posture_mismatch`):** `sudo.request` no longer
  signs whatever `hostId`/`callerUid` the agent claims. Before the idempotency
  replay and before any mint, the stored `Attest.posture` must confirm
  `executor.hostId`, `executor.callerUid` (the execd probe's `SO_PEERCRED` uid)
  and `agentUid`; a null `agentUid` fails closed. A disagreement answers
  `sudo_unavailable` with `details.reason = "posture_mismatch"` and
  `details.field` (409 over REST), logs `[sudo] gate refused` with the
  `exclaveId`, and writes no `sudo_requests` row — so a replay cannot ride a
  posture that has changed since the original request. Residual limit: the
  posture is self-attested and not bound to an execd host key, so this closes
  accidental, stale and inflated claims rather than a fully malicious execd;
  execd's own `host.json`/`SO_PEERCRED` verification is still the boundary.
- **Web console:** one toggle and one copyable command prefilled with
  `--allow-uid` and a one-shot token; the allowlist editor and host-setup
  snippets were removed; the token is re-minted on render/copy.
- **Blast radius (accepted):** a compromised agent or Hub gets root on the host
  within the compiled-in invariants (root-owned binary + `sha256`, interpreter
  denylist, systemd scope, `hostId`/`callerUid`/`exclaveId`/`jti`, ≤ 60 s).
  Preventive command restrictions belong in a separate Hub-side risk engine
  before signing.
- **Tests:** 1932 unit / 18 e2e, clean typecheck.
- **Docs:** `docs/ops/sudo-execd.md` and `docs/design/sudo-gate.md` updated
  for allow-all; `sudo-phase-*.md` and `spike-fexecve-result.md` marked as
  historical.

**Breaking change (docker-compose):** `MUZZLE_WEB_PASSWORD` is now required —
`${MUZZLE_WEB_PASSWORD:?…}` fails `docker compose up` immediately instead of
starting with a random password printed only to container logs; set it in `.env`
or the environment. `secrets.json` (`VAULT_SEED_FILE_PATH`) is now optional:
the seed mount is commented out by default — copy `secrets.example.json` to
`secrets.json` and uncomment both lines to seed on first start.

## Unreleased — PQC mTLS: ML-DSA-65 by default (`pqc-mldsa-mtls`)

**Breaking change:** the default self-signed certificate algorithm is now
`ml-dsa-65` (PQC, RFC 9881) instead of `ed25519`, for both the server
(`MUZZLE_TLS_CERT_ALG`) and client certificates (`MUZZLE_EXCLAVE_CERT_ALG`);
`ed25519` remains a valid explicit value (rollback). The `muzzle-tcp-v1` wire
contract is extended **additively** with the client `pins 0x07` frame (all
other frame types and close codes are unchanged). Previously built Ed25519
binaries without explicit `sigalgs` will not connect to an ML-DSA-65 server —
**client rebuild is required**.

- SPKI pins (RFC 7469, `sha256/<base64>` of DER SPKI) alongside fingerprint256:
  a certificate reissued with the **same key** is accepted by clients via its
  SPKI pin — rotation without rebuilding binaries. The built-in generator
  always creates a new key, so same-key reissue is only possible via external
  certificates (`MUZZLE_TLS_CERT_PATH`/`MUZZLE_TLS_KEY_PATH` or `keyPem` in
  `createSelfSignedCert`).
- Additive client frame `pins 0x07` (`{type:"pins", pinsHash}` — sha256 of the
  normalized fingerprints of the binary's pin set): sent by the client after
  each `welcome`. Older servers silently ignore the unknown frame type; older
  clients do not send it.
- `exclaves.last_seen_at` / `exclaves.last_pins_hash` (+ migration):
  `last_seen_at` is written on successful mTLS handshake, `last_pins_hash` from
  the `pins` attestation frame.
- `GET /api/exclaves/rotation-status` (admin auth): per non-revoked exclave
  `lastSeenAt`/`lastPinsHash`/`stale`, plus `?pinsHash=<hex>` → `upgraded` and
  `safeToRotate` (server certificate rotation gate).
- Pre-auth caps on the exclave TCP listener: `MUZZLE_EXCLAVE_MAX_CONNECTIONS`
  (default 256) and `MUZZLE_EXCLAVE_MAX_PER_IP` (default 128 — all exclaves
  behind one NAT share a `remoteAddress`). The cap runs in `open`, i.e. AFTER
  the completed handshake: it bounds concurrently open sockets and closes the
  gap between handshake and `admit()`, but does NOT count incomplete handshakes
  — **it does not protect against slowloris**. Refusal calls `terminate()`
  without `bye`, logs a throttled `console.warn` naming the env var, and
  increments an in-memory rejection counter.

- On Bun 1.4.5 both sides must pass an explicit `sigalgs` list containing
  `mldsa65` (TCP listener always; exclave session when ML-DSA is in the pins or
  client certificate).
- `MUZZLE_EMBED_SERVER_CERTS` — multi-pin `[current, next]`: any matching
  fingerprint256 is accepted; an invalid list logs `console.warn` with the
  reason and falls back to the single pin (fail-loud). Pins are joined in `ca`
  with newlines: directly concatenated PEM blocks are rejected wholesale by
  BoringSSL (`Invalid CA`).
- Fail-loud config: unknown env algorithm and algorithm drift on disk in
  `server-cert.pem` log `console.warn`; unparseable cert/key abort startup
  before `Bun.listen`.
- The auto-generated certificate (`server-cert.pem`/`server-key.pem` next to
  the DB) serves only the exclave TCP port; HTTPS/WSS is enabled only with
  explicit `MUZZLE_TLS_CERT_PATH`/`MUZZLE_TLS_KEY_PATH`.
- RFC 5280: validity encoded as UTCTime for 1950–2049 and GeneralizedTime for
  > = 2050; IPv6 in `IP:` SAN supports 16 bytes, `::`, IPv4-mapped
  (`::ffff:127.0.0.1`), and `%zone`. `MUZZLE_TLS_CERT_DAYS` applies to both
  server and client certificates.
- Verified live on Bun 1.4.5: all 4 Ed/ML-DSA combinations carry traffic; a
  client without `sigalgs` against an ML-DSA server aborts the handshake before
  any application byte.
- `subjectAltName` is no longer `critical` when subject is non-empty (RFC 5280
  §4.2.1.6), so regenerated certificates have a different fingerprint256; pins
  for certificates already on disk are unaffected.

## Unreleased — sources always enabled, `MUZZLE_SOURCES` removed (`sources-imrpove-ui`)

- Removed the `MUZZLE_SOURCES` toggle: `sourcesEnabled` was removed from
  `ServerConfig` and `loadConfig`; the provider registry, `singleflight`, and
  sync timer are created unconditionally, and
  `registerSourceRoutes`/`registerExternalRoutes` are no longer gated behind
  `if (providers)`. Operators who had the variable set to `0` can simply remove
  it: it is now ignored rather than switching modes.
- Rationale: the shipped `docker-compose.yml` did not set the variable at all,
  so the feature was disabled by default in deployment and the Sources page
  returned 404. One mode means one behavior to maintain and test.
- 404 on `/api/sources` still produces a meaningful message, now indicating a
  version mismatch ("console is newer than gateway") rather than "enable the
  env var". Copy in `SourcesPage` was updated to drop env mentions; the
  disabled-feature test was renamed to test an older gateway.
- Tests: `server/test/sources-api.test.ts` starts a normal test server with no
  overrides — source routes are always present. Run: 684 tests, coverage gate
  passes.

## Unreleased — rename source from console (`sources-imrpove-ui`)

- `PATCH /api/sources/:id` now accepts `name`. Previously the name was
  immutable, and fixing a typo in an alias required recreating the source and
  rebinding all secrets. The name is validated with the same `NAME_RE` as on
  create: renaming cannot produce a string `POST` would reject.
- Duplicate name returns `409` with the same message as create: checked before
  `UPDATE`, and a two-writer race catches `UNIQUE constraint failed` into the
  same `409` instead of `500`.
- Only `name` changes: `id` (referenced by bindings in `external`), `kind`,
  `config_json`, and `credential_ref` are untouched. Renaming is therefore safe
  on a disabled or locked source — the server neither reads nor decrypts
  anything.
- `EditSourceDialog` is a single form with one field. Adding `baseUrl` and
  `config` would duplicate `AddSourceDialog` for fields that require secrets in
  the browser; those remain API-only.
- The `Rename` button in the table row stays enabled even when `enabled=0` or
  `decryptable=0`: the name is independent of driver state.
- Tests: new `server/test/sources-api.test.ts` (rename preserves
  `id`/`kind`/`config` and does not return secrets; `409` on duplicate name;
  `422` on invalid name; reusing own name is not a conflict) and
  `EditSourceDialog.test.tsx` (prefill, patch body, local validation before
  request, server error text, close without request when unchanged). The page
  test verifies the list is re-fetched after rename rather than showing local
  input.

## Unreleased — deletion in source as a fact, not a reflection of the last read (`vibe/vaultwarden-deletion-sync`)

- Bindings now separate two facts: what the source last **reported** about an
  item and when we last **checked**. The first is replaced only by a complete
  read; the second advances on every attempt. Consequently, an undecrypted item
  is not an observation at all — `toBindingObservation` returns `null` rather
  than an empty observation, so a pass cannot wipe the field map, `revision`,
  or trash flag. Previously a single `UPDATE` overwrote everything, and a
  temporarily missing org-key cleared `external_deleted_at`, `presence_json`,
  and `revision` (silently stripping the revision guard from `cache` secrets on
  `reveal`).
- The rule lives in one pure function (`features/external/state.ts`) tested
  without DB or SQL; the repository no longer knows about deletion:
  `writeBindingObservations` writes an observation atomically, and
  `touchBindingChecks` separately records that all bindings of a source were
  checked. Three-valued logic is no longer encoded in a `CASE` expression with
  an implicit fourth "row missing from batch" state.
- Absence of an item from a listing does not become a state. `missing` in
  `syncSourcePresence` is counted but not applied: revoked collection access, a
  locked org-key, and a purge are indistinguishable, so the operator sees age
  (`last_check_at` advances while the observation stays intact). Only an
  explicit `deletedAt` proves deletion.
- Presence reports are no longer discarded: `syncAllSourcesPresence` returns
  `{checked, failed, missing}`, and the composition root logs `failed`/`missing`
  on every pass, not only at boot. The timer itself is unchanged — no `external`
  fact types are introduced into `features/sources`.
- `SourceItemsDialog`: an item in the source's trash gets an `In trash` pill
  next to its ref. Previously the only cue was `disabled` on the Bind button
  (`opacity: 0.5` in dark theme with no label), making trashed Vaultwarden
  items look active.
- Tests: `adapters-v4` runs four passes (trash → undecrypted read → missing
  from listing → restore) and verifies only the first and last update the
  observation; `external/state.test.ts` pins the folding function including
  unknown field stripping and `uris` cap; new `SourceItemsDialog.test.tsx`
  covers the badge and disabled bind.

## Unreleased — second provider without second hardcode (`fix/provider-decoupling`)

- `features/sources/specs.ts`: all facts about a provider kind live in one
  table `SOURCE_SPECS satisfies Record<SourceKind, SourceKindSpec>` — config
  validator, driver factory, secret config keys, env keys to scrub, derived
  `credentialRef`, and `requiresBaseUrl`. `loadProviderSlot`,
  `parseSourceConfig`, `validateSourceCreate`, and `validateSourcePatch` are no
  longer `if` chains with silent fallthrough: a new kind without a table entry
  fails to compile (verified: `TS2741`), and `specFor` checks only own keys of
  the table so an `Object.prototype` name cannot masquerade as a codec. Secret
  key lists are typed against the kind's config so typos fail at compile time.
- `toSourceRecord` redacts secret keys declared by the codec rather than the
  literal `masterPassword`; the wire retains `has<Key>`. A second provider with
  an inline config secret can no longer leak in `GET /api/sources` by
  oversight. `credentialRef` is now derived by the codec from the **validated**
  config, and independent `credentialRef` in PATCH was removed — drift between
  preflight checks and the driver is impossible.
- `authorizePolicy` accepts the binding's field presence map, and the listing
  projection merges it with the type dictionary: a provider with custom field
  names is both revealable and visible in listings (previously it bound but
  showed `EMPTY` despite a live value). Guardrails: `uris` is never revealed; a
  provider cannot expose a field name that already belongs to the type
  dictionary (`totp` on a `text` secret stays unreadable regardless of
  upstream); `Object.prototype` names and non-identifiers are not stored in the
  binding so a source cannot shape ops responses. `fieldPresence` on the port
  is documented as a contract to list every field the provider can return: an
  omitted field appears as `EMPTY`.
- `status` for a row whose `kind` this build cannot serve is `no_driver` (not
  `locked`); `disabled` still takes precedence so manually disabled sources are
  not confused with unsupported ones. `probe`/`items` on such a row return 409
  naming the missing driver instead of "source is disabled or unavailable".
- Sync no longer disables a source when an env var is missing: it writes
  `last_error`, marks the source degraded, and recovers automatically once the
  env var appears. Previously `enabled: 0` forced a manual PATCH to re-enable.
  `SourceSyncReport.disabled` was removed.
- `httpStatusForProvider` moved to `core/providers/http-status.ts`; a pure
  function over core types no longer forces `features/external` to import
  another feature. Removed `ProviderKind` and `provider.kind` from the port —
  core names no providers.
- Web: `SourceSummary` aligned to the wire (`baseUrl`, `freshness`,
  `refreshTtlMs`, `maxConcurrent`, `status`, `createdAt`/`updatedAt`; `config`
  is `Record<string, unknown>`), "Last sync" reads `freshness.syncedAt` instead
  of a nonexistent field, dead `config.cliPath` cell removed, Status column
  added.
- Tests: `server/test/provider-kinds.test.ts` covers own-key codec lookup,
  PATCH on an undriven row, inline secret redaction, `disabled`/`no_driver`
  precedence and 409 text, degradation without credentials, presence-policy
  boundaries, map sanitization on bind, and reveal/listing parity.

- Declarative layer on top: provider config is described declaratively
  (`features/sources/config-schema.ts` + `drivers/vaultwarden-config.ts`),
  deriving the validator, editable keys, and env keys from one definition —
  there is no second "secret fields" list that can go stale.
  `GET /api/sources/kinds` serves this schema to the console, and the web
  create form renders from it: `Add Vaultwarden` became `Add source`, with
  fields, input types, hints, and required flags driven by the server.
- Web gained an `items`/`bind` client: the source dialog shows the items the
  source actually returns (`GET /api/sources/:id/items`) with their types and
  `fieldPresence` fields, and binds the chosen one
  (`POST /api/sources/:id/bind`). The SPA has zero hardcoded provider-field
  knowledge.
- `features/external` no longer imports `features/sources`: the
  `SourceView`/`SourceDirectory` port lives in `core/providers/port.ts`,
  implemented by `createSourceDirectory(db)` in `sources` and injected in the
  composition root.
- `revision` reaches the provider (`ExternalRef.revision`) **only for `cache`
  sources**, and `revision_mismatch` maps to 409 instead of generic 502.
  Revision is a cache guard: `op` sources read fresh values, and requiring a
  token there would make secrets unreadable after any upstream edit until the
  next sync pass.
- `provider_item_type` in `secret_bindings` (`ADD COLUMN` migration) stores the
  type reported by the provider. Items outside the built-in type dictionary
  bind as `custom` (new `SecretType`, fields come solely from binding
  `presence`, no local payload, cannot be created manually), so coercion no
  longer destroys the item's original type. `custom` has no built-in field
  dictionary, so its fields are whatever the provider declares: e.g. `password`
  is readable and listed on a `custom` item even though it belongs to `login`'s
  dictionary.
- `secret_sources.kind` is no longer a `CHECK` constraint listing providers,
  but a foreign key to `source_kinds`: adding a provider is a row, not a table
  rebuild. The migration rebuilds the old table (foreign keys disabled outside
  the transaction, rebuild + rename inside one, then `foreign_key_check`),
  cleans up any leftover partial rebuild, registers existing row kinds so
  legacy rows survive as `no_driver`, and `insertSourceRow` registers the kind
  on write so startup order no longer matters. Added `schema_meta` with schema
  version as groundwork for future irreversible migrations (write-only for now).

- After round-5 review, adding a second provider no longer requires touching
  shared code even at the type level: `SOURCE_SPECS` is typed as
  `Record<SourceKind, SourceKindSpec>`, so indexing by the kind union yields an
  erased codec rather than a union of codecs with differing configs (which
  previously required `A & B` and forced casts in
  `validateSourceCreate`/`validateSourcePatch`). Verified with a prototype
  second kind with its own config: `tsc` clean, 338 server tests green, only
  one spec entry in `specs.ts`, no web changes.
- Schema ↔ config-type parity is now enforced generically for all kinds:
  `defineSpec` takes the schema as its second type argument and fails to
  compile if the schema names a field absent from the config type or vice versa
  (naming the offending field in the error). Manual `AssertNever` alias removed
  from the driver file; verified in both directions on the prototype second
  kind.
- `maxLength` from the schema is now enforced by the server for `string` and
  `secret`, not only `email`.
- `architecture.test.ts` gained the `source-owner-import` rule: the feature
  owning providers cannot be imported by any other feature — neither via barrel
  nor via `import type` (verified: re-adding the import fails the test).
- Enum-field test: values outside `values` are rejected by the server rather
  than stored as raw strings.
- Provider specs now live beside their drivers (`drivers/vaultwarden.ts`
  exports `VAULTWARDEN_SPEC`), the spec contract and `defineSpec` live in
  `driver-spec.ts`, and `specs.ts` is purely the registry (`SOURCE_SPECS`,
  `specFor`, `describeSourceKinds`). This avoids cycles and keeps everything
  for a provider in its own directory.

## Unreleased — ui logs (`feat/ui-logs`)

- Server: new `logs` feature — `ops_log` table (30-day history, up to 250,000
  rows / ~1 GB per exclave). `ExclaveOpsHandler.handle()` returns `OpOutcome`
  (`status`, `errorCode`), and after dispatch the hub writes only the request
  side to `ops_log` (`exclave_id`, `session_id`, `op_id`, `method`, `params`,
  `status`, `error_code`, `duration_ms`) — `result` (containing secret values)
  is never stored. `params` is written as text exactly as sent by the agent
  (any JSON shape, scalars and arrays included), truncated to 4 KiB in bytes
  with a `params_truncated` column instead of an in-body marker; `method` is
  truncated to 64 characters. Audit writes cannot fail an op: inserts are
  best-effort and errors are only logged. There is intentionally no foreign key
  to `exclaves` so logs survive exclave deletion; `seed --force` clears the
  table explicitly. Pruning (`pruneOpLogs`) runs at startup and every 5 minutes
  (deletes rows older than 30 days and trims by rowid for exclaves over 250,000
  rows), off the hot insert path. Because the table is pre-release, databases
  with the older shape are recreated (`migrateOpsLogTable`). REST
  `GET /api/logs?exclaveId=&method=&status=&limit=` (admin, newest first,
  default limit 200 / max 1000, unknown `status` or non-decimal `limit` →
  `400`).
- Transport: `trySendText` (admin WS) checks accepted bytes rather than a
  non-throwing call so the hub cleanly evicts dead admin sockets.
- Web: new Logs tab (`/logs`) — ops request table (time, exclave, method with
  `op_id`, raw `params` in an expandable cell with truncation badge, result),
  filters by exclave and status, 5 s auto-poll only while the tab is visible,
  stale responses never overwrite newer ones, poll errors preserve displayed
  rows, exclave list loads separately.
- Tests: `server/src/features/logs/logs.test.ts` (repository + cap + 30d/row-cap
  prune), `server/test/ops-log.test.ts` (end-to-end: real mTLS TCP op → log →
  `GET /api/logs`, query validation, oversize frame bypassed),
  `web/src/pages/LogsPage.test.tsx`.

## Unreleased — codebase diet (`fixes/codebase-diet`)

- Shared workspace `@muzzle/protocol` (`frame`, `x509`): server, exclave
  client, e2e, and bench no longer keep copies.
- Demo seed data moved to `server/fixtures/demo.json`.
- Web console: shared `DialogShell`, data-driven icons, first unit tests
  (happy-dom + `bun test`).
- `clients/basic`: single close-code policy table.
- Docker: runtime stage copies `packages/protocol` and `server/fixtures`
  (otherwise the image built but failed to start); added a smoke workflow that
  boots the container and checks `/api/health` and artifact builds.

## Unreleased — exclave naming (`fixes/exclave-naming`)

BREAKING: `enclave` renamed to `exclave` everywhere: `exclaves` table,
`sessions.exclave_id`, REST `/api/exclaves/*`, env `MUZZLE_EXCLAVE_TCP_PORT` /
`MUZZLE_EMBED_EXCLAVE_TCP_PORT`, welcome field `exclaveId`, `exclave.*` events,
web page `/exclaves` ("Exclaves" instead of "Clients"), artifact
`muzzle-exclave`.

What breaks: admin REST/WS — event names `enclave.*` → `exclave.*` and snapshot
key `enclaves` → `exclaves`. Previously compiled exclave binaries keep working:
`welcome` only adds `exclaveId`, which older clients ignore; no rebuild is
required. `/api/sessions?enclaveId=` is accepted as a deprecated alias.

- Migration in `openDatabase` renames `enclaves` → `exclaves` and
  `sessions.enclave_id` → `exclave_id` in place in a single transaction; steps
  are idempotent so an interrupted run never leaves a half-migrated DB. If both
  tables already exist (downgrade to an older binary after migration), the
  server refuses to start with recovery instructions.
- Legacy env names `MUZZLE_ENCLAVE_TCP_PORT` / `MUZZLE_ENCLAVE_TCP_HOST` are
  still read with a warning; use `MUZZLE_EXCLAVE_*`.
- New id/token prefixes: `ex_…` and `ex_live_…`. Legacy `cl_…`/`ag_live_…`
  remain valid (baked into cert CNs) and are documented in the glossary.
- Glossary added to README ("Terminology"); doc drift cleaned up (`api/ws.ts` →
  `api/tcp.ts`); obsolete MVP brief `muzzle_mvp.md` removed.

## Unreleased — agents QoL (`fixes/agents-qol`)

- Secrets gained a non-secret `note` field (plaintext, up to 4 KiB) for holding
  host addresses such as `http://192.0.2.10:8096`. Supported on create/PATCH
  REST (`null` in PATCH clears it), returned in REST records and `secrets.list`,
  and editable in the web dialog. Migration adds `note` to existing DBs.
- `get_plain_secret`/`inject_secret` descriptions and
  `docs/archive/protocol-v1.md` now include a `curl` recipe for inject mode:
  args go directly to the process without a shell, so `$VAR` does not expand —
  use `curl --variable %EMBY_TOKEN --expand-header "X-Emby-Token: {{EMBY_TOKEN}}"`.

## Unreleased — typed secrets (`secret-types`)

Vaultwarden-style typed secrets: `text`/`login`/`card`/`note` with structured
`data` payloads, login URIs with match strategies (including `host`), and
optional `field` in `secrets.get`/`secrets.inject`.

### Post-review fixes

- `stripUriForAgents` strips query/fragment **before** parsing authority/path:
  previously `?`/`#` before the first `/` (or with no path) leaked into
  `secrets.list` along with tokens. Agents now see only
  `scheme://host[:port]/path`.
- REST `maskedFields` masks sensitive fields of any value type (a hand-edited
  blob with a non-string `password` is never returned verbatim).
- PATCH: `value` and `data` are mutually exclusive (as on create);
  `uris[].match: null` is rejected instead of silently defaulting.
- Migration also backfills empty legacy `value` (`{"type":"text","value":""}`),
  so those rows do not become corrupt after `DROP COLUMN value`.
- Page byte budget marks `truncated` even for a single oversized entry.

### Architecture Decision Records (ADR)

**ADR-7. `secrets.list` reports field presence with markers, not byte lengths.**

- _Context:_ typing added per-field metadata to `list`; the draft returned byte
  lengths (`valueBytes`, `fields: {field: bytes}`). Review showed: (a) exposing
  secret lengths adds length-analysis surface with no benefit to the agent;
  (b) the substring bench invariant "no `"value"` in list" false-positived on
  the legitimate `fields.value` key.
- _Decision:_ `fields` is a presence map for string fields: non-empty →
  `"<REDACTED>"`, empty/absent → `"EMPTY"`. `valueBytes` is removed from the
  wire shape; `uris` is excluded from `fields` and shown verbatim alongside.
  The contract bench checks a marker whitelist instead of substrings — strictly
  stronger than before.
- _Consequence:_ SQL projection only computes non-emptiness flags; response
  size no longer depends on value lengths; unknown keys in hand-edited blobs
  are filtered out (only known fields of the type appear in `fields`).

**ADR-8. Legacy column `secrets.value` is dropped: `data` is the single source of truth.**

- _Context:_ typing initially kept `value` as a "mirror of the primary field"
  maintained by every writer. Review highlighted the cost of two sources of
  truth: every writer had to maintain the mirror (`seedDemo` already missed it),
  tampered rows made metadata lie, and `value`+`data` in PATCH needed arbitrary
  precedence rules.
- _Decision:_ drop `value` (migration: ADD `type`/`data` → backfill text rows
  from `value` → `DROP COLUMN value`). The REST `value` parameter remains an
  API-level shortcut (later narrowed by ADR-11 to single-field `text`/`note`).
  Protocol v1 is unchanged: `secrets.get` still returns `{value}` synthesized
  from the blob.
- _Consequence:_ downgrading the server below this migration on a migrated DB
  is unsupported (pre-release, accepted); every writer writes valid `data`
  (including `seedDemo`); corrupt `data` is handled explicitly (ADR-9).

**ADR-9. Corrupt `data` is explicit fail-closed, with no fallback to `value`.**

- _Context:_ `json_each` on an unreadable blob crashed all of `secrets.list`
  with `server_error`, and reveal on a corrupt/`{}` login/card blob returned
  `field_not_found` instead of the promised fallback to `value`.
- _Decision:_ no fallbacks. SQL projection is guarded by `json_valid()` +
  `json_extract(data,'$.type') = type` — corrupt rows are marked
  `corrupt: true` (all fields `EMPTY`) without breaking the list; reveal on a
  corrupt row returns `data_corrupt`, mapped in ops to
  `server_error {reason:"data_corrupt"}` (matching `scope_corrupt`).
- _Consequence:_ one corrupt row no longer takes down `secrets.list`; the
  contract matrix extends corruption coverage to `data`.

**ADR-10. `secrets.list` is paginated (`limit`/`offset`) with a page byte budget.**

- _Context:_ the 512-entry cap assumed tiny `{key,modes}` entries (~80 B);
  typed secrets with verbatim URIs made worst-case responses
  (512 × 16 × 2 KiB ≈ 16 MiB) exceed the 512 KiB client wire cap — a large list
  killed the TCP session (`1009`), violating the invariant that ops never close
  the socket.
- _Decision:_ optional `limit` (1..512, default 512) and `offset` (≥ 0) —
  additive to v1, stable sort by `key`; the server also enforces a page byte
  budget (`maxOpFrameBytes` − 1 KiB envelope reserve). `truncated` is accurate
  for both row count and byte budget. Invalid paging params return
  `bad_request` rather than clamping.
- _Consequence:_ the `list_secrets` MCP tool gains optional `limit`/`offset`;
  agents paginate large stores without risking the session.

**ADR-11. No "primary" field concept; `identity` type removed.**

- _Context:_ the draft introduced a primary field (`password` for `login`,
  `number` for `card`, `username` for `identity`) returned by `secrets.get`
  without `field`, mirrored in `maskedValue`, and targeted by the REST `value`
  shortcut. Review found: (a) implicit defaults cause silent wrong-value reads
  (new client + old server returns password instead of username); (b) `identity`
  holds non-secrets (name/phone/address) unneeded in gateway flows while adding
  the most complexity (18 fields, separate registry); (c) the UI could not
  create `identity` at all (blocker B2).
- _Decision:_ remove primary fields everywhere. `secrets.get`/`secrets.inject`:
  single-field `text`/`note` without `field` return `value`; multi-field
  `login`/`card` require explicit `field` — otherwise `bad_request`
  `{reason:"field_required",type}`. REST `value` shortcut works only for
  `text`/`note`. `maskedValue` is removed from REST records (masks live in
  `maskedFields`); UI renders subtitles from fields. `identity` is removed from
  server, client, and UI; existing rows are marked `corrupt: true`.
- _Consequence:_ agents always name the field they want ("explicit over
  implicit"); new-client + old-server skew remains a documented risk (operators
  rebuild enclaves).

**ADR-12. REST PATCH `data`: `null` deletes a field.**

- _Context:_ the "present = replace, absent = keep" rule had no way to delete a
  field: the server validates fields as non-empty strings, so clearing a visible
  field in the console (username, TOTP, brand) silently restored it on save.
- _Decision:_ `data: {"field": null}` in PATCH removes the field from the
  payload (whole-payload validation guards integrity: deleting a required field
  returns 422). On create, `null` is 422. Secret (hidden) fields keep "empty
  input = unchanged". For URIs, `[]` and `null` are equivalent.
- _Consequence:_ the console sends `null` for visible fields that were shown
  and cleared (tracked via dialog prefill snapshot); placeholder reads
  "erase to delete".

**ADR-13. Login URIs in `secrets.list` are stripped (`scheme://host[:port]/path`).**

- _Context:_ URIs were sent verbatim to agents. URIs map internal
  infrastructure and sometimes contain credentials (`user:pass@`, query tokens),
  and `secrets.list` in M2 is global (any valid enclave cert sees the whole
  catalog). Verbatim URIs had little value since match strategies were not yet
  implemented.
- _Decision:_ two-tier model. The store keeps full URIs (shown verbatim in the
  REST console and available to future server-side matching); the ops
  projection returns `scheme://host[:port]/path`, stripping query, fragment,
  and userinfo deterministically without a URL parser.
- _Consequence:_ M2 trust model documented: an enclave cert holder sees the key
  catalog; credentials embedded in URIs are never exposed to agents.

**ADR-14. `match` strategy semantics locked before a consumer exists.**

- _Context:_ the `default|host|startsWith|exact|regex|never` enum shipped as
  inert metadata. Locking semantics early prevents divergent implementations
  (PSL suffixes like `evilexample.com` vs `example.com`, ports, case, userinfo).
- _Decision:_ specified in `protocol-v1.md`: shared normalization (strip
  userinfo before comparing, case-insensitive scheme/host, case-sensitive path,
  explicit port in entry must match, omitted port matches any), partial
  suffixes never match, PSL/baseDomain intentionally omitted. `default` is a
  synonym for `host`, reserved for future baseDomain semantics. Matching runs
  server-side on full URIs (minus userinfo); the stripped form in `list` is
  display-only.
- _Consequence:_ no consumer yet; the single divergence from Bitwarden
  (`baseDomain`) is documented.

## Unreleased — pairing link replaced by a six-digit pairing code

Web console sign-in no longer uses a one-time `/auth/connect/:code` link;
operators enter a 6-digit code (as in Zeroclaw) on `/login`.

- At startup the server logs a banner `pairing code: 123 456 …`; the code
  rotates every 5 minutes or immediately after redemption (old code revoked).
  Manual rotation via `bun run pair` now prints a code instead of a link.
- `POST /api/auth/pair` returns a 6-digit code; new public
  `POST /api/auth/pair/redeem` sets the browser HttpOnly cookie;
  `POST /api/auth/pair/consume` continues to return a Bearer token for CLI.
- Brute-force protection: 5 failures per IP in 60 s → `429`; 25 failures in a
  60 s sliding window across all IPs → 60 s global lockout (the ban absorbs the
  burst and resets the counter afterwards); success resets only the per-IP
  budget, leaving the global window intact. `Origin` outside `Host` and
  `MUZZLE_CORS_ORIGIN` → `403`. Budgets are separate from `requireAdmin`.
- Removed `GET /auth/connect/:code` and `auth/pairing-link.ts` (link-preview
  protection is no longer needed).

## Unreleased — enclave channel over direct TCP + mTLS (`muzzle-tcp-v1`)

Replaced application-level E2EE (`muzzle-e2ee-v1` over WebSocket, commit
`0992802`) with a dedicated TCP port using mutual TLS and a binary
length-prefixed protocol.

### Architecture Decision Records (ADR)

**ADR-1. Direct TCP between enclave and server; proxies/tunnels out of scope.**

- _Context:_ enclave binary and server have direct reachability (public IP VPS,
  port forward, or shared VPN). Cloudflare Tunnel / L7 proxies are out of scope.
- _Rationale:_ (a) L7 proxies inspect/drop WS traffic, do not support client
  certs, and cannot proxy arbitrary TCP — which was the only reason for
  hand-rolled E2EE; (b) over direct TCP, standard TLS handles channel
  encryption + mutual auth instead of ~900 lines of custom crypto.
- _Consequence:_ `muzzle-e2ee-v1` (hand-rolled STS, HKDF, AES-GCM envelope,
  Ed25519 pinning) is removed.

**ADR-2. Enclave channel moves from `/ws/enclave` (on HTTP `:8081`) to a dedicated TCP+TLS port (`MUZZLE_ENCLAVE_TCP_PORT`, default `8443`).**

- _Rationale:_ plane separation — browser web UI and admin WS stay on `:8081`
  (can sit behind a standard HTTP proxy), while enclaves get a dedicated port
  with `requestCert` enabled and no HTTP/WS artifacts (no upgrade, no client
  frame masking, no proxy idle timeouts).
- _Consequence:_ `/ws/enclave` is removed from the WS handler; admin WS
  (`/ws/admin`) is untouched.

**ADR-3. Mutual auth at the TLS layer (mTLS), not application signatures.**

- Server: self-signed Ed25519 certificate
  (`MUZZLE_TLS_CERT_PATH`/`MUZZLE_TLS_KEY_PATH`; generated at startup for dev
  if unset, fingerprint logged).
- Client (enclave): self-signed Ed25519 certificate with `CN=<enclaveId>`,
  generated during `POST /api/enclaves/build` and embedded in the binary with
  its private key. The server verifies `getPeerX509Certificate().fingerprint256`
  against `enclaves.cert_fingerprint` (normalized hex sha256 DER) and
  `revoked_at` — instant revocation without CRL/OCSP.
- Client pins the server certificate: embedded in the binary and passed as `ca`
  to `Bun.connect({tls})` — MITM/CA substitution is impossible without
  rebuilding.
- _Rationale:_ standard, audited TLS 1.3 (Bun/OpenSSL) instead of a custom
  Noise-like protocol; revocation is a DB check rather than PKI infrastructure.

**ADR-4. Binary framing over TCP: `uint32BE len | uint8 type | payload`, UTF-8 JSON payload.**

- Frame types: `welcome 0x01`, `op 0x02`, `ok 0x03`, `err 0x04`, `ping 0x05`,
  `pong 0x06`, `bye 0x7F` (`{code, reason}` — same close codes:
  4401/4403/4408/4409/4410/1002/1009/1011).
- _Rationale:_ domain messages (JSON) and hub logic (admit/conflict/supersede,
  heartbeat, ops) stay unchanged — only the transport adapter changes; binary
  headers are cheaper than WS and independent of HTTP parsers. Frame size caps
  remain (`MUZZLE_OPS_FRAME_BYTES` + wire cap).
- _Consequence:_ client reconnect/backoff and close-code table stay intact;
  `4402` (untrusted server) is now a terminal TLS pin-verification failure.

**ADR-5. The server stores secrets itself, so E2EE "against the server" added no threat-model value.**

- Muzzle is a gateway over a secrets store (SQLite/`secrets.json`): the server
  by definition knows the values. E2EE over WS only protected against
  intermediaries (proxies, logs); over direct TCP, TLS does that job.
  App-level encryption on top of TLS is redundant work with no gain.

**ADR-6. Dependencies and build.**

- Self-signed Ed25519 X.509 generation is **in-process** (`core/x509.ts`, pure
  DER encoder + `node:crypto`): no dependency on the `openssl` CLI (macOS
  `/usr/bin/openssl` is LibreSSL without Ed25519; slim images may omit
  `openssl`). Zero npm dependencies preserved.
- Runtime: server aborts at startup with a clear error on Bun < 1.4.5
  (`requireBunVersion` in `app.ts`) — on 1.4.0–1.4.4 `Bun.listen({tls})`
  silently failed to enable TLS.
- Docker: `EXPOSE 8081 8443`, compose forwards `8443:8443`.
- Client: pin mismatch is detected via a `pinMismatch` flag (not error text)
  and aborts the socket with `terminate()` (`SO_LINGER=0`) so an untrusted
  server cannot inject `bye`; client replies `pong` to server `ping`; server
  rate-limit terminates sockets via `terminate()`.
- `clients/basic/build.sh`: `--env="MUZZLE_EMBED_*"` embeds `CLIENT_CERT`,
  `CLIENT_KEY`, `SERVER_CERT` (pin), `ENCLAVE_TCP_PORT`, `BASE_URL`; auto
  loading of `.env`/`bunfig.toml` remains disabled.
- Server cert rotation = rebuild client binaries (same as Ed25519 key pin in
  v1); per-enclave client certs are revoked via `revoked_at` without rebuild.

**Runtime note:** `Bun.listen({ tls })` with peer certificates works starting
in Bun 1.4.5 (on 1.4.0 TLS on the TCP listener was silently disabled and
`getPeerX509Certificate()` returned `undefined`). The project pins 1.4.5 in
`.bun-version`, and the server validates `Bun.version` at startup. The client
compares the peer certificate fingerprint against the embedded pin in `open`
because `ca` validation in Bun 1.4.x does not always reject an untrusted cert.

### Removed

- `server/src/core/channel.ts`, `clients/basic/src/enclave/channel.ts`
  (hand-rolled STS/HKDF/AEAD), `server_identity` table, `enclaves.public_key`
  column (replaced by `cert_fingerprint`), E2EE handshake in
  `transport-ws-enclave.ts`, tests `enclave-e2ee.test.ts`/`channel.test.ts`.

### Preserved

- Hub domain semantics: one active session per enclave, `4409 conflict` /
  `4410 supersede`, revoke kill-switch (`4403`), heartbeat/stale, frame limits,
  admin WS and web UI contract, REST API.
