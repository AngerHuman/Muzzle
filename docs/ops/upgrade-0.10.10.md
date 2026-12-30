# 0.10.10 upgrade note

Batch 0.10.10 closes the 0.10.x line with two changes: the exclave identity
redesign (T24b, `fix(identity)`) and the mechanical quality gates (T9b,
`chore(quality)`). Both are backward-compatible; no schema downgrade is
involved and `version.txt` / release-please are untouched by the batch.

## Exclave identity: CSR enrollment replaces embedded keys (T24b)

Default builds no longer embed an mTLS private key. The full lifecycle is
documented in [`../design/self-update.md`](../design/self-update.md)
("Enrollment lifecycle"); the operator-visible parts:

- **New exclaves enroll at first start.** The artifact carries an enrollment
  token (`MUZZLE_EMBED_ENROLL_TOKEN`) instead of a client key. The binary
  generates its keypair on the host, sends a CSR to
  `POST /api/exclaves/:id/enroll` (Bearer token, never a URL), verifies the
  Hub-issued certificate against its pinned server certificate, and stores
  key + certificate 0600 in the 0700 runtime dir
  (`~/.local/share/muzzle/<exclaveId>/identity-*.pem`).
- **Existing exclaves keep working.** Admission still accepts the current,
  next and previous certificate fingerprints, so pre-0.10.10 binaries with
  embedded identities connect unchanged. Migration is per exclave: turn off
  `MUZZLE_EXCLAVE_LEGACY_EMBED` (if it was set) and rebuild
  (`POST /api/exclaves/:id/update`) — the new binary enrolls, its first
  handshake promotes the new identity, and the old one retires into the
  grace window (`MUZZLE_UPDATE_CERT_GRACE_MS`, default 7 days) before being
  refused 4401.
- **Legacy embed is an explicit opt-in.** `MUZZLE_EXCLAVE_LEGACY_EMBED=1`
  restores the pre-0.10.10 build (client cert/key minted server-side and
  embedded). Use it only while a fleet cannot enroll yet; it is meant to be
  removed again.
- **Revocation is unchanged and total.** A revoked exclave is refused 4403 at
  the handshake whichever identity it presents, and enrollment answers 410.
- **Rotation.** Re-enroll by deleting the stored identity files or starting
  once with `MUZZLE_REENROLL=1`; a rebuild additionally rotates the
  enrollment token, so an artifact cloned before the rebuild can no longer
  enroll. Threat-model delta: a cloned artifact is now an enrollment
  capability, not a stolen identity — and the token rotation kills clones.
- **Installer flow.** `--sudo-gate` resolves the mTLS identity read-only
  (embedded legacy credentials or the agent's stored identity) and never
  writes the agent's runtime dir. On a fresh host, start the agent once
  first so it enrolls, then run the installer. Offline installs
  (`--execd-file` / `--grant-keys-file`) need no identity. See
  [`sudo-execd.md`](sudo-execd.md).

Regression coverage: `server/test/exclave-enrollment.test.ts` (enroll,
rotate, revoke, legacy coexistence, grace expiry, rate limit, no secret
logging), `packages/protocol/src/csr.test.ts` (CSR round-trip, tamper
detection, issuance verification), `clients/basic/src/channel/enroll.test.ts`
(client resolution and fail-closed verification), `server/test/build-env.test.ts`
and `server/test/exclaves.test.ts` (the build embeds no private key), and the
real compiled-binary suites `e2e/binary.e2e.ts` / `e2e/sudo.e2e.ts`, which
enroll end to end against a real Hub.

## Mechanical invariant gates (T9b)

New lexical tripwires, each with an explicit documented-exception allowlist;
a new violation fails the gate by file:line:

- `server/test/architecture.test.ts` — no raw `new Response` in feature code
  outside the `core/http` helper home (downloads go through the new
  `attachment()` helper) and the documented streaming/static exceptions; no
  SQL `json_extract` over secret value columns; no handwritten input
  validation in feature routes outside documented exceptions (the
  rotation-status `pinsHash` query now goes through a `@muzzle/validator`
  DTO); every `features/*/validation.ts` must use `@muzzle/validator`.
- `scripts/check-boundaries.test.ts` (repo-wide) — no private-key material in
  committed files outside the reviewed public test vectors; no
  `...process.env` spread into a `Bun.spawn`/`Bun.spawnSync` child env; no
  sync file creation (`writeFileSync` / `openSync` with a creation flag)
  without an explicit mode — two pre-existing umask-dependent writes
  (`features/sudo/execd-dist.ts` cache, `navigator/src/profile-store.ts`
  meta) were fixed with explicit modes to satisfy the gate.

## Coverage floor ratchet (T9b)

`scripts/check-coverage.ts` now requires, on top of the existing per-file
`SF` manifest: every product file must have `LH > 0` (loaded but never
executed fails by name), and the product-wide lines-hit percentage must not
drop below the ratchet floor (`MIN_PRODUCT_LINES_HIT_PCT`, set to 92 from the
92.7% measured at landing). The floor only ever moves up. The `E2E_ONLY`
exemptions (`clients/basic/src/index.ts`, `navigator/src/main.ts`,
`web/src/frontend.tsx`) and `TYPES_ONLY` were re-reviewed at 0.10.10 and stay:
all are entry points with import-time side effects or compile-time-erased
modules; the rationale is documented in the script header.

## Browser e2e: manual-only, not release-gating (T9b decision)

`bun run test:e2e:browser` (the Docker Compose Camoucat suite,
`e2e/browser.e2e.ts`) runs **nowhere in CI** and is explicitly **manual-only
and non-release-gating** as of 0.10.10. No workflow was added: the suite
brings up and tears down the root `docker-compose.yml` stack
(`compose down -v` in teardown), which collides with any running deployment
of the same compose project — including production containers on an
operator's machine — and it could not be verified in the batch environment
for exactly that reason (a live muzzle stack was running). Running it
manually: bring up the root compose stack plus `e2e/browser/compose.override.yml`
(`--profile browser`), then `bun run test:e2e:browser`; it needs Docker with
the navigator/Camoucat image available. The console browser suites
(`test:e2e:console`, playwright-core) DO run in CI via `docker-smoke.yml`.

## Note on the regression catalog

The Anytype regression catalog and scenarios are reworked separately after
0.10.10 (Antigravity); this batch deliberately does not touch them.
