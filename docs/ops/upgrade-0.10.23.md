# 0.10.23 upgrade note

Batch 0.10.23 integrates the CR15-CR22 clean-room refactor epic onto the
0.10.x line (integrated base `base/0.10.23` @ `c380a4c1`, which merges the
CR20 test-suite batch with the CR22 base). Every ticket is internal
refactoring, test-harness deduplication, or single-source-of-truth
derivation; no wire, REST, MCP, or SQLite contract changes are introduced
(see the compatibility section for the bounded, tested exceptions).
`version.txt` / release-please are untouched by the batch, exactly as in
the 0.10.10/0.10.11 notes.

This note is a new per-release file (`docs/ops/upgrade-0.10.23.md`): no
0.10.20/0.10.22 upgrade notes exist, and the established strategy is one
`upgrade-<version>.md` per release.

## Scope and measured LOC accounting (CR15-CR22)

Classifier: p = physical lines (`splitlines`); nc = non-empty lines not
starting with `//`, `/*`, `*`, `*/`. Budgets in the original tickets were
stretch targets; the numbers below are the measured actuals reported by each
batch. Archived/Bin tickets are excluded: CR15-06 (skipped, needs contract
corrections first), CR16-05/06/07/11, CR17-04/05/06, CR18-06 (merged into
CR18-05), CR19-06/07 (Bin). Relocation is reported separately and is not
net savings.

| Ticket       | Commit(s)                                                                                      | Change                                                    | Measured p/nc delta                                                                                                                                               |
| ------------ | ---------------------------------------------------------------------------------------------- | --------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| CR15-01      | `696f3ec2` (pre-existing on the line)                                                          | `core/config.ts` clean-room rewrite                       | -805p / -325nc                                                                                                                                                    |
| CR15-02      | `4819b71c`                                                                                     | `McpStateDto` decorator order fix                         | production line-neutral; test +6p                                                                                                                                 |
| CR15-03      | `19ae7a6e`                                                                                     | verified dead-code purge                                  | production -410p / -327nc (total -454p / -365nc)                                                                                                                  |
| CR15-04      | `bf4e9dc9`                                                                                     | test-support modules relocated to `<pkg>/test/`           | net +2p / 0nc; **997p / 724nc relocated** (not savings)                                                                                                           |
| CR15-05      | `6e46deff` + `f9669ecc`                                                                        | compose defaults generated from the vocabulary            | `check-compose.ts` 455p->171p; scripts 552p->472p; +146p generator, +93p generator tests, +513p templates                                                         |
| CR15-07      | `4124266e` + `01f58ce2`                                                                        | browser DTO test audit/prune                              | -443p / -380nc; 91 tests/469 asserts -> 33 tests (follow-up restored the required-action pin)                                                                     |
| CR15-08      | `2cc2d668` + `d92f8dc5`                                                                        | egress policy tests parameterized                         | -32p / +3nc; 72->42 tests; runtime asserts 418->416 (two duplicate rows dropped)                                                                                  |
| CR15-09      | `a3d4a6f5`                                                                                     | shared tunnel test frames/harness                         | net -236p / -234nc                                                                                                                                                |
| CR16-01      | `5999d5db`                                                                                     | `validateOrThrow` + parsed-value readers                  | -60p / -79nc                                                                                                                                                      |
| CR16-02      | `3f212d18`                                                                                     | BrowserTool skeleton                                      | +49p / +7nc (net positive, reported honestly)                                                                                                                     |
| CR16-03      | `b5ae2f4a`                                                                                     | shared ingress HTTP bootstrap                             | -29p / -45nc on two files + new `ingress-http.ts` +92p/+50nc -> net +63p / +5nc                                                                                   |
| CR16-04      | `81657ff0`                                                                                     | shared `pollOperation` + DTO claim readers                | +87p / +23nc (net positive, reported honestly)                                                                                                                    |
| CR16-08      | `f8e91576`                                                                                     | browser tool fixture `setup()`                            | -83p / -89nc; all 125 tests preserved                                                                                                                             |
| CR16-09      | `d73660ee`                                                                                     | sudo-gate `standardDeps`                                  | -179p / -206nc; all 68 tests preserved                                                                                                                            |
| CR16-10      | `13ac9c2d`                                                                                     | egress manager lifecycle helpers                          | -25p / -54nc; all 52 declarations preserved                                                                                                                       |
| CR16-12      | `94e0d8d3` + `d7f917e5`                                                                        | `Dto.toJsonSchema` emitter; registry deleted              | net production -46p / -74nc (deleted `schema-contract.ts`, -678 lines)                                                                                            |
| CR17-01      | `73eb990f`                                                                                     | single window Escape listener                             | `App.tsx` -14p / -14nc; tests +43p / +34nc                                                                                                                        |
| CR17-02      | `103b6c47`                                                                                     | web wire guards -> validator DTOs                         | `types.ts`+`wire-dtos.ts` combined **+266p / +114nc** (corrected accounting); tests +285p / +241nc                                                                |
| CR17-03      | `8d3e3e20` + `0d576827`                                                                        | `withQuery`/`listEnvelope`/`sendJson`                     | `api.ts` +3p / -14nc; tests +76p / +65nc                                                                                                                          |
| CR18-01      | `3424732d`                                                                                     | shared `EDITABLE_MUTATION_SOURCE`                         | -112p / -75nc                                                                                                                                                     |
| CR18-02      | `ff8505d7`                                                                                     | `withBody` wrapper (14 arms)                              | -17p / -3nc                                                                                                                                                       |
| CR18-03      | `2e5f77cb`                                                                                     | shared teardown kill set                                  | -2p / -11nc (+2 regression tests)                                                                                                                                 |
| CR18-04      | `a35349c9`                                                                                     | `rejectPrepare`/`rejectQuota`/`readRootEntries`           | -97p / -68nc                                                                                                                                                      |
| CR18-05      | `fa4e502c`                                                                                     | shared session test harness (merges CR18-06)              | net +46p / +30nc (suites -104p/-77nc, helpers +150p/+107nc)                                                                                                       |
| CR18-07      | `75f10418`                                                                                     | shared temp helper adoption                               | -1p / -1nc                                                                                                                                                        |
| CR19-01      | `05edc0dc`                                                                                     | `validateOrThrow` + nested challenge DTO                  | combined -23p / -45nc                                                                                                                                             |
| CR19-02      | `21b34b40`                                                                                     | shared navigation pipeline                                | -86p / -83nc                                                                                                                                                      |
| CR19-03      | `2cdb6e67`                                                                                     | static DDL externalized to `core/sql/*.sql`               | `db.ts` -296p / -308nc; new `.sql` +339p/+322nc, `.sql.d.ts` +24p/+8nc, `db-migrations.test.ts` +24p/+17nc -> net repo +91p / +39nc (**relocation, not savings**) |
| CR19-04      | `20b56857`                                                                                     | vaultwarden alias pickers                                 | driver -11p / -45nc; tests +204p / +177nc                                                                                                                         |
| CR19-05      | `c78bdbfc`                                                                                     | `ports-v2`->`tunnel-ports` rename + `OpAuditRecorder`     | combined -8p / -2nc (**relocation**)                                                                                                                              |
| CR20-01      | `db817207`                                                                                     | shared browser stack/fixtures harness                     | net incl. helpers -127p / -208nc (test-only)                                                                                                                      |
| CR20-02      | `208ec342`                                                                                     | shared hub test-support harness                           | net incl. helper +166p / +68nc (test-only)                                                                                                                        |
| CR20-03      | `45cff0f3`                                                                                     | thin `createSudoHarness`                                  | -88p / -99nc (test-only)                                                                                                                                          |
| CR20-04      | `bdd9ef5a`                                                                                     | `browser.e2e.ts` op helpers                               | net incl. helper -299p / -333nc (test-only)                                                                                                                       |
| CR21-01...08 | `543cae32`, `814d919e`, `35261d62`, `58ac88e8`, `d7bb7adf`, `b8e64e02`, `b5ef82e8`, `596516da` | validated-DTO pass-through spreads, shared factories      | per-ticket -4/-13, -11/-17, -1/-10, +12/+1, -2/-7, -3/-13, -8/-13, -1/-7; batch aggregate **-18p / -79nc** over 21 files                                          |
| CR22-01      | `aacc32b5` + `c9825a1b`                                                                        | navigator error-code vocabulary SSOT + exhaustive Hub map | +189p / +113nc; follow-up +65/-22                                                                                                                                 |
| CR22-02      | `fdf9d001` + `4f400bed`                                                                        | SQL CHECK enums derived from protocol constants           | +88p / +64nc; follow-up +22/-4                                                                                                                                    |
| CR22-03      | `43fa79af` + `99cf7a29`                                                                        | web wire DTO compile-time protocol checks                 | +68p / +41nc; follow-up +17/-13                                                                                                                                   |
| CR22-04      | `1cacb150` + `199c2e8f`                                                                        | JSON-Schema emitter hardening + `@IsNullable`             | +80p / +60nc; follow-up +104/-6                                                                                                                                   |

Batch totals (git numstat vs each batch base): CR15 -723p/-489nc for
CR15-02...09 (-1528p/-814nc including the pre-existing CR15-01; 57 files,
+2430/-3958 vs `720cdc67`); CR16 29 files +3124/-2121; CR17 production
+255p/+86nc (9 files +989/-328); CR18 11 files +1219/-1233; CR19 31 files
+1560/-1034; CR20 17 files +1507/-1855 with **zero production files**; CR21
21 files +221/-239; CR22 original four +425p/+278nc (21 files +475/-50)
plus follow-ups +208/-45. The integrated release diff vs `720cdc67`
(v0.10.14) at `c380a4c1` is **175 files, +11760/-10779**; vs `base/0.10.22`
(`be195d5f`) it is 40 files, +2169/-1929 (CR20 batch + CR22 + follow-ups +
the integration merge).

## Wire, REST, MCP and SQLite compatibility

Zero breaking changes, bounded to the contracts actually tested:

- **MCP tool schemas (CR16-12, CR22-04).** The new `Dto.toJsonSchema`
  emitter reproduced 17/18 tool schemas canonical-identical to the
  pre-change capture; the single approved diff (`browser_act` click_at
  x/y gain `minimum: 0` / `maximum: 100000`, derived from the DTO's
  `@Min`/`@Max`) is folded into the golden fixture
  (`clients/basic/src/tools/emitted-schemas.fixture.ts`). CR22-04's emitter
  hardening (unknown `@JsonSchema.fields` keys now throw; `@IsNullable`
  emitted as a null-admitting type union, follow-up `199c2e8f` widens
  `enum` with the JSON null value for `@IsIn`+`@IsNullable`) leaves all
  18 tool schemas byte-unchanged — `clients/basic/src/tools/catalog.test.ts`
  passes with no
  fixture diff.
- **Web wire guards (CR17-02, CR22-03).** All seven object guards keep
  their signatures, boolean type predicates, and field-by-field
  accept/reject semantics; unknown keys stay tolerated. Two documented
  intentional narrowings: `SecretRecord.maskedFields` and
  `SourceRecord.config` now reject arrays (the old `typeof === "object"`
  checks accepted them incidentally; no producer sends an array).
  CR22-03 adds compile-time-only correspondence assertions; runtime
  behavior is unchanged.
- **Validation semantics (CR15-02, CR19-01, CR21, CR22-01).** CR15-02
  moves `@IsOptional()` below the constraint decorators on
  `McpStateDto` (TC39 bottom-up order per AGENTS.md) — a behavior fix
  pinned by new partial-payload tests. CR19-01 adopts `validateOrThrow`
  with byte-exact message/status/code parity pinned by
  `expectNavErrorFull` tests. CR22-01 makes the navigator error-code
  vocabulary a protocol SSOT with an exhaustive Hub map; 16
  previously-silent codes receive explicit `navigator_error` entries
  (the same fallback they effectively had), and follow-up `c9825a1b`
  makes the Hub-code lookup own-property based so inherited names
  (`__proto__`, `constructor`, ...) fail closed to `navigator_error`.
- **SQLite DDL (CR19-03, CR22-02).** CR19-03 externalized the static DDL
  into `core/sql/*.sql` text imports with a byte-exact proof: all eight
  rendered schema values (SCHEMA, OPS_LOG_SCHEMA, both DDL builders'
  four table-name variants) are byte-identical before/after. CR22-02
  derives the four remaining fresh-schema CHECK lists from protocol
  constants; follow-up `4f400bed` restored the pre-CR22
  `refresh_mode` DDL byte order (`CHECK (refresh_mode IN ('op','cache'))`)
  while still deriving the member set from `REFRESH_MODES`, pinned by a
  byte-exact parity test that fails loudly if a new mode changes the
  rendering. `DB_SCHEMA_VERSION` is **3 at both v0.10.14 (`720cdc67`)
  and this batch** — unchanged; historical migration ALTERs stay
  byte-frozen; fresh-vs-migrated render parity is preserved.

## Rolling upgrade / rollback safety — with explicit caveats

- Same-schema-version rolling upgrades (0.10.14 <-> 0.10.23, both
  `DB_SCHEMA_VERSION = 3`) are safe: no migration runs, and the fresh and
  migrated DDL render identically (CR19-03 byte-exact proof, CR22-02
  parity tests, `server/src/core/db-migrations.test.ts`).
- **Caveat — downgrade evidence is pinned to v0.9.21, not a live 0.10.x
  restart.** `e2e/db-downgrade.e2e.ts` pins the previous release line
  v0.9.21 (`8496f505`), the first release enforcing
  `PRAGMA user_version`; it proves the old binary refuses a
  current-schema database with the stable refusal message and leaves the
  file byte-identical (executed for this note: 3 pass / 0 fail). No
  0.10.x downgrade matrix was added — adding one was not feasible in the
  clean-room environment — so the rollback claim is deliberately narrow:
  downgrades between 0.10.x peers are covered only by the unit-level
  migration guards, not by a live binary pair.
- **CR21-04 behavior note.** The shared `artifactIdentity` helper
  structurally enforces the never-both credential union: at the build
  manifest site an input carrying both a complete cert/key pair and an
  enrollment token now emits the pair only. No caller or test constructs
  that input (routes/update select exactly one), so all reachable
  behavior is identical.

## CR20 test-rewrite parity evidence

All four CR20 tickets are test-only (`git diff --name-only` over the
batch contains zero production files). Parity was proven by measurement,
not by an inventory script (no `check-test-inventory.ts` exists; the
durable evidence is the per-ticket before/after counting recorded in the
batch reports and summarized here):

- **CR20-01** (six browser suites + new `browser-stack.ts` /
  `browser-fixtures.ts`): all `test(`/`describe(` declaration lines
  byte-identical vs base for all six suites (at the CR20-01 ticket
  boundary browser-ops had 126 tests / 24 describes before and after;
  CR19-02, integrated after CR20-01, added one test, so the file has
  127 `test(` declarations at HEAD — the 126->126 parity claim is
  boundary-scoped, not a HEAD count). Six suites -624p/-561nc; including the new
  helpers, net -127p/-208nc.
- **CR20-02** (five hub suites + new `hub-test-support.ts`): declaration
  lines byte-identical for all five files (ports-v2 keeps 16 describes /
  77 tests). Five suites -75p/-76nc; including the helper, net
  +166p/+68nc. Additive test-only fix: ws-admin and hub-admin-channel
  previously never closed their in-memory DBs; both now register core
  cleanup in `afterEach`.
- **CR20-03** (`sudo/service.test.ts`): declaration diff empty —
  9 describes / 52 tests identical; static `expect(` count 165 before /
  165 after (13 removed assertion lines are semantically-identical
  rewrites). The 662 figure quoted in the CR20 batch report is the
  **runtime** expect total across the four sudo verification files
  (88 pass / 662 expects; `service.test.ts` alone runs 52 pass /
  273 expects), not a static count of this file; -88p/-99nc.
- **CR20-04** (`e2e/browser.e2e.ts` + new `e2e/browser/ops.ts`): 84
  top-level `test(` before/after; 188 op round-trips before/after (178
  via helpers + 10 direct `callOp`); 182 recordings before/after; all 6
  intentional no-record exclusions preserved as bare `callOp`;
  connection mix identical (ctx.conn 163 / conn 21 / conn2 4); net
  including the helper -299p/-333nc. Authority note: the 84 top-level
  `test(` count is static-grep reproducible at HEAD; the 188 / 182 /
  6-exclusion / connection-mix figures are recorded evidence from the
  CR20 batch report, confirmed by the CR20 cross-review's old/new
  source-order comparison of all 188 op call expressions — they are not
  raw static-grep reproducible at HEAD because the call sites moved
  into `e2e/browser/ops.ts`.

## Verification results for this gate (CR23-01)

Executed in the `fix/0.10.23-clean-room-batch` worktree (bun 1.5.0 at
`~/.bun/bin/bun`; `bun install --frozen-lockfile` exit 0, no lockfile
churn). The first pass ran at `c380a4c1` + this note (`e55d1690`); the
CR23-01 review follow-up `e8b277ea` (declaration-file exclusion in
`scripts/check-coverage.ts`) then landed, and `check`, `typecheck`,
`test:coverage` and `coverage:check` were re-run at that state — the
table below reflects the re-run. The bench/build/e2e rows were measured
at `e55d1690` and carry over unchanged: the follow-up touches only the
coverage gate script and this note. Exact commands and results:

| Command                              | Exit | Result                                                                                                                                                                                                    |
| ------------------------------------ | ---- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `bun run check`                      | 0    | 857 files (856 at base + this note); 19 warnings / 9 infos — the pre-existing baseline, none new                                                                                                          |
| `bun run typecheck`                  | 0    | all 12 workspaces                                                                                                                                                                                         |
| `bun run test:coverage`              | 0    | **6191 pass / 3 skip / 0 fail**, 342 files, 151312 expects, 208.27s (re-run at follow-up HEAD); the 3 skips are root-only tests (browser-launcher per-session-uid x2, Executor.exec root-owned binary x1) |
| `bun run coverage:check`             | 0    | **green after follow-up `e8b277ea`** — 376 product files in lcov, lines-hit 92.9% (46476/50026) >= 92% floor; see the coverage section below                                                              |
| `bun run bench:server`               | 0    | all contract checks `ok: true`; startup 140 ms, latency p50 0.24 ms / p95 0.47 ms                                                                                                                         |
| `bun run check:compose`              | 0    | generator drift check + all render smoke scenarios pass (Docker Compose v5.8.1; `docker compose config` only, no builds/starts)                                                                           |
| `bun run build:web`                  | 0    | web bundle built                                                                                                                                                                                          |
| `bun run build:client`               | 0    | `dist/muzzle-exclave` compiled                                                                                                                                                                            |
| `bun run build:execd`                | 0    | `dist/muzzle-execd` compiled                                                                                                                                                                              |
| `bun run bench:compact-snapshot`     | 0    | ALL THRESHOLDS PASS (compaction, diff, ref-safety, CPU)                                                                                                                                                   |
| `bun run bench:inline-visual`        | 0    | all acceptance checks true (wire cap, dedup, ladder)                                                                                                                                                      |
| `bun test ./e2e/binary.e2e.ts`       | 0    | **12 pass / 0 fail**, 129 expects (compiled exclave vs real server, free ports, temp dirs)                                                                                                                |
| `bun test ./e2e/db-downgrade.e2e.ts` | 0    | **3 pass / 0 fail**, 18 expects (pin v0.9.21 @ `8496f505`; cached old worktree, no new worktree created)                                                                                                  |

Not executed, with prerequisites and reasons (no skipped command is
claimed as passed):

- **`bun run verify` as a single command** — not run as one invocation;
  every component was run individually above. With follow-up `e8b277ea`
  landed, every locally-runnable component exits 0. `test:e2e` was not
  run as a whole for the host-safety reason below — a deliberate skip,
  not a known exit-1 failure. (Before `e8b277ea`, `coverage:check`
  deterministically exited 1 on the `.sql.d.ts` records; see the
  coverage section.)
- **`bun run test:e2e` (binary + sudo) as a whole / `e2e/sudo.e2e.ts`** —
  skipped. On this host the sudo suite's real-root cases **auto-activate**
  (`rootAvailable()` = Linux + `/run/systemd/system` present +
  `sudo -n true` succeeds — all true here), which starts a root-owned
  `muzzle-execd` daemon, writes root-owned files, and executes grants via
  `systemd-run` scopes. That is host-mutating on a machine that is
  running a live muzzle stack (`muzzle`, `muzzle-navigator-1`,
  `muzzle-tailscale-muzzle-1` containers present), so it was not run.
  `binary.e2e.ts` was run separately (above). The A1 non-root cases and
  all root cases of `sudo.e2e.ts` are therefore **unexecuted** here.
- **Root release gate `MUZZLE_E2E_REQUIRE_ROOT=1`** — not executed (same
  reason); no green CI e2e-root evidence was available in this
  environment. Outstanding for release sign-off: run on a dedicated lab
  host or via CI.
- **`bun run test:e2e:browser`** — not run. It brings up and tears down
  the root compose stack (`compose down -v` in teardown) and would
  collide with the live containers above. The manual-only, non-release-gating
  policy from `upgrade-0.10.10.md` is **kept unchanged** by this release.
- **`bun run test:e2e:console`** — not run. The suite targets a live Hub
  (default port 8081) and mutates secrets, the sudo gate, and approvals;
  against this host that means the production stack. It remains CI-only
  via `docker-smoke.yml` (disposable compose project).
- **v4 regression/latency catalog (Tier 1 + Tier 2, 35 core scenarios)** —
  not executed. It requires a production admin session, a live connected
  exclave, and browser sessions against production targets, and the
  catalog's hard rules forbid running it against production from a
  clean-room worktree. The durable contract from the 0.10.14 baseline
  (`720cdc67`) stands: 32 PASS / 2 PARTIAL / 1 DRIFT, 4 PERF_INVALID
  (S03, R01, R04, R11), 0 FAIL / 0 BLOCKED, 0 reproducible PERF_REGRESSION.
  **No 0.10.23 catalog run exists** — this is an open residual for
  release sign-off (see below), not a passed gate.

## Coverage gate status and ratchet decision

**Status: green.** `bun run coverage:check` exits 0 at this note's HEAD
(after follow-up `e8b277ea`): 376 product files present in lcov, product
lines-hit **92.9%** (46476/50026) against the 92% floor.

History, for the record: on the clean integrated base (`c380a4c1`) and at
`e55d1690` the gate exited 1 with:

```
coverage manifest: product files without an lcov SF record:
  - server/src/core/sql/ops-log.sql.d.ts
  - server/src/core/sql/schema.sql.d.ts
  - server/src/core/sql/secret-sources.sql.d.ts
  - server/src/core/sql/secrets.sql.d.ts
```

Root cause: the four `*.sql.d.ts` files added by CR19-03 (`2cdb6e67`) are
pure compile-time declarations (`declare const source: string; export
default source;`) for the `.sql` text imports. They are erased at compile
time and never loaded at runtime, so `bun test --coverage` can never emit
an `SF` record for them, and the gate's `walk()` matched them via its
`/\.(ts|tsx)$/` filter. The failure had existed on this line since CR19-03
landed; the CR19-CR22 batch reports ran `check`/`typecheck`/focused suites
but not the full coverage gate, so it was not caught earlier.

Fix (CR23-01 review follow-up `e8b277ea`, this branch):
`scripts/check-coverage.ts` `walk()` now excludes `*.d.ts` declaration
files outright instead of requiring per-file `TYPES_ONLY` entries —
declaration files are a category that is never executable, unlike the
`TYPES_ONLY` `.ts` modules, which are loadable and side-effect imported by
`server/test/coverage-manifest.test.ts`. `MIN_PRODUCT_LINES_HIT_PCT` stays
92, the `LH > 0` per-file floor and the `E2E_ONLY`/`TYPES_ONLY` semantics
are unchanged, and every other product file count is unchanged (376 files
walked now vs 380 before; the four `.d.ts` files contributed no lcov
records, so the measured percentage is identical before and after the fix:
46476/50026 = 92.9%).

**Ratchet decision: `MIN_PRODUCT_LINES_HIT_PCT` stays at 92.** The gate is
now green and the percentage check is actually exercised end-to-end, but
92.7% (measured when the ratchet landed at 0.10.10) -> 92.9% is within the
run-to-run variance the floor was explicitly set to absorb, and the brief
permits raising only on a clearly measured, safe improvement — a 0.2-point
move inside the variance band is not one. The floor is unchanged; the gate
now enforces it.

## Residual risks and blockers for release sign-off

1. **Coverage gate failure on the base — resolved** by follow-up
   `e8b277ea` on this branch (declaration-file exclusion in
   `scripts/check-coverage.ts`); `bun run coverage:check` now exits 0 and
   the percentage floor is enforced end-to-end. The remaining
   `bun run verify` gap is the host-safety-skipped `test:e2e` (item 2),
   not the coverage gate.
2. **Root sudo E2E unexecuted** — the `MUZZLE_E2E_REQUIRE_ROOT=1` release
   gate still needs a dedicated lab host or green CI e2e-root run;
   `e2e/sudo.e2e.ts` root cases (and its A1 cases) were not executed here.
3. **No 0.10.23 v4 catalog run** — the 35-scenario Tier 1 + Tier 2
   production regression/latency catalog has not been executed against
   0.10.23; the 0.10.14 baseline contract is recorded above and the run
   remains outstanding (production-safe host required).
4. **Browser/console E2E not executed locally** — manual-only policy
   unchanged; console E2E evidence comes from CI `docker-smoke.yml` only.
5. **Downgrade evidence pinned to v0.9.21** — no live 0.10.x restart
   matrix (narrowed claim, see the rollback section).
6. Known product caveats carried over from the catalog (unchanged by this
   batch): Console per-exclave ACL UI gap, profile storage quota error
   flattening to `navigator_error`, live SPA `pushState` proof limited to
   Tier 3, outer-host MCP coercion, manual-only browser E2E.
