# Versioning and releases

Muzzle has **one product version**. It is a single SemVer that covers the Hub
(`server/`), the web console (`web/`) and every exclave binary an operator
builds from that Hub (`clients/basic/`). There are no per-component versions and
no protocol negotiation.

## The single source of truth: `version.txt`

```
version.txt      ->  0.3.0
```

`version.txt` at the repository root holds one `X.Y.Z` line and nothing else.
Everything else derives from it:

| Consumer                                    | How it gets the version                                                            |
| ------------------------------------------- | ---------------------------------------------------------------------------------- |
| Hub (`server/`)                             | reads `version.txt` at startup (`server/src/core/version.ts`)                      |
| `GET /api/health`                           | `{ ok, mock, version, commit }` — `version` from the file, `commit` from the image |
| Web console (`web/`)                        | reads the version from `/api/health`; the bundle carries none                      |
| Exclave binary (`clients/basic/`)           | embedded at build time (`MUZZLE_EMBED_VERSION`), reported by `--version`           |
| Exclave `ATTEST`                            | `binaryVersion` — what the binary was compiled as                                  |
| MCP `serverInfo` (`initialize`, `discover`) | the same embedded version                                                          |
| Container image                             | tags `X.Y.Z` / `X.Y` / `latest`, plus `org.opencontainers.image.version`           |

No `package.json` in the workspace declares a `version` (every package is
private), so a bump never touches them and `bun.lock` stays stable.

### The Hub reads the file, the exclave cannot

The Hub runs from source under Bun, so it opens `version.txt` directly. A
compiled exclave binary is a single file with no repository next to it: it
carries the version that was **embedded when the Hub built it**. The build path
is:

```
version.txt -> server/src/core/version.ts (PRODUCT_VERSION)
            -> features/exclaves/build.ts (MUZZLE_EMBED_VERSION in the build env)
            -> clients/basic/build.sh (bun build --compile --env="MUZZLE_EMBED_*")
            -> clients/basic/src/version.ts (EMBEDDED_VERSION / BUILD_VERSION)
```

A binary built without the variable (a local `./clients/basic/build.sh`, a test)
reports `unknown` rather than an empty string. `muzzle-mcp --version` prints the
version and exits 0 before any config read, mTLS handshake or stdin handling, so
it works on a machine that has no working credentials.

**Consequence:** the exclave version is the Hub version _at build time_. An
artifact built by `0.2.0` and running against a `0.2.1` Hub is a normal, working
pair — the handshake is not blocked, the Hub shows it as `outdated`, and nothing
else changes. A pair that straddles the 0.2.0 breaking wire change is the
exception and must be rebuilt (see below).

## Bumping the version

Never edit `version.txt` by hand except to bootstrap. The release flow is
`release-please` on Conventional Commits:

1. Every merge to `main` is a Conventional Commit (`feat:`, `fix:`, `chore:` …).
2. `.github/workflows/release-please.yml` runs `googleapis/release-please-action`
   against `release-please-config.json` and `.release-please-manifest.json`.
   It opens (or updates) a release PR that rewrites `version.txt` and
   `CHANGELOG.md` for the next version. Pre-1.0 bumping is capped at the minor:
   `"bump-minor-pre-major": true` makes both a `feat:` **and** a breaking
   `feat!:` release a minor, so `0.1.5` + a feature (or a break) becomes
   `0.2.0` — never a jump to `1.0.0`. `1.0.0` is a deliberate decision, not
   something a commit message can trigger; only `fix:`/`chore:` type changes
   stay a patch.
3. Merging that PR makes release-please create the `vX.Y.Z` tag and the GitHub
   release.
4. The same workflow run then calls `.github/workflows/docker.yml` as a reusable
   workflow (`workflow_call`) with `version` and `ref`, which builds and pushes
   the image. This is a direct job dependency on purpose: a tag pushed by
   release-please with `GITHUB_TOKEN` does not start another workflow, and the
   release pipeline is not allowed to depend on a PAT.

Existing release tags (`v0.1.0` … `v0.3.0`, plus `execd-v2.1.0`) are historical
and are never moved or deleted.

`CHANGELOG.md` is maintained by release-please. Its current section is the
latest release (`0.3.0`), generated from conventional commits; earlier
hand-written notes remain history below the generated sections. Nobody edits
the changelog by hand.

### Invariants the CI enforces

- `version.txt` is a SemVer (`server/src/core/version.ts` refuses anything else
  at startup, and `server/test/version.test.ts` checks the file, the manifest and
  the release config agree).
- A `v*` tag equals `version.txt` (both `ci.yml` and `docker.yml` fail
  otherwise), so `docker pull ghcr.io/angerhuman/muzzle:0.2.0` can never serve a
  Hub that reports a different version.
- A `main` push publishes `main` + `sha-*` tags and never moves `latest`; only a
  release produces `X.Y.Z`, `X.Y` and `latest`.
- `MUZZLE_VERSION` / `MUZZLE_COMMIT` arrive as Docker build args, become the
  image's OCI labels (`LABEL …version/revision` in the `Dockerfile` for a plain
  local build, the same keys from the workflow for a release) and reach
  `/api/health` as `version` / `commit` (`dev` outside an image).

### Bootstrapping a release by hand

If the accumulated commits would not produce the intended version, push an empty
commit whose footer pins it:

```
chore: release 0.2.0

Release-As: 0.2.0
```

## What is _not_ a product version

The wire frame header in `packages/wire/src/version.ts` still carries
`PROTOCOL_VERSION = 2`. That is a **frame-layout byte**, not a negotiated
protocol version: the codec rejects any other value and there is nothing to
negotiate. There is deliberately no `protocolVersion`/capabilities gate:

- `HELLO` carries no `min`/`max` protocol range and `WELCOME` carries no
  `version`: the pair was removed outright, no negotiation remains.
- An `ATTEST` naming an older or newer `binaryVersion` is **never** a reason to
  refuse a handshake, close a connection or downgrade a feature. A mismatched
  version is stored as telemetry and shown as a soft badge.
- Feature-level differences are described by the advertised ops capabilities
  (`welcome.capabilities`), which are a method catalog, not a version negotiation.

### 0.2.0 is a breaking wire change

Muzzle does not support running a mixed fleet across a wire break. The handshake
shape above (`HELLO` without `min`/`max`, `WELCOME` without `version`) is a
**breaking change relative to every artifact built from a `< 0.2.0` tree**:

- An exclave binary built before 0.2.0 requires those fields and fails the
  handshake (`bad_schema`, close 1002) against a 0.2.0 Hub — the Hub does not
  send them, by design rather than by omission.
- A 0.2.0 exclave fails the same way against a pre-0.2.0 Hub.

So **every per-exclave binary is rebuilt and redeployed together with the Hub**,
exactly like previous breaking wire changes (the v1 → v2 channel, the sudo-gate
protocol). There is no rolling-compatibility window, no deprecated shim and no
feature flag for this. The console flags exactly these artifacts: an exclave
whose attested `binaryVersion` is older than the Hub shows the `outdated` badge
and must be rebuilt from the 0.2.0 console.

What does _not_ change: `PROTOCOL_VERSION = 2` in
`packages/wire/src/version.ts` stays as the frame-layout byte of the header. It
is a wire constant, not a product version, and it does not move with the rollout.

`muzzle-execd` (`clients/execd/`) has its **own** SemVer, fully independent of
the product version: `clients/execd/version.txt` holds exactly one `X.Y.Z` line
(currently `2.1.0`). It is a host-level root executor installed outside the
product image, upgraded on a different cadence. There is **no**
`EXECD_PROTOCOL_VERSION` and no protocol-version negotiation anywhere: the UDS
wire contract evolves in lockstep with the binary, `probe.version` and
`muzzle-execd --version` carry the execd's own SemVer, and version skew is the
operator's call (upgrade the host), not a client-side gate.

| Consumer                                    | How it gets the execd version                                                                                   |
| ------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| `clients/execd/build.sh`                    | reads `clients/execd/version.txt`, exports `MUZZLE_EXECD_VERSION`, `--env=` inlines it into the compiled binary |
| `muzzle-execd --version`                    | prints the embedded SemVer — exactly one line                                                                   |
| `probe` result / posture `executor.version` | the same embedded SemVer                                                                                        |
| Hub (`server/`)                             | resolves the latest public `execd-v*` release; `download-token.version` is that release's version               |
| Console                                     | `GET /api/execd/latest`; soft "update available" badge against the attested version                             |

## execd releases: `execd-v*` tags and public GitHub Releases

The **Releases are public**, so the Hub and
even offline operators can fetch `muzzle-execd` binaries without a token on the
repo itself. The channels are independent by construction:

- The app releases are `vX.Y.Z` tags (release-please, `version.txt` at the
  root). `docker.yml` triggers on `tags: ["v*"]` — the glob requires the
  literal `v` prefix, so an `execd-v2.1.0` tag never starts a Docker build.
- execd releases are `execd-vX.Y.Z` tags. `.github/workflows/execd-release.yml`
  triggers on `tags: ["execd-v*"]` only, builds linux-x64 and linux-arm64
  through `clients/execd/build.sh` — each target producing BOTH the daemon and
  the static fd-exec shim (`muzzle-execd-shim-<ver>-linux-<arch>`; the arm64
  shim is cross-compiled with `aarch64-linux-gnu-gcc` and every shim's ELF
  machine is verified, so a wrong-arch shim fails the release instead of
  shipping) — verifies `--version` prints the tag's version as one line,
  writes `sha256sums.txt` over exactly the published assets, and uploads
  `muzzle-execd-<ver>-linux-x64`, `muzzle-execd-<ver>-linux-arm64`,
  `muzzle-execd-shim-<ver>-linux-x64`, `muzzle-execd-shim-<ver>-linux-arm64`
  and `sha256sums.txt` to the GitHub Release (creating the release if needed).
  The daemon and the shim are installed as a version-matched pair — a release
  that published only the executors would leave every token install unable to
  exec. Exclave binaries are never published here.

Creating an execd release (the root release-please flow is untouched and keeps
owning `v*`):

```bash
# 1. bump clients/execd/version.txt in a normal merge to main
# 2. tag the merge commit and push the tag
git tag execd-v2.1.0 <merge-commit>
git push origin execd-v2.1.0
```

The workflow fails if the tag does not equal `clients/execd/version.txt`. The
Hub (`server/src/features/sudo/execd-dist.ts`) lists the repo's releases, picks
the newest `execd-v*` tag, downloads the executor AND shim assets for the
host's Linux target, verifies both sha256 against the release's
`sha256sums.txt` and caches them under `<artifactDir>/execd` — the Hub never
compiles execd locally anymore. `POST /api/execd/download-token` mints a token
carrying both halves of ONE resolved release (`shimSha256`/`shimUrl` are absent
only for releases that predate the shim asset; those install executor-only —
the installer probes the binary's own `--requires-shim` flag rather than
guessing from a 401, and `download-shim` answers legacy tokens with a dedicated
`x-execd-shim-status: not-required` response).

**Rollout constraint (old client vs new release):** an old `muzzle-mcp`
sudo-gate binary only ever fetches `/api/execd/download` — it knows nothing
about the shim half — so pointed at a shim-requiring release it installs the
executor WITHOUT its shim and the daemon then fails closed at exec time
(`exec_failed`, reason `shim_missing`, audited) until the client is upgraded
or `--shim-file` is supplied. **Upgrade the Hub and every `muzzle-mcp` client
BEFORE publishing the first shim-requiring `execd-v*` tag**; the daemon's
fail-closed error is the safety net, not the rollout plan. The reverse
direction is safe: a current client probes the executor's `--requires-shim`
flag and installs legacy shim-less releases executor-only. (The same
constraint is documented in `docs/ops/sudo-execd.md`.)

## Allowed execd versions: `execdVersionAllowed`

Each exclave binary carries an `execdVersionAllowed` range (embedded at build
time via `MUZZLE_EMBED_EXECD_VERSION_ALLOWED`; default `*`) and reports it in
its posture. The syntax is `*`, `^MAJOR.MINOR.PATCH` (same major, at least
that version) or an exact `MAJOR.MINOR.PATCH`, validated through
`@muzzle/validator` (`EXECD_VERSION_RANGE_RE` in `@muzzle/protocol/execd`) —
never by hand. A posture without the field (older binary) reads as `*`. When
the installed executor's version falls outside the range, the Hub blocks the
sudo gate (`executor_version_not_allowed`) and the console shows `outdated`
with the manual update command; a version inside the range but older than
the latest public release shows only the soft `update available` badge.

## The soft "outdated" badge

The Hub persists the `binaryVersion` an exclave attests (`exclaves.binary_version`)
and compares it with its own version using SemVer precedence:

- `binaryVersion` **older** than the Hub → `binaryVersionOutdated: true`, shown as
  an amber `outdated` badge in the exclave list and detail dialog.
- equal, newer, missing or not a SemVer → no badge; a missing value renders as
  `unknown`.

The comparison is display-only. It never blocks admission, never closes a
connection and never changes a response.

## Rules for contributors

- Never hardcode a version in the UI, the client or a test. Read it: the console
  from `/api/health`, the exclave from `clients/basic/src/version.ts`, the Hub
  and its tests from `server/src/core/version.ts`.
- Never add a `version` field to a private workspace `package.json`.
- Validate a version, never parse it by hand: `PRODUCT_VERSION_RE` and
  `MAX_PRODUCT_VERSION_LENGTH` live in `@muzzle/protocol/vocabulary`, and every
  reader (`version.txt`, `/api/health`, the embedded exclave version, an
  attested `binaryVersion`) goes through a `@muzzle/validator` DTO built from
  them, so an added rule lands on the producer and the consumers at once.
- Change the protocol shape (not the version) when a frame changes: the wire is
  evolved in lockstep with the binary the Hub builds, and `PROTOCOL_VERSION`
  only tracks the frame layout.
