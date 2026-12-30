# Self-update: replacing an exclave's binary without touching the agent

Status: implemented (this document describes the shipped behavior).

Since 0.10.10 (T24b) an exclave binary carries its provisioning — exclave id,
server pin set, base URL and an **enrollment token** — but no private key: on
first start the binary generates its own keypair, sends a PKCS#10 CSR to the
Hub's enrollment endpoint, and stores the Hub-issued certificate owner-only
(0600) in its runtime directory. "Updating an exclave" is still not a patch: it
is a rebuild, pulled by the running binary itself and swapped in under its own
pid — but the identity now lives on the host, not in the artifact, so a rebuild
no longer mints a new key pair (see §1). This document is the contract between
the three parts of that:

- the **Hub** (`server/src/features/exclaves/update.ts`, `update-ops.ts`,
  `features/hub/ports-v2.ts`), which builds the release and hands it out over
  the existing mTLS ops plane;
- the **exclave** (`clients/basic/src/update/*`), which polls, downloads,
  verifies, stages and activates — with no help from the agent;
- the **console** (`web/src/pages/ExclavesPage.tsx`, the release/update UI
  inline in `web/src/components/ExclaveDetailDialog.tsx` — the `detail-release`
  / `update-actions` section — and `components/UpdateBadge.tsx`), which shows
  the three states an operator has to act on.

## 1. Why per-exclave binaries stay

The alternative — one shared binary plus an external `identity.json` — was
considered and rejected. Before 0.10.10 the identity is what made a stolen
artifact useless: the certificate and key lived inside the compiled file and
the Hub accepted only certificates it minted. 0.10.10 (T24b) keeps that
property while removing the private key from the artifact: the binary now
carries an **enrollment token** (`ex_live_…`, verified by its stored sha256)
and generates its keypair on the host at first run. A cloned artifact yields at
most an _enrollment capability_ — not the running identity — and every rebuild
rotates the token, so an artifact cloned before the rebuild can no longer
enroll at all. The Hub issues the client certificate (signed with the Hub's own
TLS key, which the client verifies against its pinned server certificate before
trusting it), and admission still resolves peers by certificate fingerprint.
Moving provisioning out to a repointable config file would turn every exclave
into a copy of one binary — the same rejection as before.

The price is still that every update is a rebuild: a new artifact. What is no
longer true is "a new key pair per rebuild" — the enrolled identity survives
updates on the host, and only an explicit re-enrollment rotates it. This
document is mostly about paying the rebuild price safely.

## 2. The runtime binary is user-owned

| Path                                                | Mode / owner      | What it is                                     |
| --------------------------------------------------- | ----------------- | ---------------------------------------------- |
| `~/.local/share/muzzle/<exclaveId>/muzzle-mcp`      | `0700`, agent uid | the running MCP binary                         |
| `~/.local/share/muzzle/<exclaveId>/muzzle-mcp.prev` | `0700`, agent uid | the release it replaced (one step of rollback) |
| `~/.local/share/muzzle/<exclaveId>/activate.json`   | `0600`, agent uid | the crash-loop guard (§6)                      |

It used to be `/opt/muzzle/agents/<exclaveId>/muzzle-mcp`, root-owned.
That cannot be updated by the process that has to update it: the agent runs as
an unprivileged user, and a root-owned file is exactly what an unprivileged
process must not be able to write. The trust model does not weaken, because the
identity is provisioned per exclave: an agent that can replace its own binary
gains nothing it did not already have (its enrolled certificate, its secrets),
while everything root-owned — `/etc/muzzle`, `host.json`, the unit, the
executor — stays out of reach.

`sudo ./muzzle-mcp --sudo-gate` is still the admin installer for the **host**
(execd, `host.json`, grant keys, socket group, unit). It no longer copies itself
anywhere: it refuses a source an unprivileged user could have written, reports
the runtime directory the agent should use, and leaves that directory alone.
See [`../ops/sudo-execd.md`](../ops/sudo-execd.md).

## 3. The Hub's release state

`exclaves` gains two groups of columns (migration:
`migrateExclavesUpdateColumns` in `server/src/core/db.ts`; every column is
nullable or defaulted, so a pre-existing row keeps working and is simply never
offered):

**Release metadata**

| Column                                                                            | Meaning                                                                                                            |
| --------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| `artifact_version`                                                                | product SemVer embedded in the offered artifact                                                                    |
| `artifact_sha256`                                                                 | digest of the offered artifact (computed on first check for a row that predates it)                                |
| `artifact_cert_fingerprint`                                                       | the client identity a legacy-embed artifact carries; NULL for enrollment-era artifacts (0.10.10), which carry none |
| `artifact_allow_downgrade`                                                        | 1 only after an operator rollback                                                                                  |
| `previous_artifact_path` / `_version` / `_sha256` / `_size` / `_cert_fingerprint` | one step back, for rollback                                                                                        |

**Dual fingerprint**

| Column                                                   | Meaning                                                                                                                  |
| -------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `cert_fingerprint`                                       | current identity, always accepted                                                                                        |
| `next_cert_fingerprint`                                  | a rebuilt identity: accepted, promoted by its first successful handshake                                                 |
| `previous_cert_fingerprint` + `previous_cert_expires_at` | the identity the update replaced, accepted until the grace window closes (`MUZZLE_UPDATE_CERT_GRACE_MS`, default 7 days) |

The handshake (`resolvePeer` in `features/hub/ports-v2.ts`) resolves a peer
certificate against all three. A `next` match promotes it — `next` becomes
current, the old current becomes `previous` with an expiry, `next` is cleared —
inside the same request, guarded by `WHERE next_cert_fingerprint = ?` so two
racing handshakes promote once. Revocation is checked first: a revoked exclave
is refused `4403` whichever of the three fingerprints it presents, and nothing
is promoted.

Why the grace window: after an update the fleet runs binary _N+1_ with
certificate _C+1_. If _N+1_ misbehaves, the host can fall back to
`muzzle-mcp.prev` — binary _N_ with certificate _C_. Without grace that host
would be refused `4401` and the rollback would be worthless.

### Enrollment lifecycle (0.10.10 T24b)

Default builds embed no private key. The lifecycle:

1. **Build** — the Hub mints the `ex_live_…` enrollment token (only its sha256
   and prefix are stored) and embeds it as `MUZZLE_EMBED_ENROLL_TOKEN`. The
   row's `cert_fingerprint` stays NULL. The opt-in `MUZZLE_EXCLAVE_LEGACY_EMBED=1`
   keeps the pre-0.10.10 behavior (client cert/key minted server-side and
   embedded) for fleets that cannot enroll yet.
2. **First start** — the binary generates its own keypair (ML-DSA-65), builds a
   PKCS#10 CSR with CN = exclave id, and POSTs it to
   `POST /api/exclaves/:id/enroll` with the token as a Bearer credential (never
   a URL). The Hub verifies the token hash, the CSR proof-of-possession
   signature and the CN, then issues the client certificate signed with the
   Hub's own TLS key. Attempts budget in the dedicated `exclave_enroll`
   rate-limit domain; a revoked row answers 410.
3. **Verify, then store** — the client validates the answer as a DTO and
   verifies the issued certificate (CN, key match, issuance signature against
   the pinned server certificate, validity window) BEFORE storing anything.
   Key and certificate are written 0600 (atomic temp+fsync+rename) into the
   0700 runtime dir as `identity-key.pem` / `identity-cert.pem`.
4. **Connect** — mTLS with the issued certificate; the fingerprint resolves
   through the same three columns as always. The first enrollment sets
   `cert_fingerprint` directly; a re-enrollment stages `next_cert_fingerprint`
   and promotes on first handshake, retiring the old identity into its grace
   window — so legacy embedded identities and enrolled ones coexist during
   migration, and revocation refuses everything (4403 at admission, 410 at
   enrollment).
5. **Rotate** — re-enrollment (delete the stored identity, or start once with
   `MUZZLE_REENROLL=1`) issues a fresh certificate; a rebuild additionally
   rotates the enrollment token, killing artifacts cloned before it.

**Scheme gate (0.10.10; explicit opt-in added in 0.10.11).** The enrollment
request is gated on the Hub URL scheme (`assertEnrollHubScheme`,
`clients/basic/src/channel/enroll.ts`): `https://` only, with loopback
`http://` as the local-dev opt-in. 0.10.11 adds the explicit
`MUZZLE_ENROLL_ALLOW_HTTP` opt-in for Hubs reached over plain HTTP inside an
already-encrypted private network (Tailscale/WireGuard, e.g. `http://muzzle`),
which the https-only gate disconnected after the 0.10.10 self-update: when the
Hub config enables it, builds embed `MUZZLE_EMBED_ENROLL_ALLOW_HTTP=1` and the
binary allows `http:` enrollment for non-loopback hosts (a non-secret warning
is logged); the runtime env `MUZZLE_ENROLL_ALLOW_HTTP` enables it without a
rebuild. The default stays fail-closed (https/loopback only), and the opt-in
is only for HTTP inside an already-encrypted private network — never plaintext
internet. See `docs/ops/upgrade-0.10.11.md`.

The root installer (`--sudo-gate`) resolves the identity read-only — embedded
legacy credentials or the stored files — and never writes the agent's runtime
dir: an operator runs the agent once first so it enrolls, then installs.

## 4. What `update.check` and `update.fetch` do

Both are ordinary ops on the existing mTLS tunnel
(`docs/design/muzzle-tunnel.md`), so the authorization model is the one already
in place: **the certificate names the exclave**. Neither method takes an exclave
id — there is no id parameter to tamper with, and an exclave can only ever read
the artifact built for its own certificate.

```text
update.check {}                                     -> { manifest: {...} | null }
update.fetch { offset, length <= 48 KiB }           -> { offset, dataBase64, eof, sizeBytes }
```

The manifest is `{ version, sha256, sizeBytes, allowDowngrade }`. `version` is
the version embedded in the artifact, not the version of the Hub serving it: an
artifact built by an older Hub stays honestly labelled, and the exclave's
post-check compares itself against exactly this value.

`null` covers "no artifact" and "artifact built before release metadata
existed". The Hub cannot label a binary it did not build, and a guess would
either strand the host (a self-check mismatch) or let it install something it
cannot order. `POST /api/exclaves/:id/update` is what upgrades such a row.

The artifact is pulled in 48 KiB chunks because the ops plane is JSON and capped
at 128 KiB per frame — base64 of 48 KiB plus the envelope stays comfortably
inside it. Chunked, pull-based transfer is also the backpressure: the exclave
asks for the next offset only after it has written the previous chunk, so the
Hub never buffers a whole binary per request and never streams faster than the
host's disk. A wrong offset (past the end) answers `bad_request` rather than an
empty `eof` chunk, so a client that lost its place cannot mistake it for the end
of the file.

### Rate windows

`update.fetch` does **not** spend the shared tool-ops budget. One artifact is
thousands of chunk ops — the current ~109 MiB artifact is ~2229 chunks at
48 KiB — so `composeExclaveOps` (`server/src/core/ops.ts`) gives any method a
handler declares in `methodRateLimits` its own per-(exclave, method) sliding
window instead of the shared `opsLimit`/`opsWindowMs` one. `update-ops.ts`
declares `update.fetch` with `UPDATE_FETCH_OPS_PER_WINDOW` = 4096 ops per
window: enough headroom for a client to pull a whole current artifact inside
one window, while still bounding the method. `update.check` and every tool op
(`secrets.*`, `sudo.*`) keep the shared window, and malformed or unknown frames
still spend it.

The exclave honors `rate_limited` rather than failing on it: `TcpApi` raises
`ApiRateLimitedError` carrying the answer's `retryAfterMs`, the updater waits
that long and retries the same chunk offset (no bytes written, offset unmoved,
so the exact tiling the stage requires is intact), and a rate-limited
`update.check` is deferred to the next poll without marking the version failed.
That is what lets artifacts grow towards the 512 MiB `MAX_UPDATE_ARTIFACT_BYTES`
cap — ~10k chunks — without protocol changes.

### Audit logging

A chunked download is one logical event, not thousands of log rows. One
feature-owned **audit hook** (`server/src/features/exclaves/update-ops.ts`,
registered under both method keys) is executed by the hub's shared op audit
recorder (`server/src/features/hub/ports-v2.ts`) through the neutral
`OpAuditPolicy` contract in `server/src/core/ops.ts` (`onOp(ctx, emit)` /
`onTeardown(ctx, emit)`; a throw falls back to the ordinary row). The wire
protocol is unchanged: no new methods, no attempt id on the wire.

- **`update.fetch` writes two rows per download attempt**, both synthetic
  (`op_id NULL`, method stays `update.fetch`): `start` on the first successful
  chunk (`{ v: 1, event: "start", transferId, version, sha256, sizeBytes }`,
  server-generated `transferId`) and `finish` on eof, terminal error, session
  close/supersede/evict/shutdown, idle timeout, offset=0 reset or artifact
  change (`{ v: 1, event: "finish", transferId, status: "served" |
  "interrupted" | "failed", reason, bytesServed }`). Row status is `ok` only
  for `served`, else `err` with `error_code = reason`. `served` means the Hub
  returned the eof response — not that the exclave received, verified or
  installed the binary; `bytesServed` sums bytes the Hub returned (may exceed
  `sizeBytes` on retries; not coverage). Later chunks write no rows; errors
  before the first chunk keep the ordinary error row. Every download starts at
  offset 0, so only an offset-0 chunk may open a new attempt — a late chunk of
  a finished attempt (offset > 0) is suppressed, and a chunk completing after
  its session ended opens nothing (tombstone).
- **Idle timeout**: no chunk for `UPDATE_FETCH_IDLE_TIMEOUT_MS` (60 s,
  injectable) finishes the attempt as `interrupted` / `idle_timeout`. One timer
  per attempt, armed at start; chunks move the deadline without touching the
  timer, and an early-firing timer re-arms for the remaining interval (stale
  callbacks cannot finish a rescheduled attempt). A `rate_limited` answer
  during an active attempt is suppressed and moves the deadline to
  `max(old, now + retryAfterMs)` — backoff respected, never accumulated.
  State is in-memory, one active transfer per session, correlated by
  `(exclaveId, sessionId)` plus the artifact sha256 (legacy artifacts use a
  path/size snapshot). A Hub restart loses it: the next download starts a new
  attempt with a new `transferId`; no finish is synthesized for the orphaned
  start. Graceful shutdown best-effort closes active attempts before the
  database and admin bus close.
- **`update.check` keeps ordinary rows** (op id set, raw params) but suppresses
  a repeated identical successful manifest via a local in-memory map
  (fingerprint = `[version, sha256, sizeBytes, allowDowngrade]`, `null` for a
  null manifest). Every error is logged and resets the fingerprint, so the
  first success after recovery is logged again.
- **One-time purge**: `openDatabase` (`server/src/core/db.ts`) deletes the
  legacy per-chunk `update.fetch` rows once per database, atomically with its
  `schema_meta` marker and only for the legacy row shape (`op_id IS NOT NULL`,
  which new synthetic rows never have), logging the deleted count.

### Why not a separate mTLS HTTPS endpoint

A second listener would need its own port, its own TLS configuration and a way
to read the peer certificate out of a `Bun.serve` request — which Bun 1.4.5 does
not expose (it does for `Bun.listen` sockets, which is what the exclave tunnel
already uses). Reusing the tunnel is strictly less surface: same listener, same
certificate check, same rate limit, same audit trail.

## 5. The exclave side

`clients/basic/src/update/updater.ts` polls `update.check` every 5–15 minutes
(uniform jitter) and once shortly after start. Each pass:

1. skip unless the session is ready and nothing is staged;
2. ask for the manifest; `null` means "nothing to do" (idle, not failed);
3. decide with `isUpdateAcceptable` (§5.1);
4. download chunk by chunk into `muzzle-mcp.tmp-<pid>` **in the same directory**
   (a cross-device rename would not be atomic), hashing as it writes;
5. verify size and digest against the manifest;
6. `chmod 0700`, then run `<tmp> --self-check` under a 15 s deadline;
7. verify the self-check's reported version and digest;
8. move the running binary to `muzzle-mcp.prev`, rename the staged file into
   place.

Any failure removes the temp file and leaves both the running binary and
`.prev` untouched: a broken update must never cost a working one. The failure
lands in the posture as `updateStatus: "failed"` plus a one-line
`updateError`, and that same version is not retried for 30 minutes. A
`rate_limited` answer is not a failure (§4): the fetch waits out `retryAfterMs`
and retries the same offset, and a rate-limited check waits for the next poll.

Two invariants of the staging step are worth naming, because both are silent if
they break:

- **the runtime directory is 0700 after `mkdir`**, not only by `mkdir`: the mode
  argument does not re-apply to a directory that already exists, and this one
  holds the binary and — since 0.10.10 — the enrolled identity files
  (`identity-cert.pem` / `identity-key.pem`, 0600). A directory that cannot be
  restricted fails the stage (`dir_insecure`) before a byte is written;
- **the chunks tile the file exactly** (`offset === received`). A gap would leave
  a hole of zeros that the size check cannot see, and an overlap would hash the
  same bytes twice; both are refused as `download_failed`.

A download runs _between_ MCP messages: it never blocks `tools/call`, and it
never touches stdin/stdout.

### 5.1 Refusing what cannot be ordered

`isUpdateAcceptable` (in `@muzzle/protocol/update`) answers:

- `install` — strictly newer;
- `current` — equal, no update;
- `downgrade` — older and the Hub did not allow it;
- `unorderable` — one side is not a product SemVer.

A downgrade is installed only when the manifest carries `allowDowngrade: true`,
which only an operator rollback sets (§7). An unversioned binary (a local build
reporting `unknown`) has no baseline to protect and accepts a valid manifest;
a manifest that is not a version is never installed.

### 5.2 `--self-check`

An internal flag, answered before any config read, certificate or stdin:

```text
$ ./muzzle-mcp --self-check
{"ok":true,"version":"0.2.0","sha256":"9f2c…"}
```

The child hashes its own executable, so a binary swapped between the parent's
digest check and the exec is caught by the binary itself. The child also runs
with `MUZZLE_EMBED_*` and credential variables stripped: a compiled binary
carries its provisioning inside itself (since 0.10.10: the enrollment token,
not a private key), and a broken artifact must not appear to work because the
parent's environment filled in the gaps.

## 6. Activation: no action from the user

The sequence lives in `update/activation.ts` (`runActivation`) because the
ordering is the safety property, and every `await` in it is a window where stdin
can still deliver a `tools/call`:

1. nothing staged, or `pendingCalls > 0` → do nothing this tick;
2. drain the fire-and-forget `sudo.report` rows, then **look at the call set
   again**. The drain awaits, so a call that arrived meanwhile postpones the
   attempt before anything is torn down;
3. `session.stop()` — BYE, then FIN. This matters: the TLS socket fd would
   survive an `execve` (fds without `FD_CLOEXEC` are inherited), so the Hub would
   keep a half-open tunnel for the same exclave and reject the new process's
   own admission. `stop()` is terminal for this process, so it is the point of
   no return and is only taken with an empty call set;
4. a call that arrived _during_ the stop cannot be answered any more (its tunnel
   is gone): it is aborted (`handler.abortAll("activation")`) and waited for, up
   to `ACTIVATION_SETTLE_MS` (6 s, the same grace stdin EOF gets). The exec never
   replaces a handler that is still running a child process;
5. `process.execve(path, [path], env)`.

If the stop succeeded and the exec then throws, the image cannot recover: the
tunnel is closed and nothing can be served. The process leaves the host runnable
— the previous release is put back on disk, the marker is cleared so a start that
never happened does not count towards a rollback — and exits `1` for a fresh
start instead of lingering as a server no client can reach. A failure **before**
the stop keeps the tunnel and is retried on the next tick.

The pid stays, and so do fds 0/1/2: the agent never sees EOF and its MCP session
continues in the new image. Two things make that continuation honest:

- **`MUZZLE_MCP_STATE`** carries `{ era, initialized }` across the exec. Without
  it a legacy client's next `tools/call` would be answered `-32002 Server not
  initialized`, because `initialize` happened in the old image. A malformed
  value falls back to a fresh conversation (never a crash), and a modern
  (`2026-07-28`) conversation keeps its stateless era.
- **`activate.json`** is the crash-loop guard: written just before the exec, and
  erased the moment the new image reaches READY. If it is still there on
  startup, the previous image died early. `HEALTHY_START_MS` (60 s) separates a
  crash loop from a network problem; after `MAX_ACTIVATION_ATTEMPTS` (3) _fast_
  deaths the `.prev` binary is restored and exec'd, and the broken one is kept as
  `muzzle-mcp.failed`.

The exec happens from a timer, not from a message handler, so it lands while the
read loop is suspended on stdin — the one moment nothing Bun has buffered can be
lost. This is the documented limitation: a client that pipelines complete
requests into one chunk while the process is mid-message could lose the tail of
that chunk. Synchronous MCP clients (one request, then wait for the answer) never
do.

There is no wrapper and no supervisor. A "graceful exit and let the client
respawn" fallback was rejected: it only works if the client restarts a server it
believes healthy, which no client promises.

If `process.execve` is unavailable (a non-Bun runtime), activation refuses
loudly and reports `activate_failed` instead of exiting and hoping.

## 7. Operator actions (admin REST)

| Endpoint                          | What it does                                                                                                           |
| --------------------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| `POST /api/exclaves/:id/update`   | rebuild this exclave (new certificate), record it as the offered release, keep the old artifact as the rollback target |
| `POST /api/exclaves/update-all`   | the same for every active exclave, sequentially; one failure is reported, never thrown                                 |
| `POST /api/exclaves/:id/rollback` | restore the previous release; body `{"allowDowngrade":true}` is **required**                                           |
| `GET /api/exclaves/:id/release`   | release metadata: offered version/digest, rollback target, the Hub's own version                                       |

Every mutation announces the fresh record over the existing `exclave.updated`
admin event, so the console repaints without a refresh.

A rollback reinstalls a lower version on a host that already updated, so the
consent is explicit and doubly recorded: the request must say
`allowDowngrade: true`, and the flag is stored on the row so the manifest
carries it until the next successful promotion or rebuild clears it. The
restored artifact's fingerprint becomes `next_cert_fingerprint`, so the host
that reinstalls it is promoted normally on connect.

The record exposes the result additively, next to the fields the console already
had:

```ts
interface ExclaveRecord {
  binaryVersion: string | null; // what the exclave attested
  availableVersion?: string | null; // what this Hub offers
  rollbackVersion?: string | null; // what a rollback would restore
  stagedVersion?: string; // verified, waiting for an idle moment
  updateStatus?: "idle" | "downloading" | "staged" | "failed";
  updateError?: string;
  binarySha256?: string; // digest of the running binary
}
```

All optional: an exclave that predates self-update reports exactly the record it
always did, and nothing about `execdVersionAllowed`/executor fields changes here
(that is the execd-versioning work).

## 8. Migrating an existing fleet (once)

The old host layout has the binary at `/opt/muzzle/agents/<id>/muzzle-mcp`,
root-owned, launched by the agent's MCP config. The new layout is user-owned, and
the executable Agent (or any MCP client) starts must be the new path — the
updater can replace the file it _runs_, but it cannot repoint a config it does
not own.

1. **Build** the exclave's release: Console → Exclaves → _Update_ (or
   `POST /api/exclaves/:id/update`). This mints a new certificate; the current
   one keeps working until the new binary connects.
2. **Install** the new artifact as the agent user, into the runtime path:

   ```bash
   sudo -u agent install -d -m 0700 ~agent/.local/share/muzzle/<exclaveId>
   sudo -u agent install -m 0700 /tmp/muzzle-<name>-<prefix>.bin \
        ~agent/.local/share/muzzle/<exclaveId>/muzzle-mcp
   ~agent/.local/share/muzzle/<exclaveId>/muzzle-mcp --self-check
   ```

   The `--self-check` line is the same gate the updater applies: a version and a
   digest, or a refusal.
3. **Repoint** the agent's MCP config at
   `~agent/.local/share/muzzle/<exclaveId>/muzzle-mcp` and restart the agent
   process (on the reference host: `systemctl --user restart agent-gateway`).
   The new binary connects with the new certificate, the Hub promotes it, and
   the old one enters its grace window.
4. **Remove** the old root-owned copy: `sudo rm -rf /opt/muzzle/agents/<id>`.
   `host.json`, `/etc/muzzle` and the executor are untouched — the host did not
   change, only the file the agent runs.

From then on the host updates itself: the artifact is pulled, verified and
exec'd in place, and the only thing an operator sees is the version badge
moving.

## 9. Testing

- `clients/basic/src/update/updater.test.ts` — the staging order and every
  refusal: digest/size mismatch, failed and lying `--self-check`, downgrade,
  `.prev` retention, temp cleanup, retry backoff, chunk pacing, and the
  rate-limit paths (a `rate_limited` fetch waits `retryAfterMs` and retries the
  same offset; a rate-limited check is transient).
- `clients/basic/src/api/tcp.test.ts` — `rate_limited` answers raise
  `ApiRateLimitedError` with the parsed `retryAfterMs` (fallback when the
  details are unusable); other error codes stay plain `Error`s.
- `server/src/features/exclaves/update-ops.test.ts` — the isolated
  `update.fetch` window: chunk ops never spend the shared budget, `update.check`
  still does, and the window is per exclave; plus the audit hook: two rows per
  attempt (multi-chunk, single-chunk eof, offset=0 reset, artifact change,
  legacy artifacts), `rate_limited` suppression and clamped backoff, terminal
  vs pre-first-chunk errors, idle timeout (early-fire re-arm, stale callbacks,
  late chunks after finish), teardown idempotence with tombstoned late chunks,
  restart behavior, and the `update.check` dedupe.
- `server/src/features/hub/ports-v2.test.ts` — the shared audit recorder:
  hook rows replace the ordinary row, zero rows suppress, a throwing hook
  falls back, and close/supersede/evict/shutdown each notify exactly once.
- `server/test/update.test.ts` — the audit logging end to end over the real
  tunnel: two rows per multi-chunk download, `update.check` suppression, and
  the session-close finish.
- `clients/basic/src/update/activation.test.ts` — the marker, the crash-loop
  counter, `.prev` restoration, the exec call and the inherited environment, plus
  `runActivation`'s orderings: a call during the drain postpones the attempt; a
  call during the stop is aborted and waited for; a failed exec reports the
  tunnel as closed so the caller exits.
- `clients/basic/src/update/install.test.ts` — the staging order, the 0700 on a
  directory that already existed (`dir_insecure` when it cannot be set) and the
  chunk-sequence guard against gaps and overlaps.
- `clients/basic/src/update/self-check.test.ts` — the streamed digest, the one
  JSON line, and the exit code when a candidate cannot hash itself.
- `clients/basic/src/mcp.test.ts` — a handler started from the inherited state
  serves `tools/call` without a second `initialize`.
- `server/test/update.test.ts` — the manifest, chunked reassembly over the real
  tunnel, revoked refusal, dual fingerprint (promotion, grace, expiry), the admin
  routes and the rollback consent.
- `server/test/db-migration.test.ts` — the self-update columns land on an older
  database, idempotently; the one-time purge of legacy per-chunk `update.fetch`
  rows deletes exactly those rows and never touches new synthetic rows on a
  later startup.
- `web/src/pages/ExclavesPage.test.tsx`,
  `web/src/components/ExclaveDetailDialog.test.tsx` — the three badges, the
  fleet button, the per-exclave button and the rollback confirmation.
- `e2e/binary.e2e.ts` — the compiled artifact's own `--self-check` (version and
  digest of the file just built) and the platform contract activation rests on:
  `process.execve` keeps the pid, the pipes and the environment.

## 10. Deliberate limitations

- **No push.** The Hub does not send `update.available`; the exclave polls. A
  push would only save a few minutes and would add an event the exclave has to
  trust before it has verified anything.
- **One step of rollback.** `previous_artifact_*` is a single slot; the artifact
  two releases back is deleted on the next build. Deleting an exclave removes
  both files — the offered artifact and the rollback target.
- **Fleet updates are synchronous.** `update-all` answers when every build
  finished, because each one is a real compile. A fleet large enough for that to
  time out should update in batches (the per-exclave endpoint) instead.
- **The build must succeed on the Hub.** An exclave whose target is not
  buildable here (cross-compilation limits, a missing toolchain) reports the
  build failure and keeps its release.
- **A failed exec needs a supervisor.** Once the tunnel is closed the image
  cannot recover, so it restores `.prev` and exits `1`; `agent-gateway` is what
  starts it again. Without one the exclave stays down until an operator starts
  it — the same trade-off as any crash, chosen over a process no client can
  reach.
- **No end-to-end update inside the test suite.** A real one needs two product
  versions in one run (`version.txt` is single-valued) and the poll interval is
  the shipped 5–15 minutes, so the suite pins the halves separately: the staging
  order against a fake transport, and the exec's pid/stdio guarantee against the
  real runtime. The full loop — Hub offers, exclave stages, exec's itself, Hub
  promotes `next` — is exercised on a host, which is what §8's migration is.

## 11. muzzle-execd release signing (0.10.8 T24a)

The execd binaries the Hub distributes for `--sudo-gate` installs come from
the public GitHub releases (`.github/workflows/execd-release.yml`), not from
the Hub's own build — so the release channel itself is a trust boundary. Since
0.10.8 every execd release is **Ed25519-signed**, and both the Hub and the
installer verify the signature against a pinned public key before a single
byte is cached, served or installed.

### What is signed

The workflow signs, with one Ed25519 key, the raw bytes of:

- `sha256sums.txt` → detached signature asset `sha256sums.txt.sig`;
- each binary `muzzle-execd-<ver>-linux-<arch>` → `<binary>.sig`.

Each `.sig` asset carries the base64 of the raw 64-byte Ed25519 signature
(PureEdDSA — the file bytes are signed directly, no prehash), one line,
optional trailing newline. Ed25519 was chosen because the repo already uses it
for grant signatures and exclave certificates, and Bun/Node verify it natively
(`sign(null, bytes, key)` / `verify(null, bytes, key, sig)`).

### The keys

- **Private half**: exists ONLY as the GitHub Actions repository secret
  `EXECD_RELEASE_SIGNING_KEY` — the base64 (single line) of the PKCS8 PEM
  private key. It is never committed anywhere in this repository.
- **Public half**: pinned as a pure constant in
  `packages/protocol/src/execd-signing.ts` (`EXECD_RELEASE_PUBLIC_KEY_PEM`,
  SPKI PEM, plus the algorithm name, the `<asset>.sig` naming rule and the
  signature base64 shape). The module is runtime-pure (no `node:` imports), so
  the web console can import it; the `node:crypto` verify code itself lives in
  a small documented copy on each verification side
  (`server/src/features/sudo/execd-signing.ts` and
  `clients/basic/src/sudo-gate/execd-signing.ts` — the same accepted
  duplication pattern as `writeAtomicRootOwned`).

### Secret setup (operator)

1. Generate the keypair once (any of these; the PEM forms are equivalent):

   ```bash
   # bun (repo toolchain)
   bun -e 'import {generateKeyPairSync} from "node:crypto";
   const k = generateKeyPairSync("ed25519");
   console.log(k.publicKey.export({type:"spki",format:"pem"}).toString());
   console.error(k.privateKey.export({type:"pkcs8",format:"pem"}).toString());'

   # or openssl
   openssl genpkey -algorithm ed25519 -out execd-release-key.pem
   openssl pkey -in execd-release-key.pem -pubout
   ```

2. Put the **private** key into the repository secret: GitHub repo →
   Settings → Secrets and variables → Actions → New repository secret, name
   `EXECD_RELEASE_SIGNING_KEY`, value = the base64 of the PKCS8 PEM, single
   line:

   ```bash
   base64 -w0 execd-release-key.pem    # paste this single line as the secret
   ```

3. Pin the matching **public** key in `packages/protocol/src/execd-signing.ts`
   (`EXECD_RELEASE_PUBLIC_KEY_PEM`) — for the keypair generated for 0.10.8 it
   is already pinned; a rotation means replacing that constant in the same
   change that rolls out the new secret, so old and new releases are never
   verified against the wrong key. The release workflow enforces this
   pairing: it derives the public key from `EXECD_RELEASE_SIGNING_KEY` and
   refuses to publish unless it matches the pinned constant (fail closed on
   mismatch).
4. Delete the local private-key file after storing the secret.

### Fail-closed release publishing

The workflow's signing step runs BEFORE the publish step and exits 1 when the
secret is absent, the base64 does not decode, the key is not a valid
Ed25519 private key, **or the public key derived from the secret does not
match the pinned `EXECD_RELEASE_PUBLIC_KEY_PEM`** in
`packages/protocol/src/execd-signing.ts` — an unsigned or wrongly-keyed
release is never published silently. The temp key file is created `0600`
(`umask 077`) and removed on every exit path (`trap EXIT`). The `.sig`
assets are uploaded with the release (create and `--clobber` upload
alike).

### How the Hub verifies (server/src/features/sudo/execd-dist.ts)

1. downloads `sha256sums.txt` **and** `sha256sums.txt.sig` through the shared
   T14 outbound helper (`outboundFetch`: https-only, per-hop redirect
   validation, streamed byte cap) and verifies the sums signature against the
   pinned key BEFORE reading the sums — the sums are the trust root for the
   content address;
2. downloads the binary and `<binary>.sig` the same way, checks the sha256
   against the verified sums, and verifies the binary signature against the
   pinned key BEFORE caching or serving anything;
3. stores the verified signature as a `.sig` sidecar next to the
   content-addressed cache entry (a cache entry without its sidecar is
   re-downloaded and re-verified, never served unsigned), carries it in the
   mint result (`SudoExecdDownloadTokenResult.signatureB64`) and serves it as
   the `x-execd-signature` header on `/api/execd/download`.

A missing signature asset, a malformed base64 signature, a wrong-key
signature, or tampered sums/binary all fail closed with a clear `HttpError`
(502) — the mint answers `sudo_unavailable` and nothing is cached.

### How the installer verifies (clients/basic/src/sudo-gate/index.ts)

The installer does not just trust the Hub: after the existing `x-execd-sha256`
cross-checks (header vs mint promise vs actual bytes), it reads
`x-execd-signature`, cross-checks it against the mint result's `signatureB64`,
and verifies it over the downloaded bytes against the pinned public key
BEFORE writing anything. A missing header, a malformed signature, a
header/mint disagreement or a failed verification refuses the install; a mint
that promised a signature but a download that carries none is also refused.

### The unsigned opt-in (TEMPORARY migration path)

Unsigned releases are accepted only through an explicit opt-in on **both**
sides, default OFF, clearly named as temporary:

- Hub: `MUZZLE_EXECD_ALLOW_UNSIGNED_RELEASES=1` (config flag
  `execdAllowUnsignedReleases`) — the Hub then serves unsigned artifacts,
  honestly labelled (no `signatureB64` in the mint, no `x-execd-signature`
  header);
- installer: `sudo ./muzzle-mcp --sudo-gate … --allow-unsigned-execd` —
  accepts a download without a signature and logs a warning line.

Both knobs exist only to migrate a fleet across the signing rollout and are
meant to be removed again; an unsigned release is otherwise refused end to
end. The wire-level suite (`server/test/tcp-mtls-sudo-download.test.ts`) runs
the Hub with the opt-in against an unsigned stub release and pins the honest
labelling; the signed path is pinned in `execd-dist.test.ts`, `routes.test.ts`
and the installer tests, which inject their own generated test keypairs
through the verify seams (the production pinned key cannot sign test fakes).
