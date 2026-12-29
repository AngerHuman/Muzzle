# Sudo Gate v2 — design (allow-all mediated root channel)

**Status:** implemented; `muzzle-execd` carries its own SemVer
(`clients/execd/version.txt`, currently `2.1.0`) — there is no
`EXECD_PROTOCOL_VERSION` and no protocol-version negotiation. This is
the design record of shipped behavior, not a plan. Operations:
[`docs/ops/sudo-execd.md`](../ops/sudo-execd.md); normative wire/state shapes:
`packages/protocol/src/{sudo,execd,host-state,daemon-unit}.ts`.

The defining change from the earlier policy-era design: **there is no local command policy**.
`muzzle-execd` does not decide _which_ command may run — it verifies that the
presented grant was signed by the Hub, bound to this host and this caller uid,
and that the binary on disk matches the signed hash. Deciding _what_ to run
belongs on the Hub, where the future risk engine attaches (§7).

**Related decisions:** the multiplexer (`feat/mcp-multiplexer`) is paused. Sudo
Gate does **not** rely on sharing a session across MCP instances.
[`docs/archive/spike-fexecve-result.md`](../archive/spike-fexecve-result.md) is a
historical record of the spike; the live behavior is described here.

---

## 0. v2 decisions (locked)

- **Allow-all with mediation.** Once `sudo_enabled` ("Allow sudo" in the
  Console) is turned on for an exclave, any command is permitted. There is no
  binary allowlist, no profile file, and no argv regex on the host.
- **The grant carries the exact spec.** The Hub signs exactly what the agent
  will execute: `execPath`, `binarySha256`, `argv`, `cwd`, `runAsUid`/`runAsGid`,
  `timeoutMs`, `maxOutputBytes`, `hostId`, `callerUid`, `jti`, `exp`. The
  executor invents nothing: it runs the signed spec or refuses.
- **`muzzle-execd` = verifier + invariants.** Its job is to verify the
  signature and bindings, spend `jti`, and run the command inside compiled-in
  invariants (root-owned binary, clean env, systemd scope). There is no local
  policy to widen or narrow.
- **Sole local authorization — `host.json`:** `hostId` (immutable),
  `allowedUids` (which uids may connect to the socket), and `allowedExclaves`
  (whose grants this host honors).
- **Approval model:** auto-approve (`always`) today, with every `sudo.request`
  going through the Hub (`Op` → SQLite → `ops_log`/audit) and allowed only when
  `sudo_enabled = 1`. Capability-level `approve`/`lease` and step-up channels
  are future Hub-side work (§7).
- **Accepted blast radius (§6):** a compromised agent or Hub gets root within
  the compiled-in invariants. This is a deliberate trade-off, not an oversight.
- **Platform:** Linux + systemd (cgroup v2, `SO_PEERCRED`). macOS and Windows
  are not supported; on non-Linux hosts `posture.available = false` and the
  sudo tool is not advertised — `clients/basic` continues to serve secrets.

---

## 1. Architectural invariants

1. **One exclave = one agent = one admitted mTLS session.** The private mTLS
   key and identity stay with the unprivileged `clients/basic` process under
   the agent's UID. A second MCP instance without `pool: true` receives
   `4409 session_conflict`
   ([packages/tunnel/src/hub.ts:455](../../packages/tunnel/src/hub.ts)).
2. **One host-level root executor per machine — no network, no mTLS, no agent
   keys.** Systemd unit `muzzle-execd.service` (`User=root`,
   `Group=muzzle-sudo`), UDS `/run/muzzle/exec.sock` (`0660 root:muzzle-sudo`,
   directory `0750`), identity via kernel `SO_PEERCRED`.
3. **Authorization is a Hub-signed one-shot grant**, bound to
   `(exclaveId, hostId, callerUid, execPath, binarySha256, argv, cwd, runAsUid,
   runAsGid, timeoutMs, maxOutputBytes, iat, exp)` and a single-use `jti`.
4. **No local "policy ceiling."** The only local state is `host.json`
   (uid/exclave lists + immutable `hostId`) and `grant-keys.json` (pinned
   public keys). Both are root-owned and reloaded on `SIGHUP`.
5. **Revocation/kill is best-effort within `grant.exp` (≤ 60 s) and
   `timeoutMs`.** The Hub stops issuing new grants immediately and pushes
   `EVENT sudo.revoke`; an already-issued grant lives ≤ 60 s, and a running
   command is killed only if the agent cooperates (`cancel(jti)`) or the
   timeout expires. A dedicated `muzzle-execd → Hub` control channel for
   unforgeable remote kill is a separate future upgrade.
6. **Execution invariants** (the only command-shape rules, §5): fixed `PATH`,
   root-owned directory chain and binary, `sha256` re-check before spawn,
   clean env, `systemd-run --scope` for root runs, and an interpreter denylist
   that is a **sanity guard, not a security boundary**.
7. **The Hub signs only an identity it has attested.** `handleSudoRequest`
   refuses a request whose `hostId`/`callerUid` the stored `Attest.posture`
   does not confirm (`posture_mismatch`, 409) before any replay or mint, so the
   grant's identity can never be a value only the agent asserted (§2). The
   posture itself is self-attested — see the residual limit there.

---

## 2. End-to-end flow

```text
Agent ──MCP──► clients/basic (agent UID, mTLS) ──UDS (SO_PEERCRED)──► muzzle-execd (root, offline)
                     │                                                        │
                     │ 1. UDS prepare(command, args, cwd) ───────────────────►│ pure OBSERVATION:
                     │                                                        │ fixed PATH → realpath →
                     │                                                        │ root-owned chain → sha256
                     │ ◄── {hostId, callerUid, command, execPath, ────────────┤
                     │      binarySha256, argv, cwd}                          │
                     │                                                        │
                     │ 2. OP sudo.request (mTLS) ──► Hub                      │
                     │      gate: posture → identity → sudo_enabled            │
                     │      ┌──────────────────────────────────────────────┐   │
                     │      │ RISK ENGINE / APPROVAL SEAM (see §7)         │   │
                     │      └──────────────────────────────────────────────┘   │
                     │      sign(spec as-is) → grant {payloadB64, sigB64}      │
                     │ ◄── OP sudo.request {status:"approved", grant, sig}    │
                     │     EVENT sudo.revoke / sudo.state — nudge             │
                     │                                                        │
                     │ 3. UDS exec({payloadB64, sigB64}) ────────────────────►│ envelope → kid → signature →
                     │                                                        │ hostId → callerUid →
                     │                                                        │ allowedExclaves → iat/exp/TTL →
                     │                                                        │ claim jti → re-check binary →
                     │                                                        │ spawn in scope + audit
                     │ ◄── {exitCode, signal, durationMs, stdout, stderr, …}  │
                     │                                                        │
                     │ 4. OP sudo.report ──► Hub (audit row + ops_log)        │
```

**Key property of steps 1–2:** `prepare` is observation, not authorization. If
a compromised agent lies in `sudo.request` (spoofs `hostId`, `callerUid`,
`execPath`, `binarySha256`, or `argv`), the Hub signs those exact values — and
`muzzle-execd` rejects the grant in step 3 because they do not match the real
`SO_PEERCRED`, local `hostId`, or `sha256` on disk (fail-closed). No second
host-side policy is needed for this: the bindings are the check. The Hub also
refuses the request when the identity it claims contradicts the attested
posture (see the identity check below); that check is a fail-fast courtesy, not
the boundary.

**Hub-side identity check (`posture_mismatch`).**

`handleSudoRequest` (`server/src/features/sudo/service.ts`) will not sign a
`hostId`/`callerUid` the exclave's stored `Attest.posture` does not confirm. The
comparison runs after `evaluateSudoGate` and **before the idempotency replay**,
so a replay of an earlier request cannot ride a posture that has since changed:

| Attested field       | Must equal         | Source of the attestation          |
| -------------------- | ------------------ | ---------------------------------- |
| `executor.hostId`    | `params.hostId`    | `host.json` via the execd `probe`  |
| `executor.callerUid` | `params.callerUid` | the UDS caller uid (`SO_PEERCRED`) |
| `agentUid`           | `params.callerUid` | the agent process's own `getuid()` |

- A missing posture is still the gate's `no_posture`; the identity check never
  runs without one.
- A **null `agentUid` fails closed**: the gate only opens on Linux, where
  `process.getuid()` always exists, so an absent `agentUid` is a malformed or
  hand-built posture rather than a legitimate host. "Cannot be checked" is not
  "matches".
- Every disagreement answers `SudoError("sudo_unavailable", …)` with
  `details.reason = "posture_mismatch"` and `details.field` naming the field
  (409 over REST, an error response with the same details on the op wire). No
  operation row is written, no `jti` is minted, no `operation.*` event is
  broadcast. The refusal is
  logged as `[sudo] gate refused {exclaveId, reason, command, field}`.
- The existing `evaluateSudoGate` verdict and the `pinnedGrantKids` check run
  unchanged around it.

**Residual limit — the posture is self-attested.** `Attest.posture` arrives
from `clients/basic` over the mTLS channel; nothing cryptographically binds it
to the execd host key, so a fully compromised execd (or an agent that lies
about the probe result) can attest any `hostId`/`callerUid` it likes and this
check will agree with the request. What it does close is the accidental and the
stale: an agent that inflates its `callerUid`, a request minted before a host's
identity changed, and a buggy client that hardcodes one uid — all of which used
to be signed silently. The binding that still holds for a malicious host is
execd's own verification in step 3: the grant's `hostId` and `callerUid` must
match `host.json` and the real `SO_PEERCRED`, so a grant minted for an
unattested identity is refused at execution rather than escalated. Making the
posture itself unforgeable needs a signed `probe` response (an execd host key
signing the posture, verified by the Hub) — not implemented; it sits in the
TODO list at the end of this document.

**Client concurrency (`clients/basic`):** `sudo.request` returns immediately
(`approved` + grant) without occupying a `maxInflight` slot; `tools/call`
dispatch is concurrent and supports `notifications/cancelled` so a long command
never stalls `secrets.*` or `ping`. On the v2 tunnel (`resume: false,
eventWindow: 0`), `EVENT` is a nudge only and Hub SQLite is the single source
of truth. Since 0.10.0 PR 2 the grant is one-shot and never stored: a lost
sync answer fails closed with `sudo_transport_lost` (retry with a fresh
request), and an approval-gated request is tracked through
`operations.wait` / `operations.claim` — the retired `sudo.status` recovery
read is gone.

### 2.1. The installer's secret-free download (mTLS one-shot mint)

`sudo ./muzzle-mcp --sudo-gate --allow-uid <uid>` carries **no token**. The
installer mints its own single-use download token over the build-time-embedded
mTLS credentials:

1. **Bootstrap first (locked decision).** The operator may enable «Allow sudo»
   on an active, non-revoked **Linux-target** exclave BEFORE `muzzle-execd` is
   installed or the posture is elevatable — `updateExclaveSudoPolicy` refuses
   only a revoked exclave, a non-Linux build target, or an attested non-Linux
   posture (`unsupported_target`). Grants stay fail-closed independently:
   `evaluateSudoGate` still demands an elevatable posture and an allowed execd
   version on every `sudo.request`, so an enabled-but-not-installed gate mints
   nothing.
2. **Ephemeral pre-HELLO op.** The installer opens one mTLS connection to the
   Hub's exclave TCP port (same port, same pinned server certificates, same
   ML-DSA sigalgs as the agent channel) and sends a single `OP
   sudo.execdDownloadToken` as the **first frame** — no HELLO, no ATTEST. The
   tunnel kernel (`packages/tunnel/src/hub.ts`, `HubServerOptions.ephemeralOps`)
   dispatches whitelisted methods through `HubOpsPort.onEphemeralOp` **without
   `admit()`**: no session id, no session row, no slot, no 4409 arbitration,
   so the mint never conflicts with a live agent tunnel. Any other pre-HELLO op
   keeps the `1002 phase_violation` close; a second frame is never read; the
   connection closes `1000` once the single answer frame is sent. Peer
   authentication still happens up front in `resolvePeer` (unknown certificate
   → 4401, revoked → 4403), so only a known exclave reaches the handler.
3. **Hub authz.** `handleSudoExecdDownloadToken` answers only for an existing,
   non-revoked exclave with `sudo_enabled = 1`; the target defaults to the
   exclave's own build target and a mismatch is `bad_request /
   target_mismatch`; a non-execd target is `sudo_unavailable /
   unsupported_target`. The minted token is bound to `(exclaveId, target)`,
   single-use, 10-minute TTL; the structured audit line never carries it.
4. **Token-free delivery.** The result's `url` is the token-free
   `/api/execd/download`; the token rides **only** the `Authorization: Bearer`
   header of the download and of `GET /api/sudo/signing-keys` (which validates
   without consuming, so one token serves keys-then-binary). A `?token=` query
   is ignored, not honored. Defense in depth: `ExecdDistribution` re-checks
   `isExclaveAllowed` (active + sudo-enabled) at validate/consume time, so a
   token minted before a revoke/disable dies afterwards.
5. **Client discipline.** `--token`/`--token-file` are refused with an
   actionable message; the mint is lazy (a run needing no network never opens a
   connection) and happens at most once per run; a log redactor scrubs
   `exd_…` tokens as defense in depth; every mint failure names the
   `--execd-file` offline fallback.

---

## 3. Signed grant payload

The signature covers the **raw encoded payload bytes** (like JWS/PASETO), so
JSON canonicalization cannot drift between the Hub and the executor:

```text
envelope     = { payloadB64: base64url(utf8(json)), sigB64: base64url(sig) }
signingInput = "muzzle-sudo-grant-v1\0" || ascii(payloadB64)
```

```json
{
  "v": 1,
  "kid": "a1b2c3d4e5f60708",
  "alg": "ed25519",
  "jti": "0194f0c0-...",
  "requestId": "sr_...",
  "exclaveId": "ex_b9b8d009",
  "hostId": "host_0194f0c0-1111-7222-8333-444455556666",
  "callerUid": 1001,
  "execPath": "/usr/bin/systemctl",
  "binarySha256": "<64 lowercase hex>",
  "argv": ["restart", "--", "nginx.service"],
  "cwd": "/",
  "runAsUid": 0,
  "runAsGid": 0,
  "timeoutMs": 60000,
  "maxOutputBytes": 1048576,
  "iat": 1765450000,
  "exp": 1765450060
}
```

`profile`, `allowedBins`, and `policyHash` are not part of the contract: the
exact command spec is the grant. Shared limits (`SUDO_REQUEST_LIMITS`) apply
across Hub, Console, and executor: envelope ≤ 16 KiB, `timeoutMs`
1 000…600 000, `maxOutputBytes` ≤ 1 MiB, `exp - iat` 5…60 s.

---

## 4. Verification in `muzzle-execd`

`verifyGrant` (`clients/execd/src/verify.ts`) runs six fail-closed checks, all
about bindings rather than command intent:

1. **Envelope hardening:** strict base64url and size ≤ 16 KiB _before_
   decoding.
2. **Signature:** `kid` exists in `grant-keys.json`, `alg` matches the pinned
   key's algorithm, and `sigB64` verifies over `prefix || payloadB64` verbatim.
   Unknown `kid`, algorithm drift, and bad signatures all return
   `grant_invalid_signature`, distinguished in `details.reason`
   (`unknown_kid` / `alg_mismatch` / `bad_signature`).
3. **`payload.hostId === host.json.hostId`** — grant was issued for this host.
4. **`payload.callerUid === SO_PEERCRED.uid`** — grant was issued for this
   caller.
5. **`host.allowedExclaves.includes(payload.exclaveId)`** — exclave is admitted
   on this host. Read per call, so `SIGHUP` takes effect without a restart.
6. **Freshness:** `iat ≤ now + clockSkewSec` (5 s), `now < exp`,
   `0 < exp - iat ≤ maxGrantTtlSec` (60 s).

Then `runner.exec`:

7. **`jti`** is inserted atomically into `jti.db` (SQLite WAL, `0600 root:root`)
   _before_ spawn; conflict → `grant_replayed`. Rows are pruned only after
   `exp + 300 s`, so restarting the daemon does not open a replay window.
8. **Same file on disk:** re-runs `realpath`, verifies the root-owned directory
   chain, compares `sha256` against `payload.binarySha256` (`binary_changed`),
   and only then spawns.

---

## 5. `muzzle-execd`: verifier and invariants

With local policy gone, the executor has two jobs: prove authorization (§4) and
enforce execution invariants. Invariants are command-shape rules, not judgments
about command safety:

| Invariant            | What it enforces                                                                                                                                          | Where           |
| -------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------- |
| Fixed `PATH`         | `/usr/sbin:/usr/bin:/sbin:/bin`, never `process.env.PATH`                                                                                                 | `runner.ts`     |
| Root-owned chain     | binary is a regular file, `uid 0`, not group/world-writable; **entire** parent directory chain is root-owned and non-writable                             | `runner.ts`     |
| `sha256` twice       | hashed during `prepare`, re-checked immediately before spawn                                                                                              | `runner.ts`     |
| Clean env            | builds `PATH`/`HOME`/`LANG` only — no `LD_*`, no inherited variables                                                                                      | `invariants.ts` |
| Interpreter denylist | `sh`, `bash`, `dash`, `zsh`, `ksh`, `fish`, `python*`, `perl`, `ruby`, `node`, `bun`, `deno`, `env`, `sudo`, `su`, `doas`, `chroot`, `nsenter`, `unshare` | `invariants.ts` |
| systemd scope        | `systemd-run --scope` with `TasksMax`/`MemoryMax`, `KillMode=control-group`; root runs refuse without a real systemd scope (`scope_required`)             | `runner.ts`     |
| Resource ceilings    | compiled into `EXECD_DEFAULTS` (`config.ts`), no config file and no live override                                                                         | `config.ts`     |
| Audit                | one JSON line to journald per `exec`/`refused`/`cancelled`/`timeout`, without raw stdout/stderr/argv                                                      | `audit.ts`      |

The systemd unit is likewise kept free of sandboxing the payload would inherit:
`systemd-run --scope` forks the command inside `muzzle-execd.service`, so a
`RestrictAddressFamilies`, `ProtectHome`, restrictive `UMask` or
`SystemCallFilter` on the unit reaches the payload through fork/exec (seccomp
is irrevocable — with `RestrictAddressFamilies=AF_UNIX AF_NETLINK` the payload
got `EAFNOSUPPORT` for `AF_INET`/`AF_INET6`) and would amount to hidden local
command policy on top of the invariants above. The unit therefore carries only
explicitly neutral directives (`PrivateTmp=no`, `NoNewPrivileges=no`); the
daemon opens no network listener itself, and every file it creates is chmod'd
explicitly (`jti.db` `0600`, socket `0660`, `grant-keys.json` `0644`).

**The denylist is a sanity guard, not a boundary.** It blocks the obvious
foot-gun ("spawn a shell and run anything") and keeps audit lines readable, but
it is trivially bypassable (`busybox sh`, a compiled wrapper, `awk`'s
`system()`). Do not rely on it in any threat model.

Removing `executor.json` serves the same purpose: resource and time ceilings
are compiled into the binary, so nothing on disk can widen them.

---

## 6. Accepted blast radius

This section describes what happens when something is compromised. Sudo Gate v2
is intentionally a mediated root channel, not a sandbox.

| Scenario                           | Impact                                                                                                | What still limits it                                                                                                                                  |
| ---------------------------------- | ----------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| Compromised **agent**              | Gets root on this host: requests any command from the Hub, and while `sudo_enabled = 1` the Hub signs | Invariants only (`hostId`, `callerUid`, `allowedExclaves`, pinned `kid`, `jti`, root-owned binary) and ≤ 60 s per grant. No local command policy.     |
| Compromised **Hub**                | Gets root on every host whose `grant-keys.json` pins its key, for every exclave in `allowedExclaves`  | Locally: `host.json` (`allowedUids`/`allowedExclaves`), deny-all shapes (empty `keys`/`allowedUids`/`allowedExclaves`), `systemctl stop muzzle-execd` |
| Agent ignores `EVENT sudo.revoke`  | Uses an already-issued grant at most once                                                             | `exp ≤ 60 s`; running command bounded by `timeoutMs` or `cancel`                                                                                      |
| Agent executes a different command | Cannot: grant binds `execPath` + `binarySha256` + `argv` + `cwd`, and the host re-checks the binary   | Signature + `sha256` re-check + root-owned path chain                                                                                                 |

What _does_ hold: a short-lived signed one-shot grant per call, root-owned
paths with `sha256` re-check, a restart-safe replay ledger, a full audit line
per call, and the gate off by default (`sudo_enabled = 0`) on every exclave.

The Hub's `posture_mismatch` check (§2) narrows the **agent** row without
changing this table: it refuses a request whose `hostId`/`callerUid` the
attested posture contradicts, which stops an agent inflating its claim and a
replay under a stale posture. It does not stop a compromised `muzzle-execd`,
which reports the posture in the first place and can attest whatever identity
the request will claim; there the only remaining check is execd's own
verification of `host.json`/`SO_PEERCRED` before it executes.

Expecting `muzzle-execd` to block dangerous commands is **wrong by design**. If
you need "only these commands," that restriction belongs on the Hub (§7), not
on the host.

---

## 7. Risk engine and approval seam (pre-signing)

The seam where the Hub becomes policy-aware is already defined and intentionally
empty today: `handleSudoRequest` (`server/src/features/sudo/service.ts`) builds
`SudoGrantPayload` from the prepared spec and calls
`deps.signer.signGrant(payload)`. **Everything that decides whether to sign sits
between those two lines.**

- **Input:** prepared spec (`execPath`, `binarySha256`, `argv`, `cwd`,
  `timeoutMs`, `maxOutputBytes`), `exclaveId`, `hostId`, `callerUid`,
  `requestId`, and the exclave's `sudo_requests`/`ops_log` history.
- **Output:** `allow` (sign as today), `deny` (typed `SudoError` + audit row),
  or `require_approval` (`pending` + `EVENT` + step-up UI).
- **Why here:** before signing there is no half-approved artifact anyone can
  present; after signing, any control is only best-effort revocation within
  60 s.
- **Approved principle:** approval is **capability-level** — sudo is the first
  adapter, not a bespoke one-off flow. Do **not** add per-feature `approve`
  subsystems; future capabilities plug into the same Hub-side approval model.
- **Out of scope for v2 baseline** (tracked in the risk-scoring ticket
  `bafyreib43uqpgfpk32fclsffzn35yxsbmfhyhqyug3uljdupaskgyupogm`): rules,
  scoring, `approve`/`lease`, step-up, and `ApprovalsPage`. No local policy
  file returns for this: the decision lives on the Hub, which sees all exclaves
  and the full audit log.

### 7.1. The 0.10 approval flow and the 60 s claim window (locked decision)

Since 0.10.0 the `approve` policy runs on the unified operations plane: the
request parks a `waiting_human` operation, the operator decides in the
Approvals console, and `approve` moves the row to `ready` while resetting
`expires_at` to now + **60 s** (`OPERATION_LIMITS.claimTtlMs`) in the same
guarded statement. The grant is minted only at `operations.claim` time, under
the claim-time TOCTOU re-checks (§2). The full plane contract (state machine,
idempotency, the two-phase claim, the wire ops) is
[operations.md](operations.md); the policy decision that routes a request into
it is [capability.md](capability.md).

**Decision: the claim TTL stays at 60 s.** It is the deliberate fail-closed
default, not an oversight:

- The claim is **one-shot** and mints the artifact (the signed grant, the
  revealed secret) at claim time. A short window bounds how long an
  approved-but-unclaimed operation stays claimable — a compromised or stolen
  agent session has at most 60 s to claim after the approval lands.
- The operator's decision latency lives in the **wait window** (default 5 min,
  bounded 30 s..30 min), not the claim window. The client that will claim is
  already connected and long-polling `operations.wait`, so 60 s after the
  approval is ample; a client that misses it was not there to claim anyway.
- There is **no config knob**: a mutable TTL would need a config/migration
  story and would weaken the fail-closed default. It changes only if a strong
  defect is found.

**Missed-claim behavior (what the agent and the operator see).** A claim that
arrives after the window answers `operation_terminal` with `details.status =
"expired"` and `details.errorCode = "operation_expired"`; the human message
names the window that elapsed (the 60 s claim window after approval, or the
wait window for a never-approved request) and the remediation — request a
fresh operation. The claim is **never retried and never re-minted**: the
artifact did not exist before the claim, so there is nothing to recover. The
`wait_for_operation` tool answers the same guidance from the snapshot, and the
console's approval detail dialog shows an expired hint telling the operator to
ask the agent for a fresh request.

---

## 8. What was removed in 2.0.0 (and why)

| Removed                                                                                                     | Why                                                                                                                                                       |
| ----------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/etc/muzzle/sudo-policy.json`, `clients/execd/src/policy.ts`, profiles, `argv` matchers                    | Allow-all: command policy belongs on the Hub as a future risk engine; a local file gave a false sense of containment and drifted from reality             |
| `allowedBins` / `allowedBinsCorrupt` (`ExclaveSudoState`, `bin_not_allowed`, `scope_corrupt`)               | Same: no binary allowlist on server or UI                                                                                                                 |
| `profile` in `SudoGrantPayload`, `SudoRequestParams`, `ExecdPrepare*`                                       | Spec is explicit; the Hub signs the exact spec                                                                                                            |
| `policyHash` in posture                                                                                     | Nothing to hash; posture reports `hostId`, `pinnedGrantKids`, `agentUid`, `version`                                                                       |
| `policy_unavailable`, `policy_denied` error codes                                                           | Replaced by `protocol_mismatch`; there is no policy file to miss or fail                                                                                  |
| `/etc/muzzle/executor.json`, `loadExecutorConfig`, `--config`, `--policy`, `--print-unit`, `--check-config` | All ceilings are compiled in (`EXECD_DEFAULTS`); CLI commands are `run`, `status`, `keys set`, `uninstall` (plus the `--version`/`-v` flag)               |
| `1.0.0` backward compatibility                                                                              | No dual-protocol shim: older agents receive `protocol_mismatch` (accepted rollout break)                                                                  |
| `fexecve`/`execveat` TOCTOU closure                                                                         | Deferred follow-up: current mitigation is root-owned path chain + `sha256` re-check (see [`spike-fexecve-result.md`](../archive/spike-fexecve-result.md)) |

---

## 9. Keys, rotation, replay, and revoke

### 9.1. Grant-signing key

- **Separate key** (not `server-key.pem` from `server/src/core/tls.ts`): TLS
  rotation and exclave rebuilds do not disrupt `muzzle-execd`, and grant-key
  rotation does not require rebuilding `clients/basic`.
- **Algorithm:** `alg: "ed25519" | "ml-dsa-65"` (both in Bun `node:crypto`).
  Default is `ed25519`; `ml-dsa-65` (~3.3 KiB) fits inside `OpResult`, but
  "harvest now, forge later" does not apply to 60 s grants, so PQ is optional.
- **Identifier:** `kid = sha256(spkiDer).slice(0, 16)`; only `kid` travels in
  the frame, never the public key.

### 9.2. Storage and delivery

- **Hub:** `<dbDir>/sudo-grant-key.pem` (`0600`) + `<dbDir>/sudo-grant-pub.pem`
  (`0644`), overridable via `MUZZLE_SUDO_SIGNING_KEY_PATH` /
  `MUZZLE_SUDO_SIGNING_PUB_PATH`. A half pair on disk aborts startup (no silent
  regeneration that would break every host). `GET /api/sudo/signing-keys`
  returns `{ active, staged, grantKeysJson }`.
- **Host:** public keys arrive **out-of-band, under root**, in
  `/etc/muzzle/grant-keys.json`. TOFU/auto-pickup over the unprivileged agent
  channel is forbidden. Alongside it lives `/var/lib/muzzle-execd/host.json`
  with an immutable `hostId` (generated at install as `host_<uuidv7>`, distinct
  from `hostname`) and the two allowlists. The supported way to update
  `grant-keys.json` is `sudo muzzle-execd keys set <file>` (not manual editing):
  it validates with the daemon's own loader, replaces atomically
  (`0644 root:root`), and sends `SIGHUP` in one step.

### 9.3. Rotation (zero-downtime, same pattern as `docs/cert-rotation.md`)

1. **Stage:** place the next key pair on the Hub
   (`MUZZLE_SUDO_SIGNING_KEY_NEXT_PATH` / `MUZZLE_SUDO_SIGNING_PUB_NEXT_PATH`);
   signing continues with `kid_old`.
2. **Distribute:** on each host run `sudo muzzle-execd keys set <file>` with
   `[old, new]` — atomic replace + `SIGHUP`.
3. **Gate:** `probe` reports `pinnedGrantKids`, the exclave sends them in
   `Attest.posture`, and `GET /api/sudo/rotation-status?kid=<kid_new>` turns
   `safeToRotate: true` once all active sudo hosts confirm `kid_new`.
4. **Promote:** switch the Hub's active key to `kid_new`; old grants expire
   within ≤ 60 s.
5. **Cleanup / emergency revoke:** run `keys set` with a file omitting the
   compromised `kid` (up to `{"v":1,"keys":[]}` for deny-all).

### 9.4. Replay, expiry, and revoke

- **Replay:** blocked by local `used_jti` before spawn, surviving restarts of
  `muzzle-execd`. On the Hub, `jti` is unique in `sudo_executions` (0.10.0 PR
  2); the grant is minted exactly once — at `sudo.request` for the sync
  `always` policy, at `operations.claim` for the approval-gated path — and
  never re-minted on replay.
- **Expiry:** rejected at `now >= exp` (`grant_expired`) by the executor
  verifying the signed `exp`; since 0.10.0 PR 2 the grant blob is never
  stored Hub-side, so there is no blob to scrub — `sudo.report` records the
  telemetry on the `sudo_executions` row.
- **Revoke:** before issuance — 100% guarantee (Hub stops signing); after
  issuance — `EVENT sudo.revoke` + `revokeEpoch` on honest clients; a
  compromised agent is bounded to a single use within `exp` (§6).

---

## 10. Documentation rules

Three independent audits (removed from the repo; history lives in git) found
~85 discrepancies. For sudo docs, these rules remain mandatory:

1. **Never cite the removed legacy wire docs**; the
   normative source is `docs/design/muzzle-tunnel.md` + `packages/wire/src/*`.
2. **Lead with status.** `Ready.sudoEnabled` is computed from
   `sudo_enabled` + elevating posture; `Attest.posture` is stored in `onAttest`
   and feeds the sudo gate state/rotation-status; `Event`/`EventAck` are wired, and
   `onEventAck` remains optional.
3. **Errors:** `ErrorMessage` requires `retryable`; sudo codes come from
   `EXECD_ERROR_CODES`, close codes from `packages/wire/src/close.ts`.
4. **4409** uses `reason="session_conflict"` + structural `retryAfterMs`, not
   `stale_ms` in the reason text.
5. **Limits:** wire 512 KiB, `Op` 128 KiB, `Event` 8 KiB; grants travel in
   `OpResult`, `Event` is a nudge only.
6. **`Op.deadlineMs`** is required on the wire, but the server does not enforce
   it; the 10 s deadline is client-side. Sudo docs must not promise a
   server-side deadline.
7. **`pool: true`/`cwd`** are external OpenCode client settings; Muzzle enforces
   one admitted mTLS session per exclave (duplicates → `4409`).
8. **Never describe profiles/policy as current.** Current docs are this file and
   [`docs/ops/sudo-execd.md`](../ops/sudo-execd.md).

### Locked decisions and TODO

**Locked:** allow-all with mediation; grant carries the exact spec; the Hub
signs only an identity the attested posture confirms (`posture_mismatch`);
Ed25519 default, ML-DSA-65 optional; `Event` unchanged; Linux-only; scrub grant
blobs after `sudo.report` and in `ExpiryCoordinator`.

**TODO:** capability-level risk engine and `approve`/`lease` + step-up (seam in
§7); an execd-signed posture (host key over the `probe` answer, verified by the
Hub) so `posture_mismatch` also covers a malicious execd; `ApprovalsPage` and
per-token `argv` rendering; `fexecve`/`execveat` hardening; macOS executor
(`launchd`, `getpeereid`); live ML-DSA-65 verification in `node:crypto`;
grant-blob retention policy if audit requires it.

---

## 11. Verification coverage (0.9.20)

**Downgrade refusal guard.** `openDatabase` (`server/src/core/db.ts`) reads
`PRAGMA user_version` before any migration and refuses a database stamped
newer than `DB_SCHEMA_VERSION` (currently 1) with the stable message
`Refusing to open database: schema version <N> is newer than supported version
<M> (downgrade not supported)` — the process exits non-zero and the file is
left byte-identical, so an older binary can never run its migrations over a
newer layout (the v0.9.12 `DROP TABLE ops_log` hazard). Databases this build
migrates up or creates fresh are stamped `user_version = DB_SCHEMA_VERSION`
after migrations. Releases up to v0.9.13 never read or wrote `user_version`
(their schema code was byte-identical to the pre-guard tree), so an old binary
cannot emit this refusal itself; the guard protects every database opened by
this and later builds. Evidence: `bun test ./e2e/db-downgrade.e2e.ts` — the
three pinned v0.9.13 (`6854b76e`) compatibility tests (health, authenticated
read, byte-identical file, current-binary reopen) plus the future-stamp refusal
test (`user_version = 999`: non-zero exit, exact stderr message, sha256 and
full schema/row snapshot unchanged).

**Console Sudo gate browser smoke (F84).** `bun run test:e2e:console` runs
`e2e/console-sudo-gate.e2e.ts`: headless Chromium via `playwright-core`
(pinned 1.62.0) against the production console bundle — the same bundle the
`muzzle-smoke` image serves. This is deliberately not `e2e/browser.e2e.ts`
(that suite tests the navigator egress product and needs the ~2.5 GB Camoucat
cache on a self-hosted runner); the Hub admin console needs only a stock
Chromium. Environment: `MUZZLE_CONSOLE_URL` (default
`http://127.0.0.1:18081`), `MUZZLE_WEB_PASSWORD` (default `smoke-test`, used
to mint a pairing code through `POST /api/auth/pair` exactly like
`bun run pair`), `MUZZLE_SCREENSHOT_DIR`. The scenario signs in through the
real pairing-code form, builds a `bun-linux-x64` exclave through the Build
dialog, opens its detail dialog and drives the production `SudoGateSection`
under `AdminLiveProvider`: `section[aria-labelledby="sudo-gate-heading"]`, the
`Allow sudo` switch (`aria-checked` false → true → false), `Refresh posture`,
`Revoke & Kill` visibility, and the disable `ConfirmDialog` (`alertdialog`);
the ON state is verified to survive a page reload (SQLite persistence). Every
rendered `<svg>` glyph on the touched pages is audited for non-zero bounding
box and non-empty SVG primitives (deterministic DOM/geometry assertions, no
font-dependent pixel-diff goldens), key glyphs (lock, server, terminal,
shield, refresh) are asserted individually, screenshots (`sudo-gate-off.png`,
`sudo-gate-on.png`, `sudo-gate-confirm.png`, `console-exclaves-glyphs.png`)
are saved, and any uncaught `pageerror` fails the suite. CI: the `smoke` job
of `.github/workflows/docker-smoke.yml` runs it on every `pull_request` and
`workflow_dispatch` on GitHub-hosted `ubuntu-latest` against the running
`muzzle-smoke` container (port 18081), caching `~/.cache/ms-playwright` and
uploading the screenshots as the `console-sudo-gate-screenshots` artifact.
