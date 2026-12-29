# Operations plane — design (0.10.0)

The unified async-operations contract: one Hub-side state machine every
capability adapter (sudo, secrets plain/inject, browser fill) plugs into,
instead of per-feature approval tables. The `operations` table is the single
source of truth for an operation's lifecycle and the human decision; adapters
project onto it through the `OperationMaterializer` seam
(`server/src/features/operations/`), never through their own lifecycle tables.
The policy decision that routes a request into this plane lives in
[capability.md](capability.md).

Source of truth for every fact below: `packages/protocol/src/operations.ts`
(the shared contract), `server/src/features/operations/service.ts` (the state
machine), `server/src/core/db.ts` (the schema).

## 1. State machine

```text
waiting_human ──approve──► ready ──claim──► consumed
     │                      │
     │deny                  │ claim-window expiry / pre-consume failure
     ▼                      ▼
  denied ◄──────────────────┤
                             ▼
     expired / cancelled / revoked / failed (terminal)
```

- **Active** statuses: `pending`, `waiting_human`, `ready` (they hold a quota
  slot, an `expires_at` and waiters). **Terminal** statuses: `consumed`,
  `denied`, `expired`, `cancelled`, `revoked`, `failed` — final, never
  transition out, pruned only by retention.
- `pending` is an admitted active status in the enum (the creation seam
  accepts it), but no 0.10 adapter is born pending: every approval-gated
  adapter is born `waiting_human`, and the sync `always` sudo mint is born
  `consumed` (terminal, holding no active slot).
- Every transition is a **guarded single statement** (`WHERE status = … AND
  expires_at > now`); `changes === 1` is the single winner, so concurrent
  decide/claim/cancel/expire races answer the deterministic conflict error
  with the current committed status instead of corrupting the row.
- **Lazy expiry** runs on every read path (`get`/`wait`/`claim`/`cancel`,
  decide, idempotent replay): an active row past its `expires_at` becomes
  `expired` exactly once, stamped with `error_code = "operation_expired"`.
  The **15 s sweeper** (`expireDueOperations`, `unref()`'d in `app.ts`) covers
  the rows nobody reads; both wake the waiters and broadcast
  `operation.updated` after the commit.
- **Hub restart semantics:** no boot sweep and no `hub_restarted` status.
  In-memory waiters are lost with the process; active rows simply follow
  their own `expires_at` via lazy expiry and the sweeper. A reconnected client
  calls `operations.wait` again.
- `approve` moves `waiting_human → ready` and resets `expires_at` to now +
  the **claim TTL** in the same guarded statement, so approving near the end
  of the wait window still leaves the client a full claim window and a race
  with the sweeper can never resurrect an expired row.

## 2. Limits (all in `OPERATION_LIMITS`)

| Limit                                       | Value             | Meaning                                                         |
| ------------------------------------------- | ----------------- | --------------------------------------------------------------- |
| `maxActivePerExclave`                       | 10                | active operations per exclave                                   |
| `maxActiveGlobal`                           | 50                | active operations across the Hub                                |
| `defaultWaitTtlMs`                          | 5 min             | default wait TTL of an approval-gated operation                 |
| `minWaitTtlMs` / `maxWaitTtlMs`             | 30 s / 30 min     | wait TTL bounds                                                 |
| `claimTtlMs`                                | 60 s              | claim window once an operation is `ready`                       |
| `retentionMs`                               | 30 days           | terminal-row retention before the prune                         |
| `sweeperIntervalMs`                         | 15 s              | expiry sweeper interval                                         |
| `minWaitMs` / `maxWaitMs` / `defaultWaitMs` | 1 s / 60 s / 25 s | `operations.wait` slice bounds (the Hub op deadline caps lower) |
| `maxSummaryLength`                          | 512               | bounded human summary stored with the row                       |
| `maxIdempotencyKeyLength`                   | 128               | bounded idempotency key                                         |

The active limits are counted and inserted inside **one transaction** — the
serialized SQLite writer makes the count-then-insert atomic. A `consumed`-born
insert (the sync `always` sudo mint) holds no active slot, so the limits do
not gate it. The retention prune runs with the 5-minute log prune and deletes
**terminal rows only** — active rows are never pruned (they must reach their
own `expires_at`, and pruning one would free its idempotency key early).

The 60 s claim TTL is a deliberate fail-closed default, not an oversight: the
rationale and the missed-claim behavior are documented in
[sudo-gate.md §7.1](sudo-gate.md).

## 3. Idempotency

- **Key:** `(exclave_id, idempotency_key)` — the frame `idempotencyKey`, or a
  legacy `requestId` when the frame carries no key (the legacy field is ONLY
  ever a key, never an `operations.id`; ids are Hub-generated `op_<48hex>`).
- **Permanent index:** `idx_operations_idem` is a UNIQUE index over
  `(exclave_id, idempotency_key) WHERE idempotency_key IS NOT NULL` — not a
  partial active-only index. A delayed retry after `consumed`/`denied` must
  never create a second operation; the key is freed only by the 30-day
  terminal retention prune.
- **Canonical request hash:** `computeOperationRequestHash(kind, payload)` —
  SHA-256 over canonical JSON (sorted keys, `toJSON()` honored, cycles
  rejected). Legacy fallbacks are excluded from the payload BEFORE hashing,
  so a retry hashes identically no matter which field carried the key.
- **Replay matrix** (enforced inside the creation transaction):

| Same key | Same hash | Row state      | Answer                                                  |
| -------- | --------- | -------------- | ------------------------------------------------------- |
| yes      | no        | any            | `bad_request` (`reason: "idempotency_mismatch"`)        |
| yes      | yes       | active         | the existing operation, no duplicate                    |
| yes      | yes       | `consumed`     | `operation_already_consumed` — never a re-mint          |
| yes      | yes       | other terminal | `operation_already_terminal` with the decision metadata |
| no       | —         | —              | a fresh operation (subject to the active limits)        |

A concurrent replay that wins between the pre-check and the insert is caught
by the unique index and answered per the same matrix (defense in depth).

## 4. The two-phase claim

`operations.claim` is **one-shot and never retried**:

1. **`beforeConsume`** — the adapter's TOCTOU re-check, run BEFORE the atomic
   consume (the gate may have closed, the exclave revoked, the posture
   rotated since the request). Any failure throws `OperationsError(
   "operation_failed", …, { reason })`; the service transitions
   `ready → failed` atomically and answers `operation_failed`. The operation
   is never consumed on a closed gate.
2. **Atomic consume** — `UPDATE … WHERE status = 'ready' AND expires_at >
   now`, scoped to the calling exclave; `changes === 1` is the single winner.
   A concurrent claimant loses and maps to the deterministic terminal error.
3. **`materialize`** — run AFTER the consume: mints the artifact (a fresh
   signed grant, a revealed secret value, a browser fill) and stamps the
   projection telemetry. A failure here **never reverts `consumed`** — the
   error is stamped onto the row (`error_code = "materialization_failed"`)
   and answered as `operation_failed`.

No materializer registered for the kind → fail closed with
`operation_unsupported` and **no state change** (the operation is not burned).
A repeat claim answers `operation_already_consumed`. Claim against an active
undecided row answers `operation_not_ready`; against a terminal row,
`operation_terminal` (with `status`/`decisionNote`/`errorCode` in details — an
expired row's message names the missed window and the remediation, see
[sudo-gate.md §7.1](sudo-gate.md)).

## 5. Wire surface

- **Capability token:** `operations.v1` — advertised in `Hello.capabilities`
  by the client and in `welcome.capabilities` by the Hub (unioned from the
  operations ops descriptor together with the four method names). It is a
  capability, NOT a wire method: a frame naming it answers `unknown_op`.
- **Wire ops:** `operations.get` / `operations.wait` / `operations.claim` /
  `operations.cancel`, scoped to the calling exclave — an unknown OR foreign
  id answers the same `not_found` (anti-IDOR: never a 403 oracle).
  `operations.wait` is a bounded long-poll slice that NEVER errors on
  timeout — the caller re-reads and returns the current structured snapshot.
- **Old-client fail-closed:** an approval-gated request from a peer without
  the `operations.v1` capability is refused up front with
  `approval_required_upgrade_client` (sudo, secrets, browser fill) — no row is
  parked for a client that could never claim it.
- **MCP tools (clients/basic):** `wait_for_operation` (bounded wait slices;
  on `ready` claims through the registered continuation) and
  `cancel_operation`. Tool results never carry raw artifacts — the
  continuation consumes the claim internally and answers the sanitized
  outcome only.
- **Admin surface:** `GET /api/approvals?status=&before=&limit=` (keyset-paged
  on `(created_at, id)`, opaque `nextBefore` cursor, limit ≤ 200),
  `GET /api/approvals/:id` (the full sanitized snapshot),
  `POST /api/approvals/:id/decide` (strict CSRF guard, 409 on a lost race),
  and the `operation.created` / `operation.updated` admin WS events plus the
  snapshot's `pendingApprovals`.

### Error codes

`not_found`, `bad_request`, `operation_not_ready`, `operation_already_consumed`,
`operation_already_terminal`, `operation_terminal` (the claim-path terminal
answer), `operation_failed`, `operation_unsupported`, `operation_conflict`
(the admin decide race → 409), `rate_limited`, `server_error`. The stamped
`error_code` of an expired row is `operation_expired`.

## 6. Security invariants

- **No secrets, grants or revealed values ever live in `operations`.**
  `details_json` is sanitized non-secret metadata written by the adapter;
  `policy_meta_json` carries evaluator metadata only.
- **The signed grant is never persisted** — only its `jti` and expiry land in
  the `sudo_executions` projection; the envelope rides only the wire response.
- **Value-free admin projections:** `operation.*` events, `pendingApprovals`
  and the approvals list ride the bounded projection
  (`server/src/features/approvals/projection.ts`) — sudo shows `argsCount` +
  a 200-char argv preview (never the full argv), `secret.browser` shows only
  `{secretKey, expectedHost, field}`, unknown kinds show no details at all,
  and any `details` blob over 4 096 chars is dropped. Events over 64 KiB are
  logged and dropped by `AdminBus.broadcast` (the console re-reads over REST).
- **Scoped reads:** every wire op starts with the exclave-scoped read;
  unknown or foreign ids are indistinguishable `not_found`.
- **Fail-closed defaults:** no materializer → `operation_unsupported`; a
  pre-consume check failure → `failed`, never consumed; a post-consume
  failure → consumed with the error stamped, never rolled back; a missing
  `operations.v1` capability → refused before any row is created.

## 7. Schema and migrations (DB_SCHEMA_VERSION = 2)

- **Version history:** 1 = the pre-operations schema (every release up to
  v0.9.22); 2 = 0.10.0 PR 1, the unified `operations` table. PR 2/3 ship
  INSIDE version 2 — their migrations are guarded by `sqlite_master` /
  `PRAGMA table_info`, never by `user_version`. A database stamped with a
  HIGHER version is refused at open before anything writes (the v0.9.12
  `DROP TABLE ops_log` downgrade hazard; pinned by `e2e/db-downgrade.e2e.ts`).
- **`operations`** (above) with the queue/exclave/created/expiry indexes and
  the permanent idempotency unique index. `exclave_id` deliberately has no
  foreign key (like `ops_log`): the audit must outlive a hard-deleted exclave.
- **`sudo_executions`** (PR 2): the thin sudo projection — execution context
  born with the operation, post-claim `jti`/`grant_expires_at`, and the
  `sudo.report` telemetry; `operation_id` cascades `ON DELETE CASCADE`.
- **Legacy `sudo_requests` move** (PR 2): pre-PR2 rows are migrated into
  `operations` + `sudo_executions` with an explicit status mapping, inside one
  transaction (SQLite DDL is transactional).
- **`secrets.require_approval`** (PR 2) and the **`rest → browser` column
  rename** (PR 3): guarded `ALTER TABLE` migrations inside version 2.

## 8. Upgrade order

Deploy **the Hub first, then the exclave binaries and the local MCP** — a new
Hub keeps serving old clients (fail-closed `approval_required_upgrade_client`
where the client cannot participate), while a new client against an old Hub
fails fast with `muzzle: hub_upgrade_required`. The full mixed-version matrix
for both directions lives in [../versioning.md](../versioning.md).
