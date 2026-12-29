# Capability policy — design (0.10.0)

The single policy hook every capability adapter consults before serving a
request, and the approval flows built on top of it. The lifecycle the
`require_approval` decision creates lives in the operations plane —
[operations.md](operations.md) is the contract for the state machine, the
claim and the wire surface; this document is the contract for the DECISION.

Source of truth: `server/src/features/approvals/policy.ts` (the evaluator),
`server/src/features/approvals/` (the admin surface), and the adapters in
`server/src/features/sudo/`, `server/src/features/vault/`,
`server/src/features/browser/`.

## 1. The evaluator seam

```ts
interface CapabilityPolicyEvaluator {
  evaluate(ctx: CapabilityPolicyContext): PolicyDecision;
}
```

- **Context** (`CapabilityPolicyContext`): the facts the calling adapter
  already read — `kind` (`sudo.exec` | `secret.plain` | `secret.inject` |
  `secret.browser`), `exclaveId`, the exclave's `sudoPolicy` (sudo only), the
  secret row's `require_approval` flag (secret.* only), and the adapter-prepared
  sanitized `summary`/`details` a require_approval decision echoes into the
  created operation. The evaluator stays **pure and database-free**.
- **Decision** (`PolicyDecision`):
  - `allow` — serve synchronously (the sync grant mint, the sync reveal, the
    sync fill);
  - `deny` — refuse with a stable machine `code` + human `message` (the wire
    reason rides the error details);
  - `require_approval` — park a `waiting_human` operation echoing the
    adapter's `summary`/`details`; the artifact is minted only at
    `operations.claim`.
- **`policyMeta`:** every decision may carry an optional `policyMeta` object,
  persisted to `operations.policy_meta_json`. This is the reserved
  **risk-scoring seam**: a future scoring evaluator REPLACES or WRAPS
  `StaticCapabilityPolicyEvaluator` and fills `policyMeta` — the state
  machine, the tables and the approval mechanics do not change. The evaluator
  is injected at the composition root (`deps.policyEvaluator`), so the swap
  is a wiring change, not a refactor.

## 2. The static 0.10 rules

`StaticCapabilityPolicyEvaluator` — no scoring, no external inputs,
`policyMeta` NULL for every decision:

| Kind                             | Rule                                                                                                                                                                                                                                                                               |
| -------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `sudo.exec`                      | policy `always` → `allow` (the sync mint); `approve` → `require_approval` (the unified queue); `lease` → `deny` with the stable `policy_not_supported` code                                                                                                                        |
| `secret.plain` / `secret.inject` | the row's `require_approval` flag decides `allow` vs `require_approval`                                                                                                                                                                                                            |
| `secret.browser`                 | the browser mode flag and the `allowed_domains` policy are enforced by the adapter's own fail-closed preflight BEFORE the evaluation (a secret with browser mode off never reaches the evaluator); the decision itself is driven by `require_approval` like the other secret kinds |

## 3. The approval flows per adapter

- **sudo** (`server/src/features/sudo/service.ts`): the gate verdict (posture,
  identity, kid pin) runs FIRST; the evaluator decision then picks the path.
  `allow` = the sync path — one transaction creates the operation (born
  `consumed`, `decision_actor = "policy:always"`) and its `sudo_executions`
  row, the grant signed inside the same transaction. `require_approval` =
  old clients (no `operations.v1`) are refused FIRST with
  `approval_required_upgrade_client`, otherwise a `waiting_human` operation
  is created and the grant is minted only at `operations.claim` under the
  claim-time TOCTOU re-checks. Design: [sudo-gate.md](sudo-gate.md).
- **secrets plain/inject** (`server/src/features/vault/ops.ts`): an
  approval-gated row is NEVER served synchronously — without the approval
  plane wired (`approvals_not_wired`) or for a client without
  `operations.v1` (`approval_required_upgrade_client`) the gate fails closed
  instead of falling through to the reveal. Request-time preflight (zero
  provider I/O) runs before parking, and the claim materializer re-runs it
  pre-consume (TOCTOU).
- **browser fill** (`server/src/features/browser/ops.ts`, kind
  `secret.browser`): the same shape — cheap preflight (browser mode,
  `allowed_domains` vs the live host, login type, no TOTP, binding/source
  state), then the evaluator; `require_approval` parks a `waiting_human`
  operation whose `details_json` is metadata only, and the fill executes on
  the Hub at `operations.claim` (the ONLY provider I/O of the flow).
  Design: [navigator.md](navigator.md).

## 4. CSRF / CSWSH and the value-free projections

The admin surface that decides these operations is cookie-authenticated, so
it carries the strict cross-site guards (0.10.0 PR 2, final review C2):

- **`POST /api/approvals/:id/decide`** — any request carrying a cookie header
  must prove a non-empty same-origin `Origin` (`originAbsentOrCross`);
  cookie-less Bearer/Basic tool calls skip the check. A lost decide race
  answers `409 operation_conflict` with the current status.
- **`GET /ws/admin` upgrade** — the strict CSWSH guard: ANY upgrade carrying
  a cookie header must prove a non-empty same-origin `Origin` BEFORE the
  socket is hijacked. Credentials are read cookie-first, so a cookie rides
  the ambient browser identity even when an Authorization header is also
  present — keying the guard off "cookie present AND no Authorization" would
  let exactly that combination bypass it. Bad identity → `401` and exhausted
  per-IP budget → `429` before the upgrade.
- **Value-free projections:** everything the admin wire carries about an
  operation — the `operation.created`/`operation.updated` events, the
  snapshot's `pendingApprovals`, the `GET /api/approvals` list — rides the
  bounded projection (`server/src/features/approvals/projection.ts`): no
  secrets, grants, revealed values or full CLI argv, per-kind detail
  whitelists, a 4 096-char details cap, and 64 KiB events dropped by
  `AdminBus.broadcast`. The invariants are enumerated in
  [operations.md §6](operations.md).

## 5. Tables and migrations

The policy plane adds no tables of its own — the decision is stored ON the
operation (`policy_meta_json`, `decision_actor`, `decision_note`,
`decided_at`). The schema work behind the 0.10 approval flows (all inside
`DB_SCHEMA_VERSION = 2`, guarded by `sqlite_master` / `PRAGMA table_info`):

- **`operations`** — the unified lifecycle/decision table (PR 1); see
  [operations.md §7](operations.md) for the full schema and index notes.
- **`sudo_executions`** — the thin sudo projection (PR 2): execution context
  - post-claim `jti`/`grant_expires_at` + report telemetry; the signed grant
    is never stored.
- **Legacy `sudo_requests` → `operations` + `sudo_executions`** (PR 2): the
  explicit status-mapping migration of pre-PR2 rows, transactional.
- **`secrets.require_approval`** (PR 2) — the per-row approval flag the
  static evaluator reads for secret.* kinds.
- **`rest → browser` column rename** (PR 3) — `secrets.rest` /
  `secret_sources.default_rest` become the browser-fill mode columns.

The version stamp itself and the downgrade refusal are documented in
[operations.md §7](operations.md) and `server/src/core/db.ts`.
