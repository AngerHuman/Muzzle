import { SQLiteError } from "bun:sqlite";
import { isRecord } from "@muzzle/protocol/guards";
import {
  ACTIVE_OPERATION_STATUSES,
  computeOperationRequestHash,
  OPERATION_EXPIRED_ERROR_CODE,
  OPERATION_LIMITS,
  OPERATION_STAMPED_ERROR_CODES,
  type OperationSnapshot,
  type OperationsWaitParams,
  TERMINAL_OPERATION_STATUSES,
} from "@muzzle/protocol/operations";
import {
  approveOperationAtomic,
  cancelOperationAtomic,
  claimOperationAtomic,
  countActiveOperationsForExclave,
  countActiveOperationsGlobal,
  denyOperationAtomic,
  expireDueOperations as expireDueOperationsRepo,
  expireOperationIfDue,
  extendOperationExpiryAtomic,
  findOperationByIdempotency,
  getOperationById,
  getOperationForExclave,
  insertOperation,
  markOperationFailed,
  pruneTerminalOperations,
  retentionCutoffIso,
  revokeActiveOperationsForExclave,
  stampOperationError,
  transitionOperationStatus,
} from "./repository";
import {
  type CreateOperationInput,
  type CreateOperationOutcome,
  type DecideOperationInput,
  type OperationMaterializerContext,
  type OperationRow,
  OperationsError,
  type OperationsServiceDeps,
} from "./types";
import {
  validateOperationIdempotencyKey,
  validateOperationKind,
  validateOperationSummary,
} from "./validation";

/**
 * The operations domain service: the state machine, the idempotency matrix,
 * the active limits, the two-phase claim and the revocation/expiry cascades,
 * composed from `OperationsServiceDeps`. It holds no SQL of its own — every
 * read and write goes through `repository.ts` — and no transport imports.
 *
 * State machine: `pending → waiting_human → ready → consumed` plus the
 * terminal `denied / expired / cancelled / revoked / failed`. Every transition
 * is a guarded single statement (transactional under the serialized SQLite
 * writer); lazy expiry runs on every read path (get/wait/claim/cancel) and
 * the 15 s sweeper covers the rows nobody reads.
 *
 * Hub restart semantics (per the PR 1 ticket): NO boot sweep and NO
 * `hub_restarted` status. In-memory waiters are lost with the process;
 * active rows simply follow their normal `expires_at` via lazy expiry and
 * the sweeper. A reconnected client calls `operations.wait` again.
 */

/** Attempts to allocate a fresh operation id before giving up (PK collisions). */
const OPERATION_ID_ATTEMPTS = 3;

/** The epoch-ms clock of the deps (injectable for tests). */
function nowMs(deps: OperationsServiceDeps): number {
  return deps.now?.() ?? Date.now();
}

/** The bun:sqlite primary-key violation: `operations.id` is the global PK. */
function isPrimaryKeyViolation(error: unknown): boolean {
  return (
    error instanceof SQLiteError &&
    (error.code === "SQLITE_CONSTRAINT_PRIMARYKEY" || error.errno === 1555)
  );
}

/** The `(exclave_id, idempotency_key)` unique index: a concurrent replay. */
function isUniqueViolation(error: unknown): boolean {
  return (
    error instanceof SQLiteError &&
    (error.code === "SQLITE_CONSTRAINT_UNIQUE" || error.errno === 2067)
  );
}

/** Generates one Hub operation id: `op_` + 24 random bytes as lowercase hex. */
function generateOperationId(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(24));
  let hex = "";
  for (const byte of bytes) hex += byte.toString(16).padStart(2, "0");
  return `op_${hex}`;
}

/** True for the statuses that still hold a live operation. */
function isActiveStatus(status: string): boolean {
  return (ACTIVE_OPERATION_STATUSES as readonly string[]).includes(status);
}

/** True for the terminal statuses. */
function isTerminalStatus(status: string): boolean {
  return (TERMINAL_OPERATION_STATUSES as readonly string[]).includes(status);
}

/**
 * Builds the wire snapshot of one row. `details` is the sanitized non-secret
 * metadata the creating adapter stored; an unreadable blob is omitted rather
 * than trusted. No payload, secret or grant ever rides here by construction.
 */
export function rowToSnapshot(row: OperationRow): OperationSnapshot {
  let details: Record<string, unknown> | undefined;
  try {
    const parsed: unknown = JSON.parse(row.details_json);
    if (isRecord(parsed) && Object.keys(parsed).length > 0) details = parsed;
  } catch {
    // An unreadable details blob costs the metadata field, never the answer.
  }
  return {
    operationId: row.id,
    kind: row.kind,
    status: row.status,
    requiresApproval: row.requires_approval === 1,
    summary: row.summary,
    ...(details !== undefined ? { details } : {}),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    expiresAt: row.expires_at,
    ...(row.consumed_at !== null ? { consumedAt: row.consumed_at } : {}),
    ...(row.decided_at !== null ? { decidedAt: row.decided_at } : {}),
    ...(row.decision_actor !== null ? { decisionActor: row.decision_actor } : {}),
    ...(row.decision_note !== null ? { decisionNote: row.decision_note } : {}),
    ...(row.error_code !== null ? { errorCode: row.error_code } : {}),
    ...(row.error_message !== null ? { errorMessage: row.error_message } : {}),
  };
}

// --- admin event plane (0.10.0 PR 2) ----------------------------------------------------------------

/**
 * Broadcasts one bounded value-free admin event for a row. Eventing never
 * breaks the state machine: a projector or sink failure is logged and
 * swallowed (the admin console re-reads state over REST anyway). No-op when
 * the deps carry no event plane (PR 1 tests, headless uses).
 */
function emitOperationEvent(
  deps: OperationsServiceDeps,
  type: "operation.created" | "operation.updated",
  row: OperationRow,
): void {
  if (deps.adminEvents === undefined || deps.projectOperation === undefined) return;
  try {
    deps.adminEvents.broadcast({ type, operation: deps.projectOperation(row) });
  } catch (error) {
    console.warn(
      `[operations] admin event ${type} failed for ${row.id}: ${
        error instanceof Error ? error.message : String(error)
      }`,
    );
  }
}

/**
 * The `operation.created` emission for capability adapters (0.10.0 PR 2):
 * called by the adapter AFTER its creation transaction commits, when its
 * projection rows (e.g. sudo_executions) are durable and the bounded
 * projection can read them. The operations service itself never emits
 * `operation.created` — only the adapter knows when its projection is
 * complete.
 */
export function emitOperationCreated(deps: OperationsServiceDeps, row: OperationRow): void {
  emitOperationEvent(deps, "operation.created", row);
}

/** The `operation.updated` emission for one transitioned row. */
export function emitOperationUpdated(deps: OperationsServiceDeps, row: OperationRow): void {
  emitOperationEvent(deps, "operation.updated", row);
}

/**
 * Lazy expiry on a read path: an active row past its `expires_at` becomes
 * `expired` exactly once (the guarded UPDATE makes a concurrent sweeper a
 * no-op), and the caller re-reads. The result carries whether THIS call
 * performed the transition: the UPDATE is one-shot, so only one concurrent
 * reader sees `transitioned === true` and event emission keyed on it never
 * fires twice for one expiry (S1).
 */
interface LazyExpireResult {
  row: OperationRow;
  transitioned: boolean;
}

function lazyExpire(deps: OperationsServiceDeps, row: OperationRow): LazyExpireResult {
  if (!isActiveStatus(row.status)) return { row, transitioned: false };
  if (row.expires_at === null) return { row, transitioned: false };
  const nowIso = new Date(nowMs(deps)).toISOString();
  if (row.expires_at > nowIso) return { row, transitioned: false };
  const changed = expireOperationIfDue(deps.db, row.id, nowIso);
  const current = getOperationForExclave(deps.db, row.exclave_id, row.id) ?? row;
  return { row: current, transitioned: changed === 1 };
}

/**
 * The post-transition side effects of a lazy expiry performed OUTSIDE a
 * transaction (requireOperation, decideOperation — S1): wake the waiters and
 * broadcast the bounded operation.updated event, so a connected
 * operations.wait and the admin console see the expiry immediately instead
 * of waiting for the 15 s sweeper. createOperation's transactional callers
 * do NOT run this: every path that transitions inside that transaction
 * throws afterwards, rolling the UPDATE back — the sweeper or the next
 * scoped read performs and broadcasts the transition instead.
 */
function afterLazyExpiry(deps: OperationsServiceDeps, row: OperationRow): void {
  deps.hub.notify(row.id);
  emitOperationUpdated(deps, row);
}

/** The scoped read every wire op starts with: unknown OR foreign id → not_found. */
function requireOperation(
  deps: OperationsServiceDeps,
  exclaveId: string,
  operationId: string,
): OperationRow {
  const row = getOperationForExclave(deps.db, exclaveId, operationId);
  if (row === undefined) {
    throw new OperationsError("not_found", "Operation not found.", {
      reason: "operation",
      operationId,
    });
  }
  const expired = lazyExpire(deps, row);
  // S1: a lazy expiry performed on this (non-transactional) read path wakes
  // the waiters and broadcasts operation.updated immediately.
  if (expired.transitioned) afterLazyExpiry(deps, expired.row);
  return expired.row;
}

/**
 * The deterministic terminal answer of an idempotent replay or a cancel:
 * `consumed` → `operation_already_consumed` (the one-shot guard, never a
 * re-mint or re-reveal), any other terminal status →
 * `operation_already_terminal` with the decision metadata.
 *
 * 0.10.7 T4: a `consumed` row that carries an `error_code` is a post-consume
 * materialization failure — the consume happened but the run never did. The
 * one-shot guard still answers (the wire code stays `operation_already_consumed`
 * — the row WAS consumed, and the vault/browser ops mappers only translate
 * the known codes), but the answer must not read as success: the message
 * names the failure and the details carry `errorCode`/`errorMessage`, so the
 * caller learns the materialization failed instead of "all went well".
 */
function terminalReplayError(row: OperationRow): OperationsError {
  if (row.status === "consumed") {
    if (row.error_code !== null) {
      return new OperationsError(
        "operation_already_consumed",
        `Operation was already consumed, but its materialization failed (${row.error_code}): ${
          row.error_message ?? "no detail recorded"
        }. No grant or value was minted; request a fresh operation.`,
        {
          operationId: row.id,
          status: row.status,
          ...(row.consumed_at !== null ? { consumedAt: row.consumed_at } : {}),
          errorCode: row.error_code,
          ...(row.error_message !== null ? { errorMessage: row.error_message } : {}),
        },
      );
    }
    return new OperationsError("operation_already_consumed", "Operation was already consumed.", {
      operationId: row.id,
      status: row.status,
      ...(row.consumed_at !== null ? { consumedAt: row.consumed_at } : {}),
    });
  }
  return new OperationsError(
    "operation_already_terminal",
    `Operation is already terminal (${row.status}).`,
    {
      operationId: row.id,
      status: row.status,
      ...(row.decision_note !== null ? { decisionNote: row.decision_note } : {}),
      ...(row.error_code !== null ? { errorCode: row.error_code } : {}),
      ...(row.error_message !== null ? { errorMessage: row.error_message } : {}),
    },
  );
}

/**
 * The deterministic terminal answer of a CLAIM: `consumed` →
 * `operation_already_consumed`, any other terminal status →
 * `operation_terminal` with the decision metadata (the claim error contract).
 *
 * A missed claim is the common operator-facing terminal state, so an
 * `expired` row names the window that elapsed and the remediation instead of
 * a bare "terminal": approved-then-unclaimed rows lost the 60 s claim window,
 * never-approved rows lost the wait window. The wire code stays
 * `operation_terminal` (details carry `status` + `errorCode`
 * `operation_expired`); only the human message gains the guidance.
 */
function claimTerminalError(row: OperationRow): OperationsError {
  if (row.status === "consumed") return terminalReplayError(row);
  const message =
    row.status === "expired"
      ? row.decided_at !== null
        ? "Operation expired before it was claimed — the 60 s claim window after approval elapsed; no grant or value was minted. Request a fresh operation."
        : "Operation expired while waiting for a human decision; no grant or value was minted. Request a fresh operation."
      : `Operation is terminal (${row.status}).`;
  return new OperationsError("operation_terminal", message, {
    operationId: row.id,
    status: row.status,
    ...(row.decision_note !== null ? { decisionNote: row.decision_note } : {}),
    ...(row.error_code !== null ? { errorCode: row.error_code } : {}),
    ...(row.error_message !== null ? { errorMessage: row.error_message } : {}),
  });
}

/** The not-ready answer of a claim against an active, undecided operation. */
function notReadyError(row: OperationRow): OperationsError {
  return new OperationsError("operation_not_ready", "Operation is not ready to claim.", {
    operationId: row.id,
    status: row.status,
  });
}

// --- creation (the adapter-facing seam: PR 2/3 adapters and tests) ------------------------

/**
 * Creates one operation — the seam PR 2/3 capability adapters call. The
 * idempotency matrix (per the ticket):
 *
 * - same `(exclave_id, idempotency_key)` + different `request_hash` →
 *   `bad_request` (`reason: "idempotency_mismatch"`), regardless of status;
 * - same key + same hash + active → the existing operation, no duplicate;
 * - same key + same hash + terminal → the deterministic terminal answer,
 *   never a re-create or re-mint;
 * - after the 30-day terminal retention prune the key is free again.
 *
 * The active limits (10 per exclave / 50 global) are counted and inserted
 * inside ONE transaction — the serialized SQLite writer makes the
 * count-then-insert atomic. The id is Hub-generated (`op_<48hex>`) with a
 * retry on the negligible PK collision.
 */
export function createOperation(
  deps: OperationsServiceDeps,
  input: CreateOperationInput,
): CreateOperationOutcome {
  const kind = validateOperationKind(input.kind);
  const summary = validateOperationSummary(input.summary);
  const idempotencyKey =
    input.idempotencyKey === null || input.idempotencyKey === undefined
      ? null
      : validateOperationIdempotencyKey(input.idempotencyKey);
  const requestHash = computeOperationRequestHash(kind, input.requestPayload);

  const now = nowMs(deps);
  const nowIso = new Date(now).toISOString();
  const waitTtlMs = Math.min(
    Math.max(input.waitTtlMs ?? OPERATION_LIMITS.defaultWaitTtlMs, OPERATION_LIMITS.minWaitTtlMs),
    OPERATION_LIMITS.maxWaitTtlMs,
  );
  const expiresAt = new Date(now + waitTtlMs).toISOString();
  const initialStatus = input.initialStatus ?? "waiting_human";
  // A "consumed" insert (0.10.0 PR 2 sync `always` sudo) is born terminal: it
  // never holds an active-quota slot, so the active limits do not gate it.
  const holdsActiveSlot = initialStatus !== "consumed";

  return deps.db.transaction((): CreateOperationOutcome => {
    if (idempotencyKey !== null) {
      const existing = findOperationByIdempotency(deps.db, input.exclaveId, idempotencyKey);
      if (existing !== undefined) {
        // Transactional lazy expiry: every path that transitions here throws
        // afterwards (hash mismatch / terminal replay), rolling the UPDATE
        // back — so no event is emitted from inside the transaction (S1);
        // the sweeper or the next scoped read performs and broadcasts it.
        const current = lazyExpire(deps, existing).row;
        if (current.request_hash !== requestHash) {
          throw new OperationsError(
            "bad_request",
            "Idempotency key reused with different params.",
            {
              reason: "idempotency_mismatch",
              operationId: current.id,
            },
          );
        }
        if (isActiveStatus(current.status)) {
          return { operation: current, created: false };
        }
        throw terminalReplayError(current);
      }
    }

    if (holdsActiveSlot) {
      const activeForExclave = countActiveOperationsForExclave(deps.db, input.exclaveId, nowIso);
      if (activeForExclave >= OPERATION_LIMITS.maxActivePerExclave) {
        throw new OperationsError("rate_limited", "Too many active operations for this exclave.", {
          reason: "active_limit_per_exclave",
          limit: OPERATION_LIMITS.maxActivePerExclave,
          active: activeForExclave,
        });
      }
      const activeGlobal = countActiveOperationsGlobal(deps.db, nowIso);
      if (activeGlobal >= OPERATION_LIMITS.maxActiveGlobal) {
        throw new OperationsError("rate_limited", "Too many active operations on the Hub.", {
          reason: "active_limit_global",
          limit: OPERATION_LIMITS.maxActiveGlobal,
          active: activeGlobal,
        });
      }
    }

    for (let attempt = 0; attempt < OPERATION_ID_ATTEMPTS; attempt += 1) {
      const id = generateOperationId();
      try {
        insertOperation(deps.db, {
          id,
          exclaveId: input.exclaveId,
          sessionId: input.sessionId,
          kind,
          requiresApproval: input.requiresApproval,
          idempotencyKey,
          requestHash,
          status: initialStatus,
          summary,
          details: input.details ?? {},
          policyMeta: input.policyMeta ?? null,
          createdAt: nowIso,
          updatedAt: nowIso,
          expiresAt,
          decisionActor: input.decisionActor ?? null,
          decisionNote: input.decisionNote ?? null,
          decidedAt: input.decisionActor != null ? nowIso : null,
          consumedAt: initialStatus === "consumed" ? (input.consumedAt ?? nowIso) : null,
        });
        const row = getOperationForExclave(deps.db, input.exclaveId, id);
        if (row === undefined) {
          throw new OperationsError("server_error", "Inserted operation could not be re-read.", {
            reason: "insert_reread",
          });
        }
        // The adapter's projection rows (e.g. sudo_executions) are born in
        // the same transaction; a throw here rolls the whole creation back.
        input.afterInsert?.(row);
        return { operation: row, created: true };
      } catch (error) {
        if (isUniqueViolation(error) && idempotencyKey !== null) {
          // Defense in depth: a concurrent replay won between the pre-check
          // and this insert (impossible on one serialized connection, but the
          // index is the real guard). Answer per the same matrix.
          const existing = findOperationByIdempotency(deps.db, input.exclaveId, idempotencyKey);
          if (existing !== undefined) {
            // Same transactional note as the pre-check above (S1): a
            // transition here rolls back with the throw that follows.
            const current = lazyExpire(deps, existing).row;
            if (current.request_hash !== requestHash) {
              throw new OperationsError(
                "bad_request",
                "Idempotency key reused with different params.",
                { reason: "idempotency_mismatch", operationId: current.id },
              );
            }
            if (isActiveStatus(current.status)) return { operation: current, created: false };
            throw terminalReplayError(current);
          }
        }
        if (!isPrimaryKeyViolation(error)) throw error;
        // PK collision: regenerate and retry.
      }
    }
    throw new OperationsError("server_error", "Could not allocate an operation id.", {
      reason: "operation_id_collision",
    });
  })();
}

// --- the wire ops --------------------------------------------------------------------------

/** `operations.get`: the scoped read + lazy expiry, then the snapshot. */
export function handleOperationsGet(
  deps: OperationsServiceDeps,
  exclaveId: string,
  operationId: string,
): OperationSnapshot {
  const row = requireOperation(deps, exclaveId, operationId);
  return rowToSnapshot(row);
}

/**
 * `operations.wait`: a bounded long-poll slice. An active operation waits on
 * the hub up to `maxWaitMs` (the ops layer derives it from the Hub deadline
 * with a safety margin, so the structured snapshot always beats the
 * `op_timeout`); a terminal operation answers its snapshot immediately. The
 * wait NEVER errors on timeout — the caller re-reads and returns the current
 * structured state, so a wait after `consumed` returns the consumed snapshot
 * with no artifact.
 */
export async function handleOperationsWait(
  deps: OperationsServiceDeps,
  exclaveId: string,
  params: OperationsWaitParams,
  maxWaitMs: number,
  signal?: AbortSignal,
): Promise<OperationSnapshot> {
  let row = requireOperation(deps, exclaveId, params.operationId);
  if (!isActiveStatus(row.status)) return rowToSnapshot(row);

  const waitMs = Math.max(
    1,
    Math.min(
      params.waitMs ?? OPERATION_LIMITS.defaultWaitMs,
      OPERATION_LIMITS.maxWaitMs,
      maxWaitMs,
    ),
  );
  await deps.hub.wait(params.operationId, waitMs, signal);

  // Re-read after the wake (notify, timeout or abort): the snapshot is always
  // the current committed state, never a payload the hub carried.
  row = requireOperation(deps, exclaveId, params.operationId);
  return rowToSnapshot(row);
}

/**
 * `operations.claim`: the one-shot atomic consume plus the registered
 * materializer, under the two-phase contract (final review C6):
 *
 * 1. Pre-consume `beforeConsume` TOCTOU checks; an `operation_failed` throw
 *    transitions `ready → failed` atomically and answers `operation_failed`.
 * 2. The atomic consume (`WHERE status = 'ready' AND expires_at > now`,
 *    scoped to the calling exclave); `changes === 1` is the single winner —
 *    a concurrent claim loses and maps to the deterministic terminal error.
 * 3. Post-consume `materialize`; a failure NEVER reverts `consumed` — the
 *    error is stamped onto the row and answered as `operation_failed`.
 *
 * No materializer registered for the kind (PR 1 production): fail closed with
 * `operation_unsupported` and NO state change — the operation is not burned.
 * Claim is NOT retryable (the deadline matrix); a repeat claim answers
 * `operation_already_consumed`.
 */
export async function handleOperationsClaim(
  deps: OperationsServiceDeps,
  exclaveId: string,
  operationId: string,
  signal?: AbortSignal,
): Promise<Record<string, unknown>> {
  const row = requireOperation(deps, exclaveId, operationId);

  if (row.status === "pending" || row.status === "waiting_human") throw notReadyError(row);
  if (isTerminalStatus(row.status)) throw claimTerminalError(row);

  // status === "ready" here (the CHECK constraint admits no other active status).
  const materializer = deps.materializers?.resolve(row.kind);
  if (materializer === undefined) {
    throw new OperationsError(
      "operation_unsupported",
      "No materializer is registered for this operation kind.",
      { operationId: row.id, kind: row.kind, reason: "no_materializer" },
    );
  }

  const ctx: OperationMaterializerContext = {
    operation: row,
    exclaveId,
    ...(signal !== undefined ? { signal } : {}),
  };

  // Phase 1: pre-consume TOCTOU checks.
  if (materializer.beforeConsume !== undefined) {
    try {
      await materializer.beforeConsume(ctx);
    } catch (error) {
      if (error instanceof OperationsError && error.code === "operation_failed") {
        const nowIso = new Date(nowMs(deps)).toISOString();
        const failed = markOperationFailed(
          deps.db,
          row.id,
          OPERATION_STAMPED_ERROR_CODES.failed,
          error.message,
          nowIso,
        );
        deps.hub.notify(row.id);
        if (failed === 1) {
          const failedRow = getOperationForExclave(deps.db, exclaveId, row.id);
          if (failedRow !== undefined) emitOperationUpdated(deps, failedRow);
        }
      }
      throw error;
    }
  }

  // Phase 2: the atomic one-shot consume.
  const nowIso = new Date(nowMs(deps)).toISOString();
  const claimed = claimOperationAtomic(deps.db, exclaveId, row.id, nowIso);
  if (claimed !== 1) {
    // Lost the race (or the row expired between the read and the write):
    // re-read and answer the deterministic error the current state dictates.
    const current = requireOperation(deps, exclaveId, operationId);
    if (current.status === "pending" || current.status === "waiting_human") {
      throw notReadyError(current);
    }
    if (isTerminalStatus(current.status)) throw claimTerminalError(current);
    throw new OperationsError("server_error", "Claim raced without a state change.", {
      reason: "claim_race",
      operationId,
    });
  }
  deps.hub.notify(row.id);

  // Phase 3: post-consume materialization. The row is re-read so the
  // materializer sees the consumed state; a failure never reverts it.
  const consumed = getOperationForExclave(deps.db, exclaveId, row.id) ?? row;
  try {
    const result = await materializer.materialize({ ...ctx, operation: consumed });
    // The materializer may have written projection data (e.g. the sudo
    // jti/grant expiry); re-read so the admin event projects the final state.
    const finalized = getOperationForExclave(deps.db, exclaveId, row.id) ?? consumed;
    emitOperationUpdated(deps, finalized);
    return { operationId: row.id, kind: row.kind, ...result };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    // A fresh timestamp: the failure happened after the (possibly slow)
    // materialize call, not at the pre-materialize clock read.
    stampOperationError(
      deps.db,
      row.id,
      OPERATION_STAMPED_ERROR_CODES.materializationFailed,
      message,
      new Date(nowMs(deps)).toISOString(),
    );
    const stamped = getOperationForExclave(deps.db, exclaveId, row.id) ?? consumed;
    emitOperationUpdated(deps, stamped);
    throw new OperationsError("operation_failed", message, {
      operationId: row.id,
      kind: row.kind,
      reason: "materialization_failed",
    });
  }
}

/**
 * `operations.cancel`: cancels the caller's OWN active operation
 * (`cancelled`); a terminal row answers the deterministic terminal metadata
 * (`operation_already_consumed` for `consumed`, `operation_already_terminal`
 * otherwise — the same mapping the idempotent replay uses, so a client never
 * sees two vocabularies for one state). Unknown or foreign id → `not_found`.
 */
export function handleOperationsCancel(
  deps: OperationsServiceDeps,
  exclaveId: string,
  operationId: string,
): OperationSnapshot {
  const row = requireOperation(deps, exclaveId, operationId);
  if (isTerminalStatus(row.status)) throw terminalReplayError(row);

  const nowIso = new Date(nowMs(deps)).toISOString();
  const cancelled = cancelOperationAtomic(deps.db, exclaveId, row.id, nowIso);
  if (cancelled !== 1) {
    const current = requireOperation(deps, exclaveId, operationId);
    if (isTerminalStatus(current.status)) throw terminalReplayError(current);
    throw new OperationsError("server_error", "Cancel raced without a state change.", {
      reason: "cancel_race",
      operationId,
    });
  }
  deps.hub.notify(row.id);
  const updated = getOperationForExclave(deps.db, exclaveId, row.id) ?? row;
  emitOperationUpdated(deps, updated);
  return rowToSnapshot(updated);
}

// --- the human decision (0.10.0 PR 2 admin approvals) ------------------------------------------------

/**
 * `decideOperation`: the atomic human decision of an approval-gated
 * operation (final review C5). `approve` moves `waiting_human → ready` and
 * resets `expires_at` to now + claimTtlMs IN THE SAME guarded statement
 * (`WHERE status = 'waiting_human' AND expires_at > now`), so approving near
 * the end of the wait window still leaves the client a full claim TTL and a
 * race with the expiry sweeper can never resurrect an expired row. `deny`
 * moves `waiting_human → denied` under the same guard. `changes === 1` is
 * the single winner; anything else answers `operation_conflict` with the
 * current status (the admin REST maps it to 409). Unknown id → `not_found`.
 *
 * The admin surface is unscoped by exclave (the admin role sees the whole
 * fleet); the exclave wire never reaches this function.
 */
export function decideOperation(
  deps: OperationsServiceDeps,
  input: DecideOperationInput,
): OperationRow {
  const existing = getOperationById(deps.db, input.operationId);
  if (existing === undefined) {
    throw new OperationsError("not_found", "Operation not found.", {
      reason: "operation",
      operationId: input.operationId,
    });
  }
  // Lazy expiry first: a row past its expires_at answers the conflict with
  // its honest terminal status (expired), not a stale waiting_human. This is
  // a non-transactional path, so the transition wakes waiters and broadcasts
  // operation.updated immediately (S1).
  const expired = lazyExpire(deps, existing);
  if (expired.transitioned) afterLazyExpiry(deps, expired.row);
  const current = expired.row;

  const now = nowMs(deps);
  const nowIso = new Date(now).toISOString();
  const note = input.note ?? null;
  const changed =
    input.decision === "approve"
      ? approveOperationAtomic(
          deps.db,
          input.operationId,
          {
            actor: input.actor,
            note,
            decidedAt: nowIso,
            expiresAt: new Date(now + OPERATION_LIMITS.claimTtlMs).toISOString(),
          },
          nowIso,
        )
      : denyOperationAtomic(
          deps.db,
          input.operationId,
          { actor: input.actor, note, decidedAt: nowIso },
          nowIso,
        );

  if (changed !== 1) {
    // Lost the race (already decided, cancelled, expired or swept): answer
    // the conflict with the current committed status.
    const latest = getOperationById(deps.db, input.operationId) ?? current;
    throw new OperationsError(
      "operation_conflict",
      `Operation is no longer waiting for a decision (${latest.status}).`,
      { operationId: latest.id, status: latest.status },
    );
  }

  deps.hub.notify(input.operationId);
  const updated = getOperationById(deps.db, input.operationId) ?? current;
  emitOperationUpdated(deps, updated);
  return updated;
}

// --- adapter-facing lifecycle helpers (HITP Phase 1 PR 3) -------------------------------------------

/**
 * `extendOperationExpiry`: moves a `waiting_human` row's `expires_at` to a
 * new deadline (epoch ms) through the atomic, NON-REVIVING repository guard
 * (`status = 'waiting_human' AND expires_at > now`). A terminal row or a row
 * that already expired is never extended — the claim that requested the
 * extension re-reads the honest current status instead. On success the
 * waiters are NOT woken (the operation is still `waiting_human`; a wake
 * would cause a pointless immediate re-poll) and one `operation.updated`
 * event is broadcast for admin observers. Returns true when the row was
 * extended.
 */
export function extendOperationExpiry(
  deps: OperationsServiceDeps,
  operationId: string,
  newExpiresAtMs: number,
): boolean {
  const existing = getOperationById(deps.db, operationId);
  if (existing === undefined) return false;
  // Lazy expiry first: a row past its expires_at answers false with its
  // honest terminal status instead of being resurrected by the extension.
  const expired = lazyExpire(deps, existing);
  if (expired.transitioned) afterLazyExpiry(deps, expired.row);
  if (expired.row.status !== "waiting_human") return false;
  const nowIso = new Date(nowMs(deps)).toISOString();
  const changed = extendOperationExpiryAtomic(
    deps.db,
    operationId,
    new Date(newExpiresAtMs).toISOString(),
    nowIso,
  );
  if (changed !== 1) return false;
  const updated = getOperationById(deps.db, operationId);
  if (updated !== undefined) emitOperationUpdated(deps, updated);
  return true;
}

/**
 * `expireOperationNow`: force-expires ONE active row NOW (an adapter-driven
 * deadline fired, e.g. a takeover idle timeout that lands before the row's
 * own `expires_at`), stamped with the stable expired error code and guarded
 * by the active statuses so a concurrent claim/decide wins instead of being
 * overwritten. The row's decision metadata and expiry are preserved; waiters
 * wake and one `operation.updated` event is broadcast immediately (before
 * the 15 s sweeper would reap the row). A terminal or unknown row is left
 * untouched. Returns true when this call performed the transition.
 */
export function expireOperationNow(deps: OperationsServiceDeps, operationId: string): boolean {
  const existing = getOperationById(deps.db, operationId);
  if (existing === undefined || !isActiveStatus(existing.status)) return false;
  const nowIso = new Date(nowMs(deps)).toISOString();
  // transitionOperationStatus writes every set column, so the row's current
  // decision/expiry values are passed through — only the status and the
  // error stamp change.
  const changed = transitionOperationStatus(
    deps.db,
    operationId,
    ACTIVE_OPERATION_STATUSES,
    "expired",
    {
      decisionActor: existing.decision_actor,
      decisionNote: existing.decision_note,
      decidedAt: existing.decided_at,
      expiresAt: existing.expires_at,
      errorCode: OPERATION_EXPIRED_ERROR_CODE,
      errorMessage: "Operation expired before it completed.",
    },
    nowIso,
  );
  if (changed !== 1) return false;
  deps.hub.notify(operationId);
  const updated = getOperationById(deps.db, operationId);
  if (updated !== undefined) emitOperationUpdated(deps, updated);
  return true;
}

/**
 * `failOperation`: transitions one ACTIVE row to `failed` with a stamped
 * error code/message (an adapter-driven failure, e.g. the navigator becoming
 * unavailable mid-takeover), guarded by the expected active statuses so a
 * concurrent claim/decide wins instead of being overwritten. Waiters wake
 * and one `operation.updated` event is broadcast. Returns true when this
 * call performed the transition.
 */
export function failOperation(
  deps: OperationsServiceDeps,
  operationId: string,
  errorCode: string,
  errorMessage: string,
): boolean {
  const existing = getOperationById(deps.db, operationId);
  if (existing === undefined) return false;
  const nowIso = new Date(nowMs(deps)).toISOString();
  // transitionOperationStatus writes every set column, so the row's current
  // decision/expiry values are passed through — only the status and the
  // error stamp change.
  const changed = transitionOperationStatus(
    deps.db,
    operationId,
    ACTIVE_OPERATION_STATUSES,
    "failed",
    {
      decisionActor: existing.decision_actor,
      decisionNote: existing.decision_note,
      decidedAt: existing.decided_at,
      expiresAt: existing.expires_at,
      errorCode,
      errorMessage,
    },
    nowIso,
  );
  if (changed !== 1) return false;
  deps.hub.notify(operationId);
  const updated = getOperationById(deps.db, operationId);
  if (updated !== undefined) emitOperationUpdated(deps, updated);
  return true;
}

// --- cascades (revocation, expiry sweep, retention) ------------------------------------------

/**
 * The exclave-revocation cascade: every active operation of the exclave
 * becomes `revoked` inside one transaction; AFTER the commit the waiter hub
 * is notified so connected `operations.wait` calls wake immediately instead
 * of hanging out their slice. Returns the affected operation ids.
 */
export function revokeExclaveOperations(deps: OperationsServiceDeps, exclaveId: string): string[] {
  const nowIso = new Date(nowMs(deps)).toISOString();
  let ids: string[] = [];
  deps.db.transaction(() => {
    ids = revokeActiveOperationsForExclave(deps.db, exclaveId, nowIso);
  })();
  // Post-commit wake: the rows are durable now, so a woken waiter re-reads
  // the revoked state, never a half-applied cascade.
  deps.hub.notifyAll(ids);
  for (const id of ids) {
    const row = getOperationById(deps.db, id);
    if (row !== undefined) emitOperationUpdated(deps, row);
  }
  return ids;
}

/**
 * The 15 s expiry sweeper's pass: every active row past its `expires_at`
 * becomes `expired`, then their waiters wake. Returns the number transitioned.
 */
export function expireDueOperations(deps: OperationsServiceDeps): number {
  const nowIso = new Date(nowMs(deps)).toISOString();
  let ids: string[] = [];
  deps.db.transaction(() => {
    ids = expireDueOperationsRepo(deps.db, nowIso);
  })();
  deps.hub.notifyAll(ids);
  for (const id of ids) {
    const row = getOperationById(deps.db, id);
    if (row !== undefined) emitOperationUpdated(deps, row);
  }
  return ids.length;
}

/**
 * The retention prune — TERMINAL ROWS ONLY, past the 30-day cutoff. Active
 * rows are never pruned: they must reach their own `expires_at` through lazy
 * expiry or the sweeper, and pruning one would free its idempotency key
 * early. Returns the number of rows deleted.
 */
export function pruneOperations(deps: OperationsServiceDeps): number {
  return pruneTerminalOperations(deps.db, retentionCutoffIso(nowMs(deps)));
}
