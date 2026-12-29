import { SQLiteError } from "bun:sqlite";
import { isRecord } from "@muzzle/protocol/guards";
import {
  ACTIVE_OPERATION_STATUSES,
  computeOperationRequestHash,
  OPERATION_LIMITS,
  type OperationSnapshot,
  type OperationsWaitParams,
  TERMINAL_OPERATION_STATUSES,
} from "@muzzle/protocol/operations";
import {
  cancelOperationAtomic,
  claimOperationAtomic,
  countActiveOperationsForExclave,
  countActiveOperationsGlobal,
  expireDueOperations as expireDueOperationsRepo,
  expireOperationIfDue,
  findOperationByIdempotency,
  getOperationForExclave,
  insertOperation,
  markOperationFailed,
  pruneTerminalOperations,
  retentionCutoffIso,
  revokeActiveOperationsForExclave,
  stampOperationError,
} from "./repository";
import {
  type CreateOperationInput,
  type CreateOperationOutcome,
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

/**
 * Lazy expiry on a read path: an active row past its `expires_at` becomes
 * `expired` exactly once (the guarded UPDATE makes a concurrent sweeper a
 * no-op), and the caller re-reads. Returns the (possibly transitioned) row.
 */
function lazyExpire(deps: OperationsServiceDeps, row: OperationRow): OperationRow {
  if (!isActiveStatus(row.status)) return row;
  if (row.expires_at === null) return row;
  const nowIso = new Date(nowMs(deps)).toISOString();
  if (row.expires_at > nowIso) return row;
  expireOperationIfDue(deps.db, row.id, nowIso);
  return getOperationForExclave(deps.db, row.exclave_id, row.id) ?? row;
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
  return lazyExpire(deps, row);
}

/**
 * The deterministic terminal answer of an idempotent replay or a cancel:
 * `consumed` → `operation_already_consumed` (the one-shot guard, never a
 * re-mint or re-reveal), any other terminal status →
 * `operation_already_terminal` with the decision metadata.
 */
function terminalReplayError(row: OperationRow): OperationsError {
  if (row.status === "consumed") {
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
 */
function claimTerminalError(row: OperationRow): OperationsError {
  if (row.status === "consumed") return terminalReplayError(row);
  return new OperationsError("operation_terminal", `Operation is terminal (${row.status}).`, {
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

  return deps.db.transaction((): CreateOperationOutcome => {
    if (idempotencyKey !== null) {
      const existing = findOperationByIdempotency(deps.db, input.exclaveId, idempotencyKey);
      if (existing !== undefined) {
        const current = lazyExpire(deps, existing);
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
          createdAt: nowIso,
          updatedAt: nowIso,
          expiresAt,
          decisionActor: input.decisionActor ?? null,
          decisionNote: input.decisionNote ?? null,
          decidedAt: input.decisionActor != null ? nowIso : null,
        });
        const row = getOperationForExclave(deps.db, input.exclaveId, id);
        if (row === undefined) {
          throw new OperationsError("server_error", "Inserted operation could not be re-read.", {
            reason: "insert_reread",
          });
        }
        return { operation: row, created: true };
      } catch (error) {
        if (isUniqueViolation(error) && idempotencyKey !== null) {
          // Defense in depth: a concurrent replay won between the pre-check
          // and this insert (impossible on one serialized connection, but the
          // index is the real guard). Answer per the same matrix.
          const existing = findOperationByIdempotency(deps.db, input.exclaveId, idempotencyKey);
          if (existing !== undefined) {
            const current = lazyExpire(deps, existing);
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
        markOperationFailed(deps.db, row.id, "operation_failed", error.message, nowIso);
        deps.hub.notify(row.id);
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
    return { operationId: row.id, kind: row.kind, ...result };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    // A fresh timestamp: the failure happened after the (possibly slow)
    // materialize call, not at the pre-materialize clock read.
    stampOperationError(
      deps.db,
      row.id,
      "materialization_failed",
      message,
      new Date(nowMs(deps)).toISOString(),
    );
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
  return rowToSnapshot(updated);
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
