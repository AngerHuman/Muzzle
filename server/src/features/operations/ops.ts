import { OP_DEADLINE_OPERATIONS_WAIT } from "@muzzle/protocol/op-deadlines";
import {
  OPERATIONS_CAPABILITY,
  OPERATIONS_METHODS,
  type OperationsMethod,
} from "@muzzle/protocol/operations";
import { OperationIdRefBaseDto } from "@muzzle/protocol/operations-dto";
import type {
  ExclaveOpsDescriptor,
  ExclaveOpsHandler,
  OpAuditContext,
  OpAuditRow,
  OpOutcome,
  OpsPeer,
} from "../../core/ops";
import {
  buildOpsLimits,
  COMPOSE_ERROR_MESSAGES,
  dispatchOpFrame,
  sendOpsError,
  sendOpsOk,
} from "../../core/ops";
import { getOperationForExclave } from "./repository";
import {
  handleOperationsCancel,
  handleOperationsClaim,
  handleOperationsGet,
  handleOperationsWait,
} from "./service";
import { OperationsError, type OperationsServiceDeps } from "./types";
import {
  validateOperationsCancelParams,
  validateOperationsClaimParams,
  validateOperationsGetParams,
  validateOperationsWaitParams,
} from "./validation";

/**
 * The operations ops handler: routes `operations.get` / `operations.wait` /
 * `operations.claim` / `operations.cancel` frames to the domain service and
 * answers with `OpResult` / `ErrorMessage` frames, in the `features/sudo/ops.ts`
 * pattern (shared dispatch shell, shared outcome primitives, domain error
 * mapping).
 *
 * Two deliberate non-responsibilities, both owned elsewhere:
 * - **No rate gate.** `composeExclaveOps` applies the one shared sliding
 *   window across every composed handler.
 * - **No `retryable` flag.** The hub's error matrix stamps it; the frame here
 *   carries code + message + details.
 *
 * The descriptor advertises the four method names PLUS the `operations.v1`
 * capability token: `composeExclaveOps` unions capabilities into
 * `welcome.capabilities`, which is what a client checks before calling the
 * operations plane. The token is not a method — a frame naming it is refused
 * `unknown_op` by this handler's own dispatch table (fail-closed).
 */

/**
 * The safety margin between the internal wait bound and the Hub-enforced op
 * deadline: `operations.wait` must answer its structured snapshot BEFORE the
 * hub's `op_timeout` fires, so the client always receives a structured
 * waiting state rather than a transport-level timeout error.
 */
const WAIT_DEADLINE_MARGIN_MS = 250;

/** The error texts this handler itself raises (shared codes from core/ops). */
const OPERATIONS_ERROR_MESSAGES = {
  ...COMPOSE_ERROR_MESSAGES,
} as const;

/**
 * The audit policy of the operations plane: `ops_log` stores ONLY the
 * operationId/kind/status/decisionActor metadata of the touched operation —
 * never the raw request params, never results, never payloads, secrets or
 * grants. The lookup is scoped to the calling exclave (anti-IDOR): a foreign
 * or unknown id logs the bare operationId and nothing else.
 */
class OperationsAuditPolicy {
  constructor(private readonly deps: OperationsServiceDeps) {}

  onOp(ctx: OpAuditContext): OpAuditRow[] {
    // The lenient audit-side read of the operation id, straight from the
    // shared base (DRY-14): default (non-strict) options strip unknown keys,
    // so the same DTO reads get/wait/claim/cancel params; a malformed id
    // simply logs no metadata.
    const parsed = OperationIdRefBaseDto.validate(ctx.params);
    const operationId = parsed.ok ? parsed.value.operationId : undefined;
    let meta: Record<string, unknown> = {};
    if (operationId !== undefined) {
      meta = { operationId };
      const row = getOperationForExclave(this.deps.db, ctx.exclaveId, operationId);
      if (row !== undefined) {
        meta = {
          operationId,
          kind: row.kind,
          status: row.status,
          ...(row.decision_actor !== null ? { decisionActor: row.decision_actor } : {}),
        };
      }
    }
    return [
      {
        opId: ctx.opId,
        params: meta,
        status: ctx.outcome.status,
        errorCode: ctx.outcome.errorCode,
        durationMs: Math.max(0, Math.round(performance.now() - ctx.startedAt)),
      },
    ];
  }
}

/**
 * Builds the `operations.*` ops handler from an `OperationsServiceDeps` bag.
 * Validation throws `OperationsError` (its `details` carry the machine
 * `reason`); the shared dispatch shell's error mapper turns it into the
 * domain frame, and any non-`OperationsError` defect becomes a fixed
 * `server_error` — the handler never rejects, matching the
 * `ExclaveOpsHandler` contract.
 */
export function createOperationsOpsHandler(deps: OperationsServiceDeps): ExclaveOpsHandler {
  const config = deps.config;
  const auditPolicy = new OperationsAuditPolicy(deps);

  type MethodHandler = (
    conn: OpsPeer,
    opId: number,
    params: Record<string, unknown>,
    payload: Record<string, unknown>,
  ) => Promise<OpOutcome>;

  /** The F05 hub-deadline abort signal the ports attach to the payload. */
  const signalOf = (payload: Record<string, unknown>): AbortSignal | undefined =>
    payload.signal instanceof AbortSignal ? payload.signal : undefined;

  const methods: Record<OperationsMethod, MethodHandler> = {
    "operations.get": async (conn, opId, params) => {
      const validated = validateOperationsGetParams(params);
      const result = handleOperationsGet(deps, conn.identity.exclaveId, validated.operationId);
      return sendOpsOk(conn, opId, result);
    },
    "operations.wait": async (conn, opId, params, payload) => {
      const validated = validateOperationsWaitParams(params);
      // The effective Hub deadline (tunnel-ports clamps the caller's deadline to
      // the matrix cap and stamps it on the payload); absent, non-finite or
      // non-positive → the matrix cap (defense in depth: a NaN/Infinity
      // deadline must never widen the wait).
      const deadlineMs =
        typeof payload.deadlineMs === "number" &&
        Number.isFinite(payload.deadlineMs) &&
        payload.deadlineMs > 0
          ? payload.deadlineMs
          : OP_DEADLINE_OPERATIONS_WAIT.hubMs;
      const maxWaitMs = Math.max(1, deadlineMs - WAIT_DEADLINE_MARGIN_MS);
      const result = await handleOperationsWait(
        deps,
        conn.identity.exclaveId,
        validated,
        maxWaitMs,
        signalOf(payload),
      );
      return sendOpsOk(conn, opId, result);
    },
    "operations.claim": async (conn, opId, params, payload) => {
      const validated = validateOperationsClaimParams(params);
      const result = await handleOperationsClaim(
        deps,
        conn.identity.exclaveId,
        validated.operationId,
        signalOf(payload),
      );
      return sendOpsOk(conn, opId, result);
    },
    "operations.cancel": async (conn, opId, params) => {
      const validated = validateOperationsCancelParams(params);
      const result = handleOperationsCancel(deps, conn.identity.exclaveId, validated.operationId);
      // HITP Phase 1 PR 3: cancelling a browser.takeover operation releases
      // the adapter's live takeover state (the row is already cancelled;
      // the hook only cleans up in-memory state). Hook failures are logged
      // and swallowed — the cancel itself already committed.
      if (result.kind === "browser.takeover" && deps.onOperationCancelled !== undefined) {
        try {
          deps.onOperationCancelled(result);
        } catch (error) {
          console.warn(
            `[operations] onOperationCancelled hook failed for ${result.operationId}: ${
              error instanceof Error ? error.message : String(error)
            }`,
          );
        }
      }
      return sendOpsOk(conn, opId, result);
    },
  };

  return {
    describe(): ExclaveOpsDescriptor {
      return {
        capabilities: [...OPERATIONS_METHODS, OPERATIONS_CAPABILITY],
        limits: buildOpsLimits(config),
        auditPolicies: Object.fromEntries(
          OPERATIONS_METHODS.map((method) => [method, auditPolicy]),
        ),
      };
    },
    async handle(conn, payload): Promise<OpOutcome> {
      return dispatchOpFrame(
        conn,
        payload,
        methods,
        (c, id, code) => sendOpsError(c, id, code, OPERATIONS_ERROR_MESSAGES[code]),
        (handler, admitted) => handler(conn, admitted.opId, admitted.params, payload),
        (error, c, id) =>
          error instanceof OperationsError
            ? sendOpsError(c, id, error.code, error.message, error.details)
            : undefined,
      );
    },
  };
}
