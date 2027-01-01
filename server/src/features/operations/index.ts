/**
 * The operations feature's composition-root API: exactly what `app.ts` wires
 * and what the feature tests verify. Everything else is internal to the
 * feature — a consumer that needs more imports the concrete module
 * (`./service`, `./repository`, …), never a widened barrel.
 */

export { createOperationsOpsHandler } from "./ops";
export {
  approveOperationAtomic,
  computeOperationRequestHash,
  countActiveOperationsForExclave,
  countActiveOperationsGlobal,
  denyOperationAtomic,
  expireDueOperations as expireDueOperationsRepo,
  extendOperationExpiryAtomic,
  findOperationByIdempotency,
  getOperationById,
  getOperationForExclave,
  pruneTerminalOperations,
  transitionOperationStatus,
} from "./repository";
export {
  createOperation,
  decideOperation,
  emitOperationCreated,
  emitOperationUpdated,
  expireDueOperations,
  expireOperationNow,
  extendOperationExpiry,
  failOperation,
  handleOperationsCancel,
  handleOperationsClaim,
  handleOperationsGet,
  handleOperationsWait,
  pruneOperations,
  revokeExclaveOperations,
  rowToSnapshot,
} from "./service";
export {
  type CreateOperationInput,
  type CreateOperationOutcome,
  type DecideOperationInput,
  type NewOperationRow,
  type OperationDecision,
  type OperationMaterializer,
  type OperationMaterializerContext,
  OperationMaterializerRegistry,
  type OperationRow,
  OperationsError,
  type OperationsServiceDeps,
} from "./types";
export {
  validateOperationIdempotencyKey,
  validateOperationKind,
  validateOperationSummary,
  validateOperationsCancelParams,
  validateOperationsClaimParams,
  validateOperationsGetParams,
  validateOperationsWaitParams,
} from "./validation";
export { WaiterHub, type WaiterWakeReason } from "./waiter";
