/**
 * The operations feature's composition-root API: exactly what `app.ts` wires
 * and what the feature tests verify. Everything else is internal to the
 * feature — a consumer that needs more imports the concrete module
 * (`./service`, `./repository`, …), never a widened barrel.
 */

export { createOperationsOpsHandler } from "./ops";
export {
  computeOperationRequestHash,
  countActiveOperationsForExclave,
  countActiveOperationsGlobal,
  expireDueOperations as expireDueOperationsRepo,
  findOperationByIdempotency,
  getOperationById,
  getOperationForExclave,
  pruneTerminalOperations,
  transitionOperationStatus,
} from "./repository";
export {
  createOperation,
  expireDueOperations,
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
  type NewOperationRow,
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
