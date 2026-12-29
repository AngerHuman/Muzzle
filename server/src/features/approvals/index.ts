/**
 * The approvals feature's composition-root API: exactly what `app.ts` wires
 * and what the feature tests verify. Everything else is internal to the
 * feature — a consumer that needs more imports the concrete module
 * (`./service`, `./repository`, …), never a widened barrel.
 *
 * Cross-feature consumers (the sudo/secrets adapters, the hub) import only
 * through this barrel — the architecture test forbids deep feature imports.
 */

export {
  type CapabilityKind,
  type CapabilityPolicyContext,
  type CapabilityPolicyEvaluator,
  type PolicyDecision,
  StaticCapabilityPolicyEvaluator,
} from "./policy";
export { projectApprovalRow, projectOperationForAdmin } from "./projection";
export {
  type ApprovalsRouteDeps,
  registerApprovalsRoutes,
} from "./routes";
export {
  type ApprovalsServiceDeps,
  type DecideApprovalInput,
  decideApproval,
  getApprovalSnapshot,
  listApprovals,
  listPendingApprovals,
} from "./service";
export {
  type ApprovalsCursor,
  type ApprovalsQuery,
  DECISION_NOTE_MAX_CHARS,
  DEFAULT_APPROVALS_LIMIT,
  type DecideBody,
  encodeApprovalsCursor,
  MAX_APPROVALS_LIMIT,
  parseApprovalsQuery,
  parseBeforeCursor,
  parseDecideBody,
} from "./validation";
