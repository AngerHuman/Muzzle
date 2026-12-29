/**
 * The sudo feature's composition-root API: exactly what `app.ts` wires and
 * what `server/test/sudo.test.ts` verifies grants with. Everything else is
 * internal to the feature — a consumer that needs more imports the concrete
 * module (`./service`, `./repository`, …), never a widened barrel.
 *
 * 0.10.0 PR 2 notes for the composition root:
 * - `createSudoExecMaterializer(sudoDeps)` registers the `sudo.exec` claim
 *   materializer with the operations `OperationMaterializerRegistry`.
 * - `reconcileRevokedSudoGates(db, now)` keeps its startup call (now an
 *   operations-based cascade: gate close + active `sudo.exec` revoke; there
 *   is no grant scrub anymore because grants are never stored).
 * - The legacy grant-expiry coordinator (`createExpiryCoordinator`) and
 *   `pruneSudoRequests` are GONE: grant expiry is enforced by the executor
 *   verifying the signed `exp`, and the operations retention prune
 *   (`pruneOperations`) reaps terminal operations rows (the `sudo_executions`
 *   projection cascades on delete).
 */

export {
  EXECD_BUILD_TARGETS,
  EXECD_DOWNLOAD_PATH,
  EXECD_DOWNLOAD_TOKEN_TTL_MS,
  type ExecdArtifact,
  ExecdDistribution,
} from "./execd-dist";
export { createSudoOpsHandler, SUDO_EPHEMERAL_OP_METHODS } from "./ops";
export { reconcileRevokedSudoGates } from "./repository";
export { registerSudoRoutes } from "./routes";
export {
  createSudoExecMaterializer,
  handleSudoExecdDownloadToken,
  isExclaveSudoEnabled,
  isExclaveSudoReady,
  onExclaveRevoked,
} from "./service";
export { ensureSudoSigningKeys, verifyGrantSignature } from "./signing";
export type { SudoServiceDeps } from "./types";
