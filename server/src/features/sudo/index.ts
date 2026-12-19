/**
 * The sudo feature's composition-root API: exactly what `app.ts` wires and
 * what `server/test/sudo.test.ts` verifies grants with. Everything else is
 * internal to the feature — a consumer that needs more imports the concrete
 * module (`./service`, `./repository`, …), never a widened barrel.
 */

export {
  EXECD_BUILD_TARGETS,
  EXECD_DOWNLOAD_PATH,
  EXECD_DOWNLOAD_TOKEN_TTL_MS,
  type ExecdArtifact,
  ExecdDistribution,
  type ExecdDownloadTokenResponse,
} from "./execd-dist";
export { createExpiryCoordinator } from "./expiry";
export { createSudoOpsHandler, SUDO_EPHEMERAL_OP_METHODS } from "./ops";
export { pruneSudoRequests, reconcileRevokedSudoGates } from "./repository";
export { registerSudoRoutes } from "./routes";
export {
  handleSudoExecdDownloadToken,
  isExclaveSudoEnabled,
  isExclaveSudoReady,
  onExclaveRevoked,
} from "./service";
export { ensureSudoSigningKeys, verifyGrantSignature } from "./signing";
export type { SudoServiceDeps } from "./types";
