export { PAIRING_TTL_MS, PAIRING_TTL_SECONDS, PairingCodes } from "./pairing";
export { handlePairingLink, type PairingLinkDeps } from "./pairing-link";
export { registerAuthRoutes } from "./routes";
export type { AdminCredential } from "./service";
export {
  Auth,
  credentialFromRequest,
  requireAdmin,
  SESSION_COOKIE,
  SESSION_TTL_MS,
  SESSION_TTL_SECONDS,
} from "./service";
export type {
  AdminIdentity,
  LoginResponse,
  PairingResponse,
  SessionResponse,
  SessionUser,
} from "./types";
