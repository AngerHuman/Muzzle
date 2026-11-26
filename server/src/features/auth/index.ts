export {
  formatPairingCode,
  normalizePairingCode,
  PAIRING_CODE_DIGITS,
  PAIRING_TTL_MS,
  PAIRING_TTL_SECONDS,
  PairingCodes,
} from "./pairing";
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
