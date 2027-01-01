export {
  formatPairingCode,
  PAIRING_CODE_DIGITS,
  PAIRING_TTL_MS,
  PairingCodes,
} from "./pairing";
export { registerAuthRoutes } from "./routes";
export type { AdminCredential } from "./service";
export {
  Auth,
  requireAdmin,
  SESSION_COOKIE,
  withAdmin,
} from "./service";
export type { AdminIdentity, LoginResponse, SessionResponse, SessionUser } from "./types";
