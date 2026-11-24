export { registerAuthRoutes } from "./routes";
export type { AdminCredential } from "./service";
export {
  Auth,
  credentialFromRequest,
  requireAdmin,
  SESSION_TTL_MS,
  SESSION_TTL_SECONDS,
} from "./service";
export type { AdminIdentity, LoginResponse, SessionResponse, SessionUser } from "./types";
