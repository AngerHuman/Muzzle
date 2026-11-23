export type { AuthRouteDeps } from "./routes";
export { registerAuthRoutes } from "./routes";
export {
  Auth,
  parseBasicCredentials,
  parseCookie,
  requireAdmin,
  SESSION_COOKIE,
  SESSION_TTL_MS,
  SESSION_TTL_SECONDS,
  sessionCookie,
} from "./service";
export type { AdminIdentity, LoginResponse, SessionResponse, SessionUser } from "./types";
