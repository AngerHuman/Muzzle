export interface SessionUser {
  name: string;
  role: string;
}

export interface AdminIdentity {
  user: SessionUser;
  expiresAt: string;
}

/**
 * What `POST /api/auth/login` returns. The token is the server session bearer;
 * only the caller decides how to carry it (the web BFF puts it in its own
 * cookie, a CLI sends it back as `Authorization: Bearer`).
 */
export interface LoginResponse {
  token: string;
  user: SessionUser;
  expiresAt: string;
}

export interface SessionResponse {
  authenticated: true;
  user: SessionUser;
  expiresAt: string;
}

/**
 * What the CLI gets from `POST /api/auth/pair`. The code is embedded in a
 * link the operator opens in a browser; the browser exchanges it for a session
 * through the web BFF, not through this endpoint directly.
 */
export interface PairingResponse {
  code: string;
  expires_in: number;
}
