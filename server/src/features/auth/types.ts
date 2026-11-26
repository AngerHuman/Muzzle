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
 * only the caller decides how to carry it (a CLI or mobile client sends it
 * back as `Authorization: Bearer`).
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
 * What the CLI gets from `POST /api/auth/pair` (and what the server banner
 * prints on startup). The code is six digits, typed by hand into the login
 * page (`POST /api/auth/pair/redeem` exchanges it for a session cookie), or
 * redeemed by non-browser clients via `POST /api/auth/pair/consume`.
 */
export interface PairingResponse {
  code: string;
  expires_in: number;
}
