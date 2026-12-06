import type { LoginResponse, SessionResponse, SessionUser } from "@muzzle/protocol";

export type { LoginResponse, SessionResponse, SessionUser };

export interface AdminIdentity {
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
