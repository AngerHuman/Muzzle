import type { ExclaveSession } from "@muzzle/protocol";

/** The wire session record; the console calls the same shape `ExclaveSession`. */
export type SessionRecord = ExclaveSession;

export interface SessionRow {
  id: string;
  exclave_id: string;
  connected_at: string;
  disconnected_at: string | null;
  last_heartbeat_at: string;
  remote_addr: string | null;
  user_agent: string | null;
  close_reason: string | null;
  exclave_name: string;
}

export interface NewSession {
  /**
   * Reused when the transport already minted the id (the v2 WELCOME carries
   * it, so the client and the domain agree on one session id); a fresh UUID
   * is generated when it is absent.
   */
  id?: string;
  exclaveId: string;
  remoteAddr: string | null;
  userAgent: string | null;
}

export interface SessionFilter {
  exclaveId?: string;
  active?: boolean;
  limit?: number;
}
