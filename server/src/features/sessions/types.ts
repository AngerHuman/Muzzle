export interface SessionRecord {
  id: string;
  exclaveId: string;
  exclaveName: string;
  connectedAt: string;
  disconnectedAt: string | null;
  lastHeartbeatAt: string;
  remoteAddr: string | null;
  userAgent: string | null;
  closeReason: string | null;
  durationSeconds: number | null;
}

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
  exclaveId: string;
  remoteAddr: string | null;
  userAgent: string | null;
}

export interface SessionFilter {
  exclaveId?: string;
  active?: boolean;
  limit?: number;
}
