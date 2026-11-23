export interface SessionRecord {
  id: string;
  clientId: string;
  clientName: string;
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
  client_id: string;
  connected_at: string;
  disconnected_at: string | null;
  last_heartbeat_at: string;
  remote_addr: string | null;
  user_agent: string | null;
  close_reason: string | null;
  client_name: string;
}

export interface NewSession {
  clientId: string;
  remoteAddr: string | null;
  userAgent: string | null;
}

export interface SessionFilter {
  clientId?: string;
  active?: boolean;
  limit?: number;
}
