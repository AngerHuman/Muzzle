export interface Stats {
  enclaves: { total: number; active: number; revoked: number; connected: number };
  secrets: { total: number };
  sessions: { active: number; total: number };
}
