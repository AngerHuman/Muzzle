import type { Database } from "bun:sqlite";
import type { Stats } from "../types";

export function getStats(db: Database, connectedClients: number): Stats {
  const clients = db
    .query(
      `SELECT COUNT(*) AS total,
              COALESCE(SUM(CASE WHEN revoked_at IS NULL THEN 1 ELSE 0 END), 0) AS active,
              COALESCE(SUM(CASE WHEN revoked_at IS NOT NULL THEN 1 ELSE 0 END), 0) AS revoked
       FROM clients`,
    )
    .get() as { total: number; active: number; revoked: number };

  const secrets = db.query("SELECT COUNT(*) AS total FROM secrets").get() as { total: number };

  const sessions = db
    .query(
      `SELECT COUNT(*) AS total,
              COALESCE(SUM(CASE WHEN disconnected_at IS NULL THEN 1 ELSE 0 END), 0) AS active
       FROM sessions`,
    )
    .get() as { total: number; active: number };

  return {
    clients: {
      total: clients.total,
      active: clients.active,
      revoked: clients.revoked,
      connected: connectedClients,
    },
    secrets: { total: secrets.total },
    sessions: { active: sessions.active, total: sessions.total },
  };
}
