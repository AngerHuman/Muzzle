import type { Database } from "bun:sqlite";
import { countClients } from "../clients";
import { countSecrets } from "../secrets";
import { countSessions } from "../sessions";
import type { Stats } from "./types";

/** Read model assembled from the public APIs of three feature slices. */
export function getStats(db: Database, connectedClients: number): Stats {
  const clients = countClients(db);
  const secrets = countSecrets(db);

  return {
    clients: {
      total: clients.total,
      active: clients.active,
      revoked: clients.revoked,
      connected: connectedClients,
    },
    secrets: { total: secrets },
    sessions: {
      active: countSessions(db, true),
      total: countSessions(db, false),
    },
  };
}
