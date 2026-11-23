import type { Database } from "bun:sqlite";
import { countEnclaves } from "../enclaves";
import { countSecrets } from "../secrets";
import { countSessions } from "../sessions";
import type { Stats } from "./types";

/** Read model assembled from the public APIs of three feature slices. */
export function getStats(db: Database, connectedEnclaves: number): Stats {
  const enclaves = countEnclaves(db);
  const secrets = countSecrets(db);

  return {
    enclaves: {
      total: enclaves.total,
      active: enclaves.active,
      revoked: enclaves.revoked,
      connected: connectedEnclaves,
    },
    secrets: { total: secrets },
    sessions: {
      active: countSessions(db, true),
      total: countSessions(db, false),
    },
  };
}
