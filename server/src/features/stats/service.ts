import type { Database } from "bun:sqlite";
import { countExclaves } from "../exclaves";
import { countSecrets } from "../secrets";
import { countSessions } from "../sessions";
import type { Stats } from "./types";

/** Read model assembled from the public APIs of three feature slices. */
export function getStats(db: Database, connectedExclaves: number): Stats {
  const exclaves = countExclaves(db);
  const secrets = countSecrets(db);

  return {
    exclaves: {
      total: exclaves.total,
      active: exclaves.active,
      revoked: exclaves.revoked,
      connected: connectedExclaves,
    },
    secrets: { total: secrets },
    sessions: {
      active: countSessions(db, true),
      total: countSessions(db, false),
    },
  };
}
