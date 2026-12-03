import type { Database } from "bun:sqlite";
import { countExclaves } from "../exclaves";
import { countSecrets } from "../secrets";
import { countSessionsSummary } from "../sessions";
import type { Stats } from "./types";

/** Read model assembled from the public APIs of three feature slices. */
export function getStats(db: Database, connectedExclaves: number): Stats {
  const exclaves = countExclaves(db);
  const secrets = countSecrets(db);
  const sessions = countSessionsSummary(db);

  return {
    exclaves: {
      total: exclaves.total,
      active: exclaves.active,
      revoked: exclaves.revoked,
      connected: connectedExclaves,
    },
    secrets: { total: secrets },
    sessions: {
      active: sessions.active,
      total: sessions.total,
    },
  };
}
