import type { Database } from "bun:sqlite";
import { json } from "../../core/http/response";
import type { Router } from "../../core/http/router";
import { type Auth, withAdmin } from "../auth";
import { getStats } from "./service";

export interface StatsRouteDeps {
  db: Database;
  auth: Auth;
  connectedExclaves(): number;
}

export function registerStatsRoutes(router: Router, deps: StatsRouteDeps): void {
  router.add("/api/stats", {
    GET: withAdmin(deps.auth, (_req, _ctx) => json(getStats(deps.db, deps.connectedExclaves()))),
  });
}
