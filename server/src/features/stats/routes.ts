import type { Database } from "bun:sqlite";
import { json } from "../../core/http/response";
import type { Router } from "../../core/http/router";
import { type Auth, requireAdmin } from "../auth";
import { getStats } from "./service";

export interface StatsRouteDeps {
  db: Database;
  auth: Auth;
  connectedExclaves(): number;
}

export function registerStatsRoutes(router: Router, deps: StatsRouteDeps): void {
  router.add("/api/stats", {
    GET: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      return json(getStats(deps.db, deps.connectedExclaves()));
    },
  });
}
