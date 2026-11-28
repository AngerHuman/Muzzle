import type { Database } from "bun:sqlite";
import { json } from "../../core/http/response";
import type { Router } from "../../core/http/router";
import { type Auth, requireAdmin } from "../auth";
import { listOpLogsFromQuery } from "./service";

export interface LogRouteDeps {
  db: Database;
  auth: Auth;
}

export function registerLogRoutes(router: Router, deps: LogRouteDeps): void {
  router.add("/api/logs", {
    GET: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      return json(listOpLogsFromQuery(deps.db, ctx.url));
    },
  });
}
