import type { Database } from "bun:sqlite";
import { json } from "../../core/http/response";
import type { Router } from "../../core/http/router";
import { type Auth, withAdmin } from "../auth";
import { listOpLogsFromQuery } from "./service";

export interface LogRouteDeps {
  db: Database;
  auth: Auth;
}

export function registerLogRoutes(router: Router, deps: LogRouteDeps): void {
  router.add("/api/logs", {
    GET: withAdmin(deps.auth, (_req, ctx) => json(listOpLogsFromQuery(deps.db, ctx.url))),
  });
}
