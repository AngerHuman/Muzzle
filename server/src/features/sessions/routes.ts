import type { Database } from "bun:sqlite";
import { json } from "../../core/http/response";
import type { Router } from "../../core/http/router";
import { type Auth, requireAdmin } from "../auth";
import { listSessions } from "./service";

export interface SessionRouteDeps {
  db: Database;
  auth: Auth;
}

export function registerSessionRoutes(router: Router, deps: SessionRouteDeps): void {
  router.add("/api/sessions", {
    GET: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      return json(sessionsFromQuery(deps.db, ctx.url));
    },
  });
}

function sessionsFromQuery(db: Database, url: URL) {
  // `enclaveId` is the pre-rename spelling; keep it working for one release
  // instead of silently returning the unfiltered list.
  const exclaveId =
    url.searchParams.get("exclaveId") ?? url.searchParams.get("enclaveId") ?? undefined;
  const activeRaw = url.searchParams.get("active");
  const limitRaw = Number(url.searchParams.get("limit") ?? "100");
  const limit = Number.isInteger(limitRaw) ? limitRaw : 100;

  return listSessions(db, {
    exclaveId: exclaveId || undefined,
    active: activeRaw === "true" ? true : activeRaw === "false" ? false : undefined,
    limit,
  });
}
