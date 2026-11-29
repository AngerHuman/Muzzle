import type { Database } from "bun:sqlite";
import { readJsonObject } from "../../core/http/body";
import { json } from "../../core/http/response";
import { decodeParam, type Router } from "../../core/http/router";
import type { ProviderRegistry } from "../../core/providers/port";
import { type Auth, requireAdmin } from "../auth";
import { bindExternalItem, syncSourcePresence, unbindSecret } from "./service";

export interface ExternalEvents {
  broadcast(payload: unknown): void;
}

export interface ExternalRouteDeps {
  db: Database;
  auth: Auth;
  events: ExternalEvents;
  registry: ProviderRegistry;
}

export function registerExternalRoutes(router: Router, deps: ExternalRouteDeps): void {
  router.add("/api/sources/:id/bind", {
    POST: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      const sourceId = decodeParam(ctx.params.id);
      const body = await readJsonObject(req);
      const result = await bindExternalItem(deps.db, sourceId, body, deps.registry);
      deps.events.broadcast({ type: "secret.created", secret: result.secret });
      return json(result, 201);
    },
  });

  router.add("/api/sources/:id/sync", {
    POST: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      const sourceId = decodeParam(ctx.params.id);
      const report = await syncSourcePresence(deps.db, sourceId, deps.registry);
      deps.events.broadcast({ type: "source.synced", report });
      return json({ report });
    },
  });

  router.add("/api/bindings/:secretId", {
    DELETE: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      const secretId = decodeParam(ctx.params.secretId);
      const result = unbindSecret(deps.db, secretId);
      deps.events.broadcast({ type: "secret.deleted", id: secretId });
      return json(result);
    },
  });
}
