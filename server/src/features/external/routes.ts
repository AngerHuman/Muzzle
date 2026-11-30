import type { Database } from "bun:sqlite";
import { HttpError } from "../../core/errors";
import { readJsonObject } from "../../core/http/body";
import { json } from "../../core/http/response";
import { decodeParam, type Router } from "../../core/http/router";
import type { ProviderRegistry, SourceDirectory } from "../../core/providers/port";
import { type Auth, requireAdmin } from "../auth";
import {
  bindExternalItem,
  getBindingView,
  listBindingViewsBySource,
  syncSourcePresence,
  unbindSecret,
} from "./service";

export interface ExternalEvents {
  broadcast(payload: unknown): void;
}

export interface ExternalRouteDeps {
  db: Database;
  auth: Auth;
  events: ExternalEvents;
  registry: ProviderRegistry;
  /** Injected by the composition root; the feature never imports the owner. */
  sources: SourceDirectory;
}

export function registerExternalRoutes(router: Router, deps: ExternalRouteDeps): void {
  router.add("/api/sources/:id/bind", {
    POST: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      const sourceId = decodeParam(ctx.params.id);
      const body = await readJsonObject(req);
      const result = await bindExternalItem(deps.db, deps.sources, sourceId, body, deps.registry);
      deps.events.broadcast({ type: "secret.created", secret: result.secret });
      return json(result, 201);
    },
  });

  router.add("/api/sources/:id/bindings", {
    GET: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      const sourceId = decodeParam(ctx.params.id);
      if (!deps.sources.get(sourceId)) throw new HttpError(404, "Source not found.");
      return json({ bindings: listBindingViewsBySource(deps.db, sourceId) });
    },
  });

  router.add("/api/sources/:id/sync", {
    POST: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      const sourceId = decodeParam(ctx.params.id);
      const report = await syncSourcePresence(deps.db, deps.sources, sourceId, deps.registry);
      deps.events.broadcast({ type: "source.synced", report });
      return json({ report });
    },
  });

  router.add("/api/secrets/:id/binding", {
    GET: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      const secretId = decodeParam(ctx.params.id);
      const binding = getBindingView(deps.db, secretId);
      if (!binding) throw new HttpError(404, "Binding not found.");
      return json(binding);
    },
  });

  router.add("/api/secrets/:id/unbind", {
    POST: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      const secretId = decodeParam(ctx.params.id);
      const result = unbindSecret(deps.db, secretId);
      deps.events.broadcast({ type: "secret.deleted", secret: result.secret });
      return json({ secretId: result.secretId });
    },
  });

  router.add("/api/bindings/:secretId", {
    DELETE: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      const secretId = decodeParam(ctx.params.secretId);
      const result = unbindSecret(deps.db, secretId);
      deps.events.broadcast({ type: "secret.deleted", secret: result.secret });
      return json({ secretId: result.secretId });
    },
  });
}
