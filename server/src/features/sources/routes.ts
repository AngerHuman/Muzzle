import type { Database } from "bun:sqlite";
import { HttpError } from "../../core/errors";
import { readJsonObject } from "../../core/http/body";
import { json } from "../../core/http/response";
import { decodeParam, type Router } from "../../core/http/router";
import type { ProviderRegistry } from "../../core/providers/port";
import { type Auth, requireAdmin } from "../auth";
import {
  createSource,
  deleteSource,
  getSource,
  listSourceItems,
  listSources,
  probeSource,
  toSourceRecord,
  updateSource,
} from "./service";
import { validateSourceCreate, validateSourcePatch } from "./validation";

export interface SourceEvents {
  broadcast(payload: unknown): void;
}

export interface SourceRouteDeps {
  db: Database;
  auth: Auth;
  events: SourceEvents;
  registry: ProviderRegistry;
}

export function registerSourceRoutes(router: Router, deps: SourceRouteDeps): void {
  const requireSource = (id: string) => {
    const row = getSource(deps.db, id);
    if (!row) throw new HttpError(404, "Source not found.");
    return row;
  };

  router.add("/api/sources", {
    GET: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      return json({ sources: listSources(deps.db) });
    },
    POST: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      const input = validateSourceCreate(await readJsonObject(req));
      const record = createSource(deps.db, input);
      deps.events.broadcast({ type: "source.created", source: record });
      return json(record, 201);
    },
  });

  router.add("/api/sources/:id", {
    GET: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      const row = requireSource(decodeParam(ctx.params.id));
      return json(toSourceRecord(row));
    },
    PATCH: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      const row = requireSource(decodeParam(ctx.params.id));
      const patch = validateSourcePatch(await readJsonObject(req));
      const record = updateSource(deps.db, row, patch, deps.registry);
      deps.events.broadcast({ type: "source.updated", source: record });
      return json(record);
    },
    DELETE: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      const row = requireSource(decodeParam(ctx.params.id));
      const result = deleteSource(deps.db, row, deps.registry);
      deps.events.broadcast({ type: "source.deleted", source: result });
      return json(result);
    },
  });

  router.add("/api/sources/:id/probe", {
    POST: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      const row = requireSource(decodeParam(ctx.params.id));
      const record = await probeSource(deps.db, row, deps.registry);
      deps.events.broadcast({ type: "source.updated", source: record });
      return json(record);
    },
  });

  router.add("/api/sources/:id/items", {
    GET: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      const row = requireSource(decodeParam(ctx.params.id));
      return json(await listSourceItems(row, deps.registry));
    },
  });
}
