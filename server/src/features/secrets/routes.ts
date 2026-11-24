import type { Database } from "bun:sqlite";
import { readJsonObject } from "../../core/http/body";
import { empty, errorJson, json } from "../../core/http/response";
import { decodeParam, type Router } from "../../core/http/router";
import { type Auth, requireAdmin } from "../auth";
import { createSecret, deleteSecret, getSecretRow, listSecrets, updateSecret } from "./service";
import type { SecretRecord } from "./types";
import { validateSecretCreate, validateSecretPatch } from "./validation";

export interface SecretEvents {
  broadcastSecret(
    type: "secret.created" | "secret.updated" | "secret.deleted",
    secret: SecretRecord,
  ): void;
}

export interface SecretRouteDeps {
  db: Database;
  auth: Auth;
  events: SecretEvents;
}

export function registerSecretRoutes(router: Router, deps: SecretRouteDeps): void {
  router.add("/api/secrets", {
    GET: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      return json(listSecrets(deps.db));
    },
    POST: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      const input = validateSecretCreate(await readJsonObject(req));
      const record = createSecret(deps.db, input);
      deps.events.broadcastSecret("secret.created", record);
      return json(record, 201);
    },
  });

  router.add("/api/secrets/:id", {
    PATCH: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      const id = decodeParam(ctx.params.id);
      const row = getSecretRow(deps.db, id);
      if (!row) return errorJson("Secret not found.", 404);

      const patch = validateSecretPatch(await readJsonObject(req));
      const record = updateSecret(deps.db, row, patch);
      deps.events.broadcastSecret("secret.updated", record);
      return json(record);
    },
    DELETE: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      const record = deleteSecret(deps.db, decodeParam(ctx.params.id));
      deps.events.broadcastSecret("secret.deleted", record);
      return empty(204);
    },
  });
}
