import type { Database } from "bun:sqlite";
import type { AdminEvent } from "@muzzle/protocol";
import { readJsonObject } from "../../core/http/body";
import { empty, errorJson, json } from "../../core/http/response";
import { decodeParam, type Router } from "../../core/http/router";
import { type Auth, requireAdmin } from "../auth";
import {
  createSecret,
  deleteSecret,
  getSecretRow,
  listSecrets,
  updateSecret,
  updateSecretPolicy,
} from "./service";
import { asSecretType } from "./types";
import { validateSecretCreate, validateSecretPatch } from "./validation";

export interface SecretEvents {
  /** Admin broadcast; the route names the event, the hub fans it out. */
  broadcast(payload: AdminEvent): void;
}

export interface SecretRouteDeps {
  db: Database;
  auth: Auth;
  events: SecretEvents;
  /** Optional provenance enricher injected by composition root (vault read-model). */
  enrichRecords?: (ids: string[]) => Map<string, Record<string, unknown>>;
  /**
   * Called after a browser-relevant credential/policy change (secret
   * create/update/delete — fill_secret resolves live secret values and
   * allowed_domains policy). Secrets are global, so the session scope is
   * global ({}); the composition root force-terminates affected browser
   * sessions. Phase 1: updates/deletes also carry the secret KEY so the
   * persistent-profile cascade revokes every profile that filled from it.
   *
   * The scope shape mirrors the browser feature's BrowserPolicyChangeScope;
   * it is declared inline (not imported) so the secrets feature never imports
   * the browser feature (architecture rule: no cross-feature import cycles) —
   * the composition root's wiring is the type-checked contract between them.
   */
  onBrowserPolicyChanged?: (
    scope: {
      exclaveId?: string;
      secretKey?: string;
      sourceId?: string;
      revokeAllProfiles?: boolean;
    },
    reason: string,
  ) => void | Promise<void>;
}

export function registerSecretRoutes(router: Router, deps: SecretRouteDeps): void {
  router.add("/api/secrets", {
    GET: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      const records = listSecrets(deps.db);
      if (!deps.enrichRecords) return json(records);
      const extras = deps.enrichRecords(records.map((r) => r.id));
      return json(
        records.map((r) => {
          const extra = extras.get(r.id);
          return extra ? { ...r, ...extra } : r;
        }),
      );
    },
    POST: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      const input = validateSecretCreate(await readJsonObject(req));
      const record = createSecret(deps.db, input);
      deps.events.broadcast({ type: "secret.created", secret: record });
      await deps.onBrowserPolicyChanged?.({}, "secret created");
      return json(record, 201);
    },
  });

  router.add("/api/secrets/:id", {
    PATCH: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      const id = decodeParam(ctx.params.id);
      const row = getSecretRow(deps.db, id);
      if (!row) return errorJson("Secret not found.", 404);

      const body = await readJsonObject(req);
      if (row.data === null && ("value" in body || "data" in body || "type" in body)) {
        return errorJson(
          "value_managed_by_source: value, data, and type are managed by the external source.",
          422,
        );
      }
      const patch = validateSecretPatch(body, asSecretType(row.type, "text"), {
        external: row.data === null,
      });
      const record =
        row.data === null
          ? updateSecretPolicy(deps.db, row, patch)
          : updateSecret(deps.db, row, patch);
      // Policy edits on imported rows keep their full provenance: without the
      // enricher the response would drop origin, source and the pending/missing
      // flags the SPA just showed for this row.
      const extra = deps.enrichRecords?.([record.id]).get(record.id);
      const enriched = extra ? { ...record, ...extra } : record;
      deps.events.broadcast({ type: "secret.updated", secret: enriched });
      // Phase 1: the key scopes the profile cascade (profiles that filled
      // from this secret are revoked); the session scope stays global.
      await deps.onBrowserPolicyChanged?.({ secretKey: row.key }, "secret updated");
      return json(enriched);
    },
    DELETE: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      const record = deleteSecret(deps.db, decodeParam(ctx.params.id));
      deps.events.broadcast({ type: "secret.deleted", secret: record });
      await deps.onBrowserPolicyChanged?.({ secretKey: record.key }, "secret deleted");
      return empty(204);
    },
  });
}
