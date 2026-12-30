import type { Database } from "bun:sqlite";
import type { AdminEvent } from "@muzzle/protocol";
import type { BrowserPolicyChangedCallback } from "../../core/browser-policy";
import { readJsonObject } from "../../core/http/body";
import { empty, errorJson, json } from "../../core/http/response";
import { decodeParam, type Router } from "../../core/http/router";
import { policyEpoch } from "../../core/policy-epoch";
import { type Auth, withAdmin } from "../auth";
import {
  createSecret,
  deleteSecret,
  getSecretRow,
  listSecrets,
  updateSecret,
  updateSecretExclaveAcl,
  updateSecretPolicy,
} from "./service";
import { asSecretType } from "./types";
import { validateSecretCreate, validateSecretExclaveAcl, validateSecretPatch } from "./validation";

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
   * The scope/callback types are the shared core/browser-policy contract —
   * imported from core/ (not features/browser) so no cross-feature import
   * cycle is created; the composition root's wiring is the type-checked
   * contract between them.
   */
  onBrowserPolicyChanged?: BrowserPolicyChangedCallback;
}

export function registerSecretRoutes(router: Router, deps: SecretRouteDeps): void {
  router.add("/api/secrets", {
    GET: withAdmin(deps.auth, (_req, _ctx) => {
      const records = listSecrets(deps.db);
      if (!deps.enrichRecords) return json(records);
      const extras = deps.enrichRecords(records.map((r) => r.id));
      return json(
        records.map((r) => {
          const extra = extras.get(r.id);
          return extra ? { ...r, ...extra } : r;
        }),
      );
    }),
    POST: withAdmin(deps.auth, async (req) => {
      const input = validateSecretCreate(await readJsonObject(req));
      const record = createSecret(deps.db, input);
      deps.events.broadcast({ type: "secret.created", secret: record });
      // T16: every browser-policy notification site also bumps the policy
      // epoch, so in-flight reveals/fills/claims re-validate fail-closed.
      policyEpoch.bump("secret");
      await deps.onBrowserPolicyChanged?.({}, "secret created");
      return json(record, 201);
    }),
  });

  router.add("/api/secrets/:id", {
    PATCH: withAdmin(deps.auth, async (req, ctx) => {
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
      policyEpoch.bump("secret");
      await deps.onBrowserPolicyChanged?.({ secretKey: row.key }, "secret updated");
      return json(enriched);
    }),
    DELETE: withAdmin(deps.auth, async (_req, ctx) => {
      const record = deleteSecret(deps.db, decodeParam(ctx.params.id));
      deps.events.broadcast({ type: "secret.deleted", secret: record });
      policyEpoch.bump("secret");
      await deps.onBrowserPolicyChanged?.({ secretKey: record.key }, "secret deleted");
      return empty(204);
    }),
  });

  // 0.10.8 T22: the per-exclave ACL. PATCH (the router has no PUT verb)
  // replaces the whole ACL state — scope plus grant list — in one call.
  router.add("/api/secrets/:id/exclave-acl", {
    PATCH: withAdmin(deps.auth, async (req, ctx) => {
      const id = decodeParam(ctx.params.id);
      const row = getSecretRow(deps.db, id);
      if (!row) return errorJson("Secret not found.", 404);

      const input = validateSecretExclaveAcl(await readJsonObject(req));
      const record = updateSecretExclaveAcl(deps.db, row, input);
      deps.events.broadcast({ type: "secret.updated", secret: record });
      // An ACL change is browser-relevant policy: in-flight reveals/fills
      // re-validate fail-closed (T16), and filled-profile cascades key on the
      // secret key like every other policy edit.
      policyEpoch.bump("secret");
      await deps.onBrowserPolicyChanged?.({ secretKey: row.key }, "secret exclave ACL updated");
      return json(record);
    }),
  });
}
