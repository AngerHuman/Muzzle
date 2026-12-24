import type { Database } from "bun:sqlite";
import type { AdminEvent } from "@muzzle/protocol";
import { HttpError } from "../../core/errors";
import { json } from "../../core/http/response";
import { decodeParam, type Router } from "../../core/http/router";
import type { ProviderRegistry, SourceDirectory } from "../../core/providers/port";
import { type Auth, requireAdmin } from "../auth";
import {
  getBindingView,
  listBindingViewsBySource,
  syncSourcePresence,
  unbindSecret,
} from "./service";

export interface ExternalEvents {
  broadcast(payload: AdminEvent): void;
}

export interface ExternalRouteDeps {
  db: Database;
  auth: Auth;
  events: ExternalEvents;
  registry: ProviderRegistry;
  /** Injected by the composition root; the feature never imports the owner. */
  sources: SourceDirectory;
  /**
   * Called after a browser-relevant credential change (unbinding an
   * external secret removes the value browser.fill_secret would resolve).
   * Bindings are global, so the session scope is global ({}); the
   * composition root force-terminates affected browser sessions. Phase 1:
   * the secret KEY also scopes the persistent-profile cascade. Deliberately
   * NOT wired to /api/sources/:id/sync: fill_secret re-resolves the live
   * value at fill time and fails closed (secret_pending) while an import is
   * stale.
   *
   * The scope shape mirrors the browser feature's BrowserPolicyChangeScope;
   * it is declared inline (not imported) so the external feature never
   * imports the browser feature (architecture rule: no cross-feature import
   * cycles) — the composition root's wiring is the type-checked contract.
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

export function registerExternalRoutes(router: Router, deps: ExternalRouteDeps): void {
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
      await deps.onBrowserPolicyChanged?.(
        { secretKey: result.secret.key },
        "external secret unbound",
      );
      return json({ secretId: result.secretId });
    },
  });

  router.add("/api/bindings/:secretId", {
    DELETE: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      const secretId = decodeParam(ctx.params.secretId);
      const result = unbindSecret(deps.db, secretId);
      deps.events.broadcast({ type: "secret.deleted", secret: result.secret });
      await deps.onBrowserPolicyChanged?.(
        { secretKey: result.secret.key },
        "external secret unbound",
      );
      return json({ secretId: result.secretId });
    },
  });
}
