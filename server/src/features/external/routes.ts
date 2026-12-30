import type { Database } from "bun:sqlite";
import type { AdminEvent } from "@muzzle/protocol";
import type { BrowserPolicyChangedCallback } from "../../core/browser-policy";
import { HttpError } from "../../core/errors";
import { json } from "../../core/http/response";
import { decodeParam, type RouteHandler, type Router } from "../../core/http/router";
import { policyEpoch } from "../../core/policy-epoch";
import type { ProviderRegistry, SourceDirectory } from "../../core/providers/port";
import { type Auth, withAdmin } from "../auth";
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
   * the secret KEY also scopes the persistent-profile cascade. Since 0.10.7
   * (T16) a presence sync that changed bindings also notifies through this
   * hook — the composition root passes it into syncSourcePresence — and
   * every notification site bumps the policy epoch so in-flight operations
   * re-validate fail-closed.
   *
   * The scope/callback types are the shared core/browser-policy contract —
   * imported from core/ (not features/browser) so no cross-feature import
   * cycle is created; the composition root's wiring is the type-checked
   * contract.
   */
  onBrowserPolicyChanged?: BrowserPolicyChangedCallback;
}

export function registerExternalRoutes(router: Router, deps: ExternalRouteDeps): void {
  /**
   * The one unbind handler both unbind routes share: same admin gate, same
   * unbind + `secret.deleted` broadcast + browser-policy callback, same
   * answer. Only the path parameter name differs (:id vs :secretId).
   */
  const unbindHandler = (param: string): RouteHandler =>
    withAdmin(deps.auth, async (_req, ctx) => {
      const secretId = decodeParam(ctx.params[param]);
      const result = unbindSecret(deps.db, secretId);
      deps.events.broadcast({ type: "secret.deleted", secret: result.secret });
      policyEpoch.bump("secret");
      await deps.onBrowserPolicyChanged?.(
        { secretKey: result.secret.key },
        "external secret unbound",
      );
      return json({ secretId: result.secretId });
    });

  router.add("/api/sources/:id/bindings", {
    GET: withAdmin(deps.auth, (_req, ctx) => {
      const sourceId = decodeParam(ctx.params.id);
      if (!deps.sources.get(sourceId)) throw new HttpError(404, "Source not found.");
      return json({ bindings: listBindingViewsBySource(deps.db, sourceId) });
    }),
  });

  router.add("/api/sources/:id/sync", {
    POST: withAdmin(deps.auth, async (_req, ctx) => {
      const sourceId = decodeParam(ctx.params.id);
      // T16: a pass that changed bindings bumps the policy epoch and notifies
      // the browser-policy hook (wired by the composition root).
      const report = await syncSourcePresence(
        deps.db,
        deps.sources,
        sourceId,
        deps.registry,
        deps.onBrowserPolicyChanged,
      );
      deps.events.broadcast({ type: "source.synced", report });
      return json({ report });
    }),
  });

  router.add("/api/secrets/:id/binding", {
    GET: withAdmin(deps.auth, (_req, ctx) => {
      const secretId = decodeParam(ctx.params.id);
      const binding = getBindingView(deps.db, secretId);
      if (!binding) throw new HttpError(404, "Binding not found.");
      return json(binding);
    }),
  });

  router.add("/api/secrets/:id/unbind", {
    POST: unbindHandler("id"),
  });

  router.add("/api/bindings/:secretId", {
    DELETE: unbindHandler("secretId"),
  });
}
