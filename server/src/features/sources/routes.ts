import type { Database } from "bun:sqlite";
import type { AdminEvent } from "@muzzle/protocol";
import type { BrowserPolicyChangedCallback } from "../../core/browser-policy";
import { HttpError } from "../../core/errors";
import { readJsonObject } from "../../core/http/body";
import { json } from "../../core/http/response";
import { decodeParam, type Router } from "../../core/http/router";
import { policyEpoch } from "../../core/policy-epoch";
import type { ProviderRegistry } from "../../core/providers/port";
import { type Auth, withAdmin } from "../auth";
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
import { describeSourceKinds } from "./specs";
import { validateSourceCreate, validateSourcePatch } from "./validation";

export interface SourceEvents {
  broadcast(payload: AdminEvent): void;
}

export interface SourceRouteDeps {
  db: Database;
  auth: Auth;
  events: SourceEvents;
  registry: ProviderRegistry;
  /** Optional binding count lookup injected by composition root. */
  bindingCounts?: () => Map<string, number>;
  /** Optional cascade-unbind hook for `?force=1` deletes. */
  onForceUnbind?: (sourceId: string) => number;
  /**
   * Optional lookup of the secret KEYS bound to a source (key names only,
   * never values), injected by the composition root. The `?force=1` DELETE
   * snapshots these BEFORE deleteSource removes the secret_bindings rows —
   * the browser profile cascade needs them after the bindings are gone.
   */
  sourceSecretKeys?: (sourceId: string) => string[];
  /**
   * Optional best-effort hook after a successful probe: the composition root
   * uses it to reconcile imported items immediately instead of waiting for the
   * next periodic pass. Failures are swallowed by the route, not the probe.
   */
  onProbeOk?: (sourceId: string) => Promise<void>;
  /**
   * Called after a browser-relevant credential change (external source
   * create/update/delete — imported secret values feed browser.fill_secret).
   * Sources are global, so the session scope is global ({}); the composition
   * root force-terminates affected browser sessions. Phase 1: updates and
   * deletes also carry the source id so the persistent-profile cascade
   * revokes profiles that filled from this source's secrets. Since 0.10.7
   * (T16) a presence sync that actually changed bindings also notifies
   * through this hook (wired by the composition root into syncSourcePresence)
   * and bumps the policy epoch — a no-change pass moves nothing.
   *
   * The scope/callback types are the shared core/browser-policy contract —
   * imported from core/ (not features/browser) so no cross-feature import
   * cycle is created; the composition root's wiring is the type-checked
   * contract.
   */
  onBrowserPolicyChanged?: BrowserPolicyChangedCallback;
}

export function registerSourceRoutes(router: Router, deps: SourceRouteDeps): void {
  const requireSource = (id: string) => {
    const row = getSource(deps.db, id);
    if (!row) throw new HttpError(404, "Source not found.");
    return row;
  };

  router.add("/api/sources", {
    GET: withAdmin(deps.auth, (_req, _ctx) => {
      const counts = deps.bindingCounts?.();
      const sources = listSources(deps.db).map((s) =>
        counts ? { ...s, bindingCount: counts.get(s.id) ?? 0 } : s,
      );
      return json({ sources });
    }),
    POST: withAdmin(deps.auth, async (req) => {
      const input = validateSourceCreate(await readJsonObject(req));
      const record = createSource(deps.db, input);
      deps.events.broadcast({ type: "source.created", source: record });
      policyEpoch.bump("source");
      await deps.onBrowserPolicyChanged?.({}, "external source created");
      return json(record, 201);
    }),
  });

  // The console renders a create form from these facts instead of coding
  // provider fields into the SPA. Static path wins over `/api/sources/:id`.
  router.add("/api/sources/kinds", {
    GET: withAdmin(deps.auth, (_req, _ctx) => json({ kinds: describeSourceKinds() })),
  });

  router.add("/api/sources/:id", {
    GET: withAdmin(deps.auth, (_req, ctx) => {
      const row = requireSource(decodeParam(ctx.params.id));
      return json(toSourceRecord(row));
    }),
    PATCH: withAdmin(deps.auth, async (req, ctx) => {
      const row = requireSource(decodeParam(ctx.params.id));
      const patch = validateSourcePatch(row.kind, await readJsonObject(req));
      const record = updateSource(deps.db, row, patch, deps.registry);
      deps.events.broadcast({ type: "source.updated", source: record });
      policyEpoch.bump("source");
      await deps.onBrowserPolicyChanged?.({ sourceId: row.id }, "external source updated");
      return json(record);
    }),
    DELETE: withAdmin(deps.auth, async (_req, ctx) => {
      const row = requireSource(decodeParam(ctx.params.id));
      const force = ctx.url.searchParams.get("force") === "1";
      // Snapshot the bound secret keys BEFORE deleteSource removes the
      // secret_bindings rows: the browser profile cascade runs after the
      // delete and can no longer resolve them from the (now empty) bindings.
      const secretKeys = deps.sourceSecretKeys?.(row.id);
      const result = deleteSource(deps.db, row, deps.registry, {
        force,
        onForceUnbind: deps.onForceUnbind,
      });
      deps.events.broadcast({ type: "source.deleted", source: result });
      policyEpoch.bump("source");
      await deps.onBrowserPolicyChanged?.(
        { sourceId: row.id, ...(secretKeys !== undefined ? { secretKeys } : {}) },
        "external source deleted",
      );
      return json(result);
    }),
  });

  router.add("/api/sources/:id/probe", {
    POST: withAdmin(deps.auth, async (_req, ctx) => {
      const row = requireSource(decodeParam(ctx.params.id));
      let record = await probeSource(deps.db, row, deps.registry);
      // A probe that just unlocked the source also reconciles the items the
      // pass imports; best-effort, so a sync failure never fails the probe.
      if (deps.onProbeOk && record.decryptable) {
        try {
          await deps.onProbeOk(record.id);
          const refreshed = getSource(deps.db, record.id);
          if (refreshed) record = toSourceRecord(refreshed);
        } catch {
          // The probe's own answer stands; the next periodic pass reconciles.
        }
      }
      deps.events.broadcast({ type: "source.updated", source: record });
      return json(record);
    }),
  });

  router.add("/api/sources/:id/items", {
    GET: withAdmin(deps.auth, async (_req, ctx) => {
      const row = requireSource(decodeParam(ctx.params.id));
      return json(await listSourceItems(row, deps.registry));
    }),
  });
}
