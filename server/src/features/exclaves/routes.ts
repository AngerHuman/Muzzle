import type { Database } from "bun:sqlite";
import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import { basename, join } from "node:path";
import type { BrowserPolicyChangedCallback } from "../../core/browser-policy";
import type { ServerConfig } from "../../core/config";
import { isSqliteConstraintError } from "../../core/db";
import { HttpError } from "../../core/errors";
import { readJsonObject } from "../../core/http/body";
import { attachment, empty, errorJson, json } from "../../core/http/response";
import { decodeParam, type Router } from "../../core/http/router";
import { policyEpoch } from "../../core/policy-epoch";
import type { ServerCertificate } from "../../core/tls";
import { PRODUCT_VERSION } from "../../core/version";
import { type Auth, withAdmin } from "../auth";
import { listSessions } from "../sessions";
import { BuildQueue, buildArtifact, removeIfPresent } from "./build";
import { enrollExclaveCertificate } from "./enrollment";
import {
  createExclaveCredentials,
  deleteExclaveRow,
  getExclaveRecord,
  getExclaveRow,
  getExclaveRowByName,
  incrementDownloads,
  insertExclave,
  listExclaveRows,
  listExclaves,
  revokeExclave as revokeExclaveRow,
  toExclaveRecord,
} from "./service";
import type { BuildExclaveResponse, ExclaveRecord, PresenceSource } from "./types";
import {
  type ExclaveUpdateDeps,
  releaseInfo,
  rollbackExclave,
  updateAllExclaves,
  updateExclave,
} from "./update";
import { RotationStatusQueryDto, validateBuildInput } from "./validation";

/** The parts of the WS hub the exclaves feature is allowed to use. */
export interface ExclaveRuntime extends PresenceSource {
  /** Soft revoke: broadcast `exclave.revoked`, then kick the live socket. */
  revokeExclave(exclaveId: string): void;
  /** Hard delete step 1: kick the live socket, no broadcast (the row goes). */
  evictExclave(exclaveId: string): void;
  /** Hard delete step 2: the row is gone — announce `exclave.deleted`. */
  exclaveDeleted(exclaveId: string): void;
  /** Build completed: announce the new row (`exclave.created`). */
  exclaveCreated(record: ExclaveRecord): void;
  /** An existing row changed (release recorded, rollback): announce `exclave.updated`. */
  exclaveUpdated(record: ExclaveRecord): void;
}

export interface ExclaveRouteDeps {
  config: ServerConfig;
  db: Database;
  auth: Auth;
  buildQueue: BuildQueue;
  runtime: ExclaveRuntime;
  /** Server TLS certificate; its PEM is pinned into every built exclave binary. */
  serverCertificate: ServerCertificate;
  /** Bound exclave mTLS TCP port; embedded into every built exclave binary. */
  exclaveTcpPort: number;
  /** Optional provider of source credential env var names to scrub from builds. */
  sourceCredentialNames?: () => string[];
  /**
   * Cascade hook after a successful soft revoke (the 4403 path): the sudo
   * feature closes the exclave's gate and scrubs its grants here. The
   * composition root injects it; the feature never imports sudo itself.
   */
  onRevoked?: (exclaveId: string) => void;
  /**
   * Cascade hook after a successful hard delete: the operations feature
   * revokes the deleted exclave's active operations here (the rows carry no
   * foreign key, so the delete route must cascade explicitly, like the soft
   * revoke does). Injected by the composition root; fail-open, never thrown
   * into the request path. Deliberately separate from `onRevoked` so the
   * legacy sudo cascade behavior is unchanged by a hard delete.
   */
  onDeleted?: (exclaveId: string) => void;
  /**
   * Called after a browser-relevant credential change for this exclave
   * (revoke, hard delete, self-update/rollback — each mints or reinstates
   * different client credentials). The composition root force-terminates the
   * affected exclave's browser sessions (global scope for fleet updates).
   * Phase 1: an exclave-scoped change also cascades to that exclave's
   * persistent browser profiles (rows + navigator bytes revoked).
   * Awaited by the routes; the composition root never lets it throw into the
   * request path.
   *
   * The scope/callback types are the shared core/browser-policy contract —
   * imported from core/ (not features/browser) so no cross-feature import
   * cycle is created; the composition root's wiring is the type-checked
   * contract.
   */
  onBrowserPolicyChanged?: BrowserPolicyChangedCallback;
}

export function registerExclaveRoutes(router: Router, deps: ExclaveRouteDeps): void {
  router.add("/api/exclaves", {
    GET: withAdmin(deps.auth, (_req, _ctx) => json(listExclaves(deps.db, deps.runtime))),
  });

  router.add("/api/exclaves/rotation-status", {
    GET: withAdmin(deps.auth, (_req, ctx) => {
      // `pinsHash` = pinsHashOfCerts of the server-pin set embedded in the NEW
      // binaries. With it, safeToRotate requires every exclave to be both fresh
      // AND attested to run a binary carrying that pin set — liveness alone
      // cannot prove the fleet was upgraded (docs/cert-rotation.md).
      const query = RotationStatusQueryDto.validate({
        pinsHash: ctx.url.searchParams.get("pinsHash") ?? undefined,
      });
      if (!query.ok) {
        return errorJson(query.issues[0]?.message ?? "Invalid pinsHash.", 400);
      }
      const expectPinsHash = query.value.pinsHash ?? null;
      const now = Date.now();
      const windowMs = deps.config.rotationWindowMs;
      const exclaves = listExclaveRows(deps.db)
        .filter((row) => !row.revoked_at)
        .map((row) => {
          const seenMs = row.last_seen_at ? Date.parse(row.last_seen_at) : null;
          const stale = seenMs === null || now - seenMs > windowMs;
          // null = no pinsHash requested (liveness-only mode); false = the last
          // attested binary does not carry the expected pin set (old binary).
          const upgraded = expectPinsHash === null ? null : row.last_pins_hash === expectPinsHash;
          return {
            id: row.id,
            name: row.name,
            lastSeenAt: row.last_seen_at,
            lastPinsHash: row.last_pins_hash,
            stale,
            upgraded,
          };
        });
      // The SERVER-CERT rotation policy (distinct from the sudo grant-key
      // policy in features/sudo/service.ts — see SSOT F07): every exclave must
      // be LIVE (not stale) and either never attested a pin set (upgraded ===
      // null) or already attests the expected one. A stale exclave blocks
      // here because a live dial with the old pins would fail mid-rotation.
      const serverCertSafeToRotate = exclaves.every(
        (entry) => !entry.stale && (entry.upgraded === null || entry.upgraded),
      );
      return json({
        rotationWindowMs: windowMs,
        expectPinsHash,
        safeToRotate: serverCertSafeToRotate,
        exclaves,
      });
    }),
  });

  router.add("/api/exclaves/build", {
    // T16: a build mints credentials for a NEW exclave and mutates no existing
    // principal's policy — it deliberately neither bumps the policy epoch nor
    // notifies onBrowserPolicyChanged, so building never disturbs live browser
    // sessions or in-flight operations.
    POST: withAdmin(deps.auth, (req) => buildExclave(req, deps)),
  });

  // Self-update (`docs/design/self-update.md`): rebuild one exclave, rebuild the
  // fleet, or put one row back on its previous release. Static `/update-all`
  // wins over `/:id/update` because the router sorts param-less paths first.
  router.add("/api/exclaves/update-all", {
    POST: withAdmin(deps.auth, async (_req, _ctx) => {
      const result = await updateAllExclaves(updateDeps(deps));
      // Every rebuilt exclave minted new client credentials.
      policyEpoch.bump("exclave");
      await deps.onBrowserPolicyChanged?.({}, "fleet update rotated exclave credentials");
      return json(result);
    }),
  });

  router.add("/api/exclaves/:id/update", {
    POST: withAdmin(deps.auth, async (_req, ctx) => {
      const id = decodeParam(ctx.params.id);
      const record = await updateExclave(updateDeps(deps), id);
      // The update minted a NEW client certificate for this exclave.
      policyEpoch.bump("exclave");
      await deps.onBrowserPolicyChanged?.(
        { exclaveId: id },
        "exclave credentials rotated (update)",
      );
      return json(record);
    }),
  });

  router.add("/api/exclaves/:id/rollback", {
    POST: withAdmin(deps.auth, async (req, ctx) => {
      const id = decodeParam(ctx.params.id);
      // Downgrade is never implicit: a rollback reinstalls a lower version on
      // hosts that already updated, so the operator has to say so.
      const body = await readJsonObject(req);
      if (body.allowDowngrade !== true) {
        return errorJson(
          'A rollback reinstalls an older version; send {"allowDowngrade":true} to confirm.',
          400,
        );
      }
      const record = await rollbackExclave(updateDeps(deps), id);
      // The rollback reinstated the previous artifact's client certificate.
      policyEpoch.bump("exclave");
      await deps.onBrowserPolicyChanged?.(
        { exclaveId: id },
        "exclave credentials rotated (rollback)",
      );
      return json(record);
    }),
  });

  router.add("/api/exclaves/:id/release", {
    GET: withAdmin(deps.auth, (_req, ctx) => {
      const release = releaseInfo(deps.db, decodeParam(ctx.params.id));
      if (!release) return errorJson("Exclave not found.", 404);
      return json(release);
    }),
  });

  router.add("/api/exclaves/:id/download", {
    GET: withAdmin(deps.auth, (_req, ctx) => downloadExclave(decodeParam(ctx.params.id), deps)),
  });

  // CSR enrollment (0.10.10 T24b): the binary generates its own keypair and
  // sends a CSR here, authenticated with the enrollment token embedded in the
  // artifact. Deliberately NOT withAdmin: the token is the credential, it
  // rides only the Authorization header (never a URL), and attempts budget in
  // the dedicated exclave_enroll domain — gated here before the credential
  // check (review follow-up, matching the execd download route pattern) and
  // re-checked read-only inside the service before the token is verified.
  router.add("/api/exclaves/:id/enroll", {
    POST: async (req, ctx) => {
      const retryAfter = deps.auth.rateLimit(ctx.ip, "exclave_enroll");
      if (retryAfter !== undefined) {
        return errorJson("Too many enrollment attempts. Try again in a minute.", 429, {
          "retry-after": String(retryAfter),
        });
      }
      const token = readBearerToken(req);
      if (token === null) {
        return errorJson("A Bearer enrollment token is required.", 401);
      }
      const body = await readJsonObject(req);
      const result = await enrollExclaveCertificate(
        {
          config: deps.config,
          db: deps.db,
          auth: deps.auth,
          serverCertificate: deps.serverCertificate,
        },
        { exclaveId: decodeParam(ctx.params.id), token, body, ip: ctx.ip },
      );
      return json(result);
    },
  });

  router.add("/api/exclaves/:id/revoke", {
    POST: withAdmin(deps.auth, async (_req, ctx) => {
      const record = await revokeExclave(decodeParam(ctx.params.id), deps);
      return json(record);
    }),
  });

  router.add("/api/exclaves/:id/sessions", {
    GET: withAdmin(deps.auth, (_req, ctx) => {
      const id = decodeParam(ctx.params.id);
      const exclave = getExclaveRow(deps.db, id);
      if (!exclave) return errorJson("Exclave not found.", 404);
      return json(listSessions(deps.db, { exclaveId: id }));
    }),
  });

  router.add("/api/exclaves/:id", {
    GET: withAdmin(deps.auth, (_req, ctx) => {
      const record = getExclaveRecord(deps.db, decodeParam(ctx.params.id), deps.runtime);
      if (!record) return errorJson("Exclave not found.", 404);
      return json(record);
    }),
    DELETE: withAdmin(deps.auth, async (_req, ctx) => {
      await deleteExclave(decodeParam(ctx.params.id), deps);
      return empty(204);
    }),
  });
}

/**
 * The Bearer credential of a request, or null when absent/malformed.
 * Documented AGENTS.md exception: low-level wire framing (Authorization header
 * parsing), not DTO-shaped input — same category as the sudo routes' token read.
 */
function readBearerToken(req: Request): string | null {
  const header = req.headers.get("authorization");
  if (header === null || !header.startsWith("Bearer ")) return null;
  const token = header.slice("Bearer ".length).trim();
  return token.length > 0 ? token : null;
}

/** sha256 of a file, streamed: a compiled Bun binary is tens of MiB. */
function sha256File(path: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const hash = createHash("sha256");
    const stream = createReadStream(path);
    stream.on("data", (chunk) => hash.update(chunk));
    stream.on("end", () => resolve(hash.digest("hex")));
    stream.on("error", reject);
  });
}

async function buildExclave(req: Request, deps: ExclaveRouteDeps): Promise<Response> {
  const input = validateBuildInput(await readJsonObject(req));

  if (getExclaveRowByName(deps.db, input.name)) {
    return errorJson(`An exclave named "${input.name}" already exists.`, 409);
  }

  const credentials = await createExclaveCredentials(
    input.name,
    input.target,
    deps.config.exclaveCertAlg,
    deps.config.tlsCertDays,
    deps.config.exclaveLegacyEmbed,
  );
  const createdAt = new Date().toISOString();
  const artifactPath = join(deps.config.artifactDir, credentials.fileName);

  const size = await deps.buildQueue.run(() =>
    buildArtifact({
      config: deps.config,
      exclaveId: credentials.id,
      name: input.name,
      target: input.target,
      baseUrl: input.baseUrl,
      exclaveTcpPort: deps.exclaveTcpPort,
      // 0.10.10 T24b: legacy-embed builds carry the minted client cert/key;
      // enrollment-era builds carry the enrollment token instead — never both.
      ...(credentials.clientCert !== undefined && credentials.clientKey !== undefined
        ? { clientCert: credentials.clientCert, clientKey: credentials.clientKey }
        : { enrollToken: credentials.token }),
      serverCertPem: deps.serverCertificate.certPem,
      fileName: credentials.fileName,
      createdAt,
      secretEnvNames: deps.sourceCredentialNames?.(),
    }),
  );

  try {
    // The initial build is a self-describing release from the start: the
    // version this Hub embedded and the artifact's sha256 are recorded with
    // the row, so manifestFor/update.check can offer the artifact immediately.
    // A NULL artifact_version would keep a brand-new exclave out of
    // self-update until its first manual rebuild.
    const artifactSha256 = await sha256File(artifactPath);
    const row = insertExclave(deps.db, {
      id: credentials.id,
      name: input.name,
      tokenHash: credentials.tokenHash,
      tokenPrefix: credentials.tokenPrefix,
      certFingerprint: credentials.certFingerprint ?? null,
      baseUrl: input.baseUrl,
      target: input.target,
      artifactPath,
      artifactSize: size,
      artifactVersion: PRODUCT_VERSION,
      artifactSha256,
      artifactCertFingerprint: credentials.certFingerprint ?? null,
      createdAt,
    });

    const body: BuildExclaveResponse = {
      // The row was inserted by this very request, so its presence is empty.
      exclave: toExclaveRecord(row, deps.runtime.getPresence(row.id)),
      fileName: credentials.fileName,
    };

    // Announce before the HTTP response: other tabs learn about the new row
    // through the hub, not through a REST refresh. The client upserts by id,
    // so the event landing before or after this response converges.
    deps.runtime.exclaveCreated(body.exclave);

    return json(body, 201);
  } catch (error) {
    removeIfPresent(artifactPath);
    if (isSqliteConstraintError(error, "UNIQUE")) {
      return errorJson(`An exclave named "${input.name}" already exists.`, 409);
    }
    throw error;
  }
}

async function downloadExclave(id: string, deps: ExclaveRouteDeps): Promise<Response> {
  const row = getExclaveRow(deps.db, id);
  if (!row) return errorJson("Exclave not found.", 404);
  if (row.revoked_at) {
    return errorJson("This exclave has been revoked and cannot be downloaded.", 410);
  }
  if (!row.artifact_path) return errorJson("Artifact not found.", 404);

  const file = Bun.file(row.artifact_path);
  if (!(await file.exists())) return errorJson("Artifact not found.", 404);

  incrementDownloads(deps.db, id);
  return attachment(file, basename(row.artifact_path));
}

async function revokeExclave(id: string, deps: ExclaveRouteDeps): Promise<ExclaveRecord> {
  const row = getExclaveRow(deps.db, id);
  if (!row) throw new HttpError(404, "Exclave not found.");

  if (revokeExclaveRow(deps.db, id)) {
    deps.runtime.revokeExclave(id);
  }
  // The 4403 cascade: the sudo gate closes and grants scrub after the row and
  // the live socket are handled — the hook is injected, so this feature never
  // imports the sudo one. It runs even when the row was already revoked (a
  // previous attempt may have died between the row write and the cascade; the
  // cascade itself is idempotent), and its failure is logged, not thrown: an
  // already-revoked row must answer 200, not 500 (F52).
  try {
    deps.onRevoked?.(id);
  } catch (error) {
    console.warn(
      `[exclaves] 4403 sudo cascade failed for exclave "${id}": ` +
        (error instanceof Error ? error.message : String(error)),
    );
  }
  // The revoke kills this exclave's client credential — its browser
  // sessions must not keep running under it. Same fail-open-request pattern
  // as the sudo cascade: logged, never thrown into the request path.
  policyEpoch.bump("exclave");
  try {
    await deps.onBrowserPolicyChanged?.({ exclaveId: id }, "exclave credential revoked");
  } catch (error) {
    console.warn(
      `[exclaves] browser session termination failed for exclave "${id}": ` +
        (error instanceof Error ? error.message : String(error)),
    );
  }

  const record = getExclaveRecord(deps.db, id, deps.runtime);
  if (!record) throw new HttpError(404, "Exclave not found.");
  return record;
}

/**
 * Hard delete: the row (sessions cascade), the stored artifact and any live
 * session all go away. Unlike revoke, a rebuilt exclave may reuse the name.
 */
async function deleteExclave(id: string, deps: ExclaveRouteDeps): Promise<void> {
  const row = getExclaveRow(deps.db, id);
  if (!row) throw new HttpError(404, "Exclave not found.");

  // Kick the live socket first (no-op without one), then remove the row so
  // the connection cannot re-admit itself during the delete. No
  // `exclave.revoked` here: hard delete is not a revoke, and the client's
  // honest view is a row that disappears — `exclave.deleted`, id only.
  deps.runtime.evictExclave(id);
  if (!deleteExclaveRow(deps.db, id)) throw new HttpError(404, "Exclave not found.");
  deps.runtime.exclaveDeleted(id);
  // 0.10.0 PR 1: the operations cascade — the deleted exclave's active
  // operations are revoked (rows outlive the exclave by design, like
  // ops_log). Same fail-open pattern as the revoke cascade: logged, never
  // thrown into the request path.
  try {
    deps.onDeleted?.(id);
  } catch (error) {
    console.warn(
      `[exclaves] operations cascade failed for deleted exclave "${id}": ` +
        (error instanceof Error ? error.message : String(error)),
    );
  }
  // The row (and with it the client credential) is gone — terminate this
  // exclave's browser sessions so none keep running under a deleted identity.
  policyEpoch.bump("exclave");
  await deps.onBrowserPolicyChanged?.({ exclaveId: id }, "exclave deleted");
  if (row.artifact_path) removeIfPresent(row.artifact_path);
  // The rollback target is a whole artifact of its own: deleting the row must
  // not leave tens of MiB behind with nothing pointing at them.
  if (row.previous_artifact_path && row.previous_artifact_path !== row.artifact_path) {
    removeIfPresent(row.previous_artifact_path);
  }
}

/**
 * The self-update half of these routes, built from the deps this feature
 * already has. `announce` reuses the hub's existing `exclave.updated` event, so
 * a release change reaches the console the same way a sudo toggle does.
 */
function updateDeps(deps: ExclaveRouteDeps): ExclaveUpdateDeps {
  return {
    config: deps.config,
    db: deps.db,
    buildQueue: deps.buildQueue,
    serverCertificate: deps.serverCertificate,
    exclaveTcpPort: deps.exclaveTcpPort,
    presence: deps.runtime,
    announce: (record) => deps.runtime.exclaveUpdated(record),
    ...(deps.sourceCredentialNames === undefined
      ? {}
      : { sourceCredentialNames: deps.sourceCredentialNames }),
  };
}
