import type { Database } from "bun:sqlite";
import type {
  ExecdLatestResponse,
  SudoRequestsResponse,
  SudoRevokeResponse,
  SudoSigningKeysResponse,
} from "@muzzle/protocol/admin";
import { EXECD_SIGNATURE_HEADER } from "@muzzle/protocol/execd-signing";
import type { ServerConfig } from "../../core/config";
import { readJsonObject } from "../../core/http/body";
import { errorJson, json } from "../../core/http/response";
import { decodeParam, type Router } from "../../core/http/router";
import { type Auth, requireAdmin, withAdmin } from "../auth";
import type { PresenceSource } from "../exclaves";
import { type ExecdDistribution } from "./execd-dist";
import {
  getSudoRequestJoinRow,
  getSudoRotationStatus,
  listSudoRequestRows,
  revokeExclaveSudo,
  toSudoRequestListItem,
  toSudoRequestRecord,
  updateExclaveSudoPolicy,
} from "./service";
import { SudoError, type SudoServiceDeps } from "./types";
import {
  encodeCursor,
  parseRequestsQuery,
  validatePolicyPatch,
  validateRevokeBody,
} from "./validation";

/**
 * The sudo gate's REST surface: the operator mutations (policy patch, revoke),
 * the read surfaces (audit history, signing keys, rotation status) and the
 * execd distribution reads (`GET /api/execd/latest` for the console's update
 * badge, `GET /api/execd/download` Bearer-token-only — the token is the
 * credential, never a URL; the installer mints it over mTLS
 * (`sudo.execdDownloadToken`), so no admin mint route exists.
 * Every session route is admin-only (`withAdmin`), and the mutations ride
 * the existing cross-site Origin guard in `MuzzleApp` — the routes themselves
 * add no transport of their own; pushes leave through the service's event port.
 *
 * The domain answers `SudoError`; this file owns its HTTP mapping:
 * `not_found` → 404, `sudo_unavailable` → 409, the policy refusal
 * (`bad_request` with `reason: "policy_not_supported"`) → 422, any other
 * `bad_request` → 400 and `server_error` → 500.
 */

export interface SudoRouteDeps {
  db: Database;
  auth: Auth;
  config: ServerConfig;
  /** The domain service bag: signer, event port, admin events, expiry, config, db. */
  sudo: SudoServiceDeps;
  /** Execd binary distribution (public-release download + token-authenticated serving). */
  execdDist: ExecdDistribution;
  /** Projects live presence into the refreshed records; the composition root injects the hub. */
  presence?: PresenceSource;
}

export function registerSudoRoutes(router: Router, deps: SudoRouteDeps): void {
  router.add("/api/exclaves/:id/sudo", {
    PATCH: withAdmin(deps.auth, (req, ctx) =>
      withSudoErrors(async () => {
        const id = decodeParam(ctx.params.id);
        const patch = validatePolicyPatch(await readJsonObject(req));
        return json(updateExclaveSudoPolicy(deps.sudo, id, patch, deps.presence));
      }),
    ),
  });

  router.add("/api/exclaves/:id/sudo/revoke", {
    POST: withAdmin(deps.auth, (req, ctx) =>
      withSudoErrors(async () => {
        const id = decodeParam(ctx.params.id);
        // The body is optional: a bare POST is the operator's "revoke now"
        // (killInFlight defaults to true), so an empty stream reads as `{}`.
        const { killInFlight } = validateRevokeBody(
          await readJsonObject(req, { allowEmpty: true }),
        );
        const result = revokeExclaveSudo(deps.sudo, id, killInFlight, deps.presence);
        const body: SudoRevokeResponse = { revoked: true, pushed: result.pushed };
        return json(body);
      }),
    ),
  });

  router.add("/api/sudo/requests", {
    GET: withAdmin(deps.auth, (_req, ctx) =>
      withSudoErrors(async () => {
        const query = parseRequestsQuery(ctx.url.searchParams);
        // Detail read: one full record — the only surface carrying the
        // complete argv — answered in the same envelope. The request id IS
        // the operation id (0.10.0 PR 2); the row is the operations INNER
        // JOIN sudo_executions projection.
        if (query.requestId !== undefined) {
          const row = getSudoRequestJoinRow(deps.db, query.requestId);
          if (row === undefined) {
            throw new SudoError("not_found", "Unknown sudo request.", {
              reason: "request",
              requestId: query.requestId,
            });
          }
          const body: SudoRequestsResponse = {
            requests: [toSudoRequestRecord(row)],
            nextBefore: null,
          };
          return json(body);
        }
        // Fetch limit+1 to learn whether another page exists (F64): the
        // cursor is only sent when the history actually continues past this
        // page, so an exactly-full last page answers nextBefore: null.
        const rows = listSudoRequestRows(deps.db, { ...query, limit: query.limit + 1 });
        const hasMore = rows.length > query.limit;
        const page = hasMore ? rows.slice(0, query.limit) : rows;
        // List rows carry argsCount + a bounded argsPreview, never the full
        // argv (F63), so a full page stays a small response.
        const requests = page.map(toSudoRequestListItem);
        const last = hasMore ? page.at(-1) : undefined;
        const nextBefore =
          last === undefined ? null : encodeCursor({ createdAt: last.created_at, id: last.id });
        const body: SudoRequestsResponse = { requests, nextBefore };
        return json(body);
      }),
    ),
  });

  router.add("/api/sudo/signing-keys", {
    GET: async (req, ctx) => {
      // The host presents the token its own mTLS mint produced; the keys are
      // public and the token is re-checked against the live gate state. Admin still works.
      const bearer = readBearerToken(req);
      if (bearer !== null && deps.execdDist.validateDownloadToken(bearer)) {
        return signingKeysResponse(deps);
      }
      // Admin path (0.10.5 RC-1 domain separation): a presented-but-invalid
      // download token budgets ONLY the execd_download domain, and only when
      // the request carries no valid admin credential — an admin Bearer or
      // session token presented to this route is not a download-token guess
      // and must not burn that domain. Pure admin attempts (no bearer) go
      // through the standard guard and its admin_api_auth domain.
      if (bearer !== null && (await deps.auth.identityFromRequest(req)) === undefined) {
        const retryAfter = deps.auth.rateLimit(ctx.ip, "execd_download");
        if (retryAfter !== undefined) {
          return errorJson("Too many failed attempts. Try again in a minute.", 429, {
            "retry-after": String(retryAfter),
          });
        }
        deps.auth.recordFailure(ctx.ip, "execd_download");
        return errorJson("Not authenticated.", 401);
      }
      await requireAdmin(req, deps.auth, ctx.ip);
      return signingKeysResponse(deps);
    },
  });

  router.add("/api/sudo/rotation-status", {
    GET: withAdmin(deps.auth, (_req, ctx) => {
      const kid = ctx.url.searchParams.get("kid");
      if (kid === null || kid.trim() === "") {
        return errorJson("The kid query parameter is required.", 400);
      }
      return json(getSudoRotationStatus(deps.sudo, kid));
    }),
  });

  // Execd distribution: the installer mints its token over mTLS
  // (`sudo.execdDownloadToken`), so the download needs no admin cookie.
  // `GET /api/execd/latest` feeds the console's "update available" badge.
  router.add("/api/execd/latest", {
    GET: withAdmin(deps.auth, (_req, _ctx) =>
      withSudoErrors(async () => {
        const latest: ExecdLatestResponse = await deps.execdDist.latestRelease();
        return json(latest);
      }),
    ),
  });

  router.add("/api/execd/download", {
    GET: (req, ctx) => {
      // The token rides ONLY the Authorization header, never a URL query
      // (queries land in access logs/proxies/history); `?token=…` is ignored.
      // Attempts budget in the dedicated execd_download domain (0.10.5 RC-1):
      // token guessing must not touch the admin, login or mTLS budgets.
      const retryAfter = deps.auth.rateLimit(ctx.ip, "execd_download");
      if (retryAfter !== undefined) {
        return errorJson("Too many download attempts. Try again in a minute.", 429, {
          "retry-after": String(retryAfter),
        });
      }
      const bearer = readBearerToken(req);
      if (bearer === null) {
        return errorJson("A Bearer download token is required.", 401);
      }
      // Single-use: consuming the token here is the point — a replayed value is dead on first use.
      const pending = deps.execdDist.consumeDownloadToken(bearer);
      if (pending === null) {
        deps.auth.recordFailure(ctx.ip, "execd_download");
        return errorJson("Invalid, expired or already-used download token.", 401);
      }
      const file = Bun.file(pending.path);
      const headers: Record<string, string> = {
        "content-type": "application/octet-stream",
        "content-length": String(file.size),
        "content-disposition": `attachment; filename="muzzle-execd-${pending.target}"`,
        "x-execd-sha256": pending.sha256,
        "cache-control": "no-store",
      };
      // T24a: the verified Ed25519 release signature reaches the installer so
      // it can verify the bytes itself against the pinned public key (absent
      // only for an unsigned release accepted through the Hub's opt-in).
      if (pending.signatureB64 !== null) {
        headers[EXECD_SIGNATURE_HEADER] = pending.signatureB64;
      }
      return new Response(file, { headers });
    },
  });
}

/** The signing-keys answer shared by the download-token and admin paths. */
function signingKeysResponse(deps: SudoRouteDeps): Response {
  const { signer } = deps.sudo;
  const body: SudoSigningKeysResponse = {
    active: signer.active,
    staged: signer.staged ?? null,
    grantKeysJson: signer.grantKeysJson(),
  };
  return json(body);
}

/**
 * The REST status of a domain `SudoError`. `policy_not_supported` (the
 * gate on `approve`/`lease`) is the one 422; every other `bad_request` is a
 * 400. Codes the REST surface cannot raise fall back to 400 — a domain error
 * that reaches a route is always a client mistake.
 */
function sudoErrorStatus(error: SudoError): number {
  switch (error.code) {
    case "not_found":
      return 404;
    case "sudo_unavailable":
      return 409;
    case "bad_request":
      return error.details?.reason === "policy_not_supported" ? 422 : 400;
    case "server_error":
      return 500;
    default:
      return 400;
  }
}

/** The Bearer credential, or null when absent/wrong-scheme/empty (case-sensitive `Bearer `, matching `features/auth`). */
function readBearerToken(req: Request): string | null {
  const authorization = req.headers.get("authorization");
  if (authorization === null || !authorization.startsWith("Bearer ")) return null;
  const token = authorization.slice("Bearer ".length).trim();
  return token === "" ? null : token;
}

/**
 * Runs one route body, mapping its `SudoError` to the REST status above.
 * Anything else (the auth guard's `HttpError`, a genuine defect) rethrows into
 * the composition root's `errorResponse`.
 */
async function withSudoErrors(run: () => Response | Promise<Response>): Promise<Response> {
  try {
    return await run();
  } catch (error) {
    if (error instanceof SudoError) return errorJson(error.message, sudoErrorStatus(error));
    throw error;
  }
}
